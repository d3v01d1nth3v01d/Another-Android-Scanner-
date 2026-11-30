package com.saki.telemetry.core

import android.content.Context
import android.content.SharedPreferences
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import java.security.KeyStore
import java.security.MessageDigest
import javax.crypto.KeyGenerator
import javax.crypto.Mac
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory

/**
 * Fail-closed Android Keystore-backed HMAC-SHA256 evidence signer.
 *
 * Secret key material is generated inside `AndroidKeyStore` and never exported to
 * application memory. Existing aliases are never silently overwritten on read failures.
 * For JVM unit tests without AndroidKeyStore, inject [InMemoryHmacSigner] directly from test code.
 */
class AndroidKeystoreHmacSigner private constructor(
    private val keyStore: KeyStore,
    private val prefs: SharedPreferences
) : EvidenceSigner {
    companion object {
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val PREFS_NAME = "saki_crypto_signer_prefs"
        private const val KEY_GENERATION_PREF = "active_key_generation"
        private const val ALIAS_PREFIX = "saki_evidence_hmac_v"
        private val KEY_ID_DOMAIN_TAG = "SAKI-KEYID-V1\u0000".toByteArray(Charsets.UTF_8)

        /**
         * Creates a fail-closed [AndroidKeystoreHmacSigner]. Throws [IllegalStateException]
         * if `AndroidKeyStore` is unavailable or corrupted instead of silently downgrading.
         */
        fun create(context: Context): AndroidKeystoreHmacSigner {
            return try {
                val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
                val prefs = context.applicationContext.getSharedPreferences(
                    PREFS_NAME,
                    Context.MODE_PRIVATE
                )
                AndroidKeystoreHmacSigner(ks, prefs)
            } catch (e: Exception) {
                throw IllegalStateException(
                    "AndroidKeyStore initialization failed; refusing to downgrade to ephemeral keys.",
                    e
                )
            }
        }
    }

    @Volatile
    private var activeMetadata: SigningKeyMetadata = initializeOrLoadActiveKey()

    override fun currentMetadata(): SigningKeyMetadata = activeMetadata

    @Synchronized
    override fun signHex(payload: ByteArray): String {
        val alias = activeMetadata.keyAlias
        val key = requireExistingSecretKey(alias)
        return SakProvenance.bytesToHex(computeMac(key, payload))
    }

    override fun verifyHex(payload: ByteArray, signatureHex: String, keyAlias: String): Boolean {
        if (!keyStore.containsAlias(keyAlias)) return false
        val provided = SakProvenance.hexToBytesOrNull(signatureHex) ?: return false
        val key = requireExistingSecretKey(keyAlias)
        val expected = computeMac(key, payload)
        return MessageDigest.isEqual(expected, provided)
    }

    @Synchronized
    override fun rotateKey(): SigningKeyMetadata {
        val nextGeneration = maxOf(activeMetadata.keyGeneration, findHighestKeystoreGeneration()) + 1
        val nextAlias = "$ALIAS_PREFIX$nextGeneration"
        check(!keyStore.containsAlias(nextAlias)) {
            "Refusing to overwrite existing Keystore alias '$nextAlias'."
        }
        val secretKey = generateKeyForAlias(nextAlias)
        check(prefs.edit().putInt(KEY_GENERATION_PREF, nextGeneration).commit()) {
            "Failed to persist active Keystore generation $nextGeneration."
        }
        val metadata = buildMetadata(nextGeneration, nextAlias, secretKey)
        activeMetadata = metadata
        return metadata
    }

    private fun initializeOrLoadActiveKey(): SigningKeyMetadata {
        val savedGen = prefs.getInt(KEY_GENERATION_PREF, 0)
        val highestKeystoreGen = findHighestKeystoreGeneration()
        val activeGen = maxOf(savedGen, highestKeystoreGen, 1)
        val alias = "$ALIAS_PREFIX$activeGen"

        val key = if (keyStore.containsAlias(alias)) {
            requireExistingSecretKey(alias)
        } else {
            generateKeyForAlias(alias)
        }

        if (savedGen != activeGen) {
            check(prefs.edit().putInt(KEY_GENERATION_PREF, activeGen).commit()) {
                "Failed to persist active Keystore generation $activeGen."
            }
        }
        return buildMetadata(activeGen, alias, key)
    }

    private fun findHighestKeystoreGeneration(): Int {
        var maxGen = 0
        val aliases = keyStore.aliases()
        while (aliases.hasMoreElements()) {
            val alias = aliases.nextElement()
            if (alias.startsWith(ALIAS_PREFIX)) {
                val parsed = alias.removePrefix(ALIAS_PREFIX).toIntOrNull()
                if (parsed != null && parsed > maxGen) {
                    maxGen = parsed
                }
            }
        }
        return maxGen
    }

    private fun requireExistingSecretKey(alias: String): SecretKey {
        if (!keyStore.containsAlias(alias)) {
            throw IllegalStateException(
                "Expected Keystore alias '$alias' is missing; refusing silent regeneration."
            )
        }
        val entry = try {
            keyStore.getKey(alias, null)
        } catch (e: Exception) {
            throw IllegalStateException(
                "Failed to load Keystore alias '$alias'; refusing silent regeneration.",
                e
            )
        }
        return entry as? SecretKey
            ?: throw IllegalStateException("Keystore alias '$alias' is not a SecretKey.")
    }

    private fun generateKeyForAlias(alias: String): SecretKey {
        val keyGenerator = KeyGenerator.getInstance(
            KeyProperties.KEY_ALGORITHM_HMAC_SHA256,
            ANDROID_KEYSTORE
        )
        val spec = KeyGenParameterSpec.Builder(
            alias,
            KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY
        )
            .setDigests(KeyProperties.DIGEST_SHA256)
            .build()
        keyGenerator.init(spec)
        return keyGenerator.generateKey()
    }

    private fun buildMetadata(
        generation: Int,
        alias: String,
        key: SecretKey
    ): SigningKeyMetadata {
        val keyId = SakProvenance.bytesToHex(computeMac(key, KEY_ID_DOMAIN_TAG))
            .take(16)
            .uppercase()
        val (backendLabel, posture) = resolveBackendInfo(key)
        return SigningKeyMetadata(
            keyGeneration = generation,
            keyAlias = alias,
            keyId = keyId,
            algorithm = InMemoryHmacSigner.HMAC_ALGORITHM,
            storageBackend = backendLabel,
            securityPosture = posture,
            degradedWarning = if (posture == SignerSecurityPosture.SOFTWARE_KEYSTORE_PERSISTENT) {
                "AndroidKeyStore key is software-backed on this device (no TEE/StrongBox)."
            } else {
                null
            }
        )
    }

    private fun resolveBackendInfo(key: SecretKey): Pair<String, SignerSecurityPosture> {
        val (level, isHardware) = runCatching {
            val factory = SecretKeyFactory.getInstance(key.algorithm, ANDROID_KEYSTORE)
            val keyInfo = factory.getKeySpec(key, KeyInfo::class.java) as KeyInfo
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                when (keyInfo.securityLevel) {
                    KeyProperties.SECURITY_LEVEL_STRONGBOX -> "StrongBox" to true
                    KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT -> "TEE" to true
                    KeyProperties.SECURITY_LEVEL_SOFTWARE -> "Software" to false
                    KeyProperties.SECURITY_LEVEL_UNKNOWN_SECURE -> "SecureHardware" to true
                    else -> "Unknown" to false
                }
            } else {
                @Suppress("DEPRECATION")
                if (keyInfo.isInsideSecureHardware) "SecureHardware" to true else "Software" to false
            }
        }.getOrElse { "UnverifiedLevel" to false }

        val posture = if (isHardware) {
            SignerSecurityPosture.HARDWARE_BACKED_PERSISTENT
        } else {
            SignerSecurityPosture.SOFTWARE_KEYSTORE_PERSISTENT
        }
        return "AndroidKeyStore ($level / HMAC-SHA256)" to posture
    }

    private fun computeMac(key: SecretKey, data: ByteArray): ByteArray {
        val mac = Mac.getInstance(InMemoryHmacSigner.HMAC_ALGORITHM)
        mac.init(key)
        return mac.doFinal(data)
    }
}
