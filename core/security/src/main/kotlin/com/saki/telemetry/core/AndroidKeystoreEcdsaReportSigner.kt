package com.saki.telemetry.core

import android.content.Context
import android.content.SharedPreferences
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.Base64

/**
 * Fail-closed Android Keystore-backed ECDSA P-256 (`SHA256withECDSA`) portable report signer
 * (remediates SAK-003 and SAK-005).
 *
 * The EC private key is generated inside `AndroidKeyStore` and never leaves hardware/OS protection,
 * existing aliases are never silently overwritten on read failures, and the X.509 SPKI public key
 * is exported alongside report signatures for independent offline verification.
 * For JVM unit tests without AndroidKeyStore, inject [InMemoryEcdsaReportSigner] directly.
 */
class AndroidKeystoreEcdsaReportSigner private constructor(
    private val keyStore: KeyStore,
    private val prefs: SharedPreferences
) : PortableReportSigner {
    companion object {
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val PREFS_NAME = "saki_crypto_signer_prefs"
        private const val EC_GENERATION_PREF = "active_ec_key_generation"
        private const val ALIAS_PREFIX = "saki_report_ecdsa_v"

        /**
         * Creates a fail-closed [AndroidKeystoreEcdsaReportSigner]. Throws [IllegalStateException]
         * if `AndroidKeyStore` is unavailable or corrupted instead of silently downgrading.
         */
        fun create(context: Context): AndroidKeystoreEcdsaReportSigner {
            return try {
                val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
                val prefs = context.applicationContext.getSharedPreferences(
                    PREFS_NAME,
                    Context.MODE_PRIVATE
                )
                AndroidKeystoreEcdsaReportSigner(ks, prefs)
            } catch (e: Exception) {
                throw IllegalStateException(
                    "AndroidKeyStore ECDSA initialization failed; refusing to downgrade to ephemeral keys.",
                    e
                )
            }
        }
    }

    @Volatile
    private var activeGeneration: Int = initializeOrLoadGeneration()

    @Synchronized
    override fun signPortable(payload: ByteArray): PortableSignature {
        val alias = "$ALIAS_PREFIX$activeGeneration"
        val (privateKey, spkiBytes) = requireExistingKeyEntry(alias)
        val signer = Signature.getInstance(PortableEcdsaVerifier.ECDSA_ALGORITHM)
        signer.initSign(privateKey)
        signer.update(payload)
        val sigBytes = signer.sign()
        val keyId = SakProvenance.sha256Hex(spkiBytes).take(16).uppercase()
        val (backendLabel, posture) = resolveBackendInfo(privateKey)
        return PortableSignature(
            algorithm = PortableEcdsaVerifier.ECDSA_ALGORITHM,
            keyAlias = alias,
            keyId = keyId,
            publicKeySpkiBase64 = Base64.getEncoder().encodeToString(spkiBytes),
            signatureBase64 = Base64.getEncoder().encodeToString(sigBytes),
            securityPosture = posture,
            storageBackend = backendLabel
        )
    }

    @Synchronized
    override fun rotateKeyPair() {
        val nextGen = maxOf(activeGeneration, findHighestKeystoreGeneration()) + 1
        val nextAlias = "$ALIAS_PREFIX$nextGen"
        check(!keyStore.containsAlias(nextAlias)) {
            "Refusing to overwrite existing ECDSA Keystore alias '$nextAlias'."
        }
        generateKeyPairForAlias(nextAlias)
        check(prefs.edit().putInt(EC_GENERATION_PREF, nextGen).commit()) {
            "Failed to persist active ECDSA Keystore generation $nextGen."
        }
        activeGeneration = nextGen
    }

    private fun initializeOrLoadGeneration(): Int {
        val savedGen = prefs.getInt(EC_GENERATION_PREF, 0)
        val highestKeystoreGen = findHighestKeystoreGeneration()
        val activeGen = maxOf(savedGen, highestKeystoreGen, 1)
        val alias = "$ALIAS_PREFIX$activeGen"

        if (keyStore.containsAlias(alias)) {
            requireExistingKeyEntry(alias)
        } else {
            generateKeyPairForAlias(alias)
        }

        if (savedGen != activeGen) {
            check(prefs.edit().putInt(EC_GENERATION_PREF, activeGen).commit()) {
                "Failed to persist active ECDSA Keystore generation $activeGen."
            }
        }
        return activeGen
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

    private fun requireExistingKeyEntry(alias: String): Pair<PrivateKey, ByteArray> {
        if (!keyStore.containsAlias(alias)) {
            throw IllegalStateException(
                "Expected ECDSA Keystore alias '$alias' is missing; refusing silent regeneration."
            )
        }
        val privateKey = try {
            keyStore.getKey(alias, null) as? PrivateKey
        } catch (e: Exception) {
            throw IllegalStateException(
                "Failed to load ECDSA Keystore alias '$alias'; refusing silent regeneration.",
                e
            )
        } ?: throw IllegalStateException("Keystore alias '$alias' is not an EC PrivateKey.")

        val publicKey = keyStore.getCertificate(alias)?.publicKey
            ?: throw IllegalStateException("Missing public certificate for Keystore alias '$alias'.")
        return privateKey to publicKey.encoded
    }

    private fun generateKeyPairForAlias(alias: String): KeyPair {
        val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, ANDROID_KEYSTORE)
        val spec = KeyGenParameterSpec.Builder(
            alias,
            KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY
        )
            .setAlgorithmParameterSpec(ECGenParameterSpec(PortableEcdsaVerifier.EC_CURVE))
            .setDigests(KeyProperties.DIGEST_SHA256)
            .build()
        kpg.initialize(spec)
        return kpg.generateKeyPair()
    }

    private fun resolveBackendInfo(privateKey: PrivateKey): Pair<String, SignerSecurityPosture> {
        val (level, isHardware) = runCatching {
            val factory = KeyFactory.getInstance(privateKey.algorithm, ANDROID_KEYSTORE)
            val keyInfo = factory.getKeySpec(privateKey, KeyInfo::class.java) as KeyInfo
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
        return "AndroidKeyStore ($level / ECDSA P-256)" to posture
    }
}
