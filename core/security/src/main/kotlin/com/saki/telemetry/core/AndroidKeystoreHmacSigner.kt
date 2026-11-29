package com.saki.telemetry.core

import android.content.Context
import android.content.SharedPreferences
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.security.KeyStore
import java.security.MessageDigest
import javax.crypto.KeyGenerator
import javax.crypto.Mac
import javax.crypto.SecretKey

/**
 * Android Keystore-backed HMAC-SHA256 evidence signer.
 *
 * Secret key material is generated inside the Android Keystore (`AndroidKeyStore`) and never
 * exported to application memory. Key rotation creates a new versioned alias while retaining
 * prior aliases in Keystore so previously persisted verdicts remain verifiable.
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
        private const val BACKEND_LABEL = "AndroidKeyStore (HMAC-SHA256)"
        private val KEY_ID_DOMAIN_TAG = "saki-telemetry-key-id-v1".toByteArray(Charsets.UTF_8)

        /**
         * Creates an [AndroidKeystoreHmacSigner] when `AndroidKeyStore` is available on the device,
         * or falls back transparently to [InMemoryHmacSigner] in non-Keystore JVM test hosts.
         */
        fun createOrFallback(context: Context): EvidenceSigner {
            return runCatching {
                val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
                val prefs = context.applicationContext.getSharedPreferences(
                    PREFS_NAME,
                    Context.MODE_PRIVATE
                )
                AndroidKeystoreHmacSigner(ks, prefs)
            }.getOrElse {
                InMemoryHmacSigner(
                    backendLabel = "JVM Ephemeral Fallback (AndroidKeyStore unavailable)"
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
        val key = loadSecretKey(alias) ?: generateKeyForAlias(alias)
        return SakProvenance.bytesToHex(computeMac(key, payload))
    }

    override fun verifyHex(payload: ByteArray, signatureHex: String, keyAlias: String): Boolean {
        val key = loadSecretKey(keyAlias) ?: return false
        val provided = SakProvenance.hexToBytesOrNull(signatureHex) ?: return false
        val expected = computeMac(key, payload)
        return MessageDigest.isEqual(expected, provided)
    }

    @Synchronized
    override fun rotateKey(): SigningKeyMetadata {
        val nextGeneration = activeMetadata.keyGeneration + 1
        val nextAlias = "$ALIAS_PREFIX$nextGeneration"
        val secretKey = generateKeyForAlias(nextAlias)
        prefs.edit().putInt(KEY_GENERATION_PREF, nextGeneration).apply()
        val metadata = buildMetadata(nextGeneration, nextAlias, secretKey)
        activeMetadata = metadata
        return metadata
    }

    private fun initializeOrLoadActiveKey(): SigningKeyMetadata {
        val savedGen = prefs.getInt(KEY_GENERATION_PREF, 1).coerceAtLeast(1)
        val alias = "$ALIAS_PREFIX$savedGen"
        val key = loadSecretKey(alias) ?: generateKeyForAlias(alias).also {
            prefs.edit().putInt(KEY_GENERATION_PREF, savedGen).apply()
        }
        return buildMetadata(savedGen, alias, key)
    }

    private fun loadSecretKey(alias: String): SecretKey? {
        return runCatching {
            keyStore.getKey(alias, null) as? SecretKey
        }.getOrNull()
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
        // Derive a stable, non-secret identifier because Keystore secret keys are non-exportable.
        val keyId = SakProvenance.bytesToHex(computeMac(key, KEY_ID_DOMAIN_TAG))
            .take(16)
            .uppercase()
        return SigningKeyMetadata(
            keyGeneration = generation,
            keyAlias = alias,
            keyId = keyId,
            algorithm = InMemoryHmacSigner.HMAC_ALGORITHM,
            storageBackend = BACKEND_LABEL
        )
    }

    private fun computeMac(key: SecretKey, data: ByteArray): ByteArray {
        val mac = Mac.getInstance(InMemoryHmacSigner.HMAC_ALGORITHM)
        mac.init(key)
        return mac.doFinal(data)
    }
}
