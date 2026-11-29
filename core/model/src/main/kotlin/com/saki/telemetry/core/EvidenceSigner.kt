package com.saki.telemetry.core

import java.security.MessageDigest
import java.security.SecureRandom
import java.util.concurrent.ConcurrentHashMap
import javax.crypto.KeyGenerator
import javax.crypto.Mac
import javax.crypto.SecretKey

data class SigningKeyMetadata(
    val keyGeneration: Int,
    val keyAlias: String,
    val keyId: String,
    val algorithm: String,
    val storageBackend: String
)

/**
 * Cryptographic evidence signing contract backed by keyed HMAC-SHA256.
 */
interface EvidenceSigner {
    fun currentMetadata(): SigningKeyMetadata

    fun signHex(payload: ByteArray): String

    fun verifyHex(
        payload: ByteArray,
        signatureHex: String,
        keyAlias: String = currentMetadata().keyAlias
    ): Boolean

    fun rotateKey(): SigningKeyMetadata
}

/**
 * Standard JCA in-memory HMAC-SHA256 signer used for pure-JVM unit tests and as an explicit
 * non-persistent fallback when the Android Keystore provider is unavailable.
 */
class InMemoryHmacSigner(
    private val aliasPrefix: String = "saki_ephemeral_hmac_v",
    private val backendLabel: String = "JVM In-Memory (Ephemeral / Non-Persistent)",
    private val secureRandom: SecureRandom = SecureRandom()
) : EvidenceSigner {
    companion object {
        const val HMAC_ALGORITHM = "HmacSHA256"
        private val KEY_ID_DOMAIN_TAG = "saki-telemetry-key-id-v1".toByteArray(Charsets.UTF_8)
    }

    private val keysByAlias = ConcurrentHashMap<String, SecretKey>()

    @Volatile
    private var generation: Int = 0

    @Volatile
    private var activeMetadata: SigningKeyMetadata = createNextKey()

    override fun currentMetadata(): SigningKeyMetadata = activeMetadata

    @Synchronized
    override fun signHex(payload: ByteArray): String {
        val alias = activeMetadata.keyAlias
        val key = keysByAlias[alias] ?: error("Active HMAC key missing for alias $alias")
        return SakProvenance.bytesToHex(computeMac(key, payload))
    }

    override fun verifyHex(payload: ByteArray, signatureHex: String, keyAlias: String): Boolean {
        val key = keysByAlias[keyAlias] ?: return false
        val provided = SakProvenance.hexToBytesOrNull(signatureHex) ?: return false
        val expected = computeMac(key, payload)
        return MessageDigest.isEqual(expected, provided)
    }

    @Synchronized
    override fun rotateKey(): SigningKeyMetadata {
        activeMetadata = createNextKey()
        return activeMetadata
    }

    private fun createNextKey(): SigningKeyMetadata {
        val nextGen = generation + 1
        val alias = "$aliasPrefix$nextGen"
        val keyGen = KeyGenerator.getInstance(HMAC_ALGORITHM)
        keyGen.init(256, secureRandom)
        val secretKey = keyGen.generateKey()
        keysByAlias[alias] = secretKey
        generation = nextGen
        val keyId = SakProvenance.bytesToHex(computeMac(secretKey, KEY_ID_DOMAIN_TAG))
            .take(16)
            .uppercase()
        return SigningKeyMetadata(
            keyGeneration = nextGen,
            keyAlias = alias,
            keyId = keyId,
            algorithm = HMAC_ALGORITHM,
            storageBackend = backendLabel
        )
    }

    private fun computeMac(key: SecretKey, data: ByteArray): ByteArray {
        val mac = Mac.getInstance(HMAC_ALGORITHM)
        mac.init(key)
        return mac.doFinal(data)
    }
}
