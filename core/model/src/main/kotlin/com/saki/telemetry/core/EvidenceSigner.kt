package com.saki.telemetry.core

import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.security.spec.X509EncodedKeySpec
import java.util.Base64
import java.util.concurrent.ConcurrentHashMap
import javax.crypto.KeyGenerator
import javax.crypto.Mac
import javax.crypto.SecretKey

/**
 * Explicit cryptographic backing posture reported to callers and UI so ephemeral
 * fallbacks are never confused with persistent hardware/OS Keystore keys (remediates SAK-003).
 */
enum class SignerSecurityPosture {
    HARDWARE_BACKED_PERSISTENT,
    SOFTWARE_KEYSTORE_PERSISTENT,
    SOFTWARE_EPHEMERAL_FALLBACK
}

data class SigningKeyMetadata(
    val keyGeneration: Int,
    val keyAlias: String,
    val keyId: String,
    val algorithm: String,
    val storageBackend: String,
    val securityPosture: SignerSecurityPosture = SignerSecurityPosture.SOFTWARE_EPHEMERAL_FALLBACK,
    val degradedWarning: String? = null
)

/**
 * Cryptographic evidence signing contract backed by keyed HMAC-SHA256 for local vault integrity.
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
 * Portable asymmetric signature bundle (ECDSA P-256 / SHA256withECDSA) enabling independent
 * third-party verification of exported reports using only the embedded public key (remediates SAK-005).
 */
data class PortableSignature(
    val algorithm: String,
    val keyAlias: String,
    val keyId: String,
    val publicKeySpkiBase64: String,
    val signatureBase64: String,
    val securityPosture: SignerSecurityPosture,
    val storageBackend: String
)

/**
 * Asymmetric report-signing contract backed by an ECDSA P-256 key pair whose private key never
 * leaves the signing boundary while its X.509 SPKI public key is exported alongside signatures.
 */
interface PortableReportSigner {
    fun signPortable(payload: ByteArray): PortableSignature

    fun rotateKeyPair()
}

/**
 * Pure-JVM independent verifier for exported [PortableSignature] payloads.
 * Requires zero access to the originating device, private key, or Keystore.
 */
object PortableEcdsaVerifier {
    const val ECDSA_ALGORITHM = "SHA256withECDSA"
    const val EC_CURVE = "secp256r1"

    fun verify(
        payload: ByteArray,
        signatureBase64: String,
        publicKeySpkiBase64: String
    ): Boolean {
        return runCatching {
            val spkiBytes = Base64.getDecoder().decode(publicKeySpkiBase64.trim())
            val sigBytes = Base64.getDecoder().decode(signatureBase64.trim())
            val pubKey = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(spkiBytes))
            val verifier = Signature.getInstance(ECDSA_ALGORITHM)
            verifier.initVerify(pubKey)
            verifier.update(payload)
            verifier.verify(sigBytes)
        }.getOrDefault(false)
    }
}

/**
 * Standard JCA in-memory HMAC-SHA256 signer used for pure-JVM unit tests and explicit
 * degraded/ephemeral fallback modes.
 */
class InMemoryHmacSigner(
    private val aliasPrefix: String = "saki_ephemeral_hmac_v",
    private val backendLabel: String = "JVM In-Memory (Ephemeral / Non-Persistent)",
    private val securityPosture: SignerSecurityPosture = SignerSecurityPosture.SOFTWARE_EPHEMERAL_FALLBACK,
    private val degradedWarning: String? = null,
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
            storageBackend = backendLabel,
            securityPosture = securityPosture,
            degradedWarning = degradedWarning
        )
    }

    private fun computeMac(key: SecretKey, data: ByteArray): ByteArray {
        val mac = Mac.getInstance(HMAC_ALGORITHM)
        mac.init(key)
        return mac.doFinal(data)
    }
}

/**
 * Pure-JVM ECDSA P-256 [PortableReportSigner] for unit tests and non-Keystore JVM hosts.
 */
class InMemoryEcdsaReportSigner(
    private val aliasPrefix: String = "saki_ephemeral_ecdsa_v",
    private val backendLabel: String = "JVM In-Memory ECDSA P-256 (Ephemeral)",
    private val secureRandom: SecureRandom = SecureRandom()
) : PortableReportSigner {
    @Volatile
    private var generation: Int = 0

    @Volatile
    private var activeAlias: String = ""

    @Volatile
    private var activeKeyPair: KeyPair = generateNextPair()

    @Synchronized
    override fun signPortable(payload: ByteArray): PortableSignature {
        val pair = activeKeyPair
        val signer = Signature.getInstance(PortableEcdsaVerifier.ECDSA_ALGORITHM)
        signer.initSign(pair.private, secureRandom)
        signer.update(payload)
        val sigBytes = signer.sign()
        val spkiBytes = pair.public.encoded
        val keyId = SakProvenance.sha256Hex(spkiBytes).take(16).uppercase()
        return PortableSignature(
            algorithm = PortableEcdsaVerifier.ECDSA_ALGORITHM,
            keyAlias = activeAlias,
            keyId = keyId,
            publicKeySpkiBase64 = Base64.getEncoder().encodeToString(spkiBytes),
            signatureBase64 = Base64.getEncoder().encodeToString(sigBytes),
            securityPosture = SignerSecurityPosture.SOFTWARE_EPHEMERAL_FALLBACK,
            storageBackend = backendLabel
        )
    }

    @Synchronized
    override fun rotateKeyPair() {
        activeKeyPair = generateNextPair()
    }

    private fun generateNextPair(): KeyPair {
        val nextGen = generation + 1
        val kpg = KeyPairGenerator.getInstance("EC")
        kpg.initialize(ECGenParameterSpec(PortableEcdsaVerifier.EC_CURVE), secureRandom)
        val pair = kpg.generateKeyPair()
        generation = nextGen
        activeAlias = "$aliasPrefix$nextGen"
        return pair
    }
}
