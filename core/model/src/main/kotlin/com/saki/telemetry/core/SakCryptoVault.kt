package com.saki.telemetry.core

import com.saki.telemetry.engine.FlowAnomalyVerdict
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update

enum class SessionAuthState {
    NOMINAL,
    ELEVATED_WATCH,
    SIMULATED_LOCKDOWN
}

data class SignedEvidence(
    val signatureHex: String,
    val keyAlias: String,
    val keyId: String,
    val algorithm: String
)

data class VaultSnapshot(
    val keyGeneration: Int = 1,
    val keyAlias: String,
    val keyId: String,
    val algorithm: String = InMemoryHmacSigner.HMAC_ALGORITHM,
    val storageBackend: String,
    val securityPosture: SignerSecurityPosture = SignerSecurityPosture.SOFTWARE_EPHEMERAL_FALLBACK,
    val degradedWarning: String? = null,
    val authState: SessionAuthState = SessionAuthState.NOMINAL,
    val lastRotationReason: String = "Active signing key loaded",
    val lastRotationEpochMs: Long = System.currentTimeMillis()
) {
    val isDegraded: Boolean
        get() = degradedWarning != null ||
            securityPosture != SignerSecurityPosture.HARDWARE_BACKED_PERSISTENT
}

/**
 * Manages the active HMAC-SHA256 evidence-signing key, optional asymmetric ECDSA P-256
 * portable report signer (SAK-005), and simulated alert state.
 *
 * Scope note: This vault authenticates persisted verdict records via domain-separated
 * HMAC-SHA256 using [EvidenceSigner] and exported reports with dual domain-separated HMAC-SHA256
 * + portable ECDSA P-256 signatures. It does not encrypt the Room SQLite database file at rest.
 */
class SakCryptoVault(
    private val signer: EvidenceSigner,
    private val lockdownRotationCooldownMs: Long = DEFAULT_LOCKDOWN_ROTATION_COOLDOWN_MS,
    private val clockMs: () -> Long = System::currentTimeMillis,
    private val portableReportSigner: PortableReportSigner = InMemoryEcdsaReportSigner()
) {
    companion object {
        const val DOMAIN_VERDICT_V1 = "SAKI-VERDICT-V1\u0000"
        const val DOMAIN_REPORT_V1 = "SAKI-REPORT-V1\u0000"
        const val DOMAIN_RAW_V1 = "SAKI-RAW-V1\u0000"
        const val DEFAULT_LOCKDOWN_ROTATION_COOLDOWN_MS = 60_000L
    }

    private val _state: MutableStateFlow<VaultSnapshot>
    private var lastAutoRotationEpochMs: Long = 0L

    init {
        val meta = signer.currentMetadata()
        _state = MutableStateFlow(
            VaultSnapshot(
                keyGeneration = meta.keyGeneration,
                keyAlias = meta.keyAlias,
                keyId = meta.keyId,
                algorithm = meta.algorithm,
                storageBackend = meta.storageBackend,
                securityPosture = meta.securityPosture,
                degradedWarning = meta.degradedWarning,
                authState = SessionAuthState.NOMINAL,
                lastRotationReason = meta.degradedWarning
                    ?: "Loaded signing key (${meta.keyAlias})",
                lastRotationEpochMs = clockMs()
            )
        )
    }

    val state: StateFlow<VaultSnapshot> = _state.asStateFlow()

    /**
     * Atomically reads the active key metadata, builds the domain-bound payload, and computes
     * the HMAC signature under the exact same key alias.
     */
    @Synchronized
    fun signWithActiveKey(
        domain: String,
        buildPayload: (SigningKeyMetadata) -> ByteArray
    ): SignedEvidence {
        val meta = signer.currentMetadata()
        val payload = buildPayload(meta)
        val macHex = signer.signHex(prependDomain(domain, payload))
        return SignedEvidence(
            signatureHex = macHex,
            keyAlias = meta.keyAlias,
            keyId = meta.keyId,
            algorithm = meta.algorithm
        )
    }

    @Synchronized
    fun signCanonicalBytes(domain: String, payload: ByteArray): SignedEvidence {
        return signWithActiveKey(domain) { payload }
    }

    fun verifyCanonicalBytes(
        domain: String,
        payload: ByteArray,
        signatureHex: String,
        keyAlias: String = signer.currentMetadata().keyAlias
    ): Boolean {
        if (signatureHex.isBlank() || keyAlias.isBlank()) return false
        return signer.verifyHex(
            payload = prependDomain(domain, payload),
            signatureHex = signatureHex,
            keyAlias = keyAlias
        )
    }

    /**
     * Atomically signs a complete [FlowAnomalyVerdict] over its length-prefixed binary
     * canonical bytes under [DOMAIN_VERDICT_V1], binding the active key alias directly into
     * the signed payload (remediates SAK-001 and SAK-004).
     */
    @Synchronized
    fun signVerdict(verdict: FlowAnomalyVerdict): FlowAnomalyVerdict {
        val signed = signWithActiveKey(DOMAIN_VERDICT_V1) { meta ->
            verdict.canonicalSigningBytes(keyAliasOverride = meta.keyAlias)
        }
        return verdict.copy(
            evidenceSignature = signed.signatureHex,
            signingKeyAlias = signed.keyAlias
        )
    }

    fun verifyVerdict(verdict: FlowAnomalyVerdict): Boolean {
        return verifyCanonicalBytes(
            domain = DOMAIN_VERDICT_V1,
            payload = verdict.canonicalSigningBytes(keyAliasOverride = verdict.signingKeyAlias),
            signatureHex = verdict.evidenceSignature,
            keyAlias = verdict.signingKeyAlias
        )
    }

    /**
     * Atomically captures the current [VaultSnapshot], builds the report body from that snapshot,
     * and signs the body under the matching active key.
     */
    @Synchronized
    fun signReportAtomically(
        buildBody: (VaultSnapshot) -> String
    ): Pair<String, SignedEvidence> {
        val snapshot = _state.value
        val body = buildBody(snapshot)
        val signed = signCanonicalBytes(DOMAIN_REPORT_V1, body.toByteArray(Charsets.UTF_8))
        return body to signed
    }

    /**
     * Atomically captures the current [VaultSnapshot], builds the report body from that snapshot,
     * and signs it with BOTH the domain-separated device HMAC ([DOMAIN_REPORT_V1]) and an
     * independently verifiable portable ECDSA P-256 signature (remediates SAK-005).
     */
    @Synchronized
    fun signReportAtomicallyWithPortable(
        buildBody: (VaultSnapshot) -> String
    ): Triple<String, SignedEvidence, PortableSignature> {
        val (body, signedHmac) = signReportAtomically(buildBody)
        val portableSig = portableReportSigner.signPortable(body.toByteArray(Charsets.UTF_8))
        return Triple(body, signedHmac, portableSig)
    }

    @Synchronized
    fun signPortableReport(canonicalReportBody: String): PortableSignature {
        return portableReportSigner.signPortable(canonicalReportBody.toByteArray(Charsets.UTF_8))
    }

    fun verifyReport(
        body: String,
        signatureHex: String,
        keyAlias: String
    ): Boolean {
        return verifyCanonicalBytes(
            domain = DOMAIN_REPORT_V1,
            payload = body.toByteArray(Charsets.UTF_8),
            signatureHex = signatureHex,
            keyAlias = keyAlias
        )
    }

    @Synchronized
    fun signEvidence(canonicalContent: String): SignedEvidence {
        return signCanonicalBytes(DOMAIN_RAW_V1, canonicalContent.toByteArray(Charsets.UTF_8))
    }

    fun verifyEvidence(
        canonicalContent: String,
        signatureHex: String,
        keyAlias: String = signer.currentMetadata().keyAlias
    ): Boolean {
        return verifyCanonicalBytes(
            domain = DOMAIN_RAW_V1,
            payload = canonicalContent.toByteArray(Charsets.UTF_8),
            signatureHex = signatureHex,
            keyAlias = keyAlias
        )
    }

    /**
     * Transitions the session to [SessionAuthState.SIMULATED_LOCKDOWN] and rotates the signing
     * key at most once per lockdown transition, gated by [lockdownRotationCooldownMs] to prevent
     * Keystore alias exhaustion during high-volume alert bursts.
     */
    @Synchronized
    fun escalateToSimulatedLockdown(reason: String): VaultSnapshot {
        val current = _state.value
        if (current.authState == SessionAuthState.SIMULATED_LOCKDOWN) {
            return current
        }
        val now = clockMs()
        if (lastAutoRotationEpochMs > 0L && (now - lastAutoRotationEpochMs) < lockdownRotationCooldownMs) {
            _state.update {
                it.copy(
                    authState = SessionAuthState.SIMULATED_LOCKDOWN,
                    lastRotationReason = "$reason (key rotation throttled by cooldown)"
                )
            }
            return _state.value
        }
        lastAutoRotationEpochMs = now
        return rotateKeys(reason = reason, simulatedLockdown = true)
    }

    @Synchronized
    fun rotateKeys(
        reason: String,
        simulatedLockdown: Boolean = false
    ): VaultSnapshot {
        val rotated = signer.rotateKey()
        portableReportSigner.rotateKeyPair()
        val now = clockMs()
        _state.update { current ->
            current.copy(
                keyGeneration = rotated.keyGeneration,
                keyAlias = rotated.keyAlias,
                keyId = rotated.keyId,
                algorithm = rotated.algorithm,
                storageBackend = rotated.storageBackend,
                securityPosture = rotated.securityPosture,
                degradedWarning = rotated.degradedWarning,
                authState = if (simulatedLockdown) {
                    SessionAuthState.SIMULATED_LOCKDOWN
                } else {
                    current.authState
                },
                lastRotationReason = reason,
                lastRotationEpochMs = now
            )
        }
        return _state.value
    }

    @Synchronized
    fun markElevatedWatch() {
        _state.update { current ->
            if (current.authState == SessionAuthState.NOMINAL) {
                current.copy(authState = SessionAuthState.ELEVATED_WATCH)
            } else {
                current
            }
        }
    }

    @Synchronized
    fun restoreNominalSession(): VaultSnapshot {
        val rotated = signer.rotateKey()
        portableReportSigner.rotateKeyPair()
        val now = clockMs()
        _state.update { current ->
            current.copy(
                keyGeneration = rotated.keyGeneration,
                keyAlias = rotated.keyAlias,
                keyId = rotated.keyId,
                algorithm = rotated.algorithm,
                storageBackend = rotated.storageBackend,
                securityPosture = rotated.securityPosture,
                degradedWarning = rotated.degradedWarning,
                authState = SessionAuthState.NOMINAL,
                lastRotationReason = "Operator reset simulated lockdown & rotated signing key",
                lastRotationEpochMs = now
            )
        }
        return _state.value
    }

    private fun prependDomain(domain: String, payload: ByteArray): ByteArray {
        val prefix = domain.toByteArray(Charsets.UTF_8)
        val combined = ByteArray(prefix.size + payload.size)
        System.arraycopy(prefix, 0, combined, 0, prefix.size)
        System.arraycopy(payload, 0, combined, prefix.size, payload.size)
        return combined
    }
}
