package com.saki.telemetry.core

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
    val authState: SessionAuthState = SessionAuthState.NOMINAL,
    val lastRotationReason: String = "Active signing key loaded",
    val lastRotationEpochMs: Long = System.currentTimeMillis()
)

/**
 * Manages the active HMAC-SHA256 evidence-signing key and simulated alert state.
 *
 * Scope note: This vault authenticates exported/persisted verdict records via HMAC-SHA256
 * using [EvidenceSigner]. It does not encrypt the Room SQLite database file at rest and
 * does not maintain a TLS network connection.
 */
class SakCryptoVault(
    private val signer: EvidenceSigner
) {
    private val _state: MutableStateFlow<VaultSnapshot>

    init {
        val meta = signer.currentMetadata()
        _state = MutableStateFlow(
            VaultSnapshot(
                keyGeneration = meta.keyGeneration,
                keyAlias = meta.keyAlias,
                keyId = meta.keyId,
                algorithm = meta.algorithm,
                storageBackend = meta.storageBackend,
                authState = SessionAuthState.NOMINAL,
                lastRotationReason = "Loaded signing key (${meta.keyAlias})"
            )
        )
    }

    val state: StateFlow<VaultSnapshot> = _state.asStateFlow()

    @Synchronized
    fun signEvidence(canonicalContent: String): SignedEvidence {
        val meta = signer.currentMetadata()
        val macHex = signer.signHex(canonicalContent.toByteArray(Charsets.UTF_8))
        return SignedEvidence(
            signatureHex = macHex,
            keyAlias = meta.keyAlias,
            keyId = meta.keyId,
            algorithm = meta.algorithm
        )
    }

    fun verifyEvidence(
        canonicalContent: String,
        signatureHex: String,
        keyAlias: String = signer.currentMetadata().keyAlias
    ): Boolean {
        return signer.verifyHex(
            payload = canonicalContent.toByteArray(Charsets.UTF_8),
            signatureHex = signatureHex,
            keyAlias = keyAlias
        )
    }

    @Synchronized
    fun rotateKeys(
        reason: String,
        simulatedLockdown: Boolean = false
    ): VaultSnapshot {
        val rotated = signer.rotateKey()
        val now = System.currentTimeMillis()
        _state.update { current ->
            current.copy(
                keyGeneration = rotated.keyGeneration,
                keyAlias = rotated.keyAlias,
                keyId = rotated.keyId,
                algorithm = rotated.algorithm,
                storageBackend = rotated.storageBackend,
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
        val now = System.currentTimeMillis()
        _state.update { current ->
            current.copy(
                keyGeneration = rotated.keyGeneration,
                keyAlias = rotated.keyAlias,
                keyId = rotated.keyId,
                algorithm = rotated.algorithm,
                storageBackend = rotated.storageBackend,
                authState = SessionAuthState.NOMINAL,
                lastRotationReason = "Operator reset simulated lockdown & rotated signing key",
                lastRotationEpochMs = now
            )
        }
        return _state.value
    }
}
