package com.saki.telemetry.core

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import java.security.SecureRandom
import javax.crypto.KeyGenerator

enum class SessionAuthState {
    NOMINAL,
    ELEVATED_WATCH,
    COMPROMISED_LOCKDOWN
}

data class VaultSnapshot(
    val keyGeneration: Int = 1,
    val activeKeyFingerprint: String,
    val loopbackTlsPin: String,
    val authState: SessionAuthState = SessionAuthState.NOMINAL,
    val lastRotationReason: String = "Initial boot key derivation (AES-256-GCM)",
    val lastRotationEpochMs: Long = System.currentTimeMillis(),
    val autoPatchSynthesized: String? = null
)

class SakCryptoVault {
    private val secureRandom = SecureRandom()

    private val _state = MutableStateFlow(
        VaultSnapshot(
            keyGeneration = 1,
            activeKeyFingerprint = deriveFreshKeyFingerprint(),
            loopbackTlsPin = deriveLoopbackTlsPin(),
            authState = SessionAuthState.NOMINAL
        )
    )
    val state: StateFlow<VaultSnapshot> = _state.asStateFlow()

    @Synchronized
    fun rotateKeys(
        reason: String,
        compromisedLockdown: Boolean = false,
        synthesizedPatch: String? = null
    ): VaultSnapshot {
        val nextFingerprint = deriveFreshKeyFingerprint()
        val nextPin = deriveLoopbackTlsPin()
        val now = System.currentTimeMillis()
        _state.update { current ->
            current.copy(
                keyGeneration = current.keyGeneration + 1,
                activeKeyFingerprint = nextFingerprint,
                loopbackTlsPin = nextPin,
                authState = if (compromisedLockdown) {
                    SessionAuthState.COMPROMISED_LOCKDOWN
                } else {
                    current.authState
                },
                lastRotationReason = reason,
                lastRotationEpochMs = now,
                autoPatchSynthesized = synthesizedPatch ?: current.autoPatchSynthesized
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
        val nextFingerprint = deriveFreshKeyFingerprint()
        val now = System.currentTimeMillis()
        _state.update { current ->
            current.copy(
                keyGeneration = current.keyGeneration + 1,
                activeKeyFingerprint = nextFingerprint,
                authState = SessionAuthState.NOMINAL,
                lastRotationReason = "Operator verified & rotated lockdown session key",
                lastRotationEpochMs = now
            )
        }
        return _state.value
    }

    private fun deriveFreshKeyFingerprint(): String {
        val keyGen = KeyGenerator.getInstance("AES")
        keyGen.init(256, secureRandom)
        val secretKey = keyGen.generateKey()
        val hash = SakProvenance.sha256Hex(secretKey.encoded)
        return hash.take(16).uppercase()
    }

    private fun deriveLoopbackTlsPin(): String {
        val nonce = ByteArray(32)
        secureRandom.nextBytes(nonce)
        val pinInput = "127.0.0.1:8443|${SakProvenance.INTEGRITY_SEAL}|".toByteArray() + nonce
        return "sha256/${SakProvenance.sha256Hex(pinInput).take(24)}"
    }
}
