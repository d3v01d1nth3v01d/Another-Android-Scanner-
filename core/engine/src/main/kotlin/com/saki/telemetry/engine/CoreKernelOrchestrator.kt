package com.saki.telemetry.engine

import com.saki.telemetry.core.EvidenceBoundsPolicy
import com.saki.telemetry.core.IocExtractorEngine
import com.saki.telemetry.core.PersistenceBoundsStats
import com.saki.telemetry.core.SakCryptoVault
import com.saki.telemetry.core.VaultSnapshot
import com.saki.telemetry.model.TelemetryStore
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import java.util.Locale

class CoreKernelOrchestrator(
    private val detector: FlowDetector,
    private val cryptoVault: SakCryptoVault,
    private val iocExtractor: IocExtractorEngine,
    private val boundsPolicy: EvidenceBoundsPolicy,
    private val repository: TelemetryStore
) {
    private val _liveAnomalyFeed = MutableStateFlow<List<FlowAnomalyVerdict>>(emptyList())
    val liveAnomalyFeed: StateFlow<List<FlowAnomalyVerdict>> = _liveAnomalyFeed.asStateFlow()

    val vaultState: StateFlow<VaultSnapshot> = cryptoVault.state
    val persistenceStats: StateFlow<PersistenceBoundsStats> = boundsPolicy.stats

    suspend fun evaluateAndOrchestrate(
        payload: FlowTelemetryPayload,
        persistToVault: Boolean = true,
        enforceRetention: Boolean = true,
        persistOnlyAnomalies: Boolean = false
    ): FlowAnomalyVerdict {
        val rawVerdict = detector.evaluateFlow(payload)

        // 1. Complete IOC extraction
        val iocs = iocExtractor.extractIfEligible(payload, rawVerdict)

        // 2. Enforce storage bounds BEFORE signing so persisted records match signed bytes verbatim
        val boundedUnsigned = boundsPolicy.boundVerdictForStorage(
            rawVerdict.copy(iocArtifacts = iocs)
        )

        // 3. Sign the complete canonical binary payload atomically with the active key alias
        val signed = cryptoVault.signWithActiveKey(SakCryptoVault.DOMAIN_VERDICT_V1) { meta ->
            boundedUnsigned.canonicalSigningBytes(keyAliasOverride = meta.keyAlias)
        }
        val signedVerdict = boundedUnsigned.copy(
            evidenceSignature = signed.signatureHex,
            signingKeyAlias = signed.keyAlias
        )

        // 4. Escalate session state (throttled/gated to avoid Keystore alias exhaustion)
        if (signedVerdict.severityScore >= 9.5f || signedVerdict.sensorFaultDetected) {
            cryptoVault.escalateToSimulatedLockdown(
                reason = String.format(
                    Locale.US,
                    "Simulated alert escalation: %s (score=%.1f)",
                    signedVerdict.primaryVector,
                    signedVerdict.severityScore
                )
            )
        } else if (signedVerdict.severityScore >= 7.0f) {
            cryptoVault.markElevatedWatch()
        }

        _liveAnomalyFeed.update { current ->
            (listOf(signedVerdict) + current).take(60)
        }

        val shouldPersist = persistToVault && (
            !persistOnlyAnomalies ||
                signedVerdict.threatTier != ThreatTier.BASELINE ||
                signedVerdict.sensorFaultDetected
            )
        if (shouldPersist) {
            repository.persistVerdict(
                verdict = signedVerdict,
                enforceRetentionNow = enforceRetention
            )
        }

        return signedVerdict
    }

    fun verifyVerdictSignature(verdict: FlowAnomalyVerdict): Boolean {
        if (verdict.evidenceSignature.isBlank() || verdict.signingKeyAlias.isBlank()) {
            return false
        }
        return cryptoVault.verifyCanonicalBytes(
            domain = SakCryptoVault.DOMAIN_VERDICT_V1,
            payload = verdict.canonicalSigningBytes(),
            signatureHex = verdict.evidenceSignature,
            keyAlias = verdict.signingKeyAlias
        )
    }

    fun rotateVaultKeysManually() {
        cryptoVault.rotateKeys(
            reason = "Manual operator signing-key rotation",
            simulatedLockdown = false
        )
    }

    fun restoreNominalAfterLockdown() {
        cryptoVault.restoreNominalSession()
    }

    fun clearLiveFeed() {
        _liveAnomalyFeed.value = emptyList()
    }
}
