package com.saki.telemetry.engine

import com.saki.telemetry.core.EvidenceBoundsPolicy
import com.saki.telemetry.core.IocExtractorEngine
import com.saki.telemetry.core.PersistenceBoundsStats
import com.saki.telemetry.core.SakCryptoVault
import com.saki.telemetry.core.VaultSnapshot
import com.saki.telemetry.data.TelemetryRepository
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
    private val repository: TelemetryRepository
) {
    private val _liveAnomalyFeed = MutableStateFlow<List<FlowAnomalyVerdict>>(emptyList())
    val liveAnomalyFeed: StateFlow<List<FlowAnomalyVerdict>> = _liveAnomalyFeed.asStateFlow()

    val vaultState: StateFlow<VaultSnapshot> = cryptoVault.state
    val persistenceStats: StateFlow<PersistenceBoundsStats> = boundsPolicy.stats

    suspend fun evaluateAndOrchestrate(
        payload: FlowTelemetryPayload,
        persistToVault: Boolean = true,
        enforceRetention: Boolean = true
    ): FlowAnomalyVerdict {
        val rawVerdict = detector.evaluateFlow(payload)

        // IOC extraction gated at severity >= 7.0 or simulated sensor fault (64 KB payload cap)
        val iocs = iocExtractor.extractIfEligible(payload, rawVerdict)
        val enrichedVerdict = rawVerdict.copy(iocArtifacts = iocs)

        if (enrichedVerdict.severityScore >= 9.5f || enrichedVerdict.sensorFaultDetected) {
            cryptoVault.rotateKeys(
                reason = String.format(
                    Locale.US,
                    "Simulated alert escalation: %s (score=%.1f)",
                    enrichedVerdict.primaryVector,
                    enrichedVerdict.severityScore
                ),
                simulatedLockdown = true
            )
        } else if (enrichedVerdict.severityScore >= 7.0f) {
            cryptoVault.markElevatedWatch()
        }

        _liveAnomalyFeed.update { current ->
            (listOf(enrichedVerdict) + current).take(60)
        }

        if (persistToVault) {
            repository.persistVerdict(
                verdict = enrichedVerdict,
                enforceRetentionNow = enforceRetention
            )
        }

        return enrichedVerdict
    }

    fun verifyVerdictSignature(verdict: FlowAnomalyVerdict): Boolean {
        return cryptoVault.verifyEvidence(
            canonicalContent = verdict.canonicalSigningMaterial(),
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
