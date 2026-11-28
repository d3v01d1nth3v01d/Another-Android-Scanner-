package com.saki.telemetry.engine

import com.saki.telemetry.core.IocExtractorEngine
import com.saki.telemetry.core.SakCryptoVault
import com.saki.telemetry.core.SakProvenance
import com.saki.telemetry.core.SqlGuardStats
import com.saki.telemetry.core.SqlLexicalGuard
import com.saki.telemetry.core.VaultSnapshot
import com.saki.telemetry.data.TelemetryRepository
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update

class CoreKernelOrchestrator(
    private val rustBridge: SakRustBridge,
    private val cryptoVault: SakCryptoVault,
    private val iocExtractor: IocExtractorEngine,
    private val sqlGuard: SqlLexicalGuard,
    private val repository: TelemetryRepository
) {
    private val _liveAnomalyFeed = MutableStateFlow<List<RustAnomalyVerdict>>(emptyList())
    val liveAnomalyFeed: StateFlow<List<RustAnomalyVerdict>> = _liveAnomalyFeed.asStateFlow()

    val vaultState: StateFlow<VaultSnapshot> = cryptoVault.state
    val sqlGuardStats: StateFlow<SqlGuardStats> = sqlGuard.stats

    suspend fun evaluateAndOrchestrate(
        payload: FlowTelemetryPayload,
        persistToVault: Boolean = true
    ): RustAnomalyVerdict {
        val rawVerdict = rustBridge.evaluateFlow(payload)

        // Tier-3 IOC enrichment triggered at severity >= 7.0 or SHTF redline (64 KB payload cap)
        val iocs = iocExtractor.extractIfEligible(payload, rawVerdict)
        val enrichedVerdict = rawVerdict.copy(iocArtifacts = iocs)

        // Automated defense escalation per Step 3
        if (enrichedVerdict.severityScore >= 9.5f || enrichedVerdict.shtfRedlined) {
            cryptoVault.rotateKeys(
                reason = "Auto-lockdown: ${enrichedVerdict.primaryVector} (score=%.1f)".format(
                    enrichedVerdict.severityScore
                ),
                compromisedLockdown = true,
                synthesizedPatch = enrichedVerdict.autoPatchTag
                    ?: if (enrichedVerdict.shtfRedlined) SakProvenance.AUTO_UPGRADE_PATCH_TAG else null
            )
        } else if (enrichedVerdict.severityScore >= 7.0f) {
            cryptoVault.markElevatedWatch()
        }

        _liveAnomalyFeed.update { current ->
            (listOf(enrichedVerdict) + current).take(60)
        }

        if (persistToVault) {
            repository.persistVerdict(enrichedVerdict)
        }

        return enrichedVerdict
    }

    fun rotateVaultKeysManually() {
        cryptoVault.rotateKeys(
            reason = "Manual operator key rotation",
            compromisedLockdown = false
        )
    }

    fun restoreNominalAfterLockdown() {
        cryptoVault.restoreNominalSession()
    }

    fun clearLiveFeed() {
        _liveAnomalyFeed.value = emptyList()
    }
}
