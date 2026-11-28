package com.saki.telemetry.data

import android.content.Context
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import com.saki.telemetry.core.EvidenceBoundsPolicy
import com.saki.telemetry.core.InMemoryHmacSigner
import com.saki.telemetry.core.SakCryptoVault
import com.saki.telemetry.engine.FlowTelemetryPayload
import com.saki.telemetry.engine.HeuristicFlowDetector
import com.saki.telemetry.engine.IocArtifact
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class TelemetryPersistenceTest {

    private lateinit var database: SakiDatabase
    private lateinit var dao: TelemetryDao
    private lateinit var vault: SakCryptoVault
    private lateinit var detector: HeuristicFlowDetector

    @Before
    fun setUp() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        database = Room.inMemoryDatabaseBuilder(context, SakiDatabase::class.java)
            .allowMainThreadQueries()
            .build()
        dao = database.telemetryDao()
        vault = SakCryptoVault(InMemoryHmacSigner())
        detector = HeuristicFlowDetector(vault)
    }

    @After
    fun tearDown() {
        database.close()
    }

    @Test
    fun parameterizedRoomInsert_preservesSqlInjectionEvidenceVerbatim() = runBlocking {
        val policy = EvidenceBoundsPolicy()
        val repo = TelemetryRepository(dao, policy)
        val rawFlowId = "SQLI'; DROP TABLE telemetry_verdicts; --"
        val verdict = detector.evaluateFlowSync(
            FlowTelemetryPayload(
                flowId = rawFlowId,
                sourceIp = "10.0.0.1",
                destinationIp = "10.0.0.2",
                destinationPort = 4444,
                payloadBytes = "UNION ALL SELECT * FROM sqlite_master --".toByteArray(),
                timestampEpochMs = 1_760_000_000_000L
            )
        ).copy(
            iocArtifacts = listOf(
                IocArtifact("RAW_SQL", "'; DROP TABLE audit; --", "HIGH")
            )
        )

        repo.persistVerdict(verdict, nowEpochMs = 1_760_000_000_000L)

        val persisted = repo.persistedVerdicts.first()
        assertEquals(1, persisted.size)
        assertEquals(rawFlowId, persisted.first().flowId)
        assertEquals("'; DROP TABLE audit; --", persisted.first().iocArtifacts.first().indicator)
        assertTrue(
            vault.verifyEvidence(
                persisted.first().canonicalSigningMaterial(),
                persisted.first().evidenceSignature,
                persisted.first().signingKeyAlias
            )
        )
    }

    @Test
    fun retentionPolicy_prunesExcessAndExpiredVerdictRows() = runBlocking {
        val policy = EvidenceBoundsPolicy(
            maxRetainedVerdicts = 5,
            retentionMaxAgeMs = 10_000L
        )
        val repo = TelemetryRepository(dao, policy)

        // Insert 8 verdicts spaced 1 second apart (timestamps 1000..8000)
        for (i in 1..8) {
            val verdict = detector.evaluateFlowSync(
                FlowTelemetryPayload(
                    flowId = "RET-$i",
                    sourceIp = "10.0.0.1",
                    destinationIp = "10.0.0.2",
                    destinationPort = 443,
                    payloadBytes = "GET / HTTP/1.1".toByteArray(),
                    timestampEpochMs = i * 1_000L
                )
            )
            repo.persistVerdict(verdict, nowEpochMs = 9_000L)
        }

        // Max row cap (5) keeps newest 5 (RET-8 down to RET-4)
        assertEquals(5, dao.countVerdicts())
        val keptIds = repo.persistedVerdicts.first().map { it.flowId }
        assertEquals(listOf("RET-8", "RET-7", "RET-6", "RET-5", "RET-4"), keptIds)

        // Advance time to 16_500L -> cutoff = 6_500L -> RET-4, RET-5, RET-6 expire
        val prunedExpired = repo.enforceRetention(nowEpochMs = 16_500L)
        assertEquals(3, prunedExpired)
        assertEquals(listOf("RET-8", "RET-7"), repo.persistedVerdicts.first().map { it.flowId })
    }

    @Test
    fun governanceControls_seedOnceAndPersistToggle() = runBlocking {
        val repo = TelemetryRepository(dao, EvidenceBoundsPolicy())
        repo.ensureDefaultGovernanceControls()
        repo.ensureDefaultGovernanceControls()

        val initial = repo.governanceControls.first()
        assertEquals(5, initial.size)

        val psec04 = initial.first { it.controlId == "PSEC-04" }
        repo.toggleGovernanceControl("PSEC-04", !psec04.isVerified)

        val updated = repo.governanceControls.first().first { it.controlId == "PSEC-04" }
        assertEquals(!psec04.isVerified, updated.isVerified)
    }
}
