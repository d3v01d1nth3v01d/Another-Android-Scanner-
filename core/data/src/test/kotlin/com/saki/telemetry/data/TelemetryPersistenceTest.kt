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
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class TelemetryPersistenceTest {

    private lateinit var database: SakiDatabase
    private lateinit var verdictDao: VerdictDao
    private lateinit var simulationRunDao: SimulationRunDao
    private lateinit var governanceControlDao: GovernanceControlDao
    private lateinit var vault: SakCryptoVault
    private lateinit var detector: HeuristicFlowDetector

    @Before
    fun setUp() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        database = Room.inMemoryDatabaseBuilder(context, SakiDatabase::class.java)
            .allowMainThreadQueries()
            .build()
        verdictDao = database.verdictDao()
        simulationRunDao = database.simulationRunDao()
        governanceControlDao = database.governanceControlDao()
        vault = SakCryptoVault(InMemoryHmacSigner())
        detector = HeuristicFlowDetector()
    }

    @After
    fun tearDown() {
        database.close()
    }

    @Test
    fun parameterizedRoomInsert_preservesSqlInjectionEvidenceVerbatim() = runBlocking {
        val policy = EvidenceBoundsPolicy()
        val repo = TelemetryRepository(database, policy)
        val rawFlowId = "SQLI'; DROP TABLE telemetry_verdicts; --"
        val rawVerdict = detector.evaluateFlowSync(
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
        val verdict = vault.signVerdict(policy.boundVerdictForStorage(rawVerdict))

        repo.persistVerdict(verdict, nowEpochMs = 1_760_000_000_000L)

        val persisted = repo.persistedVerdicts.first()
        assertEquals(1, persisted.size)
        val loaded = persisted.first()
        assertEquals(rawFlowId, loaded.flowId)
        assertEquals("'; DROP TABLE audit; --", loaded.iocArtifacts.first().indicator)
        assertTrue(vault.verifyVerdict(loaded))
        // SAK-001: mutating stored IOCs or explanation after persistence must invalidate HMAC
        org.junit.Assert.assertFalse(vault.verifyVerdict(loaded.copy(iocArtifacts = emptyList())))
        org.junit.Assert.assertFalse(vault.verifyVerdict(loaded.copy(explanation = "TAMPERED")))
    }

    @Test
    fun retentionPolicy_prunesExcessAndExpiredVerdictRows() = runBlocking {
        val policy = EvidenceBoundsPolicy(
            maxRetainedVerdicts = 5,
            retentionMaxAgeMs = 10_000L
        )
        val repo = TelemetryRepository(database, policy)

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
        assertEquals(5, verdictDao.countVerdicts())
        val keptIds = repo.persistedVerdicts.first().map { it.flowId }
        assertEquals(listOf("RET-8", "RET-7", "RET-6", "RET-5", "RET-4"), keptIds)

        // Advance time to 16_500L -> cutoff = 6_500L -> RET-4, RET-5, RET-6 expire
        val prunedExpired = repo.enforceRetention(nowEpochMs = 16_500L)
        assertEquals(3, prunedExpired)
        assertEquals(listOf("RET-8", "RET-7"), repo.persistedVerdicts.first().map { it.flowId })
    }

    @Test
    fun governanceControls_seedOnceAndPersistToggle() = runBlocking {
        val repo = TelemetryRepository(database, EvidenceBoundsPolicy())
        repo.ensureDefaultGovernanceControls()
        repo.ensureDefaultGovernanceControls()

        val initial = repo.governanceControls.first()
        assertEquals(5, initial.size)

        val psec04 = initial.first { it.controlId == "PSEC-04" }
        repo.toggleGovernanceControl("PSEC-04", !psec04.isVerified)

        val updated = repo.governanceControls.first().first { it.controlId == "PSEC-04" }
        assertEquals(!psec04.isVerified, updated.isVerified)
    }

    @Test
    fun baseTelemetryDao_standardizesCrudOperationsWithTypeSafety() = runBlocking {
        val baseVerdictDao: BaseTelemetryDao<VerdictEntity> = verdictDao
        val entity = VerdictEntity(
            flowId = "BASE-DAO-1",
            sourceIp = "10.1.0.1",
            destinationIp = "10.1.0.2",
            destinationPort = 443,
            protocol = "TCP",
            severityScore = 1.2f,
            shannonEntropy = 3.1f,
            threatTierName = "BASELINE",
            primaryVector = "Normal HTTPS",
            explanation = "Baseline flow",
            hikariRestrictedPortMatch = false,
            sensorFaultDetected = false,
            isSimulated = true,
            validationWarningsJson = "[]",
            iocJson = "[]",
            evidenceSignature = "sig-1",
            signingKeyAlias = "alias-1",
            detectorEngineId = "test-engine",
            evaluatedAtEpochMs = 10_000L
        )

        val insertedId = baseVerdictDao.insert(entity)
        val loaded = verdictDao.findById(insertedId)
        assertNotNull(loaded)
        assertEquals("BASE-DAO-1", loaded!!.flowId)

        val updatedCount = baseVerdictDao.update(loaded.copy(explanation = "Updated via BaseTelemetryDao"))
        assertEquals(1, updatedCount)
        assertEquals("Updated via BaseTelemetryDao", verdictDao.findById(insertedId)?.explanation)

        val deletedCount = baseVerdictDao.delete(loaded)
        assertEquals(1, deletedCount)
        assertNull(verdictDao.findById(insertedId))

        // Verify BaseTelemetryDao on SimulationRunDao and GovernanceControlDao as well
        val baseRunDao: BaseTelemetryDao<SimulationRunEntity> = simulationRunDao
        val runId = baseRunDao.upsert(
            SimulationRunEntity(
                runId = "RUN-BASE-1",
                totalFlows = 1000,
                baselineCount = 330,
                baselinePassed = 330,
                elevatedCount = 330,
                elevatedPassed = 330,
                criticalCount = 330,
                criticalPassed = 330,
                faultCount = 10,
                faultPassed = 10,
                allAssertionsPassed = true,
                flowsPerSecond = 50_000L,
                durationMs = 20L,
                completedAtEpochMs = 20_000L
            )
        )
        assertEquals("RUN-BASE-1", simulationRunDao.findById(runId)?.runId)

        val baseControlDao: BaseTelemetryDao<GovernanceControlEntity> = governanceControlDao
        val control = GovernanceControlEntity(
            controlId = "TEST-01",
            domain = "Storage",
            frameworkRequirement = "Type-safe DAO",
            frameworkRef = "SAKI-TEST",
            sakiImplementation = "BaseTelemetryDao",
            verificationArtifact = "TelemetryPersistenceTest",
            isVerified = true,
            lastReviewedEpochMs = 30_000L
        )
        baseControlDao.upsert(control)
        assertEquals("Storage", governanceControlDao.findByControlId("TEST-01")?.domain)
        assertEquals(1, baseControlDao.deleteAll(listOf(control)))
        assertNull(governanceControlDao.findByControlId("TEST-01"))
    }
}
