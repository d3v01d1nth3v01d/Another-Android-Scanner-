package com.saki.telemetry.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class SakCryptoVaultTest {

    @Test
    fun signAndVerify_succeedsForAuthenticContentAndRejectsTampering() {
        val vault = SakCryptoVault(InMemoryHmacSigner())
        val content = "SIMULATED|FLOW-1|10.0.0.1|443|8.8000"

        val signed = vault.signEvidence(content)

        assertEquals("HmacSHA256", signed.algorithm)
        assertEquals(64, signed.signatureHex.length)
        assertTrue(vault.verifyEvidence(content, signed.signatureHex, signed.keyAlias))

        // Tampered payload fails verification
        assertFalse(vault.verifyEvidence("$content|TAMPERED", signed.signatureHex, signed.keyAlias))

        // Tampered signature fails verification
        val flipped = (if (signed.signatureHex.startsWith("0")) "1" else "0") + signed.signatureHex.drop(1)
        assertFalse(vault.verifyEvidence(content, flipped, signed.keyAlias))

        // Non-hex signature fails cleanly
        assertFalse(vault.verifyEvidence(content, "not-valid-hex!", signed.keyAlias))
    }

    @Test
    fun domainSeparation_rejectsCrossDomainSignatureReplay() {
        val vault = SakCryptoVault(InMemoryHmacSigner())
        val payload = "shared-canonical-bytes".toByteArray(Charsets.UTF_8)

        val verdictSig = vault.signCanonicalBytes(SakCryptoVault.DOMAIN_VERDICT_V1, payload)

        assertTrue(
            vault.verifyCanonicalBytes(
                SakCryptoVault.DOMAIN_VERDICT_V1,
                payload,
                verdictSig.signatureHex,
                verdictSig.keyAlias
            )
        )
        assertFalse(
            vault.verifyCanonicalBytes(
                SakCryptoVault.DOMAIN_REPORT_V1,
                payload,
                verdictSig.signatureHex,
                verdictSig.keyAlias
            )
        )
        assertFalse(
            vault.verifyCanonicalBytes(
                SakCryptoVault.DOMAIN_RAW_V1,
                payload,
                verdictSig.signatureHex,
                verdictSig.keyAlias
            )
        )
    }

    @Test
    fun escalateToSimulatedLockdown_throttlesRapidRotationsViaCooldown() {
        var nowMs = 1_000_000L
        val vault = SakCryptoVault(
            signer = InMemoryHmacSigner(),
            lockdownRotationCooldownMs = 60_000L,
            clockMs = { nowMs }
        )
        val genInitial = vault.state.value.keyGeneration

        // First escalation rotates once and enters SIMULATED_LOCKDOWN
        val firstLockdown = vault.escalateToSimulatedLockdown("First critical alert")
        assertEquals(SessionAuthState.SIMULATED_LOCKDOWN, firstLockdown.authState)
        assertEquals(genInitial + 1, firstLockdown.keyGeneration)

        // Repeated escalations while already in SIMULATED_LOCKDOWN do not burn extra keys
        val repeatWhileLocked = vault.escalateToSimulatedLockdown("Burst alert #2")
        assertEquals(genInitial + 1, repeatWhileLocked.keyGeneration)

        // Restore nominal (rotates key -> genInitial + 2), then immediately escalate within cooldown
        val restored = vault.restoreNominalSession()
        assertEquals(SessionAuthState.NOMINAL, restored.authState)
        assertEquals(genInitial + 2, restored.keyGeneration)

        nowMs += 5_000L // within 60s cooldown
        val throttled = vault.escalateToSimulatedLockdown("Rapid re-escalation")
        assertEquals(SessionAuthState.SIMULATED_LOCKDOWN, throttled.authState)
        assertEquals(genInitial + 2, throttled.keyGeneration)
        assertTrue(throttled.lastRotationReason.contains("cooldown"))

        // After cooldown expires and session restored, escalation rotates normally again
        vault.restoreNominalSession() // genInitial + 3
        nowMs += 65_000L
        val afterCooldown = vault.escalateToSimulatedLockdown("Post-cooldown alert")
        assertEquals(SessionAuthState.SIMULATED_LOCKDOWN, afterCooldown.authState)
        assertEquals(genInitial + 4, afterCooldown.keyGeneration)
    }

    @Test
    fun rotateKeys_createsNewKeyWhileRetainingVerificationForPriorAlias() {
        val vault = SakCryptoVault(InMemoryHmacSigner())
        val initialSnapshot = vault.state.value
        val v1Signed = vault.signEvidence("evidence-under-v1")

        val rotatedSnapshot = vault.rotateKeys(
            reason = "Test rotation",
            simulatedLockdown = true
        )

        assertEquals(initialSnapshot.keyGeneration + 1, rotatedSnapshot.keyGeneration)
        assertNotEquals(initialSnapshot.keyAlias, rotatedSnapshot.keyAlias)
        assertNotEquals(initialSnapshot.keyId, rotatedSnapshot.keyId)
        assertEquals(SessionAuthState.SIMULATED_LOCKDOWN, rotatedSnapshot.authState)

        // Prior signature still verifies under its original key alias
        assertTrue(vault.verifyEvidence("evidence-under-v1", v1Signed.signatureHex, v1Signed.keyAlias))

        // Prior signature does NOT verify under the new rotated key alias
        assertFalse(vault.verifyEvidence("evidence-under-v1", v1Signed.signatureHex, rotatedSnapshot.keyAlias))

        val restored = vault.restoreNominalSession()
        assertEquals(SessionAuthState.NOMINAL, restored.authState)
        assertEquals(rotatedSnapshot.keyGeneration + 1, restored.keyGeneration)
    }

    @Test
    fun portableEcdsaReportSigning_verifiesOfflineWithoutPrivateKey() {
        val vault = SakCryptoVault(InMemoryHmacSigner())
        val body = "SAKI PORTABLE REPORT BODY\nFLOW-1\n"
        val portable = vault.signPortableReport(body)

        assertEquals(PortableEcdsaVerifier.ECDSA_ALGORITHM, portable.algorithm)
        assertTrue(
            PortableEcdsaVerifier.verify(
                payload = body.toByteArray(Charsets.UTF_8),
                signatureBase64 = portable.signatureBase64,
                publicKeySpkiBase64 = portable.publicKeySpkiBase64
            )
        )
        assertFalse(
            PortableEcdsaVerifier.verify(
                payload = "${body}TAMPERED".toByteArray(Charsets.UTF_8),
                signatureBase64 = portable.signatureBase64,
                publicKeySpkiBase64 = portable.publicKeySpkiBase64
            )
        )
    }
}
