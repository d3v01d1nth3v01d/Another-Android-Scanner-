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
}
