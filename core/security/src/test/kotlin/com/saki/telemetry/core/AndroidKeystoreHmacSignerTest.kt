package com.saki.telemetry.core

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class AndroidKeystoreHmacSignerTest {

    @Test
    fun createOrFallback_providesWorkingHmacSignerWithKeyRotation() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val signer = AndroidKeystoreHmacSigner.createOrFallback(context)

        val initial = signer.currentMetadata()
        val payload = "SIMULATED|SECURITY-TEST|443".toByteArray(Charsets.UTF_8)
        val sigV1 = signer.signHex(payload)

        assertEquals("HmacSHA256", initial.algorithm)
        assertEquals(64, sigV1.length)
        assertTrue(signer.verifyHex(payload, sigV1, initial.keyAlias))
        assertFalse(signer.verifyHex("TAMPERED".toByteArray(Charsets.UTF_8), sigV1, initial.keyAlias))

        val rotated = signer.rotateKey()
        assertEquals(initial.keyGeneration + 1, rotated.keyGeneration)
        assertNotEquals(initial.keyAlias, rotated.keyAlias)
        assertTrue(signer.verifyHex(payload, sigV1, initial.keyAlias))
        assertFalse(signer.verifyHex(payload, sigV1, rotated.keyAlias))
    }
}
