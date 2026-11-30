package com.saki.telemetry.core

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class AndroidKeystoreHmacSignerTest {

    @Test
    fun create_failsClosedWithoutSilentFallbackWhenAndroidKeystoreUnavailable() {
        val context = ApplicationProvider.getApplicationContext<Context>()

        // SAK-003: JVM/Robolectric host has no AndroidKeyStore provider; must refuse downgrade
        val hmacError = assertThrows(IllegalStateException::class.java) {
            AndroidKeystoreHmacSigner.create(context)
        }
        assertTrue(
            hmacError.message.orEmpty().contains("refusing to downgrade", ignoreCase = true)
        )

        val ecdsaError = assertThrows(IllegalStateException::class.java) {
            AndroidKeystoreEcdsaReportSigner.create(context)
        }
        assertTrue(
            ecdsaError.message.orEmpty().contains("refusing to downgrade", ignoreCase = true)
        )
    }

    @Test
    fun inMemoryTestSigner_providesWorkingHmacAndPortableEcdsaWithKeyRotation() {
        val signer = InMemoryHmacSigner()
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

        val ecdsaSigner = InMemoryEcdsaReportSigner()
        val bundle = ecdsaSigner.signPortable(payload)
        assertTrue(
            PortableEcdsaVerifier.verify(
                payload = payload,
                signatureBase64 = bundle.signatureBase64,
                publicKeySpkiBase64 = bundle.publicKeySpkiBase64
            )
        )
    }
}
