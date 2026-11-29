package com.saki.telemetry.core

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class SakProvenanceAndSignerTest {

    @Test
    fun sha256Hex_matchesKnownNistTestVectors() {
        // NIST FIPS 180-4 test vectors
        assertEquals(
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            SakProvenance.sha256Hex("")
        )
        assertEquals(
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            SakProvenance.sha256Hex("abc")
        )
    }

    @Test
    fun hexEncodingAndDecoding_roundTripsAndRejectsMalformedInput() {
        val sample = byteArrayOf(0x00, 0x0F, 0x7A, 0x80.toByte(), 0xFF.toByte())
        val encoded = SakProvenance.bytesToHex(sample)
        assertEquals("000f7a80ff", encoded)
        assertArrayEquals(sample, SakProvenance.hexToBytesOrNull(encoded))
        assertArrayEquals(sample, SakProvenance.hexToBytesOrNull(encoded.uppercase()))

        assertNull(SakProvenance.hexToBytesOrNull(""))
        assertNull(SakProvenance.hexToBytesOrNull("abc"))
        assertNull(SakProvenance.hexToBytesOrNull("zzzz"))
        assertNull(SakProvenance.hexToBytesOrNull("0g"))
    }

    @Test
    fun inMemoryHmacSigner_rotatesAndRejectsUnknownAliasOrTampering() {
        val signer: EvidenceSigner = InMemoryHmacSigner()
        val payload = "SAKI|CANONICAL|PAYLOAD".toByteArray(Charsets.UTF_8)

        val v1Meta = signer.currentMetadata()
        val v1Sig = signer.signHex(payload)
        assertEquals(64, v1Sig.length)
        assertTrue(signer.verifyHex(payload, v1Sig, v1Meta.keyAlias))

        // Unknown alias & malformed signatures must fail closed
        assertFalse(signer.verifyHex(payload, v1Sig, "nonexistent_alias"))
        assertFalse(signer.verifyHex(payload, "deadbeef", v1Meta.keyAlias))
        assertFalse(signer.verifyHex(payload, "", v1Meta.keyAlias))

        val v2Meta = signer.rotateKey()
        assertEquals(v1Meta.keyGeneration + 1, v2Meta.keyGeneration)
        assertNotEquals(v1Meta.keyAlias, v2Meta.keyAlias)
        assertNotEquals(v1Meta.keyId, v2Meta.keyId)

        val v2Sig = signer.signHex(payload)
        assertNotEquals(v1Sig, v2Sig)
        assertTrue(signer.verifyHex(payload, v1Sig, v1Meta.keyAlias))
        assertTrue(signer.verifyHex(payload, v2Sig, v2Meta.keyAlias))
        assertFalse(signer.verifyHex(payload, v1Sig, v2Meta.keyAlias))
    }

    @Test
    fun androidKeystoreHmacSigner_createOrFallbackProvidesWorkingSignerInJvmHost() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val signer = AndroidKeystoreHmacSigner.createOrFallback(context)
        val payload = "FALLBACK_SIGNING_VECTOR".toByteArray(Charsets.UTF_8)

        val meta = signer.currentMetadata()
        val sig = signer.signHex(payload)

        assertEquals(InMemoryHmacSigner.HMAC_ALGORITHM, meta.algorithm)
        assertTrue(meta.storageBackend.isNotBlank())
        assertTrue(signer.verifyHex(payload, sig, meta.keyAlias))
        assertFalse(signer.verifyHex("TAMPERED".toByteArray(Charsets.UTF_8), sig, meta.keyAlias))
    }
}
