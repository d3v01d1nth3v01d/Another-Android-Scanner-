package com.saki.telemetry

import android.content.Context
import com.saki.telemetry.core.InMemoryEcdsaReportSigner
import com.saki.telemetry.core.InMemoryHmacSigner
import com.saki.telemetry.core.SakCryptoVault
import com.saki.telemetry.startup.CryptoVaultInitializer

/**
 * Robolectric-only [SakiApplication] subclass (compiled exclusively into unit tests, never APKs).
 *
 * Injects explicit JVM in-memory signers before `InitializationProvider.onCreate()` executes so
 * Robolectric tests run deterministically without AndroidKeyStore while production remains 100%
 * fail-closed with zero silent fallback (SAK-003).
 */
class TestSakiApplication : SakiApplication() {
    override fun attachBaseContext(base: Context) {
        CryptoVaultInitializer.testVaultFactory = {
            SakCryptoVault(
                signer = InMemoryHmacSigner(),
                portableReportSigner = InMemoryEcdsaReportSigner()
            )
        }
        super.attachBaseContext(base)
    }
}
