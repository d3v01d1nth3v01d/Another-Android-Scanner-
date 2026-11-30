package com.saki.telemetry.startup

import android.content.Context
import androidx.startup.AppInitializer
import androidx.test.core.app.ApplicationProvider
import com.saki.telemetry.SakiApplication
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class AppStartupInitializerTest {

    @Test
    fun appContainerInitializer_declaresExpectedDependencyGraph() {
        val initializer = AppContainerInitializer()
        val dependencies = initializer.dependencies()

        assertEquals(3, dependencies.size)
        assertTrue(dependencies.contains(AppPreferencesInitializer::class.java))
        assertTrue(dependencies.contains(TelemetryDatabaseInitializer::class.java))
        assertTrue(dependencies.contains(CryptoVaultInitializer::class.java))
    }

    @Test
    fun appInitializer_initializesAndCachesSingletonAppContainer() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val appInitializer = AppInitializer.getInstance(context)

        val first = appInitializer.initializeComponent(AppContainerInitializer::class.java)
        val second = appInitializer.initializeComponent(AppContainerInitializer::class.java)

        assertNotNull(first.preferencesRepository)
        assertNotNull(first.database)
        assertNotNull(first.cryptoVault)
        assertNotNull(first.orchestrator)
        assertNotNull(first.workerFactory)
        assertSame(first, second)

        val app = context as SakiApplication
        assertSame(first, app.container)
    }

    @Test
    fun cryptoVaultInitializer_failsClosedWithoutTestFactoryWhenKeystoreUnavailable() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val previous = CryptoVaultInitializer.testVaultFactory
        try {
            CryptoVaultInitializer.testVaultFactory = null
            assertThrows(IllegalStateException::class.java) {
                CryptoVaultInitializer().create(context)
            }
        } finally {
            CryptoVaultInitializer.testVaultFactory = previous
        }
    }
}
