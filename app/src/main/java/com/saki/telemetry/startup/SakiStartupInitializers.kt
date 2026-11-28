package com.saki.telemetry.startup

import android.content.Context
import androidx.startup.AppInitializer
import androidx.startup.Initializer
import com.saki.telemetry.AppContainer
import com.saki.telemetry.core.AndroidKeystoreHmacSigner
import com.saki.telemetry.core.SakCryptoVault
import com.saki.telemetry.data.AppPreferencesRepository
import com.saki.telemetry.data.SakiDatabase
import com.saki.telemetry.data.sakiPreferencesDataStore

/**
 * Jetpack App Startup initializer for the dedicated Jetpack Preferences DataStore repository.
 *
 * Keeps user preferences (`saki_app_settings.preferences_pb`) cleanly separated from the
 * Room telemetry database during application launch.
 */
class AppPreferencesInitializer : Initializer<AppPreferencesRepository> {
    override fun create(context: Context): AppPreferencesRepository {
        return AppPreferencesRepository(context.applicationContext.sakiPreferencesDataStore)
    }

    override fun dependencies(): List<Class<out Initializer<*>>> = emptyList()
}

/**
 * Jetpack App Startup initializer for the local Room telemetry database singleton.
 */
class TelemetryDatabaseInitializer : Initializer<SakiDatabase> {
    override fun create(context: Context): SakiDatabase {
        return SakiDatabase.getInstance(context.applicationContext)
    }

    override fun dependencies(): List<Class<out Initializer<*>>> = emptyList()
}

/**
 * Jetpack App Startup initializer for the Android Keystore HMAC-SHA256 evidence signer and vault.
 */
class CryptoVaultInitializer : Initializer<SakCryptoVault> {
    override fun create(context: Context): SakCryptoVault {
        val signer = AndroidKeystoreHmacSigner.createOrFallback(context.applicationContext)
        return SakCryptoVault(signer)
    }

    override fun dependencies(): List<Class<out Initializer<*>>> = emptyList()
}

/**
 * Root Jetpack App Startup initializer that assembles [AppContainer] after its foundational
 * storage, preferences, and cryptographic dependencies have been initialized in a single
 * shared [androidx.startup.InitializationProvider].
 */
class AppContainerInitializer : Initializer<AppContainer> {
    override fun create(context: Context): AppContainer {
        val appContext = context.applicationContext
        val appInitializer = AppInitializer.getInstance(appContext)
        val preferencesRepository = appInitializer.initializeComponent(AppPreferencesInitializer::class.java)
        val database = appInitializer.initializeComponent(TelemetryDatabaseInitializer::class.java)
        val cryptoVault = appInitializer.initializeComponent(CryptoVaultInitializer::class.java)

        return AppContainer(
            appContext = appContext,
            database = database,
            preferencesRepository = preferencesRepository,
            cryptoVault = cryptoVault
        )
    }

    override fun dependencies(): List<Class<out Initializer<*>>> = listOf(
        AppPreferencesInitializer::class.java,
        TelemetryDatabaseInitializer::class.java,
        CryptoVaultInitializer::class.java
    )
}
