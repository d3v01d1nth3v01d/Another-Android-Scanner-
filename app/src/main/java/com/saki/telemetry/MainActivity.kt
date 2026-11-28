package com.saki.telemetry

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.lifecycle.viewmodel.compose.viewModel
import com.saki.telemetry.ui.SakiAppShell
import com.saki.telemetry.ui.SakiViewModel
import com.saki.telemetry.ui.theme.SakiTelemetryTheme

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge(
            statusBarStyle = SystemBarStyle.dark(android.graphics.Color.TRANSPARENT),
            navigationBarStyle = SystemBarStyle.dark(android.graphics.Color.TRANSPARENT)
        )

        val appContainer = (application as SakiApplication).container

        setContent {
            SakiTelemetryTheme {
                val viewModel: SakiViewModel = viewModel(
                    factory = SakiViewModel.Factory(appContainer)
                )
                SakiAppShell(viewModel = viewModel)
            }
        }
    }
}
