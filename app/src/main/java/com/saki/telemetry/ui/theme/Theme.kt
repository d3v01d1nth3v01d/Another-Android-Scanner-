package com.saki.telemetry.ui.theme

import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.unit.dp

private val SakiDarkColorScheme = darkColorScheme(
    primary = RoyalPurplePrimary,
    onPrimary = ObsidianVoid,
    primaryContainer = RoyalPurpleContainer,
    onPrimaryContainer = RoyalPurpleOnContainer,
    secondary = TelemetryCyan,
    onSecondary = ObsidianVoid,
    secondaryContainer = TelemetryCyanContainer,
    onSecondaryContainer = InkPrimary,
    tertiary = SeverityBaselineEmerald,
    onTertiary = ObsidianVoid,
    background = ObsidianVoid,
    onBackground = InkPrimary,
    surface = ObsidianSurface,
    onSurface = InkPrimary,
    surfaceVariant = ObsidianSurfaceElevated,
    onSurfaceVariant = InkSecondary,
    surfaceContainerLowest = ObsidianVoid,
    surfaceContainerLow = ObsidianSurface,
    surfaceContainer = ObsidianSurfaceElevated,
    surfaceContainerHigh = ObsidianSurfaceHighest,
    outline = ObsidianOutline,
    outlineVariant = ObsidianOutlineSubtle,
    error = SeverityCriticalCrimson,
    onError = InkPrimary,
    errorContainer = SeverityCriticalContainer,
    onErrorContainer = InkPrimary
)

private val SakiShapes = Shapes(
    extraSmall = RoundedCornerShape(6.dp),
    small = RoundedCornerShape(10.dp),
    medium = RoundedCornerShape(14.dp),
    large = RoundedCornerShape(18.dp),
    extraLarge = RoundedCornerShape(24.dp)
)

@Composable
fun SakiTelemetryTheme(
    content: @Composable () -> Unit
) {
    CompositionLocalProvider(
        LocalSakiColors provides SakiExtendedColors()
    ) {
        MaterialTheme(
            colorScheme = SakiDarkColorScheme,
            typography = SakiTypography,
            shapes = SakiShapes,
            content = content
        )
    }
}
