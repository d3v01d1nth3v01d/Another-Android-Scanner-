package com.saki.telemetry.ui.theme

import androidx.compose.runtime.Immutable
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color

// Cyber-Obsidian Tactical Console Palette
val ObsidianVoid = Color(0xFF0B0D12)
val ObsidianSurface = Color(0xFF12151E)
val ObsidianSurfaceElevated = Color(0xFF191D2A)
val ObsidianSurfaceHighest = Color(0xFF222738)
val ObsidianOutline = Color(0xFF2B3146)
val ObsidianOutlineSubtle = Color(0xFF1E2333)

// Royal Purple Signature Accents
val RoyalPurplePrimary = Color(0xFF9F7AEA)
val RoyalPurpleDeep = Color(0xFF6D28D9)
val RoyalPurpleContainer = Color(0xFF241744)
val RoyalPurpleOnContainer = Color(0xFFE9D8FD)

// Cyan / Ice Telemetry Accent
val TelemetryCyan = Color(0xFF38BDF8)
val TelemetryCyanContainer = Color(0xFF0F293A)

// NIST CSF 2.0 Severity Spectrum
val SeverityBaselineEmerald = Color(0xFF10B981)
val SeverityBaselineContainer = Color(0xFF0C2A21)
val SeverityElevatedAmber = Color(0xFFF59E0B)
val SeverityElevatedContainer = Color(0xFF30220A)
val SeverityCriticalCrimson = Color(0xFFEF4444)
val SeverityCriticalContainer = Color(0xFF361215)
val SeverityShtfMagenta = Color(0xFFF43F5E)
val SeverityShtfContainer = Color(0xFF420E1D)

// Crisp High-Contrast Ink
val InkPrimary = Color(0xFFF1F5F9)
val InkSecondary = Color(0xFF94A3B8)
val InkMuted = Color(0xFF64748B)

@Immutable
data class SakiExtendedColors(
    val baseline: Color = SeverityBaselineEmerald,
    val baselineContainer: Color = SeverityBaselineContainer,
    val elevated: Color = SeverityElevatedAmber,
    val elevatedContainer: Color = SeverityElevatedContainer,
    val critical: Color = SeverityCriticalCrimson,
    val criticalContainer: Color = SeverityCriticalContainer,
    val shtf: Color = SeverityShtfMagenta,
    val shtfContainer: Color = SeverityShtfContainer,
    val telemetryCyan: Color = TelemetryCyan,
    val telemetryCyanContainer: Color = TelemetryCyanContainer,
    val hairlineBorder: Color = ObsidianOutline
)

val LocalSakiColors = staticCompositionLocalOf { SakiExtendedColors() }
