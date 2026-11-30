package com.saki.telemetry.ui

import androidx.activity.compose.ReportDrawn
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.BrandingWatermark
import androidx.compose.material.icons.outlined.Assessment
import androidx.compose.material.icons.outlined.Description
import androidx.compose.material.icons.outlined.GppGood
import androidx.compose.material.icons.outlined.Radar
import androidx.compose.material.icons.rounded.Assessment
import androidx.compose.material.icons.rounded.Description
import androidx.compose.material.icons.rounded.GppGood
import androidx.compose.material.icons.rounded.Key
import androidx.compose.material.icons.rounded.Radar
import androidx.compose.material.icons.rounded.Share
import androidx.compose.material.icons.rounded.Tune
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationRail
import androidx.compose.material3.NavigationRailItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.material3.minimumInteractiveComponentSize
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.ExperimentalComposeUiApi
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.testTagsAsResourceId
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.navigation.NavDestination.Companion.hasRoute
import androidx.navigation.NavGraph.Companion.findStartDestination
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.currentBackStackEntryAsState
import androidx.navigation.compose.rememberNavController
import com.saki.telemetry.R
import com.saki.telemetry.core.SakProvenance
import com.saki.telemetry.reporting.SakSecurityWatermarkOverlay
import com.saki.telemetry.ui.components.SettingsSheetContent
import com.saki.telemetry.ui.components.VerdictForensicSheetContent
import com.saki.telemetry.ui.screens.AuditScreen
import com.saki.telemetry.ui.screens.ComplianceScreen
import com.saki.telemetry.ui.screens.IncidentJournalScreen
import com.saki.telemetry.ui.screens.NetworkScreen
import com.saki.telemetry.ui.theme.LocalSakiColors
import kotlinx.serialization.Serializable

@Serializable
sealed interface SakiRoute {
    @Serializable
    data object Network : SakiRoute

    @Serializable
    data object Audit : SakiRoute

    @Serializable
    data object Governance : SakiRoute

    @Serializable
    data object Journal : SakiRoute
}

private data class NavTabItem(
    val route: SakiRoute,
    val labelRes: Int,
    val selectedIcon: ImageVector,
    val unselectedIcon: ImageVector,
    val testTag: String
)

private val SAKI_NAV_TABS = listOf(
    NavTabItem(
        route = SakiRoute.Network,
        labelRes = R.string.nav_network,
        selectedIcon = Icons.Rounded.Radar,
        unselectedIcon = Icons.Outlined.Radar,
        testTag = "nav_tab_network"
    ),
    NavTabItem(
        route = SakiRoute.Audit,
        labelRes = R.string.nav_audit,
        selectedIcon = Icons.Rounded.Assessment,
        unselectedIcon = Icons.Outlined.Assessment,
        testTag = "nav_tab_audit"
    ),
    NavTabItem(
        route = SakiRoute.Governance,
        labelRes = R.string.nav_governance,
        selectedIcon = Icons.Rounded.GppGood,
        unselectedIcon = Icons.Outlined.GppGood,
        testTag = "nav_tab_governance"
    ),
    NavTabItem(
        route = SakiRoute.Journal,
        labelRes = R.string.nav_journal,
        selectedIcon = Icons.Rounded.Description,
        unselectedIcon = Icons.Outlined.Description,
        testTag = "nav_tab_journal"
    )
)

@OptIn(ExperimentalMaterial3Api::class, ExperimentalComposeUiApi::class)
@Composable
fun SakiAppShell(
    viewModel: SakiViewModel,
    modifier: Modifier = Modifier
) {
    val context = LocalContext.current
    val navController = rememberNavController()
    val backStackEntry by navController.currentBackStackEntryAsState()
    val currentDestination = backStackEntry?.destination

    val liveFeed by viewModel.liveAnomalyFeed.collectAsStateWithLifecycle()
    val vaultState by viewModel.vaultState.collectAsStateWithLifecycle()
    val persistenceStats by viewModel.persistenceStats.collectAsStateWithLifecycle()
    val auditProgress by viewModel.auditProgress.collectAsStateWithLifecycle()
    val simulationRuns by viewModel.simulationRuns.collectAsStateWithLifecycle()
    val governanceControls by viewModel.governanceControls.collectAsStateWithLifecycle()
    val journalVerdicts by viewModel.filteredJournalVerdicts.collectAsStateWithLifecycle()
    val journalFilter by viewModel.journalFilter.collectAsStateWithLifecycle()
    val appSettings by viewModel.appSettings.collectAsStateWithLifecycle()
    val watermarkEnabled by viewModel.watermarkEnabled.collectAsStateWithLifecycle()
    val liveStageState by viewModel.liveStageState.collectAsStateWithLifecycle()
    val selectedVerdict by viewModel.selectedVerdict.collectAsStateWithLifecycle()
    var showSettingsSheet by rememberSaveable { mutableStateOf(false) }

    val primaryGlow = MaterialTheme.colorScheme.primary
    val secondaryGlow = MaterialTheme.colorScheme.secondary
    val baseBg = MaterialTheme.colorScheme.background

    val navigateToTab: (SakiRoute) -> Unit = { route ->
        navController.navigate(route) {
            popUpTo(navController.graph.findStartDestination().id) {
                saveState = true
            }
            launchSingleTop = true
            restoreState = true
        }
    }

    ReportDrawn()

    BoxWithConstraints(
        modifier = modifier
            .fillMaxSize()
            .semantics { testTagsAsResourceId = true }
            .drawBehind {
                drawRect(color = baseBg)
                drawRect(
                    brush = Brush.radialGradient(
                        colors = listOf(primaryGlow.copy(alpha = 0.14f), Color.Transparent),
                        center = Offset(size.width * 0.15f, size.height * 0.08f),
                        radius = size.maxDimension * 0.6f
                    )
                )
                drawRect(
                    brush = Brush.radialGradient(
                        colors = listOf(secondaryGlow.copy(alpha = 0.08f), Color.Transparent),
                        center = Offset(size.width * 0.9f, size.height * 0.85f),
                        radius = size.maxDimension * 0.55f
                    )
                )
            }
    ) {
        val useNavRail = maxWidth >= 720.dp

        Scaffold(
            containerColor = Color.Transparent,
            contentWindowInsets = WindowInsets.safeDrawing,
            topBar = {
                TopAppBar(
                    colors = TopAppBarDefaults.topAppBarColors(
                        containerColor = MaterialTheme.colorScheme.surface.copy(alpha = 0.92f)
                    ),
                    title = {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Column {
                                Row(verticalAlignment = Alignment.CenterVertically) {
                                    Text(
                                        text = stringResource(R.string.app_name),
                                        style = MaterialTheme.typography.titleMedium,
                                        color = MaterialTheme.colorScheme.onSurface
                                    )
                                    Spacer(modifier = Modifier.width(8.dp))
                                    Surface(
                                        shape = RoundedCornerShape(6.dp),
                                        color = MaterialTheme.colorScheme.primaryContainer,
                                        border = BorderStroke(
                                            1.dp,
                                            MaterialTheme.colorScheme.primary.copy(alpha = 0.45f)
                                        )
                                    ) {
                                        Text(
                                            text = stringResource(R.string.app_release_badge),
                                            style = MaterialTheme.typography.labelSmall,
                                            color = MaterialTheme.colorScheme.onPrimaryContainer,
                                            modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp)
                                        )
                                    }
                                }
                                Row(verticalAlignment = Alignment.CenterVertically) {
                                    Icon(
                                        imageVector = Icons.Rounded.Key,
                                        contentDescription = stringResource(R.string.cd_signing_active),
                                        tint = LocalSakiColors.current.baseline,
                                        modifier = Modifier.size(12.dp)
                                    )
                                    Spacer(modifier = Modifier.width(4.dp))
                                    val stageSubtitle = if (liveStageState.activeStage == com.saki.telemetry.capture.TelemetryStage.STAGE_0_SIMULATION) {
                                        "${SakProvenance.TELEMETRY_MODE} • ${vaultState.algorithm} (${vaultState.keyAlias})"
                                    } else {
                                        "${liveStageState.activeStage.label} • ${vaultState.algorithm} (${vaultState.keyAlias})"
                                    }
                                    Text(
                                        text = stageSubtitle,
                                        style = MaterialTheme.typography.labelSmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant
                                    )
                                }
                            }
                        }
                    },
                    actions = {
                        IconButton(
                            onClick = viewModel::toggleWatermark,
                            modifier = Modifier
                                .minimumInteractiveComponentSize()
                                .testTag("watermark_toggle_button")
                        ) {
                            Icon(
                                imageVector = Icons.AutoMirrored.Rounded.BrandingWatermark,
                                contentDescription = stringResource(R.string.cd_watermark_toggle),
                                tint = if (watermarkEnabled) {
                                    MaterialTheme.colorScheme.primary
                                } else {
                                    MaterialTheme.colorScheme.onSurfaceVariant
                                }
                            )
                        }
                        IconButton(
                            onClick = { viewModel.exportWatermarkedReport(context) },
                            modifier = Modifier
                                .minimumInteractiveComponentSize()
                                .testTag("top_export_report_button")
                        ) {
                            Icon(
                                imageVector = Icons.Rounded.Share,
                                contentDescription = stringResource(R.string.cd_export_report),
                                tint = MaterialTheme.colorScheme.secondary
                            )
                        }
                        IconButton(
                            onClick = { showSettingsSheet = true },
                            modifier = Modifier
                                .minimumInteractiveComponentSize()
                                .testTag("top_settings_button")
                        ) {
                            Icon(
                                imageVector = Icons.Rounded.Tune,
                                contentDescription = stringResource(R.string.cd_open_settings),
                                tint = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }
                )
            },
            bottomBar = {
                if (!useNavRail) {
                    NavigationBar(
                        containerColor = MaterialTheme.colorScheme.surface.copy(alpha = 0.96f)
                    ) {
                        SAKI_NAV_TABS.forEach { tab ->
                            val selected = currentDestination?.hasRoute(tab.route::class) == true
                            NavigationBarItem(
                                selected = selected,
                                onClick = { navigateToTab(tab.route) },
                                modifier = Modifier.testTag(tab.testTag),
                                icon = {
                                    Icon(
                                        imageVector = if (selected) tab.selectedIcon else tab.unselectedIcon,
                                        contentDescription = stringResource(tab.labelRes)
                                    )
                                },
                                label = {
                                    Text(
                                        text = stringResource(tab.labelRes),
                                        style = MaterialTheme.typography.labelSmall
                                    )
                                }
                            )
                        }
                    }
                }
            }
        ) { innerPadding ->
            Box(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(innerPadding)
            ) {
                Row(modifier = Modifier.fillMaxSize()) {
                    if (useNavRail) {
                        NavigationRail(
                            modifier = Modifier.fillMaxHeight(),
                            containerColor = MaterialTheme.colorScheme.surface.copy(alpha = 0.92f)
                        ) {
                            SAKI_NAV_TABS.forEach { tab ->
                                val selected = currentDestination?.hasRoute(tab.route::class) == true
                                NavigationRailItem(
                                    selected = selected,
                                    onClick = { navigateToTab(tab.route) },
                                    modifier = Modifier.testTag(tab.testTag),
                                    icon = {
                                        Icon(
                                            imageVector = if (selected) tab.selectedIcon else tab.unselectedIcon,
                                            contentDescription = stringResource(tab.labelRes)
                                        )
                                    },
                                    label = {
                                        Text(
                                            text = stringResource(tab.labelRes),
                                            style = MaterialTheme.typography.labelSmall
                                        )
                                    }
                                )
                            }
                        }
                    }

                    Box(
                        modifier = Modifier
                            .weight(1f)
                            .fillMaxHeight(),
                        contentAlignment = Alignment.TopCenter
                    ) {
                        NavHost(
                            navController = navController,
                            startDestination = SakiRoute.Network,
                            modifier = Modifier
                                .fillMaxSize()
                                .widthIn(max = 880.dp)
                        ) {
                            composable<SakiRoute.Network> {
                                NetworkScreen(
                                    vault = vaultState,
                                    liveFeed = liveFeed,
                                    onInjectPreset = viewModel::injectPresetProbe,
                                    onInjectCustomFlow = viewModel::injectCustomFlow,
                                    onRotateKeys = viewModel::rotateVaultKeys,
                                    onRestoreNominal = viewModel::restoreNominalSession,
                                    onClearFeed = viewModel::clearLiveFeed,
                                    onSelectVerdict = viewModel::selectVerdict
                                )
                            }
                            composable<SakiRoute.Audit> {
                                AuditScreen(
                                    progress = auditProgress,
                                    history = simulationRuns,
                                    onSelectWorkload = viewModel::selectAuditWorkload,
                                    onStartAudit = viewModel::runSelfAudit,
                                    onAbortAudit = viewModel::abortSelfAudit
                                )
                            }
                            composable<SakiRoute.Governance> {
                                ComplianceScreen(
                                    vault = vaultState,
                                    controls = governanceControls,
                                    cadenceItems = viewModel.governanceCadence,
                                    onToggleControl = viewModel::toggleGovernanceControl
                                )
                            }
                            composable<SakiRoute.Journal> {
                                IncidentJournalScreen(
                                    verdicts = journalVerdicts,
                                    activeFilter = journalFilter,
                                    persistenceStats = persistenceStats,
                                    onSelectFilter = viewModel::setJournalFilter,
                                    onSelectVerdict = viewModel::selectVerdict,
                                    onExportReport = { viewModel.exportWatermarkedReport(context) },
                                    onClearJournal = viewModel::clearPersistedJournal
                                )
                            }
                        }
                    }
                }

                SakSecurityWatermarkOverlay(enabled = watermarkEnabled)
            }
        }

        if (selectedVerdict != null) {
            val verdict = selectedVerdict!!
            val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
            ModalBottomSheet(
                onDismissRequest = { viewModel.selectVerdict(null) },
                sheetState = sheetState,
                containerColor = MaterialTheme.colorScheme.surfaceContainer
            ) {
                VerdictForensicSheetContent(
                    verdict = verdict,
                    signatureVerified = viewModel.verifyVerdictSignature(verdict),
                    onDismiss = { viewModel.selectVerdict(null) }
                )
            }
        }

        if (showSettingsSheet) {
            val settingsSheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
            ModalBottomSheet(
                onDismissRequest = { showSettingsSheet = false },
                sheetState = settingsSheetState,
                containerColor = MaterialTheme.colorScheme.surfaceContainer
            ) {
                SettingsSheetContent(
                    settings = appSettings,
                    stageState = liveStageState,
                    coordinator = viewModel.liveStageCoordinator,
                    onToggleWatermark = viewModel::toggleWatermark,
                    onSetPersistProbes = viewModel::setPersistSimulatedProbes,
                    onSetAutoRetention = viewModel::setAutoEnforceRetention,
                    onSelectWorkload = viewModel::selectAuditWorkload,
                    onSelectRetentionCap = viewModel::setMaxRetainedVerdicts,
                    onResetDefaults = viewModel::resetAppSettings,
                    onDismiss = { showSettingsSheet = false }
                )
            }
        }
    }
}
