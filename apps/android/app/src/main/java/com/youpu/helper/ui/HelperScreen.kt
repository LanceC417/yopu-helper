package com.youpu.helper.ui

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.youpu.helper.R
import com.youpu.helper.hap.HapInfo
import com.youpu.helper.hap.HapStore
import com.youpu.helper.hdc.DeviceInfo
import com.youpu.helper.hdc.HdcClient
import com.youpu.helper.service.AUTH_MODE_SERVICE_ACCOUNT
import com.youpu.helper.service.AuthService
import com.youpu.helper.service.EventLog
import com.youpu.helper.service.SigningService
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File
import java.time.LocalTime
import java.util.Locale

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun HelperScreen(
    strings: AppStrings,
    hdc: HdcClient,
    auth: AuthService,
    signing: SigningService,
    onOpenSettings: () -> Unit,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val signingReady = signing.hasCredentials()
    val importedReady = signing.isImportedReady()
    val authMode = auth.getAuthMode()

    var address by rememberSaveable { mutableStateOf("") }
    var device by remember { mutableStateOf<DeviceInfo?>(null) }
    var hapFile by remember { mutableStateOf<File?>(null) }
    var hapInfo by remember { mutableStateOf<HapInfo?>(null) }
    var busy by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }
    var message by remember { mutableStateOf<String?>(null) }
    var installed by remember { mutableStateOf(false) }
    val logs = remember { mutableStateListOf<String>() }

    fun log(line: String) {
        logs.add("${LocalTime.now().withNano(0)}  $line")
        while (logs.size > 200) logs.removeAt(0)
    }

    fun handleSigningLog(event: String, detail: String) {
        when (event) {
            "reading_udid" -> log(strings.logReadingUdid)
            "parsing_bundle" -> log(strings.logParsingBundle.format(detail))
            "udid" -> log(strings.logUdid.format(detail))
            "bundle" -> log(strings.logBundle.format(detail))
            "request_device" -> log(strings.logRequestDevice)
            "request_cert" -> log(strings.logRequestCert)
            "request_profile" -> log(strings.logRequestProfile)
            "profile_ready" -> log(strings.logProfileReady.format(detail))
            "profile_cached" -> log(strings.logProfileCached)
            "signing" -> log(strings.logSigning.format(detail))
            "signed" -> log(strings.logSigned)
            "output" -> if (detail.isNotEmpty()) log(detail)
        }
    }

    fun startSignAndInstall(forceRenew: Boolean = false) {
        val target = device ?: return
        val file = hapFile ?: return
        if (busy) return
        scope.launch {
            busy = true
            error = null
            message = null
            try {
                if (forceRenew) {
                    signing.invalidateProfile()
                }
                val eventLog: EventLog = { event, detail ->
                    handleSigningLog(event, detail)
                }
                signing.signAndInstall(
                    target = target.target,
                    deviceModel = target.model,
                    hapPath = file.absolutePath,
                    hapName = file.name,
                    log = eventLog,
                )
                installed = true
                message = if (forceRenew) strings.renewDone else strings.signInstallDone
                log(message ?: strings.signInstallDone)
            } catch (e: Exception) {
                error = e.message ?: strings.signInstallFailed
            } finally {
                busy = false
            }
        }
    }

    val renewal = signing.renewalStatus()

    val picker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri == null) return@rememberLauncherForActivityResult
        scope.launch {
            busy = true
            error = null
            message = null
            try {
                val (file, info) = withContext(Dispatchers.IO) { HapStore.import(context, uri) }
                hapFile = file
                hapInfo = info
                installed = false
                log(strings.logSelected.format(info.fileName, info.bundleName))
            } catch (e: Exception) {
                error = e.message ?: strings.readHapFailed
            } finally {
                busy = false
            }
        }
    }

    val currentStep = when {
        device == null -> 1
        hapInfo == null -> 2
        else -> 3
    }
    val stepDone = listOf(device != null, hapInfo != null, installed)

    Scaffold(
        topBar = {
            TopAppBar(
                title = {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        Image(
                            painter = painterResource(R.drawable.logo),
                            contentDescription = null,
                            modifier = Modifier.size(40.dp),
                        )
                        Column {
                            Text(strings.appName, fontWeight = FontWeight.SemiBold)
                            Text(
                                strings.appSubtitle,
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    }
                },
                actions = {
                    IconButton(onClick = onOpenSettings) {
                        Icon(
                            painter = painterResource(R.drawable.ic_settings),
                            contentDescription = strings.settings,
                            modifier = Modifier.size(26.dp),
                        )
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = MaterialTheme.colorScheme.background,
                    titleContentColor = MaterialTheme.colorScheme.onBackground,
                ),
            )
        },
        containerColor = MaterialTheme.colorScheme.background,
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .verticalScroll(rememberScrollState())
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            if (!hdc.available) {
                Card(
                    colors = CardDefaults.cardColors(
                        containerColor = MaterialTheme.colorScheme.errorContainer,
                        contentColor = MaterialTheme.colorScheme.onErrorContainer,
                    ),
                ) {
                    Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Text(strings.hdcUnavailableTitle, fontWeight = FontWeight.SemiBold)
                        Text(
                            strings.hdcUnavailableBody,
                            style = MaterialTheme.typography.bodySmall,
                        )
                    }
                }
            }

            if (renewal.status == "due" || renewal.status == "expired") {
                Card(
                    colors = CardDefaults.cardColors(
                        containerColor = MaterialTheme.colorScheme.errorContainer,
                        contentColor = MaterialTheme.colorScheme.onErrorContainer,
                    ),
                ) {
                    Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text(
                            if (renewal.status == "expired") {
                                strings.renewalExpired
                            } else {
                                strings.renewalDue.format(renewal.daysLeft)
                            },
                            fontWeight = FontWeight.SemiBold,
                        )
                        if (renewal.source == "imported") {
                            Text(strings.renewalHintImported, style = MaterialTheme.typography.bodySmall)
                            Button(onClick = onOpenSettings) {
                                Text(strings.renewGoSettings)
                            }
                        } else {
                            if (device == null || hapFile == null) {
                                Text(strings.renewNotReady, style = MaterialTheme.typography.bodySmall)
                            }
                            Button(
                                onClick = { startSignAndInstall(true) },
                                enabled = !busy && device != null && hapFile != null,
                            ) {
                                Text(strings.renewNow)
                            }
                        }
                    }
                }
            }

            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 2.dp)
                    .clickable(enabled = !signingReady) { onOpenSettings() },
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    if (signingReady) {
                        when {
                            importedReady -> strings.signingReadyImported
                            authMode == AUTH_MODE_SERVICE_ACCOUNT -> strings.signingReadyServiceAccount
                            else -> strings.signingReady
                        }
                    } else {
                        strings.signingNeedLogin
                    },
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.weight(1f),
                )
            }

            StepRow(
                labels = listOf(strings.stepConnect, strings.stepPick, strings.stepInstall),
                currentStep = currentStep,
                done = stepDone,
            )

            SectionCard(strings.connectTitle) {
                Text(
                    strings.connectDesc,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                OutlinedTextField(
                    value = address,
                    onValueChange = { address = it },
                    label = { Text(strings.addressLabel) },
                    placeholder = { Text(strings.addressPlaceholder) },
                    singleLine = true,
                    enabled = !busy && hdc.available,
                    modifier = Modifier.fillMaxWidth(),
                )
                Button(
                    onClick = {
                        scope.launch {
                            busy = true
                            error = null
                            message = null
                            try {
                                log(strings.logConnecting.format(address.trim()))
                                val found = hdc.connect(address.trim())
                                device = found
                                installed = false
                                log(strings.logConnected.format(found.model))
                            } catch (e: Exception) {
                                error = e.message ?: strings.connectFailed
                            } finally {
                                busy = false
                            }
                        }
                    },
                    enabled = !busy && hdc.available && address.isNotBlank(),
                ) {
                    Text(if (device == null) strings.connect else strings.reconnect)
                }

                device?.let { found ->
                    HorizontalDivider()
                    InfoRow(strings.model, found.model)
                    InfoRow(strings.target, found.target)
                }
            }

            SectionCard(strings.pickTitle) {
                Button(onClick = { picker.launch(arrayOf("*/*")) }, enabled = !busy) {
                    Text(strings.pickButton)
                }
                hapInfo?.let { info ->
                    HorizontalDivider()
                    InfoRow(strings.file, info.fileName)
                    InfoRow(strings.bundle, info.bundleName)
                    InfoRow(strings.versionLabel, "${info.versionName}（${info.versionCode}）")
                    if (info.moduleName.isNotBlank()) InfoRow(strings.module, info.moduleName)
                    if (info.deviceTypes.isNotEmpty()) {
                        InfoRow(strings.deviceTypes, info.deviceTypes.joinToString("、"))
                    }
                    InfoRow(strings.size, formatSize(info.fileSize))
                }
            }

            SectionCard(strings.installTitle) {
                val target = device
                val file = hapFile
                Text(
                    when {
                        target == null -> strings.installHintConnect
                        file == null || hapInfo == null -> strings.installHintPick
                        else -> strings.installHintReady.format(hapInfo?.bundleName, target.model)
                    },
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Button(
                    onClick = { startSignAndInstall(false) },
                    enabled = !busy && hdc.available && signingReady && target != null && file != null,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text(strings.signAndInstall)
                }
                OutlinedButton(
                    onClick = {
                        if (target != null && file != null) {
                            scope.launch {
                                busy = true
                                error = null
                                message = null
                                try {
                                    log(strings.logInstalling.format(file.name))
                                    val output = hdc.install(target.target, file.absolutePath)
                                    if (output.isNotBlank()) log(output.trim())
                                    installed = true
                                    message = strings.installDone
                                    log(strings.logInstallDone)
                                } catch (e: Exception) {
                                    error = e.message ?: strings.installFailed
                                } finally {
                                    busy = false
                                }
                            }
                        }
                    },
                    enabled = !busy && hdc.available && target != null && file != null,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text(strings.directInstall)
                }
                if (busy) {
                    LinearProgressIndicator(Modifier.fillMaxWidth())
                }
                message?.let {
                    Text(it, color = MaterialTheme.colorScheme.primary)
                }
                error?.let {
                    Text(it, color = MaterialTheme.colorScheme.error)
                }
            }

            SectionCard(strings.logsTitle) {
                if (logs.isEmpty()) {
                    Text(
                        strings.noLogs,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                } else {
                    LazyColumn(Modifier.fillMaxWidth().heightIn(max = 220.dp)) {
                        items(logs) { line ->
                            Text(
                                line,
                                fontFamily = FontFamily.Monospace,
                                fontSize = 12.sp,
                            )
                        }
                    }
                }
            }

            Text(
                strings.footer,
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

@Composable
private fun StepRow(labels: List<String>, currentStep: Int, done: List<Boolean>) {
    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        labels.forEachIndexed { index, label ->
            val number = index + 1
            StepChip(
                number = number,
                label = label,
                active = currentStep == number && !done[index],
                done = done[index],
                modifier = Modifier.weight(1f),
            )
        }
    }
}

@Composable
private fun StepChip(
    number: Int,
    label: String,
    active: Boolean,
    done: Boolean,
    modifier: Modifier = Modifier,
) {
    val container = when {
        active -> MaterialTheme.colorScheme.primary
        done -> MaterialTheme.colorScheme.primaryContainer
        else -> MaterialTheme.colorScheme.surface
    }
    val content = when {
        active -> MaterialTheme.colorScheme.onPrimary
        done -> MaterialTheme.colorScheme.primary
        else -> MaterialTheme.colorScheme.onSurfaceVariant
    }
    val border = when {
        active -> MaterialTheme.colorScheme.primary
        done -> MaterialTheme.colorScheme.primary
        else -> MaterialTheme.colorScheme.outlineVariant
    }
    Surface(
        modifier = modifier,
        shape = RoundedCornerShape(12.dp),
        color = container,
        contentColor = content,
        border = BorderStroke(1.dp, border),
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(vertical = 10.dp, horizontal = 6.dp),
            horizontalArrangement = Arrangement.Center,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(
                number.toString(),
                style = MaterialTheme.typography.labelSmall,
                fontWeight = FontWeight.Bold,
            )
            Spacer(Modifier.width(5.dp))
            Text(
                label,
                style = MaterialTheme.typography.labelMedium,
                maxLines = 1,
                softWrap = false,
                overflow = TextOverflow.Ellipsis,
                textAlign = TextAlign.Center,
            )
        }
    }
}

@Composable
internal fun SectionCard(title: String, content: @Composable ColumnScope.() -> Unit) {
    Card(Modifier.fillMaxWidth()) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Text(title, style = MaterialTheme.typography.titleMedium)
            content()
        }
    }
}

@Composable
internal fun InfoRow(label: String, value: String) {
    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(12.dp)) {
        Text(
            label,
            modifier = Modifier.weight(0.3f),
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurface,
        )
        Text(
            value,
            modifier = Modifier.weight(0.7f),
            style = MaterialTheme.typography.bodyMedium,
        )
    }
}


private fun formatSize(bytes: Long): String =
    String.format(Locale.getDefault(), "%.2f MB", bytes / 1024.0 / 1024.0)
