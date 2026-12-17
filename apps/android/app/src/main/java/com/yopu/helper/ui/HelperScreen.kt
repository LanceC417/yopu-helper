package com.yopu.helper.ui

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
import androidx.compose.runtime.rememberCoroutineScope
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
import com.yopu.helper.R
import com.yopu.helper.hap.HapStore
import com.yopu.helper.hdc.HdcClient
import com.yopu.helper.service.AUTH_MODE_SERVICE_ACCOUNT
import com.yopu.helper.service.AuthService
import com.yopu.helper.service.EventLog
import com.yopu.helper.service.SigningService
import com.yopu.helper.service.SOURCE_IMPORTED
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.time.LocalTime
import java.util.Locale

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun HelperScreen(
    strings: AppStrings,
    hdc: HdcClient,
    auth: AuthService,
    signing: SigningService,
    vm: HelperViewModel,
    onOpenSettings: () -> Unit,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val signingReady = signing.hasCredentials()
    val importedReady = signing.isImportedReady()
    val importedActive = signing.activeSigningSource() == SOURCE_IMPORTED
    val authMode = auth.getAuthMode()

    var address by vm.addressState
    var device by vm.deviceState
    var hapFile by vm.hapFileState
    var hapInfo by vm.hapInfoState
    var busy by vm.busyState
    var error by vm.errorState
    var message by vm.messageState
    var installed by vm.installedState
    val logs = vm.logs

    fun log(line: String) {
        vm.appendLog("${LocalTime.now().withNano(0)}  $line")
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
            installed = false
            try {
                if (!vm.isAddressConfirmed()) {
                    error = strings.installHintChanged
                    return@launch
                }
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
    val addressConfirmed = vm.isAddressConfirmed()
    val stepDone = listOf(device != null, hapInfo != null, installed && addressConfirmed)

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
                    IconButton(onClick = onOpenSettings, enabled = !busy) {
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
                                enabled = !busy && device != null && hapFile != null && vm.isAddressConfirmed(),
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
                            importedActive -> strings.signingReadyImported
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
                    onValueChange = { value ->
                        // 地址偏离已确认目标：旧连接的安装资格与上次成功状态立即失效；已选 HAP 保留。
                        vm.editAddress(value)
                    },
                    label = { Text(strings.addressLabel) },
                    placeholder = { Text(strings.addressPlaceholder) },
                    singleLine = true,
                    enabled = !busy && hdc.available,
                    modifier = Modifier.fillMaxWidth(),
                )
                Button(
                    onClick = {
                        scope.launch {
                            val seq = ++vm.connectSeq
                            val input = address.trim()
                            busy = true
                            error = null
                            message = null
                            installed = false
                            try {
                                log(strings.logConnecting.format(input))
                                val found = withContext(Dispatchers.IO) { hdc.connect(input) }
                                // 防乱序：只采纳最新一次连接的结果。
                                if (seq != vm.connectSeq) return@launch
                                vm.confirmDevice(input, found)
                                log(strings.logConnected.format(found.model))
                            } catch (e: Exception) {
                                if (seq != vm.connectSeq) return@launch
                                // 重连失败清目标：旧设备与已确认地址一并清空。
                                vm.clearTarget()
                                error = e.message ?: strings.connectFailed
                            } finally {
                                if (seq == vm.connectSeq) busy = false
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
                // P1-03：输入偏离已确认地址即失能安装。
                val installArmed = addressConfirmed
                Text(
                    when {
                        target == null -> strings.installHintConnect
                        file == null || hapInfo == null -> strings.installHintPick
                        else -> strings.installHintReady.format(hapInfo?.bundleName, target.model)
                    },
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                if (target != null && !installArmed) {
                    Text(
                        strings.installHintChanged,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.error,
                    )
                }
                Button(
                    onClick = { startSignAndInstall(false) },
                    enabled = !busy && hdc.available && signingReady && target != null && file != null && installArmed,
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
                                installed = false
                                try {
                                    // 直接安装也必须重新核验当前已确认目标，不能沿用旧按钮闭包。
                                    if (!vm.isAddressConfirmed()) {
                                        error = strings.installHintChanged
                                        return@launch
                                    }
                                    log(strings.logInstalling.format(file.name))
                                    val output = withContext(Dispatchers.IO) { hdc.install(target.target, file.absolutePath) }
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
                    enabled = !busy && hdc.available && target != null && file != null && installArmed,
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
