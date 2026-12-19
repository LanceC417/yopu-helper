package com.yopu.helper.ui

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.BorderStroke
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
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.DisposableEffect
import kotlinx.coroutines.delay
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
    val history = remember { context.getSharedPreferences("install_history", android.content.Context.MODE_PRIVATE) }
    var recent by remember { mutableStateOf(readRecent(history)) }
    fun rememberRecent(rows: List<RecentApp>) {
        recent = rows.take(30)
        history.edit().putString("recent", InstallHistory.encode(recent)).apply()
    }
    val scope = rememberCoroutineScope()
    val directInstall = remember(hdc) { com.yopu.helper.service.DirectInstallService(java.io.File(context.filesDir,"direct-install-inputs"), hdc::install) }
    val signingReady = signing.hasCredentials()
    var advanced by remember { mutableStateOf(false) }
    var loginMode by remember { mutableStateOf("") }
    var code by remember { mutableStateOf("") }
    val zh = strings.settings == "设置"
    fun text(cn: String, en: String) = if (zh) cn else en
    val importedActive = signing.activeSigningSource() == SOURCE_IMPORTED
    val authMode = auth.getAuthMode()

    var address by vm.addressState
    var device by vm.deviceState
    var hapFile by vm.hapFileState
    var hapInfo by vm.hapInfoState
    var busy by vm.busyState
    var installationStage by vm.installationStageState
    var error by vm.errorState
    var message by vm.messageState
    var installed by vm.installedState
    val logs = vm.logs

    fun log(line: String) {
        vm.appendLog("${LocalTime.now().withNano(0)}  $line")
    }

    fun handleSigningLog(event: String, detail: String) {
        InstallationStage.fromEvent(event)?.let { installationStage = it }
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

    fun startSignAndInstall(previous: RecentApp? = null) {
        val target = device ?: return
        val file = if (previous == null) hapFile ?: return else java.io.File(context.filesDir, "hap/" + previous.file)
        if (busy) return
        scope.launch {
            busy = true
            error = null
            message = null
            installed = false
            installationStage = InstallationStage.CHECKING
            try {
                if (!vm.isAddressConfirmed()) {
                    error = strings.installHintChanged
                    installationStage = InstallationStage.FAILED
                    return@launch
                }
                if (previous != null) {
                    check(previous.canRenew) { text("旧记录缺少原安装包或授权绑定，请重新选择原安装包并安装。", "Legacy record has no package or authorization binding. Select and install the original package again.") }
                    check(file.isFile) { text("请重新选择原安装包。", "Select the original package again.") }
                    signing.invalidateProfile()
                }
                val eventLog: EventLog = { event, detail ->
                    handleSigningLog(event, detail)
                }
                val result = signing.signAndInstall(
                    target = target.target,
                    deviceModel = target.model,
                    hapPath = file.absolutePath,
                    hapName = file.name,
                    expectedDevice = previous?.device,
                    expectedBundle = previous?.bundle,
                    expectedInputSha256 = previous?.inputSha256 ?: hapInfo?.sha256?.takeIf { it.isNotEmpty() },
                    expectedPrincipalSha256 = previous?.principalSha256,
                    log = eventLog,
                )
                installationStage = InstallationStage.SUCCEEDED
                installed = previous == null
                if (result.deviceId.isNotEmpty()) {
                    val row = RecentApp(result.bundleName, file.name, result.deviceId, target.model, result.expiresAt, result.inputSha256, result.principalSha256)
                    rememberRecent(listOf(row) + recent.filterNot { it.bundle == row.bundle && it.device == row.device })
                }
                message = if (previous != null && result.expiresAt <= previous.expires) {
                    text("已安装，签名有效期未延长。", "Installed. Signature expiry did not extend.")
                } else if (result.expiresAt > 0) {
                    val date = java.time.Instant.ofEpochSecond(result.expiresAt).atZone(java.time.ZoneId.systemDefault()).toLocalDate()
                    text("安装成功 · 签名有效至 $date", "Installed · Signed until $date")
                } else strings.signInstallDone
                log(message ?: strings.signInstallDone)
            } catch (e: Exception) {
                if (e is kotlinx.coroutines.CancellationException) throw e
                installationStage = InstallationStage.FAILED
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
                installationStage = InstallationStage.IDLE
                installed = false
                log(strings.logSelected.format(info.fileName, info.bundleName))
            } catch (e: Exception) {
                error = e.message ?: strings.readHapFailed
            } finally {
                busy = false
            }
        }
    }

    val addressConfirmed = vm.isAddressConfirmed()
    LaunchedEffect(loginMode) {
        if (loginMode != "auto" && loginMode != "manual") return@LaunchedEffect
        try {
            while (loginMode == "auto" || loginMode == "manual") {
                delay(700)
                val outcome = auth.pollLogin()
                if (outcome.kind == "pending") continue
                if (outcome.kind == "success") message = strings.loginDone
                else error = outcome.message.ifEmpty { strings.signingNeedLogin }
                loginMode = ""
            }
        } catch (e: Exception) {
            if (e is kotlinx.coroutines.CancellationException) throw e
            error = e.message
            loginMode = ""
        }
    }
    DisposableEffect(auth) {
        onDispose { if (loginMode.isNotEmpty()) auth.cancelLogin() }
    }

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

            if (renewal.source == "imported" && (renewal.status == "due" || renewal.status == "expired")) {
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
                            Text(strings.renewalHintImported, style = MaterialTheme.typography.bodySmall)
                            Button(onClick = onOpenSettings) {
                                Text(strings.renewGoSettings)
                            }
                    }
                }
            }

            SectionCard(strings.pickTitle) {
                Text(text("选择 HAP → 连接目标设备 → 安装。已签名 HAP 可直接安装；未签名 HAP 需导入已有签名，或使用有权限的 AGC 已登记应用。", "Choose HAP → connect the target → install. Already-signed packages can be installed directly. Unsigned packages require imported signing files or access to an existing AGC-registered app."), style = MaterialTheme.typography.bodySmall)
                Button(onClick = { picker.launch(arrayOf("*/*")) }, enabled = !busy) {
                    Text(strings.pickButton)
                }
                hapInfo?.let { info ->
                    HorizontalDivider()
                    InfoRow(strings.file, info.fileName)
                    InfoRow(strings.bundle, info.bundleName)
                    InfoRow(strings.versionLabel, "${info.versionName}（${info.versionCode}）")
                    InfoRow(strings.size, formatSize(info.fileSize))
                }
            }

            if (!signingReady) {
                SectionCard(strings.accountSection) {
                    if (loginMode == "auto") {
                        Text(strings.signingInWaiting)
                        OutlinedButton(onClick = { auth.cancelLogin(); loginMode = "" }) { Text(strings.cancel) }
                    } else if (loginMode == "manual") {
                        Text(strings.manualCodeHint, style = MaterialTheme.typography.bodySmall)
                        OutlinedTextField(value = code, onValueChange = { code = it }, label = { Text(strings.manualCodeLabel) })
                        Button(enabled = !busy && code.isNotBlank(), onClick = {
                            scope.launch {
                                busy = true
                                error = null
                                try {
                                    auth.submitCode(code.trim())
                                    code = ""
                                    loginMode = ""
                                    message = strings.loginDone
                                } catch (e: Exception) {
                                    error = e.message
                                } finally { busy = false }
                            }
                        }) { Text(strings.confirmLogin) }
                        OutlinedButton(enabled = !busy, onClick = { auth.cancelLogin(); code = ""; loginMode = "" }) { Text(strings.cancel) }
                    } else if (auth.isConfigured() && authMode != AUTH_MODE_SERVICE_ACCOUNT) {
                        Button(enabled = !busy, onClick = {
                            error = null
                            try { loginMode = auth.beginLogin() } catch (e: Exception) { error = e.message }
                        }) { Text(strings.signInHuawei) }
                    } else {
                        Text(strings.accountSetupHint)
                        OutlinedButton(enabled = !busy, onClick = onOpenSettings) { Text(strings.settings) }
                    }
                }
            } else {
                Text(when {
                    importedActive -> strings.signingReadyImported
                    authMode == AUTH_MODE_SERVICE_ACCOUNT -> strings.signingReadyServiceAccount
                    else -> strings.accountStatusLoggedIn
                }, style = MaterialTheme.typography.bodySmall)
            }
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
                    onClick = { startSignAndInstall() },
                    enabled = !busy && hdc.available && signingReady && target != null && file != null && installArmed,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text(strings.signAndInstall)
                }
                OutlinedButton(onClick = { advanced = !advanced }) {
                    Text(if (advanced) text("收起高级选项","Hide advanced options") else text("高级选项","Advanced options"))
                }
                if (file != null) {
                    Text(text("已有有效签名的 HAP 可直接安装，不访问云端；是否适配本设备由系统校验。", "Already-signed HAPs can be installed directly without cloud access. The device OS verifies compatibility."), style = MaterialTheme.typography.bodySmall)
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
                                        installationStage = InstallationStage.INSTALLING
                                        log(strings.logInstalling.format(file.name))
                                        val output = directInstall.run(target.target, file, hapInfo?.sha256?.takeIf { it.isNotEmpty() })
                                        if (output.isNotBlank()) log(output.trim())
                                        installationStage = InstallationStage.SUCCEEDED
                                        installed = true
                                        message = strings.installDone
                                        log(strings.logInstallDone)
                                    } catch (e: Exception) {
                                        if (e is kotlinx.coroutines.CancellationException) throw e
                                        installationStage = InstallationStage.FAILED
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
                }
                if (installationStage != InstallationStage.IDLE) {
                    Text(installationStage.label(zh), style = MaterialTheme.typography.bodySmall,
                        color = if (installationStage == InstallationStage.FAILED) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurfaceVariant)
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

            if (recent.isNotEmpty()) SectionCard(text("我的应用","My apps")) {
                recent.forEach { row ->
                    val expiry = if (row.expires > 0) java.time.Instant.ofEpochSecond(row.expires).atZone(java.time.ZoneId.systemDefault()).toLocalDate().toString() else text("未知", "Unknown")
                    Text(row.bundle, fontWeight = FontWeight.Medium)
                    Text(row.model + text(" · 有效至 ", " · Valid until ") + expiry, style = MaterialTheme.typography.bodySmall)
                    if (!row.canRenew) Text(text("旧记录保留供查看；请重选原安装包并安装以建立续签绑定。", "Legacy record retained. Select and install the original package to enable renewal."), style = MaterialTheme.typography.bodySmall)
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Button(onClick = { startSignAndInstall(row) },
                            enabled = row.canRenew && !busy && !importedActive && signingReady && addressConfirmed && hdc.available) {
                            Text(text("一键续签", "Renew"))
                        }
                        OutlinedButton(enabled = !busy, onClick = { rememberRecent(recent - row) }) {
                            Text(text("移除记录", "Forget"))
                        }
                    }
                }
            }
            if (advanced) SectionCard(strings.logsTitle) {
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

private fun readRecent(history: android.content.SharedPreferences): List<RecentApp> =
    InstallHistory.parse(history.getString("recent", "[]") ?: "[]")
