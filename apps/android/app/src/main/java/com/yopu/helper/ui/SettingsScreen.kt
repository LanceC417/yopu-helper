package com.yopu.helper.ui

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.provider.OpenableColumns
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.Image
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.yopu.helper.R
import com.yopu.helper.service.AUTH_MODE_SERVICE_ACCOUNT
import com.yopu.helper.service.AuthService
import com.yopu.helper.service.PollOutcome
import com.yopu.helper.service.SigningService
import com.yopu.helper.service.SOURCE_IMPORTED
import com.yopu.helper.service.SOURCE_ONLINE
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File
import java.time.Instant

private data class SelectedFile(val file: File, val displayName: String)

private fun deleteQuietly(file: File?) {
    if (file == null) return
    runCatching {
        if (file.isFile) file.delete()
        file.parentFile?.takeIf { it.name == "tmp-picks" }?.let { dir ->
            if (dir.isDirectory && (dir.list()?.isEmpty() != false)) dir.delete()
        }
    }
}

/** Service Account JSON 只读入内存，不落普通文件；限制大小避免异常选择耗尽内存。 */
private fun readCredentialInMemory(context: Context, uri: Uri): String {
    val limit = 256 * 1024
    val stream = context.contentResolver.openInputStream(uri) ?: throw IllegalStateException("无法读取选择的文件。")
    stream.use { input ->
        val reader = java.io.InputStreamReader(input, Charsets.UTF_8)
        val out = StringBuilder()
        val buffer = CharArray(4096)
        while (true) {
            val count = reader.read(buffer)
            if (count < 0) break
            if (out.length + count > limit) throw IllegalStateException("所选凭据文件过大。")
            out.append(buffer, 0, count)
        }
        val text = out.toString()
        if (text.isBlank()) throw IllegalStateException("选择的文件为空。")
        return text
    }
}

/** 选择器结果复制到临时私有目录（tmp-picks/唯一名），与签名生效目录隔离；用完按全路径删除。 */
private fun copySelected(context: Context, uri: Uri, dirName: String, forcedName: String): SelectedFile {
    val resolver = context.contentResolver
    val displayName = resolver.query(
        uri,
        arrayOf(OpenableColumns.DISPLAY_NAME),
        null,
        null,
        null,
    )?.use { cursor -> if (cursor.moveToFirst()) cursor.getString(0) else null }
    val dir = File(context.filesDir, dirName).apply { mkdirs() }
    val safeBase = File(forcedName).name.ifEmpty { "picked" }
    val target = File(dir, "${System.nanoTime()}-$safeBase")
    try {
        resolver.openInputStream(uri)?.use { input ->
            target.outputStream().use { output -> input.copyTo(output, 128 * 1024) }
        } ?: throw IllegalStateException("无法读取选择的文件。")
        if (!target.isFile || target.length() <= 0L) throw IllegalStateException("选择的文件为空。")
    } catch (e: Exception) {
        runCatching { if (target.exists()) target.delete() }
        throw e
    }
    return SelectedFile(target, displayName ?: forcedName)
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SettingsScreen(
    strings: AppStrings,
    themeMode: String,
    localeMode: String,
    hdcAvailable: Boolean,
    auth: AuthService,
    signing: SigningService,
    appVersion: String,
    onThemeModeChange: (String) -> Unit,
    onLocaleChange: (String) -> Unit,
    onSignOut: () -> Unit,
    onBack: () -> Unit,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()

    var showDeveloperOptions by remember { mutableStateOf(false) }
    var confirmSignOut by remember { mutableStateOf(false) }
    val zh = strings.settings == "设置"
    val developerTitle = if (zh) "开发者选项" else "Developer options"
    var loggedIn by remember { mutableStateOf(auth.hasHuaweiSession()) }
    var authMode by remember { mutableStateOf(auth.getAuthMode()) }
    var clientId by remember { mutableStateOf(auth.getClientId()) }
    var redirectUri by remember { mutableStateOf(auth.getRedirectUri()) }
    var clientSecret by remember { mutableStateOf("") }
    var hasClientSecret by remember { mutableStateOf(auth.hasClientSecret()) }
    var saConfigured by remember { mutableStateOf(auth.isServiceAccountConfigured()) }
    var saKeyId by remember { mutableStateOf(auth.getServiceAccountKeyId()) }
    var saSubAccount by remember { mutableStateOf(auth.getServiceAccountSubAccount()) }
    var appId by remember { mutableStateOf(auth.getAppId()) }
    // 仅保存在进程内存；离开设置、导入成功或配置销毁时不保留任何磁盘副本。
    var saJsonText by remember { mutableStateOf<String?>(null) }
    var saJsonName by remember { mutableStateOf("") }
    // 走服务的实际生效来源，不直接信任可能尚未迁移/校准的共享展示键。
    var profileExpiresAt by remember { mutableStateOf(signing.profileExpiresAt()) }
    var importedProfileExpiresAt by remember { mutableLongStateOf(signing.importedProfileExpiresAt()) }
    var accountBusy by remember { mutableStateOf(false) }
    var waitingLogin by remember { mutableStateOf(false) }
    var loginMode by remember { mutableStateOf("") }
    var manualCode by remember { mutableStateOf("") }
    var accountError by remember { mutableStateOf("") }
    var accountMessage by remember { mutableStateOf("") }

    var importedReady by remember { mutableStateOf(signing.isImportedReady()) }
    var onlineReady by remember { mutableStateOf(signing.isOnlineReady()) }
    var activeSource by remember { mutableStateOf(signing.activeSigningSource() ?: "") }
    var pendingClear by remember { mutableStateOf<String?>(null) }
    var p12Path by remember { mutableStateOf<String?>(null) }
    var p12Name by remember { mutableStateOf("") }
    var p7bPath by remember { mutableStateOf<String?>(null) }
    var p7bName by remember { mutableStateOf("") }
    var p12Password by remember { mutableStateOf("") }
    var importBusy by remember { mutableStateOf(false) }
    var importError by remember { mutableStateOf("") }
    var importMessage by remember { mutableStateOf("") }
    val pickedPaths = rememberUpdatedState(Pair(p12Path, p7bPath))
    DisposableEffect(Unit) {
        onDispose {
            auth.cancelLogin()
            // 离开设置或 Activity 重建时回收本页复制的临时选择文件。
            val (oldP12, oldP7b) = pickedPaths.value
            deleteQuietly(oldP12?.let { File(it) })
            deleteQuietly(oldP7b?.let { File(it) })
        }
    }
    LaunchedEffect(Unit) {
        // 只在进入设置时回收上个进程异常退出遗留的旧临时副本；本次新选择不受影响。
        withContext(Dispatchers.IO) {
            val legacyDir = File(context.filesDir, "tmp-picks")
            try {
                legacyDir.listFiles()?.forEach { child -> if (child.isFile) deleteQuietly(child) }
                legacyDir.delete()
            } catch (_: SecurityException) {
                // 清理是尽力而为；失败不影响导入，下次进入会再次尝试。
            }
        }
    }

    fun refreshProfileMeta() {
        profileExpiresAt = signing.profileExpiresAt()
        importedProfileExpiresAt = signing.importedProfileExpiresAt()
        importedReady = signing.isImportedReady()
        onlineReady = signing.isOnlineReady()
        activeSource = signing.activeSigningSource() ?: ""
    }

    fun refreshAccountState() {
        loggedIn = auth.hasHuaweiSession()
        authMode = auth.getAuthMode()
        hasClientSecret = auth.hasClientSecret()
        saConfigured = auth.isServiceAccountConfigured()
        saKeyId = auth.getServiceAccountKeyId()
        saSubAccount = auth.getServiceAccountSubAccount()
        appId = auth.getAppId()
        refreshProfileMeta()
    }

    val saJsonPicker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri == null) return@rememberLauncherForActivityResult
        scope.launch {
            accountError = ""
            accountMessage = ""
            try {
                val picked = withContext(Dispatchers.IO) {
                    val text = readCredentialInMemory(context, uri)
                    val name = context.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)
                        ?.use { cursor -> if (cursor.moveToFirst()) cursor.getString(0) else null }
                    Pair(text, name ?: "service-account.json")
                }
                saJsonText = picked.first
                saJsonName = picked.second
            } catch (e: Exception) {
                accountError = e.message ?: strings.saPickFileFailed
            }
        }
    }

    val p12Picker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri == null) return@rememberLauncherForActivityResult
        scope.launch {
            importError = ""
            importMessage = ""
            try {
                val picked = withContext(Dispatchers.IO) {
                    copySelected(context, uri, "tmp-picks", "source.p12")
                }
                withContext(Dispatchers.IO) { deleteQuietly(p12Path?.let { File(it) }) }
                p12Path = picked.file.absolutePath
                p12Name = picked.displayName
            } catch (e: Exception) {
                importError = e.message ?: strings.saPickFileFailed
            }
        }
    }

    val p7bPicker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri == null) return@rememberLauncherForActivityResult
        scope.launch {
            importError = ""
            importMessage = ""
            try {
                val picked = withContext(Dispatchers.IO) {
                    copySelected(context, uri, "tmp-picks", "source.p7b")
                }
                withContext(Dispatchers.IO) { deleteQuietly(p7bPath?.let { File(it) }) }
                p7bPath = picked.file.absolutePath
                p7bName = picked.displayName
            } catch (e: Exception) {
                importError = e.message ?: strings.saPickFileFailed
            }
        }
    }

    LaunchedEffect(waitingLogin, loginMode) {
        while (waitingLogin || loginMode == "manual") {
            delay(700)
            if (!waitingLogin && loginMode != "manual") break
            val outcome = runCatching { auth.pollLogin() }.getOrElse {
                if (it is kotlinx.coroutines.CancellationException) throw it
                PollOutcome("error", it.message ?: strings.signInstallFailed)
            }
            if (outcome.kind == "pending") continue
            waitingLogin = false
            when (outcome.kind) {
                "success" -> {
                    refreshAccountState()
                    loginMode = ""
                    accountError = ""
                    accountMessage = strings.loginDone
                }
                "error" -> {
                    loginMode = ""
                    manualCode = ""
                    accountError = outcome.message.ifEmpty { strings.signInstallFailed }
                    accountMessage = ""
                }
            }
        }
    }

    val renewal = signing.renewalStatus()

    fun startSignIn() {
        if (accountBusy || importBusy || waitingLogin || loginMode.isNotEmpty() || loggedIn) return
        accountBusy = true
        accountError = ""
        accountMessage = ""
        try {
            if (authMode == AUTH_MODE_SERVICE_ACCOUNT) {
                auth.setAuthMode("oauth")
                refreshAccountState()
            }
            loginMode = auth.beginLogin()
            manualCode = ""
            waitingLogin = loginMode == "auto"
        } catch (e: Exception) {
            loginMode = ""
            waitingLogin = false
            accountError = e.message ?: strings.configMissing
        } finally {
            accountBusy = false
        }
    }

    if (confirmSignOut) {
        AlertDialog(
            onDismissRequest = { confirmSignOut = false },
            title = { Text(strings.signOut) },
            text = { Text(if (zh) "退出华为账号后，安装和续签需要重新登录。"
                else "Sign in again to install or renew apps after signing out.") },
            dismissButton = { TextButton(onClick = { confirmSignOut = false }) { Text(strings.cancel) } },
            confirmButton = {
                TextButton(onClick = {
                    confirmSignOut = false
                    try {
                        auth.logout()
                        onSignOut()
                        refreshAccountState()
                        accountMessage = ""
                        accountError = ""
                    } catch (e: Exception) {
                        accountError = e.message ?: strings.signInstallFailed
                    }
                }) { Text(strings.signOut, color = MaterialTheme.colorScheme.error) }
            },
        )
    }

    val pending = pendingClear
    if (pending != null) {
        val title = when (pending) {
            "imported" -> strings.clearImportedTitle
            "online" -> strings.clearOnlineTitle
            "service" -> strings.clearServiceTitle
            else -> strings.clearSecretTitle
        }
        val body = when (pending) {
            "imported" -> strings.clearImportedBody
            "online" -> strings.clearOnlineBody
            "service" -> strings.clearServiceBody
            else -> strings.clearSecretBody
        }
        AlertDialog(
            onDismissRequest = { pendingClear = null },
            title = { Text(title) },
            text = { Text(body) },
            confirmButton = {
                TextButton(onClick = {
                    pendingClear = null
                    try {
                        when (pending) {
                            "imported" -> {
                                importError = ""
                                importMessage = ""
                                signing.clearImported()
                                refreshProfileMeta()
                                importMessage = strings.importSigningCleared
                            }
                            "online" -> {
                                accountError = ""
                                accountMessage = ""
                                signing.clearOnlineCache()
                                refreshProfileMeta()
                                accountMessage = strings.onlineCacheCleared
                            }
                            "service" -> {
                                auth.clearServiceAccount()
                                refreshProfileMeta()
                                accountMessage = strings.configSaved
                            }
                            else -> {
                                auth.saveConfig(clientId, redirectUri, "", true)
                                clientSecret = ""
                                refreshAccountState()
                                accountMessage = strings.configSaved
                            }
                        }
                    } catch (e: Exception) {
                        if (pending == "imported") importError = e.message ?: strings.signInstallFailed
                        else accountError = e.message ?: strings.signInstallFailed
                    }
                }) { Text(strings.confirmClear) }
            },
            dismissButton = {
                TextButton(onClick = { pendingClear = null }) { Text(strings.cancel) }
            },
        )
    }

    androidx.activity.compose.BackHandler {
        if (showDeveloperOptions) showDeveloperOptions = false else onBack()
    }
    val mainScroll = rememberScrollState()
    val developerScroll = rememberScrollState()
    Scaffold(
        topBar = {
            TopAppBar(
                title = {
                    Text(
                        if (showDeveloperOptions) developerTitle else strings.settingsTitle,
                        fontWeight = FontWeight.SemiBold,
                        modifier = Modifier.padding(start = 4.dp),
                    )
                },
                navigationIcon = {
                    IconButton(onClick = { if (showDeveloperOptions) showDeveloperOptions = false else onBack() }) {
                        Icon(
                            painter = painterResource(R.drawable.ic_arrow_back),
                            contentDescription = strings.back,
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
                .verticalScroll(if (showDeveloperOptions) developerScroll else mainScroll)
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            if (!showDeveloperOptions) {
                SectionCard(if (zh) "账号" else "Account") {
                    val canLogin = !loggedIn && !accountBusy && !importBusy && loginMode.isEmpty() && auth.isConfigured()
                    Row(
                        modifier = Modifier.fillMaxWidth()
                            .clickable(enabled = canLogin, onClickLabel = strings.signInHuawei) { startSignIn() }
                            .padding(vertical = 8.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(if (loggedIn) strings.accountStatusLoggedIn else strings.signInHuawei,
                            modifier = Modifier.weight(1f), fontWeight = FontWeight.Medium)
                        if (loggedIn) {
                            IconButton(onClick = { confirmSignOut = true }, enabled = !accountBusy && !importBusy) {
                                Icon(painterResource(R.drawable.ic_logout), strings.signOut,
                                    tint = MaterialTheme.colorScheme.error)
                            }
                        } else if (canLogin) {
                            Icon(painterResource(R.drawable.ic_chevron_right), null, tint = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                    }
                    if (!loggedIn && auth.getClientId().startsWith("deveco.") && loginMode.isEmpty()) {
                        Text(strings.ideLoginNotice, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                    if (waitingLogin) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(10.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Text(
                                strings.signingInWaiting,
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                modifier = Modifier.weight(1f),
                            )
                            OutlinedButton(
                                onClick = {
                                    waitingLogin = false
                                    loginMode = ""
                                    manualCode = ""
                                    accountError = ""
                                    accountMessage = ""
                                    auth.cancelLogin()
                                },
                            ) {
                                Text(strings.cancel)
                            }
                        }
                    } else if (loginMode == "manual") {
                        OutlinedButton(onClick = { auth.cancelLogin(); loginMode = ""; manualCode = "" }, enabled = !accountBusy) { Text(strings.cancel) }
                        Text(
                            strings.manualCodeHint,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                        OutlinedTextField(
                            value = manualCode,
                            onValueChange = { manualCode = it },
                            label = { Text(strings.manualCodeLabel) },
                            placeholder = { Text(strings.manualCodePlaceholder) },
                            singleLine = true,
                            enabled = !accountBusy,
                            modifier = Modifier.fillMaxWidth(),
                        )
                        Button(
                            onClick = {
                                val code = manualCode.trim()
                                if (code.isEmpty() || accountBusy) return@Button
                                scope.launch {
                                    accountBusy = true
                                    accountError = ""
                                    accountMessage = ""
                                    try {
                                        auth.submitCode(code)
                                        refreshAccountState()
                                        loginMode = ""
                                        manualCode = ""
                                        accountMessage = strings.loginDone
                                    } catch (e: Exception) {
                                        accountError = e.message ?: strings.signInstallFailed
                                    } finally {
                                        accountBusy = false
                                    }
                                }
                            },
                            enabled = !accountBusy && manualCode.isNotBlank(),
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Text(strings.confirmLogin)
                        }
                    }
                    if (accountError.isNotEmpty()) Text(accountError, color = MaterialTheme.colorScheme.error)
                }

                SectionCard(strings.appearance) {
                    Text(
                        strings.theme,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        ChoiceButton(strings.themeSystem, themeMode == "system", Modifier.weight(1f)) {
                            onThemeModeChange("system")
                        }
                        ChoiceButton(strings.themeLight, themeMode == "light", Modifier.weight(1f)) {
                            onThemeModeChange("light")
                        }
                        ChoiceButton(strings.themeDark, themeMode == "dark", Modifier.weight(1f)) {
                            onThemeModeChange("dark")
                        }
                    }
                    HorizontalDivider()
                    Text(
                        strings.language,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        ChoiceButton(strings.languageSystem, localeMode == "system", Modifier.weight(1f)) {
                            onLocaleChange("system")
                        }
                        ChoiceButton(strings.languageZh, localeMode == "zh", Modifier.weight(1f)) {
                            onLocaleChange("zh")
                        }
                        ChoiceButton(strings.languageEn, localeMode == "en", Modifier.weight(1f)) {
                            onLocaleChange("en")
                        }
                    }
                }

                SectionCard(strings.about) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(12.dp),
                    ) {
                        Image(
                            painter = painterResource(R.drawable.logo),
                            contentDescription = null,
                            modifier = Modifier.size(56.dp),
                        )
                        Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                            Text(
                                strings.appName,
                                style = MaterialTheme.typography.titleMedium,
                                fontWeight = FontWeight.SemiBold,
                            )
                            Text(
                                strings.appSubtitle,
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    }
                    HorizontalDivider()
                    InfoRow(strings.version, "v$appVersion · Dev")
                    InfoRow(strings.license, strings.licenseValue)
                    InfoRow(strings.techStack, strings.techStackValue)
                }

                SectionCard(strings.projectSupport) {
                    Row(
                        modifier = Modifier.fillMaxWidth()
                            .clickable(enabled = !accountBusy && !importBusy && loginMode.isEmpty()) { showDeveloperOptions = true }
                            .padding(vertical = 12.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(developerTitle, modifier = Modifier.weight(1f))
                        Icon(painterResource(R.drawable.ic_chevron_right), null, tint = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                    HorizontalDivider()
                    LinkRow(
                        label = strings.githubLabel,
                        hint = strings.githubHint,
                        modifier = Modifier.clickable {
                            openExternal(context, "https://github.com/LanceC417/yopu-helper")
                        },
                    )
                    HorizontalDivider()
                    LinkRow(
                        label = strings.donateLabel,
                        hint = strings.donateHint,
                        modifier = Modifier.clickable {
                            openExternal(context, "https://github.com/sponsors/LanceC417")
                        },
                    )
                    HorizontalDivider()
                    Text(
                        strings.aboutDesc,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    Text(
                        strings.notices,
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
            if (showDeveloperOptions) {
            SectionCard(strings.accountSection) {
                Text(strings.accountSetupHint, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                Text(
                    when {
                        authMode == AUTH_MODE_SERVICE_ACCOUNT && saConfigured -> strings.saStatusConfigured
                        authMode == AUTH_MODE_SERVICE_ACCOUNT -> strings.saStatusNotConfigured
                        loggedIn -> strings.accountStatusLoggedIn
                        else -> strings.accountStatusLoggedOut
                    },
                    style = MaterialTheme.typography.bodyMedium,
                    fontWeight = FontWeight.Medium,
                    color = MaterialTheme.colorScheme.onSurface,
                )
                Text(
                    if (profileExpiresAt > 0) {
                        strings.profileValidUntil.format(Instant.ofEpochSecond(profileExpiresAt).toString().take(10))
                    } else {
                        strings.accountSetupHint
                    },
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                if (renewal.status == "due" || renewal.status == "expired") {
                    Text(
                        if (renewal.status == "expired") {
                            strings.renewalExpired
                        } else {
                            strings.renewalDue.format(renewal.daysLeft)
                        },
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.error,
                    )
                }

                OutlinedButton(
                    onClick = { pendingClear = "online" },
                    enabled = !accountBusy && onlineReady,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text(strings.clearOnlineCache, maxLines = 1)
                }

                Text(
                    strings.authModeTitle,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    ChoiceButton(
                        strings.authModeService,
                        authMode == AUTH_MODE_SERVICE_ACCOUNT,
                        Modifier.weight(1f),
                    ) {
                        scope.launch {
                            auth.setAuthMode(AUTH_MODE_SERVICE_ACCOUNT)
                            accountError = ""
                            accountMessage = ""
                            refreshAccountState()
                        }
                    }
                    ChoiceButton(
                        strings.authModeOauth,
                        authMode != AUTH_MODE_SERVICE_ACCOUNT,
                        Modifier.weight(1f),
                    ) {
                        scope.launch {
                            auth.setAuthMode("oauth")
                            accountError = ""
                            accountMessage = ""
                            refreshAccountState()
                        }
                    }
                }

                if (authMode == AUTH_MODE_SERVICE_ACCOUNT) {
                    Text(
                        strings.saHint,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    if (saConfigured) {
                        InfoRow(strings.saKeyId, saKeyId)
                        InfoRow(strings.saSubAccount, saSubAccount)
                    }
                    OutlinedTextField(
                        value = appId,
                        onValueChange = { appId = it },
                        label = { Text(strings.saAppIdLabel) },
                        placeholder = { Text(strings.saAppIdPlaceholder) },
                        singleLine = true,
                        enabled = !accountBusy,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        OutlinedButton(
                            onClick = {
                                accountError = ""
                                accountMessage = ""
                                try {
                                    auth.saveAppId(appId)
                                    refreshAccountState()
                                    accountMessage = strings.configSaved
                                } catch (e: Exception) {
                                    accountError = e.message ?: strings.configMissing
                                }
                            },
                            enabled = !accountBusy && appId.isNotBlank(),
                            modifier = Modifier.weight(1f),
                        ) {
                            Text(strings.saveAppId, maxLines = 1)
                        }
                        OutlinedButton(
                            onClick = { saJsonPicker.launch(arrayOf("*/*")) },
                            enabled = !accountBusy,
                            modifier = Modifier.weight(1f),
                        ) {
                            Text(strings.saPickJson, maxLines = 1)
                        }
                    }
                    if (saJsonName.isNotEmpty()) {
                        Text(
                            strings.importSigningSelected.format(saJsonName),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Button(
                            onClick = {
                                val text = saJsonText ?: return@Button
                                scope.launch {
                                    accountBusy = true
                                    accountError = ""
                                    accountMessage = ""
                                    try {
                                        auth.importServiceAccount(text, appId)
                                        saJsonText = null
                                        saJsonName = ""
                                        refreshAccountState()
                                        accountMessage = strings.saImportDone
                                    } catch (e: Exception) {
                                        accountError = e.message ?: strings.saPickFileFailed
                                    } finally {
                                        accountBusy = false
                                    }
                                }
                            },
                            enabled = !accountBusy && saJsonText != null && appId.isNotBlank(),
                            modifier = Modifier.weight(1f),
                        ) {
                            Text(strings.saImport, maxLines = 1)
                        }
                        if (saConfigured) {
                            OutlinedButton(
                                onClick = { pendingClear = "service" },
                                enabled = !accountBusy,
                                modifier = Modifier.weight(1f),
                            ) {
                                Text(strings.saClear, maxLines = 1)
                            }
                        }
                    }
                } else {
                    if (loggedIn) {
                        Text(if (zh) "如需更改登录配置，请先退出华为账号。" else "Sign out to change your login settings.")
                    } else {
                        OutlinedTextField(
                            value = clientId,
                            onValueChange = { clientId = it },
                            label = { Text(strings.oauthClientIdLabel) },
                            placeholder = { Text(strings.oauthClientIdPlaceholder) },
                            singleLine = true,
                            enabled = !accountBusy,
                            modifier = Modifier.fillMaxWidth(),
                        )
                        OutlinedTextField(
                            value = redirectUri,
                            onValueChange = { redirectUri = it },
                            label = { Text(strings.oauthRedirectLabel) },
                            placeholder = { Text(strings.oauthRedirectPlaceholder) },
                            singleLine = true,
                            enabled = !accountBusy,
                            modifier = Modifier.fillMaxWidth(),
                        )
                        OutlinedTextField(
                            value = clientSecret,
                            onValueChange = { clientSecret = it },
                            label = { Text(strings.oauthClientSecretLabel) },
                            placeholder = { Text(strings.oauthClientSecretPlaceholder) },
                            singleLine = true,
                            enabled = !accountBusy,
                            visualTransformation = PasswordVisualTransformation(),
                            modifier = Modifier.fillMaxWidth(),
                        )
                        if (hasClientSecret) {
                            OutlinedButton(
                                onClick = { pendingClear = "secret" },
                                enabled = !accountBusy,
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Text(strings.oauthClearSecret)
                            }
                        }
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            OutlinedButton(
                                onClick = {
                                    accountBusy = true
                                    accountError = ""
                                    accountMessage = ""
                                    try {
                                        auth.saveConfig(clientId, redirectUri, clientSecret, false)
                                        clientSecret = ""
                                        refreshAccountState()
                                        accountMessage = strings.configSaved
                                    } catch (e: Exception) {
                                        accountError = e.message ?: strings.configMissing
                                    } finally {
                                        accountBusy = false
                                    }
                                },
                                enabled = !accountBusy,
                                modifier = Modifier.weight(1f),
                            ) {
                                Text(strings.saveConfig, maxLines = 1)
                            }
                        }

                    }
                }

                if (accountBusy) {
                    LinearProgressIndicator(Modifier.fillMaxWidth())
                }
                if (accountError.isNotEmpty()) {
                    Text(accountError, color = MaterialTheme.colorScheme.error)
                }
                if (accountMessage.isNotEmpty()) {
                    Text(accountMessage, color = MaterialTheme.colorScheme.primary)
                }

                HorizontalDivider()
                Text(
                    if (hdcAvailable) strings.hdcEngineReady else strings.hdcUnavailableTitle,
                    style = MaterialTheme.typography.bodyMedium,
                    fontWeight = FontWeight.Medium,
                    color = if (hdcAvailable) {
                        MaterialTheme.colorScheme.onSurface
                    } else {
                        MaterialTheme.colorScheme.error
                    },
                )
                if (!hdcAvailable) {
                    Text(
                        strings.hdcUnavailableBody,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }

            SectionCard(strings.importSigningTitle) {
                Text(
                    strings.importSigningHint,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                if (importedReady && importedProfileExpiresAt > 0) {
                    // 导入卡片始终展示导入版本自己的有效期，即使当前选中的是尚无缓存的在线来源。
                    Text(
                        strings.importSigningStatus.format(
                            Instant.ofEpochSecond(importedProfileExpiresAt).toString().take(10),
                        ),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.primary,
                    )
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    OutlinedButton(
                        onClick = { p12Picker.launch(arrayOf("*/*")) },
                        enabled = !importBusy,
                        modifier = Modifier.weight(1f),
                    ) {
                        Text(strings.importSigningPickP12, maxLines = 1)
                    }
                    OutlinedButton(
                        onClick = { p7bPicker.launch(arrayOf("*/*")) },
                        enabled = !importBusy,
                        modifier = Modifier.weight(1f),
                    ) {
                        Text(strings.importSigningPickP7b, maxLines = 1)
                    }
                }
                if (p12Name.isNotEmpty()) {
                    Text(
                        strings.importSigningSelected.format(p12Name),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
                if (p7bName.isNotEmpty()) {
                    Text(
                        strings.importSigningSelected.format(p7bName),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
                OutlinedTextField(
                    value = p12Password,
                    onValueChange = { p12Password = it },
                    label = { Text(strings.importSigningPasswordLabel) },
                    placeholder = { Text(strings.importSigningPasswordPlaceholder) },
                    singleLine = true,
                    enabled = !importBusy,
                    visualTransformation = PasswordVisualTransformation(),
                    modifier = Modifier.fillMaxWidth(),
                )
                Button(
                    onClick = {
                        val p12 = p12Path
                        val p7b = p7bPath
                        if (p12 == null || p7b == null || p12Password.isEmpty()) {
                            importError = strings.importSigningMissing
                            return@Button
                        }
                        scope.launch {
                            importBusy = true
                            importError = ""
                            importMessage = ""
                            try {
                                signing.importMaterials(p12, p12Password, p7b)
                                withContext(Dispatchers.IO) {
                                    deleteQuietly(File(p12))
                                    deleteQuietly(File(p7b))
                                }
                                p12Path = null
                                p12Name = ""
                                p7bPath = null
                                p7bName = ""
                                p12Password = ""
                                refreshProfileMeta()
                                importMessage = strings.importSigningDone
                            } catch (e: Exception) {
                                // 失败后不保留私钥容器副本；需要重试时重新选择文件。
                                val a = p12Path
                                val b = p7bPath
                                withContext(Dispatchers.IO) {
                                    deleteQuietly(a?.let { File(it) })
                                    deleteQuietly(b?.let { File(it) })
                                }
                                p12Path = null
                                p7bPath = null
                                p12Name = ""
                                p7bName = ""
                                p12Password = ""
                                importError = e.message ?: strings.signInstallFailed
                            } finally {
                                importBusy = false
                            }
                        }
                    },
                    enabled = !importBusy && p12Path != null && p7bPath != null && p12Password.isNotEmpty(),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text(strings.importSigningButton)
                }
                if (importedReady || onlineReady) {
                    Text(
                        when (activeSource) {
                            SOURCE_IMPORTED -> strings.signingSourceImportedActive
                            SOURCE_ONLINE -> strings.signingSourceOnlineActive
                            else -> strings.signingSourceNoneActive
                        },
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                if (importedReady && activeSource != SOURCE_IMPORTED) {
                    Button(
                        onClick = {
                            try {
                                signing.switchToImported()
                                refreshProfileMeta()
                                importError = ""
                                importMessage = strings.sourceSwitchedImported
                            } catch (e: Exception) {
                                importError = e.message ?: strings.signInstallFailed
                            }
                        },
                        enabled = !importBusy,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text(strings.useImportedMaterials)
                    }
                }
                // 在线是下一次签名的来源选择，不要求已有旧在线缓存；首次申请保留导入材料。
                // 申请失败后仍可再次选择导入来源回退离线。
                if (activeSource == SOURCE_IMPORTED) {
                    OutlinedButton(
                        onClick = {
                            try {
                                signing.switchToOnline()
                                refreshProfileMeta()
                                importError = ""
                                importMessage = strings.sourceSwitchedOnline
                            } catch (e: Exception) {
                                importError = e.message ?: strings.signInstallFailed
                            }
                        },
                        enabled = !importBusy,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text(strings.useOnlineMaterials)
                    }
                }
                if (importedReady) {
                    OutlinedButton(
                        onClick = { pendingClear = "imported" },
                        enabled = !importBusy,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text(strings.importSigningClear)
                    }
                }
                if (importBusy) {
                    LinearProgressIndicator(Modifier.fillMaxWidth())
                }
                if (importError.isNotEmpty()) {
                    Text(importError, color = MaterialTheme.colorScheme.error)
                }
                if (importMessage.isNotEmpty()) {
                    Text(importMessage, color = MaterialTheme.colorScheme.primary)
                }
            }

            }
        }
    }
}

private fun openExternal(context: Context, url: String) {
    runCatching {
        context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url)))
    }
}

@Composable
private fun LinkRow(
    label: String,
    hint: String,
    modifier: Modifier = Modifier,
) {
    Row(
        modifier = modifier
            .fillMaxWidth()
            .padding(vertical = 4.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Column(
            modifier = Modifier.weight(1f),
            verticalArrangement = Arrangement.spacedBy(2.dp),
        ) {
            Text(
                label,
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurface,
            )
            Text(
                hint,
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
        }
        Icon(
            painter = painterResource(R.drawable.ic_chevron_right),
            contentDescription = null,
            tint = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.size(18.dp),
        )
    }
}

@Composable
private fun ChoiceButton(
    label: String,
    selected: Boolean,
    modifier: Modifier = Modifier,
    onClick: () -> Unit,
) {
    val contentPadding = PaddingValues(horizontal = 8.dp, vertical = 8.dp)
    if (selected) {
        Button(onClick = onClick, modifier = modifier, contentPadding = contentPadding) {
            ChoiceLabel(label)
        }
    } else {
        OutlinedButton(onClick = onClick, modifier = modifier, contentPadding = contentPadding) {
            ChoiceLabel(label)
        }
    }
}

@Composable
private fun ChoiceLabel(label: String) {
    Text(
        label,
        fontSize = 13.sp,
        maxLines = 1,
        softWrap = false,
        overflow = TextOverflow.Ellipsis,
    )
}
