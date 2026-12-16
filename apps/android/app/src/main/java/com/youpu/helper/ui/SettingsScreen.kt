package com.youpu.helper.ui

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
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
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
import com.youpu.helper.R
import com.youpu.helper.service.AUTH_MODE_SERVICE_ACCOUNT
import com.youpu.helper.service.AuthService
import com.youpu.helper.service.PollOutcome
import com.youpu.helper.service.SigningService
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File
import java.time.Instant

private data class SelectedFile(val file: File, val displayName: String)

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
    val target = File(dir, forcedName)
    resolver.openInputStream(uri)?.use { input ->
        target.outputStream().use { output -> input.copyTo(output, 128 * 1024) }
    } ?: throw IllegalStateException("无法读取选择的文件。")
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
    onBack: () -> Unit,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()

    var loggedIn by remember { mutableStateOf(auth.isLoggedIn()) }
    var authMode by remember { mutableStateOf(auth.getAuthMode()) }
    var clientId by remember { mutableStateOf(auth.getClientId()) }
    var redirectUri by remember { mutableStateOf(auth.getRedirectUri()) }
    var clientSecret by remember { mutableStateOf("") }
    var hasClientSecret by remember { mutableStateOf(auth.hasClientSecret()) }
    var saConfigured by remember { mutableStateOf(auth.isServiceAccountConfigured()) }
    var saKeyId by remember { mutableStateOf(auth.getServiceAccountKeyId()) }
    var saSubAccount by remember { mutableStateOf(auth.getServiceAccountSubAccount()) }
    var appId by remember { mutableStateOf(auth.getAppId()) }
    var saJsonPath by remember { mutableStateOf<String?>(null) }
    var saJsonName by remember { mutableStateOf("") }
    var profileExpiresAt by remember {
        mutableStateOf(auth.getMeta("signing_profile_expires_at", "0").toLongOrNull() ?: 0L)
    }
    var accountBusy by remember { mutableStateOf(false) }
    var waitingLogin by remember { mutableStateOf(false) }
    var loginMode by remember { mutableStateOf("") }
    var manualCode by remember { mutableStateOf("") }
    var accountError by remember { mutableStateOf("") }
    var accountMessage by remember { mutableStateOf("") }

    var importedReady by remember { mutableStateOf(signing.isImportedReady()) }
    var p12Path by remember { mutableStateOf<String?>(null) }
    var p12Name by remember { mutableStateOf("") }
    var p7bPath by remember { mutableStateOf<String?>(null) }
    var p7bName by remember { mutableStateOf("") }
    var p12Password by remember { mutableStateOf("") }
    var importBusy by remember { mutableStateOf(false) }
    var importError by remember { mutableStateOf("") }
    var importMessage by remember { mutableStateOf("") }

    fun refreshProfileMeta() {
        profileExpiresAt = auth.getMeta("signing_profile_expires_at", "0").toLongOrNull() ?: 0L
        importedReady = signing.isImportedReady()
    }

    fun refreshAccountState() {
        loggedIn = auth.isLoggedIn()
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
                    copySelected(context, uri, "imported", "service-account.json")
                }
                saJsonPath = picked.file.absolutePath
                saJsonName = picked.displayName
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
                    copySelected(context, uri, "imported", "source.p12")
                }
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
                    copySelected(context, uri, "imported", "source.p7b")
                }
                p7bPath = picked.file.absolutePath
                p7bName = picked.displayName
            } catch (e: Exception) {
                importError = e.message ?: strings.saPickFileFailed
            }
        }
    }

    LaunchedEffect(waitingLogin) {
        while (waitingLogin) {
            delay(700)
            if (!waitingLogin) break
            val outcome = runCatching { auth.pollLogin() }.getOrElse {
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
                    accountError = outcome.message.ifEmpty { strings.signInstallFailed }
                    accountMessage = ""
                }
            }
        }
    }

    val renewal = signing.renewalStatus()

    Scaffold(
        topBar = {
            TopAppBar(
                title = {
                    Text(
                        strings.settingsTitle,
                        fontWeight = FontWeight.SemiBold,
                        modifier = Modifier.padding(start = 4.dp),
                    )
                },
                navigationIcon = {
                    IconButton(onClick = onBack) {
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
                .verticalScroll(rememberScrollState())
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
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
            }

            SectionCard(strings.language) {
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

            SectionCard(strings.accountSection) {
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
                                val path = saJsonPath ?: return@Button
                                scope.launch {
                                    accountBusy = true
                                    accountError = ""
                                    accountMessage = ""
                                    try {
                                        val text = withContext(Dispatchers.IO) { File(path).readText() }
                                        auth.importServiceAccount(text, appId)
                                        withContext(Dispatchers.IO) { File(path).delete() }
                                        saJsonPath = null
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
                            enabled = !accountBusy && saJsonPath != null && appId.isNotBlank(),
                            modifier = Modifier.weight(1f),
                        ) {
                            Text(strings.saImport, maxLines = 1)
                        }
                        if (saConfigured) {
                            OutlinedButton(
                                onClick = {
                                    auth.clearServiceAccount()
                                    accountError = ""
                                    accountMessage = strings.configSaved
                                    refreshAccountState()
                                },
                                enabled = !accountBusy,
                                modifier = Modifier.weight(1f),
                            ) {
                                Text(strings.saClear, maxLines = 1)
                            }
                        }
                    }
                } else {
                    if (loggedIn) {
                        OutlinedButton(
                            onClick = {
                                scope.launch {
                                    accountBusy = true
                                    accountError = ""
                                    accountMessage = ""
                                    try {
                                        auth.logout()
                                        refreshAccountState()
                                        waitingLogin = false
                                        loginMode = ""
                                        manualCode = ""
                                        accountMessage = strings.logoutDone
                                    } catch (e: Exception) {
                                        accountError = e.message ?: strings.signInstallFailed
                                    } finally {
                                        accountBusy = false
                                    }
                                }
                            },
                            enabled = !accountBusy,
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Text(strings.signOut)
                        }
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
                                onClick = {
                                    accountError = ""
                                    accountMessage = ""
                                    try {
                                        auth.saveConfig(clientId, redirectUri, "", true)
                                        clientSecret = ""
                                        refreshAccountState()
                                        accountMessage = strings.configSaved
                                    } catch (e: Exception) {
                                        accountError = e.message ?: strings.configMissing
                                    }
                                },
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
                            Button(
                                onClick = {
                                    accountBusy = true
                                    accountError = ""
                                    accountMessage = ""
                                    try {
                                        val mode = auth.beginLogin()
                                        loginMode = mode
                                        manualCode = ""
                                        if (mode == "auto") {
                                            waitingLogin = true
                                            accountMessage = strings.signingInWaiting
                                        } else {
                                            waitingLogin = false
                                            accountMessage = ""
                                        }
                                    } catch (e: Exception) {
                                        waitingLogin = false
                                        accountError = e.message ?: strings.configMissing
                                    } finally {
                                        accountBusy = false
                                    }
                                },
                                enabled = !accountBusy && !waitingLogin,
                                modifier = Modifier.weight(1f),
                            ) {
                                Text(strings.signInHuawei, maxLines = 1)
                            }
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
                                        accountError = ""
                                        accountMessage = ""
                                        auth.cancelLogin()
                                    },
                                ) {
                                    Text(strings.cancel)
                                }
                            }
                        } else if (loginMode == "manual") {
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
                if (importedReady) {
                    Text(
                        strings.importSigningStatus.format(
                            Instant.ofEpochSecond(profileExpiresAt).toString().take(10),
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
                                    File(p12).delete()
                                    File(p7b).delete()
                                }
                                p12Path = null
                                p12Name = ""
                                p7bPath = null
                                p7bName = ""
                                p12Password = ""
                                refreshProfileMeta()
                                importMessage = strings.importSigningDone
                            } catch (e: Exception) {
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
                if (importedReady) {
                    OutlinedButton(
                        onClick = {
                            importError = ""
                            importMessage = ""
                            signing.clearImported()
                            refreshProfileMeta()
                        },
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
                HorizontalDivider()
                LinkRow(
                    label = strings.githubLabel,
                    hint = strings.githubHint,
                    modifier = Modifier.clickable {
                        openExternal(context, "https://github.com/LanceC417/youpu-helper")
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
