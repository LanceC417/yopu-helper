package com.yopu.helper.ui

import android.content.Context
import android.content.pm.PackageManager
import android.graphics.Color as AndroidColor
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.compose.BackHandler
import androidx.activity.compose.LocalActivity
import androidx.activity.enableEdgeToEdge
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.Spacer
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.ViewModelStoreOwner
import com.yopu.helper.R
import com.yopu.helper.hdc.NativeHdcClient
import com.yopu.helper.service.AuthService
import com.yopu.helper.service.SigningService
import kotlinx.coroutines.delay

private const val SPLASH_HOLD_MS = 1000L
private const val SPLASH_FADE_MS = 280

@Composable
fun YopuApp() {
    val context = LocalContext.current
    val activity = LocalActivity.current
    val prefs = remember { context.getSharedPreferences("yopu_settings", Context.MODE_PRIVATE) }

    val configuration = LocalConfiguration.current
    val systemLocale = if (configuration.locales[0].language.startsWith("zh")) "zh" else "en"
    var themeMode by rememberSaveable {
        mutableStateOf(prefs.getString("theme_mode", null) ?: "system")
    }
    var localeMode by rememberSaveable {
        mutableStateOf(prefs.getString("locale_mode", null) ?: "system")
    }
    val effectiveLocaleMode = if (localeMode == "zh" || localeMode == "en") localeMode else "system"
    val localeTag = if (effectiveLocaleMode == "system") systemLocale else effectiveLocaleMode
    val hdc = remember { NativeHdcClient(context) }
    val hdcAvailable = hdc.available
    val auth = remember { AuthService(context, hdc).also { runCatching { it.init() } } }
    val signing = remember { SigningService(context, hdc, auth) }
    // 状态提升到 ViewModel：设置页返回、重建时保留 device/hap/logs。
    val vm = remember(activity) {
        (activity as? ViewModelStoreOwner)?.let {
            ViewModelProvider(it)[HelperViewModel::class.java]
        } ?: HelperViewModel()
    }

    val darkTheme = when (themeMode) {
        "dark" -> true
        "light" -> false
        else -> isSystemInDarkTheme()
    }
    val strings = stringsFor(localeTag)

    LaunchedEffect(darkTheme) {
        val host = activity as? ComponentActivity ?: return@LaunchedEffect
        host.enableEdgeToEdge(
            statusBarStyle = SystemBarStyle.auto(AndroidColor.TRANSPARENT, AndroidColor.TRANSPARENT) {
                darkTheme
            },
            navigationBarStyle = SystemBarStyle.auto(AndroidColor.TRANSPARENT, AndroidColor.TRANSPARENT) {
                darkTheme
            },
        )
    }

    val appVersion = remember(context) {
        runCatching {
            context.packageManager
                .getPackageInfo(context.packageName, PackageManager.PackageInfoFlags.of(0))
                .versionName
        }.getOrNull() ?: "0.1.0"
    }

    var showSettings by rememberSaveable { mutableStateOf(false) }
    var splashVisible by remember { mutableStateOf(true) }
    var splashLeaving by remember { mutableStateOf(false) }

    LaunchedEffect(Unit) {
        delay(SPLASH_HOLD_MS)
        splashLeaving = true
        delay(SPLASH_FADE_MS.toLong())
        splashVisible = false
    }
    BackHandler(enabled = splashVisible) {
        // 启动页至少展示 1 秒，期间不响应返回跳过
    }

    YopuTheme(darkTheme = darkTheme) {
        Box(Modifier.fillMaxSize()) {
            if (showSettings) {
                SettingsScreen(
                    strings = strings,
                    themeMode = themeMode,
                    localeMode = effectiveLocaleMode,
                    hdcAvailable = hdcAvailable,
                    auth = auth,
                    signing = signing,
                    appVersion = appVersion,
                    onThemeModeChange = { value ->
                        themeMode = value
                        prefs.edit().putString("theme_mode", value).apply()
                    },
                    onLocaleChange = { value ->
                        localeMode = value
                        prefs.edit().putString("locale_mode", value).apply()
                    },
                    onSignOut = {
                        vm.connectSeq++
                        vm.clearTarget()
                        vm.addressState.value = ""
                        vm.messageState.value = null
                        vm.errorState.value = null
                    },
                    onBack = { showSettings = false },
                )
            } else {
                HelperScreen(
                    strings = strings,
                    hdc = hdc,
                    auth = auth,
                    signing = signing,
                    vm = vm,
                    onOpenSettings = { showSettings = true },
                )
            }

            AnimatedVisibility(
                visible = splashVisible && !splashLeaving,
                enter = fadeIn(tween(150)),
                exit = fadeOut(tween(SPLASH_FADE_MS)),
                modifier = Modifier.fillMaxSize(),
            ) {
                SplashOverlay(strings)
            }
        }
    }
}

@Composable
private fun SplashOverlay(strings: AppStrings) {
    val interaction = remember { MutableInteractionSource() }
    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background)
            .clickable(interactionSource = interaction, indication = null, onClick = {}),
        verticalArrangement = Arrangement.Center,
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Image(
            painter = painterResource(R.drawable.logo),
            contentDescription = null,
            modifier = Modifier.size(108.dp),
        )
        Spacer(Modifier.height(14.dp))
        Text(
            strings.appName,
            style = MaterialTheme.typography.titleLarge,
            fontWeight = FontWeight.Bold,
            color = MaterialTheme.colorScheme.onBackground,
        )
        Spacer(Modifier.height(4.dp))
        Text(
            strings.appSubtitle,
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }
}
