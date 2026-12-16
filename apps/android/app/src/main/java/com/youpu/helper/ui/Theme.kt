package com.youpu.helper.ui

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

// 与桌面端、鸿蒙端共用同一套浅色 / 深色色板。
private val LightColors = lightColorScheme(
    primary = Color(0xFF2F7A57),
    onPrimary = Color(0xFFFFFFFF),
    primaryContainer = Color(0xFFE3F2EA),
    onPrimaryContainer = Color(0xFF173B2B),
    secondary = Color(0xFF66736C),
    onSecondary = Color(0xFFFFFFFF),
    secondaryContainer = Color(0xFFE8F0EB),
    onSecondaryContainer = Color(0xFF1C2A22),
    background = Color(0xFFF4F7F4),
    onBackground = Color(0xFF1C2A22),
    surface = Color(0xFFFFFFFF),
    onSurface = Color(0xFF1C2A22),
    surfaceVariant = Color(0xFFE8F0EB),
    onSurfaceVariant = Color(0xFF66736C),
    outline = Color(0xFFDCE5DF),
    outlineVariant = Color(0xFFDCE5DF),
    error = Color(0xFFB3261E),
    onError = Color(0xFFFFFFFF),
    errorContainer = Color(0xFFFCE8E6),
    onErrorContainer = Color(0xFF8A2C2C),
)

private val DarkColors = darkColorScheme(
    primary = Color(0xFF7FD3AA),
    onPrimary = Color(0xFF062B1D),
    primaryContainer = Color(0xFF1A4D37),
    onPrimaryContainer = Color(0xFFD5EFE1),
    secondary = Color(0xFFA5B4AB),
    onSecondary = Color(0xFF1C2A22),
    secondaryContainer = Color(0xFF222C25),
    onSecondaryContainer = Color(0xFFE8F0EB),
    background = Color(0xFF0F1410),
    onBackground = Color(0xFFE8F0EB),
    surface = Color(0xFF171D18),
    onSurface = Color(0xFFE8F0EB),
    surfaceVariant = Color(0xFF222C25),
    onSurfaceVariant = Color(0xFFA5B4AB),
    outline = Color(0xFF33433A),
    outlineVariant = Color(0xFF33433A),
    error = Color(0xFFF2B8B5),
    onError = Color(0xFF5B1F1C),
    errorContainer = Color(0xFF5B1F1C),
    onErrorContainer = Color(0xFFFFDAD6),
)

@Composable
fun YoupuTheme(darkTheme: Boolean, content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = if (darkTheme) DarkColors else LightColors,
        content = content,
    )
}
