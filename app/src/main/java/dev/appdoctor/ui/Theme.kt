package dev.appdoctor.ui

import android.os.Build
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.dynamicDarkColorScheme
import androidx.compose.material3.dynamicLightColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext

private val LightScheme = lightColorScheme(
    primary = Color(0xFF0B5C66),
    onPrimary = Color(0xFFFFFFFF),
    primaryContainer = Color(0xFFBDEBF0),
    onPrimaryContainer = Color(0xFF00363B),
    secondary = Color(0xFF4A6367),
    background = Color(0xFFF6FAFB),
    surface = Color(0xFFF6FAFB)
)

private val DarkScheme = darkColorScheme(
    primary = Color(0xFF5CC8D1),
    onPrimary = Color(0xFF00363B),
    primaryContainer = Color(0xFF004F56),
    onPrimaryContainer = Color(0xFFBDEBF0),
    secondary = Color(0xFFB1CBCF),
    background = Color(0xFF0E1416),
    surface = Color(0xFF0E1416)
)

@Composable
fun AppDoctorTheme(content: @Composable () -> Unit) {
    val dark = isSystemInDarkTheme()
    val ctx = LocalContext.current
    val scheme = when {
        Build.VERSION.SDK_INT >= 31 -> if (dark) dynamicDarkColorScheme(ctx) else dynamicLightColorScheme(ctx)
        dark -> DarkScheme
        else -> LightScheme
    }
    MaterialTheme(colorScheme = scheme, content = content)
}
