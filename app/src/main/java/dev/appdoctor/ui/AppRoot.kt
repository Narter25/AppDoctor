@file:OptIn(ExperimentalMaterial3Api::class)

package dev.appdoctor.ui

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier

private class TabSpec(val mark: String, val label: String)

private val TABS = listOf(
    TabSpec("📱", "Приложения"),
    TabSpec("🌐", "Сеть"),
    TabSpec("📦", "APK"),
    TabSpec("⚙️", "Система")
)

@Composable
fun AppRoot() {
    var tab by rememberSaveable { mutableStateOf(0) }
    var openPkg by rememberSaveable { mutableStateOf<String?>(null) }
    val current = openPkg

    if (current != null) {
        BackHandler { openPkg = null }
        DetailScreen(pkg = current, onBack = { openPkg = null })
    } else {
        Scaffold(
            bottomBar = {
                NavigationBar {
                    TABS.forEachIndexed { index, spec ->
                        NavigationBarItem(
                            selected = tab == index,
                            onClick = { tab = index },
                            icon = { Text(spec.mark) },
                            label = { Text(spec.label) }
                        )
                    }
                }
            }
        ) { padding ->
            Box(Modifier.padding(padding).fillMaxSize()) {
                when (tab) {
                    0 -> AppsScreen(onOpen = { openPkg = it })
                    1 -> NetworkScreen()
                    2 -> ApkScreen()
                    else -> SystemScreen()
                }
            }
        }
    }
}
