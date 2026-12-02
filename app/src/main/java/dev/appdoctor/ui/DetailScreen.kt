@file:OptIn(ExperimentalMaterial3Api::class)

package dev.appdoctor.ui

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.provider.Settings
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.viewmodel.compose.viewModel
import dev.appdoctor.collect.DeviceCollector
import dev.appdoctor.core.Fmt

@Suppress("DEPRECATION")
private fun appLabel(ctx: Context, pkg: String): String = try {
    ctx.packageManager.getApplicationLabel(ctx.packageManager.getApplicationInfo(pkg, 0)).toString()
} catch (e: Exception) {
    pkg
}

@Composable
fun DetailScreen(pkg: String, onBack: () -> Unit, vm: DetailViewModel = viewModel()) {
    LaunchedEffect(pkg) { vm.open(pkg) }
    val ctx = LocalContext.current
    val label = remember(pkg) { appLabel(ctx, pkg) }
    val access = remember(pkg) { DeviceCollector.access(ctx) }
    val ready = vm.pkg == pkg

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(label, maxLines = 1, overflow = TextOverflow.Ellipsis) },
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Назад")
                    }
                }
            )
        }
    ) { padding ->
        LazyColumn(
            modifier = Modifier.padding(padding).fillMaxSize(),
            contentPadding = PaddingValues(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            item {
                Card(Modifier.fillMaxWidth(), colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainerLow)) {
                    Column(Modifier.padding(16.dp)) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            AppIcon(pkg, 52.dp)
                            Spacer(Modifier.width(14.dp))
                            Column(Modifier.weight(1f)) {
                                Text(label, style = MaterialTheme.typography.titleMedium, maxLines = 1, overflow = TextOverflow.Ellipsis)
                                Text(pkg, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            }
                        }
                        Spacer(Modifier.height(12.dp))
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            OutlinedButton(onClick = { launchApp(ctx, pkg) }, modifier = Modifier.weight(1f)) { Text("Открыть") }
                            OutlinedButton(
                                onClick = {
                                    try {
                                        ctx.startActivity(
                                            Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:$pkg"))
                                                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                                        )
                                    } catch (e: Exception) {
                                        toast(ctx, "Не удалось открыть настройки: ${e.message}")
                                    }
                                },
                                modifier = Modifier.weight(1f)
                            ) { Text("Настройки") }
                        }
                    }
                }
            }

            if (!(access.readLogs && access.dump)) {
                item {
                    Card(Modifier.fillMaxWidth(), colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.tertiaryContainer)) {
                        Column(Modifier.padding(16.dp)) {
                            Text("Для причин сбоев нужен доступ к журналам", style = MaterialTheme.typography.titleSmall)
                            Spacer(Modifier.height(4.dp))
                            Text(
                                "Без разрешений READ_LOGS и DUMP Android не показывает историю сбоев чужих приложений, и AppDoctor не станет гадать. " +
                                    "Выдать их можно один раз — см. вкладку «Система» → «Доступ к данным».",
                                style = MaterialTheme.typography.bodySmall
                            )
                        }
                    }
                }
            }

            item {
                Card(Modifier.fillMaxWidth(), colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainerLow)) {
                    Column(Modifier.padding(16.dp)) {
                        Text("Диагностика", style = MaterialTheme.typography.titleMedium)
                        Spacer(Modifier.height(4.dp))
                        Text(
                            "Состояние пакета, совместимость, история завершений процесса, трассировки сбоев и ANR из системных журналов.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        Spacer(Modifier.height(10.dp))
                        Button(onClick = { vm.diagnose() }, enabled = !vm.running && ready, modifier = Modifier.fillMaxWidth()) {
                            Text(if (vm.marker > 0L) "Собрать данные сеанса" else "Запустить диагностику")
                        }
                        Spacer(Modifier.height(14.dp))
                        Text("Воспроизведение проблемы", style = MaterialTheme.typography.titleSmall)
                        Spacer(Modifier.height(4.dp))
                        if (vm.marker > 0L) {
                            Text(
                                "Сеанс начат: ${Fmt.time(vm.marker)}. Повторите проблемные действия в приложении, вернитесь сюда и нажмите «Собрать данные сеанса».",
                                style = MaterialTheme.typography.bodySmall
                            )
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                OutlinedButton(onClick = { vm.startSession(); launchApp(ctx, pkg) }) { Text("Начать заново") }
                                TextButton(onClick = { vm.clearSession() }) { Text("Сбросить") }
                            }
                        } else {
                            Text(
                                "Отметьте момент начала, воспроизведите сбой, вернитесь и соберите данные: в отчёт попадёт только этот период.",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                            Spacer(Modifier.height(8.dp))
                            OutlinedButton(onClick = { vm.startSession(); launchApp(ctx, pkg) }, modifier = Modifier.fillMaxWidth()) {
                                Text("Начать сеанс и открыть приложение")
                            }
                        }
                    }
                }
            }

            if (vm.running) item { BusyCard(vm.progress) }
            val d = vm.diagnosis
            if (ready && d != null) diagnosisItems(d)
        }
    }
}
