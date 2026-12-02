package dev.appdoctor.ui

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.provider.Settings
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LifecycleEventEffect
import androidx.lifecycle.viewmodel.compose.viewModel
import dev.appdoctor.BuildConfig
import dev.appdoctor.collect.AccessState

private fun openSettings(ctx: Context, intent: Intent) {
    try {
        intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        ctx.startActivity(intent)
    } catch (e: Exception) {
        toast(ctx, "Не удалось открыть настройки: ${e.message}")
    }
}

@Composable
fun SystemScreen(vm: SystemViewModel = viewModel()) {
    val ctx = LocalContext.current
    LifecycleEventEffect(Lifecycle.Event.ON_RESUME) { vm.refresh() }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        item {
            ScreenTitle("Система и доступ", "Состояние устройства и права, которые открывают причины сбоев")
        }
        val acc = vm.access
        if (acc != null) item { AccessCard(acc) }
        if (vm.loading && vm.diagnosis == null) item { BusyCard("Сбор данных об устройстве…") }
        val d = vm.diagnosis
        if (d != null) diagnosisItems(d)
        item { AboutCard(vm.lastCrash) }
    }
}

@Composable
private fun AccessCard(acc: AccessState) {
    val ctx = LocalContext.current
    val cmd = "adb shell pm grant ${ctx.packageName} android.permission.READ_LOGS\n" +
        "adb shell pm grant ${ctx.packageName} android.permission.DUMP"

    fun mark(ok: Boolean) = if (ok) "✔" else "✖"

    Card(Modifier.fillMaxWidth(), colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainerLow)) {
        Column(Modifier.padding(16.dp)) {
            Text("Доступ к данным", style = MaterialTheme.typography.titleMedium)
            Spacer(Modifier.height(4.dp))
            Text(
                "Без этих прав система не показывает приложению историю сбоев других приложений. AppDoctor не делает выводов о причине без таких данных.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            Spacer(Modifier.height(10.dp))
            MonoLines(
                listOf(
                    "${mark(acc.readLogs)} READ_LOGS — системный журнал и DropBox (трассировки сбоев и ANR)",
                    "${mark(acc.dump)} DUMP — история завершений процессов (ApplicationExitInfo)",
                    "${mark(acc.usageAccess)} Статистика использования — сеансы, размер данных и кэша",
                    "${mark(acc.canInstallApks)} Установка APK — тестовая установка с кодом отказа"
                )
            )
            Spacer(Modifier.height(12.dp))
            if (!acc.usageAccess) {
                OutlinedButton(
                    onClick = { openSettings(ctx, Intent(Settings.ACTION_USAGE_ACCESS_SETTINGS)) },
                    modifier = Modifier.fillMaxWidth()
                ) { Text("Открыть «Доступ к данным об использовании»") }
                Spacer(Modifier.height(8.dp))
            }
            if (!acc.canInstallApks) {
                OutlinedButton(
                    onClick = {
                        openSettings(
                            ctx,
                            Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES, Uri.parse("package:${ctx.packageName}"))
                        )
                    },
                    modifier = Modifier.fillMaxWidth()
                ) { Text("Разрешить установку APK из AppDoctor") }
                Spacer(Modifier.height(8.dp))
            }
            if (!acc.readLogs || !acc.dump) {
                Text("Выдача READ_LOGS и DUMP (один раз)", style = MaterialTheme.typography.titleSmall)
                Spacer(Modifier.height(4.dp))
                MonoLines(cmd.lines())
                Spacer(Modifier.height(6.dp))
                Text(
                    "Компьютер не нужен: включите «Отладку по Wi-Fi» (Параметры → Для разработчиков), затем выполните команды в Termux с пакетом android-tools на этом же телефоне. Пошаговая инструкция — в README проекта.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                Spacer(Modifier.height(8.dp))
                Button(
                    onClick = {
                        copyText(ctx, "ADB", cmd)
                        toast(ctx, "Команды скопированы")
                    },
                    modifier = Modifier.fillMaxWidth()
                ) { Text("Скопировать команды") }
            }
        }
    }
}

@Composable
private fun AboutCard(lastCrash: String?) {
    val ctx = LocalContext.current
    Card(Modifier.fillMaxWidth(), colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainerLow)) {
        Column(Modifier.padding(16.dp)) {
            Text("О приложении", style = MaterialTheme.typography.titleMedium)
            Spacer(Modifier.height(4.dp))
            Text("AppDoctor ${BuildConfig.VERSION_NAME}", style = MaterialTheme.typography.bodyMedium)
            Spacer(Modifier.height(4.dp))
            Text(
                "Приложение ничего не отправляет в интернет само: сеть используется только в проверках, которые вы запускаете. Отчёты вы отправляете сами; в них скрываются e-mail, адреса локальной сети и параметры ссылок.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            if (lastCrash != null) {
                Spacer(Modifier.height(10.dp))
                Text("Последний сбой самого AppDoctor", style = MaterialTheme.typography.titleSmall)
                Spacer(Modifier.height(4.dp))
                MonoLines(lastCrash.lines().take(25))
                Spacer(Modifier.height(8.dp))
                OutlinedButton(
                    onClick = {
                        copyText(ctx, "AppDoctor crash", lastCrash)
                        toast(ctx, "Скопировано")
                    },
                    modifier = Modifier.fillMaxWidth()
                ) { Text("Скопировать текст сбоя") }
            }
        }
    }
}
