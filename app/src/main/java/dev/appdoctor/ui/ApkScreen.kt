package dev.appdoctor.ui

import android.content.Intent
import android.net.Uri
import android.provider.Settings
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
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
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import dev.appdoctor.core.Confidence
import dev.appdoctor.core.Finding
import dev.appdoctor.core.Severity
import dev.appdoctor.engine.Rules
import dev.appdoctor.install.InstallBus

@Composable
fun ApkScreen(vm: ApkViewModel = viewModel()) {
    val ctx = LocalContext.current
    val picker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) vm.analyze(uri)
    }
    val outcome by InstallBus.state.collectAsStateWithLifecycle()

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        item {
            ScreenTitle("Установка APK", "Проверка файла до установки и точный код отказа системы, если установка не удалась")
        }
        item {
            Card(Modifier.fillMaxWidth(), colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainerLow)) {
                Column(Modifier.padding(16.dp)) {
                    Text("Файл APK", style = MaterialTheme.typography.titleMedium)
                    Spacer(Modifier.height(4.dp))
                    Text(
                        "Проверяются целостность архива, разбор системой, подпись, совместимость с устройством, конфликты с установленными приложениями и свободное место. Файл копируется в кэш AppDoctor и никуда не отправляется.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    Spacer(Modifier.height(10.dp))
                    Button(
                        onClick = { picker.launch(arrayOf("*/*")) },
                        enabled = !vm.busy,
                        modifier = Modifier.fillMaxWidth()
                    ) { Text("Выбрать файл (.apk, .apks, .xapk)") }
                }
            }
        }
        if (vm.busy) item { BusyCard(vm.status) }

        val err = vm.error
        if (err != null) {
            item {
                FindingCard(
                    Finding(
                        Severity.CRITICAL, Confidence.CONFIRMED, "Файл не удалось прочитать",
                        listOf(err),
                        "Система не дала прочитать выбранный файл или не хватило места для анализа.",
                        "Выберите файл заново или освободите место.", "ContentResolver"
                    )
                )
            }
        }

        val r = vm.report
        if (r != null && r.installable) {
            item {
                Card(Modifier.fillMaxWidth(), colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainerLow)) {
                    Column(Modifier.padding(16.dp)) {
                        Text("Тестовая установка", style = MaterialTheme.typography.titleMedium)
                        Spacer(Modifier.height(4.dp))
                        Text(
                            "Если установка не удастся, система вернёт код отказа, и он будет расшифрован ниже. Для первой установки понадобится разрешить установку из AppDoctor.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        Spacer(Modifier.height(10.dp))
                        Button(
                            onClick = {
                                try {
                                    if (!ctx.packageManager.canRequestPackageInstalls()) {
                                        ctx.startActivity(
                                            Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES, Uri.parse("package:${ctx.packageName}"))
                                                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                                        )
                                        toast(ctx, "Разрешите установку и вернитесь, затем нажмите «Установить» ещё раз")
                                    } else {
                                        vm.install()
                                    }
                                } catch (e: Exception) {
                                    toast(ctx, "Не удалось начать установку: ${e.message}")
                                }
                            },
                            modifier = Modifier.fillMaxWidth()
                        ) { Text("Установить") }
                    }
                }
            }
        }

        val ie = vm.installError
        if (ie != null) {
            item {
                FindingCard(
                    Finding(
                        Severity.CRITICAL, Confidence.CONFIRMED, "Не удалось даже передать пакет установщику",
                        listOf(ie),
                        "Ошибка произошла до ответа системы: при создании сеанса установки или записи файла.",
                        "", "PackageInstaller"
                    )
                )
            }
        }
        val o = outcome
        if (o != null) item { FindingCard(Rules.installOutcome(o)) }

        val d = vm.diagnosis
        if (d != null) diagnosisItems(d)
    }
}
