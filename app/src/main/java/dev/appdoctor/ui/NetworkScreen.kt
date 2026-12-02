package dev.appdoctor.ui

import android.content.ClipboardManager
import android.content.Context
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.lifecycle.viewmodel.compose.viewModel

@Composable
fun NetworkScreen(vm: NetworkViewModel = viewModel()) {
    val ctx = LocalContext.current
    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        item {
            ScreenTitle("Сеть и загрузки", "Пошаговая проверка DNS → TCP → TLS → HTTP показывает, на каком этапе ломается скачивание")
        }
        item {
            Card(Modifier.fillMaxWidth(), colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainerLow)) {
                Column(Modifier.padding(16.dp)) {
                    Text("Ссылка на файл", style = MaterialTheme.typography.titleMedium)
                    Spacer(Modifier.height(8.dp))
                    OutlinedTextField(
                        value = vm.url,
                        onValueChange = { vm.url = it },
                        label = { Text("https://…") },
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri),
                        modifier = Modifier.fillMaxWidth(),
                        maxLines = 3
                    )
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        TextButton(onClick = {
                            val text = try {
                                val cm = ctx.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                                val clip = cm.primaryClip
                                if (clip != null && clip.itemCount > 0) clip.getItemAt(0).coerceToText(ctx).toString() else null
                            } catch (e: Exception) {
                                null
                            }
                            if (!text.isNullOrBlank()) vm.url = text.trim() else toast(ctx, "Буфер обмена пуст")
                        }) { Text("Вставить из буфера") }
                    }
                    Button(
                        onClick = { vm.checkLink() },
                        enabled = !vm.running && vm.url.length > 8,
                        modifier = Modifier.fillMaxWidth()
                    ) { Text("Проверить ссылку") }
                    Spacer(Modifier.height(8.dp))
                    OutlinedButton(
                        onClick = { vm.checkDownloader() },
                        enabled = !vm.running && vm.url.length > 8,
                        modifier = Modifier.fillMaxWidth()
                    ) { Text("Тест системного загрузчика (20 с)") }
                    Spacer(Modifier.height(6.dp))
                    Text(
                        "Тест загрузчика на 20 секунд скачивает файл через DownloadManager и возвращает его код причины; файл затем удаляется.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
        }
        item {
            Card(Modifier.fillMaxWidth(), colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainerLow)) {
                Column(Modifier.padding(16.dp)) {
                    Text("Google Play не скачивает", style = MaterialTheme.typography.titleMedium)
                    Spacer(Modifier.height(4.dp))
                    Text(
                        "Проверит DNS, соединение и TLS для узлов Google Play, проверку выхода в интернет и часы устройства.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    Spacer(Modifier.height(10.dp))
                    Button(onClick = { vm.checkPlay() }, enabled = !vm.running, modifier = Modifier.fillMaxWidth()) {
                        Text("Проверить Google Play")
                    }
                }
            }
        }
        if (vm.running) item { BusyCard(vm.progress) }
        val d = vm.diagnosis
        if (d != null) diagnosisItems(d)
    }
}
