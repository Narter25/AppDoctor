@file:OptIn(ExperimentalMaterial3Api::class)

package dev.appdoctor.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.util.LruCache
import android.widget.Toast
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.graphics.drawable.toBitmap
import dev.appdoctor.core.Diagnosis
import dev.appdoctor.core.Finding
import dev.appdoctor.core.RawSection
import dev.appdoctor.core.Severity
import dev.appdoctor.engine.ReportBuilder
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

fun severityColor(s: Severity, dark: Boolean): Color = if (dark) {
    when (s) {
        Severity.CRITICAL -> Color(0xFFFF8A80)
        Severity.WARNING -> Color(0xFFFFB74D)
        Severity.INFO -> Color(0xFF90CAF9)
        Severity.OK -> Color(0xFFA5D6A7)
    }
} else {
    when (s) {
        Severity.CRITICAL -> Color(0xFFB3261E)
        Severity.WARNING -> Color(0xFF9A5B00)
        Severity.INFO -> Color(0xFF1565C0)
        Severity.OK -> Color(0xFF2E7D32)
    }
}

fun toast(ctx: Context, msg: String) {
    Toast.makeText(ctx, msg, Toast.LENGTH_LONG).show()
}

fun copyText(ctx: Context, label: String, text: String) {
    val cm = ctx.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
    cm.setPrimaryClip(ClipData.newPlainText(label, text))
}

fun launchApp(ctx: Context, pkg: String) {
    try {
        val i = ctx.packageManager.getLaunchIntentForPackage(pkg)
        if (i == null) {
            toast(ctx, "У приложения нет значка запуска")
            return
        }
        i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        ctx.startActivity(i)
    } catch (e: Exception) {
        toast(ctx, "Не удалось открыть приложение: ${e.javaClass.simpleName}: ${e.message}")
    }
}

// ----------------------------------------------------------------------- иконки

object IconCache {
    private val cache = LruCache<String, ImageBitmap>(200)

    fun get(pkg: String): ImageBitmap? = cache.get(pkg)

    fun load(ctx: Context, pkg: String): ImageBitmap? = try {
        val bmp = ctx.packageManager.getApplicationIcon(pkg).toBitmap(96, 96).asImageBitmap()
        cache.put(pkg, bmp)
        bmp
    } catch (e: Exception) {
        null
    }
}

@Composable
fun AppIcon(pkg: String, size: Dp = 40.dp) {
    val ctx = LocalContext.current
    val bmp by produceState<ImageBitmap?>(initialValue = IconCache.get(pkg), pkg) {
        if (value == null) value = withContext(Dispatchers.IO) { IconCache.load(ctx, pkg) }
    }
    val b = bmp
    if (b != null) {
        Image(bitmap = b, contentDescription = null, modifier = Modifier.size(size))
    } else {
        Spacer(Modifier.size(size))
    }
}

// ----------------------------------------------------------------------- карточки

@Composable
fun ScreenTitle(title: String, subtitle: String) {
    Column(Modifier.padding(top = 8.dp, bottom = 4.dp)) {
        Text(title, style = MaterialTheme.typography.headlineSmall)
        Text(subtitle, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}

@Composable
fun BusyCard(text: String) {
    Card(Modifier.fillMaxWidth(), colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.primaryContainer)) {
        Row(Modifier.padding(16.dp), verticalAlignment = Alignment.CenterVertically) {
            CircularProgressIndicator(Modifier.size(24.dp), strokeWidth = 3.dp)
            Spacer(Modifier.width(16.dp))
            Text(text.ifBlank { "Выполняется…" }, style = MaterialTheme.typography.bodyMedium)
        }
    }
}

@Composable
fun MonoLines(lines: List<String>) {
    Surface(
        color = MaterialTheme.colorScheme.surfaceContainerHighest,
        shape = RoundedCornerShape(8.dp),
        modifier = Modifier.fillMaxWidth()
    ) {
        SelectionContainer {
            Column(Modifier.padding(10.dp)) {
                for (l in lines) {
                    Text(l, fontFamily = FontFamily.Monospace, fontSize = 12.sp, lineHeight = 16.sp)
                }
            }
        }
    }
}

@Composable
fun FindingCard(f: Finding) {
    val dark = isSystemInDarkTheme()
    val color = severityColor(f.severity, dark)
    var open by rememberSaveable(f.title, f.severity.name) { mutableStateOf(f.severity == Severity.CRITICAL) }

    Card(
        modifier = Modifier.fillMaxWidth().clickable { open = !open },
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainerLow)
    ) {
        Row(Modifier.height(IntrinsicSize.Min)) {
            Box(Modifier.width(5.dp).fillMaxHeight().background(color))
            Column(Modifier.weight(1f).padding(horizontal = 14.dp, vertical = 12.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(f.severity.label, color = color, style = MaterialTheme.typography.labelMedium, fontWeight = FontWeight.SemiBold)
                    Spacer(Modifier.width(8.dp))
                    Text(f.confidence.label, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
                Spacer(Modifier.height(4.dp))
                Text(f.title, style = MaterialTheme.typography.titleMedium)

                if (open) {
                    if (f.facts.isNotEmpty()) {
                        Spacer(Modifier.height(10.dp))
                        Text("Факты", style = MaterialTheme.typography.labelLarge, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        Spacer(Modifier.height(4.dp))
                        MonoLines(f.facts)
                    }
                    if (f.meaning.isNotBlank()) {
                        Spacer(Modifier.height(10.dp))
                        Text("Что это значит", style = MaterialTheme.typography.labelLarge, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        SelectionContainer { Text(f.meaning, style = MaterialTheme.typography.bodyMedium) }
                    }
                    if (f.action.isNotBlank()) {
                        Spacer(Modifier.height(10.dp))
                        Text("Что делать", style = MaterialTheme.typography.labelLarge, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        SelectionContainer { Text(f.action, style = MaterialTheme.typography.bodyMedium) }
                    }
                    if (f.source.isNotBlank()) {
                        Spacer(Modifier.height(8.dp))
                        Text("Источник данных: ${f.source}", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                } else if (f.facts.isNotEmpty()) {
                    Spacer(Modifier.height(2.dp))
                    Text(
                        f.facts.first(),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = 2,
                        overflow = androidx.compose.ui.text.style.TextOverflow.Ellipsis
                    )
                }
            }
        }
    }
}

@Composable
fun SummaryCard(d: Diagnosis) {
    val dark = isSystemInDarkTheme()
    val crit = d.count(Severity.CRITICAL)
    val warn = d.count(Severity.WARNING)
    val sev: Severity
    val text: String
    if (crit > 0) {
        sev = Severity.CRITICAL
        text = "Критичных находок: $crit"
    } else if (warn > 0) {
        sev = Severity.WARNING
        text = "Требует внимания: $warn"
    } else {
        sev = Severity.OK
        text = "Явных проблем не найдено"
    }
    val c = severityColor(sev, dark)
    Card(Modifier.fillMaxWidth(), colors = CardDefaults.cardColors(containerColor = c.copy(alpha = 0.14f))) {
        Column(Modifier.padding(16.dp)) {
            Text(d.title, style = MaterialTheme.typography.labelLarge, color = MaterialTheme.colorScheme.onSurfaceVariant)
            Spacer(Modifier.height(2.dp))
            Text(text, style = MaterialTheme.typography.titleLarge, color = c, fontWeight = FontWeight.SemiBold)
            Spacer(Modifier.height(2.dp))
            Text(
                "Всего выводов: ${d.findings.size} · дата: ${dev.appdoctor.core.Fmt.time(d.createdAt)}",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
    }
}

@Composable
fun RawSectionCard(s: RawSection) {
    var open by rememberSaveable(s.title) { mutableStateOf(false) }
    Card(
        modifier = Modifier.fillMaxWidth().clickable { open = !open },
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainerLow)
    ) {
        Column(Modifier.padding(14.dp)) {
            Text((if (open) "▾ " else "▸ ") + s.title, style = MaterialTheme.typography.titleSmall)
            if (open) {
                Spacer(Modifier.height(8.dp))
                MonoLines(s.lines)
            }
        }
    }
}

@Composable
fun ReportButtons(d: Diagnosis) {
    val ctx = LocalContext.current
    Column(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Button(
            onClick = {
                try {
                    ReportBuilder.share(ctx, d)
                } catch (e: Exception) {
                    toast(ctx, "Не удалось поделиться отчётом: ${e.message}")
                }
            },
            modifier = Modifier.fillMaxWidth()
        ) { Text("Поделиться отчётом") }
        OutlinedButton(
            onClick = {
                copyText(ctx, "AppDoctor", ReportBuilder.summary(d))
                toast(ctx, "Сводка скопирована")
            },
            modifier = Modifier.fillMaxWidth()
        ) { Text("Копировать краткую сводку") }
    }
}

/** Выводы, технические данные и кнопки отчёта — одинаково для всех экранов. */
fun LazyListScope.diagnosisItems(d: Diagnosis) {
    item { SummaryCard(d) }
    items(d.sorted) { FindingCard(it) }
    if (d.raw.isNotEmpty()) {
        item {
            Text("Технические данные", style = MaterialTheme.typography.titleMedium, modifier = Modifier.padding(top = 8.dp))
        }
        items(d.raw) { RawSectionCard(it) }
    }
    item { ReportButtons(d) }
}
