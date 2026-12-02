package dev.appdoctor.engine

import android.content.ClipData
import android.content.Context
import android.content.Intent
import android.os.Build
import androidx.core.content.FileProvider
import dev.appdoctor.BuildConfig
import dev.appdoctor.core.Diagnosis
import dev.appdoctor.core.Fmt
import dev.appdoctor.core.Redactor
import dev.appdoctor.core.Severity
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

object ReportBuilder {

    fun markdown(d: Diagnosis): String {
        val sb = StringBuilder()
        sb.append("# AppDoctor — ").append(d.title).append("\n\n")
        sb.append("Дата: ").append(Fmt.time(d.createdAt)).append("\n")
        sb.append("Устройство: ").append(Build.MANUFACTURER).append(' ').append(Build.MODEL)
            .append(", Android ").append(Build.VERSION.RELEASE).append(" (API ").append(Build.VERSION.SDK_INT).append(")\n")
        sb.append("ABI: ").append(Build.SUPPORTED_ABIS.joinToString(", ")).append("\n")
        sb.append("AppDoctor: ").append(BuildConfig.VERSION_NAME).append("\n\n")
        sb.append("Итог: критичных ${d.count(Severity.CRITICAL)}, предупреждений ${d.count(Severity.WARNING)}, ")
            .append("информационных ${d.count(Severity.INFO)}, в норме ${d.count(Severity.OK)}\n\n")

        sb.append("## Выводы\n\n")
        for (f in d.sorted) {
            sb.append("### [").append(f.severity.label).append("] ").append(f.title).append("\n")
            sb.append("Достоверность: ").append(f.confidence.label).append("\n")
            if (f.facts.isNotEmpty()) {
                sb.append("\nФакты:\n```\n")
                f.facts.forEach { sb.append(it).append('\n') }
                sb.append("```\n")
            }
            if (f.meaning.isNotBlank()) sb.append("\nЧто это значит: ").append(f.meaning).append('\n')
            if (f.action.isNotBlank()) sb.append("Что делать: ").append(f.action).append('\n')
            if (f.source.isNotBlank()) sb.append("Источник данных: ").append(f.source).append('\n')
            sb.append('\n')
        }

        if (d.raw.isNotEmpty()) {
            sb.append("## Технические данные\n\n")
            for (s in d.raw) {
                sb.append("### ").append(s.title).append("\n```\n")
                s.lines.forEach { sb.append(it).append('\n') }
                sb.append("```\n\n")
            }
        }
        sb.append("---\nОтчёт создан AppDoctor. Адреса из локальной сети, e-mail и параметры ссылок в отчёте скрыты.\n")
        return Redactor.logs(sb.toString())
    }

    /** Короткая сводка для буфера обмена. */
    fun summary(d: Diagnosis): String {
        val sb = StringBuilder()
        sb.append("AppDoctor — ").append(d.title).append('\n')
        sb.append("Критично: ").append(d.count(Severity.CRITICAL)).append(", внимание: ").append(d.count(Severity.WARNING)).append('\n')
        for (f in d.sorted.filter { it.severity == Severity.CRITICAL || it.severity == Severity.WARNING }.take(6)) {
            sb.append("• [").append(f.severity.label).append("] ").append(f.title).append('\n')
            f.facts.firstOrNull()?.let { sb.append("   ").append(it.take(160)).append('\n') }
        }
        return Redactor.general(sb.toString())
    }

    fun share(ctx: Context, d: Diagnosis) {
        val dir = File(ctx.cacheDir, "reports")
        dir.mkdirs()
        // храним не более 10 последних отчётов
        dir.listFiles()?.sortedByDescending { it.lastModified() }?.drop(9)?.forEach { it.delete() }

        val stamp = SimpleDateFormat("yyyyMMdd_HHmmss", Locale.US).format(Date())
        val file = File(dir, "AppDoctor_$stamp.md")
        file.writeText(markdown(d))

        val uri = FileProvider.getUriForFile(ctx, ctx.packageName + ".fileprovider", file)
        val send = Intent(Intent.ACTION_SEND).apply {
            type = "text/plain"
            putExtra(Intent.EXTRA_STREAM, uri)
            putExtra(Intent.EXTRA_SUBJECT, "AppDoctor: " + d.title)
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
            clipData = ClipData.newRawUri("", uri)
        }
        val chooser = Intent.createChooser(send, "Поделиться отчётом")
        chooser.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        ctx.startActivity(chooser)
    }
}
