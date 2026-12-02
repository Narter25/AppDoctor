package dev.appdoctor.core

import java.security.MessageDigest
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

object Fmt {
    fun bytes(v: Long): String {
        if (v < 0) return "—"
        if (v < 1024) return "$v Б"
        val units = arrayOf("КБ", "МБ", "ГБ", "ТБ")
        var x = v.toDouble() / 1024.0
        var i = 0
        while (x >= 1024.0 && i < units.size - 1) {
            x /= 1024.0
            i++
        }
        return String.format(Locale.US, "%.1f %s", x, units[i])
    }

    fun time(ms: Long): String {
        if (ms <= 0L) return "—"
        return SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US).format(Date(ms))
    }

    fun duration(ms: Long): String {
        if (ms < 0) return "—"
        val s = ms / 1000
        return when {
            s < 1 -> "$ms мс"
            s < 60 -> "$s с"
            s < 3600 -> "${s / 60} мин ${s % 60} с"
            s < 86400 -> "${s / 3600} ч ${(s % 3600) / 60} мин"
            else -> "${s / 86400} сут ${(s % 86400) / 3600} ч"
        }
    }

    fun hex(b: ByteArray): String {
        val sb = StringBuilder(b.size * 2)
        for (x in b) sb.append(String.format(Locale.US, "%02x", x.toInt() and 0xFF))
        return sb.toString()
    }

    fun sha256(b: ByteArray): String = hex(MessageDigest.getInstance("SHA-256").digest(b))

    fun shortHash(h: String): String = if (h.length > 16) h.substring(0, 16) + "…" else h

    fun speed(bytesPerSec: Double): String {
        if (bytesPerSec <= 0) return "0 КБ/с"
        return if (bytesPerSec >= 1024 * 1024)
            String.format(Locale.US, "%.2f МБ/с", bytesPerSec / (1024 * 1024))
        else
            String.format(Locale.US, "%.0f КБ/с", bytesPerSec / 1024)
    }
}
