package dev.appdoctor.collect

import android.app.DownloadManager
import android.content.Context
import android.net.Uri
import android.os.Environment
import android.os.SystemClock

data class DownloadTestResult(
    val enqueueError: String?,
    val status: Int,
    val reason: Int,
    val reasonText: String,
    val bytes: Long,
    val total: Long,
    val seconds: Long,
    val timeline: List<String>
)

/**
 * Тестовая загрузка через системный DownloadManager: возвращает те же коды причин,
 * которые видит любое приложение, использующее системный загрузчик.
 */
object DownloadTest {

    fun statusName(s: Int): String = when (s) {
        DownloadManager.STATUS_PENDING -> "PENDING (в очереди)"
        DownloadManager.STATUS_RUNNING -> "RUNNING (идёт загрузка)"
        DownloadManager.STATUS_PAUSED -> "PAUSED (приостановлена)"
        DownloadManager.STATUS_SUCCESSFUL -> "SUCCESSFUL (завершена)"
        DownloadManager.STATUS_FAILED -> "FAILED (ошибка)"
        else -> "неизвестно ($s)"
    }

    fun reasonText(status: Int, reason: Int): String {
        if (status == DownloadManager.STATUS_FAILED) {
            return when (reason) {
                DownloadManager.ERROR_UNKNOWN -> "ERROR_UNKNOWN: неизвестная ошибка загрузчика"
                DownloadManager.ERROR_FILE_ERROR -> "ERROR_FILE_ERROR: ошибка файловой системы при записи"
                DownloadManager.ERROR_UNHANDLED_HTTP_CODE -> "ERROR_UNHANDLED_HTTP_CODE: сервер вернул код, который загрузчик не обрабатывает"
                DownloadManager.ERROR_HTTP_DATA_ERROR -> "ERROR_HTTP_DATA_ERROR: ошибка передачи данных на уровне HTTP/TCP"
                DownloadManager.ERROR_TOO_MANY_REDIRECTS -> "ERROR_TOO_MANY_REDIRECTS: слишком много перенаправлений"
                DownloadManager.ERROR_INSUFFICIENT_SPACE -> "ERROR_INSUFFICIENT_SPACE: недостаточно свободного места"
                DownloadManager.ERROR_DEVICE_NOT_FOUND -> "ERROR_DEVICE_NOT_FOUND: не найден накопитель для сохранения"
                DownloadManager.ERROR_CANNOT_RESUME -> "ERROR_CANNOT_RESUME: невозможно докачать (сервер/файл изменился)"
                DownloadManager.ERROR_FILE_ALREADY_EXISTS -> "ERROR_FILE_ALREADY_EXISTS: файл уже существует"
                else -> if (reason in 100..599) "HTTP-код ответа сервера: $reason" else "код причины $reason"
            }
        }
        if (status == DownloadManager.STATUS_PAUSED) {
            return when (reason) {
                DownloadManager.PAUSED_WAITING_TO_RETRY -> "PAUSED_WAITING_TO_RETRY: ожидание повтора после сбоя"
                DownloadManager.PAUSED_WAITING_FOR_NETWORK -> "PAUSED_WAITING_FOR_NETWORK: нет подходящего подключения"
                DownloadManager.PAUSED_QUEUED_FOR_WIFI -> "PAUSED_QUEUED_FOR_WIFI: файл слишком велик для мобильной сети, ждёт Wi-Fi"
                DownloadManager.PAUSED_UNKNOWN -> "PAUSED_UNKNOWN: причина паузы не указана"
                else -> "код причины $reason"
            }
        }
        return ""
    }

    fun run(ctx: Context, url: String, maxSeconds: Int, progress: (String) -> Unit): DownloadTestResult {
        val dm = ctx.getSystemService(Context.DOWNLOAD_SERVICE) as? DownloadManager
            ?: return DownloadTestResult("Служба DownloadManager недоступна", -1, 0, "", 0, -1, 0, emptyList())

        val id: Long = try {
            val uri = Uri.parse(url.trim())
            val req = DownloadManager.Request(uri)
                .setTitle("AppDoctor: тест загрузки")
                .setDescription(uri.host ?: "")
                .setDestinationInExternalFilesDir(ctx, Environment.DIRECTORY_DOWNLOADS, "appdoctor_test.bin")
            dm.enqueue(req)
        } catch (e: Exception) {
            return DownloadTestResult("${e.javaClass.simpleName}: ${e.message}", -1, 0, "", 0, -1, 0, emptyList())
        }

        val timeline = ArrayList<String>()
        val begin = SystemClock.elapsedRealtime()
        var status = -1
        var reason = 0
        var bytes = 0L
        var total = -1L
        var lastKey = ""

        try {
            while (SystemClock.elapsedRealtime() - begin < maxSeconds * 1000L) {
                val c = dm.query(DownloadManager.Query().setFilterById(id))
                if (c != null) {
                    c.use {
                        if (it.moveToFirst()) {
                            status = it.getInt(it.getColumnIndexOrThrow(DownloadManager.COLUMN_STATUS))
                            reason = it.getInt(it.getColumnIndexOrThrow(DownloadManager.COLUMN_REASON))
                            bytes = it.getLong(it.getColumnIndexOrThrow(DownloadManager.COLUMN_BYTES_DOWNLOADED_SO_FAR))
                            total = it.getLong(it.getColumnIndexOrThrow(DownloadManager.COLUMN_TOTAL_SIZE_BYTES))
                        }
                    }
                }
                val key = "$status/$reason"
                if (key != lastKey) {
                    lastKey = key
                    val sec = (SystemClock.elapsedRealtime() - begin) / 1000
                    timeline.add("${sec} с: ${statusName(status)} ${reasonText(status, reason)}".trim())
                }
                progress("Загрузка: ${statusName(status)}, получено $bytes Б")
                if (status == DownloadManager.STATUS_SUCCESSFUL || status == DownloadManager.STATUS_FAILED) break
                Thread.sleep(1000)
            }
        } finally {
            try {
                dm.remove(id)
            } catch (ignored: Exception) {
            }
        }
        val seconds = (SystemClock.elapsedRealtime() - begin) / 1000
        return DownloadTestResult(null, status, reason, reasonText(status, reason), bytes, total, seconds, timeline)
    }
}
