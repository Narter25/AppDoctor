package dev.appdoctor.collect

import android.app.ActivityManager
import android.app.ApplicationExitInfo
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.os.DropBoxManager
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.text.SimpleDateFormat
import java.util.Calendar
import java.util.Locale

enum class Access { OK, NO_PERMISSION, UNSUPPORTED, ERROR }

data class ExitRecord(
    val time: Long,
    val pid: Int,
    val process: String,
    val reason: Int,
    val status: Int,
    val importance: Int,
    val description: String?,
    val pssKb: Long,
    val rssKb: Long,
    val trace: String?
)

/** Событие сбоя: Java-исключение, нативный сбой или ANR. */
data class CrashEvent(
    val kind: String,
    val time: Long,
    val source: String,
    val headline: String,
    val root: String,
    val text: String
)

data class SourceResult<T>(val access: Access, val items: List<T>, val note: String? = null)

data class LogResult(
    val access: Access,
    val crashes: List<CrashEvent>,
    val lifecycle: List<String>,
    val appErrors: List<String>,
    val scanned: Int,
    val oldest: String?,
    val note: String?
)

data class CrashData(
    val exit: SourceResult<ExitRecord>,
    val dropBox: SourceResult<CrashEvent>,
    val log: LogResult,
    val events: List<CrashEvent>
)

object CrashCollector {

    // Значения ApplicationExitInfo.REASON_*
    fun reasonName(r: Int): String = when (r) {
        0 -> "UNKNOWN"
        1 -> "EXIT_SELF"
        2 -> "SIGNALED"
        3 -> "LOW_MEMORY"
        4 -> "CRASH"
        5 -> "CRASH_NATIVE"
        6 -> "ANR"
        7 -> "INITIALIZATION_FAILURE"
        8 -> "PERMISSION_CHANGE"
        9 -> "EXCESSIVE_RESOURCE_USAGE"
        10 -> "USER_REQUESTED"
        11 -> "USER_STOPPED"
        12 -> "DEPENDENCY_DIED"
        13 -> "OTHER"
        14 -> "FREEZER"
        15 -> "PACKAGE_STATE_CHANGE"
        16 -> "PACKAGE_UPDATED"
        else -> "REASON_$r"
    }

    fun collect(ctx: Context, pkg: String, since: Long): CrashData {
        val exit = exitInfo(ctx, pkg, since)
        val drop = dropBox(ctx, pkg, since)
        val log = logcat(ctx, pkg, since)
        return CrashData(exit, drop, log, merge(drop.items, log.crashes))
    }

    // ---------------------------------------------------------------- ApplicationExitInfo

    fun exitInfo(ctx: Context, pkg: String, since: Long): SourceResult<ExitRecord> {
        if (Build.VERSION.SDK_INT < 30) {
            return SourceResult(Access.UNSUPPORTED, emptyList(), "Нужен Android 11 или новее")
        }
        return try {
            val am = ctx.getSystemService(Context.ACTIVITY_SERVICE) as ActivityManager
            val list = am.getHistoricalProcessExitReasons(pkg, 0, 64)
            SourceResult(Access.OK, list.filter { it.timestamp >= since }.map { toRecord(it) })
        } catch (e: SecurityException) {
            SourceResult(Access.NO_PERMISSION, emptyList(), "Для чужих пакетов нужно разрешение DUMP")
        } catch (e: Exception) {
            SourceResult(Access.ERROR, emptyList(), "${e.javaClass.simpleName}: ${e.message}")
        }
    }

    private fun toRecord(i: ApplicationExitInfo): ExitRecord {
        var trace: String? = null
        if (i.reason == 6) { // ANR: трассировка текстовая
            trace = try {
                i.traceInputStream?.use { readLimited(it, 16000) }
            } catch (e: Exception) {
                null
            }
        }
        return ExitRecord(
            time = i.timestamp,
            pid = i.pid,
            process = i.processName ?: "?",
            reason = i.reason,
            status = i.status,
            importance = i.importance,
            description = i.description,
            pssKb = i.pss,
            rssKb = i.rss,
            trace = trace
        )
    }

    private fun readLimited(s: InputStream, max: Int): String {
        val buf = ByteArrayOutputStream()
        val chunk = ByteArray(4096)
        var total = 0
        while (total < max) {
            val r = s.read(chunk, 0, minOf(chunk.size, max - total))
            if (r < 0) break
            buf.write(chunk, 0, r)
            total += r
        }
        return buf.toString("UTF-8")
    }

    // ---------------------------------------------------------------- DropBox

    private val DROPBOX_TAGS = listOf(
        "data_app_crash", "data_app_anr", "data_app_native_crash",
        "system_app_crash", "system_app_anr", "system_app_native_crash"
    )

    private val EXC_LINE = Regex("^(Caused by: )?[A-Za-z_][\\w.\$]*(Exception|Error|Throwable)(:|$)")

    fun dropBox(ctx: Context, pkg: String, since: Long): SourceResult<CrashEvent> {
        if (ctx.checkSelfPermission("android.permission.READ_LOGS") != PackageManager.PERMISSION_GRANTED) {
            return SourceResult(Access.NO_PERMISSION, emptyList(), "Нужно разрешение READ_LOGS")
        }
        val dbm = ctx.getSystemService(Context.DROPBOX_SERVICE) as? DropBoxManager
            ?: return SourceResult(Access.UNSUPPORTED, emptyList(), "DropBox недоступен")

        val esc = Regex.escape(pkg)
        val owner = Regex("(Process: |Package: |Cmdline: |ANR in |>>> )$esc(?![\\w.])")
        val out = ArrayList<CrashEvent>()
        try {
            for (tag in DROPBOX_TAGS) {
                var t = since - 1
                var n = 0
                while (n++ < 300) {
                    val entry = dbm.getNextEntry(tag, t) ?: break
                    entry.use { e ->
                        t = e.timeMillis
                        val text = e.getText(24 * 1024) ?: ""
                        if (owner.containsMatchIn(text.take(3000))) {
                            val kind = when {
                                tag.contains("native") -> "NATIVE"
                                tag.contains("anr") -> "ANR"
                                else -> "JAVA"
                            }
                            val (head, root) = headlineAndRoot(text)
                            out.add(CrashEvent(kind, e.timeMillis, "DropBox:$tag", head, root, text.take(8000)))
                        }
                    }
                }
            }
        } catch (e: Exception) {
            return SourceResult(Access.ERROR, out, "${e.javaClass.simpleName}: ${e.message}")
        }
        return SourceResult(Access.OK, out)
    }

    fun headlineAndRoot(text: String): Pair<String, String> {
        val lines = text.lines().map { it.trim() }
        val special = lines.firstOrNull { it.startsWith("Subject:") || it.startsWith("Reason:") }
            ?: lines.firstOrNull { it.startsWith("signal ") || it.contains("Fatal signal") }
        val exc = lines.firstOrNull { EXC_LINE.containsMatchIn(it) }
        val head = special ?: exc ?: lines.firstOrNull { it.isNotEmpty() } ?: ""
        val caused = lines.lastOrNull { it.startsWith("Caused by:") }?.removePrefix("Caused by:")?.trim()
        return head to (caused ?: head)
    }

    // ---------------------------------------------------------------- logcat

    private val LINE = Regex("^(\\d\\d-\\d\\d \\d\\d:\\d\\d:\\d\\d\\.\\d+)\\s+(\\d+)\\s+(\\d+)\\s+([VDIWEFAS])\\s+(.*?)\\s*: ?(.*)$")
    private val EVENT_TAGS = setOf("am_crash", "am_anr", "am_kill", "am_proc_died", "am_proc_start")

    private class Block(val kind: String, val pid: Int, val time: String) {
        val lines = ArrayList<String>()
    }

    private class ErrLine(val time: String, val pid: Int, val level: Char, val tag: String, val msg: String)

    private fun parseLogTime(ts: String): Long {
        val now = System.currentTimeMillis()
        val year = Calendar.getInstance().get(Calendar.YEAR)
        fun parse(y: Int): Long = try {
            SimpleDateFormat("yyyy-MM-dd HH:mm:ss.SSS", Locale.US).parse("$y-$ts")?.time ?: 0L
        } catch (e: Exception) {
            0L
        }
        val t = parse(year)
        return if (t > now + 86_400_000L) parse(year - 1) else t
    }

    fun logcat(ctx: Context, pkg: String, since: Long): LogResult {
        if (ctx.checkSelfPermission("android.permission.READ_LOGS") != PackageManager.PERMISSION_GRANTED) {
            return LogResult(Access.NO_PERMISSION, emptyList(), emptyList(), emptyList(), 0, null, "Нужно разрешение READ_LOGS")
        }

        val esc = Regex.escape(pkg)
        val anrStart = Regex("^ANR in $esc[\\s:(]")
        val nativeOwner = Regex(">>> $esc(:[^ ]*)? <<<")
        val eventOwner = Regex(",$esc(:[^,]*)?,")
        val startProc = Regex("Start proc (\\d+):$esc(:[^/ ]*)?/")

        val openJava = HashMap<Int, Block>()
        val openNative = HashMap<Int, Block>()
        var openAnr: Block? = null
        val done = ArrayList<Block>()
        val errLines = ArrayDeque<ErrLine>()
        val lifecycle = ArrayList<String>()
        val eventCrashes = ArrayList<CrashEvent>()
        val pids = HashSet<Int>()
        var scanned = 0
        var oldest: String? = null

        val cmd = listOf("logcat", "-d", "-v", "threadtime", "-b", "main", "-b", "system", "-b", "crash", "-b", "events")
        val proc: Process = try {
            ProcessBuilder(cmd).redirectErrorStream(true).start()
        } catch (e: Exception) {
            return LogResult(Access.ERROR, emptyList(), emptyList(), emptyList(), 0, null, "Не удалось запустить logcat: ${e.message}")
        }

        val watchdog = Thread {
            try {
                Thread.sleep(25_000)
            } catch (e: InterruptedException) {
                return@Thread
            }
            try {
                proc.destroy()
            } catch (ignored: Exception) {
            }
        }
        watchdog.isDaemon = true
        watchdog.start()

        try {
            proc.inputStream.bufferedReader().use { reader ->
                while (scanned < 400_000) {
                    val line = reader.readLine() ?: break
                    val m = LINE.matchEntire(line) ?: continue
                    val time = m.groupValues[1]
                    val pid = m.groupValues[2].toIntOrNull() ?: continue
                    val level = m.groupValues[4][0]
                    val tag = m.groupValues[5]
                    val msg = m.groupValues[6]
                    scanned++
                    if (oldest == null) oldest = time

                    // Закрытие блоков, которые закончились
                    if (tag != "AndroidRuntime") openJava.remove(pid)?.let { done.add(it) }
                    if (tag != "DEBUG") openNative.remove(pid)?.let { done.add(it) }
                    val a = openAnr
                    if (a != null) {
                        if (tag == "ActivityManager" && pid == a.pid && a.lines.size < 30) {
                            a.lines.add(msg)
                            continue
                        } else {
                            done.add(a)
                            openAnr = null
                        }
                    }

                    if (level == 'E' || level == 'F') {
                        errLines.addLast(ErrLine(time, pid, level, tag, msg))
                        if (errLines.size > 15_000) errLines.removeFirst()
                    }

                    when {
                        tag == "AndroidRuntime" -> {
                            if (msg.startsWith("FATAL EXCEPTION")) {
                                openJava.remove(pid)?.let { done.add(it) }
                                val b = Block("JAVA", pid, time)
                                b.lines.add(msg)
                                openJava[pid] = b
                            } else {
                                val b = openJava[pid]
                                if (b != null && b.lines.size < 120) b.lines.add(msg)
                            }
                        }
                        tag == "DEBUG" -> {
                            if (msg.startsWith("*** *** ***")) {
                                openNative.remove(pid)?.let { done.add(it) }
                                val b = Block("NATIVE", pid, time)
                                b.lines.add(msg)
                                openNative[pid] = b
                            } else {
                                val b = openNative[pid]
                                if (b != null && b.lines.size < 160) b.lines.add(msg)
                            }
                        }
                        tag == "ActivityManager" && anrStart.containsMatchIn(msg) -> {
                            val b = Block("ANR", pid, time)
                            b.lines.add(msg)
                            openAnr = b
                        }
                        tag == "ActivityManager" -> {
                            startProc.find(msg)?.groupValues?.get(1)?.toIntOrNull()?.let { pids.add(it) }
                        }
                        tag in EVENT_TAGS -> {
                            if (eventOwner.containsMatchIn(msg)) {
                                val fields = msg.trim().trim('[', ']').split(',')
                                fields.getOrNull(1)?.trim()?.toIntOrNull()?.let { pids.add(it) }
                                if (tag != "am_proc_start") {
                                    lifecycle.add("$time $tag: ${msg.trim()}")
                                    if (lifecycle.size > 60) lifecycle.removeAt(0)
                                }
                                if (tag == "am_crash" && fields.size >= 6) {
                                    val head = "${fields[4].trim()}: ${fields[5].trim()}"
                                    eventCrashes.add(
                                        CrashEvent("JAVA", parseLogTime(time), "logcat:events/am_crash", head, head, msg.trim())
                                    )
                                }
                            }
                        }
                        tag == "lmkd" || tag == "lowmemorykiller" -> {
                            if (msg.contains("'$pkg'")) {
                                lifecycle.add("$time $tag: ${msg.trim()}")
                                if (lifecycle.size > 60) lifecycle.removeAt(0)
                            }
                        }
                    }
                }
            }
        } catch (e: Exception) {
            watchdog.interrupt()
            try {
                proc.destroy()
            } catch (ignored: Exception) {
            }
            return LogResult(Access.ERROR, emptyList(), emptyList(), emptyList(), scanned, oldest, "Ошибка чтения logcat: ${e.javaClass.simpleName}: ${e.message}")
        }
        watchdog.interrupt()
        try {
            proc.destroy()
        } catch (ignored: Exception) {
        }

        openJava.values.forEach { done.add(it) }
        openNative.values.forEach { done.add(it) }
        openAnr?.let { done.add(it) }

        val crashes = ArrayList<CrashEvent>()
        for (b in done) {
            val t = parseLogTime(b.time)
            if (t < since) continue
            val text = b.lines.joinToString("\n")
            when (b.kind) {
                "JAVA" -> {
                    val pm = Regex("Process: ([^,\\s]+), PID: (\\d+)").find(text) ?: continue
                    val name = pm.groupValues[1]
                    if (name != pkg && !name.startsWith("$pkg:")) continue
                    pm.groupValues[2].toIntOrNull()?.let { pids.add(it) }
                }
                "NATIVE" -> {
                    if (!nativeOwner.containsMatchIn(text)) continue
                    Regex("pid: (\\d+), tid:").find(text)?.groupValues?.get(1)?.toIntOrNull()?.let { pids.add(it) }
                }
            }
            val (head, root) = headlineAndRoot(text)
            crashes.add(CrashEvent(b.kind, t, "logcat", head, root, text.take(8000)))
        }
        eventCrashes.filter { it.time >= since }.forEach { crashes.add(it) }

        val appErrors = errLines
            .filter { it.pid in pids && parseLogTime(it.time) >= since }
            .takeLast(50)
            .map { "${it.time} ${it.level}/${it.tag}: ${it.msg}".take(300) }

        return LogResult(
            access = Access.OK,
            crashes = crashes,
            lifecycle = lifecycle.takeLast(40),
            appErrors = appErrors,
            scanned = scanned,
            oldest = oldest,
            note = null
        )
    }

    /** Объединяет DropBox и logcat, убирая дубли одного и того же события. */
    fun merge(drop: List<CrashEvent>, log: List<CrashEvent>): List<CrashEvent> {
        val out = ArrayList<CrashEvent>(drop)
        for (e in log) {
            val duplicate = out.any { it.kind == e.kind && Math.abs(it.time - e.time) < 20_000L }
            if (!duplicate) out.add(e)
        }
        return out.sortedByDescending { it.time }
    }
}
