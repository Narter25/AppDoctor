package dev.appdoctor.engine

import dev.appdoctor.collect.Access
import dev.appdoctor.collect.AppSnapshot
import dev.appdoctor.collect.CrashCollector
import dev.appdoctor.collect.CrashData
import dev.appdoctor.collect.CrashEvent
import dev.appdoctor.collect.DeviceSnapshot
import dev.appdoctor.collect.ExitRecord
import dev.appdoctor.collect.UsageSession
import dev.appdoctor.core.Confidence
import dev.appdoctor.core.Finding
import dev.appdoctor.core.Fmt
import dev.appdoctor.core.Severity

/**
 * Выводы о сбоях и аварийных завершениях. Строятся только из записей системы:
 * ApplicationExitInfo, DropBox и системного журнала. Без доступа к ним причина не называется.
 */
object CrashRules {

    private val NUMBERS = Regex("0x[0-9a-fA-F]+|\\d+")
    private val SIGNAL = Regex("signal (\\d+) \\((SIG[A-Z0-9]+)[^)]*\\)[^\\n]*")
    private val ABORT = Regex("Abort message: '(.*)'")
    private val BACKTRACE = Regex("#\\d+ pc [0-9a-fA-F]+ +(\\S+)(?: \\(([^)]*)\\))?")

    private class Info(val sev: Severity, val title: String, val meaning: String, val action: String)

    private fun accessText(a: Access, note: String?, ok: String): String = when (a) {
        Access.OK -> "✔ $ok"
        Access.NO_PERMISSION -> "✖ нет доступа (${note ?: "нет разрешения"})"
        Access.UNSUPPORTED -> "— недоступно (${note ?: "не поддерживается"})"
        Access.ERROR -> "✖ ошибка: ${note ?: "?"}"
    }

    fun analyze(
        d: DeviceSnapshot,
        a: AppSnapshot,
        data: CrashData,
        sessions: List<UsageSession>?,
        since: Long
    ): List<Finding> {
        val out = ArrayList<Finding>()
        val tags = setOf("crash", "runtime", "launch")
        val exit = data.exit
        val drop = data.dropBox
        val log = data.log

        // ---- Охват данных (прозрачность: что именно известно, а что нет)
        val coverage = listOf(
            "Период анализа: с ${Fmt.time(since)}",
            "История завершений процесса (ApplicationExitInfo): " + accessText(exit.access, exit.note, "записей: ${exit.items.size}"),
            "Системные записи о сбоях (DropBox): " + accessText(drop.access, drop.note, "записей о пакете: ${drop.items.size}"),
            "Системный журнал (logcat): " + accessText(log.access, log.note, "просмотрено строк: ${log.scanned}; самая старая запись: ${log.oldest ?: "—"}"),
            "Статистика использования: " + if (sessions != null) "✔ сеансов за период: ${sessions.size}" else "✖ нет доступа (нужно «Доступ к данным об использовании»)"
        )
        out.add(
            Finding(
                Severity.INFO, Confidence.CONFIRMED, "Какие данные были доступны", coverage,
                "Выводы о сбоях строятся только по этим источникам. Недоступный источник не означает отсутствия проблемы.",
                "", "Системные службы Android", tags
            )
        )

        val noneAvailable = exit.access != Access.OK && drop.access != Access.OK && log.access != Access.OK
        if (noneAvailable) {
            out.add(
                Finding(
                    Severity.WARNING, Confidence.NO_DATA, "Причину сбоев и вылетов установить нельзя: нет доступа к системным журналам",
                    listOf(
                        "ApplicationExitInfo чужих пакетов: нужно разрешение DUMP",
                        "DropBox и logcat: нужно разрешение READ_LOGS"
                    ),
                    "Обычное приложение не имеет права читать журналы и историю завершений других приложений. Без этого любой вывод о причине сбоя был бы предположением, поэтому AppDoctor его не делает.",
                    "Вкладка «Система» → «Доступ к данным»: там готовая команда ADB для выдачи READ_LOGS и DUMP (выполняется один раз, компьютер не нужен — подробности в инструкции).",
                    "Проверка разрешений", tags
                )
            )
        }

        // ---- ApplicationExitInfo
        var hardEvidence = false
        val byReason = exit.items.groupBy { it.reason }
        val benign = ArrayList<String>()
        for (reason in byReason.keys.sorted()) {
            val list = byReason.getValue(reason).sortedByDescending { it.time }
            val info = reasonInfo(reason, list)
            if (info.sev == Severity.INFO) {
                benign.add("${CrashCollector.reasonName(reason)} — ${list.size} раз; последнее: ${Fmt.time(list.first().time)}")
                continue
            }
            hardEvidence = true
            val facts = ArrayList<String>()
            for (r in list.take(5)) facts.addAll(recordLines(r))
            if (list.size > 5) facts.add("…и ещё ${list.size - 5}")
            if (reason == 6) {
                val trace = list.firstOrNull { it.trace != null }?.trace
                if (trace != null) {
                    val stack = mainThreadStack(trace)
                    if (stack.isNotEmpty()) {
                        facts.add("Стек главного потока в момент ANR (по данным системы):")
                        facts.addAll(stack)
                    }
                }
            }
            out.add(
                Finding(
                    info.sev, Confidence.CONFIRMED,
                    info.title + if (list.size > 1) " (×${list.size})" else "",
                    facts, info.meaning, info.action, "ApplicationExitInfo", tags
                )
            )
        }
        if (benign.isNotEmpty()) {
            out.add(
                Finding(
                    Severity.INFO, Confidence.CONFIRMED, "Штатные завершения процесса", benign,
                    "Это завершения, не связанные со сбоем: действия пользователя, обновление пакета, смена разрешений, заморозка кэшированного процесса.",
                    "", "ApplicationExitInfo", tags
                )
            )
        }

        // ---- Подробности сбоев: трассировки
        val groups = data.events.groupBy { it.kind + ":" + NUMBERS.replace(it.root, "#").take(160) }
        val ordered = groups.values.sortedByDescending { g -> g.maxOf { it.time } }
        for (g in ordered.take(8)) {
            hardEvidence = true
            out.add(crashFinding(d, a, g, tags))
        }
        if (ordered.size > 8) {
            out.add(
                Finding(
                    Severity.INFO, Confidence.CONFIRMED, "Показаны 8 из ${ordered.size} разных сбоев", emptyList(),
                    "Остальные записи опущены для краткости.", "", "DropBox / logcat", tags
                )
            )
        }

        // ---- События менеджера процессов
        val lmk = log.lifecycle.filter { it.contains(" lmkd:") || it.contains(" lowmemorykiller:") }
        val others = log.lifecycle.filter { !(it.contains(" lmkd:") || it.contains(" lowmemorykiller:")) }
        if (lmk.isNotEmpty()) {
            hardEvidence = true
            out.add(
                Finding(
                    Severity.WARNING, Confidence.CONFIRMED, "Система убивала процесс из-за нехватки памяти (lmkd)",
                    lmk.takeLast(6),
                    "Демон lmkd записал, что завершил процесс приложения, чтобы освободить память. Приложение при этом пропадает «само».",
                    "Закройте другие приложения; частые убийства при достаточной RAM — свойство ограничений прошивки.", "Системный журнал (lmkd)", tags
                )
            )
        }
        if (others.isNotEmpty()) {
            out.add(
                Finding(
                    Severity.INFO, Confidence.OBSERVED, "События менеджера процессов", others.takeLast(12),
                    "Записи системного журнала о запуске, завершении и падении процесса приложения; причина указана в самой записи (am_kill — причина завершения, am_proc_died — процесс умер, am_crash — исключение, am_anr — ANR).",
                    "", "Системный журнал (events)", tags
                )
            )
        }
        if (log.appErrors.isNotEmpty()) {
            out.add(
                Finding(
                    Severity.INFO, Confidence.OBSERVED, "Сообщения об ошибках из журнала процесса", log.appErrors.takeLast(20),
                    "Строки уровня Error/Fatal от процессов приложения. Показывают, что происходило до сбоя, но сами по себе причину не доказывают.",
                    "", "Системный журнал", tags
                )
            )
        }

        // ---- Сеансы
        if (sessions != null) {
            val short = sessions.filter { it.durationMs < 3000 }
            val facts = ArrayList<String>()
            facts.add("Сеансов на переднем плане: ${sessions.size}; короче 3 секунд: ${short.size}")
            for (s in sessions.takeLast(8)) facts.add("${Fmt.time(s.start)} — ${Fmt.duration(s.durationMs)}")
            out.add(
                Finding(
                    Severity.INFO, Confidence.OBSERVED,
                    if (sessions.isEmpty()) "Приложение не появлялось на экране за период" else "Сеансы приложения на экране",
                    facts,
                    "Данные UsageStats. Короткий сеанс означает лишь то, что приложение быстро покинуло экран; сам по себе он сбой не доказывает.",
                    "", "UsageStatsManager", tags
                )
            )
        }

        // ---- Итог при отсутствии записей
        val anyOk = exit.access == Access.OK || drop.access == Access.OK || log.access == Access.OK
        if (anyOk && !hardEvidence) {
            out.add(
                0,
                Finding(
                    Severity.OK, Confidence.CONFIRMED, "Сбоев и аварийных завершений в доступных источниках не найдено",
                    coverage.drop(1).take(3),
                    "За период в доступных источниках нет записей о сбоях, ANR и убийствах процесса. Системные журналы хранят ограниченный срок, поэтому более старые события могли быть вытеснены.",
                    "Воспроизведите проблему: вкладка приложения → «Начать сеанс» → повторите действие → «Собрать данные».",
                    "ApplicationExitInfo / DropBox / logcat", tags
                )
            )
        }
        return out
    }

    // ----------------------------------------------------------------- помощники

    private fun recordLines(r: ExitRecord): List<String> {
        val lines = ArrayList<String>()
        var head = "${Fmt.time(r.time)} · pid ${r.pid} · ${r.process} · ${Knowledge.importanceName(r.importance)}"
        if (r.reason == 2 || r.reason == 5) head += " · " + Knowledge.signalName(r.status)
        else if (r.reason == 1) head += " · код выхода ${r.status}"
        if (r.rssKb > 0) head += " · RSS ${r.rssKb / 1024} МБ"
        lines.add(head)
        if (!r.description.isNullOrBlank()) lines.add("   описание системы: ${r.description}")
        return lines
    }

    private fun mainThreadStack(trace: String): List<String> {
        val lines = trace.lines()
        val i = lines.indexOfFirst { it.startsWith("\"main\" ") }
        return if (i < 0) emptyList() else lines.drop(i).take(14)
    }

    private fun reasonInfo(reason: Int, list: List<ExitRecord>): Info = when (reason) {
        4 -> Info(
            Severity.CRITICAL, "Аварийное завершение: необработанное исключение",
            "Процесс завершился из-за исключения Java/Kotlin, которое никто не перехватил. Текст исключения и стек приведены ниже, если доступны DropBox или журнал.",
            "Обновите приложение; если сбой повторяется — отправьте разработчику этот отчёт."
        )
        5 -> Info(
            Severity.CRITICAL, "Аварийное завершение: нативный сбой",
            "Процесс завершён сигналом из-за ошибки в нативном (C/C++) коде приложения или его библиотек. Номер сигнала указан в записях.",
            "Проверьте совместимость сборки с вашим устройством (ABI, 16 КБ страницы) в разделе фактов; обновите приложение."
        )
        6 -> Info(
            Severity.CRITICAL, "Приложение не отвечает (ANR)",
            "Система зафиксировала, что главный поток приложения не обработал ввод или широковещательное сообщение за отведённое время и завершила процесс.",
            "Если ANR повторяется, причина в самом приложении или в крайне загруженном устройстве (см. раздел «Окружение»)."
        )
        7 -> Info(
            Severity.CRITICAL, "Процесс не смог запуститься",
            "Система создала процесс, но он не прошёл инициализацию (ошибка при создании класса Application, загрузке кода или библиотек).",
            "Переустановите приложение полным набором APK."
        )
        3 -> Info(
            Severity.WARNING, "Процесс завершён системой при нехватке памяти",
            "Система (lmkd) завершила процесс, чтобы освободить память. В записях указаны занимаемая память и важность процесса в этот момент.",
            "Закройте другие приложения; для фоновой работы исключите приложение из оптимизации батареи."
        )
        9 -> Info(
            Severity.WARNING, "Процесс завершён за чрезмерное потребление ресурсов",
            "Система остановила процесс, потому что он превысил допустимое потребление (память, CPU, соединения).",
            "Приложение потребляет слишком много ресурсов; поможет обновление."
        )
        2 -> Info(
            Severity.WARNING, "Процесс убит сигналом",
            "Процесс завершён сигналом извне (номер сигнала в записях; 9 — SIGKILL). Запись не содержит причины, по которой сигнал был послан.",
            "Если сигнал 9 повторяется — вероятны ограничения прошивки (агрессивная экономия батареи) или нехватка памяти; смотрите события lmkd ниже."
        )
        12 -> Info(
            Severity.WARNING, "Процесс завершён из-за гибели связанного процесса",
            "Приложение было привязано к другому процессу (сервис или провайдер), и тот умер.",
            "Проверьте события других приложений/служб, от которых оно зависит."
        )
        1 -> if (list.any { it.status != 0 }) Info(
            Severity.WARNING, "Процесс сам завершился с ненулевым кодом",
            "Процесс вызвал выход (System.exit или аварийный выход среды) с кодом ошибки.",
            "См. описание и код выхода в записях."
        ) else Info(Severity.INFO, "", "", "")
        else -> Info(Severity.INFO, "", "", "")
    }

    private fun crashFinding(d: DeviceSnapshot, a: AppSnapshot, group: List<CrashEvent>, tags: Set<String>): Finding {
        val last = group.maxByOrNull { it.time } ?: group.first()
        val facts = ArrayList<String>()
        facts.add("Событий: ${group.size}; последнее: ${Fmt.time(last.time)}")
        facts.add("Источник: ${last.source}")

        val title: String
        val meaning: String
        var action = ""

        when (last.kind) {
            "NATIVE" -> {
                val sig = SIGNAL.find(last.text)
                val sigName = sig?.groupValues?.get(2) ?: "?"
                val abort = ABORT.find(last.text)?.groupValues?.get(1)
                val frames = last.text.lines().mapNotNull { BACKTRACE.find(it)?.value?.trim() }
                title = "Нативный сбой" + if (sig != null) ": ${sig.groupValues[2]}" else ""
                if (sig != null) facts.add(sig.value.trim())
                if (abort != null) facts.add("Сообщение abort: $abort")
                if (frames.isNotEmpty()) {
                    facts.add("Первые кадры стека:")
                    facts.addAll(frames.take(6).map { "   $it" })
                }
                meaning = "Процесс завершён сигналом из-за ошибки в нативном коде" +
                    (if (sig != null) " (${Knowledge.signalName(sig.groupValues[1].toIntOrNull() ?: 0)})" else "") +
                    ". Библиотека и функция, где произошёл сбой, указаны в первых кадрах стека."
                facts.add("ABI устройства: ${d.abis.joinToString(", ")}; ABI приложения: ${a.libAbis.joinToString(", ").ifEmpty { "нет" }}; страница памяти: ${d.pageSize} Б")
                if (sigName == "SIGILL") action = "SIGILL означает недопустимую инструкцию: проверьте совместимость сборки с процессором устройства."
            }

            "ANR" -> {
                val reasonLine = last.text.lines().map { it.trim() }.firstOrNull { it.startsWith("Reason:") || it.startsWith("Subject:") }
                title = "Приложение не отвечает (ANR)"
                if (reasonLine != null) facts.add(reasonLine)
                meaning = "Главный поток приложения не успел обработать ввод или событие за отведённое время. Причина названа системой в строке Reason."
            }

            else -> {
                val known = Knowledge.classify(last.root, last.headline, last.text)
                title = known?.title ?: "Необработанное исключение"
                facts.add("Исключение: ${last.root}")
                if (last.headline != last.root) facts.add("Исходное: ${last.headline}")
                val frames = last.text.lines().map { it.trim() }.filter { it.startsWith("at ") }
                if (frames.isNotEmpty()) {
                    facts.add("Начало стека:")
                    facts.addAll(frames.take(5).map { "   $it" })
                    val own = frames.filter { it.contains(a.pkg) }.take(5)
                    if (own.isNotEmpty() && own != frames.take(5)) {
                        facts.add("Кадры кода приложения:")
                        facts.addAll(own.map { "   $it" })
                    }
                }
                if (known != null) {
                    facts.addAll(envFacts(known.key, d, a))
                    action = known.action
                }
                meaning = known?.meaning
                    ?: "Необработанное исключение завершило процесс. Тип не входит в известные шаблоны AppDoctor; смотрите исключение и стек в фактах."
            }
        }

        return Finding(
            Severity.CRITICAL, Confidence.CONFIRMED,
            title + if (group.size > 1) " (×${group.size})" else "",
            facts, meaning, action, last.source, tags
        )
    }

    private fun envFacts(key: String, d: DeviceSnapshot, a: AppSnapshot): List<String> = when (key) {
        "storage" -> listOf("Свободно на устройстве сейчас: ${Fmt.bytes(d.dataFree)} из ${Fmt.bytes(d.dataTotal)}")
        "webview" -> listOf("WebView сейчас: ${d.webView?.let { it.pkg + " " + (it.versionName ?: "") + if (it.enabled) "" else " (ОТКЛЮЧЁН)" } ?: "не определён"}")
        "tls" -> listOf(
            "Автоопределение времени: ${d.autoTime ?: "неизвестно"}; часы устройства: ${Fmt.time(d.takenAt)}",
            "VPN: ${d.net.vpn}; прокси: ${d.net.proxy ?: "нет"}"
        )
        "native" -> listOf(
            "ABI устройства: ${d.abis.joinToString(", ")}",
            "ABI приложения: ${a.libAbis.joinToString(", ").ifEmpty { "нет нативных библиотек" }}",
            "Размер страницы памяти устройства: ${d.pageSize} Б" +
                if (a.misalignedLibs.isNotEmpty()) "; библиотек с выравниванием меньше 16 КБ: ${a.misalignedLibs.size}" else ""
        )
        "oom" -> listOf("ОЗУ сейчас: свободно ${Fmt.bytes(d.ramAvail)} из ${Fmt.bytes(d.ramTotal)}")
        "nopkg" -> listOf("Сервисы Google Play: ${if (!d.gms.installed) "не установлены" else if (d.gms.enabled) "включены" else "отключены"}")
        else -> emptyList()
    }
}
