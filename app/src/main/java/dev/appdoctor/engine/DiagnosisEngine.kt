package dev.appdoctor.engine

import android.content.Context
import dev.appdoctor.collect.AppCollector
import dev.appdoctor.collect.ApkReport
import dev.appdoctor.collect.CrashCollector
import dev.appdoctor.collect.DeviceCollector
import dev.appdoctor.collect.DeviceSnapshot
import dev.appdoctor.collect.DownloadTest
import dev.appdoctor.collect.NetworkProbe
import dev.appdoctor.collect.ProbeResult
import dev.appdoctor.collect.UsageCollector
import dev.appdoctor.core.Confidence
import dev.appdoctor.core.Diagnosis
import dev.appdoctor.core.Finding
import dev.appdoctor.core.Fmt
import dev.appdoctor.core.RawSection
import dev.appdoctor.core.Severity
import java.util.concurrent.Callable
import java.util.concurrent.Executors

/** Оркестратор: собирает данные, применяет правила, возвращает готовый результат. */
object DiagnosisEngine {

    private val GOOGLE_HOSTS = listOf(
        "play.google.com",
        "android.clients.google.com",
        "play.googleapis.com",
        "play-fe.googleapis.com",
        "dl.google.com",
        "www.googleapis.com",
        "accounts.google.com"
    )

    private fun relevantDevice(findings: List<Finding>, vararg wanted: String): List<Finding> =
        findings.filter { f ->
            (f.severity == Severity.CRITICAL || f.severity == Severity.WARNING) && f.tags.any { it in wanted }
        }

    fun failure(title: String, e: Throwable): Diagnosis = Diagnosis(
        title, System.currentTimeMillis(),
        listOf(
            Finding(
                Severity.CRITICAL, Confidence.CONFIRMED, "Диагностика не выполнена из-за ошибки",
                listOf("${e.javaClass.name}: ${e.message}"),
                "Во время сбора данных возникла ошибка. Это ошибка самой диагностики, а не проверяемого приложения или сети.",
                "Повторите. Если повторяется — приложите текст ошибки к обращению.", "AppDoctor"
            )
        ),
        emptyList()
    )

    // ------------------------------------------------------------------ приложение

    fun app(ctx: Context, pkg: String, since: Long, progress: (String) -> Unit): Diagnosis {
        val now = System.currentTimeMillis()
        progress("Сведения об устройстве…")
        val dev = DeviceCollector.snapshot(ctx)
        progress("Состояние пакета…")
        val app = AppCollector.load(ctx, pkg)
            ?: return Diagnosis(
                "Диагностика: $pkg", now,
                listOf(
                    Finding(
                        Severity.CRITICAL, Confidence.CONFIRMED, "Пакет не установлен для текущего пользователя",
                        listOf("PackageManager не нашёл пакет $pkg"),
                        "Приложения нет в списке установленных (удалено, скрыто или установлено для другого профиля).",
                        "Установите приложение.", "PackageManager", setOf("launch")
                    )
                ),
                listOf(RawSection("Устройство", DeviceCollector.lines(dev)))
            )

        progress("История завершений, DropBox, журнал…")
        val crash = CrashCollector.collect(ctx, pkg, since)
        progress("Сеансы использования…")
        val sessions = if (dev.access.usageAccess) UsageCollector.sessions(ctx, pkg, since, now) else null

        val findings = ArrayList<Finding>()
        findings.addAll(CrashRules.analyze(dev, app, crash, sessions, since))
        findings.addAll(Rules.app(dev, app))
        findings.addAll(relevantDevice(Rules.device(dev), "runtime", "launch"))

        val raw = ArrayList<RawSection>()
        raw.add(RawSection("Приложение", AppCollector.lines(app)))
        raw.add(RawSection("Устройство", DeviceCollector.lines(dev)))
        if (crash.exit.items.isNotEmpty()) {
            raw.add(
                RawSection(
                    "История завершений процесса",
                    crash.exit.items.sortedByDescending { it.time }.map {
                        "${Fmt.time(it.time)} ${CrashCollector.reasonName(it.reason)} pid=${it.pid} status=${it.status} " +
                            "importance=${it.importance} rss=${it.rssKb}KB ${it.description ?: ""}"
                    }
                )
            )
        }
        for (e in crash.events.take(5)) {
            raw.add(RawSection("Запись о сбое: ${e.kind} ${Fmt.time(e.time)} (${e.source})", e.text.lines().take(80)))
        }
        return Diagnosis("Диагностика: ${app.label}", now, findings, raw)
    }

    // ------------------------------------------------------------------ сеть

    private fun clockSkew(ref: ProbeResult): Long? {
        val date = ref.http?.serverDate ?: return null
        return if (date > 0) System.currentTimeMillis() - date else null
    }

    fun network(ctx: Context, url: String, progress: (String) -> Unit): Diagnosis {
        val now = System.currentTimeMillis()
        progress("Состояние сети устройства…")
        val dev = DeviceCollector.snapshot(ctx)
        progress("Эталонное время и проверка выхода в интернет…")
        val ref = NetworkProbe.run("http://connectivitycheck.gstatic.com/generate_204", 0, true)
        val skew = clockSkew(ref)
        progress("Проверка ссылки: DNS → TCP → TLS → HTTP…")
        val res = NetworkProbe.run(url, 4L * 1024 * 1024, true)

        val findings = ArrayList<Finding>()
        findings.addAll(Rules.network(dev, res, skew))
        findings.addAll(relevantDevice(Rules.device(dev), "net", "download", "storage"))
        val raw = listOf(RawSection("Сеть устройства", DeviceCollector.lines(dev).filter { it.contains("сеть", true) || it.contains("DNS") || it.contains("VPN") || it.contains("Хранилище") }))
        return Diagnosis("Проверка ссылки", now, findings, raw)
    }

    fun play(ctx: Context, progress: (String) -> Unit): Diagnosis {
        val now = System.currentTimeMillis()
        progress("Состояние сети устройства…")
        val dev = DeviceCollector.snapshot(ctx)
        progress("Проверка узлов Google Play…")
        val pool = Executors.newFixedThreadPool(4)
        val probed: Pair<List<ProbeResult>, ProbeResult> = try {
            val futures = GOOGLE_HOSTS.map { h -> pool.submit(Callable { NetworkProbe.run("https://$h/", 0, false) }) }
            val captiveFuture = pool.submit(Callable { NetworkProbe.run("http://connectivitycheck.gstatic.com/generate_204", 0, true) })
            Pair(futures.map { it.get() }, captiveFuture.get())
        } finally {
            pool.shutdownNow()
        }
        val hosts = probed.first
        val captive = probed.second
        val findings = ArrayList<Finding>()
        findings.addAll(Rules.play(dev, hosts, captive, clockSkew(captive)))
        findings.addAll(relevantDevice(Rules.device(dev), "net", "install", "download", "storage"))

        val gp = listOf(dev.playStore, dev.gms)
        val raw = listOf(
            RawSection(
                "Состояние Google Play и сервисов",
                gp.map { "${it.pkg}: ${if (!it.installed) "не установлен" else "${it.versionName} (код ${it.versionCode}), ${if (it.enabled) "включён" else "отключён"}"}" }
            ),
            RawSection("Подробности проверки узлов", hosts.flatMap { h -> listOf(h.host) + h.steps.map { "   ${it.name} ${it.ms} мс: ${it.detail}" } })
        )
        return Diagnosis("Проверка Google Play", now, findings, raw)
    }

    fun downloadTest(ctx: Context, url: String, progress: (String) -> Unit): Diagnosis {
        val now = System.currentTimeMillis()
        val dev = DeviceCollector.snapshot(ctx)
        val result = DownloadTest.run(ctx, url, 20, progress)
        val findings = ArrayList<Finding>()
        findings.addAll(Rules.downloadTest(dev, result))
        findings.addAll(relevantDevice(Rules.device(dev), "download", "net", "storage"))
        return Diagnosis("Тест системного загрузчика", now, findings, emptyList())
    }

    // ------------------------------------------------------------------ APK

    fun apk(r: ApkReport, device: DeviceSnapshot): Diagnosis {
        val findings = ArrayList<Finding>(Rules.apk(device, r))
        val raw = listOf(RawSection("Устройство", DeviceCollector.lines(device)))
        return Diagnosis("Анализ APK: ${r.displayName}", System.currentTimeMillis(), findings, raw)
    }

    // ------------------------------------------------------------------ система

    fun system(ctx: Context): Diagnosis {
        val dev = DeviceCollector.snapshot(ctx)
        return Diagnosis(
            "Состояние устройства", System.currentTimeMillis(),
            Rules.device(dev), listOf(RawSection("Устройство", DeviceCollector.lines(dev)))
        )
    }
}
