package dev.appdoctor.engine

import android.content.pm.PackageManager
import android.net.ConnectivityManager
import dev.appdoctor.collect.AppSnapshot
import dev.appdoctor.collect.ApkReport
import dev.appdoctor.collect.DeviceSnapshot
import dev.appdoctor.collect.DownloadTest
import dev.appdoctor.collect.DownloadTestResult
import dev.appdoctor.collect.ProbeResult
import dev.appdoctor.core.Confidence
import dev.appdoctor.core.Finding
import dev.appdoctor.core.Fmt
import dev.appdoctor.core.Severity
import dev.appdoctor.install.InstallCodes
import dev.appdoctor.install.InstallOutcome
import java.net.URL
import kotlin.math.abs

/**
 * Правила превращают собранные факты в выводы.
 * Каждый вывод содержит факты (что измерено), смысл (что это означает) и уровень доказательности.
 */
object Rules {

    private const val MB = 1024L * 1024L
    private const val GB = 1024L * MB

    // ======================================================================= УСТРОЙСТВО

    fun device(d: DeviceSnapshot): List<Finding> {
        val out = ArrayList<Finding>()
        val n = d.net
        val src = "Системные службы Android"

        if (d.airplane) {
            out.add(
                Finding(
                    Severity.CRITICAL, Confidence.CONFIRMED, "Включён режим «в самолёте»",
                    listOf("Settings.Global.AIRPLANE_MODE_ON = 1"),
                    "Радиомодули отключены: загрузка и обновления через мобильную сеть невозможны.",
                    "Отключите режим «в самолёте» или включите Wi-Fi.", src, setOf("net")
                )
            )
        } else if (!n.connected) {
            out.add(
                Finding(
                    Severity.CRITICAL, Confidence.CONFIRMED, "Нет активного подключения к интернету",
                    listOf("ConnectivityManager: активная сеть с возможностью INTERNET отсутствует"),
                    "Ни Wi-Fi, ни мобильные данные не предоставляют системе сеть для приложений.",
                    "Включите Wi-Fi или мобильные данные.", src, setOf("net")
                )
            )
        } else if (!n.validated) {
            out.add(
                Finding(
                    Severity.WARNING, Confidence.CONFIRMED, "Система не подтвердила выход в интернет",
                    listOf(
                        "Подключение: ${n.transports.joinToString(", ").ifEmpty { "активно" }}",
                        "Признак NET_CAPABILITY_VALIDATED отсутствует"
                    ),
                    "Android подключён к сети, но собственная проверка доступа в интернет (generate_204) не прошла.",
                    "Откройте вкладку «Сеть» — там видно, на каком этапе обрывается соединение.", src, setOf("net")
                )
            )
        }
        if (n.captivePortal) {
            out.add(
                Finding(
                    Severity.CRITICAL, Confidence.CONFIRMED, "Сеть требует входа через портал авторизации",
                    listOf("Признак NET_CAPABILITY_CAPTIVE_PORTAL установлен"),
                    "Пока вы не пройдёте авторизацию в сети, приложения не получат доступ в интернет.",
                    "Откройте браузер и пройдите авторизацию в сети.", src, setOf("net")
                )
            )
        }
        if (n.vpn) {
            out.add(
                Finding(
                    Severity.INFO, Confidence.OBSERVED, "Активен VPN",
                    listOf("TRANSPORT_VPN присутствует среди сетей устройства"),
                    "Трафик приложений идёт через VPN: его фильтры, DNS и маршруты влияют на загрузки и работу сети.",
                    "Для проверки временно отключите VPN и повторите диагностику.", src, setOf("net")
                )
            )
        }
        if (n.proxy != null) {
            out.add(
                Finding(
                    Severity.INFO, Confidence.OBSERVED, "Задан HTTP-прокси",
                    listOf("Прокси: ${n.proxy}"),
                    "Часть приложений направляет запросы через прокси; неисправный прокси вызывает ошибки загрузки.",
                    "", src, setOf("net")
                )
            )
        }
        val pd = n.privateDnsMode
        if (pd == "hostname") {
            out.add(
                Finding(
                    Severity.INFO, Confidence.OBSERVED, "Включён Private DNS с указанным узлом",
                    listOf("private_dns_mode = hostname; активен: ${n.privateDnsActive}"),
                    "Если указанный DNS-узел недоступен, разрешение имён не работает во всех приложениях.",
                    "", src, setOf("net")
                )
            )
        }
        if (d.dataSaver == ConnectivityManager.RESTRICT_BACKGROUND_STATUS_ENABLED) {
            out.add(
                Finding(
                    Severity.INFO, Confidence.OBSERVED, "Включена экономия трафика",
                    listOf("RESTRICT_BACKGROUND_STATUS_ENABLED"),
                    "Фоновый трафик приложений ограничен, если для них не сделано исключение.",
                    "", src, setOf("net")
                )
            )
        }
        if (n.metered && n.connected) {
            out.add(
                Finding(
                    Severity.INFO, Confidence.OBSERVED, "Сеть тарифицируется",
                    listOf("NET_CAPABILITY_NOT_METERED отсутствует"),
                    "Крупные загрузки (в т. ч. Google Play и системный загрузчик) могут ждать Wi-Fi.",
                    "", src, setOf("net")
                )
            )
        }
        if (d.autoTime == false) {
            out.add(
                Finding(
                    Severity.WARNING, Confidence.OBSERVED, "Автоматическая дата и время выключены",
                    listOf("AUTO_TIME = 0; часы устройства: ${Fmt.time(d.takenAt)}"),
                    "Неверные часы нарушают проверку TLS-сертификатов (Google Play, загрузки, вход в аккаунты). Фактическое расхождение с сервером измеряет вкладка «Сеть».",
                    "Включите «Дата и время сети».", src, setOf("net", "time")
                )
            )
        }
        if (d.powerSave) {
            out.add(
                Finding(
                    Severity.INFO, Confidence.OBSERVED, "Включён режим экономии заряда",
                    listOf("PowerManager.isPowerSaveMode = true; заряд ${if (d.batteryPct >= 0) "${d.batteryPct}%" else "?"}"),
                    "Система ограничивает фоновую работу, синхронизацию и часть сетевых операций приложений.",
                    "", src, setOf("runtime", "net")
                )
            )
        }

        // Память и хранилище
        if (d.dataFree in 0 until 300 * MB || (d.dataFree in 0 until GB)) {
            val critical = d.dataFree < 300 * MB
            val pct = if (d.dataTotal > 0) d.dataFree * 100 / d.dataTotal else -1
            out.add(
                Finding(
                    if (critical) Severity.CRITICAL else Severity.WARNING, Confidence.OBSERVED,
                    "Мало свободного места",
                    listOf("Свободно ${Fmt.bytes(d.dataFree)} из ${Fmt.bytes(d.dataTotal)}" + if (pct >= 0) " ($pct%)" else ""),
                    "Для установки, обновления и распаковки данных нужно свободное место. Его нехватка вызывает INSTALL_FAILED_INSUFFICIENT_STORAGE и ERROR_INSUFFICIENT_SPACE.",
                    "Освободите место (кэш, видео, неиспользуемые приложения).", src, setOf("storage", "install", "net", "runtime")
                )
            )
        }
        if (d.lowMemory) {
            out.add(
                Finding(
                    Severity.WARNING, Confidence.CONFIRMED, "Система сообщает о нехватке оперативной памяти",
                    listOf("ActivityManager.MemoryInfo.lowMemory = true; свободно ${Fmt.bytes(d.ramAvail)} из ${Fmt.bytes(d.ramTotal)}"),
                    "При нехватке памяти система завершает фоновые процессы, и приложения могут перезапускаться.",
                    "Закройте тяжёлые приложения.", src, setOf("runtime")
                )
            )
        }
        if (d.thermal >= 2) {
            out.add(
                Finding(
                    if (d.thermal >= 3) Severity.WARNING else Severity.INFO, Confidence.OBSERVED, "Устройство перегрето",
                    listOf("Термостатус системы = ${d.thermal} (0 — норма, 6 — выключение)"),
                    "При перегреве система снижает частоты и может ограничивать фоновую работу.",
                    "", src, setOf("runtime")
                )
            )
        }
        if (d.alwaysFinishActivities) {
            out.add(
                Finding(
                    Severity.WARNING, Confidence.OBSERVED, "Включена опция «Не сохранять действия»",
                    listOf("always_finish_activities = 1 (параметры разработчика)"),
                    "Каждый экран уничтожается при уходе с него. Многие приложения на это не рассчитаны, и это может приводить к ошибкам и сбоям.",
                    "Выключите: Параметры → Для разработчиков → «Не сохранять действия».", src, setOf("runtime")
                )
            )
        }

        // Системные компоненты
        val wv = d.webView
        if (wv == null) {
            out.add(
                Finding(
                    Severity.WARNING, Confidence.OBSERVED, "Не определён провайдер WebView",
                    listOf("WebView.getCurrentWebViewPackage() вернул null"),
                    "Приложения со встроенными веб-страницами не смогут их показать.",
                    "Установите или включите Android System WebView / Chrome.", src, setOf("runtime")
                )
            )
        } else if (!wv.enabled) {
            out.add(
                Finding(
                    Severity.CRITICAL, Confidence.CONFIRMED, "Провайдер WebView отключён",
                    listOf("${wv.pkg} ${wv.versionName ?: ""}: отключён"),
                    "Приложения, использующие WebView, завершаются или не показывают содержимое.",
                    "Включите пакет в настройках приложений.", src, setOf("runtime")
                )
            )
        }
        if (d.gms.installed && !d.gms.enabled) {
            out.add(
                Finding(
                    Severity.WARNING, Confidence.CONFIRMED, "Сервисы Google Play отключены",
                    listOf("com.google.android.gms: отключён"),
                    "Приложения, зависящие от сервисов Google (вход, карты, push-уведомления), не будут работать.",
                    "Включите сервисы Google Play.", src, setOf("runtime", "install")
                )
            )
        }
        if (d.playStore.installed && !d.playStore.enabled) {
            out.add(
                Finding(
                    Severity.WARNING, Confidence.CONFIRMED, "Google Play отключён",
                    listOf("com.android.vending: отключён"),
                    "Установка и обновление через Google Play невозможны.",
                    "Включите приложение Google Play.", src, setOf("install", "download")
                )
            )
        }
        if (d.downloads.installed && !d.downloads.enabled) {
            out.add(
                Finding(
                    Severity.CRITICAL, Confidence.CONFIRMED, "Отключён системный менеджер загрузок",
                    listOf("com.android.providers.downloads: отключён"),
                    "Приложения, использующие системный загрузчик (DownloadManager), не смогут скачивать файлы.",
                    "Включите «Менеджер загрузок» в настройках приложений (раздел «Системные»).", src, setOf("download", "net")
                )
            )
        }
        for (i in d.installers) {
            if (!i.enabled) {
                out.add(
                    Finding(
                        Severity.CRITICAL, Confidence.CONFIRMED, "Отключён установщик пакетов",
                        listOf("${i.pkg}: отключён"),
                        "Системное окно установки не сможет открыться, установка APK невозможна.",
                        "Включите пакет установщика в настройках приложений.", src, setOf("install")
                    )
                )
            }
        }
        if (d.installBlocked) {
            out.add(
                Finding(
                    Severity.CRITICAL, Confidence.CONFIRMED, "Установка приложений запрещена ограничением",
                    listOf("UserManager.DISALLOW_INSTALL_APPS = true"),
                    "Политика устройства или профиля пользователя блокирует любые установки (код INSTALL_FAILED_USER_RESTRICTED).",
                    "Ограничение снимает владелец политики (администратор устройства, родительский контроль).", src, setOf("install")
                )
            )
        }
        if (d.unknownSourcesBlocked) {
            out.add(
                Finding(
                    Severity.WARNING, Confidence.CONFIRMED, "Запрещена установка из неизвестных источников",
                    listOf("UserManager.DISALLOW_INSTALL_UNKNOWN_SOURCES = true"),
                    "APK-файлы вне магазина установить нельзя, пока ограничение действует.",
                    "Ограничение снимает владелец политики устройства.", src, setOf("install")
                )
            )
        }
        if (d.pageSize >= 16384) {
            out.add(
                Finding(
                    Severity.INFO, Confidence.CONFIRMED, "Устройство использует страницы памяти 16 КБ",
                    listOf("Размер страницы: ${d.pageSize} Б"),
                    "Приложения с нативными библиотеками, не выровненными под 16 КБ, не смогут их загрузить.",
                    "", src, setOf("runtime", "install")
                )
            )
        }

        if (out.none { it.severity == Severity.CRITICAL || it.severity == Severity.WARNING }) {
            out.add(
                Finding(
                    Severity.OK, Confidence.CONFIRMED, "Проблем в окружении устройства не найдено",
                    listOf(
                        "Проверено: сеть и её валидация, режим «в самолёте», дата и время, свободное место, память, перегрев, WebView, сервисы Google, менеджер загрузок, установщик, ограничения установки, «Не сохранять действия»"
                    ),
                    "Ни один из проверенных пунктов не отклоняется от нормы. Если проблема остаётся, причина вне этих пунктов — используйте диагностику конкретного приложения, сети или APK.",
                    "", src, setOf("net", "install", "download", "runtime")
                )
            )
        }
        return out
    }

    // ======================================================================= ПРИЛОЖЕНИЕ

    fun app(d: DeviceSnapshot, a: AppSnapshot): List<Finding> {
        val out = ArrayList<Finding>()
        val src = "PackageManager"

        val disabledSetting = a.enabledSetting == PackageManager.COMPONENT_ENABLED_STATE_DISABLED ||
            a.enabledSetting == PackageManager.COMPONENT_ENABLED_STATE_DISABLED_USER
        if (disabledSetting || !a.enabledFlag) {
            out.add(
                Finding(
                    Severity.CRITICAL, Confidence.CONFIRMED, "Приложение отключено",
                    listOf("getApplicationEnabledSetting = ${a.enabledSetting}", "ApplicationInfo.enabled = ${a.enabledFlag}"),
                    "Отключённое приложение не запускается и не может быть вызвано другими приложениями.",
                    "Включите приложение: Параметры → Приложения → ${a.label} → Включить.", src, setOf("launch")
                )
            )
        } else if (a.enabledSetting == PackageManager.COMPONENT_ENABLED_STATE_DISABLED_UNTIL_USED) {
            out.add(
                Finding(
                    Severity.INFO, Confidence.CONFIRMED, "Приложение в состоянии «отключено до использования»",
                    listOf("COMPONENT_ENABLED_STATE_DISABLED_UNTIL_USED"),
                    "Системное приложение будет включено, когда им воспользуются.", "", src, setOf("launch")
                )
            )
        }
        if (a.suspended) {
            out.add(
                Finding(
                    Severity.CRITICAL, Confidence.CONFIRMED, "Приложение приостановлено системой",
                    listOf("ApplicationInfo.FLAG_SUSPENDED установлен"),
                    "Запуск приостановленного приложения блокируется (цифровое благополучие, родительский контроль или политика администратора).",
                    "Снимите приостановку в том приложении, которое её задало.", src, setOf("launch")
                )
            )
        }
        if (a.stopped) {
            out.add(
                Finding(
                    Severity.INFO, Confidence.OBSERVED, "Приложение в состоянии «остановлено»",
                    listOf("ApplicationInfo.FLAG_STOPPED установлен"),
                    "Приложение либо ни разу не запускалось после установки, либо было остановлено принудительно. Пока вы не откроете его, оно не получает широковещательные события и не выполняет фоновые задачи.",
                    "Один раз откройте приложение.", src, setOf("launch", "runtime")
                )
            )
        }
        if (a.launcherDisabled) {
            out.add(
                Finding(
                    Severity.CRITICAL, Confidence.CONFIRMED, "Отключена стартовая активность",
                    listOf("Все LAUNCHER-активности (${a.launcherActivity}) отключены"),
                    "Значок приложения не может запустить ни один экран.",
                    "Включите приложение или переустановите его.", src, setOf("launch")
                )
            )
        } else if (a.launcherActivity == null) {
            out.add(
                Finding(
                    Severity.INFO, Confidence.CONFIRMED, "У приложения нет значка запуска",
                    listOf("Нет активности с категорией LAUNCHER"),
                    "Это приложение-служба или библиотека: из лаунчера открыть его нельзя.", "", src, setOf("launch")
                )
            )
        }
        if (a.disabledComponents.isNotEmpty()) {
            out.add(
                Finding(
                    Severity.WARNING, Confidence.OBSERVED, "Отключены компоненты приложения: ${a.disabledComponents.size}",
                    a.disabledComponents.take(12) + if (a.disabledComponents.size > 12) listOf("…и ещё ${a.disabledComponents.size - 12}") else emptyList<String>(),
                    "Часть компонентов выключена (пользователем, блокировщиком компонентов или самим приложением). Обращение к выключенному компоненту может приводить к ошибкам.",
                    "Если вы использовали блокировщик компонентов — включите их обратно.", src, setOf("runtime", "launch")
                )
            )
        }

        // ABI
        if (a.libAbis.isNotEmpty()) {
            val common = d.abis.filter { it in a.libAbis }
            if (common.isEmpty()) {
                out.add(
                    Finding(
                        Severity.CRITICAL, Confidence.CONFIRMED, "Нативные библиотеки приложения не подходят этому устройству",
                        listOf("ABI в приложении: ${a.libAbis.joinToString(", ")}", "ABI устройства: ${d.abis.joinToString(", ")}"),
                        "Нет ни одной общей архитектуры: загрузка нативных библиотек завершится ошибкой UnsatisfiedLinkError.",
                        "Нужна сборка приложения под архитектуру вашего устройства.", "ZIP-каталоги lib/ в APK и Build.SUPPORTED_ABIS", setOf("launch", "runtime")
                    )
                )
            } else if (common.first() != d.abis.first()) {
                out.add(
                    Finding(
                        Severity.INFO, Confidence.OBSERVED, "Приложение использует не основной ABI устройства",
                        listOf("Основной ABI устройства: ${d.abis.first()}", "Используется: ${common.first()}", "ABI в приложении: ${a.libAbis.joinToString(", ")}"),
                        "Приложение работает в режиме совместимости (например, 32-битное на 64-битном устройстве). Это допустимо, но в новых устройствах 32-битный режим убирают.",
                        "", "ZIP-каталоги lib/ в APK", setOf("runtime")
                    )
                )
            }
        }
        if (a.misalignedLibs.isNotEmpty()) {
            val critical = d.pageSize >= 16384
            out.add(
                Finding(
                    if (critical) Severity.CRITICAL else Severity.INFO, Confidence.CONFIRMED,
                    if (critical) "Нативные библиотеки не выровнены под 16 КБ страницы" else "Приложение не готово к устройствам с 16 КБ страницами",
                    listOf("Размер страницы этого устройства: ${d.pageSize} Б") + a.misalignedLibs.take(8),
                    if (critical) "Загрузчик отказывается загружать библиотеки с выравниванием меньше размера страницы: приложение падает при запуске или при обращении к ним."
                    else "На этом устройстве проблемы нет (страница 4 КБ), но на устройствах с 16 КБ страницами эти библиотеки не загрузятся.",
                    "Нужна обновлённая сборка приложения.", "ELF-заголовки .so внутри APK", setOf("launch", "runtime")
                )
            )
        }

        // SDK
        if (a.minSdk > d.sdk) {
            out.add(
                Finding(
                    Severity.CRITICAL, Confidence.CONFIRMED, "Приложению нужна более новая версия Android",
                    listOf("minSdk приложения: ${a.minSdk}", "API устройства: ${d.sdk}"),
                    "Приложение требует API ${a.minSdk} и выше.", "", src, setOf("launch")
                )
            )
        }
        if (d.sdk >= 34 && a.targetSdk in 1..22) {
            out.add(
                Finding(
                    Severity.INFO, Confidence.OBSERVED, "Приложение собрано под очень старую версию Android",
                    listOf("targetSdk = ${a.targetSdk}; API устройства: ${d.sdk}"),
                    "Начиная с Android 14 установка приложений с targetSdk ниже 23 блокируется (в Android 15 порог 24). Уже установленное приложение продолжает запускаться, но переустановить или обновить его в таком виде система может отказаться.",
                    "", src, setOf("install", "runtime")
                )
            )
        }

        if (a.notGrantedDangerous.isNotEmpty()) {
            out.add(
                Finding(
                    Severity.INFO, Confidence.OBSERVED, "Не выданы опасные разрешения: ${a.notGrantedDangerous.size}",
                    a.notGrantedDangerous.take(15).map { it.removePrefix("android.permission.") },
                    "Приложение запрашивает эти разрешения, но они сейчас не выданы (отказ или ещё не запрашивались). Функции, которым они нужны, могут не работать.",
                    "Выдайте нужные разрешения в настройках приложения.", src, setOf("runtime")
                )
            )
        }
        if (!a.ignoresBatteryOpt && !a.isSystem) {
            out.add(
                Finding(
                    Severity.INFO, Confidence.OBSERVED, "Приложение работает под оптимизацией батареи",
                    listOf("isIgnoringBatteryOptimizations = false"),
                    "Система может откладывать его фоновые задачи и синхронизацию. Для приложений, которым нужна фоновая работа, это частая причина «не приходят уведомления».",
                    "При необходимости исключите приложение из оптимизации батареи.", src, setOf("runtime")
                )
            )
        }
        if (a.debuggable) {
            out.add(
                Finding(
                    Severity.INFO, Confidence.CONFIRMED, "Приложение собрано в отладочном режиме",
                    listOf("FLAG_DEBUGGABLE установлен"), "Отладочные сборки обычно медленнее и ведут себя иначе, чем релизные.", "", src, setOf("runtime")
                )
            )
        }

        if (out.none { it.severity == Severity.CRITICAL || it.severity == Severity.WARNING }) {
            out.add(
                Finding(
                    Severity.OK, Confidence.CONFIRMED, "Состояние пакета в порядке",
                    listOf("Проверено: включение, приостановка, точка входа, компоненты, ABI, выравнивание библиотек, minSdk, разрешения"),
                    "Система не показывает препятствий для запуска этого приложения.", "", src, setOf("launch")
                )
            )
        }
        return out
    }

    // ======================================================================= СЕТЬ

    private fun host(url: String): String = try {
        URL(url).host ?: url
    } catch (e: Exception) {
        url
    }

    private val SINKHOLES = setOf("0.0.0.0", "127.0.0.1", "::", "::1", "0:0:0:0:0:0:0:0", "0:0:0:0:0:0:0:1")

    /** Находит причину, по которой проверка остановилась на DNS/TCP/TLS. */
    fun probeFailure(d: DeviceSnapshot, p: ProbeResult, skewMs: Long?): Finding? {
        val f = p.failure ?: return null
        val causes = f.causes.joinToString(" ← ")
        val msg = f.message
        val netFacts = listOf(
            "DNS-серверы: ${d.net.dnsServers.joinToString(", ").ifEmpty { "не определены" }}",
            "Private DNS: ${d.net.privateDnsMode ?: "?"}; VPN: ${if (d.net.vpn) "да" else "нет"}; прокси: ${d.net.proxy ?: "нет"}"
        )
        val tags = setOf("net", "download")

        return when (f.stage) {
            "URL" -> Finding(
                Severity.CRITICAL, Confidence.CONFIRMED, "Ссылка некорректна",
                listOf(msg), "Ссылку нельзя разобрать как http/https.", "Проверьте адрес.", "java.net.URL", tags
            )

            "DNS" -> {
                val timeout = causes.contains("TimeoutException")
                Finding(
                    Severity.CRITICAL, Confidence.CONFIRMED, "Не удаётся определить адрес сервера (DNS)",
                    listOf("Узел: ${p.host}", "Ошибка: ${p.steps.lastOrNull()?.detail ?: msg}") + netFacts,
                    if (timeout) "DNS-сервер не ответил за 12 секунд."
                    else "Системный преобразователь имён не смог получить IP-адрес для узла (UnknownHostException): имени нет в DNS, либо DNS-запрос заблокирован или не дошёл.",
                    "Проверьте Private DNS, VPN и блокировщики с DNS-фильтром; попробуйте другую сеть.", "InetAddress.getAllByName", tags
                )
            }

            "TCP" -> {
                val text = (p.steps.lastOrNull()?.detail ?: msg)
                val meaning = when {
                    text.contains("refused", true) -> "Сервер активно отклонил соединение (ECONNREFUSED): на этом порту никто не слушает или соединения не принимаются."
                    text.contains("timed out", true) || causes.contains("SocketTimeoutException") -> "Соединение не установлено за 8 секунд: пакеты не доходят до сервера или ответ не возвращается."
                    text.contains("unreachable", true) -> "Нет маршрута до сети назначения (Network is unreachable)."
                    else -> "TCP-соединение не установлено; сообщение системы приведено в фактах."
                }
                Finding(
                    Severity.CRITICAL, Confidence.CONFIRMED, "Не удаётся соединиться с сервером (TCP)",
                    listOf("Узел: ${p.host}:${p.port}", "Адреса: ${p.addresses.joinToString(", ")}") + text.lines() + netFacts,
                    meaning, "Проверьте другую сеть и VPN; убедитесь, что сервер работает.", "Socket.connect", tags
                )
            }

            "TLS" -> tlsFailure(d, p, f.causes, msg, skewMs, tags)

            else -> null
        }
    }

    private fun tlsFailure(
        d: DeviceSnapshot, p: ProbeResult, causes: List<String>, msg: String, skewMs: Long?, tags: Set<String>
    ): Finding {
        val all = causes.joinToString(" ← ")
        val clock = listOf(
            "Часы устройства: ${Fmt.time(System.currentTimeMillis())}",
            "Автоопределение времени: ${when (d.autoTime) { true -> "включено"; false -> "выключено"; null -> "неизвестно" }}"
        ) + (if (skewMs != null) listOf("Расхождение с сервером времени: ${Fmt.duration(abs(skewMs))}") else emptyList<String>())
        val net = listOf("VPN: ${if (d.net.vpn) "да" else "нет"}; прокси: ${d.net.proxy ?: "нет"}")
        val common = listOf("Узел: ${p.host}", "Ошибка системы: ${p.steps.lastOrNull()?.detail ?: msg}")

        return when {
            all.contains("hostname-mismatch") -> Finding(
                Severity.CRITICAL, Confidence.CONFIRMED, "Сертификат выдан не для этого узла",
                common + listOf("Сертификат: ${p.tls?.subject ?: "?"}"),
                "Имя в адресе не совпадает с именем в сертификате: безопасное соединение отвергается.",
                "Проверьте адрес. Если адрес верный — сервер или перехватывающий прокси подставляет чужой сертификат.", "SSLSession", tags
            )

            all.contains("CertificateExpired") || all.contains("CertificateNotYetValid") -> {
                val skewBig = skewMs != null && abs(skewMs) > 10 * 60_000L
                Finding(
                    Severity.CRITICAL, Confidence.CONFIRMED,
                    if (skewBig) "Сертификат отвергнут: часы устройства неверны" else "Срок действия сертификата не прошёл проверку",
                    common + clock,
                    if (skewBig) "Часы устройства расходятся с сервером больше чем на 10 минут, поэтому действующий сертификат кажется просроченным или ещё не действующим."
                    else "Сертификат просрочен, ещё не действует или часы устройства неверны. Расхождение часов с сервером измерить не удалось.",
                    "Включите автоопределение даты и времени и повторите.", "TLS-рукопожатие", tags + "time"
                )
            }

            all.contains("CertPathValidatorException") || msg.contains("Trust anchor", true) -> Finding(
                Severity.CRITICAL, Confidence.CONFIRMED, "Сертификат сервера не доверяется системой",
                common + net + clock,
                "Цепочка сертификатов не ведёт к корневому сертификату из хранилища Android. Так бывает с самоподписанными и корпоративными сертификатами, при перехвате трафика (прокси, антивирус, VPN) и при устаревшем хранилище корневых сертификатов.",
                "Отключите VPN/прокси и повторите. Если не помогло — сертификат сервера не является общедоверенным.", "TLS-рукопожатие", tags
            )

            all.contains("SocketTimeoutException") -> Finding(
                Severity.CRITICAL, Confidence.CONFIRMED, "Сервер не завершил TLS-рукопожатие",
                common + net,
                "TCP-соединение есть, но за 10 секунд защищённое соединение не согласовано.",
                "Повторите в другой сети; отключите VPN.", "TLS-рукопожатие", tags
            )

            else -> Finding(
                Severity.CRITICAL, Confidence.CONFIRMED, "Не удалось установить защищённое соединение (TLS)",
                common + net + clock,
                "Рукопожатие TLS завершилось ошибкой; сообщение системы приведено выше. Типы исключений: ${causes.joinToString(" ← ")}.",
                "Повторите в другой сети.", "TLS-рукопожатие", tags
            )
        }
    }

    /** Полный разбор результата проверки ссылки (скачивание). */
    fun network(d: DeviceSnapshot, p: ProbeResult, skewMs: Long?): List<Finding> {
        val out = ArrayList<Finding>()
        val tags = setOf("net", "download")
        val stepFacts = p.steps.map { s -> "${if (s.ok) "✔" else "✖"} ${s.name} (${s.ms} мс): ${s.detail}" }

        // Заглушка DNS
        if (p.addresses.isNotEmpty() && p.addresses.all { it in SINKHOLES }) {
            out.add(
                Finding(
                    Severity.CRITICAL, Confidence.CONFIRMED, "DNS возвращает заглушку вместо адреса сервера",
                    listOf("Узел: ${p.host}", "Ответ DNS: ${p.addresses.joinToString(", ")}"),
                    "Адреса вида 0.0.0.0 / 127.0.0.1 не принадлежат серверу. Так отвечают фильтры, которые блокируют узел: файл hosts, DNS-блокировщик рекламы, приватный DNS или VPN-фильтр.",
                    "Отключите блокировщик/фильтр или добавьте узел в исключения.", "InetAddress.getAllByName", tags
                )
            )
        }

        val fail = probeFailure(d, p, skewMs)
        if (fail != null) {
            out.add(fail)
            out.add(Finding(Severity.INFO, Confidence.CONFIRMED, "Ход проверки", stepFacts, "", "", "NetworkProbe", tags))
            return out
        }

        val h = p.http
        val tls = p.tls
        if (!p.https) {
            out.add(
                Finding(
                    Severity.INFO, Confidence.CONFIRMED, "Ссылка использует незашифрованный HTTP",
                    listOf("Схема: http://"),
                    "Приложения, собранные под Android 9 (API 28) и новее, по умолчанию запрещают открытый HTTP (cleartext). Такая загрузка в них завершится ошибкой, хотя AppDoctor её выполнил.",
                    "Используйте https://, если сервер его поддерживает.", "URL", tags
                )
            )
        }

        if (h != null) {
            if (h.error != null && h.status < 0) {
                out.add(
                    Finding(
                        Severity.CRITICAL, Confidence.CONFIRMED, "HTTP-запрос не выполнен",
                        listOf(h.error) + h.chain,
                        "Соединение с сервером установлено, но запрос завершился исключением.",
                        "Повторите в другой сети; проверьте ссылку.", "HttpURLConnection", tags
                    )
                )
            } else if (h.tooManyRedirects) {
                out.add(
                    Finding(
                        Severity.CRITICAL, Confidence.CONFIRMED, "Слишком много перенаправлений",
                        h.chain.take(12),
                        "Сервер отправил больше 10 перенаправлений подряд; системный загрузчик в этом случае возвращает ERROR_TOO_MANY_REDIRECTS.",
                        "Цепочка перенаправлений ведёт по кругу — проблема на стороне сервера или ссылки.", "HttpURLConnection", tags
                    )
                )
            } else {
                out.addAll(httpStatusFindings(d, p, h, skewMs, tags))
            }
        }

        // TLS-детали и сроки
        if (tls != null && tls.notAfter > 0) {
            val left = tls.notAfter - System.currentTimeMillis()
            if (left in 0..(7 * 24 * 3600_000L)) {
                out.add(
                    Finding(
                        Severity.INFO, Confidence.CONFIRMED, "Сертификат сервера скоро истекает",
                        listOf("Действует до ${Fmt.time(tls.notAfter)}"), "После истечения соединения с этим сервером будут отвергаться.", "", "TLS", tags
                    )
                )
            }
        }

        // Часы
        if (skewMs != null && abs(skewMs) > 5 * 60_000L) {
            out.add(
                Finding(
                    Severity.WARNING, Confidence.CONFIRMED, "Часы устройства расходятся с серверами",
                    listOf("Разница: ${Fmt.duration(abs(skewMs))} (${if (skewMs > 0) "устройство спешит" else "устройство отстаёт"})"),
                    "При расхождении больше нескольких минут нарушается проверка сертификатов и подписанных запросов.",
                    "Включите автоопределение даты и времени.", "Заголовок Date ответа сервера", tags + "time"
                )
            )
        }

        out.add(
            Finding(
                Severity.INFO, Confidence.CONFIRMED, "Ход проверки",
                stepFacts + (tls?.let {
                    listOf(
                        "Сертификат: ${it.subject}", "Издатель: ${it.issuer}",
                        "Действует: ${Fmt.time(it.notBefore)} — ${Fmt.time(it.notAfter)}"
                    )
                } ?: emptyList<String>()),
                "", "", "NetworkProbe", tags
            )
        )
        return out
    }

    private fun httpStatusFindings(
        d: DeviceSnapshot, p: ProbeResult, h: dev.appdoctor.collect.HttpResult, skewMs: Long?, tags: Set<String>
    ): List<Finding> {
        val out = ArrayList<Finding>()
        val facts = ArrayList<String>()
        facts.add("HTTP-статус: ${h.status}")
        if (h.chain.size > 1) facts.add("Перенаправления: " + h.chain.joinToString(" → "))
        h.contentType?.let { facts.add("Content-Type: $it") }
        if (h.totalSize >= 0) facts.add("Размер: ${Fmt.bytes(h.totalSize)}")
        h.acceptRanges?.let { facts.add("Accept-Ranges: $it") }
        h.server?.let { facts.add("Server: $it") }
        h.disposition?.let { facts.add("Content-Disposition: $it") }
        facts.add("Запрос выполнен с собственным User-Agent и без авторизации")

        val code = h.status
        when {
            code in 200..299 -> {
                // Страница вместо файла
                val path = try {
                    URL(p.url).path.lowercase()
                } catch (e: Exception) {
                    ""
                }
                val fileLike = listOf(".apk", ".apks", ".xapk", ".apkm", ".zip", ".bin", ".obb").any { path.endsWith(it) } ||
                    (h.disposition?.lowercase()?.contains(".apk") == true)
                val html = h.contentType?.lowercase()?.startsWith("text/html") == true
                if (html && fileLike) {
                    out.add(
                        Finding(
                            Severity.CRITICAL, Confidence.CONFIRMED, "Сервер вернул веб-страницу вместо файла",
                            facts,
                            "Ссылка выглядит как ссылка на файл, но сервер ответил HTML-страницей (вход в аккаунт, капча, страница ошибки). Если сохранить её как APK, установка завершится ошибкой разбора пакета.",
                            "Откройте ссылку в браузере и получите настоящую ссылку на файл.", "HTTP", tags
                        )
                    )
                } else {
                    out.add(
                        Finding(
                            Severity.OK, Confidence.CONFIRMED, "Сервер отвечает и отдаёт данные",
                            facts + "Пройдены этапы: DNS, TCP${if (p.https) ", TLS" else ""}, HTTP",
                            "С этого устройства и этой сети ссылка технически доступна. Проверка не заменяет авторизацию приложения: если приложению нужен вход или особый User-Agent, ответ сервера для него может отличаться.",
                            "", "HTTP", tags
                        )
                    )
                }

                // Размер против места
                if (h.totalSize > 0 && d.dataFree >= 0) {
                    if (h.totalSize > d.dataFree) {
                        out.add(
                            Finding(
                                Severity.CRITICAL, Confidence.CONFIRMED, "Файл больше свободного места",
                                listOf("Размер файла: ${Fmt.bytes(h.totalSize)}", "Свободно: ${Fmt.bytes(d.dataFree)}"),
                                "Загрузка завершится ошибкой нехватки места (ERROR_INSUFFICIENT_SPACE).",
                                "Освободите место.", "Content-Length и StatFs", tags + "storage"
                            )
                        )
                    } else if (h.totalSize * 2 > d.dataFree) {
                        out.add(
                            Finding(
                                Severity.WARNING, Confidence.OBSERVED, "Свободного места впритык",
                                listOf("Размер файла: ${Fmt.bytes(h.totalSize)}", "Свободно: ${Fmt.bytes(d.dataFree)}"),
                                "Скачать файл можно, но для установки или распаковки обычно нужно в несколько раз больше места.",
                                "Освободите место.", "Content-Length и StatFs", tags + "storage"
                            )
                        )
                    }
                }

                // Докачка
                if (h.status == 200 && h.totalSize > 0 && !h.rangeHonored && h.bytesRead > 0 && h.acceptRanges?.lowercase() != "bytes") {
                    out.add(
                        Finding(
                            Severity.INFO, Confidence.CONFIRMED, "Сервер не поддерживает докачку",
                            listOf("Запрос с заголовком Range получил полный ответ (200), а не 206"),
                            "При обрыве загрузка начнётся заново; системный загрузчик в такой ситуации может вернуть ERROR_CANNOT_RESUME.",
                            "", "HTTP Range", tags
                        )
                    )
                }

                // Скорость и обрывы
                if (h.error != null) {
                    out.add(
                        Finding(
                            Severity.CRITICAL, Confidence.CONFIRMED, "Передача оборвалась",
                            listOf(h.error, "Получено до обрыва: ${Fmt.bytes(h.bytesRead)} за ${h.readMs} мс"),
                            "Соединение разорвано посреди передачи — загрузка крупного файла в таких условиях будет прерываться.",
                            "Попробуйте другую сеть; отключите VPN.", "Чтение потока", tags
                        )
                    )
                } else if (h.bytesRead >= 256 * 1024 && h.readMs > 0) {
                    val speed = h.bytesRead * 1000.0 / h.readMs
                    if (speed < 50 * 1024) {
                        out.add(
                            Finding(
                                Severity.WARNING, Confidence.OBSERVED, "Очень низкая скорость",
                                listOf("Скорость: ${Fmt.speed(speed)} (${Fmt.bytes(h.bytesRead)} за ${h.readMs} мс)"),
                                "Крупная загрузка будет идти очень долго и может прерываться по таймауту.", "", "Замер чтения", tags
                            )
                        )
                    } else {
                        out.add(
                            Finding(
                                Severity.INFO, Confidence.OBSERVED, "Измеренная скорость: ${Fmt.speed(speed)}",
                                listOf("${Fmt.bytes(h.bytesRead)} за ${h.readMs} мс; наибольшая пауза между данными: ${h.maxStallMs} мс"),
                                "", "", "Замер чтения", tags
                            )
                        )
                    }
                    if (h.maxStallMs > 5000) {
                        out.add(
                            Finding(
                                Severity.WARNING, Confidence.OBSERVED, "Были паузы в передаче",
                                listOf("Наибольшая пауза между порциями данных: ${h.maxStallMs} мс"),
                                "Нестабильный канал: загрузчики с коротким таймаутом могут прерывать такие загрузки.", "", "Замер чтения", tags
                            )
                        )
                    }
                }
            }

            code == 401 || code == 403 -> out.add(
                Finding(
                    Severity.CRITICAL, Confidence.CONFIRMED, "Сервер отказал в доступе (HTTP $code)",
                    facts,
                    "Сервер понял запрос, но не разрешает доступ: нужна авторизация, ссылка устарела (временная подпись), ограничение по региону или блокировка по User-Agent.",
                    "Получите свежую ссылку из браузера с выполненным входом.", "HTTP", tags
                )
            )

            code == 404 || code == 410 -> out.add(
                Finding(
                    Severity.CRITICAL, Confidence.CONFIRMED, "Файл не найден на сервере (HTTP $code)",
                    facts,
                    "Сервер отвечает, но по этому адресу ничего нет или файл удалён.",
                    "Проверьте ссылку или найдите актуальную.", "HTTP", tags
                )
            )

            code == 407 -> out.add(
                Finding(
                    Severity.CRITICAL, Confidence.CONFIRMED, "Прокси требует авторизации (HTTP 407)",
                    facts, "Запрос идёт через прокси, который требует логин и пароль.", "Проверьте настройки прокси/VPN.", "HTTP", tags
                )
            )

            code == 416 -> out.add(
                Finding(
                    Severity.WARNING, Confidence.CONFIRMED, "Сервер отклонил диапазон (HTTP 416)",
                    facts, "Запрошенный диапазон байтов недопустим для этого файла (файл изменился или пуст).", "", "HTTP", tags
                )
            )

            code == 429 -> out.add(
                Finding(
                    Severity.CRITICAL, Confidence.CONFIRMED, "Слишком много запросов (HTTP 429)",
                    facts + (h.retryAfter?.let { listOf("Retry-After: $it") } ?: emptyList<String>()),
                    "Сервер ограничил частоту запросов с вашего адреса.", "Подождите и повторите.", "HTTP", tags
                )
            )

            code in 500..599 -> out.add(
                Finding(
                    Severity.CRITICAL, Confidence.CONFIRMED, "Ошибка на стороне сервера (HTTP $code)",
                    facts, "Сервер сообщает о внутренней ошибке или недоступности. Проблема не на вашем устройстве.",
                    "Повторите позже.", "HTTP", tags
                )
            )

            else -> out.add(
                Finding(
                    Severity.WARNING, Confidence.CONFIRMED, "Неожиданный ответ сервера (HTTP $code)",
                    facts, "Системный загрузчик такие коды не обрабатывает (ERROR_UNHANDLED_HTTP_CODE).", "", "HTTP", tags
                )
            )
        }
        return out
    }

    /** Проверка доступности узлов Google Play. */
    fun play(d: DeviceSnapshot, hosts: List<ProbeResult>, captive: ProbeResult, skewMs: Long?): List<Finding> {
        val out = ArrayList<Finding>()
        val tags = setOf("net", "download", "install")
        val core = setOf("play.google.com", "android.clients.google.com", "play.googleapis.com")

        val lines = hosts.map { r ->
            if (r.failure == null && r.steps.all { it.ok }) {
                "✔ ${r.host} — " + r.steps.joinToString(", ") { "${it.name} ${it.ms} мс" }
            } else {
                val bad = r.steps.lastOrNull { !it.ok }
                "✖ ${r.host} — ${bad?.name ?: r.failure?.stage}: ${bad?.detail ?: r.failure?.message}"
            }
        }
        val failed = hosts.filter { it.failure != null }
        val coreFailed = failed.any { it.host in core }
        out.add(
            Finding(
                if (failed.isEmpty()) Severity.OK else if (coreFailed) Severity.CRITICAL else Severity.WARNING,
                Confidence.CONFIRMED,
                if (failed.isEmpty()) "Узлы Google Play доступны" else "Часть узлов Google Play недоступна: ${failed.size} из ${hosts.size}",
                lines,
                if (failed.isEmpty()) "DNS, соединение и TLS для всех проверенных узлов проходят."
                else "Google Play скачивает приложения и проверяет лицензии через эти узлы. Недоступность основных узлов приводит к ошибкам загрузки и обновления в магазине.",
                if (failed.isEmpty()) "" else "Разберите причины ниже.", "NetworkProbe", tags
            )
        )
        for (r in failed) probeFailure(d, r, skewMs)?.let { out.add(it) }

        val st = captive.http?.status
        if (captive.failure == null && st != null) {
            if (st == 204) {
                out.add(
                    Finding(
                        Severity.OK, Confidence.CONFIRMED, "Проверка выхода в интернет пройдена",
                        listOf("connectivitycheck.gstatic.com/generate_204 → HTTP 204"),
                        "Так же проверяет сеть сам Android: ответ 204 означает прямой доступ без перехвата.", "", "HTTP", tags
                    )
                )
            } else if (st > 0) {
                out.add(
                    Finding(
                        Severity.WARNING, Confidence.CONFIRMED, "Проверка выхода в интернет вернула не 204",
                        listOf("connectivitycheck.gstatic.com/generate_204 → HTTP $st") + (captive.http?.chain?.take(4) ?: emptyList<String>()),
                        "Ожидался ответ 204. Другой ответ означает, что запрос перехвачен (портал авторизации, фильтр) или перенаправлен.",
                        "Откройте любую страницу в браузере и пройдите вход в сети.", "HTTP", tags
                    )
                )
            }
        }
        if (skewMs != null && abs(skewMs) > 5 * 60_000L) {
            out.add(
                Finding(
                    Severity.WARNING, Confidence.CONFIRMED, "Часы устройства расходятся с серверами Google",
                    listOf("Разница: ${Fmt.duration(abs(skewMs))}"),
                    "Google Play и сервисы Google отвергают соединения при заметном расхождении времени.",
                    "Включите автоопределение даты и времени.", "Заголовок Date", tags + "time"
                )
            )
        }
        return out
    }

    // ======================================================================= ЗАГРУЗЧИК

    fun downloadTest(d: DeviceSnapshot, r: DownloadTestResult): List<Finding> {
        val tags = setOf("download", "net")
        val src = "DownloadManager"
        if (r.enqueueError != null) {
            return listOf(
                Finding(
                    Severity.CRITICAL, Confidence.CONFIRMED, "Системный загрузчик не принял задачу",
                    listOf(r.enqueueError, "Менеджер загрузок: " + when {
                        !d.downloads.installed -> "не установлен"
                        !d.downloads.enabled -> "ОТКЛЮЧЁН"
                        else -> "включён"
                    }),
                    "Загрузчик отверг запрос ещё до начала передачи (неподдерживаемый адрес, недоступное хранилище или отключённый компонент).",
                    "Проверьте, что «Менеджер загрузок» включён, и что ссылка начинается с http:// или https://.", src, tags
                )
            )
        }
        val facts = r.timeline + listOf(
            "Получено: ${Fmt.bytes(r.bytes)}" + if (r.total > 0) " из ${Fmt.bytes(r.total)}" else "",
            "Длительность теста: ${r.seconds} с"
        )
        return when (r.status) {
            android.app.DownloadManager.STATUS_SUCCESSFUL -> listOf(
                Finding(
                    Severity.OK, Confidence.CONFIRMED, "Системный загрузчик скачал файл",
                    facts, "Файл полностью получен через DownloadManager — ту же службу используют многие приложения.", "", src, tags
                )
            )

            android.app.DownloadManager.STATUS_FAILED -> {
                val meaning = when (r.reason) {
                    android.app.DownloadManager.ERROR_INSUFFICIENT_SPACE -> "Не хватило места для сохранения файла."
                    android.app.DownloadManager.ERROR_HTTP_DATA_ERROR -> "Передача данных прервана ошибкой на уровне HTTP/TCP: обрыв соединения, таймаут или некорректный ответ сервера."
                    android.app.DownloadManager.ERROR_TOO_MANY_REDIRECTS -> "Сервер отправил слишком много перенаправлений."
                    android.app.DownloadManager.ERROR_CANNOT_RESUME -> "Докачка невозможна: сервер или файл изменились."
                    android.app.DownloadManager.ERROR_DEVICE_NOT_FOUND -> "Нет доступного накопителя для сохранения файла."
                    android.app.DownloadManager.ERROR_FILE_ERROR -> "Ошибка записи файла в файловой системе."
                    android.app.DownloadManager.ERROR_UNHANDLED_HTTP_CODE -> "Сервер вернул HTTP-код, который загрузчик не обрабатывает."
                    else -> if (r.reason in 100..599) "Сервер ответил HTTP-кодом ${r.reason}; загрузчик счёл его ошибкой." else "Причина указана в коде выше."
                }
                listOf(
                    Finding(
                        Severity.CRITICAL, Confidence.CONFIRMED, "Загрузка завершилась ошибкой",
                        listOf(r.reasonText) + facts, meaning,
                        "Используйте вкладку «Сеть» → «Проверить ссылку»: она покажет, на каком этапе возникает сбой.", src, tags
                    )
                )
            }

            android.app.DownloadManager.STATUS_PAUSED -> listOf(
                Finding(
                    Severity.WARNING, Confidence.CONFIRMED, "Загрузка приостановлена системой",
                    listOf(r.reasonText) + facts,
                    "Загрузчик сам поставил загрузку на паузу и ждёт условий: сети, Wi-Fi или повтора после сбоя.",
                    "Проверьте подключение; для крупных файлов подключитесь к Wi-Fi.", src, tags
                )
            )

            else -> {
                if (r.bytes > 0) {
                    listOf(
                        Finding(
                            Severity.OK, Confidence.CONFIRMED, "Загрузка идёт",
                            facts, "За время теста данные поступали; тест остановлен по таймеру и файл удалён.", "", src, tags
                        )
                    )
                } else {
                    listOf(
                        Finding(
                            Severity.WARNING, Confidence.CONFIRMED, "За время теста не получено ни байта",
                            listOf("Статус: ${DownloadTest.statusName(r.status)}") + facts,
                            "Загрузчик принял задачу, но данные не начали поступать. Подробности по этапам даёт проверка ссылки на вкладке «Сеть».",
                            "", src, tags
                        )
                    )
                }
            }
        }
    }

    // ======================================================================= APK

    fun apk(d: DeviceSnapshot, r: ApkReport): List<Finding> {
        val out = ArrayList<Finding>()
        val tags = setOf("install")
        val checked = ArrayList<String>()

        val fileFacts = listOf(
            "Файл: ${r.displayName}", "Размер: ${Fmt.bytes(r.sizeBytes)}", "SHA-256: ${r.sha256}"
        )

        // --- Не ZIP / сломанный ZIP
        if (r.kind == "NOT_ZIP") {
            out.add(
                Finding(
                    Severity.CRITICAL, Confidence.CONFIRMED, "Это не APK-файл",
                    fileFacts + listOf("Начало файла: «${r.headPreview}»"),
                    "APK — это ZIP-архив, а файл не начинается с сигнатуры ZIP. Чаще всего вместо файла сохранилась веб-страница или ошибка, либо загрузка оборвалась в самом начале.",
                    "Скачайте файл заново; сравните размер с указанным на сайте.", "Чтение заголовка файла", tags
                )
            )
            return out
        }
        if (r.kind == "BROKEN_ZIP") {
            out.add(
                Finding(
                    Severity.CRITICAL, Confidence.CONFIRMED, "Архив повреждён или загружен не полностью",
                    fileFacts + listOf("Ошибка чтения ZIP: ${r.zipError}"),
                    "Структура ZIP не читается (обычно — обрыв загрузки): система выдаст «Ошибка при синтаксическом анализе пакета».",
                    "Скачайте файл заново и сверьте SHA-256 с опубликованным.", "java.util.zip.ZipFile", tags
                )
            )
            return out
        }
        checked.add("структура ZIP")
        if (r.badEntries.isNotEmpty()) {
            out.add(
                Finding(
                    Severity.CRITICAL, Confidence.CONFIRMED, "Файл повреждён: контрольные суммы не сходятся",
                    fileFacts + r.badEntries.take(10),
                    "Записи внутри архива не прошли проверку CRC32: файл скачан с ошибками. Установка такого файла завершится отказом.",
                    "Скачайте файл заново.", "CRC32 каждой записи", tags
                )
            )
        } else {
            checked.add("CRC32 всех записей")
        }

        // --- Не APK
        if (r.kind == "AAB") {
            out.add(
                Finding(
                    Severity.CRITICAL, Confidence.CONFIRMED, "Это AAB (Android App Bundle), а не APK",
                    fileFacts + "Найден BundleConfig.pb",
                    "AAB предназначен для магазина и не устанавливается на устройство напрямую.",
                    "Нужен APK или набор APK (.apks), собранный из этого AAB.", "Состав архива", tags
                )
            )
            return out
        }
        if (r.kind == "BUNDLE") {
            val abiFacts = if (r.bundleAbiSplits.isNotEmpty()) {
                val match = d.abis.any { it in r.bundleAbiSplits }
                listOf("ABI-части в наборе: ${r.bundleAbiSplits.joinToString(", ")}", "ABI устройства: ${d.abis.joinToString(", ")}") +
                    if (match) emptyList<String>() else listOf("В наборе нет части под ABI этого устройства")
            } else emptyList<String>()
            out.add(
                Finding(
                    Severity.WARNING, Confidence.CONFIRMED, "Это набор APK (${r.bundleApks.size} файлов), а не одиночный APK",
                    fileFacts + listOf("Содержимое: ${r.bundleApks.take(10).joinToString(", ")}") + abiFacts,
                    "Наборы (.apks, .xapk, .apkm) нельзя установить как обычный APK: нужен установщик, который ставит все части. Одиночный base.apk без частей обычно не запускается. Ниже показан анализ базового APK из набора.",
                    "Ставьте набор установщиком, который поддерживает split-APK.", "Состав архива", tags
                )
            )
            if (r.bundleAbiSplits.isNotEmpty() && d.abis.none { it in r.bundleAbiSplits }) {
                out.add(
                    Finding(
                        Severity.CRITICAL, Confidence.CONFIRMED, "В наборе нет части под архитектуру устройства",
                        listOf("ABI-части: ${r.bundleAbiSplits.joinToString(", ")}", "ABI устройства: ${d.abis.joinToString(", ")}"),
                        "Без совпадающей ABI-части приложение не получит нативные библиотеки (INSTALL_FAILED_NO_MATCHING_ABIS или сбой запуска).",
                        "Нужен набор, собранный под ваше устройство.", "Имена файлов набора", tags
                    )
                )
            }
        }

        // --- Разбор системой
        if (!r.parsed) {
            val facts = fileFacts + listOf("getPackageArchiveInfo вернул null") +
                (if (r.dexCount == 0) listOf("В архиве нет classes.dex") else emptyList<String>()) +
                (if (!r.hasManifest) listOf("В архиве нет AndroidManifest.xml") else emptyList<String>()) +
                (if (r.parseLog.isNotEmpty()) listOf("Журнал системы при разборе:") + r.parseLog else listOf("Журнал разбора пуст: подробности системой не записаны"))
            out.add(
                Finding(
                    Severity.CRITICAL, Confidence.CONFIRMED, "Система не смогла разобрать пакет",
                    facts,
                    "PackageManager отверг файл при разборе — именно это пользователь видит как «Ошибка при синтаксическом анализе пакета».",
                    "Скачайте файл заново. Если ошибка повторяется на проверенном файле — APK собран некорректно.", "PackageManager.getPackageArchiveInfo", tags
                )
            )
            return out
        }
        checked.add("разбор манифеста системой")

        val head = listOf(
            "Пакет: ${r.pkg}", "Приложение: ${r.label ?: "?"}", "Версия: ${r.versionName ?: "?"} (код ${r.versionCode})",
            "minSdk=${r.minSdk}, targetSdk=${r.targetSdk}"
        )

        // --- Подпись
        if (r.signaturesValid == false) {
            out.add(
                Finding(
                    Severity.CRITICAL, Confidence.CONFIRMED, "У APK нет действительной подписи",
                    head + "Манифест разбирается, но разбор с проверкой подписи завершился отказом" +
                        (if (r.schemes.isEmpty()) "; следов подписи в файле не найдено (файл не подписан)" else "; найдены схемы подписи: v${r.schemes.sorted().joinToString(", v")}, но проверка не пройдена (подпись нарушена или файл изменён после подписания)"),
                    "Android не устанавливает неподписанные пакеты и пакеты с нарушенной подписью (INSTALL_PARSE_FAILED_NO_CERTIFICATES).",
                    "Скачайте оригинальный файл заново.", "PackageManager (GET_SIGNING_CERTIFICATES)", tags
                )
            )
        } else if (r.signaturesValid == true) {
            checked.add("подпись")
            val v1only = r.schemes == setOf(1)
            if (v1only && r.targetSdk >= 30 && d.sdk >= 30) {
                out.add(
                    Finding(
                        Severity.CRITICAL, Confidence.CONFIRMED, "Пакет подписан только устаревшей схемой v1",
                        head + "Схемы подписи: v1", 
                        "Android 11 и новее требует подпись схемой v2 или выше для приложений с targetSdk 30+. Такой APK система отклонит.",
                        "Нужен APK, подписанный схемой v2/v3.", "Блок подписи APK", tags
                    )
                )
            }
        }

        // --- Совместимость с устройством
        if (r.minSdk > d.sdk) {
            out.add(
                Finding(
                    Severity.CRITICAL, Confidence.CONFIRMED, "Приложению нужна более новая версия Android",
                    head + "API устройства: ${d.sdk} (Android ${d.release})",
                    "Требуется API ${r.minSdk} и выше — установка завершится кодом INSTALL_FAILED_OLDER_SDK.",
                    "Найдите версию приложения для вашей версии Android.", "Манифест и Build.VERSION", tags
                )
            )
        } else checked.add("minSdk")

        val minTarget = when {
            d.sdk >= 35 -> 24
            d.sdk >= 34 -> 23
            else -> 0
        }
        if (minTarget > 0 && r.targetSdk < minTarget) {
            out.add(
                Finding(
                    Severity.CRITICAL, Confidence.CONFIRMED, "targetSdk слишком старый для этой версии Android",
                    head + "Минимально допустимый targetSdk на API ${d.sdk}: $minTarget",
                    "Начиная с Android 14 система блокирует установку приложений, собранных под слишком старые версии (INSTALL_FAILED_DEPRECATED_SDK_VERSION).",
                    "Нужна более новая версия приложения.", "Манифест и Build.VERSION", tags
                )
            )
        }

        if (r.libAbis.isNotEmpty()) {
            val common = d.abis.filter { it in r.libAbis }
            if (common.isEmpty()) {
                out.add(
                    Finding(
                        Severity.CRITICAL, Confidence.CONFIRMED, "Нет библиотек под архитектуру устройства",
                        head + listOf("ABI в APK: ${r.libAbis.joinToString(", ")}", "ABI устройства: ${d.abis.joinToString(", ")}"),
                        "Совпадений нет — установка завершится кодом INSTALL_FAILED_NO_MATCHING_ABIS.",
                        "Нужна сборка под вашу архитектуру.", "Каталоги lib/ и Build.SUPPORTED_ABIS", tags
                    )
                )
            } else checked.add("ABI")
        } else checked.add("ABI (нативных библиотек нет)")

        if (r.misaligned.isNotEmpty()) {
            val crit = d.pageSize >= 16384
            out.add(
                Finding(
                    if (crit) Severity.CRITICAL else Severity.INFO, Confidence.CONFIRMED,
                    if (crit) "Библиотеки не выровнены под 16 КБ — приложение не запустится" else "APK не готов к устройствам с 16 КБ страницами",
                    listOf("Размер страницы устройства: ${d.pageSize} Б") + r.misaligned.take(8),
                    if (crit) "Загрузчик отказывается загружать такие библиотеки на устройстве со страницей 16 КБ."
                    else "На этом устройстве всё работает, но на устройствах со страницей 16 КБ эти библиотеки не загрузятся.",
                    "", "ELF-заголовки .so", tags
                )
            )
        }

        if (r.missingFeatures.isNotEmpty()) {
            out.add(
                Finding(
                    Severity.CRITICAL, Confidence.CONFIRMED, "На устройстве нет требуемых функций",
                    head + r.missingFeatures.map { "Нет: $it" },
                    "Манифест требует эти возможности как обязательные — установка завершится кодом INSTALL_FAILED_MISSING_FEATURE.",
                    "", "<uses-feature> и PackageManager.hasSystemFeature", tags
                )
            )
        } else checked.add("требуемые функции")

        if (r.testOnly) {
            out.add(
                Finding(
                    Severity.CRITICAL, Confidence.CONFIRMED, "APK собран с флагом testOnly",
                    head, "Такие пакеты устанавливаются только через ADB с ключом -t (INSTALL_FAILED_TEST_ONLY).",
                    "Нужна обычная (не тестовая) сборка.", "ApplicationInfo.FLAG_TEST_ONLY", tags
                )
            )
        }

        if (r.redeclaredPermissions.isNotEmpty()) {
            out.add(
                Finding(
                    Severity.CRITICAL, Confidence.CONFIRMED, "Конфликт объявленных разрешений",
                    head + r.redeclaredPermissions,
                    "APK объявляет разрешения, которыми уже владеет другое приложение (INSTALL_FAILED_DUPLICATE_PERMISSION). Типично для клонов и модифицированных сборок.",
                    "Удалите приложение, которое уже владеет разрешением, или используйте оригинальный пакет.", "PackageManager.getPermissionInfo", tags
                )
            )
        } else checked.add("конфликты разрешений")

        if (r.conflictingProviders.isNotEmpty()) {
            out.add(
                Finding(
                    Severity.CRITICAL, Confidence.CONFIRMED, "Конфликт authority контент-провайдеров",
                    head + r.conflictingProviders,
                    "Эти authority уже заняты другими установленными приложениями (INSTALL_FAILED_CONFLICTING_PROVIDER).",
                    "Удалите приложение, которое занимает authority.", "PackageManager.resolveContentProvider", tags
                )
            )
        } else checked.add("конфликты провайдеров")

        // --- Сравнение с установленной версией
        val inst = r.installed
        if (inst != null) {
            val instFacts = listOf(
                "Установлено: ${inst.versionName ?: "?"} (код ${inst.versionCode})",
                "Устанавливается: ${r.versionName ?: "?"} (код ${r.versionCode})"
            )
            if (inst.signers.current.isNotEmpty() && r.signers.current.isNotEmpty()) {
                val ok = r.signers.history.any { it in inst.signers.current } || r.signers.current.any { it in inst.signers.history }
                if (!ok) {
                    out.add(
                        Finding(
                            Severity.CRITICAL, Confidence.CONFIRMED, "Подпись не совпадает с установленным приложением",
                            instFacts + listOf(
                                "Подпись установленного: ${inst.signers.current.joinToString(", ") { Fmt.shortHash(it) }}",
                                "Подпись нового APK: ${r.signers.current.joinToString(", ") { Fmt.shortHash(it) }}"
                            ),
                            "Android не обновляет приложение APK с другой подписью (INSTALL_FAILED_UPDATE_INCOMPATIBLE) — это самая частая причина «Приложение не установлено» при обновлении.",
                            "Удалите установленную версию (данные пропадут) или возьмите APK с той же подписью.", "Сертификаты подписи (SHA-256)", tags
                        )
                    )
                } else checked.add("подпись совпадает с установленной")
            }
            if (r.versionCode < inst.versionCode && !inst.debuggable) {
                out.add(
                    Finding(
                        Severity.CRITICAL, Confidence.CONFIRMED, "Попытка установить более старую версию",
                        instFacts,
                        "Понижение версии запрещено (INSTALL_FAILED_VERSION_DOWNGRADE).",
                        "Удалите установленную версию (данные пропадут) или возьмите версию новее.", "Коды версий", tags
                    )
                )
            } else if (r.versionCode == inst.versionCode) {
                out.add(
                    Finding(
                        Severity.INFO, Confidence.CONFIRMED, "Эта же версия уже установлена",
                        instFacts, "Переустановка той же версии возможна только если подписи совпадают.", "", "Коды версий", tags
                    )
                )
            }
            if (inst.isSystem) {
                out.add(
                    Finding(
                        Severity.WARNING, Confidence.CONFIRMED, "Установленная версия — системное приложение",
                        instFacts, "Обновление системных приложений ограничено подписью производителя.", "", "ApplicationInfo.FLAG_SYSTEM", tags
                    )
                )
            }
        }

        // --- Место
        if (d.dataFree >= 0 && r.sizeBytes > 0) {
            if (d.dataFree < r.sizeBytes) {
                out.add(
                    Finding(
                        Severity.CRITICAL, Confidence.CONFIRMED, "Не хватает места для установки",
                        listOf("Размер APK: ${Fmt.bytes(r.sizeBytes)}", "Свободно: ${Fmt.bytes(d.dataFree)}"),
                        "Свободного места меньше размера самого файла — установка завершится кодом INSTALL_FAILED_INSUFFICIENT_STORAGE.",
                        "Освободите место.", "StatFs", tags + "storage"
                    )
                )
            } else if (d.dataFree < r.sizeBytes * 3) {
                out.add(
                    Finding(
                        Severity.WARNING, Confidence.OBSERVED, "Свободного места может не хватить",
                        listOf("Размер APK: ${Fmt.bytes(r.sizeBytes)}", "Свободно: ${Fmt.bytes(d.dataFree)}"),
                        "Для установки нужны копия файла, распакованные библиотеки и оптимизированный код: заранее точный объём неизвестен, но он заметно больше размера APK.",
                        "Освободите место с запасом.", "StatFs", tags + "storage"
                    )
                )
            } else checked.add("свободное место")
        }

        // --- Права установки
        if (!d.access.canInstallApks) {
            out.add(
                Finding(
                    Severity.INFO, Confidence.CONFIRMED, "AppDoctor не имеет права устанавливать приложения",
                    listOf("canRequestPackageInstalls() = false"),
                    "Для тестовой установки нужно разрешить установку из этого источника в настройках.",
                    "Нажмите «Установить» — откроется нужная страница настроек.", "PackageManager", tags
                )
            )
        }
        if (d.installBlocked || d.unknownSourcesBlocked) {
            out.add(
                Finding(
                    Severity.CRITICAL, Confidence.CONFIRMED, "Установка запрещена ограничениями устройства",
                    listOf(
                        "DISALLOW_INSTALL_APPS = ${d.installBlocked}",
                        "DISALLOW_INSTALL_UNKNOWN_SOURCES = ${d.unknownSourcesBlocked}"
                    ),
                    "Политика устройства блокирует установку (INSTALL_FAILED_USER_RESTRICTED).",
                    "Ограничение снимает владелец политики.", "UserManager", tags
                )
            )
        }

        val blocking = out.any { it.severity == Severity.CRITICAL }
        if (!blocking) {
            out.add(
                0,
                Finding(
                    Severity.OK, Confidence.CONFIRMED, "Препятствий для установки в проверенных пунктах не найдено",
                    head + listOf("Проверено: ${checked.joinToString(", ")}", fileFacts.last()),
                    "Не проверяется то, что система решает только в момент установки: верификация (Play Protect), политики производителя. Если установка всё же не удастся, нажмите «Установить» — система вернёт точный код отказа, и он будет расшифрован здесь.",
                    "", "PackageManager и разбор архива", tags
                )
            )
        }
        out.add(
            Finding(
                Severity.INFO, Confidence.CONFIRMED, "Сведения о пакете",
                head + fileFacts + listOf(
                    "Подписи (SHA-256): ${r.signers.current.joinToString(", ") { Fmt.shortHash(it) }.ifEmpty { "нет" }}",
                    "Схемы подписи: ${if (r.schemes.isEmpty()) "не определены" else r.schemes.sorted().joinToString(", ") { "v$it" }}",
                    "ABI: ${r.libAbis.joinToString(", ").ifEmpty { "нативных библиотек нет" }}",
                    "DEX-файлов: ${r.dexCount}; записей в архиве: ${r.entryCount}"
                ),
                "", "", "Разбор файла", tags
            )
        )
        return out
    }

    // ======================================================================= РЕЗУЛЬТАТ УСТАНОВКИ

    private val installActions = mapOf(
        "INSTALL_FAILED_UPDATE_INCOMPATIBLE" to "Удалите установленную версию (данные приложения пропадут) или возьмите APK с той же подписью.",
        "INSTALL_FAILED_INSUFFICIENT_STORAGE" to "Освободите место и повторите.",
        "INSTALL_FAILED_VERSION_DOWNGRADE" to "Возьмите версию не ниже установленной либо удалите установленную.",
        "INSTALL_FAILED_OLDER_SDK" to "Нужна версия приложения для вашей версии Android.",
        "INSTALL_FAILED_NO_MATCHING_ABIS" to "Нужна сборка под архитектуру устройства.",
        "INSTALL_FAILED_CPU_ABI_INCOMPATIBLE" to "Нужна сборка под архитектуру устройства.",
        "INSTALL_FAILED_USER_RESTRICTED" to "Ограничение снимает владелец политики устройства.",
        "INSTALL_PARSE_FAILED_NO_CERTIFICATES" to "Скачайте оригинальный подписанный файл.",
        "INSTALL_PARSE_FAILED_NOT_APK" to "Скачайте файл заново."
    )

    fun installOutcome(o: InstallOutcome): Finding {
        val tags = setOf("install")
        val facts = ArrayList<String>()
        facts.add("Статус: ${o.statusName} (${o.status})")
        if (!o.message.isNullOrBlank()) facts.add("Сообщение системы: ${o.message}")
        if (o.symbolic != null) facts.add("Код: ${o.symbolic}")
        if (o.legacy != null) facts.add("Числовой код PackageManager: ${o.legacy}")
        if (o.pkg != null) facts.add("Пакет: ${o.pkg}")

        return when (o.status) {
            android.content.pm.PackageInstaller.STATUS_SUCCESS -> Finding(
                Severity.OK, Confidence.CONFIRMED, "Установка завершена успешно", facts,
                "Система подтвердила установку.", "", "PackageInstaller", tags
            )

            android.content.pm.PackageInstaller.STATUS_PENDING_USER_ACTION -> Finding(
                Severity.INFO, Confidence.CONFIRMED, "Ожидается подтверждение в системном окне", facts,
                InstallCodes.statusMeaning(o.status), "Подтвердите установку в окне системы.", "PackageInstaller", tags
            )

            else -> Finding(
                Severity.CRITICAL, Confidence.CONFIRMED, "Система отказала в установке", facts,
                InstallCodes.explain(o.symbolic) ?: InstallCodes.statusMeaning(o.status),
                o.symbolic?.let { installActions[it] } ?: "", "Ответ PackageInstaller", tags
            )
        }
    }
}
