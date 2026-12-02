package dev.appdoctor.collect

import android.app.ActivityManager
import android.app.AppOpsManager
import android.content.ContentResolver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.BatteryManager
import android.os.Build
import android.os.Environment
import android.os.PowerManager
import android.os.Process
import android.os.StatFs
import android.os.UserManager
import android.provider.Settings
import android.system.Os
import android.system.OsConstants
import android.webkit.WebView
import androidx.core.content.pm.PackageInfoCompat
import dev.appdoctor.core.Fmt
import java.util.TimeZone

data class PkgState(
    val pkg: String,
    val installed: Boolean,
    val enabled: Boolean,
    val versionName: String?,
    val versionCode: Long
)

data class NetInfo(
    val connected: Boolean,
    val validated: Boolean,
    val captivePortal: Boolean,
    val transports: List<String>,
    val metered: Boolean,
    val vpn: Boolean,
    val proxy: String?,
    val dnsServers: List<String>,
    val privateDnsActive: Boolean,
    val privateDnsMode: String?
)

data class AccessState(
    val usageAccess: Boolean,
    val readLogs: Boolean,
    val dump: Boolean,
    val canInstallApks: Boolean
)

data class DeviceSnapshot(
    val takenAt: Long,
    val sdk: Int,
    val release: String,
    val patch: String,
    val manufacturer: String,
    val model: String,
    val abis: List<String>,
    val pageSize: Long,
    val ramTotal: Long,
    val ramAvail: Long,
    val lowMemory: Boolean,
    val dataTotal: Long,
    val dataFree: Long,
    val batteryPct: Int,
    val charging: Boolean,
    val powerSave: Boolean,
    val thermal: Int,
    val net: NetInfo,
    val airplane: Boolean,
    val dataSaver: Int,
    val autoTime: Boolean?,
    val autoTimeZone: Boolean?,
    val timeZoneId: String,
    val alwaysFinishActivities: Boolean,
    val devOptions: Boolean,
    val webView: PkgState?,
    val gms: PkgState,
    val playStore: PkgState,
    val downloads: PkgState,
    val installers: List<PkgState>,
    val installBlocked: Boolean,
    val unknownSourcesBlocked: Boolean,
    val access: AccessState
)

object DeviceCollector {

    @Suppress("DEPRECATION")
    fun pkgState(pm: PackageManager, pkg: String): PkgState {
        return try {
            val pi = pm.getPackageInfo(pkg, 0)
            val setting = pm.getApplicationEnabledSetting(pkg)
            val enabled = (pi.applicationInfo?.enabled ?: true) &&
                setting != PackageManager.COMPONENT_ENABLED_STATE_DISABLED &&
                setting != PackageManager.COMPONENT_ENABLED_STATE_DISABLED_USER
            PkgState(pkg, true, enabled, pi.versionName, PackageInfoCompat.getLongVersionCode(pi))
        } catch (e: Exception) {
            PkgState(pkg, false, false, null, -1L)
        }
    }

    private fun globalInt(cr: ContentResolver, key: String): Int? = try {
        Settings.Global.getInt(cr, key)
    } catch (e: Exception) {
        null
    }

    private fun globalString(cr: ContentResolver, key: String): String? = try {
        Settings.Global.getString(cr, key)
    } catch (e: Exception) {
        null
    }

    @Suppress("DEPRECATION")
    private fun netInfo(ctx: Context): NetInfo {
        val cm = ctx.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        val active = cm.activeNetwork
        val caps = if (active != null) cm.getNetworkCapabilities(active) else null

        val transports = ArrayList<String>()
        if (caps != null) {
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) transports.add("Wi-Fi")
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) transports.add("Мобильная сеть")
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)) transports.add("Ethernet")
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_BLUETOOTH)) transports.add("Bluetooth")
        }

        var vpn = caps?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
        if (!vpn) {
            try {
                for (n in cm.allNetworks) {
                    val c = cm.getNetworkCapabilities(n)
                    if (c != null && c.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
                        vpn = true
                        break
                    }
                }
            } catch (e: Exception) {
            }
        }

        val lp = if (active != null) cm.getLinkProperties(active) else null
        val dns = lp?.dnsServers?.mapNotNull { it.hostAddress } ?: emptyList()
        var privateDnsActive = false
        if (Build.VERSION.SDK_INT >= 28 && lp != null) privateDnsActive = lp.isPrivateDnsActive

        val proxy = try {
            val p = cm.defaultProxy
            if (p != null && p.host != null) "${p.host}:${p.port}" else null
        } catch (e: Exception) {
            null
        }

        return NetInfo(
            connected = caps != null && caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET),
            validated = caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) == true,
            captivePortal = caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_CAPTIVE_PORTAL) == true,
            transports = transports,
            metered = caps != null && !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED),
            vpn = vpn,
            proxy = proxy,
            dnsServers = dns,
            privateDnsActive = privateDnsActive,
            privateDnsMode = globalString(ctx.contentResolver, "private_dns_mode")
        )
    }

    @Suppress("DEPRECATION")
    fun access(ctx: Context): AccessState {
        val usage = try {
            val ops = ctx.getSystemService(Context.APP_OPS_SERVICE) as AppOpsManager
            val mode = if (Build.VERSION.SDK_INT >= 29) {
                ops.unsafeCheckOpNoThrow("android:get_usage_stats", Process.myUid(), ctx.packageName)
            } else {
                ops.checkOpNoThrow("android:get_usage_stats", Process.myUid(), ctx.packageName)
            }
            mode == AppOpsManager.MODE_ALLOWED ||
                (mode == AppOpsManager.MODE_DEFAULT &&
                    ctx.checkSelfPermission("android.permission.PACKAGE_USAGE_STATS") == PackageManager.PERMISSION_GRANTED)
        } catch (e: Exception) {
            false
        }
        val readLogs = ctx.checkSelfPermission("android.permission.READ_LOGS") == PackageManager.PERMISSION_GRANTED
        val dump = ctx.checkSelfPermission("android.permission.DUMP") == PackageManager.PERMISSION_GRANTED
        val canInstall = try {
            ctx.packageManager.canRequestPackageInstalls()
        } catch (e: Exception) {
            false
        }
        return AccessState(usage, readLogs, dump, canInstall)
    }

    @Suppress("DEPRECATION")
    fun snapshot(ctx: Context): DeviceSnapshot {
        val pm = ctx.packageManager
        val cr = ctx.contentResolver

        val am = ctx.getSystemService(Context.ACTIVITY_SERVICE) as ActivityManager
        val mi = ActivityManager.MemoryInfo()
        am.getMemoryInfo(mi)

        val stat = try {
            StatFs(Environment.getDataDirectory().path)
        } catch (e: Exception) {
            null
        }

        val power = ctx.getSystemService(Context.POWER_SERVICE) as PowerManager
        val bi = ctx.registerReceiver(null, IntentFilter(Intent.ACTION_BATTERY_CHANGED))
        val level = bi?.getIntExtra(BatteryManager.EXTRA_LEVEL, -1) ?: -1
        val scale = bi?.getIntExtra(BatteryManager.EXTRA_SCALE, -1) ?: -1
        val status = bi?.getIntExtra(BatteryManager.EXTRA_STATUS, -1) ?: -1
        val pct = if (level >= 0 && scale > 0) level * 100 / scale else -1

        val thermal = if (Build.VERSION.SDK_INT >= 29) {
            try {
                power.currentThermalStatus
            } catch (e: Exception) {
                -1
            }
        } else {
            -1
        }

        val pageSize = try {
            Os.sysconf(OsConstants._SC_PAGESIZE)
        } catch (e: Throwable) {
            4096L
        }

        val cmgr = ctx.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        val dataSaver = try {
            cmgr.restrictBackgroundStatus
        } catch (e: Exception) {
            ConnectivityManager.RESTRICT_BACKGROUND_STATUS_DISABLED
        }

        val webViewState: PkgState? = try {
            val w = WebView.getCurrentWebViewPackage()
            if (w != null) pkgState(pm, w.packageName) else null
        } catch (e: Throwable) {
            null
        }

        val um = ctx.getSystemService(Context.USER_SERVICE) as UserManager
        val installBlocked = try {
            um.hasUserRestriction(UserManager.DISALLOW_INSTALL_APPS)
        } catch (e: Exception) {
            false
        }
        val unknownBlocked = try {
            um.hasUserRestriction(UserManager.DISALLOW_INSTALL_UNKNOWN_SOURCES) ||
                (Build.VERSION.SDK_INT >= 29 && um.hasUserRestriction("no_install_unknown_sources_globally"))
        } catch (e: Exception) {
            false
        }

        return DeviceSnapshot(
            takenAt = System.currentTimeMillis(),
            sdk = Build.VERSION.SDK_INT,
            release = Build.VERSION.RELEASE ?: "?",
            patch = Build.VERSION.SECURITY_PATCH ?: "?",
            manufacturer = Build.MANUFACTURER ?: "?",
            model = Build.MODEL ?: "?",
            abis = Build.SUPPORTED_ABIS.toList(),
            pageSize = pageSize,
            ramTotal = mi.totalMem,
            ramAvail = mi.availMem,
            lowMemory = mi.lowMemory,
            dataTotal = stat?.totalBytes ?: -1L,
            dataFree = stat?.availableBytes ?: -1L,
            batteryPct = pct,
            charging = status == BatteryManager.BATTERY_STATUS_CHARGING || status == BatteryManager.BATTERY_STATUS_FULL,
            powerSave = power.isPowerSaveMode,
            thermal = thermal,
            net = netInfo(ctx),
            airplane = (globalInt(cr, Settings.Global.AIRPLANE_MODE_ON) ?: 0) == 1,
            dataSaver = dataSaver,
            autoTime = globalInt(cr, Settings.Global.AUTO_TIME)?.let { it == 1 },
            autoTimeZone = globalInt(cr, Settings.Global.AUTO_TIME_ZONE)?.let { it == 1 },
            timeZoneId = TimeZone.getDefault().id,
            alwaysFinishActivities = (globalInt(cr, "always_finish_activities") ?: 0) == 1,
            devOptions = (globalInt(cr, Settings.Global.DEVELOPMENT_SETTINGS_ENABLED) ?: 0) == 1,
            webView = webViewState,
            gms = pkgState(pm, "com.google.android.gms"),
            playStore = pkgState(pm, "com.android.vending"),
            downloads = pkgState(pm, "com.android.providers.downloads"),
            installers = listOf(
                "com.google.android.packageinstaller",
                "com.android.packageinstaller"
            ).map { pkgState(pm, it) }.filter { it.installed },
            installBlocked = installBlocked,
            unknownSourcesBlocked = unknownBlocked,
            access = access(ctx)
        )
    }

    private fun yn(b: Boolean?): String = when (b) {
        true -> "да"
        false -> "нет"
        null -> "неизвестно"
    }

    private fun pkgLine(label: String, s: PkgState?): String {
        if (s == null) return "$label: не определён"
        if (!s.installed) return "$label: не установлен"
        return "$label: ${s.pkg} ${s.versionName ?: "?"} (код ${s.versionCode}), " +
            if (s.enabled) "включён" else "ОТКЛЮЧЁН"
    }

    fun lines(d: DeviceSnapshot): List<String> {
        val n = d.net
        val out = ArrayList<String>()
        out.add("Устройство: ${d.manufacturer} ${d.model}")
        out.add("Android ${d.release} (API ${d.sdk}), патч безопасности ${d.patch}")
        out.add("ABI устройства (по приоритету): ${d.abis.joinToString(", ")}")
        out.add("Размер страницы памяти: ${d.pageSize} Б")
        out.add("ОЗУ: свободно ${Fmt.bytes(d.ramAvail)} из ${Fmt.bytes(d.ramTotal)}; режим нехватки памяти: ${yn(d.lowMemory)}")
        out.add("Хранилище данных: свободно ${Fmt.bytes(d.dataFree)} из ${Fmt.bytes(d.dataTotal)}")
        out.add("Батарея: ${if (d.batteryPct >= 0) "${d.batteryPct}%" else "?"}, зарядка: ${yn(d.charging)}, экономия заряда: ${yn(d.powerSave)}")
        out.add("Термостатус (0=норма … 6=выключение): ${if (d.thermal >= 0) d.thermal.toString() else "недоступен"}")
        out.add("Режим «в самолёте»: ${yn(d.airplane)}")
        out.add("Сеть: ${if (n.connected) n.transports.joinToString(", ").ifEmpty { "активна" } else "нет активной сети"}")
        out.add("Проверка интернета системой (VALIDATED): ${yn(n.validated)}; портал авторизации: ${yn(n.captivePortal)}")
        out.add("Тарифицируемая сеть: ${yn(n.metered)}; VPN: ${yn(n.vpn)}; прокси: ${n.proxy ?: "нет"}")
        out.add("DNS-серверы: ${n.dnsServers.joinToString(", ").ifEmpty { "не определены" }}")
        out.add("Private DNS: режим=${n.privateDnsMode ?: "?"}, активен=${yn(n.privateDnsActive)}")
        out.add("Экономия трафика (Data Saver): ${when (d.dataSaver) {
            ConnectivityManager.RESTRICT_BACKGROUND_STATUS_ENABLED -> "включена"
            ConnectivityManager.RESTRICT_BACKGROUND_STATUS_WHITELISTED -> "включена, для AppDoctor разрешено"
            else -> "выключена"
        }}")
        out.add("Дата и время по сети: ${yn(d.autoTime)}; часовой пояс по сети: ${yn(d.autoTimeZone)}; пояс: ${d.timeZoneId}")
        out.add("Часы устройства: ${Fmt.time(d.takenAt)}")
        out.add("«Не сохранять действия» (always_finish_activities): ${yn(d.alwaysFinishActivities)}")
        out.add("Режим разработчика: ${yn(d.devOptions)}")
        out.add(pkgLine("WebView", d.webView))
        out.add(pkgLine("Сервисы Google Play", d.gms))
        out.add(pkgLine("Google Play (магазин)", d.playStore))
        out.add(pkgLine("Менеджер загрузок", d.downloads))
        for (i in d.installers) out.add(pkgLine("Установщик пакетов", i))
        out.add("Запрет установки приложений (политика/ограничение): ${yn(d.installBlocked)}")
        out.add("Запрет установки из неизвестных источников: ${yn(d.unknownSourcesBlocked)}")
        out.add("AppDoctor может ставить APK: ${yn(d.access.canInstallApks)}")
        out.add("Доступ к статистике использования: ${yn(d.access.usageAccess)}")
        out.add("Разрешение READ_LOGS: ${yn(d.access.readLogs)}; DUMP: ${yn(d.access.dump)}")
        return out
    }
}
