package dev.appdoctor.collect

import android.app.usage.StorageStatsManager
import android.app.usage.UsageEvents
import android.app.usage.UsageStatsManager
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.ComponentInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.content.pm.PermissionInfo
import android.os.Build
import android.os.PowerManager
import android.os.Process
import android.os.storage.StorageManager
import androidx.core.content.pm.PackageInfoCompat
import dev.appdoctor.core.Signers
import dev.appdoctor.core.SigningUtil
import java.io.File

data class UsageSession(val start: Long, val durationMs: Long)

data class StorageInfo(val appBytes: Long, val dataBytes: Long, val cacheBytes: Long)

data class AppSnapshot(
    val pkg: String,
    val label: String,
    val versionName: String?,
    val versionCode: Long,
    val minSdk: Int,
    val targetSdk: Int,
    val isSystem: Boolean,
    val isUpdatedSystem: Boolean,
    val enabledSetting: Int,
    val enabledFlag: Boolean,
    val stopped: Boolean,
    val suspended: Boolean,
    val debuggable: Boolean,
    val firstInstall: Long,
    val lastUpdate: Long,
    val installer: String?,
    val initiator: String?,
    val apkFiles: List<String>,
    val apkBytes: Long,
    val libAbis: List<String>,
    val misalignedLibs: List<String>,
    val launcherActivity: String?,
    val launcherDisabled: Boolean,
    val disabledComponents: List<String>,
    val notGrantedDangerous: List<String>,
    val grantedCount: Int,
    val requestedCount: Int,
    val ignoresBatteryOpt: Boolean,
    val signers: Signers,
    val storage: StorageInfo?,
    val notes: List<String>
)

object AppCollector {

    data class ListItem(val pkg: String, val label: String, val system: Boolean)

    private const val MATCH_ALL_STATES =
        PackageManager.MATCH_DISABLED_COMPONENTS or PackageManager.MATCH_DISABLED_UNTIL_USED_COMPONENTS

    @Suppress("DEPRECATION")
    fun listApps(ctx: Context): List<ListItem> {
        val pm = ctx.packageManager
        val apps: List<ApplicationInfo> = try {
            pm.getInstalledApplications(MATCH_ALL_STATES)
        } catch (e: Exception) {
            try {
                pm.getInstalledApplications(0)
            } catch (e2: Exception) {
                emptyList()
            }
        }
        return apps.map { ai ->
            ListItem(
                pkg = ai.packageName,
                label = try {
                    ai.loadLabel(pm).toString()
                } catch (e: Exception) {
                    ai.packageName
                },
                system = (ai.flags and ApplicationInfo.FLAG_SYSTEM) != 0
            )
        }.sortedBy { it.label.lowercase() }
    }

    private fun isDisabled(pm: PackageManager, ci: ComponentInfo): Boolean {
        val st = try {
            pm.getComponentEnabledSetting(ComponentName(ci.packageName, ci.name))
        } catch (e: Exception) {
            PackageManager.COMPONENT_ENABLED_STATE_DEFAULT
        }
        return when (st) {
            PackageManager.COMPONENT_ENABLED_STATE_ENABLED -> false
            PackageManager.COMPONENT_ENABLED_STATE_DEFAULT -> !ci.enabled
            else -> true
        }
    }

    @Suppress("DEPRECATION")
    private fun scanComponents(
        pm: PackageManager,
        pkg: String,
        flag: Int,
        kind: String,
        out: MutableList<String>,
        notes: MutableList<String>,
        pick: (PackageInfo) -> Array<out ComponentInfo>?
    ) {
        try {
            val p = pm.getPackageInfo(pkg, flag or MATCH_ALL_STATES)
            val arr = pick(p) ?: return
            var n = 0
            for (c in arr) {
                if (n++ >= 500) break
                if (isDisabled(pm, c)) out.add("$kind: ${c.name}")
            }
        } catch (e: Exception) {
            notes.add("Не удалось прочитать компоненты ($kind): ${e.javaClass.simpleName}")
        }
    }

    private fun isDangerous(pm: PackageManager, name: String): Boolean = try {
        @Suppress("DEPRECATION")
        val level = pm.getPermissionInfo(name, 0).protectionLevel
        (level and PermissionInfo.PROTECTION_MASK_BASE) == PermissionInfo.PROTECTION_DANGEROUS
    } catch (e: Exception) {
        false
    }

    private fun storage(ctx: Context, pkg: String): StorageInfo? = try {
        val ssm = ctx.getSystemService(Context.STORAGE_STATS_SERVICE) as StorageStatsManager
        val st = ssm.queryStatsForPackage(StorageManager.UUID_DEFAULT, pkg, Process.myUserHandle())
        StorageInfo(st.appBytes, st.dataBytes, st.cacheBytes)
    } catch (e: Exception) {
        null
    }

    /** Возвращает null, если пакет не установлен для текущего пользователя. */
    @Suppress("DEPRECATION")
    fun load(ctx: Context, pkg: String): AppSnapshot? {
        val pm = ctx.packageManager
        val notes = ArrayList<String>()

        val flags = PackageManager.GET_PERMISSIONS or MATCH_ALL_STATES or
            (if (Build.VERSION.SDK_INT >= 28) PackageManager.GET_SIGNING_CERTIFICATES else PackageManager.GET_SIGNATURES)

        var full: PackageInfo? = null
        try {
            full = pm.getPackageInfo(pkg, flags)
        } catch (e: PackageManager.NameNotFoundException) {
            return null
        } catch (e: Exception) {
            notes.add("Полный запрос getPackageInfo не удался (${e.javaClass.simpleName}); данные могут быть неполными")
        }
        if (full == null) {
            try {
                full = pm.getPackageInfo(pkg, 0)
            } catch (e: Exception) {
                return null
            }
        }
        val info: PackageInfo = full ?: return null
        val ai = info.applicationInfo ?: return null

        val enabledSetting = try {
            pm.getApplicationEnabledSetting(pkg)
        } catch (e: Exception) {
            PackageManager.COMPONENT_ENABLED_STATE_DEFAULT
        }

        var installer: String? = null
        var initiator: String? = null
        if (Build.VERSION.SDK_INT >= 30) {
            try {
                val s = pm.getInstallSourceInfo(pkg)
                installer = s.installingPackageName
                initiator = s.initiatingPackageName
            } catch (e: Exception) {
            }
        } else {
            try {
                installer = pm.getInstallerPackageName(pkg)
            } catch (e: Exception) {
            }
        }

        // APK и нативные библиотеки (включая split-файлы)
        val files = ArrayList<String>()
        ai.sourceDir?.let { files.add(it) }
        ai.splitSourceDirs?.forEach { files.add(it) }
        var bytes = 0L
        val abis = LinkedHashSet<String>()
        val misaligned = ArrayList<String>()
        for (f in files) {
            bytes += File(f).length()
            val scan = NativeScan.scan(f)
            abis.addAll(scan.abis)
            misaligned.addAll(scan.misaligned)
        }

        // Точка входа
        val launchQuery = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER).setPackage(pkg)
        val resolved: List<android.content.pm.ResolveInfo> = try {
            pm.queryIntentActivities(launchQuery, PackageManager.MATCH_DISABLED_COMPONENTS)
        } catch (e: Exception) {
            emptyList()
        }
        val enabledLauncher = resolved.firstOrNull { !isDisabled(pm, it.activityInfo) }
        val launcherName = (enabledLauncher ?: resolved.firstOrNull())?.activityInfo?.name
        val launcherDisabled = resolved.isNotEmpty() && enabledLauncher == null

        // Отключённые компоненты
        val disabled = ArrayList<String>()
        scanComponents(pm, pkg, PackageManager.GET_ACTIVITIES, "activity", disabled, notes) { it.activities }
        scanComponents(pm, pkg, PackageManager.GET_SERVICES, "service", disabled, notes) { it.services }
        scanComponents(pm, pkg, PackageManager.GET_RECEIVERS, "receiver", disabled, notes) { it.receivers }
        scanComponents(pm, pkg, PackageManager.GET_PROVIDERS, "provider", disabled, notes) { it.providers }

        // Разрешения
        val requested = info.requestedPermissions ?: arrayOf<String>()
        val reqFlags = info.requestedPermissionsFlags
        var granted = 0
        val notGranted = ArrayList<String>()
        for (i in requested.indices) {
            val isGranted = reqFlags != null && i < reqFlags.size &&
                (reqFlags[i] and PackageInfo.REQUESTED_PERMISSION_GRANTED) != 0
            if (isGranted) granted++ else if (isDangerous(pm, requested[i])) notGranted.add(requested[i])
        }

        val powerMgr = ctx.getSystemService(Context.POWER_SERVICE) as PowerManager
        val ignoresBattery = try {
            powerMgr.isIgnoringBatteryOptimizations(pkg)
        } catch (e: Exception) {
            false
        }

        return AppSnapshot(
            pkg = pkg,
            label = try {
                ai.loadLabel(pm).toString()
            } catch (e: Exception) {
                pkg
            },
            versionName = info.versionName,
            versionCode = PackageInfoCompat.getLongVersionCode(info),
            minSdk = ai.minSdkVersion,
            targetSdk = ai.targetSdkVersion,
            isSystem = (ai.flags and ApplicationInfo.FLAG_SYSTEM) != 0,
            isUpdatedSystem = (ai.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0,
            enabledSetting = enabledSetting,
            enabledFlag = ai.enabled,
            stopped = (ai.flags and ApplicationInfo.FLAG_STOPPED) != 0,
            suspended = (ai.flags and ApplicationInfo.FLAG_SUSPENDED) != 0,
            debuggable = (ai.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0,
            firstInstall = info.firstInstallTime,
            lastUpdate = info.lastUpdateTime,
            installer = installer,
            initiator = initiator,
            apkFiles = files,
            apkBytes = bytes,
            libAbis = abis.toList(),
            misalignedLibs = misaligned,
            launcherActivity = launcherName,
            launcherDisabled = launcherDisabled,
            disabledComponents = disabled,
            notGrantedDangerous = notGranted,
            grantedCount = granted,
            requestedCount = requested.size,
            ignoresBatteryOpt = ignoresBattery,
            signers = SigningUtil.signersOf(info),
            storage = storage(ctx, pkg),
            notes = notes
        )
    }

    fun lines(a: AppSnapshot): List<String> {
        val out = ArrayList<String>()
        out.add("Пакет: ${a.pkg}")
        out.add("Версия: ${a.versionName ?: "?"} (код ${a.versionCode})")
        out.add("minSdk=${a.minSdk}, targetSdk=${a.targetSdk}")
        out.add("Системное: ${a.isSystem}; обновлённое системное: ${a.isUpdatedSystem}; отлаживаемое: ${a.debuggable}")
        out.add("Состояние включения: setting=${a.enabledSetting}, ApplicationInfo.enabled=${a.enabledFlag}")
        out.add("Остановлено (stopped): ${a.stopped}; приостановлено (suspended): ${a.suspended}")
        out.add("Первая установка: ${dev.appdoctor.core.Fmt.time(a.firstInstall)}; обновление: ${dev.appdoctor.core.Fmt.time(a.lastUpdate)}")
        out.add("Установщик: ${a.installer ?: "не указан"}; инициатор: ${a.initiator ?: "не указан"}")
        out.add("APK: ${a.apkFiles.size} файл(ов), ${dev.appdoctor.core.Fmt.bytes(a.apkBytes)}")
        out.add("ABI нативных библиотек: ${a.libAbis.joinToString(", ").ifEmpty { "нет нативных библиотек" }}")
        out.add("Точка входа: ${a.launcherActivity ?: "нет LAUNCHER-активности"}")
        out.add("Разрешения: запрошено ${a.requestedCount}, выдано ${a.grantedCount}; опасные не выданы: ${a.notGrantedDangerous.size}")
        out.add("Освобождён от оптимизации батареи: ${a.ignoresBatteryOpt}")
        out.add("Отпечатки подписи (SHA-256): ${a.signers.current.joinToString(", ") { dev.appdoctor.core.Fmt.shortHash(it) }.ifEmpty { "недоступны" }}")
        val s = a.storage
        out.add(
            if (s != null) "Размер: код ${dev.appdoctor.core.Fmt.bytes(s.appBytes)}, данные ${dev.appdoctor.core.Fmt.bytes(s.dataBytes)}, кэш ${dev.appdoctor.core.Fmt.bytes(s.cacheBytes)}"
            else "Размер данных и кэша: недоступен (нужен доступ к статистике использования)"
        )
        a.notes.forEach { out.add("Примечание: $it") }
        return out
    }
}

object UsageCollector {
    /**
     * Сеансы переднего плана целевого приложения по данным UsageStats.
     * Возвращает null, если доступ не выдан или системная служба не ответила.
     */
    @Suppress("DEPRECATION")
    fun sessions(ctx: Context, pkg: String, from: Long, to: Long): List<UsageSession>? {
        val usm = ctx.getSystemService(Context.USAGE_STATS_SERVICE) as UsageStatsManager
        val events = try {
            usm.queryEvents(from, to)
        } catch (e: Exception) {
            null
        } ?: return null

        val e = UsageEvents.Event()
        val out = ArrayList<UsageSession>()
        var start = -1L
        var lastEnd = 0L
        while (events.hasNextEvent()) {
            events.getNextEvent(e)
            if (e.packageName != pkg) continue
            when (e.eventType) {
                UsageEvents.Event.MOVE_TO_FOREGROUND -> if (start < 0) {
                    if (out.isNotEmpty() && e.timeStamp - lastEnd < 1500) {
                        // переход между активностями одного приложения — продолжаем сеанс
                        start = out.removeAt(out.size - 1).start
                    } else {
                        start = e.timeStamp
                    }
                }
                UsageEvents.Event.MOVE_TO_BACKGROUND -> if (start >= 0) {
                    out.add(UsageSession(start, e.timeStamp - start))
                    lastEnd = e.timeStamp
                    start = -1L
                }
            }
        }
        if (start >= 0) out.add(UsageSession(start, to - start))
        return out
    }
}
