package dev.appdoctor.collect

import android.content.Context
import android.content.pm.FeatureInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.StatFs
import android.provider.OpenableColumns
import androidx.core.content.pm.PackageInfoCompat
import dev.appdoctor.core.Fmt
import dev.appdoctor.core.Signers
import dev.appdoctor.core.SigningUtil
import java.io.File
import java.io.IOException
import java.io.RandomAccessFile
import java.security.MessageDigest
import java.util.zip.CRC32
import java.util.zip.ZipFile

data class InstalledRef(
    val versionCode: Long,
    val versionName: String?,
    val signers: Signers,
    val debuggable: Boolean,
    val isSystem: Boolean
)

data class ApkReport(
    /** Файл, который можно устанавливать (для наборов — извлечённый base.apk, только для анализа). */
    val file: File,
    val displayName: String,
    val sizeBytes: Long,
    val sha256: String,
    /** APK, BUNDLE, AAB, NOT_ZIP, BROKEN_ZIP */
    val kind: String,
    val headPreview: String,
    val zipError: String?,
    val entryCount: Int,
    val badEntries: List<String>,
    val hasManifest: Boolean,
    val dexCount: Int,
    val bundleApks: List<String>,
    val bundleAbiSplits: List<String>,
    val bundleBase: String?,
    val parsed: Boolean,
    val parseLog: List<String>,
    val pkg: String?,
    val label: String?,
    val versionName: String?,
    val versionCode: Long,
    val minSdk: Int,
    val targetSdk: Int,
    val debuggable: Boolean,
    val testOnly: Boolean,
    /** null — разбор не удался, true/false — результат проверки подписи системой. */
    val signaturesValid: Boolean?,
    val signers: Signers,
    val schemes: Set<Int>,
    val libAbis: List<String>,
    val misaligned: List<String>,
    val missingFeatures: List<String>,
    val redeclaredPermissions: List<String>,
    val conflictingProviders: List<String>,
    val installed: InstalledRef?,
    val permissionCount: Int
) {
    val installable: Boolean get() = kind == "APK" && parsed && signaturesValid == true
}

private class ZipFacts(
    val error: String?,
    val names: List<String>,
    val bad: List<String>,
    val manifest: Boolean,
    val dex: Int
)

object ApkAnalyzer {

    private val DEX_NAME = Regex("^classes\\d*\\.dex$")
    private val ABI_SPLIT = Regex("[._-](arm64[_-]v8a|armeabi[_-]v7a|x86[_-]64|x86|armeabi)\\.apk$")

    fun analyze(ctx: Context, uri: Uri, progress: (String) -> Unit): ApkReport {
        val cr = ctx.contentResolver
        var name = "package.apk"
        var declared = -1L
        try {
            cr.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE), null, null, null)?.use { c ->
                if (c.moveToFirst()) {
                    if (!c.isNull(0)) name = c.getString(0) ?: name
                    if (!c.isNull(1)) declared = c.getLong(1)
                }
            }
        } catch (e: Exception) {
        }

        val dir = File(ctx.cacheDir, "inspect")
        dir.deleteRecursively()
        dir.mkdirs()
        val target = File(dir, "target.apk")

        val free = StatFs(ctx.cacheDir.path).availableBytes
        if (declared > 0 && free < declared + 16L * 1024 * 1024) {
            throw IOException(
                "Недостаточно места для анализа: файл ${Fmt.bytes(declared)}, свободно ${Fmt.bytes(free)}. " +
                    "Такая же нехватка места помешает и установке."
            )
        }

        // 1. Копия + SHA-256
        progress("Чтение файла и подсчёт SHA-256…")
        val md = MessageDigest.getInstance("SHA-256")
        var size = 0L
        val input = cr.openInputStream(uri) ?: throw IOException("Система не открыла файл (провайдер вернул null)")
        input.use { ins ->
            target.outputStream().use { out ->
                val buf = ByteArray(256 * 1024)
                var nextReport = 64L * 1024 * 1024
                while (true) {
                    val n = ins.read(buf)
                    if (n < 0) break
                    out.write(buf, 0, n)
                    md.update(buf, 0, n)
                    size += n
                    if (size >= nextReport) {
                        progress("Прочитано ${Fmt.bytes(size)}…")
                        nextReport += 64L * 1024 * 1024
                    }
                }
            }
        }
        val sha = Fmt.hex(md.digest())

        // 2. Это вообще ZIP?
        val head = ByteArray(160)
        var headLen = 0
        target.inputStream().use { headLen = it.read(head).coerceAtLeast(0) }
        val isZip = headLen >= 4 && head[0] == 0x50.toByte() && head[1] == 0x4B.toByte() &&
            (head[2] == 0x03.toByte() || head[2] == 0x05.toByte() || head[2] == 0x07.toByte())
        if (!isZip) {
            val preview = String(head, 0, headLen, Charsets.ISO_8859_1)
                .map { if (it.code in 32..126 || it == '\n') it else '·' }
                .joinToString("")
                .replace('\n', ' ')
                .take(120)
            return empty(target, name, size, sha, "NOT_ZIP", preview, "Файл не начинается с сигнатуры ZIP (PK)")
        }

        // 3. Целостность ZIP
        progress("Проверка целостности (CRC32 каждой записи)…")
        val facts = inspectZip(target)
        if (facts.error != null && facts.names.isEmpty()) {
            return empty(target, name, size, sha, "BROKEN_ZIP", "", facts.error)
        }

        val apkEntries = facts.names.filter { it.lowercase().endsWith(".apk") }
        val isAab = facts.names.any { it == "BundleConfig.pb" }
        var kind = "APK"
        var analyzed = target
        var bundleBase: String? = null
        val abiSplits = ArrayList<String>()
        if (!facts.manifest) {
            kind = when {
                isAab -> "AAB"
                apkEntries.isNotEmpty() -> "BUNDLE"
                else -> "APK" // нет манифеста: разбор системой это подтвердит/опровергнет
            }
        }
        if (kind == "BUNDLE") {
            for (n in apkEntries) {
                val m = ABI_SPLIT.find(n.lowercase())
                if (m != null) abiSplits.add(m.groupValues[1].replace('_', '-'))
            }
            val base = apkEntries.firstOrNull { it.substringAfterLast('/').lowercase() in setOf("base.apk", "base-master.apk") }
                ?: apkEntries.filter { !Regex("(^|/)(split_|config\\.)").containsMatchIn(it.lowercase()) }
                    .maxByOrNull { sizeOf(target, it) }
                ?: apkEntries.maxByOrNull { sizeOf(target, it) }
            if (base != null) {
                bundleBase = base
                progress("Набор: анализ базового APK ($base)…")
                val baseFile = File(dir, "base.apk")
                try {
                    ZipFile(target).use { z ->
                        val e = z.getEntry(base)
                        if (e != null) z.getInputStream(e).use { s -> baseFile.outputStream().use { o -> s.copyTo(o) } }
                    }
                    if (baseFile.exists()) analyzed = baseFile
                } catch (e: Exception) {
                    // оставляем analyzed = target, parse не удастся — это будет в отчёте
                }
            }
        }

        // 4. Разбор системой
        progress("Разбор пакета системой…")
        val pm = ctx.packageManager
        val out = if (kind == "APK" || (kind == "BUNDLE" && analyzed != target)) parse(ctx, pm, analyzed) else null

        val analyzedFacts = if (analyzed == target) facts else inspectZip(analyzed)
        val schemes = if (out != null) detectSchemes(analyzed, analyzedFacts.names) else emptySet()
        val lib = if (out != null) NativeScan.scan(analyzed.path) else LibScan(emptySet(), emptyList(), 0)

        return ApkReport(
            file = analyzed,
            displayName = name,
            sizeBytes = size,
            sha256 = sha,
            kind = kind,
            headPreview = "",
            zipError = facts.error,
            entryCount = facts.names.size,
            badEntries = facts.bad,
            hasManifest = facts.manifest,
            dexCount = facts.dex,
            bundleApks = if (kind == "BUNDLE") apkEntries else emptyList(),
            bundleAbiSplits = abiSplits,
            bundleBase = bundleBase,
            parsed = out?.parsed ?: false,
            parseLog = out?.log ?: emptyList(),
            pkg = out?.pkg,
            label = out?.label,
            versionName = out?.versionName,
            versionCode = out?.versionCode ?: -1L,
            minSdk = out?.minSdk ?: 0,
            targetSdk = out?.targetSdk ?: 0,
            debuggable = out?.debuggable ?: false,
            testOnly = out?.testOnly ?: false,
            signaturesValid = out?.signaturesValid,
            signers = out?.signers ?: Signers.EMPTY,
            schemes = schemes,
            libAbis = lib.abis.toList(),
            misaligned = lib.misaligned,
            missingFeatures = out?.missingFeatures ?: emptyList(),
            redeclaredPermissions = out?.redeclared ?: emptyList(),
            conflictingProviders = out?.conflicts ?: emptyList(),
            installed = out?.installed,
            permissionCount = out?.permissionCount ?: 0
        )
    }

    private fun empty(
        f: File, name: String, size: Long, sha: String, kind: String, preview: String, err: String?
    ) = ApkReport(
        file = f, displayName = name, sizeBytes = size, sha256 = sha, kind = kind, headPreview = preview,
        zipError = err, entryCount = 0, badEntries = emptyList(), hasManifest = false, dexCount = 0,
        bundleApks = emptyList(), bundleAbiSplits = emptyList(), bundleBase = null, parsed = false,
        parseLog = emptyList(), pkg = null, label = null, versionName = null, versionCode = -1L,
        minSdk = 0, targetSdk = 0, debuggable = false, testOnly = false, signaturesValid = null,
        signers = Signers.EMPTY, schemes = emptySet(), libAbis = emptyList(), misaligned = emptyList(),
        missingFeatures = emptyList(), redeclaredPermissions = emptyList(), conflictingProviders = emptyList(),
        installed = null, permissionCount = 0
    )

    private fun sizeOf(zip: File, entry: String): Long = try {
        ZipFile(zip).use { it.getEntry(entry)?.size ?: 0L }
    } catch (e: Exception) {
        0L
    }

    private fun inspectZip(f: File): ZipFacts {
        val names = ArrayList<String>()
        val bad = ArrayList<String>()
        var manifest = false
        var dex = 0
        return try {
            ZipFile(f).use { z ->
                val en = z.entries()
                val buf = ByteArray(128 * 1024)
                while (en.hasMoreElements()) {
                    val e = en.nextElement()
                    names.add(e.name)
                    if (e.name == "AndroidManifest.xml") manifest = true
                    if (DEX_NAME.matches(e.name)) dex++
                    if (e.isDirectory) continue
                    try {
                        val crc = CRC32()
                        z.getInputStream(e).use { s ->
                            while (true) {
                                val n = s.read(buf)
                                if (n < 0) break
                                crc.update(buf, 0, n)
                            }
                        }
                        if (e.crc != -1L && crc.value != e.crc) bad.add("${e.name}: CRC32 не совпадает")
                    } catch (ex: IOException) {
                        bad.add("${e.name}: ${ex.javaClass.simpleName}: ${ex.message}")
                    }
                }
            }
            ZipFacts(null, names, bad, manifest, dex)
        } catch (e: Exception) {
            ZipFacts("${e.javaClass.simpleName}: ${e.message}", names, bad, manifest, dex)
        }
    }

    private class ParseOut(
        val parsed: Boolean,
        val log: List<String>,
        val pkg: String?,
        val label: String?,
        val versionName: String?,
        val versionCode: Long,
        val minSdk: Int,
        val targetSdk: Int,
        val debuggable: Boolean,
        val testOnly: Boolean,
        val signaturesValid: Boolean?,
        val signers: Signers,
        val missingFeatures: List<String>,
        val redeclared: List<String>,
        val conflicts: List<String>,
        val installed: InstalledRef?,
        val permissionCount: Int
    )

    @Suppress("DEPRECATION")
    private fun parse(ctx: Context, pm: PackageManager, apk: File): ParseOut {
        val path = apk.path
        val baseFlags = PackageManager.GET_PERMISSIONS or PackageManager.GET_CONFIGURATIONS or PackageManager.GET_PROVIDERS
        val signFlag = if (Build.VERSION.SDK_INT >= 28) PackageManager.GET_SIGNING_CERTIFICATES else PackageManager.GET_SIGNATURES

        val started = System.currentTimeMillis()
        val pi: PackageInfo? = try {
            pm.getPackageArchiveInfo(path, baseFlags)
        } catch (e: Exception) {
            null
        }
        if (pi == null) {
            return ParseOut(
                false, ownParseLog(started), null, null, null, -1L, 0, 0, false, false, null,
                Signers.EMPTY, emptyList(), emptyList(), emptyList(), null, 0
            )
        }

        val ai = pi.applicationInfo
        var label: String? = null
        if (ai != null) {
            ai.sourceDir = path
            ai.publicSourceDir = path
            label = try {
                ai.loadLabel(pm).toString()
            } catch (e: Exception) {
                null
            }
        }

        // Повторный разбор с проверкой подписи: null => подпись отсутствует/нарушена
        val signed: PackageInfo? = try {
            pm.getPackageArchiveInfo(path, signFlag)
        } catch (e: Exception) {
            null
        }
        val log = if (signed == null) ownParseLog(started) else emptyList()
        val signers = SigningUtil.signersOf(signed)

        val missing = ArrayList<String>()
        pi.reqFeatures?.forEach { fi ->
            val fname = fi.name
            if (fname != null && (fi.flags and FeatureInfo.FLAG_REQUIRED) != 0 && !pm.hasSystemFeature(fname)) {
                missing.add(fname)
            }
        }

        val redeclared = ArrayList<String>()
        pi.permissions?.forEach { p ->
            try {
                val existing = pm.getPermissionInfo(p.name, 0)
                if (existing.packageName != pi.packageName) redeclared.add("${p.name} (уже объявлено пакетом ${existing.packageName})")
            } catch (e: PackageManager.NameNotFoundException) {
            } catch (e: Exception) {
            }
        }

        val conflicts = ArrayList<String>()
        pi.providers?.forEach { pr ->
            pr.authority?.split(';')?.forEach { auth ->
                try {
                    val existing = pm.resolveContentProvider(auth, 0)
                    if (existing != null && existing.packageName != pi.packageName) {
                        conflicts.add("$auth (уже занят пакетом ${existing.packageName})")
                    }
                } catch (e: Exception) {
                }
            }
        }

        var installedRef: InstalledRef? = null
        try {
            val inst = pm.getPackageInfo(pi.packageName, signFlag)
            val iai = inst.applicationInfo
            installedRef = InstalledRef(
                versionCode = PackageInfoCompat.getLongVersionCode(inst),
                versionName = inst.versionName,
                signers = SigningUtil.signersOf(inst),
                debuggable = iai != null && (iai.flags and android.content.pm.ApplicationInfo.FLAG_DEBUGGABLE) != 0,
                isSystem = iai != null && (iai.flags and android.content.pm.ApplicationInfo.FLAG_SYSTEM) != 0
            )
        } catch (e: Exception) {
        }

        return ParseOut(
            parsed = true,
            log = log,
            pkg = pi.packageName,
            label = label,
            versionName = pi.versionName,
            versionCode = PackageInfoCompat.getLongVersionCode(pi),
            minSdk = ai?.minSdkVersion ?: 0,
            targetSdk = ai?.targetSdkVersion ?: 0,
            debuggable = ai != null && (ai.flags and android.content.pm.ApplicationInfo.FLAG_DEBUGGABLE) != 0,
            testOnly = ai != null && (ai.flags and android.content.pm.ApplicationInfo.FLAG_TEST_ONLY) != 0,
            signaturesValid = signed != null,
            signers = signers,
            missingFeatures = missing,
            redeclared = redeclared,
            conflicts = conflicts,
            installed = installedRef,
            permissionCount = pi.requestedPermissions?.size ?: 0
        )
    }

    /**
     * Системный разбор пакета выполняется в процессе AppDoctor и пишет причину отказа в журнал.
     * Журнал собственного процесса доступен без особых разрешений.
     */
    private fun ownParseLog(since: Long): List<String> {
        return try {
            val proc = ProcessBuilder(
                "logcat", "-d", "-v", "threadtime", "--pid=${android.os.Process.myPid()}"
            ).redirectErrorStream(true).start()
            val watchdog = Thread {
                try {
                    Thread.sleep(6000)
                    proc.destroy()
                } catch (e: InterruptedException) {
                }
            }
            watchdog.isDaemon = true
            watchdog.start()
            val keys = listOf("failed to parse", "install_parse", "no certificates", "signature", "package manager")
            val lines = proc.inputStream.bufferedReader().useLines { seq ->
                seq.filter { l ->
                    val low = l.lowercase()
                    (low.contains("packagemanager") || low.contains("packageparser") ||
                        low.contains("parsingpackage") || low.contains("apksignature")) &&
                        keys.any { k -> low.contains(k) }
                }.toList()
            }
            watchdog.interrupt()
            proc.destroy()
            lines.takeLast(6).map { it.take(400) }
        } catch (e: Exception) {
            emptyList()
        }
    }

    // ---- схемы подписи APK ------------------------------------------------

    private fun leInt(b: ByteArray, off: Int): Long =
        (b[off].toLong() and 0xFF) or ((b[off + 1].toLong() and 0xFF) shl 8) or
            ((b[off + 2].toLong() and 0xFF) shl 16) or ((b[off + 3].toLong() and 0xFF) shl 24)

    private fun leLong(b: ByteArray, off: Int): Long {
        var v = 0L
        for (i in 7 downTo 0) v = (v shl 8) or (b[off + i].toLong() and 0xFF)
        return v
    }

    /** Возвращает набор версий схемы подписи: 1 (JAR), 2, 3. */
    private fun detectSchemes(file: File, names: List<String>): Set<Int> {
        val out = HashSet<Int>()
        val hasSf = names.any { it.startsWith("META-INF/") && it.endsWith(".SF") }
        val hasSig = names.any { it.startsWith("META-INF/") && (it.endsWith(".RSA") || it.endsWith(".DSA") || it.endsWith(".EC")) }
        if (hasSf && hasSig) out.add(1)
        try {
            RandomAccessFile(file, "r").use { raf ->
                val len = raf.length()
                if (len < 22) return@use
                val back = minOf(len, 65557L).toInt()
                val tail = ByteArray(back)
                raf.seek(len - back)
                raf.readFully(tail)
                var eocd = -1
                var i = back - 22
                while (i >= 0) {
                    if (tail[i] == 0x50.toByte() && tail[i + 1] == 0x4B.toByte() &&
                        tail[i + 2] == 0x05.toByte() && tail[i + 3] == 0x06.toByte()
                    ) {
                        eocd = i
                        break
                    }
                    i--
                }
                if (eocd < 0) return@use
                val cdOffset = leInt(tail, eocd + 16)
                if (cdOffset == 0xFFFFFFFFL || cdOffset < 32) return@use

                val magic = ByteArray(16)
                raf.seek(cdOffset - 16)
                raf.readFully(magic)
                if (String(magic, Charsets.ISO_8859_1) != "APK Sig Block 42") return@use

                val sizeBuf = ByteArray(8)
                raf.seek(cdOffset - 24)
                raf.readFully(sizeBuf)
                val blockSize = leLong(sizeBuf, 0)
                val pairsLen = blockSize - 24
                if (pairsLen <= 0 || pairsLen > 64L * 1024 * 1024 || blockSize > cdOffset) return@use

                var pos = cdOffset - blockSize
                val end = pos + pairsLen
                val hdr = ByteArray(12)
                while (pos + 12 <= end) {
                    raf.seek(pos)
                    raf.readFully(hdr)
                    val pairLen = leLong(hdr, 0)
                    val id = leInt(hdr, 8)
                    if (pairLen < 4 || pos + 8 + pairLen > end) break
                    when (id) {
                        0x7109871AL -> out.add(2)
                        0xF05368C0L, 0x1B93AD61L -> out.add(3)
                    }
                    pos += 8 + pairLen
                }
            }
        } catch (e: Exception) {
        }
        return out
    }
}
