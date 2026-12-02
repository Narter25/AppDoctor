package dev.appdoctor.collect

import android.os.Build
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.zip.ZipEntry
import java.util.zip.ZipFile

data class LibScan(
    /** ABI-каталоги внутри lib/ (например arm64-v8a). */
    val abis: Set<String>,
    /** Библиотеки предпочтительного ABI, у которых выравнивание LOAD-сегментов меньше 16 КБ. */
    val misaligned: List<String>,
    /** Сколько библиотек проверено на выравнивание. */
    val checked: Int
)

object NativeScan {
    private const val SIXTEEN_KB = 16384L

    fun scan(path: String): LibScan {
        val abis = LinkedHashSet<String>()
        val byAbi = HashMap<String, MutableList<String>>()
        val misaligned = ArrayList<String>()
        var checked = 0
        try {
            ZipFile(path).use { z ->
                val en = z.entries()
                while (en.hasMoreElements()) {
                    val name = en.nextElement().name
                    if (!name.startsWith("lib/") || !name.endsWith(".so")) continue
                    val slash = name.indexOf('/', 4)
                    if (slash < 0) continue
                    val abi = name.substring(4, slash)
                    abis.add(abi)
                    byAbi.getOrPut(abi) { ArrayList() }.add(name)
                }
                val preferred = Build.SUPPORTED_ABIS.firstOrNull { it in abis }
                if (preferred != null) {
                    for (name in byAbi[preferred].orEmpty()) {
                        val entry = z.getEntry(name) ?: continue
                        val align = try {
                            minLoadAlign(z, entry)
                        } catch (e: Exception) {
                            null
                        }
                        if (align != null) {
                            checked++
                            if (align < SIXTEEN_KB) misaligned.add(name.substringAfterLast('/') + " (p_align=$align)")
                        }
                    }
                }
            }
        } catch (e: Exception) {
            // Файл нечитаем как ZIP — это зафиксирует ApkAnalyzer отдельно.
        }
        return LibScan(abis, misaligned, checked)
    }

    /** Минимальный p_align среди сегментов PT_LOAD или null, если файл не ELF. */
    private fun minLoadAlign(z: ZipFile, e: ZipEntry): Long? {
        val buf = ByteArray(4096)
        var n = 0
        z.getInputStream(e).use { s ->
            while (n < buf.size) {
                val r = s.read(buf, n, buf.size - n)
                if (r < 0) break
                n += r
            }
        }
        if (n < 64) return null
        if (buf[0] != 0x7F.toByte() || buf[1] != 'E'.code.toByte() ||
            buf[2] != 'L'.code.toByte() || buf[3] != 'F'.code.toByte()
        ) return null

        val is64 = buf[4].toInt() == 2
        val order = if (buf[5].toInt() == 2) ByteOrder.BIG_ENDIAN else ByteOrder.LITTLE_ENDIAN
        val bb = ByteBuffer.wrap(buf, 0, n).order(order)

        val phoff: Long
        val phentsize: Int
        val phnum: Int
        if (is64) {
            phoff = bb.getLong(32)
            phentsize = bb.getShort(54).toInt() and 0xFFFF
            phnum = bb.getShort(56).toInt() and 0xFFFF
        } else {
            phoff = bb.getInt(28).toLong() and 0xFFFFFFFFL
            phentsize = bb.getShort(42).toInt() and 0xFFFF
            phnum = bb.getShort(44).toInt() and 0xFFFF
        }
        if (phentsize <= 0) return null

        var min: Long? = null
        for (i in 0 until phnum) {
            val off = phoff + i.toLong() * phentsize
            if (off < 0 || off + phentsize > n) break
            val o = off.toInt()
            if (bb.getInt(o) != 1) continue // PT_LOAD
            val align = if (is64) bb.getLong(o + 48) else bb.getInt(o + 28).toLong() and 0xFFFFFFFFL
            val current = min
            if (current == null || align < current) min = align
        }
        return min
    }
}
