package dev.appdoctor.core

import android.content.pm.PackageInfo
import android.os.Build

/**
 * Отпечатки сертификатов подписи (SHA-256).
 * [current] — текущие подписанты, [history] — цепочка ротации ключа (если есть).
 */
data class Signers(val current: Set<String>, val history: Set<String>) {
    companion object {
        val EMPTY = Signers(emptySet(), emptySet())
    }
}

object SigningUtil {
    @Suppress("DEPRECATION")
    fun signersOf(pi: PackageInfo?): Signers {
        if (pi == null) return Signers.EMPTY
        return try {
            if (Build.VERSION.SDK_INT >= 28) {
                val si = pi.signingInfo ?: return Signers.EMPTY
                val cur = si.apkContentsSigners?.map { Fmt.sha256(it.toByteArray()) }?.toSet() ?: emptySet()
                val hist = if (si.hasMultipleSigners()) {
                    cur
                } else {
                    si.signingCertificateHistory?.map { Fmt.sha256(it.toByteArray()) }?.toSet() ?: cur
                }
                Signers(cur, if (hist.isEmpty()) cur else hist)
            } else {
                val cur = pi.signatures?.map { Fmt.sha256(it.toByteArray()) }?.toSet() ?: emptySet()
                Signers(cur, cur)
            }
        } catch (e: Exception) {
            Signers.EMPTY
        }
    }
}
