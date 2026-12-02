package dev.appdoctor.install

import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageInstaller
import android.os.Build
import java.io.File
import java.io.FileInputStream

object ApkInstaller {
    const val ACTION = "dev.appdoctor.action.INSTALL_RESULT"

    /**
     * Отправляет APK в системный установщик. Результат придёт в [InstallBus].
     * Возвращает текст ошибки, если сеанс не удалось даже создать или записать.
     */
    fun install(ctx: Context, apk: File): String? {
        InstallBus.clear()
        val installer = ctx.packageManager.packageInstaller
        val params = PackageInstaller.SessionParams(PackageInstaller.SessionParams.MODE_FULL_INSTALL)
        params.setSize(apk.length())
        if (Build.VERSION.SDK_INT >= 31) {
            params.setRequireUserAction(PackageInstaller.SessionParams.USER_ACTION_NOT_REQUIRED)
        }

        var id = -1
        try {
            id = installer.createSession(params)
            installer.openSession(id).use { session ->
                FileInputStream(apk).use { input ->
                    session.openWrite("base.apk", 0, apk.length()).use { out ->
                        input.copyTo(out, 256 * 1024)
                        session.fsync(out)
                    }
                }
                val flags = PendingIntent.FLAG_UPDATE_CURRENT or
                    (if (Build.VERSION.SDK_INT >= 31) PendingIntent.FLAG_MUTABLE else 0)
                val intent = Intent(ctx, InstallResultReceiver::class.java).setAction(ACTION)
                val pending = PendingIntent.getBroadcast(ctx, id, intent, flags)
                session.commit(pending.intentSender)
            }
            return null
        } catch (e: Exception) {
            if (id >= 0) {
                try {
                    installer.abandonSession(id)
                } catch (ignored: Exception) {
                }
            }
            return "${e.javaClass.simpleName}: ${e.message}"
        }
    }
}
