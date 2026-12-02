package dev.appdoctor

import android.app.Application
import android.util.Log
import dev.appdoctor.core.Fmt
import java.io.File

class App : Application() {
    override fun onCreate() {
        super.onCreate()

        // Сохраняем собственные сбои AppDoctor, чтобы их можно было увидеть и приложить к отчёту.
        val previous = Thread.getDefaultUncaughtExceptionHandler()
        Thread.setDefaultUncaughtExceptionHandler { thread, error ->
            try {
                File(filesDir, LAST_CRASH_FILE).writeText(
                    Fmt.time(System.currentTimeMillis()) + "\n" + Log.getStackTraceString(error)
                )
            } catch (ignored: Throwable) {
            }
            previous?.uncaughtException(thread, error)
        }

        // Временные файлы анализа APK не должны накапливаться.
        try {
            File(cacheDir, "inspect").deleteRecursively()
        } catch (ignored: Exception) {
        }
    }

    companion object {
        const val LAST_CRASH_FILE = "last_crash.txt"
    }
}
