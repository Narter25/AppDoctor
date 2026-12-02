package dev.appdoctor.install

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.PackageInstaller
import androidx.core.content.IntentCompat

/** Принимает от системы результат сеанса установки. */
class InstallResultReceiver : BroadcastReceiver() {

    override fun onReceive(context: Context, intent: Intent) {
        val status = intent.getIntExtra(PackageInstaller.EXTRA_STATUS, PackageInstaller.STATUS_FAILURE)
        val message = intent.getStringExtra(PackageInstaller.EXTRA_STATUS_MESSAGE)
        val pkg = intent.getStringExtra(PackageInstaller.EXTRA_PACKAGE_NAME)
        val legacy = if (intent.hasExtra(LEGACY_KEY)) intent.getIntExtra(LEGACY_KEY, 0) else null

        if (status == PackageInstaller.STATUS_PENDING_USER_ACTION) {
            val confirm = IntentCompat.getParcelableExtra(intent, Intent.EXTRA_INTENT, Intent::class.java)
            var shown = true
            var failure: String? = null
            if (confirm != null) {
                confirm.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                try {
                    context.startActivity(confirm)
                } catch (e: Exception) {
                    shown = false
                    failure = "${e.javaClass.simpleName}: ${e.message}"
                }
            } else {
                shown = false
                failure = "система не передала окно подтверждения"
            }
            if (shown) {
                InstallBus.post(
                    InstallOutcome(status, InstallCodes.statusName(status), message, null, legacy, pkg, System.currentTimeMillis())
                )
            } else {
                InstallBus.post(
                    InstallOutcome(
                        PackageInstaller.STATUS_FAILURE, "UI_NOT_SHOWN",
                        "Не удалось показать системное окно установки: $failure", null, legacy, pkg, System.currentTimeMillis()
                    )
                )
            }
            return
        }

        InstallBus.post(
            InstallOutcome(
                status = status,
                statusName = InstallCodes.statusName(status),
                message = message,
                symbolic = InstallCodes.findSymbolic(message),
                legacy = legacy,
                pkg = pkg,
                time = System.currentTimeMillis()
            )
        )
    }

    companion object {
        // PackageInstaller.EXTRA_LEGACY_STATUS скрыт из публичного API, поэтому ключ указан строкой.
        private const val LEGACY_KEY = "android.content.pm.extra.LEGACY_STATUS"
    }
}
