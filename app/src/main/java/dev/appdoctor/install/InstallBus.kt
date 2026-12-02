package dev.appdoctor.install

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/** Результат сеанса установки, полученный от системы (PackageInstaller). */
data class InstallOutcome(
    val status: Int,
    val statusName: String,
    val message: String?,
    /** Символьный код вида INSTALL_FAILED_..., найденный в сообщении системы. */
    val symbolic: String?,
    /** Старый числовой код PackageManager.INSTALL_*, если система его передала. */
    val legacy: Int?,
    val pkg: String?,
    val time: Long
)

object InstallBus {
    private val mutable = MutableStateFlow<InstallOutcome?>(null)
    val state: StateFlow<InstallOutcome?> = mutable.asStateFlow()

    fun post(o: InstallOutcome) {
        mutable.value = o
    }

    fun clear() {
        mutable.value = null
    }
}
