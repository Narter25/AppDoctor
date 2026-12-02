package dev.appdoctor.ui

import android.app.Application
import android.content.Context
import android.net.Uri
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import dev.appdoctor.App
import dev.appdoctor.collect.AccessState
import dev.appdoctor.collect.ApkReport
import dev.appdoctor.collect.AppCollector
import dev.appdoctor.collect.ApkAnalyzer
import dev.appdoctor.collect.DeviceCollector
import dev.appdoctor.core.Diagnosis
import dev.appdoctor.engine.DiagnosisEngine
import dev.appdoctor.install.ApkInstaller
import dev.appdoctor.install.InstallBus
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File

class AppsViewModel(app: Application) : AndroidViewModel(app) {
    private val ctx: Context = app.applicationContext

    var loading by mutableStateOf(true)
        private set
    var items by mutableStateOf<List<AppCollector.ListItem>>(emptyList())
        private set
    var query by mutableStateOf("")
    var showSystem by mutableStateOf(false)

    val filtered: List<AppCollector.ListItem>
        get() {
            val q = query.trim()
            return items.filter { (showSystem || !it.system) && (q.isEmpty() || it.label.contains(q, true) || it.pkg.contains(q, true)) }
        }

    init {
        refresh()
    }

    fun refresh() {
        viewModelScope.launch {
            loading = true
            items = try {
                withContext(Dispatchers.IO) { AppCollector.listApps(ctx) }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                emptyList()
            }
            loading = false
        }
    }
}

class DetailViewModel(app: Application) : AndroidViewModel(app) {
    private val ctx: Context = app.applicationContext
    private val prefs = ctx.getSharedPreferences("sessions", Context.MODE_PRIVATE)

    var pkg by mutableStateOf<String?>(null)
        private set
    var running by mutableStateOf(false)
        private set
    var progress by mutableStateOf("")
        private set
    var diagnosis by mutableStateOf<Diagnosis?>(null)
        private set
    var marker by mutableStateOf(0L)
        private set

    fun open(p: String) {
        if (pkg == p) return
        pkg = p
        diagnosis = null
        marker = prefs.getLong("marker_$p", 0L)
    }

    fun startSession() {
        val p = pkg ?: return
        marker = System.currentTimeMillis()
        diagnosis = null
        prefs.edit().putLong("marker_$p", marker).apply()
    }

    fun clearSession() {
        val p = pkg ?: return
        marker = 0L
        prefs.edit().remove("marker_$p").apply()
    }

    private fun report(s: String) {
        progress = s
    }

    fun diagnose() {
        val p = pkg ?: return
        if (running) return
        viewModelScope.launch {
            running = true
            progress = "Подготовка…"
            val since = if (marker > 0L) marker else System.currentTimeMillis() - 3L * 24 * 3600 * 1000
            diagnosis = try {
                withContext(Dispatchers.IO) { DiagnosisEngine.app(ctx, p, since) { report(it) } }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                DiagnosisEngine.failure("Диагностика: $p", e)
            }
            running = false
        }
    }
}

class NetworkViewModel(app: Application) : AndroidViewModel(app) {
    private val ctx: Context = app.applicationContext

    var url by mutableStateOf("https://")
    var running by mutableStateOf(false)
        private set
    var progress by mutableStateOf("")
        private set
    var diagnosis by mutableStateOf<Diagnosis?>(null)
        private set

    private fun report(s: String) {
        progress = s
    }

    private fun launch(title: String, block: () -> Diagnosis) {
        if (running) return
        viewModelScope.launch {
            running = true
            progress = "Подготовка…"
            diagnosis = try {
                withContext(Dispatchers.IO) { block() }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                DiagnosisEngine.failure(title, e)
            }
            running = false
        }
    }

    fun checkLink() {
        val u = url.trim()
        launch("Проверка ссылки") { DiagnosisEngine.network(ctx, u) { report(it) } }
    }

    fun checkDownloader() {
        val u = url.trim()
        launch("Тест системного загрузчика") { DiagnosisEngine.downloadTest(ctx, u) { report(it) } }
    }

    fun checkPlay() {
        launch("Проверка Google Play") { DiagnosisEngine.play(ctx) { report(it) } }
    }
}

class ApkViewModel(app: Application) : AndroidViewModel(app) {
    private val ctx: Context = app.applicationContext

    var busy by mutableStateOf(false)
        private set
    var status by mutableStateOf("")
        private set
    var report by mutableStateOf<ApkReport?>(null)
        private set
    var diagnosis by mutableStateOf<Diagnosis?>(null)
        private set
    var error by mutableStateOf<String?>(null)
        private set
    var installError by mutableStateOf<String?>(null)
        private set

    private fun say(s: String) {
        status = s
    }

    fun analyze(uri: Uri) {
        if (busy) return
        viewModelScope.launch {
            busy = true
            status = "Подготовка…"
            error = null
            installError = null
            diagnosis = null
            report = null
            InstallBus.clear()
            try {
                val pair = withContext(Dispatchers.IO) {
                    val r = ApkAnalyzer.analyze(ctx, uri) { say(it) }
                    val dev = DeviceCollector.snapshot(ctx)
                    Pair(r, DiagnosisEngine.apk(r, dev))
                }
                report = pair.first
                diagnosis = pair.second
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                error = "${e.javaClass.simpleName}: ${e.message}"
            }
            busy = false
        }
    }

    fun install() {
        val r = report ?: return
        if (!r.installable) return
        installError = null
        viewModelScope.launch {
            installError = withContext(Dispatchers.IO) { ApkInstaller.install(ctx, r.file) }
        }
    }
}

class SystemViewModel(app: Application) : AndroidViewModel(app) {
    private val ctx: Context = app.applicationContext

    var loading by mutableStateOf(false)
        private set
    var access by mutableStateOf<AccessState?>(null)
        private set
    var diagnosis by mutableStateOf<Diagnosis?>(null)
        private set
    var lastCrash by mutableStateOf<String?>(null)
        private set

    fun refresh() {
        if (loading) return
        viewModelScope.launch {
            loading = true
            try {
                val result = withContext(Dispatchers.IO) {
                    val acc = DeviceCollector.access(ctx)
                    val diag = DiagnosisEngine.system(ctx)
                    val crash = try {
                        val f = File(ctx.filesDir, App.LAST_CRASH_FILE)
                        if (f.exists()) f.readText().take(6000) else null
                    } catch (e: Exception) {
                        null
                    }
                    Triple(acc, diag, crash)
                }
                access = result.first
                diagnosis = result.second
                lastCrash = result.third
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                diagnosis = DiagnosisEngine.failure("Состояние устройства", e)
            }
            loading = false
        }
    }
}
