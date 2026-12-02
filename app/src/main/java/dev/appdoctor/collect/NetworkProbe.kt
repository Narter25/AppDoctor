package dev.appdoctor.collect

import android.os.SystemClock
import dev.appdoctor.core.Redactor
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URL
import java.security.cert.X509Certificate
import java.util.concurrent.Callable
import java.util.concurrent.ExecutionException
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

data class ProbeStep(val name: String, val ok: Boolean, val ms: Long, val detail: String)

data class TlsInfo(
    val protocol: String,
    val cipher: String,
    val subject: String,
    val issuer: String,
    val notBefore: Long,
    val notAfter: Long,
    val chainLength: Int,
    val hostnameOk: Boolean
)

data class HttpResult(
    val status: Int,
    val chain: List<String>,
    val contentType: String?,
    val totalSize: Long,
    val acceptRanges: String?,
    val rangeHonored: Boolean,
    val serverDate: Long,
    val retryAfter: String?,
    val server: String?,
    val disposition: String?,
    val bytesRead: Long,
    val readMs: Long,
    val maxStallMs: Long,
    val tooManyRedirects: Boolean,
    val error: String?
)

data class ProbeFailure(val stage: String, val causes: List<String>, val message: String)

data class ProbeResult(
    val url: String,
    val host: String,
    val port: Int,
    val https: Boolean,
    val steps: List<ProbeStep>,
    val addresses: List<String>,
    val tls: TlsInfo?,
    val http: HttpResult?,
    val failure: ProbeFailure?
)

object NetworkProbe {
    const val UA = "AppDoctor/1.0 (Android; diagnostics)"

    private fun now(): Long = SystemClock.elapsedRealtime()

    /** Выполняет блокирующую операцию с жёстким ограничением по времени. */
    private fun <T> timed(ms: Long, block: () -> T): T {
        val ex = Executors.newSingleThreadExecutor { r ->
            val th = Thread(r, "appdoctor-probe")
            th.isDaemon = true
            th
        }
        try {
            return ex.submit(Callable { block() }).get(ms, TimeUnit.MILLISECONDS)
        } catch (e: ExecutionException) {
            throw e.cause ?: e
        } finally {
            ex.shutdownNow()
        }
    }

    private fun causeChain(e: Throwable): List<String> {
        val out = ArrayList<String>()
        var c: Throwable? = e
        var n = 0
        while (c != null && n++ < 8) {
            out.add(c.javaClass.name)
            val next = c.cause
            c = if (next === c) null else next
        }
        return out
    }

    private fun errText(e: Throwable): String {
        val m = e.message
        return if (m.isNullOrBlank()) e.javaClass.simpleName else "${e.javaClass.simpleName}: $m"
    }

    private fun failed(
        url: String, host: String, port: Int, https: Boolean, steps: List<ProbeStep>,
        addrs: List<String>, stage: String, e: Throwable
    ): ProbeResult = ProbeResult(
        url, host, port, https, steps, addrs, null, null,
        ProbeFailure(stage, causeChain(e), e.message ?: "")
    )

    /**
     * Пошаговая проверка: DNS → TCP → TLS → HTTP.
     * [sampleBytes] — сколько байт скачать для замера скорости (0 — только заголовки).
     * [doHttp] = false — остановиться после TLS (быстрая проверка доступности узла).
     */
    fun run(urlStr: String, sampleBytes: Long, doHttp: Boolean): ProbeResult {
        val steps = ArrayList<ProbeStep>()
        val trimmed = urlStr.trim()

        val url: URL = try {
            URL(trimmed)
        } catch (e: Exception) {
            steps.add(ProbeStep("Ссылка", false, 0, "Некорректная ссылка: ${e.message}"))
            return failed(trimmed, "", 0, false, steps, emptyList(), "URL", e)
        }
        val scheme = url.protocol.lowercase()
        val host: String = url.host ?: ""
        if ((scheme != "http" && scheme != "https") || host.isEmpty()) {
            val e = IllegalArgumentException("Поддерживаются только http:// и https:// ссылки с именем узла")
            steps.add(ProbeStep("Ссылка", false, 0, e.message ?: ""))
            return failed(trimmed, host, 0, false, steps, emptyList(), "URL", e)
        }
        val https = scheme == "https"
        val port = if (url.port > 0) url.port else url.defaultPort

        // --- DNS
        var t = now()
        val addrs: List<InetAddress> = try {
            timed(12_000) { InetAddress.getAllByName(host).toList() }
        } catch (e: Exception) {
            steps.add(ProbeStep("DNS", false, now() - t, errText(e)))
            return failed(trimmed, host, port, https, steps, emptyList(), "DNS", e)
        }
        val addrText = addrs.map { it.hostAddress ?: "?" }
        steps.add(ProbeStep("DNS", true, now() - t, addrText.joinToString(", ")))

        // --- TCP
        t = now()
        var sock: Socket? = null
        var lastErr: Exception? = null
        val attempts = ArrayList<String>()
        for (a in addrs.take(4)) {
            val s = Socket()
            val st = now()
            try {
                s.connect(InetSocketAddress(a, port), 8_000)
                sock = s
                attempts.add("${a.hostAddress}:$port — соединение за ${now() - st} мс")
                break
            } catch (e: Exception) {
                lastErr = e
                attempts.add("${a.hostAddress}:$port — ${errText(e)}")
                try {
                    s.close()
                } catch (ignored: Exception) {
                }
            }
        }
        val tcp = sock
        if (tcp == null) {
            steps.add(ProbeStep("TCP", false, now() - t, attempts.joinToString("\n")))
            return failed(trimmed, host, port, https, steps, addrText, "TCP", lastErr ?: java.io.IOException("нет адресов"))
        }
        steps.add(ProbeStep("TCP", true, now() - t, attempts.joinToString("\n")))

        // --- TLS
        var tls: TlsInfo? = null
        if (https) {
            t = now()
            try {
                val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
                val ss = factory.createSocket(tcp, host, port, true) as SSLSocket
                try {
                    ss.soTimeout = 10_000
                    ss.startHandshake()
                    val sess = ss.session
                    val certs = sess.peerCertificates
                    val leaf = certs.firstOrNull() as? X509Certificate
                    val hostOk = HttpsURLConnection.getDefaultHostnameVerifier().verify(host, sess)
                    tls = TlsInfo(
                        protocol = sess.protocol,
                        cipher = sess.cipherSuite,
                        subject = leaf?.subjectX500Principal?.name ?: "?",
                        issuer = leaf?.issuerX500Principal?.name ?: "?",
                        notBefore = leaf?.notBefore?.time ?: 0L,
                        notAfter = leaf?.notAfter?.time ?: 0L,
                        chainLength = certs.size,
                        hostnameOk = hostOk
                    )
                } finally {
                    try {
                        ss.close()
                    } catch (ignored: Exception) {
                    }
                }
            } catch (e: Exception) {
                steps.add(ProbeStep("TLS", false, now() - t, errText(e)))
                try {
                    tcp.close()
                } catch (ignored: Exception) {
                }
                return failed(trimmed, host, port, true, steps, addrText, "TLS", e)
            }
            val info = tls
            if (info != null && !info.hostnameOk) {
                steps.add(ProbeStep("TLS", false, now() - t, "Сертификат не соответствует имени узла $host (выдан для: ${info.subject})"))
                return ProbeResult(
                    trimmed, host, port, true, steps, addrText, info, null,
                    ProbeFailure("TLS", listOf("hostname-mismatch"), "Hostname не совпадает с сертификатом")
                )
            }
            steps.add(
                ProbeStep(
                    "TLS", true, now() - t,
                    "${info?.protocol}, ${info?.cipher}; цепочка: ${info?.chainLength} сертификат(ов)"
                )
            )
        } else {
            try {
                tcp.close()
            } catch (ignored: Exception) {
            }
        }

        // --- HTTP
        var http: HttpResult? = null
        if (doHttp) {
            t = now()
            val h = httpGet(trimmed, sampleBytes)
            http = h
            val detail = if (h.error != null) {
                h.error
            } else {
                "HTTP ${h.status}" + if (h.bytesRead > 0) ", получено ${h.bytesRead} Б" else ""
            }
            steps.add(ProbeStep("HTTP", h.error == null && h.status in 200..299, now() - t, detail))
        }

        return ProbeResult(trimmed, host, port, https, steps, addrText, tls, http, null)
    }

    private fun emptyHttp(status: Int, chain: List<String>, tooMany: Boolean, error: String?) = HttpResult(
        status, chain, null, -1L, null, false, 0L, null, null, null, 0L, 0L, 0L, tooMany, error
    )

    private fun httpGet(start: String, sample: Long): HttpResult {
        val chain = ArrayList<String>()
        var current = start
        var hops = 0
        while (true) {
            var conn: HttpURLConnection? = null
            try {
                val u = URL(current)
                val c = u.openConnection() as HttpURLConnection
                conn = c
                c.instanceFollowRedirects = false
                c.connectTimeout = 10_000
                c.readTimeout = 15_000
                c.setRequestProperty("User-Agent", UA)
                c.setRequestProperty("Accept-Encoding", "identity")
                if (sample > 0) c.setRequestProperty("Range", "bytes=0-${sample - 1}")

                val code = c.responseCode
                chain.add("$code ${Redactor.url(current)}")

                if (code == 301 || code == 302 || code == 303 || code == 307 || code == 308) {
                    val loc = c.getHeaderField("Location")
                    if (loc.isNullOrBlank()) return emptyHttp(code, chain, false, "Редирект без заголовка Location")
                    hops++
                    if (hops > 10) return emptyHttp(code, chain, true, "Более 10 перенаправлений подряд")
                    current = URL(u, loc).toString()
                    continue
                }

                val contentRange = c.getHeaderField("Content-Range")
                val contentLength = c.getHeaderField("Content-Length")?.trim()?.toLongOrNull()
                val total = when {
                    code == 206 -> contentRange?.substringAfterLast('/')?.trim()?.toLongOrNull() ?: -1L
                    code == 200 -> contentLength ?: -1L
                    else -> -1L
                }

                var bytes = 0L
                var maxStall = 0L
                var readError: String? = null
                val readStart = now()
                val stream = if (code in 200..299) c.inputStream else c.errorStream
                if (stream != null && code != 204 && code != 205) {
                    try {
                        val buf = ByteArray(32 * 1024)
                        val limit = if (sample > 0) sample else 4096L
                        var last = now()
                        while (bytes < limit) {
                            val want = minOf(buf.size.toLong(), limit - bytes).toInt()
                            val n = stream.read(buf, 0, want)
                            val tick = now()
                            if (tick - last > maxStall) maxStall = tick - last
                            last = tick
                            if (n < 0) break
                            bytes += n
                        }
                    } catch (e: Exception) {
                        readError = "Обрыв при чтении после $bytes Б: ${errText(e)}"
                    } finally {
                        try {
                            stream.close()
                        } catch (ignored: Exception) {
                        }
                    }
                }

                return HttpResult(
                    status = code,
                    chain = chain,
                    contentType = c.getHeaderField("Content-Type"),
                    totalSize = total,
                    acceptRanges = c.getHeaderField("Accept-Ranges"),
                    rangeHonored = code == 206,
                    serverDate = c.getHeaderFieldDate("Date", 0L),
                    retryAfter = c.getHeaderField("Retry-After"),
                    server = c.getHeaderField("Server"),
                    disposition = c.getHeaderField("Content-Disposition"),
                    bytesRead = bytes,
                    readMs = now() - readStart,
                    maxStallMs = maxStall,
                    tooManyRedirects = false,
                    error = readError
                )
            } catch (e: Exception) {
                return emptyHttp(-1, chain, false, errText(e))
            } finally {
                try {
                    conn?.disconnect()
                } catch (ignored: Exception) {
                }
            }
        }
    }
}
