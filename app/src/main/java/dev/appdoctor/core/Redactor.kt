package dev.appdoctor.core

/**
 * Маскирование личных данных в отчётах, которыми пользователь делится.
 * Не изменяет хэши, версии и имена пакетов.
 */
object Redactor {
    private val email = Regex("[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}")
    private val privateIp = Regex("\\b(?:10\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}|192\\.168\\.\\d{1,3}\\.\\d{1,3}|172\\.(?:1[6-9]|2\\d|3[01])\\.\\d{1,3}\\.\\d{1,3})\\b")
    private val urlQuery = Regex("(https?://[^\\s?\"'<>]+)\\?[^\\s\"'<>]*")
    private val longToken = Regex("\\b[A-Za-z0-9_-]{40,}\\b")

    fun general(s: String): String {
        var r = email.replace(s, "[email]")
        r = privateIp.replace(r, "[локальный IP]")
        r = urlQuery.replace(r) { it.groupValues[1] + "?[параметры скрыты]" }
        return r
    }

    /** Для фрагментов системных журналов: дополнительно скрывает длинные токены. */
    fun logs(s: String): String = longToken.replace(general(s), "[токен]")

    fun url(s: String): String {
        val i = s.indexOf('?')
        return if (i >= 0) s.substring(0, i) + "?[параметры скрыты]" else s
    }
}
