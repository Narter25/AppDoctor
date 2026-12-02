package dev.appdoctor.engine

/** Расшифровка типа исключения/ошибки. Описывает, что означает ошибка, а не гадает о причине. */
data class Known(
    val key: String,
    val title: String,
    val meaning: String,
    val action: String
)

object Knowledge {

    private class Rule(val rx: Regex, val known: Known)

    private fun r(pattern: String, key: String, title: String, meaning: String, action: String) =
        Rule(Regex(pattern), Known(key, title, meaning, action))

    // Порядок важен: от узких правил к общим.
    private val rules = listOf(
        r(
            "UnsatisfiedLinkError|dlopen failed",
            "native", "Не удалось загрузить нативную библиотеку",
            "Загрузчик системы не смог открыть или связать .so-файл. Точная причина указана в строке dlopen failed (нет файла, другая архитектура, не найден символ, выравнивание под 16 КБ страницы и т. п.).",
            "Сверьте ABI приложения и устройства и размер страницы памяти (ниже в фактах). Обновите или переустановите приложение полным набором APK."
        ),
        r(
            "ClassNotFoundException|NoClassDefFoundError|Didn't find class",
            "class", "Класс не найден в загруженном коде",
            "Приложение запросило класс, которого нет в его DEX-файлах: неполная установка (нет split-части), повреждённый APK или несовместимо изменённый пакет.",
            "Переустановите приложение из надёжного источника; для наборов APK ставьте все части."
        ),
        r(
            "VerifyError|IncompatibleClassChangeError|AbstractMethodError|NoSuchMethodError|NoSuchFieldError|IllegalAccessError|LinkageError",
            "link", "Ошибка связывания кода",
            "Код ссылается на метод или поле, которых нет в этой версии библиотек или платформы Android.",
            "Обновите приложение до версии, поддерживающей вашу версию Android."
        ),
        r(
            "StackOverflowError",
            "stack", "Переполнение стека вызовов",
            "Рекурсия или цепочка вызовов превысила размер стека потока.",
            "Это ошибка кода приложения; поможет только обновление."
        ),
        r(
            "OutOfMemoryError",
            "oom", "Исчерпана память процесса (OutOfMemoryError)",
            "Приложение запросило больше памяти, чем ему разрешено лимитом кучи.",
            "Закройте тяжёлые фоновые приложения. Если повторяется — это ограничение или ошибка самого приложения."
        ),
        r(
            "No space left on device|ENOSPC|SQLiteFullException|database or disk is full|SQLiteDiskIOException",
            "storage", "Нет места на накопителе",
            "Запись на накопитель завершилась ошибкой нехватки места (ENOSPC / «disk is full»).",
            "Освободите место на устройстве."
        ),
        r(
            "database disk image is malformed|SQLiteDatabaseCorruptException|file is not a database|file is encrypted or is not a database",
            "db", "Повреждена база данных приложения",
            "SQLite сообщает, что файл базы данных повреждён или не является базой.",
            "Очистка данных приложения восстановит работу, но удалит локальные данные."
        ),
        r(
            "MissingWebViewPackageException|Failed to load WebView provider|No WebView installed|WebViewFactory",
            "webview", "WebView недоступен",
            "Приложение использует WebView, но системный провайдер WebView не загружен или отсутствует.",
            "Проверьте, что Android System WebView / Chrome установлены, включены и обновлены."
        ),
        r(
            "ForegroundServiceStartNotAllowedException|MissingForegroundServiceTypeException|InvalidForegroundServiceTypeException|ForegroundServiceDidNotStartInTimeException|foregroundServiceType",
            "fgs", "Нарушено ограничение foreground-сервисов",
            "Приложение запустило foreground-сервис способом, который запрещает эта версия Android (из фона, без типа сервиса или без уведомления в срок).",
            "Это несовместимость приложения с правилами новой версии Android; нужен его апдейт."
        ),
        r(
            "BackgroundServiceStartNotAllowedException|Not allowed to start service|app is in background uid",
            "bgsvc", "Запрещён запуск сервиса из фона",
            "С Android 8 приложение в фоне не может запускать обычные сервисы.",
            "Это ограничение платформы; нужен апдейт приложения. Исключение из оптимизации батареи может смягчить проблему."
        ),
        r(
            "SSLHandshakeException|CertPathValidatorException|CertificateExpiredException|CertificateNotYetValidException|Trust anchor for certification path",
            "tls", "Не пройдена проверка TLS-сертификата",
            "Приложение не смогло установить защищённое соединение: цепочка сертификатов или срок их действия не прошли проверку.",
            "Проверьте дату и время, VPN/прокси и вкладку «Сеть» для проверки конкретного узла."
        ),
        r(
            "NetworkOnMainThreadException",
            "netmain", "Сетевой запрос в главном потоке",
            "Приложение обратилось к сети из потока интерфейса; Android запрещает это.",
            "Ошибка кода приложения; поможет только обновление."
        ),
        r(
            "UnknownHostException|ConnectException|SocketTimeoutException|SocketException|SSLException",
            "netex", "Сетевая ошибка не обработана приложением",
            "Сетевое исключение дошло до верхнего уровня и завершило процесс.",
            "Проверьте доступность сервера приложения на вкладке «Сеть»."
        ),
        r(
            "SecurityException",
            "security", "Отказ в доступе (SecurityException)",
            "Приложение вызвало операцию, на которую у него нет разрешения. Сообщение исключения обычно называет недостающее разрешение.",
            "Проверьте выданные разрешения приложения (настройки приложения)."
        ),
        r(
            "ActivityNotFoundException",
            "noactivity", "Нет компонента для обработки запроса (Intent)",
            "Приложение пыталось открыть экран или приложение, которого нет на устройстве или оно отключено.",
            "Проверьте, что нужное приложение (браузер, магазин, почта и т. п.) установлено и включено."
        ),
        r(
            "NameNotFoundException",
            "nopkg", "Не найден требуемый пакет",
            "Приложение обратилось к другому пакету (например, сервисам Google Play), которого нет или он скрыт.",
            "Проверьте наличие и состояние нужного пакета в разделе «Система»."
        ),
        r(
            "Resources\\\$NotFoundException|Binary XML file line",
            "res", "Ресурс не найден или повреждён",
            "Система не нашла ресурс или не смогла разобрать XML разметки (повреждённый APK или несовместимый split).",
            "Переустановите приложение."
        ),
        r(
            "TransactionTooLargeException",
            "binder", "Слишком большая Binder-транзакция",
            "Приложение передало между процессами больше данных, чем позволяет лимит (около 1 МБ на процесс).",
            "Ошибка кода приложения."
        ),
        r(
            "DeadObjectException|DeadSystemException",
            "dead", "Процесс-собеседник завершился",
            "Операция была адресована процессу, который уже завершился.",
            "Проверьте историю завершений процессов (в этом отчёте)."
        ),
        r(
            "Unable to instantiate (application|activity|service|receiver|provider)",
            "instantiate", "Система не смогла создать компонент приложения",
            "Загрузчик не смог создать класс компонента; причина указана в блоке Caused by.",
            "См. строку Caused by."
        ),
        r(
            "ExceptionInInitializerError",
            "clinit", "Ошибка статической инициализации класса",
            "Статический блок класса завершился исключением; настоящая причина — в Caused by.",
            "См. строку Caused by."
        ),
        r(
            "EACCES|Permission denied",
            "eacces", "Нет доступа к файлу",
            "Операция с файлом отклонена правами доступа файловой системы или scoped storage.",
            "Проверьте разрешения хранилища приложения."
        ),
        r(
            "BadTokenException|Unable to add window",
            "window", "Не удалось добавить окно",
            "Система отказала приложению в создании окна: активность уже закрыта или нет права на оверлей.",
            "Ошибка жизненного цикла приложения или не выдано разрешение «поверх других окон»."
        ),
        r(
            "NullPointerException|IllegalStateException|IllegalArgumentException|IndexOutOfBounds|ClassCastException|NumberFormatException|ConcurrentModificationException|UnsupportedOperationException|ArithmeticException|NegativeArraySizeException",
            "logic", "Исключение в коде приложения",
            "Это исключение возникает внутри программной логики приложения. По самому типу исключения внешнюю причину установить нельзя.",
            "Обновите приложение; если сбой воспроизводится, приложите этот отчёт к обращению к разработчику."
        )
    )

    /** Сначала ищет по корневой причине, затем по всему тексту трассировки. */
    fun classify(root: String, headline: String, fullText: String): Known? {
        val primary = "$root\n$headline"
        for (rule in rules) if (rule.rx.containsMatchIn(primary)) return rule.known
        val secondary = fullText.take(8000)
        for (rule in rules) if (rule.rx.containsMatchIn(secondary)) return rule.known
        return null
    }

    fun signalName(n: Int): String = when (n) {
        4 -> "SIGILL (недопустимая инструкция)"
        5 -> "SIGTRAP"
        6 -> "SIGABRT (процесс вызвал abort)"
        7 -> "SIGBUS (ошибка доступа к памяти/файлу)"
        8 -> "SIGFPE (арифметическая ошибка)"
        9 -> "SIGKILL (принудительное уничтожение)"
        11 -> "SIGSEGV (недопустимый адрес памяти)"
        15 -> "SIGTERM"
        31 -> "SIGSYS (запрещённый системный вызов)"
        else -> "сигнал $n"
    }

    fun importanceName(i: Int): String = when {
        i <= 100 -> "передний план ($i)"
        i <= 125 -> "foreground-сервис ($i)"
        i <= 150 -> "экран выключен ($i)"
        i <= 200 -> "видимое ($i)"
        i <= 230 -> "заметное пользователю ($i)"
        i <= 300 -> "сервис ($i)"
        i <= 400 -> "кэшированное, фон ($i)"
        else -> "не запущено/прочее ($i)"
    }
}
