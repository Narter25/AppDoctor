package dev.appdoctor.install

import android.content.pm.PackageInstaller

/** Расшифровка кодов, которые возвращает система при установке пакета. */
object InstallCodes {

    fun statusName(status: Int): String = when (status) {
        PackageInstaller.STATUS_PENDING_USER_ACTION -> "STATUS_PENDING_USER_ACTION"
        PackageInstaller.STATUS_SUCCESS -> "STATUS_SUCCESS"
        PackageInstaller.STATUS_FAILURE -> "STATUS_FAILURE"
        PackageInstaller.STATUS_FAILURE_BLOCKED -> "STATUS_FAILURE_BLOCKED"
        PackageInstaller.STATUS_FAILURE_ABORTED -> "STATUS_FAILURE_ABORTED"
        PackageInstaller.STATUS_FAILURE_INVALID -> "STATUS_FAILURE_INVALID"
        PackageInstaller.STATUS_FAILURE_CONFLICT -> "STATUS_FAILURE_CONFLICT"
        PackageInstaller.STATUS_FAILURE_STORAGE -> "STATUS_FAILURE_STORAGE"
        PackageInstaller.STATUS_FAILURE_INCOMPATIBLE -> "STATUS_FAILURE_INCOMPATIBLE"
        8 -> "STATUS_FAILURE_TIMEOUT"
        else -> "STATUS_$status"
    }

    fun statusMeaning(status: Int): String = when (status) {
        PackageInstaller.STATUS_PENDING_USER_ACTION -> "Системе нужно подтверждение пользователя в окне установщика."
        PackageInstaller.STATUS_SUCCESS -> "Установка завершена успешно."
        PackageInstaller.STATUS_FAILURE_BLOCKED -> "Установка заблокирована: политика устройства, верификатор пакетов (например Play Protect) или ограничение пользователя."
        PackageInstaller.STATUS_FAILURE_ABORTED -> "Установка отменена (пользователем в окне установщика или системой)."
        PackageInstaller.STATUS_FAILURE_INVALID -> "Пакет признан недействительным: повреждён, неполон или не проходит проверки."
        PackageInstaller.STATUS_FAILURE_CONFLICT -> "Конфликт с уже установленным пакетом: подпись, версия, разрешения или провайдеры."
        PackageInstaller.STATUS_FAILURE_STORAGE -> "Не хватило места в хранилище."
        PackageInstaller.STATUS_FAILURE_INCOMPATIBLE -> "Пакет несовместим с устройством: версия Android, ABI или требуемые функции."
        8 -> "Истекло время ожидания установки."
        else -> "Общий отказ установки; подробности — в сообщении системы."
    }

    private val EXPLANATIONS = mapOf(
        "INSTALL_FAILED_ALREADY_EXISTS" to "Пакет с таким именем уже установлен, и замена этим способом не разрешена.",
        "INSTALL_FAILED_INVALID_APK" to "Система признала APK недействительным: он повреждён, неполон или нарушена его структура.",
        "INSTALL_FAILED_INSUFFICIENT_STORAGE" to "Недостаточно места в хранилище для установки.",
        "INSTALL_FAILED_DUPLICATE_PACKAGE" to "Пакет с этим именем уже существует или устанавливается.",
        "INSTALL_FAILED_UPDATE_INCOMPATIBLE" to "Подпись нового APK не совпадает с подписью установленного приложения (или конфликтуют данные). Обновить поверх нельзя: установленную версию нужно сначала удалить.",
        "INSTALL_FAILED_SHARED_USER_INCOMPATIBLE" to "Конфликт sharedUserId с установленными пакетами.",
        "INSTALL_FAILED_MISSING_SHARED_LIBRARY" to "На устройстве нет общей библиотеки, которую требует приложение (<uses-library>).",
        "INSTALL_FAILED_REPLACE_COULDNT_DELETE" to "Не удалось удалить прежнюю версию при замене.",
        "INSTALL_FAILED_DEXOPT" to "Ошибка оптимизации DEX при установке (повреждённый код или нехватка места).",
        "INSTALL_FAILED_OLDER_SDK" to "Приложению нужна более новая версия Android: его minSdk выше версии системы устройства.",
        "INSTALL_FAILED_CONFLICTING_PROVIDER" to "Authority ContentProvider уже занято другим приложением.",
        "INSTALL_FAILED_NEWER_SDK" to "Приложение ограничено старыми версиями Android (maxSdk) и не ставится на эту.",
        "INSTALL_FAILED_TEST_ONLY" to "APK собран с флагом testOnly; обычная установка запрещена.",
        "INSTALL_FAILED_CPU_ABI_INCOMPATIBLE" to "Нативные библиотеки приложения не содержат архитектуру (ABI), которую поддерживает устройство.",
        "INSTALL_FAILED_NO_MATCHING_ABIS" to "Нативные библиотеки приложения не содержат архитектуру (ABI), которую поддерживает устройство.",
        "INSTALL_FAILED_MISSING_FEATURE" to "Приложению требуется функция, которой нет на устройстве (<uses-feature required=true>).",
        "INSTALL_FAILED_VERIFICATION_FAILURE" to "Верификатор пакетов (например Play Protect) отклонил установку.",
        "INSTALL_FAILED_VERIFICATION_TIMEOUT" to "Верификатор пакетов не ответил вовремя.",
        "INSTALL_FAILED_VERSION_DOWNGRADE" to "Версия устанавливаемого APK ниже установленной; понижение версии запрещено.",
        "INSTALL_FAILED_PERMISSION_MODEL_DOWNGRADE" to "Нельзя вернуться со схемы runtime-разрешений на устаревшую.",
        "INSTALL_FAILED_DUPLICATE_PERMISSION" to "APK объявляет разрешение, которое уже объявлено другим приложением.",
        "INSTALL_FAILED_USER_RESTRICTED" to "Установка запрещена ограничением пользователя или политикой устройства.",
        "INSTALL_FAILED_DEPRECATED_SDK_VERSION" to "targetSdk приложения ниже минимально допустимого для этой версии Android.",
        "INSTALL_FAILED_ABORTED" to "Установка прервана.",
        "INSTALL_FAILED_MISSING_SPLIT" to "Не хватает частей (split APK): нужен полный набор.",
        "INSTALL_FAILED_BAD_DEX_METADATA" to "Некорректные метаданные DEX в пакете.",
        "INSTALL_FAILED_INTERNAL_ERROR" to "Внутренняя ошибка PackageManager.",
        "INSTALL_PARSE_FAILED_NOT_APK" to "Файл не является APK.",
        "INSTALL_PARSE_FAILED_BAD_MANIFEST" to "Манифест приложения повреждён или некорректен.",
        "INSTALL_PARSE_FAILED_MANIFEST_MALFORMED" to "Манифест приложения нечитаем.",
        "INSTALL_PARSE_FAILED_NO_CERTIFICATES" to "У APK нет действительной подписи: он не подписан или подпись нарушена.",
        "INSTALL_PARSE_FAILED_INCONSISTENT_CERTIFICATES" to "Файлы внутри APK подписаны разными ключами.",
        "INSTALL_PARSE_FAILED_UNEXPECTED_EXCEPTION" to "Непредвиденная ошибка при разборе пакета."
    )

    private val SYMBOLIC = Regex("INSTALL_[A-Z_]+")

    fun findSymbolic(message: String?): String? = message?.let { SYMBOLIC.find(it)?.value }

    fun explain(symbolic: String?): String? = symbolic?.let { EXPLANATIONS[it] }
}
