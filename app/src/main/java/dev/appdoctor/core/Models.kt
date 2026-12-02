package dev.appdoctor.core

/** Насколько вывод важен для пользователя. */
enum class Severity(val label: String) {
    CRITICAL("Критично"),
    WARNING("Внимание"),
    INFO("Информация"),
    OK("Норма")
}

/**
 * Насколько вывод подкреплён данными.
 * Приложение никогда не выдаёт «причину» без указания уровня доказательности.
 */
enum class Confidence(val label: String) {
    /** Прямые данные системы: код ошибки, трассировка, состояние пакета, сравнение измеренных величин. */
    CONFIRMED("Подтверждено данными"),

    /** Измеренный факт, который сам по себе не доказывает причину проблемы. */
    OBSERVED("Наблюдение, не доказательство"),

    /** Источник данных недоступен: причину установить нельзя. */
    NO_DATA("Недостаточно данных")
}

data class Finding(
    val severity: Severity,
    val confidence: Confidence,
    val title: String,
    val facts: List<String> = emptyList(),
    val meaning: String = "",
    val action: String = "",
    val source: String = "",
    val tags: Set<String> = emptySet()
)

data class RawSection(val title: String, val lines: List<String>)

data class Diagnosis(
    val title: String,
    val createdAt: Long,
    val findings: List<Finding>,
    val raw: List<RawSection>
) {
    val sorted: List<Finding> get() = findings.sortedBy { it.severity.ordinal }
    fun count(s: Severity): Int = findings.count { it.severity == s }
}
