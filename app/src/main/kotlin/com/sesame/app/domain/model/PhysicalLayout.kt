package com.sesame.app.domain.model

import java.util.Locale

private fun socTokens(socName: String): List<String> =
    socName.lowercase(Locale.ROOT)
        .split(Regex("[^a-z0-9]+"))
        .filter { it.isNotEmpty() }

private fun String.startsWithAny(vararg prefixes: String): Boolean =
    prefixes.any { startsWith(it) }

/** True when the runtime SoC string names a MediaTek part. */
internal fun isMediaTekSoc(socName: String): Boolean {
    val soc = socName.lowercase(Locale.ROOT)
    return soc.contains("mediatek") || soc.contains("mtk") ||
        /* ro.soc.model / ro.board.platform are `MTxxxx` on MediaTek; mirror the
         * native detector's prefix rule. */
        soc.startsWith("mt") ||
        soc.contains("dimensity") || soc.contains("helio") ||
        socTokens(socName).any { it.startsWithAny("mt") }
}

/**
 * True when the runtime SoC string names a Qualcomm part. Mirrors the native
 * classifier: explicit vendor tokens, or a model/platform token with the
 * Qualcomm `SM`/`SDM`/`MSM`/`QCS` prefix. An unrecognised SoC is not Qualcomm.
 */
internal fun isQualcommSoc(socName: String): Boolean =
    socTokens(socName).any {
        it.startsWithAny("qualcomm", "qcom", "qti", "snapdragon", "sm", "sdm", "msm", "qcs")
    }

/** True when the runtime SoC string names a Google Tensor part. */
internal fun isGoogleSoc(socName: String): Boolean =
    socTokens(socName).any { it.startsWithAny("google", "tensor", "gs", "zuma") }

/** True when the runtime SoC string names an Xring part. */
internal fun isXringSoc(socName: String): Boolean =
    socTokens(socName).any { it.startsWithAny("xring", "o1") }

/**
 * True when the runtime SoC string names a Samsung Exynos part. The `s5e*`
 * token is Samsung's internal SoC id (s5e8845 = Exynos 1480, s5e8825 =
 * Exynos 1380); `exynos*` is also accepted because properties normally spell
 * the retail family. A bare `Samsung` token is not enough: Samsung MediaTek
 * devices (Galaxy A16) must stay MediaTek.
 */
internal fun isExynosSoc(socName: String): Boolean =
    socTokens(socName).any { it.startsWithAny("exynos", "s5e") }

/**
 * The device's SoC family in the extractor's vocabulary (`qcom`, `mtk`,
 * `google`, `xring`, `exynos`, `unknown`). Mirrors the native classifier's
 * precedence; `exynos` is an extraction-side classification only (the
 * native keeps `Unknown`, which already requires an explicit physical pair).
 */
internal fun socFamilyOf(socName: String, boardPlatform: String = ""): String {
    val combined = listOf(socName, boardPlatform)
        .filter { it.isNotBlank() }
        .joinToString(" ")
    return when {
        isGoogleSoc(combined) -> "google"
        isMediaTekSoc(combined) -> "mtk"
        isXringSoc(combined) -> "xring"
        isQualcommSoc(combined) -> "qcom"
        isExynosSoc(combined) -> "exynos"
        else -> "unknown"
    }
}
