package com.sesame.app.data.profile

import com.sesame.app.data.HoconSupport
import com.sesame.app.data.asValueMap

/** Context the unified extractor verifier needs for one document. */
data class VerifyOptions(
    /** Extractor SoC family (`qcom`, `mtk`, `google`, `xring`, `unknown`);
     *  null skips the platform physical-pair rule. */
    val socFamily: String? = null,
    /** Running-device identities accepted by the profile's `devices` map. */
    val devices: List<String> = emptyList(),
    /** False only for the generation flow's probe frame. */
    val requireStride: Boolean = true,
)

/** The extractor's `--verify-profile` answer. */
data class VerifyResult(
    val errors: List<ConfigError>,
    val pipelineOrder: List<String>,
    val requiresW1: Boolean,
    val timerSupported: Boolean,
)

/**
 * The app's profile verification, delegated to the one verifier:
 * `ghostlock-extract --verify-profile` (shipped on the device as
 * `libextract.so`, and built on the host as `build/extract/release/ghostlock-extract`).
 *
 * The Rust validator owns the v4 document rules; this object only serializes
 * the resolved document (the same canonical JSON [ProfileDocument] renders),
 * runs the command and maps its JSON report back to [ConfigError]s. There is
 * no Kotlin copy of the rules.
 */
object ProfileVerification {
    const val BinaryProperty = "ghostlock.extract.bin"
    const val BinaryEnv = "GHOSTLOCK_EXTRACT_BIN"
    private val SocFamilies = setOf("qcom", "mtk", "google", "xring", "exynos", "unknown")

    @Volatile
    private var configuredBinary: String? = null

    fun configure(path: String) {
        configuredBinary = path
    }

    fun binaryPath(): String =
        System.getProperty(BinaryProperty)?.takeIf { it.isNotBlank() }
            ?: System.getenv(BinaryEnv)?.takeIf { it.isNotBlank() }
            ?: configuredBinary?.takeIf { it.isNotBlank() }
            ?: error(
                "profile verification needs the extractor binary; set -D$BinaryProperty, " +
                    "$BinaryEnv or call ProfileVerification.configure()",
            )

    fun verify(
        document: Map<String, Any?>,
        options: VerifyOptions = VerifyOptions(),
    ): VerifyResult {
        val command = mutableListOf(binaryPath(), "--verify-profile", "-", "--format", "json")
        options.socFamily?.takeIf { it in SocFamilies }?.let {
            command += "--soc-family"
            command += it
        }
        val devices = options.devices.map { it.trim() }.filter { it.isNotEmpty() }
        if (devices.isNotEmpty()) {
            command += "--device"
            command += devices.first()
            for (device in devices.drop(1)) {
                command += "--device-alias"
                command += device
            }
        }
        if (!options.requireStride) command += "--allow-null-stride"
        val process = ProcessBuilder(command).start()
        process.outputStream.use { stream ->
            stream.write(ProfileDocument.renderJson(document).toByteArray(Charsets.UTF_8))
        }
        val stdout = process.inputStream.bufferedReader(Charsets.UTF_8).use { it.readText() }
        val stderr = process.errorStream.bufferedReader(Charsets.UTF_8).use { it.readText() }
        val exit = process.waitFor()
        if (exit != 0 && exit != 1) {
            error("extractor --verify-profile failed (exit $exit): ${stderr.trim()}")
        }
        val report = HoconSupport.parseValue(stdout).asValueMap()
            ?: error("extractor --verify-profile returned no JSON report: ${stderr.trim()}")
        val errors = (report["errors"] as? List<*>).orEmpty().mapNotNull { raw ->
            val entry = raw.asValueMap() ?: return@mapNotNull null
            val path = entry["path"] as? String ?: return@mapNotNull null
            val message = entry["message"] as? String ?: ""
            ConfigError(path, message)
        }
        val pipelineOrder = (report["pipeline_order"] as? List<*>).orEmpty()
            .mapNotNull { it as? String }
        return VerifyResult(
            errors = errors,
            pipelineOrder = pipelineOrder,
            requiresW1 = report["requires_w1"] as? Boolean ?: false,
            timerSupported = report["timer_supported"] as? Boolean ?: false,
        )
    }
}
