package com.sesame.app.data

import android.annotation.SuppressLint
import android.content.Context
import android.net.IpSecAlgorithm
import android.net.IpSecManager
import android.net.IpSecTransform
import android.os.Build
import android.os.PowerManager
import android.os.SystemClock
import android.provider.OpenableColumns
import android.system.Os
import android.util.Log
import androidx.core.content.edit
import androidx.core.net.toUri
import com.sesame.app.BuildConfig
import com.sesame.app.BuildInfo
import com.sesame.app.domain.model.AppListPermissionState
import com.sesame.app.domain.model.CrashEvidenceInfo
import com.sesame.app.domain.model.DebugSettings
import com.sesame.app.domain.model.HandoffKind
import com.sesame.app.domain.model.HandoffResolution
import com.sesame.app.domain.model.HandoffTarget
import com.sesame.app.domain.model.ImportedEvidence
import com.sesame.app.domain.model.KernelSnapshot
import com.sesame.app.domain.model.physRequiredFromLines
import com.sesame.app.domain.model.physSourceFromLines
import com.sesame.app.domain.model.requiredImagesFromLines
import com.sesame.app.domain.model.requiresBootImageFromLines
import com.sesame.app.domain.model.socFamilyOf
import com.sesame.app.domain.model.MeasuredFactInfo
import com.sesame.app.domain.model.MeasuredKernelInfo
import com.sesame.app.domain.model.MeasurementMergeRow
import com.sesame.app.data.profile.OverlayFact
import com.sesame.app.data.profile.OverlayRecord
import com.sesame.app.data.profile.ProfileResolver
import com.sesame.app.data.profile.PerDevicePhys
import com.sesame.app.data.profile.Timer98260
import com.sesame.app.domain.model.ParseResult
import com.sesame.app.domain.model.PreflightFailure
import com.sesame.app.domain.model.slideLeakPreflightFailure
import com.sesame.app.domain.model.PreflightResult
import com.sesame.app.domain.model.ProfileConfig
import com.sesame.app.domain.model.ProfileImportResult
import com.sesame.app.domain.model.ProfileDiffRow
import com.sesame.app.domain.model.RunLogEntry
import com.sesame.app.domain.model.RootManager
import com.sesame.app.domain.model.RootManagerCandidate
import com.sesame.app.domain.model.RunLogState
import com.sesame.app.domain.model.ShizukuStatus
import com.sesame.app.domain.model.ExtractAnswer
import com.sesame.app.domain.model.ExtractFrame
import com.sesame.app.domain.model.ExtractQuestion
import com.sesame.app.domain.model.GenerationResult
import com.sesame.app.domain.model.VrKoMode
import com.sesame.app.domain.repository.CarrierSelectionHandler
import com.sesame.app.domain.repository.GhostlockRepository
import com.sesame.app.domain.repository.ProfileConfigController
import com.sesame.app.shizuku.RunVerdict
import com.sesame.app.shizuku.ShizukuExploitRunner
import com.sesame.app.shizuku.TimerVerdict
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runInterruptible
import kotlinx.coroutines.withContext
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.io.RandomAccessFile
import java.net.DatagramSocket
import java.net.InetAddress
import java.security.SecureRandom
import java.nio.charset.StandardCharsets
import java.util.Locale
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

/** Android implementation of the domain repository. All platform I/O lives here. */
class AndroidGhostlockRepository(context: Context) : GhostlockRepository {
    private companion object {
        const val FeasibleReportFileName = "offsets_feasible.json"
        const val OptionsReportFileName = "offsets_options.json"
        const val EditSessionPreferences = "ghostlock_edit_session"
        const val ExtractBinaryName = "libextract.so"
        const val NativeBinaryName = "libghostlock.so"

        /* Measured database and the root phase's /proc/slabinfo capture. */
        const val MeasuredDbFileName = "measured_profiles.conf"
        const val SlabinfoCaptureFileName = ".ghostlock_slabinfo"

        /* The interactive session's output document, read once and deleted. */
        const val GeneratedProfileFileName = "generated_profile.conf"
        /* The export flow's Shizuku permission dialog: long enough for a human,
         * short enough that a denied/ignored dialog still falls through. */
        const val CRASH_SHIZUKU_TIMEOUT_MS = 20_000L
        /** Tri-state vr.ko choices, stored as auto/on/off. */
        const val PrefVrKoTagClear = "vr_ko_tag_clear"
        const val PrefVrKoSelinuxBlock = "vrko_selinux_block"

        const val PrefDebugKernelLogEnabled = "debug_kernel_log_enabled"
        /** Root-manager choice (package name); absent means Auto. */
        const val PrefManagerPackage = "manager_package"

        /** The boot a timer attempt last ran on; a same-boot retry is refused. */
        const val PrefTimerAttemptBoot = "timer_attempt_boot_id"

        /* U01-S14: per-run KernelSU log name; the resolved path travels to
         * the native process via GHOSTLOCK_KSU_LOG. */
        fun ksuLogName(runStamp: Long) = "ghostlock-ksu-$runStamp.log"

        /* Every run's stdout/stderr is redirected here (export or not), so the
         * previous run can be inspected on the next start-up. */
        const val NativeLogFileName = ".ghostlock_native.log"

        /* Attack step status persisted by the app. The native process reports
         * each step on stdout and waits for an ACK on stdin; the app owns the
         * file so a kernel panic still leaves the last in_progress step for the
         * next launch to read. HOCON/JSON. */
        const val RunStateFileName = ".ghostlock_run_state.json"
        const val StatusMarker = "\u001eGLK_STATUS"
        const val StatusAck = "\u001eGLK_STATUS_ACK\n"
        const val StatusDisabled = "\u001eGLK_STATUS_DISABLED"

        /* Native `config::anchor_state_file`: home_dir + "/.ghostlock_anchor".
         * The direct path's home is filesDir; the Shizuku service's is
         * /data/local/tmp/ghostlock-app, outside the app sandbox. */
        const val AnchorStateFileName = ".ghostlock_anchor"

        const val LogTag = "GhostlockRepository"
    }

    private val appContext = context.applicationContext
    private val filesDir: File = appContext.filesDir
    private val preferences get() =
        appContext.getSharedPreferences("ghostlock_prefs", Context.MODE_PRIVATE)
    /** Ground-truth facts; written only from a completed run's root phase. */
    private val measuredProfiles = MeasuredProfileStore(File(filesDir, MeasuredDbFileName))
    private val externalProfileStore = AndroidExternalProfileStore(appContext)
    private val profileController = AndroidProfileConfigController(
        appContext,
        externalProfileStore,
        preferences,
    )
    private var safeModeEnabled = false
    private var vrKoTagClear = VrKoMode.AUTO
    private var vrKoSelinuxBlock = VrKoMode.AUTO
    private var shizukuEnabled = false
    private val shizukuRunner = ShizukuExploitRunner(appContext)

    init {
        restoreShizukuPreference()
        restoreVrKoTagClear()
        restoreVrKoSelinuxBlock()
    }

    override suspend fun snapshot(): KernelSnapshot {
        val release = System.getProperty("os.version", "unknown").orEmpty()
        /* Shizuku is opt-in only: the toggle is the user's, never seeded from a
         * profile or inferred from a kernel property. */
        val shizukuActive = shizukuEnabled
        val socName = resolveSocName()
        return KernelSnapshot(
            deviceName = resolveDeviceName(),
            kernelRelease = release,
            socName = socName,
            safeModeEnabled = safeModeEnabled,
            vrKoTagClear = vrKoTagClear,
            vrKoSelinuxBlock = vrKoSelinuxBlock,
            shizukuEnabled = shizukuActive,
            shizukuStatus = if (shizukuActive) shizukuRunner.status()
            else com.sesame.app.domain.model.ShizukuStatus.NOT_REQUIRED,
        )
    }

    override fun setSafeModeEnabled(enabled: Boolean) {
        safeModeEnabled = enabled
    }

    override fun setVrKoTagClear(mode: VrKoMode) {
        vrKoTagClear = mode
        preferences.edit { putString(PrefVrKoTagClear, mode.wire) }
    }

    override fun setVrKoSelinuxBlock(mode: VrKoMode) {
        vrKoSelinuxBlock = mode
        preferences.edit { putString(PrefVrKoSelinuxBlock, mode.wire) }
    }

    override fun setShizukuEnabled(enabled: Boolean) {
        shizukuEnabled = enabled
        appContext.getSharedPreferences("ghostlock_prefs", Context.MODE_PRIVATE)
            .edit {
                putBoolean("shizuku_enabled", enabled)
            }
        if (enabled) shizukuRunner.requestPermission()
    }

    /**
     * The picker's rows: the same resolution the run enforces — both families,
     * each with its feasibility and evidence. No anchor check (the picker does
     * not start a run); the KMI rule is the run's own static one.
     */
    override suspend fun managerCandidates(): List<RootManagerCandidate> = withContext(Dispatchers.IO) {
        val ksu = runCatching { ManagerScanner.scan(appContext).candidates }
            .getOrDefault(emptyList())
        val magisk = runCatching { MagiskStage.detect(appContext) }.getOrDefault(emptyList())
        val release = System.getProperty("os.version", "").orEmpty()
        HandoffResolver.choices(
            HandoffResolver.resolve(
                release,
                ksu,
                ManagerScanner.currentKmi(release),
                magisk,
                selectedManagerPackage(),
            ),
        )
    }

    override fun appListPermission(): AppListPermissionState =
        ManagerScanner.appListPermission(appContext)

    override fun selectedManagerPackage(): String? =
        preferences.getString(PrefManagerPackage, null)?.takeIf { it.isNotBlank() }

    override fun setSelectedManagerPackage(packageName: String?) {
        preferences.edit {
            if (packageName.isNullOrBlank()) remove(PrefManagerPackage)
            else putString(PrefManagerPackage, packageName)
        }
    }

    override fun profileController(): ProfileConfigController = profileController

    override suspend fun measurements(): List<MeasuredKernelInfo> = withContext(Dispatchers.IO) {
        measuredProfiles.kernels().map { kernel ->
            MeasuredKernelInfo(
                release = kernel.release,
                updatedAt = kernel.updatedAt,
                facts = kernel.facts.map { fact ->
                    MeasuredFactInfo(
                        key = fact.key,
                        value = fact.value,
                        source = fact.source,
                        evidence = fact.evidence,
                        measuredAt = fact.measuredAt,
                    )
                },
            )
        }
    }

    /* debug-ui: preferences for the hidden debug screen. */
    override suspend fun debugSettings(): DebugSettings = DebugSettings(
        kernelLogEnabled = preferences.getBoolean(PrefDebugKernelLogEnabled, true),
    )

    override fun setDebugKernelLogEnabled(enabled: Boolean) {
        preferences.edit { putBoolean(PrefDebugKernelLogEnabled, enabled) }
    }

    override suspend fun listRunLogs(): List<RunLogEntry> = withContext(Dispatchers.IO) {
        RunLogStore.list(appContext)
    }

    override suspend fun readRunLog(stamp: String): String? = withContext(Dispatchers.IO) {
        RunLogStore.readLog(appContext, stamp)
    }

    override suspend fun exportRunLog(stamp: String, documentUri: String): Boolean =
        withContext(Dispatchers.IO) {
            RunLogStore.exportZip(appContext, stamp, documentUri.toUri())
        }

    override suspend fun clearRunLogs() = withContext(Dispatchers.IO) {
        RunLogStore.clear(appContext)
    }

    override suspend fun markInterruptedRunLogs(): Int = withContext(Dispatchers.IO) {
        RunLogStore.markInterrupted(appContext)
    }

    override fun reportBundleName(): String = RunLogStore.reportName()

    override suspend fun latestCrashEvidence(): CrashEvidenceInfo? = withContext(Dispatchers.IO) {
        CrashEvidenceStore.latestAutomatic(CrashEvidenceStore.root(appContext))?.toInfo()
    }

    private fun currentBootId(): String = runCatching {
        File("/proc/sys/kernel/random/boot_id").readText().trim()
    }.getOrDefault("unknown")

    /**
     * Captures what the current boot can still show about the last crash.
     * Shell first (Shizuku, then root), one bare capture when neither exists.
     * The store keys captures by the capture boot, so a second start in the
     * same boot does not duplicate. A bare "no shell" capture is retried
     * (the user may enable Shizuku after the first attempt); a shell-backed
     * capture is final, because the previous boot's pstore cannot change
     * later in this boot.
     */
    override suspend fun collectCrashEvidence(): CrashEvidenceInfo? = withContext(Dispatchers.IO) {
        val bootId = currentBootId()
        val root = CrashEvidenceStore.root(appContext)
        val existing = CrashEvidenceStore.findForBoot(root, bootId)
        /* A shell-backed capture is final for this boot: the pstore record of
         * the previous boot cannot appear later. Only a bare "no shell"
         * capture is worth retrying (the user may enable Shizuku or root). */
        if (existing != null && existing.source != "none" && existing.source != "unknown") {
            return@withContext existing.toInfo()
        }
        val now = System.currentTimeMillis()
        val dir = existing?.dir ?: CrashEvidenceStore.newDir(root, bootId, now)
        val facts = readCrashFacts(dir)
        val history = facts?.get("history")
        val capture = when {
            facts != null -> CrashEvidenceStore.complete(root, dir, facts, history, now)
            existing == null -> CrashEvidenceStore.complete(
                root,
                dir,
                mapOf(
                    "source" to "none",
                    "capture_boot_id" to bootId,
                    "note" to "no shell available; pstore not readable",
                ),
                null,
                now,
            )
            else -> existing
        }
        capture?.toInfo()
    }

    /**
     * The export flow's capture. Opening the report sheet is a user action, so
     * asking for the Shizuku permission here is appropriate; the start-up
     * capture must not prompt and keeps calling [collectCrashEvidence].
     */
    override suspend fun collectCrashEvidenceWithShizuku(): CrashEvidenceInfo? {
        if (shizukuRunner.crashAccessStatus() == ShizukuStatus.PERMISSION_REQUIRED) {
            withContext(Dispatchers.Main) { shizukuRunner.requestPermission() }
            shizukuRunner.awaitCrashAccess(CRASH_SHIZUKU_TIMEOUT_MS)
        }
        return collectCrashEvidence()
    }

    override fun shizukuInstalled(): Boolean = runCatching {
        appContext.packageManager.getPackageInfo("moe.shizuku.privileged.api", 0)
        true
    }.getOrDefault(false)

    override fun crashShellStatus(): ShizukuStatus = shizukuRunner.crashAccessStatus()

    override fun shizukuShellStatus(): ShizukuStatus = shizukuRunner.status()

    override suspend fun generateBugreport(): ImportedEvidence? {
        if (shizukuRunner.crashAccessStatus() == ShizukuStatus.PERMISSION_REQUIRED) {
            withContext(Dispatchers.Main) { shizukuRunner.requestPermission() }
            shizukuRunner.awaitCrashAccess(CRASH_SHIZUKU_TIMEOUT_MS)
        }
        val stream = shizukuRunner.openBugreportStream() ?: return null
        val bootId = currentBootId()
        return stream.use {
            val name = "bugreport-shizuku-${bootId.take(8)}.zip"
            val started = System.nanoTime()
            runCatching { BugreportImporter.extract(it.stream, name, bootId) }
                .also { evidence ->
                    val elapsed = (System.nanoTime() - started) / 1_000_000
                    Log.i("GhostLock", "bugreport generate: $name ${elapsed} ms, ok=${evidence != null}")
                }
                .getOrNull()
        }
    }

    private suspend fun readCrashFacts(dir: File): Map<String, String>? {
        if (shizukuRunner.crashAccessStatus() == ShizukuStatus.READY) {
            val facts = shizukuRunner.collectCrash(dir)
            if (!facts.isNullOrEmpty() && !facts["capture_boot_id"].isNullOrEmpty()) return facts
        }
        /* No app-uid `su` fallback: on a guarded unit that exec is a report
         * event, and the collector was the product's last one. */
        return null
    }

    override suspend fun importBugreport(uri: String): ImportedEvidence? =
        withContext(Dispatchers.IO) {
            val parsed = runCatching { uri.toUri() }.getOrNull() ?: return@withContext null
            val name = runCatching {
                appContext.contentResolver.query(
                    parsed,
                    arrayOf(OpenableColumns.DISPLAY_NAME),
                    null,
                    null,
                    null,
                )?.use { cursor ->
                    if (cursor.moveToFirst()) cursor.getString(0) else null
                }
            }.getOrNull() ?: parsed.lastPathSegment ?: "bugreport.zip"
            val input = runCatching { appContext.contentResolver.openInputStream(parsed) }
                .onFailure { Log.w("GhostLock", "bugreport import: cannot open $parsed", it) }
                .getOrNull() ?: return@withContext null
            val started = System.nanoTime()
            input.use { stream ->
                BugreportImporter.extract(stream, name, currentBootId())
            }.also {
                val elapsed = (System.nanoTime() - started) / 1_000_000
                Log.i("GhostLock", "bugreport import: $name ${elapsed} ms, ok=${it != null}")
            }
        }

    override suspend fun exportReportBundle(
        documentUri: String,
        pendingImport: ImportedEvidence?,
    ): Boolean = withContext(Dispatchers.IO) {
        RunLogStore.exportBundle(appContext, documentUri.toUri(), pendingImport)
    }

    override suspend fun clearStoredImports() = withContext(Dispatchers.IO) {
        CrashEvidenceStore.clearImported(CrashEvidenceStore.root(appContext))
    }

    /* Profile configuration now lives in AndroidProfileConfigController: the
     * repository only wires it and forwards the native document. */

    override suspend fun parseSource(
        input: String,
        xblPath: String?,
        uefiPath: String?,
        vendorBootPath: String?,
        dtboPath: String?,
        route: String?,
        onLog: (String) -> Unit,
    ): ParseResult {
        val parsedFile = File(filesDir, "offsets_parse.tmp")
        val feasibleFile = File(filesDir, FeasibleReportFileName)
        val optionsFile = File(filesDir, OptionsReportFileName)
        return try {
            val binary = File(appContext.applicationInfo.nativeLibraryDir, ExtractBinaryName)
            if (!binary.isFile) return ParseResult.Failed(1, "missing native binary: ${binary.absolutePath}")

            /* One extractor for every input: local images, payload.bin, OTA
             * ZIPS and http(s) OTA URLs all go through the same payload
             * extraction and analysis path (the Android build enables the
             * extractor's http feature). */
            parsedFile.delete()
            feasibleFile.delete()
            optionsFile.delete()
            /* The profile is generated for this phone. The `devices` map key is
             * the first non-generic identity (Build.DEVICE, then the vendor,
             * then the boot image). When every identity is a mainline/vendor
             * placeholder there is no unique codename: write a device-less
             * document (`devices = null`) instead of inventing a device key. */
            val deviceKey = DeviceIdentity.uniqueProfileKey()
            val deviceCandidates =
                DeviceIdentity.candidates(Build.DEVICE, DeviceIdentity.aliases())
            if (deviceKey == null) {
                onLog(
                    "identity: all candidates are generic " +
                        "(${deviceCandidates.joinToString(", ")}); " +
                        "writing a device-less document (devices = null)",
                )
            }
            val socName = resolveSocName()
            val args = buildList {
                add(input)
                if (xblPath != null) {
                    add("--xbl-config")
                    add(xblPath)
                }
                if (uefiPath != null) {
                    add("--uefi")
                    add(uefiPath)
                }
                if (vendorBootPath != null) {
                    add("--vendor-boot")
                    add(vendorBootPath)
                }
                if (dtboPath != null) {
                    add("--dtbo")
                    add(dtboPath)
                }
                if (deviceKey != null) {
                    add("--device")
                    add(deviceKey)
                }
                add("--soc-family")
                add(
                    socFamilyOf(
                        socName,
                        DeviceIdentity.systemProperty("ro.board.platform"),
                    ),
                )
                /* --format conf: the extractor output is already the flattened
                 * v4 document (no includes, credential template inlined), so
                 * no conversion is needed. */
                /* --anchor: the diting 5.10 line gets its lock-anchor triple
                 * derived from the image; other families warn and ignore it. */
                /* --feasible-out: written before an ambiguity exit, so the app
                 * can offer the routes the image actually supports. */
                addAll(
                    listOf(
                        "--format",
                        "conf",
                        "--anchor",
                        /* One extractor: a CVE-refused image still yields a
                         * document (ghostlock = null) carrying whatever engine
                         * is open — the 98260 timer block, in the same pass. */
                        "--out",
                        parsedFile.absolutePath,
                        "--work-dir",
                        filesDir.absolutePath,
                        "--feasible-out",
                        feasibleFile.absolutePath,
                        "--options-out",
                        optionsFile.absolutePath,
                    ),
                )
                if (route != null) {
                    add("--route")
                    add(route)
                }
            }
            val captured = mutableListOf<String>()
            /* One generation log per extractor pass: the stderr decision lines,
             * the verdict JSON and a meta summary land in the app's crash-safe
             * run store and are exportable from the log screen. Exit 7 is a
             * completed pass (the choice moves to the user), not a failure. */
            val code = withDebugAttackLog("parse", onLog, completedCodes = setOf(0, 7)) {
                    archivedLog, _, _, writeSidecar ->
                val tee: (String) -> Unit = { line ->
                    captured += line
                    archivedLog(line)
                }
                tee("<k> extract: $input")
                val exit = runProcess(
                    ProcessBuilder(listOf(binary.absolutePath) + args).directory(filesDir).redirectErrorStream(true).apply {
                            environment()["GHOSTLOCK_HOME"] = filesDir.absolutePath
                            environment()["TMPDIR"] = filesDir.absolutePath
                            environment()["HOME"] = filesDir.absolutePath
                        },
                    onLog = tee,
                    timeoutSeconds = 1800,
                )
                tee("<k> extract exit code=$exit")
                val reportText = feasibleFile.takeIf { it.isFile }?.readText()
                val report = reportText?.let(FeasibleReport::parse)
                if (reportText != null) {
                    writeSidecar("generation.json", reportText.toByteArray(StandardCharsets.UTF_8))
                }
                val optionsText = optionsFile.takeIf { it.isFile }?.readText()
                if (optionsText != null) {
                    writeSidecar("options.json", optionsText.toByteArray(StandardCharsets.UTF_8))
                }
                writeSidecar(
                    "generation.meta",
                    generationMeta(
                        input = input,
                        effectiveInput = input,
                        requestedRoute = route,
                        exit = exit,
                        report = report,
                        captured = captured,
                    ).toByteArray(StandardCharsets.UTF_8),
                )
                exit
            }
            val report = feasibleFile.takeIf { it.isFile }?.readText()?.let(FeasibleReport::parse)
            /* The options envelope is the app's picker source and the cut's
             * base; the one extractor already wrote the timer block and its
             * evidence into it. */
            val optionsText = optionsFile.takeIf { it.isFile }?.readText()
            val options = optionsText?.let { text -> OptionSuperset.parse(text) }
            if (code == 7) {
                val routes = report?.routes.orEmpty()
                if (routes.none { it.verdict == FeasibleReport.VerdictFeasible }) {
                    return ParseResult.Failed(7, "route ambiguity without a feasible-route report")
                }
                return ParseResult.Ambiguous(routes, options)
            }
            if (code != 0 || !parsedFile.isFile) {
                val reason = captured.lastOrNull { it.trim().startsWith("error:") }
                    ?.substringAfter("error:")
                    ?.trim()
                return ParseResult.Failed(
                    code,
                    reason = reason,
                    requiredImages = requiredImagesFromLines(captured),
                    physRequired = physRequiredFromLines(captured),
                    requiresBootImage = requiresBootImageFromLines(captured),
                )
            }
            val document = parsedFile.readText()
            val fresh = parseEntries(document) ?: return ParseResult.Failed(code, "invalid extractor output")
            /* The document is returned, never stored: the app keeps no profile
             * documents (measured-db-plan §1). The caller probes it in memory,
             * applies the chosen stride, and an export is the only way it can
             * become selectable. */
            val filtered = fresh.mapNotNull { it.asValueMap() }
                .filter { (it["release"] as? String).orEmpty().isNotEmpty() }
            if (filtered.isEmpty()) return ParseResult.AlreadyPresent
            val releases = freshReleases(filtered)
            /* The document is the cleaned v4 tree: the pair lives in the
             * running device's `devices.<id>.phys` entry, and the anchor is
             * `ghostlock.anchor`. The presence checks read those, not the
             * retired top-level spellings. */
            val resolved = filtered.map { resolvedForDevice(it, deviceCandidates) }
            val missing = missingSidecarFields(resolved, socName)
            val name = parsedDocumentName(releases)
            val anchor = parseEntries(document)
                ?.firstNotNullOfOrNull { it.asValueMap() }
                ?.let { ProfileResolver.anchorOf(it) }
            ParseResult.Parsed(
                releases = releases,
                missing = missing,
                documentName = name,
                route = report?.chosen ?: route,
                anchor = anchorLine(captured),
                hasAnchor = anchor?.first != null,
                physSource = physSourceFromLines(captured),
                physLoadPresent = resolved.any { ProfileResolver.physOf(it).first != null },
                physOffsetPresent = resolved.any { ProfileResolver.physOf(it).second != null },
                /* The one extractor states the timer block in the document it
                 * wrote; its presence is the derived fact. */
                timerDerived = filtered.any { it["timer"] != null },
                requiredImages = requiredImagesFromLines(captured),
                physRequired = physRequiredFromLines(captured),
                requiresBootImage = requiresBootImageFromLines(captured),
                documentText = document,
                options = options,
            )
        } catch (error: CancellationException) {
            throw error
        } catch (error: Exception) {
            ParseResult.Failed(1, error.message)
        } finally {
            parsedFile.delete()
            feasibleFile.delete()
            optionsFile.delete()
        }
    }

    /**
     * One interactive profile-generation session: spawn the extractor with the
     * JSON-lines protocol, answer each ask frame through [onQuestion], and
     * return the generated document text on exit 0. The backend owns the pass
     * loop (sidecar restarts, lock plan/source, stride probe, validation and
     * the output write); this method only drives the process and log archive.
     */
    override suspend fun generateProfile(
        input: String,
        onQuestion: suspend (ExtractQuestion) -> ExtractAnswer,
        onLog: (String) -> Unit,
    ): GenerationResult = withContext(Dispatchers.IO) {
        val binary = File(appContext.applicationInfo.nativeLibraryDir, ExtractBinaryName)
        if (!binary.isFile) {
            return@withContext GenerationResult.Failed(1, "missing native binary: ${binary.absolutePath}")
        }
        val outputFile = File(filesDir, GeneratedProfileFileName)
        outputFile.delete()
        val feasibleFile = File(filesDir, FeasibleReportFileName)
        feasibleFile.delete()
        val deviceKey = DeviceIdentity.uniqueProfileKey()
        if (deviceKey == null) {
            val candidates = DeviceIdentity.candidates(Build.DEVICE, DeviceIdentity.aliases())
            onLog(
                "identity: all candidates are generic " +
                    "(${candidates.joinToString(", ")}); " +
                    "writing a device-less document (devices = null)",
            )
        }
        val socName = resolveSocName()
        val probeBinary = File(appContext.applicationInfo.nativeLibraryDir, NativeBinaryName)
            .takeIf { it.isFile }
        val args = buildList {
            add(input)
            if (deviceKey != null) {
                add("--device")
                add(deviceKey)
            }
            add("--soc-family")
            add(
                socFamilyOf(
                    socName,
                    DeviceIdentity.systemProperty("ro.board.platform"),
                ),
            )
            addAll(
                listOf(
                    "--format",
                    "conf",
                    "--interactive",
                    "--interactive-protocol",
                    "json",
                    "--anchor",
                    "--work-dir",
                    filesDir.absolutePath,
                    "--out",
                    outputFile.absolutePath,
                    "--feasible-out",
                    feasibleFile.absolutePath,
                    /* The app overlays its own root-measured stride (the
                     * measured database) on the picker; the backend must not
                     * run `su` from an app process. */
                    "--no-root-probe",
                ),
            )
            if (probeBinary != null) {
                add("--probe-binary")
                add(probeBinary.absolutePath)
            }
        }
        var resultFrame: ExtractFrame.Result? = null
        var failureReason: String? = null
        val captured = mutableListOf<String>()
        val code = try {
            withDebugAttackLog("generate", onLog, completedCodes = setOf(0)) { archivedLog, _, _, writeSidecar ->
                val tee: (String) -> Unit = { line ->
                    synchronized(captured) { captured += line }
                    archivedLog(line)
                }
                tee("<k> extract: $input")
                val exit = try {
                    runInteractiveProcess(
                        binary = binary,
                        args = args,
                        onLog = tee,
                        onQuestion = onQuestion,
                        onResult = { resultFrame = it },
                    )
                } catch (error: CancellationException) {
                    throw error
                } catch (error: Exception) {
                    failureReason = error.message ?: error.javaClass.simpleName
                    tee("<k> extract session failed: ${failureReason}")
                    1
                }
                tee("<k> extract exit code=$exit")
                val lines = synchronized(captured) { captured.toList() }
                val reportText = feasibleFile.takeIf { it.isFile }?.readText()
                val report = reportText?.let(FeasibleReport::parse)
                if (reportText != null) {
                    writeSidecar("generation.json", reportText.toByteArray(StandardCharsets.UTF_8))
                }
                writeSidecar(
                    "generation.meta",
                    generationMeta(
                        input = input,
                        effectiveInput = input,
                        requestedRoute = null,
                        exit = exit,
                        report = report,
                        captured = lines,
                    ).toByteArray(StandardCharsets.UTF_8),
                )
                exit
            }
        } catch (error: CancellationException) {
            outputFile.delete()
            feasibleFile.delete()
            throw error
        } catch (error: Exception) {
            failureReason = error.message ?: error.javaClass.simpleName
            1
        }
        val documentText = if (code == 0 && outputFile.isFile) {
            runCatching { outputFile.readText(StandardCharsets.UTF_8) }.getOrNull()
        } else {
            null
        }
        outputFile.delete()
        feasibleFile.delete()
        if (code == 0 && documentText != null) {
            val entries = parseEntries(documentText).orEmpty()
                .mapNotNull { it.asValueMap() }
            val releases = freshReleases(entries)
            val name = releases.firstOrNull()?.let { parsedDocumentName(listOf(it)) } ?: "profile.conf"
            return@withContext GenerationResult.Success(documentText, releases, name)
        }
        val lines = synchronized(captured) { captured.toList() }
        val reason = resultFrame?.error?.takeIf { it.isNotBlank() }
            ?: failureReason?.takeIf { it.isNotBlank() }
            ?: lines.lastOrNull { it.trimStart().startsWith("error:") }
                ?.substringAfter("error:")
                ?.trim()
        GenerationResult.Failed(code, reason)
    }

    /**
     * Drive the extractor child process for one interactive session. stdout is
     * the JSON-lines protocol (read on this coroutine); stderr is streamed to
     * [onLog] on its own thread so a long probe log cannot block the frames.
     */
    private suspend fun runInteractiveProcess(
        binary: File,
        args: List<String>,
        onLog: (String) -> Unit,
        onQuestion: suspend (ExtractQuestion) -> ExtractAnswer,
        onResult: (ExtractFrame.Result) -> Unit,
    ): Int {
        val process = ProcessBuilder(listOf(binary.absolutePath) + args)
            .directory(filesDir)
            .redirectErrorStream(false)
            .apply {
                environment()["GHOSTLOCK_HOME"] = filesDir.absolutePath
                environment()["TMPDIR"] = filesDir.absolutePath
                environment()["HOME"] = filesDir.absolutePath
            }
            .start()
        synchronized(processes) { processes += process }
        val stderrThread = Thread {
            try {
                process.errorStream.bufferedReader(StandardCharsets.UTF_8).useLines { lines ->
                    lines.forEach(onLog)
                }
            } catch (_: IOException) {
            }
        }.apply {
            name = "extract-stderr"
            isDaemon = true
            start()
        }
        val stdout = process.inputStream.bufferedReader(StandardCharsets.UTF_8)
        try {
            while (true) {
                val line = stdout.readLine() ?: break
                if (line.isBlank()) continue
                when (val frame = ExtractProtocol.parseLine(line)) {
                    is ExtractFrame.Ask -> {
                        val answer = onQuestion(frame.question)
                        val payload = (ExtractProtocol.encodeAnswer(frame.question.id, answer) + "\n")
                            .toByteArray(StandardCharsets.UTF_8)
                        process.outputStream.write(payload)
                        process.outputStream.flush()
                    }
                    is ExtractFrame.Result -> onResult(frame)
                    null -> Unit
                }
            }
            val finished = process.waitFor(30, TimeUnit.SECONDS)
            if (!finished) {
                process.destroy()
                if (!process.waitFor(5, TimeUnit.SECONDS)) process.destroyForcibly()
            }
            return if (finished) process.exitValue() else -1
        } finally {
            runCatching { stdout.close() }
            runCatching { process.outputStream.close() }
            if (process.isAlive) process.destroyForcibly()
            runCatching { process.errorStream.close() }
            runCatching { stderrThread.join(3000) }
            synchronized(processes) { processes -= process }
        }
    }

    override suspend fun recordGenerationStride(
        release: String,
        value: Int,
        evidence: String,
    ): Boolean = withContext(Dispatchers.IO) {
        measuredProfiles.recordProbeStride(release, value.toLong(), evidence)
    }

    /** The extractor's first anchor decision line, or null when none ran. */
    private fun anchorLine(lines: List<String>): String? = lines.firstOrNull {
        it.contains("anchor") && (it.startsWith("info:") || it.startsWith("warning:"))
    }

    /**
     * The generation record design 10 asks for: what the image is, which series
     * tier filled the shared fields, every route verdict, the route and why it
     * was chosen, the anchor verdict and how the pass ended. The raw stderr
     * (including every heuristic warning) is the log file itself; the lines
     * about heuristic values are copied here so the meta alone is enough to
     * see that a profile is not fully image-derived.
     */
    private fun generationMeta(
        input: String,
        effectiveInput: String,
        requestedRoute: String?,
        exit: Int,
        report: FeasibleReport?,
        captured: List<String>,
    ): String = buildString {
        val state = when (exit) {
            0 -> "completed"
            7 -> "ambiguous"
            3 -> "infeasible"
            -1 -> "timeout"
            else -> "failed"
        }
        appendLine("state=$state")
        appendLine("exit=$exit")
        appendLine("release=${report?.release.orEmpty()}")
        appendLine("input=$input")
        appendLine("input_sha256=${sha256Of(File(effectiveInput)) ?: "unavailable"}")
        appendLine("series=${captured.firstOrNull { it.contains("series ") }?.substringAfter("series ")?.trim() ?: "unknown"}")
        appendLine("route=${report?.chosen ?: requestedRoute.orEmpty()}")
        /* The extractor's own selection line distinguishes a derived choice
         * from the zero-feasible frame-rule fallback; the report alone cannot. */
        val selection = captured.firstOrNull {
            it.startsWith("info: route ") && it.contains(" selected (")
        }
        appendLine(
            "route_basis=" + when {
                requestedRoute != null -> "forced"
                selection?.contains("(Fallback)") == true -> "fallback"
                selection != null -> "derived"
                exit == 7 -> "ambiguous"
                else -> "none"
            },
        )
        appendLine("route_selection=${selection ?: "none"}")
        appendLine("feasible=${report?.feasible.orEmpty().joinToString(",") { it.route }}")
        report?.routes.orEmpty().forEach { verdict ->
            val numbers = if (verdict.numbers.isEmpty()) {
                ""
            } else {
                "; " + verdict.numbers.entries.joinToString(", ") { (key, value) -> "$key=$value" }
            }
            appendLine("verdict.${verdict.route}=${verdict.verdict}: ${verdict.reason}$numbers")
        }
        appendLine("anchor=${anchorLine(captured) ?: "none"}")
        val heuristics = captured.filter { it.contains("heuristic", ignoreCase = true) }
        appendLine("heuristic_count=${heuristics.size}")
        heuristics.forEachIndexed { index, line -> appendLine("heuristic.$index=$line") }
        val fieldSources = captured.filter { it.contains("field_source ") }
        appendLine("field_source_count=${fieldSources.size}")
        fieldSources.forEachIndexed { index, line -> appendLine("field_source.$index=$line") }
    }

    private fun sha256Of(file: File): String? = runCatching {
        if (!file.isFile) return@runCatching null
        val digest = java.security.MessageDigest.getInstance("SHA-256")
        file.inputStream().use { stream ->
            val buffer = ByteArray(1 shl 20)
            while (true) {
                val read = stream.read(buffer)
                if (read < 0) break
                digest.update(buffer, 0, read)
            }
        }
        digest.digest().joinToString("") { "%02x".format(it) }
    }.getOrNull()

    /* --- run-start pre-flight (class 1 of the 2026-11-07 exit audit) ------ */

    /**
     * The one precondition every route calls: the anchor judgement (direct
     * path only) and the handoff resolution — both manager families detected,
     * judged by the route-free rule set, the plan returned to the caller.
     * Fail-closed: a detector that throws blocks exactly like one that found
     * nothing, because no later stage re-scans to tell the difference.
     */
    override suspend fun preflight(useShizuku: Boolean): PreflightResult =
        withContext(Dispatchers.IO) {
            /* A profile carrying the KDP runtime-slide leak needs the shell
             * domain's tracefs before W1 (docs/analysis/phys-slide-oracle-plan.md):
             * direct mode can never satisfy it, and Shizuku must be READY with
             * a passing tracefs probe. */
            val leakConfig = runCatching { profileController.load(deviceRelease()) }.getOrNull()
            if (leakConfig?.slideLeak == true) {
                val shizukuStatus = if (useShizuku) shizukuRunner.status() else ShizukuStatus.NOT_REQUIRED
                val probe = if (useShizuku && shizukuStatus == ShizukuStatus.READY) {
                    shizukuRunner.probeTracefs()
                } else {
                    null
                }
                slideLeakPreflightFailure(
                    needsSlideLeak = true,
                    useShizuku = useShizuku,
                    shizukuStatus = shizukuStatus,
                    tracefsProbe = probe,
                )?.let { failure ->
                    val reason = when (failure) {
                        PreflightFailure.TRACEFS_DENIED ->
                            probe ?: "tracefs probe failed"
                        else ->
                            "profile needs the runtime-slide leak " +
                                "(ghostlock.umh.slide_leak); enable Shizuku"
                    }
                    return@withContext PreflightResult.Blocked(failure, listOf(reason))
                }
            }
            /* The anchor state file lives under GHOSTLOCK_HOME: for the Shizuku
             * path that home is /data/local/tmp/ghostlock-app and the process is
             * the shell's, so the judgement is not ours to make here. It is
             * deferred to the service (or to the class-2 pattern). The CPU pair
             * is the native's own verified choice, so it has no app-side gate. */
            if (!useShizuku) {
                anchorFailure()?.let { return@withContext PreflightResult.Blocked(it) }
            }
            val scan = try {
                ManagerScanner.scan(appContext)
            } catch (error: Throwable) {
                Log.w(LogTag, "handoff: KSU detector failed", error)
                return@withContext PreflightResult.Blocked(PreflightFailure.NO_ROOT_MANAGER)
            }
            val ksu = scan.candidates
            val audit = scan.visibility
            val magisk = try {
                MagiskStage.detect(appContext)
            } catch (error: Throwable) {
                Log.w(LogTag, "handoff: Magisk detector failed", error)
                return@withContext PreflightResult.Blocked(PreflightFailure.NO_ROOT_MANAGER)
            }
            /* The device's KMI, derived with KSU's own parser (uname, then the
             * vendor module's vermagic) — no exec. The candidates' KMI asset
             * lists come from the same scan that found them. */
            val release = System.getProperty("os.version", "").orEmpty()
            val currentKmi = ManagerScanner.currentKmi(release)
            Log.i(
                LogTag,
                "handoff: kmi=${currentKmi.value} source=${currentKmi.source}" +
                    (currentKmi.failure?.let { " failure=$it" } ?: ""),
            )
            val stored = selectedManagerPackage()
            val plan = HandoffResolver.resolve(release, ksu, currentKmi, magisk, stored)
            /* A stored choice is a preference, not an exclusion: an
             * installed-but-infeasible choice is kept and logged; only a
             * vanished package is cleared (deliberately stricter than the
             * route/carrier self-healing — a manager is a user choice). */
            if (stored != null && !packageInstalled(stored)) {
                setSelectedManagerPackage(null)
                Log.i(LogTag, "handoff: stored manager $stored is not installed; cleared")
            } else if (stored != null && plan.feasible.isNotEmpty() &&
                plan.feasible.none { it.manager.packageName == stored }
            ) {
                Log.i(
                    LogTag,
                    "handoff: selected:$stored infeasible — using " +
                        plan.feasible.first().manager.packageName,
                )
            }
            Log.i(LogTag, "handoff: ${audit.summary()}")
            if (plan.isEmpty) {
                val lines = HandoffResolver.familyLines(plan, stored)
                lines.forEach { Log.i(LogTag, "handoff: $it") }
                /* Two different failures look alike from the run log: no
                 * manager at all, and a manager hidden by the OS. The audit
                 * says which; the refusal keeps the family lines and adds it. */
                val failure = if (audit.canAsk || audit.possiblyFiltered) {
                    PreflightFailure.APP_LIST_RESTRICTED
                } else {
                    PreflightFailure.NO_ROOT_MANAGER
                }
                return@withContext PreflightResult.Blocked(
                    failure,
                    lines + "handoff: ${audit.summary()}",
                )
            }
            PreflightResult.Passed(plan, audit.summary())
        }

    private fun packageInstalled(packageName: String): Boolean =
        runCatching { appContext.packageManager.getPackageInfo(packageName, 0) }.isSuccess

    /**
     * Mirror of `lock_anchor.cpp`'s boot-scoped decision. Returns the blocking
     * failure, or null when a slot can be handed out (or there is no anchor to
     * check here).
     */
    private suspend fun anchorFailure(): PreflightFailure? {
        val config = runCatching { profileController.load(deviceRelease()) }.getOrNull()
            ?: return null
        val anchor = config.anchor ?: return null
        val bytes = anchor.bytes ?: AnchorSlotState.DefaultBytes
        val stride = anchor.stride ?: AnchorSlotState.DefaultStride
        /* A contradictory geometry is the validator's job (class 1 P2); do not
         * guess a grid here. */
        if (bytes <= 0L || stride < AnchorSlotState.MinStride || bytes % stride != 0L) return null
        val slots = bytes / stride
        /* read_boot_id() falls back to "unknown-boot" natively; mirror it so the
         * gate and the native cannot disagree. */
        val bootId = runCatching {
            File("/proc/sys/kernel/random/boot_id").readText().trim()
        }.getOrNull().orEmpty().ifEmpty { "unknown-boot" }
        val state = runCatching { File(filesDir, AnchorStateFileName).readText() }.getOrNull()
        val trusted = InstallClock.installPredatesBoot(appContext)
        return when (AnchorSlotState.evaluate(bootId, state, slots, trusted)) {
            AnchorSlotState.Verdict.OK -> null
            AnchorSlotState.Verdict.MISSING_UNTRUSTED -> PreflightFailure.ANCHOR_STATE_UNCONFIRMED
            AnchorSlotState.Verdict.BUDGET_SPENT -> PreflightFailure.ANCHOR_BUDGET_SPENT
            AnchorSlotState.Verdict.GRID_MISMATCH -> PreflightFailure.ANCHOR_GRID_MISMATCH
        }
    }

    override suspend fun runExploit(
        config: ProfileConfig,
        plan: HandoffResolution,
        onLog: (String) -> Unit,
        onCarrierRequest: CarrierSelectionHandler?,
    ): Int =
        withDebugAttackLog("direct", onLog, measure = true) { archivedLog, debugDir, runDir, writeSidecar ->
            runExploitBinary(
                config,
                plan,
                "libghostlock.so",
                archivedLog,
                debugDir,
                runDir,
                writeSidecar,
                onCarrierRequest,
            )
        }

    override fun timerProfileDocument(): String? =
        profileController.renderTimerDocument(deviceRelease())

    override suspend fun runTimerProbe(onLog: (String) -> Unit): Int = withContext(Dispatchers.IO) {
        withDebugAttackLog("timer-probe", onLog) { archivedLog, _, _, writeSidecar ->
            val release = deviceRelease()
            val document = profileController.renderTimerDocument(release) ?: run {
                archivedLog("<s> error: no timer profile for $release")
                return@withDebugAttackLog 1
            }
            writeSidecar("timer-profile.json", document.toByteArray(StandardCharsets.UTF_8))
            archivedLog(
                "<s> timer document ${document.length}B sha256=${sha256Of(document)}",
            )
            shizukuRunner.runTimer(document, "probe", emptyList(), vrKoTagClear.wire, archivedLog)
        }
    }

    override fun timerRunAllowed(): Boolean = TimerBootContract.allowsRun(
        preferences.getString(PrefTimerAttemptBoot, null),
        currentBootId(),
    )

    override suspend fun runTimerRoute(
        plan: HandoffResolution,
        onLog: (String) -> Unit,
    ): Int = withContext(Dispatchers.IO) {
        val bootId = currentBootId()
        val lastAttempt = preferences.getString(PrefTimerAttemptBoot, null)
        if (!TimerBootContract.allowsRun(lastAttempt, bootId)) {
            onLog("<s> error: a timer attempt already ran on this boot; reboot before retrying")
            return@withContext TimerBootContract.Refused
        }
        /* Arm the boot at the start, not at the verdict: if the app or the
         * UserService dies after the tool launched but before the service
         * reports, the same-boot retry must still be refused — the tool may
         * already be parked (a hit holds the fake cred page, a miss the
         * failed plants). A run that never reached the tool clears it below. */
        runCatching { preferences.edit { putString(PrefTimerAttemptBoot, bootId) } }
        val code = withDebugAttackLog("timer", onLog) { archivedLog, _, _, writeSidecar ->
            /* The app-side half of the run environment: the screen state the
             * app runs under (the display policy and the top-app cpuset follow
             * it) and this process's cgroup.  The service logs the CPU side. */
            val power = appContext.getSystemService(Context.POWER_SERVICE) as? PowerManager
            archivedLog("<k> screen interactive=${power?.isInteractive}")
            archivedLog(
                "<k> app cgroup=${
                    runCatching {
                        File("/proc/self/cgroup").readText().trim().replace("\n", ";")
                    }.getOrNull()
                }",
            )
            val release = deviceRelease()
            val document = profileController.renderTimerDocument(release) ?: run {
                archivedLog("<s> error: no way-2 timer profile for $release")
                return@withDebugAttackLog TimerVerdict.NotStarted
            }
            writeSidecar("timer-profile.json", document.toByteArray(StandardCharsets.UTF_8))
            /* The run log carries both: the exact runtime document the tool
             * consumed, and the resolved v4 document (every route block and the
             * provenance). */
            runCatching { profileController.renderResolvedForDebug(release) }
                .getOrNull()
                ?.let { writeSidecar("profile.conf", it.toByteArray(StandardCharsets.UTF_8)) }
            writeSidecar(
                "profile.meta",
                buildString {
                    appendLine("source=profile.conf")
                    appendLine("runtime=timer-profile.json")
                    appendLine("release=$release")
                    appendLine("selected_route=${Timer98260.BLOCK_KEY}")
                    appendLine("timer_sha256=${sha256Of(document)}")
                }.toByteArray(StandardCharsets.UTF_8),
            )
            archivedLog(
                "<s> timer document ${document.length}B sha256=${sha256Of(document)} mode=fake",
            )
            logHandoff(plan, archivedLog, null)
            shizukuRunner.runTimer(
                document,
                "fake",
                HandoffWire.encode(plan),
                vrKoTagClear.wire,
                archivedLog,
            )
        }
        if (code == TimerVerdict.NotStarted) {
            /* Shizuku was not ready / the tool never launched: the boot is
             * clean again (no parked process to hold a page or zombies). */
            runCatching { preferences.edit { remove(PrefTimerAttemptBoot) } }
        }
        code
    }

    override suspend fun probeDirtyfrag(): String = withContext(Dispatchers.IO) {
        val release = System.getProperty("os.version", "").orEmpty()
        val result = DirtyfragProbe.run(appContext, filesDir)
        val clear = result.outcome == DirtyfragProbe.Outcome.Pass ||
            result.outcome == DirtyfragProbe.Outcome.PrimitiveFailed
        val recorded = clear && measuredProfiles.recordDirtyfragProbe(
            release,
            result.outcome,
            Build.FINGERPRINT,
            result.evidence,
        )
        val line = "probe=${result.outcome} reason=${result.reason} " +
            "evidence=${result.evidence} db=$recorded"
        Log.i(DirtyfragProbe.Tag, line)
        line
    }

    override suspend fun preflightDirtyfrag(): String = withContext(Dispatchers.IO) {
        val preflight = DirtyfragPlan.preflight(appContext, File("/system/lib64/libc++.so"))
        val line = "preflight=${if (preflight.feasible) "Feasible" else "Rejected"} " +
            "reasons=${preflight.reasons.joinToString("; ")} details=${preflight.details}"
        Log.i(DirtyfragProbe.Tag, line)
        line
    }

    override suspend fun runExploitWithShizuku(
        config: ProfileConfig,
        plan: HandoffResolution,
        onLog: (String) -> Unit,
        onCarrierRequest: CarrierSelectionHandler?,
    ): Int {
        /* The Shizuku service runs as uid 2000 and cannot write the app's run
         * folder; the module sidecar is a direct-entry diagnostic. Its AIDL also
         * carries no vr.ko mode, so that entry runs Auto. */
        return withDebugAttackLog("shizuku", onLog, measure = true) { archivedLog, debugDir, runDir, writeSidecar ->
            archivedLog("<s> resolving profile")
            val release = System.getProperty("os.version", "").orEmpty()
            /* The Shizuku path runs GhostLock only (the order check below
             * refuses a list without it); the document's `mode` carries that
             * resolution so the native's cross-check covers this invocation too. */
            val render = profileController.nativeDocumentWithOverlay(
                config,
                "ghostlock",
                safeModeEnabled,
                measuredFacts(release),
            )
            render?.let { logOverlay(it.overlay, archivedLog, runDir) }
            val profileBlob = render?.bytes
            archivedLog(
                "<s> profile resolved hasProfile=${config.hasProfile} " +
                    "blob=${profileBlob?.size ?: 0} invalid=${config.invalidPaths.size}",
            )
            logProfileLayers(archivedLog, config)
            when {
                !config.hasProfile || profileBlob == null -> {
                    archivedLog("<s> error: profile is unavailable for $release")
                    1
                }

                config.invalidPaths.isNotEmpty() -> {
                    archivedLog(
                        "<s> error: profile has ${config.invalidPaths.size} invalid field(s): " +
                            config.invalidPaths.take(6).joinToString(),
                    )
                    1
                }

                else -> {
                    val order = config.pipelineOrder
                    if ("ghostlock" !in order) {
                        archivedLog(
                            "<s> error: profile pipeline order=${order.joinToString(",")}; " +
                                "the Shizuku path only runs GhostLock (use the direct path)",
                        )
                        return@withDebugAttackLog 1
                    }
                    logProfileDigest(archivedLog, profileBlob)
                    dumpRuntimeProfile(archivedLog, writeSidecar, release, profileBlob)
                    logHandoff(plan, archivedLog, runDir)
                    archivedLog("<b> starting UserService")
                    resetRunState()
                    shizukuRunner.run(
                        safeModeEnabled, profileBlob, debugDir,
                        HandoffWire.encode(plan), archivedLog,
                        onStatus = { step, status ->
                            if (status == "disabled") clearRunState() else applyRunStatus(step, status)
                        },
                        onCarrierRequest = { auto, respond ->
                            val handler = onCarrierRequest
                            if (handler == null) {
                                respond(null)
                            } else {
                                runCatching { handler.onRequest(auto, respond) }
                                    .onFailure { respond(null) }
                            }
                        },
                    )
                }
            }
        }
    }

    /* --- attack step status ------------------------------------------------
     * The native process reports each step over stdout and waits for an ACK on
     * stdin. The app persists the status here; a kernel panic leaves the last
     * in_progress step on disk for the next launch to read. */

    private val runStateLock = Any()
    private var runSteps: LinkedHashMap<String, String> = LinkedHashMap()

    private fun persistRunStateLocked() {
        val json = RunStateCodec.encode(runSteps, System.currentTimeMillis())
        runCatching {
            FileOutputStream(File(filesDir, RunStateFileName)).use { out ->
                out.write(json.toByteArray(StandardCharsets.UTF_8))
                out.flush()
                out.fd.sync()
            }
        }
    }

    private fun resetRunState() = synchronized(runStateLock) {
        runSteps = LinkedHashMap<String, String>().apply {
            RunStateCodec.Steps.forEach { put(it, RunStateCodec.NotStarted) }
        }
        persistRunStateLocked()
    }

    private fun applyRunStatus(step: String, status: String) = synchronized(runStateLock) {
        if (!runSteps.containsKey(step)) return@synchronized
        runSteps[step] = status
        persistRunStateLocked()
    }

    private fun clearRunState() = runCatching { File(filesDir, RunStateFileName).delete() }

    /** Handles one stdout line; true when it was a status event, not a log line. */
    private fun handleStatusLine(line: String, process: AtomicReference<Process?>): Boolean {
        if (!line.startsWith(StatusMarker)) return false
        if (line.contains(StatusDisabled)) {
            clearRunState()
            return true
        }
        val parts = line.removePrefix(StatusMarker).trim().split(' ')
        if (parts.size < 2) return true
        applyRunStatus(parts[0], parts[1])
        runCatching {
            val proc = process.get() ?: return@runCatching
            synchronized(proc) {
                proc.outputStream.write(StatusAck.toByteArray(StandardCharsets.UTF_8))
                proc.outputStream.flush()
            }
        }
        return true
    }

    /**
     * The native UMH stage asked for the post-W1 carrier-node confirmation.
     * The response is written asynchronously on the same stdin stream (the
     * tailer keeps running, so status lines are not blocked by the dialog).
     */
    private fun handleCarrierRequest(
        line: String,
        handler: CarrierSelectionHandler?,
        processRef: AtomicReference<Process?>,
        onLog: (String) -> Unit,
    ) {
        val auto = CarrierSelectionProtocol.autoPaths(
            CarrierSelectionProtocol.parseRequest(line),
        )
        onLog(
            "<k> carrier: select /dev nodes after W1 " +
                "(auto ${auto.joinToString(", ").ifEmpty { "none" }})",
        )
        val responded = AtomicBoolean(false)
        val respond: (List<String>?) -> Unit = { paths ->
            if (responded.compareAndSet(false, true)) {
                val reply = CarrierSelectionProtocol.replyLine(paths)
                val proc = processRef.get()
                if (proc != null) {
                    runCatching {
                        synchronized(proc) {
                            proc.outputStream.write(reply.toByteArray(StandardCharsets.UTF_8))
                            proc.outputStream.flush()
                        }
                    }
                }
            }
        }
        val h = handler
        if (h == null) {
            respond(null)
        } else {
            runCatching { h.onRequest(auto, respond) }.onFailure { respond(null) }
        }
    }

    override suspend fun lastRunStuckStep(): String? = withContext(Dispatchers.IO) {
        runCatching {
            val file = File(filesDir, RunStateFileName)
            if (!file.isFile) return@runCatching null
            RunStateCodec.parseStuckStep(file.readText())
        }.getOrNull()
    }

    private suspend fun withDebugAttackLog(
        entry: String,
        onLog: (String) -> Unit,
        /** Exit codes that mean the pass ended cleanly for its kind (7 is the
         * ambiguity hand-off, not a failure). */
        completedCodes: Set<Int> = setOf(0),
        /**
         * Attack runs record the measured database. Parsing does not: its
         * exit codes are not a chain completion, and it has no root phase.
         */
        measure: Boolean = false,
        run: suspend ((String) -> Unit, String?, String?, (String, ByteArray) -> Boolean) -> Int,
    ): Int {
        val settings = debugSettings()
        /* Deleted before the run, so a capture present afterwards proves this
         * run's root phase wrote it, not a previous boot's. */
        if (measure) runCatching { File(filesDir, SlabinfoCaptureFileName).delete() }
        /* Unconditional: a run with no log is a run nobody can report, and the
         * user who most needs one is the one whose device just died. */
        val archive = DebugAttackLog.open(appContext, entry)
        if (archive == null) {
            onLog("<k> warning: cannot create the run log")
            return run(onLog, null, null) { _, _ -> false }
        }
        /* Every archived line carries a run-relative timestamp. The native's
         * own `[T+ms]` clock starts at the native process; the app-owned phases
         * (ksud staging, profile load, the DirtyFrag stage, the root-script
         * tailer) need the same run-relative scale or the full chain cannot be
         * measured. The UI copy stays unprefixed. */
        val runStartMs = SystemClock.elapsedRealtime()
        val archivedLog: (String) -> Unit = { line ->
            val elapsed = SystemClock.elapsedRealtime() - runStartMs
            runCatching { archive.append("[A+${elapsed}ms] $line") }
            onLog(line)
        }
        val writeSidecar: (String, ByteArray) -> Boolean = { name, bytes ->
            runCatching { archive.writeSidecar(name, bytes) }.getOrDefault(false)
        }
        var runCode = -1
        var terminalRecorded = false
        try {
            /* First line of every archived run log: which app build produced it. */
            archivedLog(
                "<k> Sesame ${BuildConfig.VERSION_NAME}+${BuildConfig.VERSION_CODE} " +
                    "build ${BuildInfo.BUILD_TIME_LABEL}",
            )
            archivedLog(
                "<k> run log: ${archive.displayName} (retained on the device; " +
                    "export it from the log screen)",
            )
            archivedLog("<k> debug dump dir: ${archive.folderFile.absolutePath}")
            val code = run(
                archivedLog,
                if (settings.kernelLogEnabled) archive.folderFile.absolutePath else null,
                archive.folderFile.absolutePath,
                writeSidecar,
            )
            if (measure && code in completedCodes) {
                runCatching { ingestMeasuredFacts(writeSidecar, archivedLog) }
            }
            /* Recorded before the descriptor closes: a run that ends without a
             * terminal state reads as interrupted at the next start. */
            archive.finish(if (code in completedCodes) RunLogState.COMPLETED else RunLogState.FAILED)
            terminalRecorded = true
            runCode = code
        } catch (error: Throwable) {
            /* A cancelled or failed coroutine is still a terminal outcome for
             * this process: don't leave `state=running` for the next launch. */
            if (!terminalRecorded) {
                runCatching { archive.finish(RunLogState.FAILED) }
            }
            throw error
        } finally {
            runCatching { archive.close() }
        }
        /* The root script's SecureGuard gate writes its outcome to its own
         * log, which the archive carries as a [ksu] line; mirror it into the
         * run store's meta (plan §17 slice 4). Best-effort: a run without the
         * line simply has no meta entry. The on-disk run log is RunLogStore's
         * fixed `log`, not the export display name. */
        runCatching {
            val logFile = File(archive.folderFile, RunLogStore.LogName)
            if (logFile.isFile) {
                val gate = logFile.useLines { lines ->
                    lines.firstOrNull { it.contains("[*] sgpatch:") }
                }
                if (gate != null) {
                    RunLogStore.appendMeta(
                        archive.folderFile,
                        "sgpatch=" + gate.substringAfter("[*] sgpatch:").trim(),
                    )
                }
            }
        }
        return runCode
    }

    /**
     * Records the root phase's `/proc/slabinfo` measurement after a completed
     * run. The capture is the only root-written measurement text, so it is also
     * copied into the run folder as evidence. A capture that does not parse is
     * logged and dropped — the database only takes facts it can name.
     */
    private fun ingestMeasuredFacts(
        writeSidecar: (String, ByteArray) -> Boolean,
        log: (String) -> Unit,
    ) {
        val capture = File(filesDir, SlabinfoCaptureFileName)
        if (!capture.isFile) {
            log("<k> measured: no root slabinfo capture")
            return
        }
        val raw = runCatching { capture.readText(StandardCharsets.UTF_8) }.getOrNull()
        if (raw.isNullOrEmpty()) return
        val release = System.getProperty("os.version", "").orEmpty()
        val fact = MeasuredProfileStore.parseSlabinfo(release, raw)
        if (fact == null) {
            log("<k> measured: slabinfo capture did not parse for $release")
            return
        }
        val recorded = measuredProfiles.record(release, fact)
        if (recorded) {
            writeSidecar("slabinfo-mm_struct.txt", raw.toByteArray(StandardCharsets.UTF_8))
        }
        log(
            if (recorded) {
                "<k> measured: ${fact.key}=${fact.value} recorded (${fact.source})"
            } else {
                "<k> warning: measured database refused the write"
            },
        )
    }

    /**
     * States which profile layers this run used and which were skipped, and why
     * (PORT-PLAN Phase 8 §C.10-11). A skipped layer is the difference between
     * "the port is broken" and "what you imported is not being applied", which
     * is exactly the distinction a log has to make from someone else's phone.
     */
    private fun logProfileLayers(log: (String) -> Unit, config: ProfileConfig) {
        val layers = config.layers ?: return
        log("<k> profile layers: ${layers.describe()}")
    }

    /**
     * The document's identity: its sha256, quoted in the run log and matching
     * the `profile.json` sidecar byte for byte, so a device failure is
     * replayable host-side.
     */
    private fun logProfileDigest(log: (String) -> Unit, blob: ByteArray) {
        val text = String(blob, StandardCharsets.UTF_8)
        log("<k> profile document ${blob.size}B sha256=${sha256Of(text)}")
    }

    /**
     * Writes the exact document handed to the backend into the attempt folder
     * (`profile.json`). No-op when debug export is disabled.
     */
    private fun dumpRuntimeProfile(
        log: (String) -> Unit,
        writeSidecar: (String, ByteArray) -> Boolean,
        release: String,
        blob: ByteArray?,
    ) {
        val written = blob?.let { writeSidecar("profile.json", it) } ?: false
        if (written) log("<k> runtime profile written: profile.json ($release)")
    }

    override fun requestShizukuPermission() = shizukuRunner.requestPermission()

    override fun setShizukuStatusListener(listener: (() -> Unit)?) =
        shizukuRunner.setStatusListener(listener)

    /* Second way (DirtyFrag hybrid): the W1-only native run has left SELinux
     * permissive. Create the IpSec transport transform, compute the page-cache
     * plan (the app owns every IV), and run the native stage that patches
     * libc++, triggers init, runs the root script over the init shell and
     * restores the blocks. */
    /**
     * The transport: stages every feasible target of the plan into this
     * process's sandbox, in attempt order. A target whose payload cannot be
     * staged is dropped (and logged); an empty result is a run-start failure
     * past the precondition. The layout is one directory/file per target:
     * `ksu-<n>` for a ksud and `magiskbin` for the Magisk libs, so every entry
     * of `GHOSTLOCK_HANDOFF_TARGETS` names a source this uid can read.
     */
    private suspend fun stageHandoffTargets(
        plan: HandoffResolution,
        onLog: (String) -> Unit,
    ): List<HandoffTarget> = withContext(Dispatchers.IO) {
        val staged = ArrayList<HandoffTarget>(plan.feasible.size)
        for ((index, verdict) in plan.feasible.withIndex()) {
            when (val manager = verdict.manager) {
                is RootManager.Ksu -> {
                    val spec = manager.ksudPath
                    val dest = File(filesDir, "ksu-$index")
                    if (!KsudPayload.readable(spec)) {
                        onLog(
                            "<k> handoff: dropped ${manager.packageName} " +
                                "(payload missing: $spec)",
                        )
                        continue
                    }
                    val ok = runCatching {
                        check(KsudPayload.copyTo(spec, dest)) { "copy failed" }
                        Os.chmod(dest.absolutePath, 448)
                    }.isSuccess
                    if (!ok) {
                        onLog("<k> handoff: dropped ${manager.packageName} (staging failed)")
                        continue
                    }
                    onLog(
                        "<k> handoff: staged ${manager.kind.wire}:${manager.packageName} " +
                            "kmi=${verdict.kmi ?: "none"}",
                    )
                    staged += HandoffTarget(manager, dest.absolutePath, verdict.kmi)
                }

                is RootManager.Magisk -> {
                    val dest = File(filesDir, "magiskbin")
                    val result = MagiskStage.stage(appContext, dest, manager.packageName)
                    if (result == null) {
                        onLog(
                            "<k> handoff: dropped ${manager.packageName} " +
                                "(cannot stage the manager binaries)",
                        )
                        continue
                    }
                    onLog(
                        "<k> handoff: staged ${manager.kind.wire}:${result.packageName}",
                    )
                    staged += HandoffTarget(manager, result.dir.absolutePath, null)
                }
            }
        }
        staged
    }

    /** One resolved module-chain run: the staged pair. */
    private data class ModuleRun(
        val moduleFile: File,
        val vendorFiles: List<String>,
    )

    private val crashDumpPath = "/apex/com.android.runtime/bin/crash_dump64"
    private val koTargets = listOf(
        "/vendor/lib64/libbinderdebug.so",
        "/vendor/lib64/libstagefrighthw.so",
        "/vendor/lib64/libstagefright_aidl_bufferpool2.so",
    )

    /** One native stage invocation (aux-install or the full run). */
    private suspend fun runStage(
        plan: File,
        mode: String,
        onLog: (String) -> Unit,
        /** The plan's staged targets, in attempt order (the root script's list). */
        targets: List<HandoffTarget>,
        /**
         * The staged switch module's file. The root script reads its `.modinfo`
         * for the kernel module name (`name=`), so the end-of-run unload cannot
         * disagree with what was actually loaded. Absent on the W1 pipelines.
         */
        moduleKo: File? = null,
        /** Per-run root-script log; absent keeps the legacy shared file. */
        ksuLog: File? = null,
    ): Int {
        val binary = File(appContext.applicationInfo.nativeLibraryDir, NativeBinaryName)
        val command = ProcessBuilder(
            binary.absolutePath,
            "--dirtyfrag",
            plan.absolutePath,
            "--dirtyfrag-mode",
            mode,
        )
            .directory(filesDir)
            .redirectErrorStream(true)
            .apply {
                environment()["GHOSTLOCK_HOME"] = filesDir.absolutePath
                environment()["TMPDIR"] = filesDir.absolutePath
                environment()["HOME"] = filesDir.absolutePath
                /* The same SecureGuard patch set the W1 run stages: the
                 * DirtyFrag stage also loads the SELinux policy and hands off
                 * to a root manager (plan §17). */
                SgpatchAssets.stage(appContext, File(filesDir, "sgpatch"))?.let {
                    environment()[SgpatchAssets.ENV_DIR] = it.absolutePath
                    if (SgpatchAssets.forceMarkerExists(appContext)) {
                        environment()[SgpatchAssets.ENV_FORCE] = "1"
                    }
                }
                /* The root script and its tail must be this stage's own; the
                 * shared default file let a failed run show a previous run's
                 * script lines (the same-named file is appended by every
                 * DirtyFrag stage). */
                if (ksuLog != null) {
                    environment()["GHOSTLOCK_KSU_LOG"] = ksuLog.absolutePath
                }
                if (moduleKo != null) {
                    environment()["GHOSTLOCK_MODULE_KO"] = moduleKo.absolutePath
                }
                /* The ordered list is the transport; the native writes it, with
                 * the script's other parameters, into the sidecar beside the
                 * script — the init shell does not inherit this environment. */
                environment()[HandoffWire.EnvTargets] = HandoffWire.encodeTargets(targets)
            }
        val code = runProcess(command, onLog = onLog, captureOutput = true, timeoutSeconds = 120L)
        onLog("<b> second way: dirtyfrag mode=$mode exited code=$code")
        return code
    }

    /** A bridge read of a vendor_file target, after the aux-install run put the
     * helper into crash_dump64's page cache. The exec runs in crash_dump. */
    private suspend fun readBridge(len: Int, path: String, onLog: (String) -> Unit): ByteArray? =
        withContext(Dispatchers.IO) {
            runCatching {
                val process = ProcessBuilder(crashDumpPath, "0", path, "r", len.toString())
                    .redirectErrorStream(false)
                    .start()
                val data = ByteArray(len)
                var read = 0
                while (read < len) {
                    val n = process.inputStream.read(data, read, len - read)
                    if (n <= 0) break
                    read += n
                }
                process.waitFor()
                if (read == len) data else null
            }.onFailure {
                onLog("<-> bridge read: ${it::class.simpleName}: ${it.message}")
            }.getOrNull()
        }

    private suspend fun runDirtyfragStage(
        onLog: (String) -> Unit,
        debugDir: String?,
        targets: List<HandoffTarget>,
        run: ModuleRun? = null,
    ): Int {
        /* One log per stage run: the script appends, so a shared file made a
         * failed run read as if it had a root phase (the previous run's
         * lines were still in it). */
        val stageKsuLog = File(filesDir, ksuLogName(System.currentTimeMillis()))
        val ipsec = appContext.getSystemService(Context.IPSEC_SERVICE) as? IpSecManager
            ?: run {
                onLog("<-> second way: IpSecManager unavailable")
                return 1
            }
        val loopback = InetAddress.getByName("127.0.0.1")
        val encap = ipsec.openUdpEncapsulationSocket()
        val spiObj = ipsec.allocateSecurityParameterIndex(loopback)
        val key = ByteArray(32).also { SecureRandom().nextBytes(it) }
        val senderProbe = DatagramSocket()
        val senderPort = senderProbe.localPort
        senderProbe.close()
        val transform = IpSecTransform.Builder(appContext)
            .setEncryption(IpSecAlgorithm(IpSecAlgorithm.CRYPT_AES_CBC, key))
            .setIpv4Encapsulation(encap, senderPort)
            .buildTransportModeTransform(loopback, spiObj)
        try {
            val random = SecureRandom()
            val alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
            val socketName = buildString {
                repeat(8) { append(alphabet[random.nextInt(alphabet.length)]) }
            }
            val lib = File("/system/lib64/libc++.so")
            /* Module pipeline: the module goes into a vendor_file target through
             * the crash_dump bridge, and the stub insmods that target. The
             * bundled profile supplies the staged asset and the ROM vendor list;
             * there is no marker or file fallback. The W1 pipelines keep the
             * single direct plan (koTarget empty, no aux). */
            val moduleMode = run != null
            val moduleVendorCandidates =
                run?.vendorFiles?.takeIf { it.isNotEmpty() } ?: koTargets
            var koTarget: String? = null
            var modulePadded: ByteArray? = null
            var helper: ByteArray? = null
            if (run != null) {
                koTarget = moduleVendorCandidates.firstOrNull { File(it).exists() }
                if (koTarget == null) {
                    onLog("<-> second way: no vendor_file target for the module")
                    return 1
                }
                helper = appContext.assets.open(DirtyfragPlan.BRIDGE_ASSET).use { it.readBytes() }
                val raw = run.moduleFile.readBytes()
                val len = ((raw.size + 15) / 16) * 16
                modulePadded = ByteArray(len).also { raw.copyInto(it) }
                val installPlan = DirtyfragPlan.build(
                    appContext,
                    lib,
                    key,
                    spiObj.spi,
                    senderPort,
                    encap.port,
                    socketName,
                    File(filesDir, "dirtyfrag.install.plan"),
                    auxHost = File(crashDumpPath),
                    auxHelper = helper,
                )
                val installCode =
                    runStage(
                        installPlan,
                        "aux-install",
                        onLog,
                        targets = targets,
                        moduleKo = run.moduleFile,
                        ksuLog = stageKsuLog,
                    )
                onLog("<k> second way: bridge install code=$installCode")
                if (installCode != 0) return 1
            }
            var vendorEntries: List<Pair<Long, ByteArray>> = emptyList()
            var vendorLen = 0
            if (moduleMode) {
                val target = koTarget!!
                val len = modulePadded!!.size
                val old = readBridge(len, target, onLog)
                if (old == null) {
                    onLog("<-> second way: bridge read of $target failed")
                    return 1
                }
                vendorLen = len
                vendorEntries = (0 until len step 16).map { off ->
                    val current = old.copyOfRange(off, off + 16)
                    val desired = modulePadded.copyOfRange(off, off + 16)
                    off.toLong() to DirtyfragPlan.ivFor(key, current, desired)
                }
                onLog("<k> second way: module ${len} B -> $target (${vendorEntries.size} blocks)")
            }
            val plan = DirtyfragPlan.build(
                appContext,
                lib,
                key,
                spiObj.spi,
                senderPort,
                encap.port,
                socketName,
                File(filesDir, "dirtyfrag.plan"),
                koTarget = koTarget ?: "",
                auxHost = if (moduleMode) File(crashDumpPath) else null,
                auxHelper = helper,
                auxInstalled = moduleMode,
                vendorPath = koTarget,
                vendorLen = vendorLen,
                vendorEntries = vendorEntries,
            )
            onLog("<k> second way: plan ${plan.name} socket=@$socketName module=${koTarget ?: "none"}")
            /* Debug-only diagnostic selector: a `dirtyfrag.mode` file in the
             * app's files dir asks for noshell / noscript / laterestore. It is
             * read in debug builds only; release always runs the product path. */
            val modeText = if (BuildConfig.DEBUG) {
                runCatching { File(filesDir, "dirtyfrag.mode").readText() }.getOrDefault("")
            } else {
                ""
            }
            val dirtyfragMode = when {
                modeText.contains("noshell") -> "noshell"
                modeText.contains("noscript") -> "noscript"
                modeText.contains("laterestore") -> "laterestore"
                else -> "full"
            }
            onLog("<k> second way: mode=$dirtyfragMode")
            return runStage(
                plan,
                dirtyfragMode,
                onLog,
                targets = targets,
                moduleKo = run?.moduleFile,
                ksuLog = stageKsuLog,
            )
        } finally {
            runCatching { transform.close() }
            runCatching { spiObj.close() }
            runCatching { encap.close() }
        }
    }

    private suspend fun runExploitBinary(
        config: ProfileConfig,
        plan: HandoffResolution,
        binaryName: String,
        onLog: (String) -> Unit,
        debugDir: String?,
        runDir: String?,
        writeSidecar: (String, ByteArray) -> Boolean,
        onCarrierRequest: CarrierSelectionHandler?,
    ): Int {
        val workDir = filesDir
        return try {
            val binary = File(appContext.applicationInfo.nativeLibraryDir, binaryName)
            require(binary.isFile) { "missing native binary: ${binary.absolutePath}" }
            /* The transport: every feasible target is staged before the run
             * decides anything, and the same list rides each stage invocation.
             * A plan whose every payload vanished fails here — past the
             * precondition, so it is a run-start failure with a log line, not
             * the no-manager dialog. */
            logHandoff(plan, onLog, runDir)
            val targets = stageHandoffTargets(plan, onLog)
            if (targets.isEmpty()) {
                onLog("<k> error: no handoff target could be staged; refusing to start the exploit")
                return 1
            }
            // U01-S14: a per-run KernelSU log path so a previous run's markers
            // can never satisfy the handoff probe; passed to the native process.
            val ksuLog = File(workDir, ksuLogName(System.currentTimeMillis()))
            val nativeLog = File(workDir, NativeLogFileName)
            nativeLog.writeText("")
            val release = System.getProperty("os.version", "").orEmpty()
            onLog(
                "<k> profile: hasProfile=${config.hasProfile} " +
                    "invalid=${config.invalidPaths.size} release=$release",
            )
            logProfileLayers(onLog, config)
            if (!config.hasProfile) {
                val reason = config.layers?.externalError?.let { " ($it)" } ?: ""
                error(
                    "no profile resolved for $release$reason; select a profile file, " +
                        "or pick a built-in release",
                )
            }
            if (config.invalidPaths.isNotEmpty()) {
                error(
                    "profile has ${config.invalidPaths.size} invalid field(s): " +
                        config.invalidPaths.take(6).joinToString(),
                )
            }
            /* The document's ladder is resolved before W1. GhostLock is viable
             * on its static verdict (the validator refuses a KDP document whose
             * ladder contains it). DirtyFrag needs the ROM preflight and the
             * primitive probe (or a matching measured-DB record). No fallback
             * after W1; a failed stage is restore/reboot. */
            var moduleRun: ModuleRun? = null
            val pipeline = run {
                val order = config.pipelineOrder
                /* The DirtyFrag box: off trims the derived ladder to GhostLock
                 * for this run; the document keeps the capability. */
                val effectiveOrder = if (config.dirtyFragSelectable && !config.dirtyFragOn) {
                    onLog("<k> pipeline: dirtyfrag off (GhostLock only)")
                    order.filter { it != "dirtyfrag" }.ifEmpty { listOf("ghostlock") }
                } else {
                    order
                }
                val decision = PipelineResolver.resolve(
                    effectiveOrder,
                    ghostlock = { null },
                    dirtyfrag = {
                        val rom = DirtyfragPlan.preflight(
                            appContext,
                            File("/system/lib64/libc++.so"),
                        )
                        if (!rom.feasible) {
                            "ROM preflight: " + rom.reasons.joinToString("; ")
                        } else {
                            when (val reuse = measuredProfiles.probeReuse(release, Build.FINGERPRINT)) {
                                ProbeReuse.Pass -> {
                                    onLog(
                                        "<k> probe=db pass (protocol " +
                                            DirtyfragProbe.ProtocolVersion + ")",
                                    )
                                    null
                                }
                                ProbeReuse.PrimitiveFailed ->
                                    "measured DB says the primitive does not land"
                                ProbeReuse.None -> {
                                    val result = DirtyfragProbe.run(appContext, filesDir)
                                    val clear =
                                        result.outcome == DirtyfragProbe.Outcome.Pass ||
                                            result.outcome == DirtyfragProbe.Outcome.PrimitiveFailed
                                    if (clear) {
                                        measuredProfiles.recordDirtyfragProbe(
                                            release,
                                            result.outcome,
                                            Build.FINGERPRINT,
                                            result.evidence,
                                        )
                                    }
                                    when (result.outcome) {
                                        DirtyfragProbe.Outcome.Pass -> {
                                            onLog("<k> probe=pass ${result.evidence}")
                                            null
                                        }
                                        else -> "probe ${result.outcome}: ${result.reason}"
                                    }
                                }
                            }
                        }
                    },
                    module = {
                        val spec = config.module
                        when {
                            spec == null -> "module pipeline is bundled-only"
                            config.layers?.bundledAuthoritative != true ->
                                "module pipeline is bundled-only " +
                                    "(the bundled profile is not authoritative)"
                            else -> {
                                /* The module chain writes the larger stub (it
                                 * carries the insmod prologue), so it is
                                 * measured against that blob. */
                                val rom = DirtyfragPlan.preflight(
                                    appContext,
                                    File("/system/lib64/libc++.so"),
                                    moduleMode = true,
                                )
                                if (!rom.feasible) {
                                    "ROM preflight: " + rom.reasons.joinToString("; ")
                                } else {
                                    val staged = BundledModule.stage(
                                        appContext,
                                        spec,
                                        config.release,
                                        File(filesDir, "modules"),
                                    )
                                    when (staged) {
                                        is BundledModule.StageResult.Failed -> staged.reason
                                        is BundledModule.StageResult.Ok -> {
                                            val pair = staged.staged
                                            /* The module entry consumes the plan: any
                                             * staged manager is a handoff target —
                                             * the module opens the window and the
                                             * script attempts the list (KSU and
                                             * Magisk alike). */
                                            val handoff = targets.firstOrNull()
                                            if (handoff == null) {
                                                "no handoff target is staged"
                                            } else {
                                                onLog(
                                                    "<k> module pair: ${spec.asset} " +
                                                        "(sha256 ok, patched=" +
                                                        "${if (pair.patched) 1 else 0}), " +
                                                        "handoff=" +
                                                        "${handoff.manager.kind.wire}:" +
                                                        "${handoff.manager.packageName}",
                                                )
                                                onLog(
                                                    ("<k> module layout: asset=0x%08x " +
                                                        "profile=0x%08x patched=%d").format(
                                                        pair.assetLayout,
                                                        pair.profileLayout,
                                                        if (pair.patched) 1 else 0,
                                                    ),
                                                )
                                                onLog(
                                                    "<k> module delivered: " +
                                                        "sha256=${pair.deliveredSha256} " +
                                                        "(canonical ${pair.canonicalSha256})",
                                                )
                                                moduleRun = ModuleRun(
                                                    moduleFile = pair.file,
                                                    vendorFiles = spec.vendorFiles,
                                                )
                                                null
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    },
                )
                val selected = decision.pipeline
                    ?: error(
                        "no viable pipeline: " +
                            decision.rejected.joinToString("; ").ifEmpty { "empty order" },
                    )
                if (decision.rejected.isNotEmpty()) {
                    onLog("<k> pipeline fallback: ${decision.rejected.joinToString("; ")}")
                }
                onLog("<k> pipeline=$selected (profile order)")
                selected
            }
            /* The module chain has no W1: the module itself opens the permissive
             * window (the root script loads it first). Run the DirtyFrag stage
             * directly — no native W1 invocation and no wire document. */
            if (pipeline == "module") {
                onLog("<b> pipeline=module: no W1; starting the DirtyFrag stage")
                resetRunState()
                val run = moduleRun ?: error("module pipeline selected without a staged pair")
                val moduleCode = runDirtyfragStage(onLog, debugDir, targets, run)
                onLog("<b> pipeline=module: stage exited code=$moduleCode")
                return moduleCode
            }
            val render = profileController.nativeDocumentWithOverlay(
                config,
                pipeline,
                safeModeEnabled,
                measuredFacts(release),
            ) ?: error("profile is unavailable for $release")
            logOverlay(render.overlay, onLog, runDir)
            val profileBlob = render.bytes
            logProfileDigest(onLog, profileBlob)
            dumpRuntimeProfile(onLog, writeSidecar, release, profileBlob)
            val ksuOffset = AtomicLong()
            val nativeOffset = AtomicLong()
            val processRef = AtomicReference<Process?>(null)
            // tag root-script lines so they cannot be read as the native stages'
            val ksuSink: (String) -> Unit = { onLog("[ksu] $it") }
            // status events are consumed here (persisted + ACKed); plain lines are logs
            val routeCpus = java.util.Collections.newSetFromMap(
                java.util.concurrent.ConcurrentHashMap<Int, Boolean>())
            val nativeSink: (String) -> Unit = { line ->
                if (CarrierSelectionProtocol.isRequest(line)) {
                    handleCarrierRequest(line, onCarrierRequest, processRef, onLog)
                } else if (!handleStatusLine(line, processRef)) {
                    onLog(line)
                }
                val cpus = routeCpusFromLine(line)
                if (cpus.isNotEmpty() && routeCpus.addAll(cpus)) {
                    val pick = pinTailerOutside(routeCpus)
                    if (pick != null) {
                        onLog("<k> log fsync thread pinned to cpu=$pick (avoiding $routeCpus)")
                    }
                }
            }
            val tailer = Thread {
                try {
                    while (!Thread.currentThread().isInterrupted) {
                        tailKsuLog(nativeLog, nativeOffset, nativeSink)
                        tailKsuLog(ksuLog, ksuOffset, ksuSink)
                        Thread.sleep(200)
                    }
                } catch (_: InterruptedException) {
                    Thread.currentThread().interrupt()
                }
            }.apply {
                name = "ksu-log-tailer"
                isDaemon = true
                start()
            }
            val argv = mutableListOf(
                binary.absolutePath,
                "--ghostlock-app-call",
                "--enable-status-record",
            )
            if (pipeline == "dirtyfrag") {
                /* Stop after W1 (SELinux permissive) and run the DirtyFrag stage. */
                argv += "--w1-only"
            }
            if (!debugDir.isNullOrEmpty()) {
                argv += listOf("--dump-kernel-log", debugDir)
            }
            val command = ProcessBuilder(argv)
                .directory(workDir)
                .redirectErrorStream(true)
                .redirectOutput(nativeLog)
                .apply {
                    environment()["GHOSTLOCK_HOME"] = workDir.absolutePath
                    environment()["TMPDIR"] = workDir.absolutePath
                    environment()["HOME"] = workDir.absolutePath
                    environment()["GHOSTLOCK_KSU_LOG"] = ksuLog.absolutePath
                    /* The per-KMI SecureGuard patch modules; the root script's
                     * gate picks by KMI and logs whichever outcome, and the run
                     * continues (plan §17). Absent assets leave the variable
                     * unset and the gate a no-op. */
                    SgpatchAssets.stage(appContext, File(workDir, "sgpatch"))?.let {
                        environment()[SgpatchAssets.ENV_DIR] = it.absolutePath
                        if (SgpatchAssets.forceMarkerExists(appContext)) {
                            environment()[SgpatchAssets.ENV_FORCE] = "1"
                        }
                    }
                    /* The ordered handoff list: this process writes the root
                     * script on the full chain paths and hands it to the
                     * victim's shell; the sidecar beside the script carries the
                     * same entries (the shell does not inherit this env). */
                    environment()[HandoffWire.EnvTargets] = HandoffWire.encodeTargets(targets)
                    /* The user-authoritative vr.ko choices; the native resolves Auto. */
                    environment()["GHOSTLOCK_VRKO_TAG_CLEAR"] = vrKoTagClear.wire
                    environment()["GHOSTLOCK_VRKO_SELINUX_BLOCK"] = vrKoSelinuxBlock.wire
                    /* The run folder the exporter zips whole: the native writes
                     * the vr.ko diagnostic sidecar next to the log. */
                    if (!runDir.isNullOrEmpty()) {
                        environment()["GHOSTLOCK_RUN_DIR"] = runDir
                    }
                    /* Only when it is provable: a missing anchor state file is
                     * then known to mean "no run since the reboot" instead of
                     * "cannot tell", which is what let a clean install never
                     * run at all. See InstallClock. */
                    if (InstallClock.installPredatesBoot(appContext)) {
                        environment()["GHOSTLOCK_ANCHOR_TRUSTED"] = "1"
                    }
                }
            onLog("<b> starting native: ${binary.absolutePath}")
            resetRunState()
            try {
                val nativeCode = runProcess(
                    command,
                    onLog = {},
                    captureOutput = false,
                    stdin = profileBlob,
                    frameStdin = true,
                    onProcess = { processRef.set(it) },
                )
                onLog("<b> native exited code=$nativeCode")
                if (pipeline == "dirtyfrag" && nativeCode == 0) {
                    onLog("<b> pipeline=dirtyfrag: W1 done; starting the DirtyFrag stage")
                    runDirtyfragStage(onLog, debugDir, targets)
                } else {
                    /* The legacy/root-child path can exit generically (255)
                     * before the catalogued pipeline's exit-5 mapping is
                     * reached; the carrier's own error line is the verdict. */
                    val layoutLost = runCatching {
                        nativeLog.useLines { lines ->
                            lines.any(RunVerdict::isCarrierLayoutError)
                        }
                    }.getOrDefault(false)
                    RunVerdict.effective(nativeCode, layoutLost)
                }
            } finally {
                withContext(Dispatchers.IO) {
                    tailer.interrupt()
                    tailer.join(1000)
                    tailKsuLog(nativeLog, nativeOffset, onLog)
                    tailKsuLog(ksuLog, ksuOffset, ksuSink)
                }
            }
        } catch (error: CancellationException) {
            throw error
        } catch (error: Exception) {
            onLog("<-> error: ${error::class.simpleName}: ${error.message}")
            1
        }
    }

    override suspend fun readDocument(uri: String): String =
        appContext.contentResolver.openInputStream(uri.toUri())?.bufferedReader()?.use { it.readText() } ?: throw IOException("cannot open $uri")

    override suspend fun cacheDocument(uri: String, fileName: String): String {
        val target = File(filesDir, fileName)
        appContext.contentResolver.openInputStream(uri.toUri())?.use { input ->
            target.outputStream().use(input::copyTo)
        } ?: throw IOException("cannot open $uri")
        return target.absolutePath
    }

    /* ---- profile sources (import-copy storage model) ---- */

    override fun importedProfileExists(): Boolean = profileController.importedProfileExists()

    override suspend fun selectExternalProfile(uri: String): ProfileImportResult =
        withContext(Dispatchers.IO) {
            val release = deviceRelease()
            runCatching {
                profileController.selectExternalProfile(uri, release)
            }.getOrElse {
                ProfileImportResult.Rejected(
                    listOf(it.message ?: "the profile could not be imported"),
                )
            }
        }

    override suspend fun clearExternalProfile(): ProfileConfig = withContext(Dispatchers.IO) {
        profileController.clearExternalProfile(deviceRelease())
    }

    override fun liveProfileDocument(): String? {
        val release = deviceRelease()
        return profileController.renderResolved(release)
    }

    override suspend fun writeProfileDocument(uri: String, text: String): Boolean =
        withContext(Dispatchers.IO) {
            runCatching {
                val resolver = appContext.contentResolver
                val target = uri.toUri()
                /* Some DocumentsProviders reject the "wt" mode even though the
                 * file was created; "w" truncates too, so try it first. */
                val stream = runCatching { resolver.openOutputStream(target, "w") }.getOrNull()
                    ?: resolver.openOutputStream(target, "wt")
                    ?: return@runCatching false
                stream.use { it.write(text.toByteArray(StandardCharsets.UTF_8)) }
                true
            }.onFailure { Log.w("GhostLock", "profile write failed: $uri", it) }
                .getOrDefault(false)
        }

    /* ---- editing session: in-memory, export-only ---- */

    private var editSession: AndroidProfileConfigController? = null
    private var editSessionTargetName: String? = null
    private var editSessionTargetRelease: String? = null

    override suspend fun beginEditSession(): ProfileConfig? = withContext(Dispatchers.IO) {
        endEditSession()
        val release = deviceRelease()
        val live = runCatching { profileController.load(release) }.getOrNull()
        if (live?.hasProfile != true) return@withContext null
        val session = AndroidProfileConfigController(
            context = appContext,
            externalProfiles = externalProfileStore,
            preferences = preferences,
            forcedSelection = profileController.currentSelection(release),
        )
        editSession = session
        editSessionTargetName = profileController.currentSelectionLabel(release)
        editSessionTargetRelease = release
        runCatching { session.load(release) }.getOrNull()
    }

    override fun editSessionController(): ProfileConfigController? = editSession

    override fun editSessionTarget(): String? = editSessionTargetName

    override fun editSessionRelease(): String? = editSessionTargetRelease

    override fun editSessionDocument(): String? {
        val session = editSession ?: return null
        val release = editSessionTargetRelease ?: return null
        return session.renderResolved(release)
    }

    override fun editSessionDiff(): List<ProfileDiffRow> {
        val session = editSession ?: return emptyList()
        val release = editSessionTargetRelease ?: return emptyList()
        return session.diffAgainstBundle(release)
    }

    override suspend fun rebaseEditSession(): ProfileConfig? = withContext(Dispatchers.IO) {
        val session = editSession ?: return@withContext null
        val release = editSessionTargetRelease ?: return@withContext null
        val config = runCatching { session.rebaseToBundle(release) }.getOrNull()
        if (config != null) editSessionTargetName = session.currentSelectionLabel(release)
        config
    }

    override fun endEditSession() {
        editSession = null
        editSessionTargetName = null
        editSessionTargetRelease = null
    }

    /* ---- measured overlay (plan decision 13, §3.3) ---- */

    /** The measured DB's overlay facts for [release]; only the declared set. */
    private fun measuredFacts(release: String): List<OverlayFact> =
        measuredProfiles.kernel(release)?.profileFacts().orEmpty()
            .map { OverlayFact(path = it.key, value = it.value, source = it.source) }

    /**
     * Logs every fact the overlay applied (document vs effective, with the
     * source) and records the same provenance in the run-store meta. A
     * disagreement is an extractor defect and gets its own warning.
     */
    private fun logOverlay(records: List<OverlayRecord>, log: (String) -> Unit, runDir: String?) {
        if (records.isEmpty()) return
        for (record in records) {
            log(
                "<k> overlay: ${record.path} document=${record.documentValue ?: "null"} " +
                    "effective=${record.effectiveValue} (${record.source})",
            )
            if (record.disagrees) {
                log(
                    "<k> warning: ${record.path} measured ${record.effectiveValue} " +
                        "disagrees with the document's ${record.documentValue}",
                )
            }
        }
        val line = records.joinToString("; ") {
            "${it.path}:${it.documentValue ?: "null"}->${it.effectiveValue}(${it.source})"
        }
        runDir?.let { RunLogStore.appendMeta(File(it), "overlay=$line") }
    }

    /* ---- measured database merge ---- */

    override suspend fun measurementMergeDiff(): List<MeasurementMergeRow> =
        withContext(Dispatchers.IO) {
            val release = deviceRelease()
            val numbers = profileController.resolvedNumbers(release)
                ?: return@withContext emptyList()
            /* Only profile-addressable facts: the DirtyFrag probe fact is a
             * runtime decision, and merging it would poison the document. */
            measuredProfiles.kernel(release)?.profileFacts().orEmpty().map { fact ->
                MeasurementMergeRow(
                    path = fact.key,
                    profileValue = numbers[fact.key],
                    measuredValue = fact.value,
                    source = fact.source,
                    evidence = fact.evidence,
                    measuredAt = fact.measuredAt,
                )
            }.filter { it.profileValue != it.measuredValue }
        }

    override fun mergedProfileDocument(): String? {
        val release = deviceRelease()
        val facts = measuredProfiles.kernel(release)?.profileFacts().orEmpty()
        if (facts.isEmpty()) return null
        return profileController.renderMerged(
            release,
            facts.associate { it.key to it.value },
        )
    }

    private fun deviceRelease(): String = System.getProperty("os.version", "").orEmpty()

    override fun close() {
        shizukuRunner.close()
        synchronized(processes) {
            processes.forEach(Process::destroyForcibly)
            processes.clear()
        }
    }

    /**
     * Parse helper: reads HOCON or JSON text into a list of entries.
     */
    private fun parseEntries(text: String): ValueList? {
        if (text.isBlank()) return null
        return try {
            when (val value = HoconSupport.parseValue(text)) {
                is List<*> -> value.asValueList()
                is Map<*, *> -> ValueList().apply { value.asValueMap()?.let(::add) }
                else -> null
            }
        } catch (_: Exception) {
            null
        }
    }

    /**
     * Fields a parsed profile still lacks that only an xbl_config FDT or uefi
     * memory map can fill. Used to prompt for the optional sidecars.
     */
    /** Resolve a schema-v3 per-device pair for the running device, if present. */
    private fun resolvedForDevice(entry: ValueMap, candidates: List<String>): ValueMap =
        runCatching {
            PerDevicePhys.resolveFor(entry, candidates).document
        }.getOrDefault(entry)

    /**
     * Fields a sidecar could still supply that this platform actually requires.
     * A null physical half on Qualcomm is the compiled default, not a gap, so
     * it never produces a missing-field warning there.
     */
    private fun missingSidecarFields(entries: List<ValueMap>, socName: String): Set<String> =
        if (socFamilyOf(socName) != "qcom" &&
            entries.isNotEmpty() &&
            entries.all { ProfileResolver.physOf(it).first == null }
        ) {
            val device = entries.firstOrNull()?.get("devices").asValueMap()?.keys?.firstOrNull()
            setOf(if (device != null) "devices.$device.phys.load" else "devices.*.phys.load")
        } else {
            emptySet()
        }

    private fun parsedDocumentName(releases: List<String>): String {
        val stem = releases.firstOrNull().orEmpty()
            .replace(Regex("[^A-Za-z0-9._-]"), "_")
            .ifEmpty { "parsed" }
        return "$stem.conf"
    }

    private fun freshReleases(entries: List<*>): List<String> =
        entries.mapNotNull { (it.asValueMap()?.get("release") as? String) }.distinct()

    private fun restoreShizukuPreference() {
        val prefs = appContext.getSharedPreferences("ghostlock_prefs", Context.MODE_PRIVATE)
        shizukuEnabled = prefs.getBoolean("shizuku_enabled", false)
    }

    private fun restoreVrKoTagClear() {
        vrKoTagClear = readVrKoMode(PrefVrKoTagClear)
    }

    private fun restoreVrKoSelinuxBlock() {
        vrKoSelinuxBlock = readVrKoMode(PrefVrKoSelinuxBlock)
    }

    /** Reads a tri-state preference (`auto`/`on`/`off`). */
    private fun readVrKoMode(key: String): VrKoMode =
        when (val raw = preferences.all[key]) {
            is String -> VrKoMode.fromWire(raw)
            else -> VrKoMode.AUTO
        }

    private fun readSysFile(path: String): String = File(path).takeIf { it.isFile }?.useLines { it.firstOrNull()?.trim().orEmpty() } ?: ""

    @SuppressLint("PrivateApi")
    private fun systemProperty(key: String): String = try {
        val properties = Class.forName("android.os.SystemProperties")
        properties.getMethod("get", String::class.java).invoke(null, key) as? String ?: ""
    } catch (_: Throwable) {
        ""
    }

    private fun validDeviceName(value: String?): String? =
        value?.trim()?.takeIf { it.isNotEmpty() && !it.contains("unknown", true) && !it.contains("null", true) }

    private fun resolveDeviceName(): String {
        val manufacturer = Build.MANUFACTURER.orEmpty()
        val marketName = when (manufacturer.lowercase(Locale.ROOT)) {
            "xiaomi" -> firstValidProperty("ro.product.marketname")
            "oppo", "oneplus", "realme", "oplus" -> {
                val cn = Locale.getDefault().country.equals("CN", true)
                firstValidProperty(
                    *(if (cn) arrayOf(
                        "ro.vendor.oplus.market.name", "ro.vendor.oplus.market.enname"
                    ) else arrayOf("ro.vendor.oplus.market.enname", "ro.vendor.oplus.market.name"))
                )
            }

            "vivo" -> firstValidProperty("ro.vivo.market.name")
            "honor", "huawei" -> firstValidProperty("ro.config.marketing_name")
            "zte", "nubia" -> firstValidProperty("ro.vendor.product.ztename")
            else -> null
        }
        return marketName ?: listOfNotNull(
            manufacturer, Build.BRAND.orEmpty().takeIf { !it.equals(manufacturer, true) }, Build.MODEL.orEmpty()
        ).filter { it.isNotBlank() }.joinToString(" ")
    }

    private fun resolveSocName(): String = listOf(
        systemProperty("ro.soc.manufacturer"),
        systemProperty("ro.soc.model"),
    ).mapNotNull(::validDeviceName).joinToString(" ").ifBlank { "unknown" }

    private fun firstValidProperty(vararg keys: String): String? = keys.asSequence().firstNotNullOfOrNull { validDeviceName(systemProperty(it)) }

    /**
     * The handoff family lines (one per family) into the run log and the run
     * store's meta, plus every candidate verdict into the meta. A projection
     * of the plan, never stored state.
     */
    private fun logHandoff(plan: HandoffResolution, onLog: (String) -> Unit, runDir: String?) {
        val stored = selectedManagerPackage()
        val lines = HandoffResolver.familyLines(plan, stored)
        for ((kind, line) in HandoffKind.entries.zip(lines)) {
            onLog("<k> $line")
            /* The meta store replaces a line by its key, so the one key per
             * family is spelled `handoff.<kind>`; the run log keeps the
             * `handoff=<kind>` form. */
            runDir?.let {
                RunLogStore.appendMeta(
                    File(it),
                    "handoff.${kind.wire}=${line.substringAfter("state=")}",
                )
            }
        }
        if (runDir != null) {
            val meta = File(runDir)
            for ((index, verdict) in plan.verdicts.withIndex()) {
                val path = when (val manager = verdict.manager) {
                    is RootManager.Ksu -> manager.ksudPath
                    is RootManager.Magisk -> manager.nativeLibDir.orEmpty()
                }
                RunLogStore.appendMeta(
                    meta,
                    "handoff-candidate.$index=${verdict.manager.kind.wire}:" +
                        "${verdict.manager.packageName} path=$path " +
                        "state=${verdict.state.name.lowercase()} reason=${verdict.reason}",
                )
            }
        }
    }

    private suspend fun runProcess(
        builder: ProcessBuilder,
        onLog: (String) -> Unit = {},
        timeoutSeconds: Long = 300,
        captureOutput: Boolean = true,
        stdin: ByteArray? = null,
        frameStdin: Boolean = false,
        onProcess: ((Process) -> Unit)? = null,
    ): Int = runInterruptible(Dispatchers.IO) {
        val process = builder.start()
        synchronized(processes) { processes += process }
        if (stdin != null) {
            if (frameStdin) {
                /* 4-byte big-endian length + payload, stdin kept open for the
                 * status-record ACK channel. */
                runCatching {
                    val out = process.outputStream
                    val length = stdin.size
                    out.write(
                        byteArrayOf(
                            (length ushr 24).toByte(),
                            (length ushr 16).toByte(),
                            (length ushr 8).toByte(),
                            length.toByte(),
                        ),
                    )
                    out.write(stdin)
                    out.flush()
                }
            } else {
                runCatching { process.outputStream.use { it.write(stdin) } }
            }
        }
        onProcess?.invoke(process)
        val reader = if (captureOutput) Thread {
            try {
                process.inputStream.bufferedReader(StandardCharsets.UTF_8).useLines { lines -> lines.forEach(onLog) }
            } catch (_: IOException) {
            }
        }.apply {
            name = "process-output-reader"
            isDaemon = true
        } else null
        try {
            reader?.start()
            val finished = process.waitFor(timeoutSeconds, TimeUnit.SECONDS)
            if (!finished) {
                process.destroy()
                if (!process.waitFor(5, TimeUnit.SECONDS)) process.destroyForcibly()
            }
            reader?.let(::joinReader)
            if (finished) process.exitValue() else -1
        } finally {
            if (process.isAlive) process.destroyForcibly()
            reader?.interrupt()
            runCatching { process.inputStream.close() }
            reader?.let(::joinReader)
            synchronized(processes) { processes -= process }
        }
    }

    private fun joinReader(reader: Thread) {
        try {
            reader.join(3000)
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
        }
    }

    /** The cores the current route's stamp/trigger threads report (from the
     *  native's picker and the compat helper's effective/pre-copy lines). The
     *  log thread's fsyncs are kept off them. */
    private fun routeCpusFromLine(line: String): Set<Int> {
        Regex("cpu select: runtime pair main=(\\d+) consumer=(\\d+)").find(line)?.let {
            return setOf(it.groupValues[1].toInt(), it.groupValues[2].toInt())
        }
        Regex("compat-engine: (waiter|consumer) effective cpu (\\d+)").find(line)?.let {
            return setOf(it.groupValues[2].toInt())
        }
        Regex("compat-engine: waiter pre-copy cpu (\\d+)").find(line)?.let {
            return setOf(it.groupValues[1].toInt())
        }
        return emptySet()
    }

    /** Move the calling (tailer) thread off the route's cores. The fsync then
     *  runs on a core the stamp does not depend on; the storage IRQs and the
     *  filesystem's background writeback are not ours to move. */
    private fun pinTailerOutside(pair: Set<Int>): Int? {
        val tid = android.os.Process.myTid()
        val count = Runtime.getRuntime().availableProcessors().coerceAtLeast(8)
        for (cpu in 0 until count) {
            if (cpu in pair) continue
            if (NativeCpuPin.setThreadAffinity(tid, cpu) == 0) return cpu
        }
        return null
    }

    private fun tailKsuLog(logFile: File, offset: AtomicLong, onLog: (String) -> Unit) {
        if (!logFile.isFile) return
        synchronized(offset) {
            runCatching {
                RandomAccessFile(logFile, "r").use { file ->
                    val position = offset.get().takeIf { it <= file.length() } ?: 0L
                    file.seek(position)
                    var lastComplete = position
                    val pending = StringBuilder()
                    while (true) {
                        val byte = file.read()
                        if (byte == -1) break
                        if (byte == '\n'.code) {
                            if (pending.isNotEmpty()) onLog(pending.toString())
                            pending.clear()
                            lastComplete = file.filePointer
                        } else {
                            pending.append(byte.toChar())
                        }
                    }
                    offset.set(lastComplete)
                }
            }
        }
    }

    private val processes = mutableSetOf<Process>()

}

/**
 * Whether the release is covered by a profile source the app can trust: a
 * bundled asset naming it, or an imported copy the user selected. The copy's
 * presence is the selection; its own release decides applicability downstream,
 * and an unreadable copy surfaces as an error, never a silent fallback.
 */
internal fun releaseSupportedByProfileSources(
    release: String,
    bundledReleases: Set<String>,
    importedSelected: Boolean,
): Boolean = release in bundledReleases || importedSelected
