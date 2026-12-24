package com.sesame.app.shizuku

import android.content.Context
import android.os.ParcelFileDescriptor
import android.os.Process
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import androidx.annotation.Keep
import com.sesame.app.BuildConfig
import com.sesame.app.data.BugreportzOutput
import com.sesame.app.data.CarrierSelectionProtocol
import com.sesame.app.data.CrashEvidenceStore
import com.sesame.app.data.DropboxKmsg
import com.sesame.app.data.HandoffWire
import com.sesame.app.data.KsudPayload
import com.sesame.app.data.MagiskStage
import com.sesame.app.data.SgpatchAssets
import com.sesame.app.domain.model.HandoffTarget
import com.sesame.app.domain.model.RootManager
import java.io.File
import java.io.OutputStream
import java.io.RandomAccessFile
import java.nio.charset.StandardCharsets
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

@Keep
class GhostlockUserService(private val context: Context) : IGhostlockUserService.Stub() {
    private val running = AtomicBoolean(false)
    private val stdinLock = Any()
    @Volatile
    private var activeStdin: OutputStream? = null

    private companion object {
        const val StatusMarker = "\u001eGLK_STATUS"
        const val StatusAck = "\u001eGLK_STATUS_ACK\n"
        const val StatusDisabled = "\u001eGLK_STATUS_DISABLED"

        /* A console-ramoops entry is a few hundred KiB; 4 MiB is far above
         * anything BootReceiver stores and still bounded. The listing read is
         * capped separately: DropBox itself keeps at most 1000 entries. */
        const val MAX_DROPBOX_BYTES = 4L * 1024 * 1024
        const val MAX_DROPBOX_LISTING_BYTES = 2L * 1024 * 1024
        /* A full bugreport takes ~2 minutes on the rigs; 10 is the ceiling
         * before the subprocess is killed and the app gets an empty stream. */
        const val REPORT_TIMEOUT_MINUTES = 10L
        /* A timer attempt is tens of seconds; a hit parks. The watchdog only
         * bounds a wedged run, it never bounds a legitimate park (the park
         * has already produced its marker by then). */
        const val TIMER_TIMEOUT_MS = 10L * 60 * 1000
    }

    /**
     * The KDP runtime-slide leak reads tracefs from this shell-uid service;
     * the pre-flight calls this before starting a profile that carries
     * `ghostlock.umh.slide_leak`. It exercises exactly the three accesses the
     * native leak stage needs and restores the event/tracing state:
     * `trace_pipe_raw` read, `events/kmem/rss_stat/trigger` enable/disable and
     * `tracing_on` write. Returns "ok" or a one-line diagnostic.
     */
    override fun probeTracefs(): String {
        if (Process.myUid() != Process.SHELL_UID) {
            return "Shizuku UserService uid=${Process.myUid()}, expected ${Process.SHELL_UID}"
        }
        val root = "/sys/kernel/tracing"
        val trigger = "$root/events/kmem/rss_stat/trigger"
        val raw = "$root/per_cpu/cpu0/trace_pipe_raw"
        fun err(what: String, error: ErrnoException): String =
            "$what: errno=${error.errno} ${Os.strerror(error.errno)}"
        fun writeFile(path: String, text: String): ErrnoException? {
            return try {
                val fd = Os.open(
                    path,
                    OsConstants.O_WRONLY or OsConstants.O_CLOEXEC,
                    0,
                )
                try {
                    val bytes = text.toByteArray(StandardCharsets.UTF_8)
                    Os.write(fd, bytes, 0, bytes.size)
                } finally {
                    runCatching { Os.close(fd) }
                }
                null
            } catch (error: ErrnoException) {
                error
            }
        }
        try {
            val fd = Os.open(
                raw,
                OsConstants.O_RDONLY or OsConstants.O_NONBLOCK or
                    OsConstants.O_CLOEXEC,
                0,
            )
            runCatching { Os.close(fd) }
        } catch (error: ErrnoException) {
            return err("tracefs raw read denied", error)
        }
        writeFile(trigger, "enable_event:kmem:kmem_cache_alloc\n")?.let {
            return err("tracefs trigger write denied", it)
        }
        /* Restore the event state; a disable failure is diagnostic only. */
        runCatching { writeFile(trigger, "disable_event:kmem:kmem_cache_alloc\n") }
        writeFile("$root/tracing_on", "0")?.let {
            return err("tracefs tracing_on write denied", it)
        }
        return "ok"
    }

    override fun runExploit(
        safeMode: Boolean,
        anchorTrusted: Boolean,
        profileBlob: ByteArray,
        debugDir: String?,
        targets: Array<String>,
        callback: IGhostlockCallback,
        statusCallback: IGhostlockStatusCallback,
    ) {
        if (!running.compareAndSet(false, true)) {
            callback.onLog("<s> error: another GhostLock process is already running")
            callback.onComplete(1)
            return
        }
        Thread({
            val exitCode = runCatching {
                require(Process.myUid() == Process.SHELL_UID) {
                    "Shizuku UserService uid=${Process.myUid()}, expected ${Process.SHELL_UID}"
                }
                val status = File("/proc/self/status").readText()
                require(Regex("(?m)^Seccomp:\\s*0$").containsMatchIn(status)) {
                    "Shizuku UserService is still seccomp-filtered"
                }
                val release = System.getProperty("os.version", "").orEmpty()
                require(profileBlob.size >= 16) { "profile blob is too short" }

                val binary = File(context.applicationInfo.nativeLibraryDir, "libghostlock.so")
                require(binary.isFile) { "missing GhostLock binary: ${binary.absolutePath}" }

                val workDir = File("/data/local/tmp/ghostlock-app").apply {
                    require(isDirectory || mkdirs()) { "cannot create $absolutePath" }
                }
                /* The app resolved the handoff before dispatch; this process
                 * only stages the list it was given, from each manager's own
                 * origin path (it cannot read the app's sandbox). */
                val plan = HandoffWire.decodeAll(targets.toList())
                val staged = stageHandoffTargets(plan, workDir, callback)
                require(staged.isNotEmpty()) { "no handoff target could be staged" }
                callback.onLog("<s> Shizuku ready: uid=${Process.myUid()} Seccomp=0")
                callback.onLog("<s> kernel: $release")
                val nativeLog = File(workDir, ".ghostlock_native.log")
                // U01-S14: per-run KernelSU log so a previous run's markers can
                // never satisfy the handoff probe; the native process receives
                // the resolved path via GHOSTLOCK_KSU_LOG.
                val ksuLog = File(workDir, "ghostlock-ksu-${System.currentTimeMillis()}.log")
                /* The document already states the run's safe_mode; the
                 * service forwards the bytes unchanged. */
                val effectiveBlob = profileBlob
                val argv = mutableListOf(
                    binary.absolutePath,
                    "--ghostlock-app-call",
                    "--enable-status-record",
                )
                if (!debugDir.isNullOrEmpty()) {
                    argv += listOf("--dump-kernel-log", debugDir)
                }
                callback.onLog("<b> starting native: ${binary.absolutePath}")
                ProcessBuilder(argv)
                    .directory(workDir)
                    .redirectErrorStream(true)
                    .redirectOutput(nativeLog)
                    .apply {
                        environment()["GHOSTLOCK_HOME"] = workDir.absolutePath
                        environment()["TMPDIR"] = workDir.absolutePath
                        environment()["HOME"] = workDir.absolutePath
                        environment()["GHOSTLOCK_KSU_LOG"] = ksuLog.absolutePath
                        /* The per-KMI SecureGuard patch modules, staged where
                         * this shell-uid process can read them (the root
                         * script's gate picks by KMI; plan §17). */
                        SgpatchAssets.stage(context, File(workDir, "sgpatch"))?.let {
                            environment()[SgpatchAssets.ENV_DIR] = it.absolutePath
                            if (SgpatchAssets.forceMarkerExists(context)) {
                                environment()[SgpatchAssets.ENV_FORCE] = "1"
                            }
                        }
                        environment()[HandoffWire.EnvTargets] = HandoffWire.encodeTargets(staged)
                        /* Computed by the app (this service cannot read the
                         * package's install time); see InstallClock. */
                        if (anchorTrusted) {
                            environment()["GHOSTLOCK_ANCHOR_TRUSTED"] = "1"
                        }
                    }
                    .start()
                    .let { process ->
                        val stdinOut = process.outputStream
                        activeStdin = stdinOut
                        /* Length-prefixed document; stdin stays open for the ACK. */
                        runCatching {
                            val length = effectiveBlob.size
                            stdinOut.write(
                                byteArrayOf(
                                    (length ushr 24).toByte(),
                                    (length ushr 16).toByte(),
                                    (length ushr 8).toByte(),
                                    length.toByte(),
                                ),
                            )
                            stdinOut.write(effectiveBlob)
                            stdinOut.flush()
                        }
                        // The native process writes its log to a file and this
                        // tailer forwards lines asynchronously. Reading a pipe
                        // here applied backpressure inside the PI race window
                        // (every line also costs a binder round trip), which
                        // stalled the route and ended in a kernel panic.
                        val tailer = Thread({
                            relayLog(nativeLog, callback, statusCallback, stdinOut)
                        }, "ghostlock-shizuku-tailer").apply {
                            isDaemon = true
                            start()
                        }
                        val exitCode = process.waitFor()
                        activeStdin = null
                        callback.onLog("<b> native exited code=$exitCode")
                        Thread.sleep(200)
                        tailer.interrupt()
                        tailer.join(1000)
                        val layoutLost = runCatching {
                            nativeLog.useLines { lines ->
                                lines.any(RunVerdict::isCarrierLayoutError)
                            }
                        }.getOrDefault(false)
                        RunVerdict.effective(exitCode, layoutLost)
                    }
            }.getOrElse { error ->
                runCatching { callback.onLog("<s> error: ${error.message}") }
                1
            }
            running.set(false)
            runCatching { callback.onComplete(exitCode) }
        }, "ghostlock-shizuku-runner").start()
    }

    override fun sendCarrierSelection(auto: Boolean, first: String, second: String) {
        val out = activeStdin ?: return
        val line = if (auto) {
            CarrierSelectionProtocol.AutoLine
        } else {
            CarrierSelectionProtocol.pickLine(listOf(first, second))
                ?: CarrierSelectionProtocol.AutoLine
        }
        synchronized(stdinLock) {
            runCatching {
                out.write(line.toByteArray(Charsets.UTF_8))
                out.flush()
            }
        }
    }

    /**
     * Stages every target, in the app's attempt order, into this process's
     * work dir: a ksud copy per KSU entry and the Magisk libs for a Magisk
     * entry. A target that cannot be staged is dropped (and logged); the
     * returned list — each entry's source rewritten to this uid's copy — is
     * what the native's script attempts.
     */
    private fun stageHandoffTargets(
        plan: List<HandoffTarget>,
        workDir: File,
        callback: IGhostlockCallback,
    ): List<HandoffTarget> {
        if (plan.isEmpty()) {
            callback.onLog("<s> error: the handoff plan is empty")
            return emptyList()
        }
        val staged = ArrayList<HandoffTarget>(plan.size)
        for ((index, target) in plan.withIndex()) {
            when (val manager = target.manager) {
                is RootManager.Ksu -> {
                    val spec = manager.ksudPath
                    val dest = File(workDir, "ksu-$index")
                    if (!KsudPayload.readable(spec)) {
                        callback.onLog(
                            "<s> handoff: dropped ${manager.packageName} " +
                                "(payload missing: $spec)",
                        )
                        continue
                    }
                    val ok = runCatching {
                        check(KsudPayload.copyTo(spec, dest)) { "copy failed" }
                        Os.chmod(dest.absolutePath, 448)
                    }.isSuccess
                    if (!ok) {
                        callback.onLog(
                            "<s> handoff: dropped ${manager.packageName} (staging failed)",
                        )
                        continue
                    }
                    callback.onLog(
                        "<s> ksud selected: ${manager.packageName} $spec " +
                            "kmi=${target.kmi ?: "none"}",
                    )
                    staged += HandoffTarget(manager, dest.absolutePath, target.kmi)
                }

                is RootManager.Magisk -> {
                    val dest = File(workDir, "magiskbin")
                    val result = MagiskStage.stage(context, dest, manager.packageName)
                    if (result == null) {
                        callback.onLog(
                            "<s> handoff: dropped ${manager.packageName} " +
                                "(cannot stage the manager binaries)",
                        )
                        continue
                    }
                    callback.onLog("<s> magisk selected: ${result.packageName}")
                    staged += HandoffTarget(manager, result.dir.absolutePath, null)
                }
            }
        }
        if (staged.size > 1) {
            callback.onLog(
                "<s> handoff: ${staged.size} target(s); using " +
                    "${staged.first().manager.kind.wire}:${staged.first().manager.packageName}",
            )
        }
        return staged
    }

    /**
     * The timer route (CVE-2026-98260). The tool is a standalone static
     * executable shipped as `libtimer.so`; it is copied out, given the
     * canonical profile document, and run as the shell. The endgame is
     * reported from log markers because a hit and several misses park
     * forever: the parked parent holds the fake cred page (or the failed
     * plants' zombies), and the process must outlive this service call.
     */
    override fun runTimer(
        profileJson: String,
        mode: String,
        targets: Array<String>,
        vrTagClear: String,
        callback: IGhostlockCallback,
    ) {
        if (!running.compareAndSet(false, true)) {
            callback.onLog("<s> error: another GhostLock process is already running")
            callback.onComplete(1)
            return
        }
        Thread({
            val outcome = runCatching { runTimerBlocking(profileJson, mode, targets, vrTagClear, callback) }
                .getOrElse { error ->
                    runCatching { callback.onLog("<s> error: ${error.message}") }
                    1
                }
            running.set(false)
            runCatching { callback.onComplete(outcome) }
        }, "ghostlock-shizuku-timer").start()
    }

    /**
     * The timer tool's parent is this service (shell uid), so this is the same
     * environment an `adb shell` probe would read: the CPU online/frequency/
     * core_ctl shape, this process's cpuset and cgroup, and the pressure
     * signals.  Logged before the tool starts so the run log (and its export)
     * carries the scheduler state even when the tool dies or parks.  A path
     * that does not exist or cannot be read says so; it is never omitted.
     */
    private fun logRunEnvironment(callback: IGhostlockCallback) {
        fun read(path: String): String? = runCatching {
            val f = File(path)
            if (f.isFile) f.readText().trim() else null
        }.getOrNull()

        fun line(label: String, value: String?) =
            callback.onLog("<e> $label=${value ?: "unreadable"}")

        line("cpu.online", read("/sys/devices/system/cpu/online"))
        line("cpu.possible", read("/sys/devices/system/cpu/possible"))
        line("cpu.present", read("/sys/devices/system/cpu/present"))
        for (cpu in 0 until 8) {
            val base = "/sys/devices/system/cpu/cpu$cpu"
            if (!File(base).isDirectory) continue
            line(
                "cpu$cpu",
                "online=${read("$base/online") ?: "-"} " +
                    "cur_freq=${read("$base/cpufreq/scaling_cur_freq") ?: "-"} " +
                    "max_freq=${read("$base/cpufreq/cpuinfo_max_freq") ?: "-"}",
            )
            val ctl = File("$base/core_ctl")
            if (ctl.isDirectory) {
                val values = ctl.listFiles().orEmpty()
                    .filter { it.isFile }
                    .sortedBy { it.name }
                    .joinToString(" ") { f ->
                        "${f.name}=${runCatching { f.readText().trim() }.getOrDefault("?")}"
                    }
                line("cpu$cpu.core_ctl", values.ifEmpty { "empty" })
            }
        }
        val status = read("/proc/self/status")
        if (status != null) {
            line(
                "self.cpus_allowed",
                Regex("(?m)^Cpus_allowed_list:\\s*(.*)$")
                    .find(status)?.groupValues?.get(1),
            )
        }
        line("self.cgroup", read("/proc/self/cgroup")?.replace("\n", ";"))
        line("loadavg", read("/proc/loadavg"))
        line("psi.cpu", read("/proc/pressure/cpu")?.replace("\n", ";"))
        line("mtk.ppm", read("/proc/ppm/policy_status")?.replace("\n", ";"))
    }

    private fun runTimerBlocking(
        profileJson: String,
        mode: String,
        targets: Array<String>,
        vrTagClear: String,
        callback: IGhostlockCallback,
    ): Int {
        require(Process.myUid() == Process.SHELL_UID) {
            "Shizuku UserService uid=${Process.myUid()}, expected ${Process.SHELL_UID}"
        }
        val status = File("/proc/self/status").readText()
        require(Regex("(?m)^Seccomp:\\s*0$").containsMatchIn(status)) {
            "Shizuku UserService is still seccomp-filtered"
        }
        /* The tool's parent is this service (shell uid), so this is the same
         * environment an `adb shell` probe would read.  It goes into the run
         * log at start, so a failed run still carries the CPU/cgroup state. */
        logRunEnvironment(callback)
        require(profileJson.isNotBlank()) { "timer profile document is empty" }
        require(mode == "probe" || mode == "fake" || mode == "zero") {
            "unknown timer mode: $mode"
        }
        val binary = File(context.applicationInfo.nativeLibraryDir, "libtimer.so")
        require(binary.isFile) { "missing timer binary: ${binary.absolutePath}" }
        val workDir = File("/data/local/tmp/ghostlock-app").apply {
            require(isDirectory || mkdirs()) { "cannot create $absolutePath" }
        }
        val timer = File(workDir, "timer")
        timer.delete()
        binary.inputStream().use { input -> timer.outputStream().use { input.copyTo(it) } }
        runCatching { Os.chmod(timer.absolutePath, 448) }
        val profileFile = File(workDir, "timer-profile.json")
        profileFile.writeBytes(profileJson.toByteArray(StandardCharsets.UTF_8))
        runCatching { Os.chmod(profileFile.absolutePath, 384) }
        callback.onLog("<s> Shizuku ready: uid=${Process.myUid()} Seccomp=0")
        callback.onLog(
            "<s> timer: ${timer.absolutePath} mode=$mode document=${profileJson.length}B",
        )
        /* probe reads and validates the document; it never reaches the root
         * handoff, so a missing manager must not block the delivery gate. */
        var handoffTargetsFile: File? = null
        if (mode != "probe") {
            /* The app resolved the handoff; this process stages the ordered
             * targets and hands the tool the staged list. The tool writes it
             * into the sidecar its shared core reads (its child has a fixed
             * envp, so the list cannot ride the environment). */
            val plan = HandoffWire.decodeAll(targets.toList())
            val staged = stageHandoffTargets(plan, workDir, callback)
            require(staged.isNotEmpty()) { "no handoff target could be staged" }
            val targetsFile = File(workDir, "timer-targets.txt")
            targetsFile.writeText(HandoffWire.encodeTargets(staged))
            runCatching { Os.chmod(targetsFile.absolutePath, 420) } // 0644
            handoffTargetsFile = targetsFile
        }
        val logFile = File(workDir, "timer-${System.currentTimeMillis()}.log")
        try {
            val argv = mutableListOf(timer.absolutePath, "--profile", profileFile.absolutePath)
            handoffTargetsFile?.let {
                argv += "--handoff-targets"
                argv += it.absolutePath
            }
            /* The same user choice the native backend gets: the timer applies the
             * shared vr.ko tag-clear policy before its credential write. */
            argv += "--vr-tag-clear"
            argv += vrTagClear.ifBlank { "auto" }
            argv += "--verdict-stderr"
            argv += mode
            callback.onLog("<b> starting timer: ${argv.joinToString(" ")}")
            val process = ProcessBuilder(argv)
                .directory(workDir)
                .redirectOutput(logFile)
                .apply {
                    environment()["HOME"] = workDir.absolutePath
                    environment()["TMPDIR"] = workDir.absolutePath
                    /* Debug builds instrument the arm observer so a series needs
                     * no marker file or environment step; release builds leave it
                     * off.  The native prints one [obs] line per plant; see
                     * docs/analysis/timer-arm-observer-histogram-rationale.md. */
                    if (BuildConfig.DEBUG) {
                        environment()["TIMER_OBS_HIST"] = "1"
                    }
                    /* The timer's own handoff core calls sgpatch_load; stage the
                     * per-KMI patches where this shell-uid process can read them
                     * (plan §17). Absent assets leave the variable unset. */
                    SgpatchAssets.stage(context, File(workDir, "sgpatch"))?.let {
                        environment()[SgpatchAssets.ENV_DIR] = it.absolutePath
                        if (SgpatchAssets.forceMarkerExists(context)) {
                            environment()[SgpatchAssets.ENV_FORCE] = "1"
                        }
                    }
                }
                .start()
            val verdict = AtomicInteger(Int.MIN_VALUE)
            val protocolError = AtomicBoolean(false)
            val logOffset = java.util.concurrent.atomic.AtomicLong(0)
            val tailer = Thread({
                tailTimerLog(logFile, callback, logOffset)
            }, "ghostlock-shizuku-timer-tailer").apply {
                isDaemon = true
                start()
            }
            val stderrReader = Thread({
                readTimerStderr(process.errorStream, callback, verdict, protocolError)
            }, "ghostlock-shizuku-timer-stderr").apply {
                isDaemon = true
                start()
            }
            val deadline = System.currentTimeMillis() + TIMER_TIMEOUT_MS
            while (System.currentTimeMillis() < deadline &&
                verdict.get() == Int.MIN_VALUE && !protocolError.get()
            ) {
                if (!process.isAlive) {
                    stderrReader.join(500)
                    verdict.compareAndSet(Int.MIN_VALUE, process.exitValue())
                    break
                }
                Thread.sleep(100)
            }
            tailer.interrupt()
            tailer.join(1000)
            runCatching { process.errorStream.close() }
            stderrReader.join(200)
            /* The tool's last log lines can land after the tailer's final poll
             * (a probe exits in ~100 ms); drain them before returning. */
            if (!tailer.isAlive) drainTimerLog(logFile, callback, logOffset)
            val outcome = verdict.get()
            if (protocolError.get() && outcome == Int.MIN_VALUE) {
                callback.onLog(
                    "<s> error: timer verdict pipe was not understood; reboot before retrying",
                )
                return TimerVerdict.NoVerdict
            }
            if (outcome == Int.MIN_VALUE) {
                callback.onLog("<s> error: timer produced no verdict in ${TIMER_TIMEOUT_MS / 1000}s")
                return TimerVerdict.NoVerdict
            }
            /* A parked process is left running on purpose: it is what keeps the
             * fake cred page (or the failed-plant zombies) alive until reboot.
             * A hit's note must read as the expected end state, not a fault. */
            val note = when (outcome) {
                TimerVerdict.Success ->
                    "success; the parked helper holds the fake cred page until reboot (expected)"
                TimerVerdict.ParkedFailure ->
                    "failed; the parked helper holds the failed plants until reboot"
                TimerVerdict.TimingMiss ->
                    "timing rendezvous missed; automatic tuning ran out"
                TimerVerdict.LayoutLost -> "a CPU was paused; nothing was planted"
                TimerVerdict.NoVerdict -> "no verdict; reboot before retrying"
                TimerVerdict.NotStarted -> "not started; the boot is unchanged"
                else -> "the tool exited; reboot before retrying"
            }
            callback.onLog("<b> timer verdict=$outcome ($note)")
            return outcome
        } finally {
            runCatching { File(workDir, "timer-verdict.fifo").delete() }
        }
    }

    /** Reads the tool's stderr: one verdict record, other lines passed through. */
    private fun readTimerStderr(
        stream: java.io.InputStream,
        callback: IGhostlockCallback,
        verdict: AtomicInteger,
        protocolError: AtomicBoolean,
    ) {
        runCatching {
            stream.use { input ->
                val buf = ByteArray(512)
                val pending = StringBuilder()
                while (true) {
                    val n = input.read(buf)
                    if (n < 0) break
                    if (n == 0) continue
                    pending.append(String(buf, 0, n, StandardCharsets.UTF_8))
                    while (true) {
                        val nl = pending.indexOf("\n")
                        if (nl < 0) break
                        val line = pending.substring(0, nl)
                        pending.delete(0, nl + 1)
                        if (consumeTimerStderr(line, callback, verdict, protocolError)) return
                    }
                }
                if (pending.isNotEmpty()) {
                    consumeTimerStderr(pending.toString(), callback, verdict, protocolError)
                }
            }
        }
    }

    private fun consumeTimerStderr(
        line: String,
        callback: IGhostlockCallback,
        verdict: AtomicInteger,
        protocolError: AtomicBoolean,
    ): Boolean {
        val code = TimerVerdict.parseRecord(line)
        if (code != null) {
            verdict.compareAndSet(Int.MIN_VALUE, code)
            return true
        }
        if (line.startsWith(TimerVerdict.RecordMagic)) {
            synchronized(callback) {
                runCatching {
                    callback.onLog("<s> error: unrecognized timer verdict record: $line")
                }
            }
            protocolError.set(true)
            return true
        }
        if (line.isNotEmpty()) {
            synchronized(callback) { runCatching { callback.onLog(line) } }
        }
        return false
    }

    /** Forwards the growing timer log file; the tool is never backpressured. */
    private fun tailTimerLog(
        logFile: File,
        callback: IGhostlockCallback,
        offset: java.util.concurrent.atomic.AtomicLong,
    ) {
        while (!Thread.currentThread().isInterrupted) {
            TimerLogTail.read(logFile, offset, includeTrailingPartial = false) { line ->
                synchronized(callback) { runCatching { callback.onLog(line) } }
            }
            try {
                Thread.sleep(100)
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
                return
            }
        }
    }

    /** One final read after the tailer stopped; includes a trailing partial line. */
    private fun drainTimerLog(
        logFile: File,
        callback: IGhostlockCallback,
        offset: java.util.concurrent.atomic.AtomicLong,
    ) {
        TimerLogTail.read(logFile, offset, includeTrailingPartial = true) { line ->
            synchronized(callback) { runCatching { callback.onLog(line) } }
        }
    }

    /** Forward complete native log lines without ever blocking the native
     * process; the file is the transport, binder is only the display path. */
    /** Forwards status events to the app (persist) and ACKs the native process;
     *  returns true when the line was a status event. */
    private fun handleStatusLine(
        line: String,
        statusCallback: IGhostlockStatusCallback,
        stdinOut: java.io.OutputStream,
    ): Boolean {
        if (CarrierSelectionProtocol.isRequest(line)) {
            val auto = CarrierSelectionProtocol.autoPaths(
                CarrierSelectionProtocol.parseRequest(line),
            )
            runCatching {
                statusCallback.onCarrierRequest(
                    auto.getOrNull(0) ?: "",
                    auto.getOrNull(1) ?: "",
                )
            }
            return true
        }
        if (!line.startsWith(StatusMarker)) return false
        if (line.contains(StatusDisabled)) {
            runCatching { statusCallback.onStatus("", "disabled") }
            return true
        }
        val parts = line.removePrefix(StatusMarker).trim().split(' ')
        if (parts.size >= 2) {
            runCatching { statusCallback.onStatus(parts[0], parts[1]) }
            runCatching {
                synchronized(stdinLock) {
                    stdinOut.write(StatusAck.toByteArray(Charsets.UTF_8))
                    stdinOut.flush()
                }
            }
        }
        return true
    }

    private fun relayLog(
        logFile: File,
        callback: IGhostlockCallback,
        statusCallback: IGhostlockStatusCallback,
        stdinOut: java.io.OutputStream,
    ) {
        var offset = 0L
        val pending = StringBuilder()
        while (!Thread.currentThread().isInterrupted) {
            try {
                if (logFile.isFile) {
                    RandomAccessFile(logFile, "r").use { handle ->
                        if (offset > handle.length()) {
                            offset = 0
                            pending.clear()
                        }
                        handle.seek(offset)
                        while (true) {
                            val byte = handle.read()
                            if (byte == -1) break
                            if (byte == '\n'.code) {
                                val line = pending.toString()
                                pending.clear()
                                offset = handle.filePointer
                                if (line.isNotEmpty()) {
                                    if (!handleStatusLine(line, statusCallback, stdinOut)) {
                                        runCatching { callback.onLog(line) }
                                    }
                                }
                            } else {
                                pending.append(byte.toChar())
                            }
                        }
                    }
                }
                Thread.sleep(100)
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
                return
            } catch (_: Exception) {
                try {
                    Thread.sleep(200)
                } catch (_: InterruptedException) {
                    Thread.currentThread().interrupt()
                    return
                }
            }
        }
    }

    /**
     * The boot facts a report needs, read as shell: the app itself is denied
     * every one of these properties and the pstore directory. The history
     * value contains newlines by design; the caller stores it verbatim.
     */
    override fun readBootFacts(): Array<String> {
        require(Process.myUid() == Process.SHELL_UID || Process.myUid() == 0) {
            "crash evidence must be read as shell or root, uid=${Process.myUid()}"
        }
        fun prop(key: String): String = runCatching {
            Class.forName("android.os.SystemProperties")
                .getMethod("get", String::class.java)
                .invoke(null, key) as? String ?: ""
        }.getOrDefault("")
        val facts = mutableListOf<String>()
        facts += "capture_boot_id=" + runCatching {
            File("/proc/sys/kernel/random/boot_id").readText().trim()
        }.getOrDefault("")
        facts += "uptime_s=" + runCatching {
            File("/proc/uptime").readText().trim().substringBefore(' ')
        }.getOrDefault("")
        facts += "ro.boot.bootreason=" + prop("ro.boot.bootreason")
        facts += "sys.boot.reason=" + prop("sys.boot.reason")
        facts += "sys.boot.reason.last=" + prop("sys.boot.reason.last")
        facts += "history=" + prop("persist.sys.boot.reason.history")
        /* The directory is 0700 root on Android, so the app can neither list it
         * nor tell an empty pstore from a denied one. stat() as shell/root can:
         * "denied" means the node may exist but this reader may not look, and
         * "exists:<size>" is what the analyst needs to decide whether a real
         * pstore capture is even possible on this ROM. */
        for (name in CrashEvidenceStore.PstoreNames) {
            facts += "pstore.$name=" + pstoreFact(name)
        }
        return facts.toTypedArray()
    }

    private fun pstoreFact(name: String): String = try {
        "exists:" + Os.stat("/sys/fs/pstore/$name").st_size
    } catch (e: ErrnoException) {
        when (e.errno) {
            OsConstants.EACCES, OsConstants.EPERM -> "denied"
            OsConstants.ENOENT, OsConstants.ENOTDIR -> "missing"
            else -> "error:" + e.errno
        }
    } catch (_: Throwable) {
        "error"
    }

    /** Opens one of the allowlisted pstore nodes for the app to stream. */
    override fun openPstore(name: String): ParcelFileDescriptor? {
        if (name !in CrashEvidenceStore.PstoreNames) return null
        return runCatching {
            ParcelFileDescriptor.open(
                File("/sys/fs/pstore/$name"),
                ParcelFileDescriptor.MODE_READ_ONLY,
            )
        }.getOrNull()
    }

    /**
     * The previous boot's kernel console via DropBox (see [DropboxKmsg]). Shell
     * may read DropBox; it may not read pstore. Returns -1 when the tag is
     * absent, otherwise the bytes written into `out` (0 for an empty entry).
     */
    override fun writeDropboxLastKmsg(out: ParcelFileDescriptor): Long {
        require(Process.myUid() == Process.SHELL_UID || Process.myUid() == 0) {
            "crash evidence must be read as shell or root, uid=${Process.myUid()}"
        }
        return runCatching {
            if (!dropboxHasLastKmsg()) return@runCatching -1L
            val process = ProcessBuilder("/system/bin/dumpsys", "dropbox", "--print", DropboxKmsg.Tag)
                .redirectErrorStream(true)
                .start()
            var total = 0L
            ParcelFileDescriptor.AutoCloseOutputStream(out).use { sink ->
                process.inputStream.use { input ->
                    val buffer = ByteArray(64 * 1024)
                    while (total < MAX_DROPBOX_BYTES) {
                        val want = minOf(buffer.size.toLong(), MAX_DROPBOX_BYTES - total).toInt()
                        val read = input.read(buffer, 0, want)
                        if (read <= 0) break
                        sink.write(buffer, 0, read)
                        total += read
                    }
                }
                sink.flush()
            }
            process.waitFor(10, TimeUnit.SECONDS)
            process.destroy()
            total
        }.getOrDefault(0L)
    }

    private fun dropboxHasLastKmsg(): Boolean = runCatching {
        val process = ProcessBuilder("/system/bin/dumpsys", "dropbox")
            .redirectErrorStream(true)
            .start()
        val text = StringBuilder()
        process.inputStream.use { input ->
            val buffer = ByteArray(64 * 1024)
            var total = 0L
            while (total < MAX_DROPBOX_LISTING_BYTES) {
                val read = input.read(buffer)
                if (read <= 0) break
                text.append(String(buffer, 0, read, Charsets.UTF_8))
                total += read
            }
        }
        process.waitFor(10, TimeUnit.SECONDS)
        process.destroy()
        DropboxKmsg.isPresent(text.toString())
    }.getOrDefault(false)

    /**
     * Generates a fresh bug report with `bugreportz` and streams the zip into
     * `sink`. Returns immediately; the generation runs on a thread and the sink
     * is closed at the end (EOF for the app), so a report that cannot be made
     * is an empty stream, never a hang.
     */
    override fun startBugreport(sink: ParcelFileDescriptor) {
        require(Process.myUid() == Process.SHELL_UID || Process.myUid() == 0) {
            "the bug report must be generated as shell or root, uid=${Process.myUid()}"
        }
        Thread({
            var report: File? = null
            var streamed = false
            try {
                val process = ProcessBuilder("/system/bin/bugreportz", "-p")
                    .redirectErrorStream(true)
                    .start()
                val output = StringBuilder()
                var ok = false
                process.inputStream.bufferedReader().useLines { lines ->
                    for (line in lines) {
                        output.append(line).append('\n')
                        if (line.startsWith("FAIL:")) break
                        if (line.startsWith("OK:")) {
                            ok = true
                            break
                        }
                    }
                }
                if (!process.waitFor(REPORT_TIMEOUT_MINUTES, TimeUnit.MINUTES)) {
                    process.destroyForcibly()
                }
                if (!ok) return@Thread
                val path = BugreportzOutput.parsePath(output.toString()) ?: return@Thread
                val file = File(path)
                /* Only the file bugreportz itself just printed is ever deleted,
                 * and only from its own output directory. */
                if (!file.isFile || !file.path.contains("/bugreports/")) return@Thread
                report = file
                file.inputStream().use { input ->
                    ParcelFileDescriptor.AutoCloseOutputStream(sink).use { out ->
                        input.copyTo(out, 64 * 1024)
                        out.flush()
                    }
                }
                streamed = true
            } catch (_: Throwable) {
                /* The sink close in finally is the app's end-of-stream signal. */
            } finally {
                if (!streamed) runCatching { sink.close() }
                report?.let { runCatching { it.delete() } }
            }
        }, "gl-bugreport").start()
    }

    override fun destroy() {
        if (!running.get()) kotlin.system.exitProcess(0)
    }
}
