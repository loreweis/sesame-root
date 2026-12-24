package com.sesame.app.shizuku

/**
 * The timer tool's (CVE-2026-98260) terminal outcomes. The tool parks on a
 * hit and on several failures, so its exit is not the outcome; the terminal
 * point reports one structured record on the verdict pipe. Both parked
 * processes must be left alive (the hit holds the fake cred page, the failure
 * holds the failed plants' zombies) until the reboot.
 *
 * See docs/analysis/timer-w3-app-delivery-plan.md §3.2.
 */
internal object TimerVerdict {
    /** The one-line record the tool writes on the verdict pipe. */
    const val RecordMagic = "GLKVERDICT"
    const val RecordVersion = 1
    /** A hit: the fake cred page is held by the parked process. */
    const val Success = 0

    /** A parked failure: reboot is the only cleanup. */
    const val ParkedFailure = 2

    /** No terminal marker before the watchdog (a wedged run). */
    const val NoVerdict = 3

    /** A layout failure: a planned CPU was refused; the tool exits 4 without
     * planting anything. */
    const val LayoutLost = 4

    /** The run never reached the tool (Shizuku not ready or the UserService failed). */
    const val NotStarted = -2

    /**
     * A hold-short timing miss that could not be resolved: the tool's
     * `[!] timing:` line (auto retune exhausted, or the fixed manual lever
     * kept missing). The boot is dirty like any parked failure.
     */
    const val TimingMiss = 5

    /**
     * The timer route's own "root was delivered" evidence for the run status.
     * The parked-hit line is printed by a parked tool, but a failed child also
     * parks — its own "child did not reach euid 0" (or a missing child report)
     * must veto the marker (2026-11-29: the CN run showed "Root 已就绪" with
     * the child still uid 2000).
     */
    fun rootedEvidence(log: String): Boolean {
        val marker = log.contains("KSU_LOADED") || log.contains("fake cred page held")
        val childFailed = log.contains("child did not reach euid 0") ||
            log.contains("child report missing")
        return marker && !childFailed
    }

    /** Parses one verdict-pipe record; null for anything unrecognized. */
    fun parseRecord(record: String): Int? {
        val parts = record.trim().split(' ')
        if (parts.size != 3 ||
            parts[0] != RecordMagic ||
            parts[1] != RecordVersion.toString()
        ) {
            return null
        }
        return when (parts[2].toIntOrNull()) {
            Success -> Success
            ParkedFailure -> ParkedFailure
            LayoutLost -> LayoutLost
            TimingMiss -> TimingMiss
            else -> null
        }
    }
}
