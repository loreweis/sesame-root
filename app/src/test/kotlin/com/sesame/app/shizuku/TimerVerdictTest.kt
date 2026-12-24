package com.sesame.app.shizuku

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The timer route's root evidence: the parked-hit marker only counts when the
 * tool's own child report did not say the child stayed unprivileged (the
 * 2026-11-29 CN run printed both lines and the app said "Root 已就绪").
 */
class TimerVerdictTest {
    @Test
    fun hitWithRootedChildCounts() {
        val log = """
            [child] woke uid=0 euid=0
            [+] cred writes landed, child released
            [+] done; fake cred page held by this process until reboot (expected)
            KSU_LOADED
        """.trimIndent()
        assertTrue(TimerVerdict.rootedEvidence(log))
    }

    @Test
    fun parkedFailureWithUnrootedChildDoesNotCount() {
        val log = """
            [child] woke uid=2000 euid=2000
            [-] child uid is not 0: cred write did not land
            [!] child did not reach euid 0
            [+] done; fake cred page held by this process until reboot (expected)
        """.trimIndent()
        assertFalse(TimerVerdict.rootedEvidence(log))
    }

    @Test
    fun missingChildReportDoesNotCount() {
        val log = """
            [+] cred writes landed, child released
            [!] child report missing (n=-1)
            [+] done; fake cred page held by this process until reboot (expected)
        """.trimIndent()
        assertFalse(TimerVerdict.rootedEvidence(log))
    }

    @Test
    fun noMarkerDoesNotCount() {
        assertFalse(TimerVerdict.rootedEvidence("nothing happened"))
    }

    @Test
    fun ksuLoadedIsEnough() {
        assertTrue(TimerVerdict.rootedEvidence("KSU_LOADED"))
    }

    @Test
    fun parkedHitRecordIsSuccess() {
        assertEquals(TimerVerdict.Success, TimerVerdict.parseRecord("GLKVERDICT 1 0"))
    }

    @Test
    fun parkedFailureRecordIsItsOwnOutcome() {
        assertEquals(TimerVerdict.ParkedFailure, TimerVerdict.parseRecord("GLKVERDICT 1 2"))
    }

    @Test
    fun timingMissRecordIsItsOwnOutcome() {
        assertEquals(TimerVerdict.TimingMiss, TimerVerdict.parseRecord("GLKVERDICT 1 5"))
        assertFalse(TimerVerdict.rootedEvidence("[!] timing: hold-short, retune exhausted"))
    }

    @Test
    fun layoutRecordIsLayoutFailure() {
        assertEquals(TimerVerdict.LayoutLost, TimerVerdict.parseRecord("GLKVERDICT 1 4"))
    }

    @Test
    fun logLinesAreNotVerdictRecords() {
        assertEquals(
            null,
            TimerVerdict.parseRecord(
                "[+] done; fake cred page held by this process until reboot (expected)",
            ),
        )
        assertEquals(
            null,
            TimerVerdict.parseRecord("[!] no successful plant -- parking without reap (zombie held)"),
        )
        assertEquals(null, TimerVerdict.parseRecord("GLKVERDICT 2 0"))
        assertEquals(null, TimerVerdict.parseRecord("GLKVERDICT 1 3"))
        assertEquals(null, TimerVerdict.parseRecord("GLKVERDICT 1"))
        assertEquals(null, TimerVerdict.parseRecord("GLKVERDICT 1 0 extra"))
    }
}
