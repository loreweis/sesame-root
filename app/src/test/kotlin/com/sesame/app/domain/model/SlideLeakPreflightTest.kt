package com.sesame.app.domain.model

import com.sesame.app.data.profile.ProfileResolver
import com.sesame.app.data.valueMapOf
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The KDP runtime-slide leak pre-flight decision
 * (docs/analysis/phys-slide-oracle-plan.md): a profile carrying
 * `ghostlock.umh.slide_leak` requires Shizuku READY and a clean tracefs probe;
 * profiles without the key keep the existing direct/Shizuku selection.
 */
class SlideLeakPreflightTest {
    private fun document(slideLeak: Map<String, Any?>?): Map<String, Any?> =
        valueMapOf(
            "ghostlock" to valueMapOf(
                "umh" to valueMapOf(
                    "slide_leak" to slideLeak,
                ),
            ),
        )

    @Test
    fun profilesWithoutTheLeakAreUnaffected() {
        assertNull(slideLeakPreflightFailure(false, false, ShizukuStatus.NOT_REQUIRED, null))
        assertNull(slideLeakPreflightFailure(false, false, ShizukuStatus.NOT_RUNNING, null))
        assertNull(slideLeakPreflightFailure(false, true, ShizukuStatus.READY, "ok"))
        assertFalse(ProfileResolver.hasSlideLeak(valueMapOf("ghostlock" to valueMapOf())))
        assertFalse(ProfileResolver.hasSlideLeak(document(null)))
    }

    @Test
    fun aKdpSlideLeakProfileIsBlockedInDirectMode() {
        assertEquals(
            PreflightFailure.SHIZUKU_REQUIRED,
            slideLeakPreflightFailure(
                needsSlideLeak = true,
                useShizuku = false,
                shizukuStatus = ShizukuStatus.NOT_REQUIRED,
                tracefsProbe = null,
            ),
        )
        assertEquals(
            PreflightFailure.SHIZUKU_REQUIRED,
            slideLeakPreflightFailure(
                needsSlideLeak = true,
                useShizuku = true,
                shizukuStatus = ShizukuStatus.NOT_RUNNING,
                tracefsProbe = null,
            ),
        )
        assertEquals(
            PreflightFailure.SHIZUKU_REQUIRED,
            slideLeakPreflightFailure(
                needsSlideLeak = true,
                useShizuku = true,
                shizukuStatus = ShizukuStatus.PERMISSION_REQUIRED,
                tracefsProbe = null,
            ),
        )
    }

    @Test
    fun aKdpSlideLeakProfilePassesOnlyWithReadyShizukuAndCleanProbe() {
        assertNull(
            slideLeakPreflightFailure(
                needsSlideLeak = true,
                useShizuku = true,
                shizukuStatus = ShizukuStatus.READY,
                tracefsProbe = "ok",
            ),
        )
        assertEquals(
            PreflightFailure.TRACEFS_DENIED,
            slideLeakPreflightFailure(
                needsSlideLeak = true,
                useShizuku = true,
                shizukuStatus = ShizukuStatus.READY,
                tracefsProbe = "tracefs raw read denied: errno=13 Permission denied",
            ),
        )
        assertEquals(
            PreflightFailure.TRACEFS_DENIED,
            slideLeakPreflightFailure(
                needsSlideLeak = true,
                useShizuku = true,
                shizukuStatus = ShizukuStatus.READY,
                tracefsProbe = null,
            ),
        )
    }

    @Test
    fun theResolvedDocumentRecognizesTheLeakBlock() {
        assertTrue(
            ProfileResolver.hasSlideLeak(
                document(
                    valueMapOf(
                        "kind" to "kmem_timer_create",
                        "offset" to 1651812L,
                    ),
                ),
            ),
        )
        val withUmlAut = valueMapOf(
            "ghostlock" to valueMapOf(
                "umh" to valueMapOf(
                    "slide_leak" to valueMapOf(
                        "kind" to "kmem_timer_create",
                        "offset" to 0x193464L,
                    ),
                ),
            ),
        )
        assertTrue(ProfileResolver.hasSlideLeak(withUmlAut))
    }
}
