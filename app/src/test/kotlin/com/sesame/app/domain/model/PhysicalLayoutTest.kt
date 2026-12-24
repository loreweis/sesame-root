package com.sesame.app.domain.model

import com.sesame.app.data.profile.ProfileVerification
import com.sesame.app.data.profile.VerifyOptions
import com.sesame.app.data.valueMapOf
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The physical layout is a route prerequisite. The SoC classifier stays here
 * (the UI uses it to pick the sidecar prompt); the platform physical-pair rule
 * itself is verified by the unified extractor verifier
 * (`ghostlock-extract --verify-profile`), which this test also exercises for
 * every SoC family.
 */
class PhysicalLayoutTest {
    private val mediatek = "MediaTek MT6897"
    private val qualcomm = "QTI SM8475"
    private val qualcommNames = listOf(
        qualcomm,
        "Qualcomm SM8650",
        "SM8475",
        "Snapdragon 8 Gen 3",
    )
    private val requiredBoth = listOf(
        mediatek,
        "Google Tensor G4",
        "Google GS201",
        "Xring O1",
        "Unisoc T606",
        "Exynos 2400",
        "",
    )
    private val everySoc = qualcommNames + requiredBoth

    private fun symbols() = valueMapOf(
        "init_task" to "0x1ff0000", "init_cred" to "0x2002000",
        "root_task_group" to "0x21d5000", "empty_zero_page" to null,
        "selinux_state" to "0x222a000", "selinux_blob_sizes" to null,
        "security_hook_heads" to null, "nf_logger" to null,
        "loggers_0_1" to null, "boot_id" to null, "panic_on_warn" to null,
        "root_user" to null, "init_user_ns" to null, "init_ucounts" to null,
        "init_groups" to null, "sig_enforce" to null,
    )

    private fun task() = valueMapOf(
        "prio" to 132L, "normal_prio" to 140L, "sched_task_group" to 840L,
        "pi_lock" to 2340L, "pi_waiters" to 2360L, "pi_top_task" to 2376L,
        "pi_blocked_on" to 2384L, "pid" to 1584L, "tgid" to 1588L,
        "atomic_flags" to 1520L, "real_cred" to 2096L, "cred" to 2104L,
        "comm" to 2120L, "tasks" to 1360L, "seccomp" to 2304L,
    )

    private fun ref(offset: Long?) = valueMapOf("offset" to offset, "image" to null)

    private fun cred() = valueMapOf(
        "copy_size" to 128L,
        "usage" to valueMapOf("offset" to null, "size" to 4L, "value" to 1L),
        "uid" to 4L,
        "security" to 120L,
        "security_sid" to 4L,
        "caps" to valueMapOf("offset" to 40L, "count" to 5L, "mask" to "0x1ffffffffff"),
        "refs" to valueMapOf(
            "user" to ref(128L), "user_ns" to ref(136L),
            "ucounts" to ref(144L), "group_info" to ref(152L),
        ),
    )

    /** A minimal W1 document with the given physical pair (null = missing). */
    private fun w1Document(load: Any?, offset: Any?): Map<String, Any?> = valueMapOf(
        "schema_version" to 4L,
        "release" to "6.1.138-android14-11-g44bda9e8f6e9-ab13792638",
        "devices" to valueMapOf(
            "duchamp" to valueMapOf(
                "phys" to valueMapOf("load" to load, "offset" to offset),
            ),
        ),
        "kernel" to valueMapOf(
            "image_base" to "0xffffffc008000000",
            "symbols" to symbols(),
            "struct" to valueMapOf(
                "task" to task(),
                "cred" to cred(),
                "waiter" to valueMapOf(
                    "shape" to "compact", "pi_tree" to 24L, "task" to 48L,
                    "lock" to 56L, "wake_state" to 64L,
                ),
                "rt_mutex" to valueMapOf("size" to 32L),
                "selinux_state" to valueMapOf("enforcing" to 0L, "initialized" to 2L),
            ),
            "heap" to valueMapOf("stride" to 1024L, "collisions" to 4L),
            "dirtyfrag" to "unknown",
            "kdp" to false,
        ),
        "ghostlock" to valueMapOf(
            "syscall" to "select_stack",
            "carrier" to null,
            "anchor" to null,
            "syscalls" to valueMapOf(
                "select_stack" to valueMapOf(
                    "native" to valueMapOf("waiter_shift" to 1L),
                    "compat" to null,
                ),
                "sigreturn" to valueMapOf(
                    "native" to valueMapOf(
                        "waiter_off" to valueMapOf("plain" to 152L, "sve" to 168L),
                    ),
                    "compat" to null,
                ),
                "multicast_waiter" to valueMapOf(
                    "native" to valueMapOf("waiter_off" to 96L, "buffer_size" to 264L),
                    "compat" to null,
                ),
                "tcp_zerocopy" to valueMapOf(
                    "native" to linkedMapOf<String, Any?>(), "compat" to null,
                ),
            ),
            "module" to null,
            "execution" to null,
        ),
        "timer" to null,
    )

    private fun pairErrors(socName: String, load: Any?, offset: Any?): List<String> =
        ProfileVerification.verify(
            w1Document(load, offset),
            VerifyOptions(socFamily = socFamilyOf(socName)),
        ).errors.map { it.fieldPath }.filter { it.contains(".phys.") }

    @Test
    fun `qualcomm resolves both halves from a compiled default`() {
        for (soc in qualcommNames) {
            assertEquals(soc, "qcom", socFamilyOf(soc))
            assertTrue(soc, pairErrors(soc, null, null).isEmpty())
            assertTrue(soc, pairErrors(soc, "0xa8000000", null).isEmpty())
        }
    }

    @Test
    fun `every non-qualcomm platform requires both halves`() {
        for (soc in requiredBoth) {
            assertFalse(soc, socFamilyOf(soc) == "qcom")
            assertEquals(soc, 2, pairErrors(soc, null, null).size)
            assertEquals(soc, 1, pairErrors(soc, "0x40000000", null).size)
            assertEquals(soc, 1, pairErrors(soc, null, "0x40000000").size)
            assertTrue(soc, pairErrors(soc, "0x40000000", "0x40000000").isEmpty())
        }
    }

    @Test
    fun `soc family classifies extraction platforms and keeps samsung mtk distinct`() {
        assertEquals("qcom", socFamilyOf("QTI SM8475", "taro"))
        assertEquals("qcom", socFamilyOf("Qualcomm SM8650"))
        assertEquals("mtk", socFamilyOf("Mediatek MT6897", "mt6897"))
        assertEquals("mtk", socFamilyOf("Mediatek MT6789", "mt6789"))
        assertEquals("mtk", socFamilyOf("Samsung MediaTek MT6789"))
        assertEquals("google", socFamilyOf("Google Tensor G4"))
        assertEquals("xring", socFamilyOf("Xring O1"))
        assertEquals("exynos", socFamilyOf("Samsung Exynos 1480", "exynos1480"))
        assertEquals("exynos", socFamilyOf("Exynos 2400"))
        assertEquals("exynos", socFamilyOf("Samsung S5E8845"))
        assertEquals("unknown", socFamilyOf("Unisoc T606", "ums9230"))
        assertEquals("unknown", socFamilyOf("Samsung"))
        assertEquals("unknown", socFamilyOf(""))
    }

    @Test
    fun `a timer-only profile never needs the pair`() {
        val timerOnly = w1Document(null, null).toMutableMap().apply {
            this["ghostlock"] = null
            this["timer"] = valueMapOf()
        }
        for (soc in everySoc) {
            val errors = ProfileVerification.verify(
                timerOnly,
                VerifyOptions(socFamily = socFamilyOf(soc)),
            ).errors.map { it.fieldPath }.filter { it.contains(".phys.") }
            assertTrue(soc, errors.isEmpty())
        }
    }
}
