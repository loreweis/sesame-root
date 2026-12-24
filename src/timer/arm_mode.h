#ifndef TIMER_ARM_MODE_H
#define TIMER_ARM_MODE_H

/* The ordered release's arm event and the plant verdict.
 *
 *   TIMER_ARM_D   the parent observes the old main thread blocked ('D')
 *                 inside the first hold; the second hold's request queues
 *                 behind the leader's read.
 *   TIMER_ARM_H1  the second hold is requested when the first hold returns
 *                 (the gate thread issues it itself); it is granted at or
 *                 after the leader's read release, and its own walk must
 *                 still hold when the exec read arrives.
 *
 * TIMER_ARM=d|h1 selects the initial mode (environment, diagnostic).  The
 * per-plant verdict is explicit: the actors record the facts (the observer
 * the 'D' phase, the killer its reason, the second hold its stamp), the
 * plant maps them to an outcome, and timer_arm_next() returns the next arm.
 * No decision compares timestamps.  See docs/analysis/timer-h1-arm-plan.md. */

enum timer_arm_mode
{
    TIMER_ARM_D = 0,
    TIMER_ARM_H1 = 1
};

/* The phase of the first observed 'D', classified by the observer from the
 * pid exchange (the takeover's "yexec" comm) at the sample: PRE is the old
 * leader blocked on its read; POST is the takeover's death exit_mm. */
enum timer_d_phase
{
    TIMER_D_PHASE_NONE = 0,
    TIMER_D_PHASE_PRE = 1,
    TIMER_D_PHASE_POST = 2
};

/* The killer's outcome, recorded in every branch of killer_fn. */
enum timer_kill_reason
{
    TIMER_KILL_NONE = 0,
    TIMER_KILLED = 1,            /* the group SIGKILL was sent */
    TIMER_KILL_NO_ARM = 2,       /* the second hold was never stamped */
    TIMER_KILL_T4_AFTER_H1 = 3,  /* h1 mode: the exec entered after the hold */
    TIMER_KILL_TID_TIMEOUT = 4,  /* the exec tid never appeared */
    TIMER_KILL_TID_NEVER_VANISHED = 5
};

/* The plant's verdict, filled by run_plant from the recorded facts. */
enum timer_plant_outcome
{
    TIMER_PLANT_OK = 0,                       /* the store landed */
    TIMER_PLANT_EXEC_SUCCEEDED_KILLED = 1,    /* kill sent, the read still acquired (cover) */
    TIMER_PLANT_ARM_NOT_STAMPED = 2,          /* arm-side: no second hold */
    TIMER_PLANT_T4_AFTER_H1 = 3,              /* h1: the exec entered after the hold */
    TIMER_PLANT_KILLER_MISSING = 4,           /* the killer never decided */
    TIMER_PLANT_RETRY_OTHER = 5,              /* a retryable non-arm miss (burst) */
    TIMER_PLANT_TERMINAL = 6,                 /* not retryable (capture miss, held) */
    TIMER_PLANT_CRASH_NOT_RELEASED = 7,       /* core_state: arm stamped, crash refused */
    TIMER_PLANT_EXEC_SUCCEEDED_CRASH = 8      /* core_state: crash released, exec still won */
};

static inline const char *timer_arm_name(int mode)
{
    return mode == TIMER_ARM_H1 ? "h1" : "d";
}

static inline const char *timer_d_phase_name(int phase)
{
    return phase == TIMER_D_PHASE_PRE    ? "pre"
           : phase == TIMER_D_PHASE_POST ? "post"
                                         : "none";
}

static inline const char *timer_kill_reason_name(int reason)
{
    switch (reason)
    {
    case TIMER_KILLED:
        return "killed";
    case TIMER_KILL_NO_ARM:
        return "no-arm";
    case TIMER_KILL_T4_AFTER_H1:
        return "t4-after-h1";
    case TIMER_KILL_TID_TIMEOUT:
        return "tid-timeout";
    case TIMER_KILL_TID_NEVER_VANISHED:
        return "tid-never-vanished";
    default:
        return "none";
    }
}

static inline const char *timer_outcome_name(int outcome)
{
    switch (outcome)
    {
    case TIMER_PLANT_OK:
        return "ok";
    case TIMER_PLANT_EXEC_SUCCEEDED_KILLED:
        return "exec-succeeded-killed";
    case TIMER_PLANT_ARM_NOT_STAMPED:
        return "arm-not-stamped";
    case TIMER_PLANT_T4_AFTER_H1:
        return "t4-after-h1";
    case TIMER_PLANT_KILLER_MISSING:
        return "killer-missing";
    case TIMER_PLANT_RETRY_OTHER:
        return "retry-other";
    case TIMER_PLANT_CRASH_NOT_RELEASED:
        return "crash-not-released";
    case TIMER_PLANT_EXEC_SUCCEEDED_CRASH:
        return "exec-succeeded-crash";
    default:
        return "terminal";
    }
}

/* Parse "d" or "h1" (case-insensitive).  Returns 0 and stores the mode, or
 * -1 for anything else. */
static inline int timer_arm_parse(const char *s, int *out)
{
    if (s == 0 || out == 0)
        return -1;
    if (s[0] == 'd' || s[0] == 'D')
    {
        if (s[1] != 0)
            return -1;
        *out = TIMER_ARM_D;
        return 0;
    }
    if ((s[0] == 'h' || s[0] == 'H') && s[1] == '1' && s[2] == 0)
    {
        *out = TIMER_ARM_H1;
        return 0;
    }
    return -1;
}

/* The d arm may fire only on a proven pre-exchange 'D'
 * (docs/analysis/timer-d-arm-phase-check-plan.md).  The probe returns PRE
 * only when the observer has not latched the pid exchange (its own
 * "yexec" observation) and this sample's fresh comm read succeeded and is
 * not the takeover's; a failed read (-1) is POST (fail-closed).  Actually
 * arming is the killable slice's rule; core_state keeps its old arming. */
static inline int timer_d_phase_probe(int exchange_latched, int comm_yexec)
{
    return (!exchange_latched && comm_yexec == 0) ? TIMER_D_PHASE_PRE
                                                  : TIMER_D_PHASE_POST;
}

static inline int timer_d_arm_ok(int arm_mode, int d_phase)
{
    return arm_mode == TIMER_ARM_D && d_phase == TIMER_D_PHASE_PRE;
}

/* The core_state trigger's verdict on the exec-succeeded path
 * (timer-core-state-d-hardening-plan.md §6): the arm stamp and the crash
 * release are the two facts the observer records. */
static inline int timer_core_state_outcome(int arm_stamped, int crash_released)
{
    if (arm_stamped == 0)
        return TIMER_PLANT_ARM_NOT_STAMPED;
    if (crash_released == 0)
        return TIMER_PLANT_CRASH_NOT_RELEASED;
    return TIMER_PLANT_EXEC_SUCCEEDED_CRASH;
}

/* The post-plant ordering invariants over the recorded timeline stamps
 * (timer-core-state-d-hardening-plan.md §13): pure, host-tested, no
 * syscalls.  Times are CLOCK_MONOTONIC ns, 0 = not recorded.  The returned
 * bitmask is 0 on a plant that followed the scheduled order; the plan's
 * "model-failed" class otherwise. */
enum timer_order_violation
{
    TIMER_ORDER_ARM_ON_POST = 1u << 0,       /* d arm without a pre D */
    TIMER_ORDER_NO_D = 1u << 1,              /* d arm with no D stamp */
    TIMER_ORDER_D_AFTER_H1 = 1u << 2,        /* first D at/after the release */
    TIMER_ORDER_ARM_AFTER_H1 = 1u << 3,      /* d arm requested after h1 */
    TIMER_ORDER_H1_ARM_BEFORE_H1 = 1u << 4,  /* h1 arm requested before h1 */
    TIMER_ORDER_QUEUE_ORDER = 1u << 5,       /* queue entry not after the arm */
    TIMER_ORDER_CRASH_BEFORE_QUEUE = 1u << 6, /* crash released before queue */
    TIMER_ORDER_EXCHANGE_BEFORE_H1 = 1u << 7, /* exchange before the release */
    TIMER_ORDER_H2_BEFORE_ARM = 1u << 8,     /* second hold returned before arm */
    TIMER_ORDER_HOLD_SHORT = 1u << 9         /* h2e before gone + B */
};

static inline unsigned timer_order_violations(int arm_mode, int d_phase,
                                              unsigned long long d,
                                              unsigned long long h1,
                                              unsigned long long h2a,
                                              unsigned long long h2q,
                                              unsigned long long cf,
                                              unsigned long long gone,
                                              unsigned long long h2e,
                                              unsigned long long b)
{
    unsigned v = 0;

    if (h2a && arm_mode == TIMER_ARM_D)
    {
        if (d_phase != TIMER_D_PHASE_PRE)
            v |= TIMER_ORDER_ARM_ON_POST;
        if (!d)
            v |= TIMER_ORDER_NO_D;
        if (d && h1 && d >= h1)
            v |= TIMER_ORDER_D_AFTER_H1;
        if (h1 && h2a >= h1)
            v |= TIMER_ORDER_ARM_AFTER_H1;
        if (h2q && h2q <= h2a)
            v |= TIMER_ORDER_QUEUE_ORDER;
        if (cf && (!h2q || h2q <= h2a))
            v |= TIMER_ORDER_QUEUE_ORDER;
    }
    if (h2a && arm_mode == TIMER_ARM_H1 && h1 && h2a < h1)
        v |= TIMER_ORDER_H1_ARM_BEFORE_H1;
    if (cf && h2q && cf <= h2q)
        v |= TIMER_ORDER_CRASH_BEFORE_QUEUE;
    if (gone && h1 && gone < h1)
        v |= TIMER_ORDER_EXCHANGE_BEFORE_H1;
    if (h2e && h2a && h2e < h2a)
        v |= TIMER_ORDER_H2_BEFORE_ARM;
    if (h2e && gone && h2e < gone + b)
        v |= TIMER_ORDER_HOLD_SHORT;
    return v;
}

/* ---- the timing verifier (docs/analysis/timer-timing-verifier-plan.md) ----
 *
 * Two fail-closed classes at the killable zombie point:
 * - hold_short: t_kill && t_h2_end && t_kill >= t_h2_end.  The second hold
 *   returned before the killer's group SIGKILL; the exec thread's
 *   mmap_read_lock_killable() takes the free lock with the lockless trylock,
 *   the read is granted and the successful exec removes the timers.  This is
 *   the only class the exit-file lever can address (retune from hold/lever).
 * - hold_unreturned: t_kill && !t_h2_end.  The target is already a zombie
 *   while the second hold has not returned, so the hold was not granted over
 *   the target's exit (the later reap-time h2e must not be used to accept
 *   it).  Fail closed; there is no measured hold to retune from.
 * Arm-side and no-kill cases stay with the existing plant_outcome /
 * kill_reason / timer_order_violations().  All times are CLOCK_MONOTONIC ns;
 * 0 = not recorded. */
struct timer_timing
{
    int hold_short;                  /* 1 iff t_kill && t_h2_end && t_kill >= t_h2_end */
    int hold_unreturned;             /* 1 iff t_kill && !t_h2_end at zombie */
    unsigned long long hold_ns;      /* h2e - h1 when both present */
    unsigned long long lever_ns;     /* kill - h1 when both present (includes dispatch) */
    long long margin_ns;             /* h2e - kill; negative = hold-short */
    unsigned long long dispatch_ns;  /* kill - gone when both present (diagnostic) */
    unsigned mv;                     /* timer_order_violations() bits (diagnostic) */
};

/* The exit-file retune (docs/analysis/timer-timing-verifier-plan.md §3.4):
 * target lever <= alpha * (hold - B), alpha = 1/2, down only, floor 512,
 * never above the current count. */
#define TIMER_LEVER_ALPHA_NUM 1u
#define TIMER_LEVER_ALPHA_DEN 2u
#define TIMER_EXIT_FILES_FLOOR 512u
#define TIMER_RETUNE_MAX 3

static inline struct timer_timing timer_timing_eval(int arm_mode, int d_phase,
                                                     unsigned long long d,
                                                     unsigned long long h1,
                                                     unsigned long long h2a,
                                                     unsigned long long h2q,
                                                     unsigned long long cf,
                                                     unsigned long long gone,
                                                     unsigned long long h2e,
                                                     unsigned long long kill,
                                                     unsigned long long b)
{
    struct timer_timing t;

    t.hold_short = (kill && h2e && kill >= h2e) ? 1 : 0;
    t.hold_unreturned = (kill && !h2e) ? 1 : 0;
    t.hold_ns = (h2e && h1 && h2e > h1) ? h2e - h1 : 0;
    t.lever_ns = (kill && h1 && kill > h1) ? kill - h1 : 0;
    t.margin_ns = (h2e && kill) ? (long long)h2e - (long long)kill : 0;
    t.dispatch_ns = (kill && gone && kill > gone) ? kill - gone : 0;
    t.mv = timer_order_violations(arm_mode, d_phase, d, h1, h2a, h2q, cf,
                                  gone, h2e, b);
    return t;
}

/* The retuned descriptor count for the next plant, from a measured
 * hold-short plant: floor(cur * (alpha * (hold - B)) / lever), clamped to
 * [TIMER_EXIT_FILES_FLOOR, cur].  cur is returned unchanged when there is
 * nothing to measure, when the lever is already at/under the target, or
 * when cur is at the floor. */
static inline int timer_lever_retune(int cur, unsigned long long hold_ns,
                                     unsigned long long lever_ns,
                                     unsigned long long b_ns)
{
    unsigned long long target;
    unsigned long long n;

    if (cur <= (int)TIMER_EXIT_FILES_FLOOR)
        return cur;
    if (!hold_ns || !lever_ns || hold_ns <= b_ns)
        return cur;
    target = (hold_ns - b_ns) * TIMER_LEVER_ALPHA_NUM / TIMER_LEVER_ALPHA_DEN;
    if (!target || lever_ns <= target)
        return cur;
    n = (unsigned long long)cur * target / lever_ns;
    if (n < TIMER_EXIT_FILES_FLOOR)
        n = TIMER_EXIT_FILES_FLOOR;
    if (n >= (unsigned long long)cur)
        return cur;
    return (int)n;
}

/* The next arm for a retry, from the plant's explicit verdict:
 *
 *   d -> h1   the d arm failed and the plant did not observe a pre-exchange
 *             'D': its premise (the reader queues) is absent on this device.
 *   d -> d    the pre-exchange 'D' was observed; retry the arm whose request
 *             is queued behind the read.
 *   h1 -> d   only on the arm-side class (the second hold was never stamped)
 *             with a pre-exchange 'D' observed: the d arm's earlier queue
 *             placement can rescue; a cover or t4 failure is shared, so the
 *             retry stays h1.
 *   otherwise the arm is unchanged.
 *
 * Pure, so the state machine is host-tested without the tool. */
static inline int timer_arm_next(int cur, int outcome, int d_phase)
{
    if (cur == TIMER_ARM_D)
    {
        if (outcome == TIMER_PLANT_OK || outcome == TIMER_PLANT_RETRY_OTHER ||
            outcome == TIMER_PLANT_TERMINAL)
            return cur;
        if (d_phase != TIMER_D_PHASE_PRE)
            return TIMER_ARM_H1;
        return cur;
    }
    if (cur == TIMER_ARM_H1)
    {
        if (outcome == TIMER_PLANT_ARM_NOT_STAMPED &&
            d_phase == TIMER_D_PHASE_PRE)
            return TIMER_ARM_D;
        return cur;
    }
    return cur;
}

#endif /* TIMER_ARM_MODE_H */
