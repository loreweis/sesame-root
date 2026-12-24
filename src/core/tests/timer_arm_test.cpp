/* Host test for the ordered release's arm verdict, the d arm's phase gate and
 * the core_state hardening helpers (docs/analysis/timer-h1-arm-plan.md,
 * timer-d-arm-phase-check-plan.md, timer-core-state-d-hardening-plan.md): the
 * TIMER_ARM parser, the explicit verb/noun names, the pure next-arm selector,
 * the phase probe/arm gate, the stat-line parser and the core_state verdict.
 * No device, no timer.c dependency. */
#include "arm_mode.h"
#include "stat_line.h"

#include <cstdio>
#include <cstring>

namespace {
int failures;

void check(bool cond, const char *what)
{
    if (!cond) {
        std::fprintf(stderr, "FAIL: %s\n", what);
        ++failures;
    }
}

bool is(int got, int want) { return got == want; }
} // namespace

int main()
{
    int m = -1;

    check(timer_arm_parse("d", &m) == 0 && m == TIMER_ARM_D, "parse d");
    check(timer_arm_parse("D", &m) == 0 && m == TIMER_ARM_D, "parse D");
    check(timer_arm_parse("h1", &m) == 0 && m == TIMER_ARM_H1, "parse h1");
    check(timer_arm_parse("H1", &m) == 0 && m == TIMER_ARM_H1, "parse H1");
    check(timer_arm_parse("x", &m) != 0, "parse x refuses");
    check(timer_arm_parse("h2", &m) != 0, "parse h2 refuses");
    check(timer_arm_parse("d ", &m) != 0, "parse trailing space refuses");
    check(timer_arm_parse(nullptr, &m) != 0, "parse null refuses");
    check(timer_arm_parse("d", nullptr) != 0, "parse null out refuses");
    check(std::strcmp(timer_arm_name(TIMER_ARM_D), "d") == 0, "name d");
    check(std::strcmp(timer_arm_name(TIMER_ARM_H1), "h1") == 0, "name h1");
    check(std::strcmp(timer_arm_name(7), "d") == 0, "name defaults to d");

    check(std::strcmp(timer_d_phase_name(TIMER_D_PHASE_NONE), "none") == 0,
          "phase none");
    check(std::strcmp(timer_d_phase_name(TIMER_D_PHASE_PRE), "pre") == 0,
          "phase pre");
    check(std::strcmp(timer_d_phase_name(TIMER_D_PHASE_POST), "post") == 0,
          "phase post");
    check(std::strcmp(timer_kill_reason_name(TIMER_KILLED), "killed") == 0,
          "kill killed");
    check(std::strcmp(timer_kill_reason_name(TIMER_KILL_NO_ARM), "no-arm") == 0,
          "kill no-arm");
    check(std::strcmp(timer_outcome_name(TIMER_PLANT_OK), "ok") == 0,
          "outcome ok");
    check(std::strcmp(timer_outcome_name(TIMER_PLANT_ARM_NOT_STAMPED),
                      "arm-not-stamped") == 0,
          "outcome arm-not-stamped");

    /* d mode: stay d only when the plant observed a pre-exchange 'D';
     * otherwise the d arm's premise is absent and the retry is h1. */
    check(is(timer_arm_next(TIMER_ARM_D, TIMER_PLANT_ARM_NOT_STAMPED,
                            TIMER_D_PHASE_NONE),
             TIMER_ARM_H1),
          "d: no D -> h1");
    check(is(timer_arm_next(TIMER_ARM_D, TIMER_PLANT_ARM_NOT_STAMPED,
                            TIMER_D_PHASE_POST),
             TIMER_ARM_H1),
          "d: post-only D -> h1");
    check(is(timer_arm_next(TIMER_ARM_D, TIMER_PLANT_ARM_NOT_STAMPED,
                            TIMER_D_PHASE_PRE),
             TIMER_ARM_D),
          "d: pre D stays d");
    check(is(timer_arm_next(TIMER_ARM_D, TIMER_PLANT_EXEC_SUCCEEDED_KILLED,
                            TIMER_D_PHASE_PRE),
             TIMER_ARM_D),
          "d: cover with pre D stays d");
    check(is(timer_arm_next(TIMER_ARM_D, TIMER_PLANT_EXEC_SUCCEEDED_KILLED,
                            TIMER_D_PHASE_POST),
             TIMER_ARM_H1),
          "d: cover with post D -> h1");
    check(is(timer_arm_next(TIMER_ARM_D, TIMER_PLANT_T4_AFTER_H1,
                            TIMER_D_PHASE_NONE),
             TIMER_ARM_H1),
          "d: t4 with no D -> h1");
    check(is(timer_arm_next(TIMER_ARM_D, TIMER_PLANT_OK, TIMER_D_PHASE_NONE),
             TIMER_ARM_D),
          "d: ok keeps d");
    check(is(timer_arm_next(TIMER_ARM_D, TIMER_PLANT_RETRY_OTHER,
                            TIMER_D_PHASE_NONE),
             TIMER_ARM_D),
          "d: retry-other keeps d");

    /* h1 mode: retry d only on the arm-side class with a pre-exchange D
     * observed; cover/t4/ok/retry-other stay h1. */
    check(is(timer_arm_next(TIMER_ARM_H1, TIMER_PLANT_ARM_NOT_STAMPED,
                            TIMER_D_PHASE_PRE),
             TIMER_ARM_D),
          "h1: arm not stamped + pre D -> d");
    check(is(timer_arm_next(TIMER_ARM_H1, TIMER_PLANT_ARM_NOT_STAMPED,
                            TIMER_D_PHASE_NONE),
             TIMER_ARM_H1),
          "h1: arm not stamped, no D -> h1");
    check(is(timer_arm_next(TIMER_ARM_H1, TIMER_PLANT_ARM_NOT_STAMPED,
                            TIMER_D_PHASE_POST),
             TIMER_ARM_H1),
          "h1: arm not stamped, post D -> h1");
    check(is(timer_arm_next(TIMER_ARM_H1, TIMER_PLANT_EXEC_SUCCEEDED_KILLED,
                            TIMER_D_PHASE_PRE),
             TIMER_ARM_H1),
          "h1: cover failure stays h1");
    check(is(timer_arm_next(TIMER_ARM_H1, TIMER_PLANT_T4_AFTER_H1,
                            TIMER_D_PHASE_PRE),
             TIMER_ARM_H1),
          "h1: t4 failure stays h1");
    check(is(timer_arm_next(TIMER_ARM_H1, TIMER_PLANT_OK, TIMER_D_PHASE_PRE),
             TIMER_ARM_H1),
          "h1: ok keeps h1");
    check(is(timer_arm_next(TIMER_ARM_H1, TIMER_PLANT_RETRY_OTHER,
                            TIMER_D_PHASE_PRE),
             TIMER_ARM_H1),
          "h1: retry-other keeps h1");

    /* Phase probe: PRE only from a clean exchange latch and a readable
     * non-yexec comm; every failure/ambiguity is POST (fail-closed)
     * (timer-d-arm-phase-check-plan.md). */
    check(is(timer_d_phase_probe(0, 0), TIMER_D_PHASE_PRE),
          "probe: clean + non-yexec -> pre");
    check(is(timer_d_phase_probe(0, 1), TIMER_D_PHASE_POST),
          "probe: yexec -> post");
    check(is(timer_d_phase_probe(0, -1), TIMER_D_PHASE_POST),
          "probe: comm read failed -> post");
    check(is(timer_d_phase_probe(1, 0), TIMER_D_PHASE_POST),
          "probe: exchange latched -> post");

    /* Arm gate: only the d arm on a proven pre-exchange D. */
    check(timer_d_arm_ok(TIMER_ARM_D, TIMER_D_PHASE_PRE) == 1,
          "arm ok: d + pre");
    check(timer_d_arm_ok(TIMER_ARM_D, TIMER_D_PHASE_POST) == 0,
          "arm ok: d + post refuses");
    check(timer_d_arm_ok(TIMER_ARM_D, TIMER_D_PHASE_NONE) == 0,
          "arm ok: d + none refuses");
    check(timer_d_arm_ok(TIMER_ARM_H1, TIMER_D_PHASE_PRE) == 0,
          "arm ok: h1 never arms the d hold");
    check(timer_d_arm_ok(TIMER_ARM_H1, TIMER_D_PHASE_POST) == 0,
          "arm ok: h1 + post refuses");

    /* Core_state verdict and its names (timer-core-state-d-hardening-plan
     * §6). */
    check(is(timer_core_state_outcome(0, 0), TIMER_PLANT_ARM_NOT_STAMPED),
          "core: no arm -> arm-not-stamped");
    check(is(timer_core_state_outcome(0, 1), TIMER_PLANT_ARM_NOT_STAMPED),
          "core: no arm, crash flag irrelevant -> arm-not-stamped");
    check(is(timer_core_state_outcome(1, 0), TIMER_PLANT_CRASH_NOT_RELEASED),
          "core: arm, no crash -> crash-not-released");
    check(is(timer_core_state_outcome(1, 1), TIMER_PLANT_EXEC_SUCCEEDED_CRASH),
          "core: arm + crash -> exec-succeeded-crash");
    check(std::strcmp(timer_outcome_name(TIMER_PLANT_CRASH_NOT_RELEASED),
                      "crash-not-released") == 0,
          "outcome crash-not-released");
    check(std::strcmp(timer_outcome_name(TIMER_PLANT_EXEC_SUCCEEDED_CRASH),
                      "exec-succeeded-crash") == 0,
          "outcome exec-succeeded-crash");

    /* The stat-line parser: state and comm from one buffer (RC4). */
    {
        char st = 0, comm[32] = {0};

        check(timer_stat_parse("1234 (timer) D 1 2345 6789 0 -1", &st, comm,
                               sizeof comm) == 1 &&
                  st == 'D' && std::strcmp(comm, "timer") == 0,
              "stat: plain line");
        check(timer_stat_parse("12 (yexec) R 1 2", &st, comm, sizeof comm) ==
                      1 &&
                  st == 'R' && std::strcmp(comm, "yexec") == 0,
              "stat: yexec");
        check(timer_stat_parse("12 (my comm) S 1", &st, comm, sizeof comm) ==
                      1 &&
                  st == 'S' && std::strcmp(comm, "my comm") == 0,
              "stat: comm with space");
        check(timer_stat_parse("12 (a)b(c)) D 1", &st, comm, sizeof comm) ==
                      1 &&
                  st == 'D' && std::strcmp(comm, "a)b(c)") == 0,
              "stat: comm with parentheses");
        check(timer_stat_parse("12 (abcdefghijklmnopqrstuvwxyz) Z 1", &st,
                               comm, 8) == 1 &&
                  st == 'Z' && std::strcmp(comm, "abcdefg") == 0,
              "stat: long comm truncated");
        check(timer_stat_parse("12 yexec D 1", &st, comm, sizeof comm) == 0 &&
                  st == 0,
              "stat: missing parens refuses");
        check(timer_stat_parse("12 (timer) ", &st, comm, sizeof comm) == 0,
              "stat: missing state refuses");
        check(timer_stat_parse(nullptr, &st, comm, sizeof comm) == 0,
              "stat: null refuses");
    }

    /* Post-plant ordering invariants (plan §13): clean d and h1 plants, then
     * each violation bit. */
    {
        unsigned long long B = 20;

        check(timer_order_violations(TIMER_ARM_D, TIMER_D_PHASE_PRE, 100,
                                     5000, 120, 200, 250, 6000, 9000, B) == 0,
              "order: clean d plant");
        check(timer_order_violations(TIMER_ARM_D, TIMER_D_PHASE_PRE, 0, 5000,
                                     0, 0, 0, 6000, 0, B) == 0,
              "order: unarmed plant ignores arm checks");
        check((timer_order_violations(TIMER_ARM_D, TIMER_D_PHASE_POST, 100,
                                      5000, 120, 200, 250, 6000, 9000,
                                      B) &
               TIMER_ORDER_ARM_ON_POST) != 0,
              "order: arm on post D flags");
        check((timer_order_violations(TIMER_ARM_D, TIMER_D_PHASE_PRE, 0,
                                      5000, 120, 0, 0, 6000, 0, B) &
               TIMER_ORDER_NO_D) != 0,
              "order: arm without D flags");
        check((timer_order_violations(TIMER_ARM_D, TIMER_D_PHASE_PRE, 5000,
                                      5000, 120, 0, 0, 6000, 0, B) &
               TIMER_ORDER_D_AFTER_H1) != 0,
              "order: D after h1 flags");
        check((timer_order_violations(TIMER_ARM_D, TIMER_D_PHASE_PRE, 100,
                                      5000, 5000, 0, 0, 6000, 0, B) &
               TIMER_ORDER_ARM_AFTER_H1) != 0,
              "order: d arm after h1 flags");
        check((timer_order_violations(TIMER_ARM_D, TIMER_D_PHASE_PRE, 100,
                                      5000, 120, 100, 0, 6000, 0, B) &
               TIMER_ORDER_QUEUE_ORDER) != 0,
              "order: queue entry before arm flags");
        check((timer_order_violations(TIMER_ARM_D, TIMER_D_PHASE_PRE, 100,
                                      5000, 120, 0, 250, 6000, 9000, B) &
               TIMER_ORDER_QUEUE_ORDER) != 0,
              "order: crash without queue entry flags");
        check((timer_order_violations(TIMER_ARM_D, TIMER_D_PHASE_PRE, 100,
                                      5000, 120, 200, 200, 6000, 9000, B) &
               TIMER_ORDER_CRASH_BEFORE_QUEUE) != 0,
              "order: crash before queue entry flags");
        check((timer_order_violations(TIMER_ARM_D, TIMER_D_PHASE_PRE, 100,
                                      5000, 120, 200, 250, 4000, 9000, B) &
               TIMER_ORDER_EXCHANGE_BEFORE_H1) != 0,
              "order: exchange before h1 flags");
        check((timer_order_violations(TIMER_ARM_D, TIMER_D_PHASE_PRE, 100,
                                      5000, 120, 200, 250, 6000, 100, B) &
               TIMER_ORDER_H2_BEFORE_ARM) != 0,
              "order: second hold end before arm flags");
        check((timer_order_violations(TIMER_ARM_D, TIMER_D_PHASE_PRE, 100,
                                      5000, 120, 200, 250, 6000, 6010, B) &
               TIMER_ORDER_HOLD_SHORT) != 0,
              "order: hold ending before gone + B flags");
        check(timer_order_violations(TIMER_ARM_D, TIMER_D_PHASE_PRE, 100,
                                     5000, 120, 200, 250, 6000, 6020, B) == 0,
              "order: hold ending at gone + B is clean");
        check(timer_order_violations(TIMER_ARM_H1, TIMER_D_PHASE_PRE, 100,
                                     5000, 5010, 0, 0, 6000, 9000, B) == 0,
              "order: clean h1 plant");
        check((timer_order_violations(TIMER_ARM_H1, TIMER_D_PHASE_PRE, 100,
                                      5000, 4000, 0, 0, 6000, 9000, B) &
               TIMER_ORDER_H1_ARM_BEFORE_H1) != 0,
              "order: h1 arm before h1 flags");
    }

    /* The timing verifier: hold-short and hold-unreturned predicates and
     * the exit-file retune (docs/analysis/timer-timing-verifier-plan.md). */
    {
        unsigned long long B = 2000000ull;
        struct timer_timing t;

        /* kill < h2e: the hold was still held when the kill arrived. */
        t = timer_timing_eval(TIMER_ARM_H1, TIMER_D_PHASE_PRE, 0, 5000000,
                              5010000, 0, 0, 6000000, 9000000, 6500000, B);
        check(t.hold_short == 0, "timing: kill < h2e is not hold-short");
        check(t.hold_unreturned == 0, "timing: kill < h2e is not unreturned");
        check(t.hold_ns == 4000000ull, "timing: hold = h2e - h1");
        check(t.lever_ns == 1500000ull, "timing: lever = kill - h1");
        check(t.margin_ns == 2500000ll, "timing: margin = h2e - kill");
        check(t.dispatch_ns == 500000ull, "timing: dispatch = kill - gone");

        /* kill >= h2e: the hold returned before the kill (issue #60). */
        t = timer_timing_eval(TIMER_ARM_H1, TIMER_D_PHASE_PRE, 0, 5000000,
                              5010000, 0, 0, 6000000, 9000000, 9050000, B);
        check(t.hold_short == 1, "timing: kill >= h2e is hold-short");
        check(t.hold_unreturned == 0, "timing: kill >= h2e is not unreturned");
        check(t.margin_ns == -50000ll, "timing: negative margin on hold-short");
        check(t.lever_ns == 4050000ull, "timing: hold-short lever");
        t = timer_timing_eval(TIMER_ARM_H1, TIMER_D_PHASE_PRE, 0, 5000000,
                              5010000, 0, 0, 6000000, 9000000, 9000000, B);
        check(t.hold_short == 1, "timing: kill == h2e is hold-short");

        /* No kill (core_state has no t_kill): never hold-short. */
        t = timer_timing_eval(TIMER_ARM_D, TIMER_D_PHASE_PRE, 100, 5000000,
                              5010000, 0, 0, 6000000, 9000000, 0, B);
        check(t.hold_short == 0, "timing: no kill is not hold-short");
        check(t.hold_unreturned == 0, "timing: no kill is not unreturned");
        check(t.lever_ns == 0, "timing: no kill has no lever");
        check(t.margin_ns == 0, "timing: no kill has no margin");

        /* Missing h2e with a kill: the target died before the second hold
         * returned (hold-unreturned, fail closed, not retunable). */
        t = timer_timing_eval(TIMER_ARM_H1, TIMER_D_PHASE_PRE, 0, 5000000,
                              5010000, 0, 0, 6000000, 0, 6500000, B);
        check(t.hold_short == 0, "timing: missing h2e is not hold-short");
        check(t.hold_unreturned == 1, "timing: kill with missing h2e is unreturned");
        check(t.hold_ns == 0, "timing: missing h2e has no hold");
        check(t.lever_ns == 1500000ull, "timing: missing h2e still has lever");
        t = timer_timing_eval(TIMER_ARM_H1, TIMER_D_PHASE_PRE, 0, 5000000,
                              5010000, 0, 0, 6000000, 0, 0, B);
        check(t.hold_unreturned == 0, "timing: no kill no h2e is not unreturned");

        /* The model bits stay independent: h2e < gone + B flags in mv even
         * while kill < h2e keeps the hard predicate false. */
        t = timer_timing_eval(TIMER_ARM_H1, TIMER_D_PHASE_PRE, 0, 5000000,
                              5010000, 0, 0, 10000000, 9000000, 8500000, B);
        check(t.hold_short == 0, "timing: kill < h2e stays not hold-short");
        check((t.mv & TIMER_ORDER_HOLD_SHORT) != 0,
              "timing: mv carries the checker's hold-short bit");
    }

    {
        /* The retune: down only, floor 512, alpha 1/2 of (hold - B). */
        unsigned long long B = 2000000ull;

        check(is(timer_lever_retune(13000, 110000000ull, 136000000ull, B),
                 5161),
              "retune: V80 110/136 -> 5161");
        check(is(timer_lever_retune(13000, 132857000ull, 137340000ull, B),
                 6193),
              "retune: V80 132.8/137.3 -> 6193");
        check(is(timer_lever_retune(13000, 183535000ull, 283347000ull, B),
                 4164),
              "retune: V80 183.5/283.3 -> 4164");
        check(is(timer_lever_retune(13000, 110000000ull, 50000000ull, B),
                 13000),
              "retune: lever already under target is a no-op");
        check(is(timer_lever_retune(13000, 110000000ull, 1000000000ull, B),
                 702),
              "retune: scales down proportionally");
        check(is(timer_lever_retune(13000, 110000000ull, 2000000000ull, B),
                 512),
              "retune: clamps to the floor");
        check(is(timer_lever_retune(512, 110000000ull, 1000000000ull, B),
                 512),
              "retune: floor is sticky");
        check(is(timer_lever_retune(600, 10000000000ull, 100000000000ull, B),
                 512),
              "retune: floor applied from a small count");
        check(is(timer_lever_retune(13000, 2000000ull, 136000000ull, B),
                 13000),
              "retune: hold <= B is a no-op");
        check(is(timer_lever_retune(13000, 0, 136000000ull, B), 13000),
              "retune: zero hold is a no-op");
        check(is(timer_lever_retune(13000, 110000000ull, 0, B), 13000),
              "retune: zero lever is a no-op");
        check(is(timer_lever_retune(13000, 110000000ull, 50000000ull, B),
                 13000),
              "retune: never raised");
        check(TIMER_EXIT_FILES_FLOOR == 512u, "retune: floor constant");
        check(TIMER_RETUNE_MAX == 3u, "retune: cap constant");
    }

    if (failures != 0) {
        std::fprintf(stderr, "%d timer arm failures\n", failures);
        return 1;
    }
    std::puts("timer arm mode test passed");
    return 0;
}
