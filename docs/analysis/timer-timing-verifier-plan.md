# Timer route — timing verifier, adaptive exit lever, `timer.exit_files` and app surfacing (plan, 2026-12-21; decisions folded 2026-12-23)

**Status: approved for implementation 2026-12-23 (decisions settled; implementation in
progress).** **Scope update (2026-12-23, after review):** the optional profile field
`timer.exit_files` was removed before the test gate — with the editor deferred there is no
app path that sets it. Fixed-lever mode remains only through the diagnostic env
`TIMER_EXIT_FILES`; every reference to the profile field below is superseded and describes
the earlier draft. Level: **L** (attack-critical path: the plant/store gate in `src/timer/timer.c`;
cross Native↔Kotlin contract for a new terminal marker and the app's outcome/UI; optional
profile field `timer.exit_files`). The one-field document editor UI is **deferred** (2026-12-23):
the field stays in the schema/validator/native parser (hand-edited profiles and shipped goldens
can carry it), no app editor surface is built now. This plan is the follow-up to the issue #60
diagnosis
(`external/github_error_reports/6.6.127-android15-8-g9219fdbf541a-ab16467006-4k/README.md`):
on a vivo V80 6.6.127 every plant reaped and logged `write mode=…` but **no store landed**
(`enforce=1` on 6/6 SELinux plants) because the killer's `SIGKILL` arrived after the gate's
second hold had returned (`kill − h2e` = +3.5…+99.8 ms in 12/12 plants). The rendezvous miss is
deterministic from stamps the tool already records; today `run_plant()` still sets
`res->ok = 1` and `TIMER_PLANT_OK` on the reap.

**Settled by the operator (2026-12-23, all "A"):**

- `timer.exit_files` is the optional profile field (path `timer.exit_files`, decimal
  `0..=13000`; absent/`null` = **auto**, integer = **manual**). **Manual = fixed**: the tool
  uses exactly that value and never retunes; only auto retunes. The diagnostic env
  `TIMER_EXIT_FILES` also means fixed and overrides the profile.
- **Editor UI deferred (2026-12-23)**: no in-app `timer.exit_files` editor in this slice. The
  field remains in the schema/validator/native parser so a hand-edited external profile or a
  shipped measured golden can carry it. (When an editor returns it remains a one-field document
  edit, never an override layer: personal copy edited in place, bundled/builtin copied first,
  canonical rewrite, inline copy hint — §4.3 keeps that design as the deferred record.)
- Placement of the tuner: the adaptive retune is **native, parent-side in the timer tool**
  (`src/timer/arm_mode.h` pure policy + `timer.c` state); the UI carries only the log lines and
  the terminal timing outcome. The retune state is in-memory for the run, never written to the
  profile; the next boot starts from the profile/default.
- The **save-to-profile shortcut is deferred** (slice 2): with the retune in-memory and the
  editor deferred, a user-visible retune is not persisted in-app.

**Refined (2026-12-23):** the verifier keeps a single miss predicate — `hold_short` =
`t_kill && t_h2_end && t_kill >= t_h2_end` — and reuses the existing plant outcome
(`TIMER_PLANT_EXEC_SUCCEEDED_KILLED`); the five-value timing-class enum and the new
`TIMER_PLANT_HOLD_SHORT` outcome are dropped (§3.2). Arm-side and no-kill cases stay in the
existing arm state machine, and `t_kill && !t_h2_end` is not a miss (the target cannot become a
zombie before `h2e`, because its `exit_mm()` read waits on the hold). The check runs **at the
zombie point, before the burst**: a hold-short plant detected there is never sprayed or reaped
(the zombie is held like a burst miss), so it cannot reach the unplanted stale-node reap path
and the tuner can retune immediately; the post-reap check is only a backstop for incomplete
stamps (§3.3).

**Confirmed 2026-12-23 (§7 resolved):** retune constants **α = 1/2, floor 512, cap 3**
(`TIMER_RETUNE_MAX` bounds lever *changes* per run — same-boot plant retries are already safe
under `g_stage_attempts`; without the cap a noisy run would drift the lever to the floor
instead of failing closed); **core_state log-only** (retune enabled for `killable` only);
app outcome **`TimingMiss = 5`** + timing dialog/notification strings; **editor UI and
save-to-profile deferred**.

## 1. Problem

- `run_plant()` treats a successful reap as a successful store. A plant whose rendezvous missed
  (`t_kill ≥ t_h2_end`: the hold had already returned, so the exec thread's
  `mmap_read_lock_killable()` takes the free lock via the lockless trylock — no signal check —
  exec succeeds, `begin_new_exec` removes the timers, and `cleanup_timerqueue()` at reap finds
  an empty queue) still logs `write mode=…` and proceeds.
- Only slots with a readback (SELinux `enforce`, `panic_on_warn`, the child's uid round) notice
  the miss; slots with no readback (vr.ko tag clear, `fake_cred`) proceed as if the store landed.
  In issue #60 the tool burned 6 SELinux plants (2 plants per attempt) before parking with
  `verdict=2`, and three earlier boots died hard with no explanation.
- The order model already exists — `timer_order_violations()` in `src/timer/arm_mode.h`, the
  `mv=` stamp and the `order model-failed` line (from `2ecdbb61`), including
  `TIMER_ORDER_HOLD_SHORT` (`h2e < gone + B`, B = `TIMER_ORDER_B_US`, default 2 ms) — but it is
  **log-only** and never feeds `res->ok`, the retry path, or the terminal verdict.
- Per trigger the only useful magnitude lever in the current design is `TIMER_EXIT_FILES`
  (0–13000; defaults 13000 killable / 6000 core_state): the gate hold is at its 60000-VMA cap
  near `vm.max_map_count` and would only lose coverage if shortened. On the V80 the lever
  (`gone − h1` = 135–282 ms at 13000) outlasts the hold (`h2e − h1` = 108–188 ms); on the gated
  rigs it is 22–43 ms (13T) and 41–95 ms (POCO) against holds of 73–108 ms / 400–513 ms.

## 2. Goals and non-goals

**Goals**

1. Never mark a plant as stored when the recorded rendezvous stamps show the store could not
   have landed.
2. Recover automatically within the run when the miss is the lever-outlasts-the-hold class, by
   retuning `TIMER_EXIT_FILES` from the measured hold and lever (down only in this slice).
3. Keep readback ground truth authoritative where it exists (a direct contradiction between the
   timing predictor and a verified readback is logged and the readback wins).
4. Surface the outcome in the run log and in the app (terminal outcome code, dialog,
   notification, localized strings, export) so a retune-exhausted parked failure is not shown as
   a generic `verdict=2`.
5. Keep the critical-window rule: no new syscalls or logs in any actor (exec thread, killer,
   gate, locker, leader, observer); the verifier and the retune are parent-side, after the
   reap/zombie and outside the window.
6. Carry the optional profile field `timer.exit_files` (auto, or a fixed manual value) in the
   document format so a hand-edited profile or a shipped golden can seed the lever; no
   override layer, no migration surface. (The one-field editor UI is deferred, §4.3.)

**Non-goals**

- No sparse override / persisted edit layer, and no profile editor beyond the one
  `timer.exit_files` field (the old general editor stays deleted). No migration of old
  override data — there is none.
- No user-facing control for `gate.vmas`, the arm mode, the retune constants, or any other
  timing knob. The diagnostic env knobs stay lab-only, never app-set.
- No change to the hold mechanism, the killer's trigger, the arm semantics (`h1`/`d`), the
  spray, or CPU allocation.
- No change to the native GhostLock/DirtyFrag route or to the profile extractor (it never
  emits `timer.exit_files`: it is not an image fact).

## 3. Verifier design (native)

### 3.1 Inputs (all stamps already recorded in `g_stage_page`)

All times ns, already relative-printed as µs in `[stage]`:

- `t[4]` (`t4`, exec entered `execve`), `t_h1_end` (`h1`), `t_h2_arm` (`h2a`),
  `t_h2_queued` (`h2q`), `t_h2_end` (`h2e`), `t_kill` (`kill`), `t_leader_d` (`d`),
  `t_leader_gone` (`gone`), `t_exec_d` (`ed`), `t_crash_flag` / `t_crash_fault` (core_state),
  `d_phase`, `kill_reason`, `arm_stamped`, `sched_err`.
- `B = g_order_wait_b_ns` (default 2 ms, `TIMER_ORDER_B_US`; checker threshold only).
- `g_arm_mode` (killable: `h1` default / `d`), `TRIGGER`.

### 3.2 Pure verdict (new in `src/timer/arm_mode.h`, host-testable)

The verifier answers **one** question, because the only lever the run can move is the exit
file count:

```c
struct timer_timing {
    int hold_short;                  /* 1 iff t_kill && t_h2_end && t_kill >= t_h2_end */
    unsigned long long hold_ns;      /* h2e - h1 when both present */
    unsigned long long lever_ns;     /* kill - h1 when both present (includes dispatch) */
    long long margin_ns;             /* h2e - kill; negative = hold-short */
    unsigned long long dispatch_ns;  /* kill - gone when both present (diagnostic) */
    unsigned mv;                     /* timer_order_violations() bits (diagnostic) */
};
```

- **The predicate**: `hold_short = t_kill && t_h2_end && t_kill >= t_h2_end`. The second
  hold's mprotect returned at `h2e`, so the mmap write lock was free when the exec thread's
  read arrived (the pending signal does not stop the lockless trylock) and the read was
  granted — the issue #60 class, the only miss the exit-file retune can address.
- **No separate class enum**; the cases that would have been the other classes already have
  homes and are not restated here:
  - *no hold* (`arm-not-stamped`): an arm-side outcome, already in `plant_outcome` /
    `kill_reason`. Also `t_kill && !t_h2_end` is not a miss: on the failure path the target's
    `exit_mm()` takes the non-killable `mmap_read_lock` on the old mm, which the second hold
    owns until `h2e`, so the task cannot become a zombie (or be reaped) before `h2e` is
    stamped. By reap time a hold that ran has returned; a hold that never ran is the existing
    arm outcome.
  - *no kill* / *killer-missing* / *t4-after-h1*: the existing `kill_reason` and
    `timer_plant_outcome` classes and `timer_arm_next()`.
  - *arm-side violations* (`t4 >= h1`, `h2a >= h1`, d-phase, `h2q`): the existing
    `timer_order_violations()` / `mv=` model check and the arm states; the verifier does not
    duplicate them (the model stays a logged diagnostic, as now).
- `ed` (`t_exec_d`) stays diagnostic only (a fast aborted wait can return `-EINTR` without the
  observer sampling `D`); `B` (`TIMER_ORDER_B_US`) stays the checker threshold for the
  existing `h2e < gone + B` bit; the hard predicate uses the exact `t_kill` stamp.
- **Reuse the existing plant outcome**: a hold-short plant reports
  `TIMER_PLANT_EXEC_SUCCEEDED_KILLED` ("kill sent, the read still acquired") — the same fact
  the `CLD_EXITED` branch already classifies — so no new `timer_plant_outcome` value and no
  new `timer_arm_next()` entry: the existing transition leaves the arm unchanged for it.

### 3.3 Acceptance flow in `run_plant()` / `stage_write()`

**The flow (killable trigger — the only one with a killer/`t_kill`):**

1. `wait_zombie(T)` returns and `si.si_code == CLD_KILLED` (the killable-kill exit). The
   spray threads created before the release are still waiting on the burst; nothing has been
   sprayed or reaped yet.
2. **Early check, at the zombie point, before the burst.** Placed right after the existing
   `wait_zombie` + zombie log line (`[stage] plant … zombie …`) and the `si_code` check, and
   before the `g_burst` release. Evaluate `timer_timing` on the shared page. Both stamps are
   already final: `t_h2_end` is stamped before the target can exit — on the abort path its
   `exit_mm()` takes the non-killable `mmap_read_lock` on the old mm, which the second hold
   owns until `h2e` (the gated logs show the zombie 4–15 ms after `h2e` on the POCO and
   ~140 ms on the 13T) — and `t_kill` is stamped before the killer's `tgkill` that kills it.
   - `hold_short == 1` → **fail closed here**: set `g_burst`/`g_stop_spray`/`g_burst2`, join
     the spray threads (the observer was already stopped and joined just after `wait_zombie`),
     `trace_stop()`, log
     ```
     [verify] plant%d timing-miss hold-short hold_us=%llu lever_us=%llu margin_us=%lld exit_files=%d
     ```
     and return a retryable result (`res->outcome = TIMER_PLANT_EXEC_SUCCEEDED_KILLED`, arm
     unchanged; `res->retry = 1`; `res->reaped = 0`; `g_held++`; `free(payload)`),
     **without spraying, without `waitpid(T)` and without `plant_kill_group(T)`**. The zombie
     is held exactly like a burst miss; the plant's helpers expire on the per-plant
     generation; `cleanup_timerqueue()` is never entered for this plant, so the unplanted
     stale-node path cannot run at all. The tuner retunes (auto) or the stage retries the
     fixed value (manual) on the next plant.
   - `hold_short == 0` → fall through to the existing burst/spray/reap flow unchanged (the
     hit-gated reap and the burst-miss hold-zombie path are untouched).
3. **Backstop, after `waitpid(T)` and before `res->ok = 1` / `write mode=…`.** Evaluate
   `timer_timing` again (covers a zombie whose stamps were incomplete at step 2):
   - `hold_short == 0` → `res->ok = 1; res->outcome = TIMER_PLANT_OK; res->reaped = 1;` as
     today; log `[+] plant%d write mode=…` unchanged. No new log on the healthy path.
   - `hold_short == 1` → `res->reaped = 1`; do not log `write mode=…`; reject (retry/retune).
     The reap already ran here; that is safe because `hold_short` means the lock was free at
     the read, the exec succeeded, and the successful exec removed the timers — the same fact
     the existing `CLD_EXITED` branch relies on, so `cleanup_timerqueue()` is a no-op.
4. **Readback probe** (only where a store could have happened — i.e. after a reap,
   `res->reaped == 1`; the early path in step 2 rejects without calling it because no store
   can have landed):

   ```c
   typedef int (*stage_probe_fn)(void *ctx); /* 1 = landed, 0 = not, -1 = unavailable */
   static int stage_write(unsigned long long target, int mode, const char *what,
                          unsigned char *raw, struct plant_res *out,
                          stage_probe_fn probe, void *probe_ctx);
   ```

   - On a rejected plant with `res->reaped == 1`: if `probe` exists and returns 1, accept the
     plant (log `[verify] plant%d readback=landed (timing predictor contradicted; readback
     wins)`) and return 0. Ground truth wins; this also measures the predictor's false-positive
     rate in the field.
   - Otherwise retry (existing `g_stage_attempts` budget), applying the retune first (§3.4).
   - Callers with an immediate readback pass it: `selinux` (`read_enforce() == 0`),
     `panic_on_warn` (`read_panic_on_warn() == 0`). Callers without one pass `NULL`:
     `vrko_clear` (tag clear), `fake_cred`, `fake_uid` (the child's verified-repair round is
     the check; a hold-short plant is retried instead of feeding a guaranteed dirty uid).
   - When the retry budget is spent (or the lever is at its floor and cannot satisfy the
     verifier), emit one terminal line before returning failure:
     ```
     [!] timing: hold-short, retune exhausted (hold_us=%llu lever_us=%llu exit_files=%d)
     ```
     (auto; the manual/fixed form is in §3.4; stable prefix `[!] timing:` for the app — §4.1)
     and return −1 so the caller's existing stage failure / `park_forever()` follows.

**Core_state trigger:** there is no killer and no `t_kill`; its zombie is the `CLD_DUMPED`
branch, so the early step 2 does not apply and `hold_short` is always 0 with `t_kill` unset.
Core_state keeps its existing outcome machine and `timer_order_violations()` checks; the
verifier only logs there in this slice (no retune, §3.4).

### 3.4 Adaptive exit lever (retune)

State: parent-side globals, reset per run (the process is fresh per run). The starting value
and whether the lever may move are decided at profile load (§4.3):

- **auto** (`timer.exit_files` absent or `null`, and no `TIMER_EXIT_FILES` env): `g_exit_files`
  starts at the compiled per-trigger default (killable 13000, core_state 6000), `g_exit_fixed
  = 0`; the retune below may lower it in-run.
- **manual** (`timer.exit_files = N`, a number, or the diagnostic env `TIMER_EXIT_FILES=N`): the
  tool uses exactly N, `g_exit_fixed = 1`; the verifier still classifies a timing miss and fails
  closed, but **never retunes** (manual = fixed, the settled decision). Env takes precedence
  over the profile.
- The tool logs which mode it runs in, e.g. `[+] exit lever: manual 4000 (fixed)` or
  `[+] exit lever: auto seed=13000 (retunable)`, before the first plant.

The forked target child reads `g_exit_files` at its exit-lever prep each plant (it is forked in
`run_plant` after the parent updates the value; verify in the implementation and rely on the
existing `[stage] … files=` prep count as the per-plant proof). Never raised in this slice;
`gate.vmas` untouched.

**CPU placement is a separate concern and is not a retune input.** `cpu_alloc`, `leader_away`
and the app's CPU hold already own placement (unchanged — a non-goal here). Both `hold` and
`lever` are measured after placement, so a different core class, frequency or WALT/`core_ctl`
state is reflected in the measurement and the formula self-corrects for it: the V80 shows
`hold` 108–188 ms and `lever` 137–284 ms at the same 13000 fds across plants, which is exactly
the variation the α = 1/2 headroom and the retune cap are for. Placement/arm failures keep
precedence and never retune the lever — shrinking `exit_files` cannot fix `t4 >= h1`,
`h2a >= h1`, a missing pre-exchange `D`, `SCHED_ERR_*` or layout-lost; those stay with the
existing arm state machine and `cpu_alloc`. A manual `timer.exit_files` seed is therefore
layout-dependent by nature (it is measured with the default placement; prefer auto if the
placement rules change) — noted in the schema/editor hint.

Retune applies only in **auto** (`!g_exit_fixed`). In manual/fixed mode a hold-short plant is
logged and retried with the same value while the stage budget lasts (the hold varies plant to
plant, so a value on the edge can still land); if no plant lands, the terminal
`[!] timing: hold-short, exit_files fixed at %d (hold_us=… lever_us=…)` line is emitted and
the stage fails closed. No silent change of a manual value.

On a verified hold-short with `hold_ns = h2e − h1` and
`lever_ns = kill − h1` (fallback `gone − h1` if `kill` is absent; both computed from the
stamps above):

```
target_lever = TIMER_LEVER_ALPHA * (hold_ns - B)        /* fraction of a new/fresh plant */
new_files    = floor(g_exit_files * target_lever / lever_ns)
new_files    = clamp(new_files, TIMER_EXIT_FILES_FLOOR, g_exit_files)
```

- Constants to approve: `TIMER_LEVER_ALPHA = 1/2` (target lever ≤ half the hold; 1/3 is the
  more conservative alternative), `TIMER_EXIT_FILES_FLOOR = 512` (do not drive the lever to
  zero: it must still cover the second hold's grant and the killer's dispatch), and a per-run
  retune cap `TIMER_RETUNE_MAX = 3`.
- V80 numbers for the record: hold 110 ms, lever 136 ms, 13000 files → target 55 ms → ~5200
  files; hold 188 ms, lever 282 ms → target 94 ms → ~4300 files.
- If `new_files < g_exit_files` by less than a small delta (already at/under target), no-op;
  if the lever is already at the floor and the class persists, emit the `[!] timing:` line and
  fail closed.
- Log once per retune (parent-side, after the zombie/early check or after the reap backstop):
  `[verify] retune exit_files %d->%d (hold_us=%llu lever_us=%llu margin_us=%lld)`.
- Sticky for the rest of the run; the next plant uses the new value and its `[stage] … files=`
  must show it. The retune is **not** written back to the profile or persisted across
  runs/boots: the durable control is the profile field `timer.exit_files` (manual), set by the
  user through the one-field editor or shipped in a measured golden (§4.3).
- Core state trigger: classification and the `[verify]` lines apply to it, but the automatic
  retune is **enabled for `killable` in this slice**; `core_state` stays log/verifier-only
  until its own device/QEMU gate (its crash-release ordering has its own invariants,
  `t_crash_flag > t_h2_queued`). The pure `timer_lever_retune()` is shared and host-tested.

### 3.5 No-window and safety rules

- Actors (exec thread, killer, gate, locker, leader, observer) are **not modified**; no new
  syscall or log between the carrier stamp and the walk. All verifier logging is in the parent
  after `wait_zombie` (the early check, where the existing `[stage]` zombie line already logs)
  or after `waitpid`/reap (the backstop); nothing is logged before `wait_zombie`.
- The early hold-short path never sprays and never calls `waitpid`: it holds the zombie like a
  burst miss (`g_held++`), the plant's helpers expire on the per-plant generation, and
  `cleanup_timerqueue()` is never entered for that plant — the unplanted stale-node path
  cannot run. The existing burst-hit gating on the store path is unchanged.
- `write mode=…` is logged only on acceptance; the reaped path keeps the existing
  `[+] plant%d reaped status=…` line.
- No new stamp is required; reuse `g_stage_page` fields. `stage_attempts` stays the outer
  budget; the retune cap bounds the extra plants.
- Readback probes are parent-side file reads (as `read_enforce` / `read_panic_on_warn` already
  are), outside the window.
- **The verifier is not a crash guard.** A step order that is crash-capable is already excluded
  by the existing fail-closed gates — the killer waits for `ESRCH` (de_thread done) and the
  second-hold arm stamp, the arm-side outcomes retry without killing, and the reap is gated on
  the payload hit. The class the verifier catches (`kill >= h2e`) is benign: the lock is free,
  the read is granted, exec succeeds and the timers are dequeued at exec, so the system stays
  up and the tuner gets to run. If a plant does panic the machine in spite of those gates (or a
  later stage does), no parent code runs — unchanged by this work, and the verifier adds no
  code to the actor window that could widen that surface.

## 4. App / UI design

The app already tails the timer log (`GhostlockUserService.tailTimerLog`), displays every line
on the log screen, and exports the log in the report. So the verifier lines (`[verify] …`,
`[!] timing: …`) are visible and exportable with **no log-screen change**; the UI work is the
terminal outcome and the user-facing failure text. The one-field `timer.exit_files` editor is
**deferred** (§4.3 keeps its design as the record).

### 4.1 Native↔Kotlin marker contract

- New native terminal line, emitted only when the tool gives up on a hold-short stage (auto:
  retune budget spent/floor reached; manual: the fixed value kept missing):
  `[!] timing: hold-short, retune exhausted (hold_us=… lever_us=… exit_files=…)` or
  `[!] timing: hold-short, exit_files fixed at N (hold_us=… lever_us=…)`.
  It precedes the caller's existing `[!] <stage> failed -- parking without reap (zombie held)`
  line.
- The app detects this line before the generic park match. Old apps keep mapping it to
  `ParkedFailure = 2` (the generic pattern still matches); new apps map it to a new code.

### 4.2 Kotlin changes

| file | change |
|---|---|
| `app/src/main/kotlin/com/sesame/app/shizuku/TimerVerdict.kt` | add `const val TimingMiss = 5`; in `of(line)` check `line.contains("[!] timing:")` before the generic `parking without reap` branch; update the doc comment |
| `app/src/main/kotlin/com/sesame/app/shizuku/GhostlockUserService.kt` | the `note` `when (outcome)` gains code 5: "timing rendezvous missed; automatic tuning ran out" (the log line `<b> timer verdict=5 (…)` is produced as today) |
| `app/src/main/kotlin/com/sesame/app/ui/GhostlockViewModel.kt` | the timer `when (code)` result line: `5 -> "result: timer route failed (timing rendezvous missed)"`; show a Notice dialog with the new timing title/message (instead of the generic reboot-first text); `finishRunStatus` picks `timer_notif_timing_text` for code 5 |
| `app/src/main/res/values/strings.xml`, `values-zh/strings.xml` | `timer_timing_title`, `timer_timing_message`, `timer_notif_timing_text` (en + zh); message: the write missed its timing window and automatic tuning ran out; reboot before retrying, and export the report if it repeats |
| `app/src/test/kotlin/com/sesame/app/shizuku/TimerVerdictTest.kt` | new cases: the `[!] timing:` line before the park line → 5; old-native log (no timing line) → 2; a timing line after the park line is not needed (first verdict wins); existing cases unchanged |
| `app/src/main/kotlin/com/sesame/app/data/RunLogStore.kt` / `AndroidGhostlockRepository.kt` (optional, slice 2) | append `timer.timing=hold-short` (and the final `exit_files`) to the run `meta` when the terminal `[!] timing:` line is seen, so exports carry it without grepping the log |
| `app/src/main/kotlin/com/sesame/app/ui/FieldLabels.kt`, `res/values/strings.xml`, `res/values-zh/strings.xml` | `"timer.exit_files"` → `field_timer_exit_files` (en + zh) so an import rejection names the field |
| `profile-core/src/main/kotlin/com/sesame/app/data/profile/Timer98260.kt` | `TimerBlock.exitFiles: Long?` (null = auto/absent) for typing/display |
| `tools/extract_rs/src/validate.rs` | `OPTIONAL_TIMER_KEYS = ["exit_files"]` in the timer key sets: `null` or integer `0..=13000`; absent stays valid |
| **Deferred** (editor UI, 2026-12-23) | `AndroidProfileConfigController.setTimerExitFiles`, the Parameters "Timer timing" card/dialog, editor tests and strings are NOT in this slice (§4.3 is the deferred design record) |

**UI explicitly not changed / not added**

- No control for `gate.vmas`, the arm mode, the retune constants, or any timing value other
  than `timer.exit_files`; no override layer; the old general profile editor stays deleted.
  The diagnostic env overrides (`TIMER_EXIT_FILES`, `TIMER_VERIFY`, …) stay lab-only and are
  never app-set.
- No new screen; the log screen shows the `[verify]`/`[!] timing:` lines as plain log lines.
  The only profile UI addition is the one card/dialog in Advanced → Parameters (§4.3).
- The existing "reboot first / one attempt per boot" gate is unchanged — a timing-miss park
  still leaves the boot dirty (`ParkedFailure` semantics), and the timing dialog says so.
- `rootedEvidence()` is unchanged; code 5 is a failure, never rooted.

### 4.3 Profile field `timer.exit_files` and the one-field document editor

**Editor deferred (2026-12-23).** The field and its schema/native/validator plumbing below are
implemented; the editor sub-section is the deferred design record and is **not** built in this
slice (no in-app control, no `setTimerExitFiles`, no Parameters card). Until it returns, a seed
is set by editing/importing a profile file or by shipping a measured golden; the in-run auto
retune needs no user input.

**The field (settled 2026-12-23).**

- Path: `timer.exit_files` — optional under the `timer` block (`timer { … exit_files = null }`,
  JSON `"timer": { …, "exit_files": 4000 }`). Absent or `null` = **auto**; an integer =
  **manual**. Range `0..=13000`, decimal. The extractor never emits it (not an image fact);
  existing profiles and goldens are unchanged when the key is absent
  (`ship_golden_profiles.py --check` unaffected; a measured golden may carry it later).
- Semantics (provenance order: env `TIMER_EXIT_FILES` > profile number > compiled default):
  - auto: compiled per-trigger default (13000 killable / 6000 core_state) seeds the lever and
    the verifier may retune it down in-run (§3.4);
  - manual (or env): the exact value, fixed — no retune; the verifier still classifies a miss
    and fails closed (§3.4).
- Plumbing: `tools/extract_rs/src/validate.rs` (`OPTIONAL_TIMER_KEYS`, `check_keys`, null or
  0..=13000); `PROFILE_SCHEMA.md` (+`_ZH`) `timer` block; `src/timer/profile_fields.h/.c`
  (`timer_keys` + `opt_u64` into `exit_files` + `has_exit_files`; `null`/absent clears it);
  `src/timer/timer.c` (mode selection, `g_exit_fixed`, log line); `Timer98260.TimerBlock`
  (`exitFiles: Long?`); `FieldLabels` (`timer.exit_files` → new string). The shared
  `src/core/profile/json_profile.cpp` does not descend into `timer` and needs no change;
  `ProfileTransport.render` passes the document field through untouched.

**The editor — a document edit, never an override layer (settled).**

There is no in-app profile editor today (deleted in `5530aae4`); this adds exactly one field
surface. The document is the only state: no persisted edit layer, no merge, no migration.

- **Active source = personal (imported) copy**: read `filesDir/profiles/imported_profile.conf`,
  parse entries with the bundled include resolver, find the running release's entry (a
  list-form document stays a list and every other release's entry is preserved), set
  `timer.exit_files` to the value or `null`, render canonically (`HoconSupport.render`), run
  the existing `verifyProfile` gate, and replace the copy atomically
  (`ExternalProfileStore.writeImportedProfile`: temp + fsync + rename). On rejection nothing is
  written and the dialog reports the `timer.exit_files` error through the localized label.
- **Active source = bundled asset or hand-picked builtin**: take that release's document
  (includes resolved), apply the same single-field edit, render it as a self-contained HOCON
  document, verify, write it as the personal copy, clear `PrefBuiltinRelease`/`forcedSelection`
  and select External — the same transactional pattern as `selectExternalProfile` (if the
  candidate rejects, no copy is created and the bundled/builtin selection is unchanged).
- **Canonical rewrite (settled)**: saving renders the document from the parsed tree, so
  comments, blank lines and formatting of the original imported file are lost; the copy becomes
  app-owned and self-contained. The original file on the SD card is never modified.
- **Only that field changes**: the rendered result may differ from the input only at
  `timer.exit_files` (test asserts the map diff); all other keys, values and other-release
  entries are unchanged.
- **Way back**: the existing "Clear external profile" action deletes the personal copy and
  reverts to the bundled/builtin document (the edit is discarded).

**UI placement (Advanced → Parameters).**

- A single **"Timer timing"** card in the existing Parameters screen, shown only when the
  active resolved document carries a `timer` block (no timer route → no card).
- The card shows the source (bundled / builtin / personal copy, the screen's existing source
  state) and the field state: `Exit work: Auto (default)` when absent/`null`, or
  `Exit work: Manual: N` when set.
- **Edit…** opens one dialog: `Auto | Manual` segmented control; Manual reveals the numeric
  field (0–13000, hint naming the compiled default 13000/6000); Save / Cancel; when the source
  is bundled/builtin the dialog carries the inline hint **"Saving creates your personal copy of
  this profile"** (settled: no separate confirmation dialog). A successful save shows a toast
  and the card/source updates; an invalid or rejected value shows the field error and leaves
  the document and selection untouched. "Reset to auto" saves `null`.
- Editing is not a run-time action: the change applies to the next timer run (no reboot
  required for a profile change; the usual one-attempt-per-boot rule is unrelated).
- Strings (en + `values-zh`): `field_timer_exit_files`, the card/dialog labels (title, auto,
  manual, value hint, save, cancel, reset-to-auto), the copy hint, the saved toast and
  validation messages.

## 5. Tests and gates

- **Native host**: `timer_arm_test` extended for `timer_timing` (`hold_short` true on
  `kill >= h2e`, false on `kill < h2e`, missing `t_kill` / `t_h2_end`, missing `gone`, `ed`
  ignored, `B` carried in `mv`) and `timer_lever_retune` (the V80 vectors, floor clamp, no-up,
  already-target no-op, `B` subtraction, zero inputs); `timer_profile_test` for the
  `timer.exit_files` parse (absent,
  `null`, integer, out-of-range rejected, `has_exit_files` set only for a number) and the mode
  precedence (env > profile number > compiled default); `make -C src ghostlock` 0 warnings;
  `make -C src lint-tidy` exit 0; `make -C src native-host-tests` all targets.
- **Extractor validator**: `cargo test --release --offline` with cases for
  `timer.exit_files` null / 0 / 13000 / out-of-range / wrong type and for an absent key still
  valid; existing timer profiles and goldens unchanged.
- **App**: `:app:testDebugUnitTest` — `TimerVerdictTest` (new cases §4.2); existing suite.
  Offline `assembleDebug` (JDK 25); both string files compile. (Editor tests are deferred
  with the editor UI.)
- **QEMU**: on the gated killable Images (13T 6.6.66, POCO 6.1.138) and the core_state Image
  (diting 5.10.236), run the timer `fake` with the verifier on: every healthy plant classifies
  OK, no retune fires, the chain still completes (no regression), and no contradiction line
  appears. Force the miss path with a diagnostic-only `TIMER_GATE_VMAS=4000` (tiny hold) to see
  `[verify] … timing-miss`, the retune log, and eventually `[!] timing:` + park; on the early
  path confirm the hold-short plant logs the `[verify]` line at the zombie point with **no**
  `[tax] HIT frag`, no `reaped`, no `write mode=` and a held zombie, and that the actor syscall
  sequence is unchanged. Confirm the healthy plants' zombie/reap lines are byte-comparable to
  today (same `[stage]` fields, `mv=0`, no `[verify]` line).
- **Auto vs manual gate**: on a gated Image, a profile without `timer.exit_files` logs the
  auto mode and retunes on the diagnostic tiny hold; a profile with `timer.exit_files = 4000`
  logs `manual 4000 (fixed)`, uses 4000 in `[stage] … files=`, and never logs
  `[verify] retune`; a manual value that misses emits the terminal `[!] timing: … exit_files
  fixed at N` line and parks without changing the value. The profile document is what the
  timer actually receives (`timer-profile.json` carries `"exit_files": 4000`).
- **Device**: a fresh-boot run on a gated rig with the diagnostic tiny hold (lab build only)
  to observe the retune on real hardware; and, once the exact V80 `boot.img` is in hand, a
  store-gated run showing `[verify] retune exit_files 13000->…` followed by landing
  (`enforce=0`, child `uid=0`, handoff ok), plus a manual `timer.exit_files` run with the
  retune silent.
- **Logs/no-window audit**: diff shows no change in the exec/killer/gate/locker/observer
  functions; `[stage]` line fields unchanged; `[verify]` lines only after `wait_zombie` or
  after reap (never inside the window).

## 6. Risks and mitigations

- **Predictor false positive** (a store lands despite `kill >= h2e`, e.g. another writer held
  the lock): readback probes win and log the contradiction; no-readback slots are retried and
  can be logged as misses without a store; `TIMER_VERIFY=0` (diagnostic env, never app-set)
  disables the verifier for an A/B.
- **Retune overshoot / oscillation**: down-only, α headroom (1/2, or 1/3), floor 512, cap 3,
  sticky per run; lever never raised by the retune. The per-plant `files=` in `[stage]` proves
  the applied value.
- **Interaction with arm escalation**: arm outcomes (`h1`/`d`) keep precedence; only a
  hold-short miss retunes; burst misses and `exec succeeded` stay as today.
- **Version skew**: new app + old native never sees code 5 (timing line absent); old app + new
  native falls back to code 2 via the generic park match. Both are safe; tests cover both.
- **Core-state retune**: deferred pending its own gate; classification only, so no behaviour
  change there in this slice.
- **Plant cost**: a first hold-short miss on a new device costs the time to spawn one plant
  and see its zombie (the early check skips the burst and the reap), then retunes; auto is
  per-run, so the next boot pays one retune again unless the user (or a shipped golden) sets
  `timer.exit_files` manually to the value that landed — the profile field is the durable path
  (§4.3). Each early-rejected plant leaves one held zombie, the same as a burst miss.
- **Out-of-order crash risk**: covered in §3.5 — the verifier runs only between plants and adds
  nothing to the actor window; the crash-capable orders are the existing fail-closed gates'
  business, and the hold-short path is benign and never reaped.
- **Manual wrong value**: manual = fixed, so a too-large value parks the boot after the stage
  retries (fail-closed with the timing outcome) and a too-small value can miss the other edge
  (read arrives before the hold is granted). Mitigation: the dialog hints the compiled default
  and range; the auto mode remains the default for every shipped profile that does not set
  the field.
- **Editor writes the document**: canonical rewrite loses comments/formatting of the imported
  source (settled and hinted in the dialog); the bundled asset is never modified; the original
  SAF file is never touched; a rejected candidate leaves the copy and selection untouched
  (transactional test). The editor surface is exactly one field — no override layer to migrate
  or drift.
- **Profile/schema compatibility**: the field is optional; absent stays valid and existing
  profiles/goldens are byte-identical. An old build's validator has no `OPTIONAL_TIMER_KEYS`
  entry and rejects any profile that carries the key as an unknown key, so the validator,
  native tool and app changes ship together; profiles without the key remain valid for old
  builds.

## 7. Decisions (resolved 2026-12-23)

1. **Retune constants confirmed**: α = 1/2, floor = 512, cap = 3. `TIMER_RETUNE_MAX` bounds
   lever *changes* per run (same-boot plant retries are safe under `g_stage_attempts`); without
   it a noisy run would drift the lever to the floor instead of failing closed.
2. **Core-state log-only in this slice** (retune enabled for `killable` only).
3. **App outcome `TimingMiss = 5`** + timing dialog/notification strings (as proposed).
4. **Editor UI deferred**: the retune state is in-memory for the run and never written to the
   profile; with auto retune no user input is needed, so the one-field editor surface
   (`setTimerExitFiles`, Parameters card/dialog) is not built now. The `timer.exit_files` field
   stays in the schema/validator/native parser for hand-edited profiles and shipped goldens.
5. **Save-to-profile shortcut deferred** (slice 2, depends on the deferred editor).

## 8. Files to change (implementation, after approval)

- **Verifier/tuner (native)**: `src/timer/arm_mode.h` — `struct timer_timing`,
  `timer_timing_eval()`, `timer_lever_retune()`, host-testable constants (no new outcome enum;
  reuses `TIMER_PLANT_EXEC_SUCCEEDED_KILLED`); `src/timer/timer.c` — verifier call at the
  zombie point (before the burst) and the backstop call after reap, `stage_write()` probe
  parameter, retune state/log, `[verify]` and `[!] timing:` lines, per-run retune counter,
  `g_exit_fixed`/mode log; `src/core/tests/timer_arm_test.cpp`,
  `src/core/tests/timer_profile_test.cpp` — vectors for eval/retune/outcome and field/mode
  parsing.
- **Profile field (schema/native/app plumbing)**: `tools/extract_rs/src/validate.rs`
  (`OPTIONAL_TIMER_KEYS`, `check_keys`, range); `src/timer/profile_fields.h/.c`
  (`has_exit_files`, optional `exit_files`); `profile-core/.../Timer98260.kt`
  (`TimerBlock.exitFiles`); `app/src/main/kotlin/com/sesame/app/ui/FieldLabels.kt`; docs
  `docs/kernel_profiles/PROFILE_SCHEMA.md` + `_ZH`; Rust validator tests. No extractor
  emission; no bundled profile rewrite; `ship_golden_profiles.py --check` unchanged.
- **Deferred (editor UI)**: `domain/repository/ProfileConfigController.kt`,
  `data/AndroidProfileConfigController.kt` (`setTimerExitFiles`), `ui/AdvancedUI.kt`
  (Parameters card/dialog), controller/editor unit tests — not part of this slice (§4.3 is the
  deferred design record).
- **App outcome/UI**: `app/src/main/kotlin/com/sesame/app/shizuku/TimerVerdict.kt`,
  `GhostlockUserService.kt`, `ui/GhostlockViewModel.kt` (dialog/notification/result line),
  `app/src/test/kotlin/com/sesame/app/shizuku/TimerVerdictTest.kt` (and the optional
  `meta` slice).
- **Docs after implementation**: update the issue #60 memo's "what would change the verdict"
  and the timer route docs.

## 9. Rollback

Native: revert the `arm_mode.h` / `timer.c` / `profile_fields.*` commits (behavior on healthy
plants is identical to today; the only new behavior is on a detected miss and on a profile
carrying the optional field). App: revert the Kotlin/string commits (old apps treat the new
native `[!] timing:` line as generic `ParkedFailure`; a profile carrying `timer.exit_files`
would be rejected by an old validator, so the app/validator/native ship together, and profiles
without the key are unaffected). No editor surface ships in this slice, so no document-writing
path is added. No data or profile migration.
