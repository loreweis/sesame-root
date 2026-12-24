# vr.ko tag clear — one policy, two write vehicles (unification plan)

**Status 2026-11-29. L-level (attack path): IMPLEMENTED and gated (see §12 for the implementation
record).** This is the follow-up to the PD2507 evidence:
[`VR-KO.md`](../../../VR-KO.md) §4–§6 and the two QEMU labs under
`external/port/vivo-pd2507-z10turbo-plus-2026-11-29/qemu-vrko/` and `…/qemu-timer/`.

> **Update 2026-12-21 — flags-only clear applied.** The design below records the original
> two-write policy. The second write at `(child_task+0x2c)&~7` = `task+0x28` has been removed:
> that word is `thread_info.cpu` on 6.x and `thread_info.scs_sp` on 5.10
> (`CONFIG_SHADOW_CALL_STACK=y`), while the single 8-byte zero write at `task+0x0`
> (`thread_info.flags`) already clears tag A (`+0x4` on 6.1, `+0x6` on 6.6/6.12) and the
> `TIF_SYSCALL_TRACEPOINT` bit that gates the module's `sys_exit` kill handler; the surviving
> tag B at `+0x2c` is never evaluated. `vrko_targets` now has only `flags_word`;
> `VRKO_CLEAR_TAGB_FAILED` and `VR_TAG_B_OFF` (`src/core/profile/macros.h`) are gone. Validated
> in QEMU on PD2507, iQOO 12, 6.12.58 X300 Pro BSP and 5.10.246 forced-on; mechanism and record:
> [`VR-KO.md`](../../../VR-KO.md) §4.1 and `external/port/vrko-tagfix-qemu-2026-12-21/`.

## 1. Problem

The vr.ko per-task tag clear exists in exactly one of the two code paths that need it:

- **GhostLock backend** — inline in W2b
  (`src/core/session/backend/cve_2026_43499_backend.cpp:427-495`): `probe_vr_module()`
  (`:55-90`), the Auto/On/Off decision, then two writes — 8 zero bytes at `child_task+0`
  (`TASK_THREAD_INFO_FLAGS_OFF`, `src/core/kernel/target.h:102`) and at
  `(child_task+0x2c)&~7` (`VR_TAG_B_OFF`, `src/core/profile/macros.h:10`) through the route's
  `attack_write<M>`.
- **Timer engine** (`src/timer/timer.c`) — **nothing**. It never reads
  `GHOSTLOCK_VRKO_TAG_CLEAR`; its generated stage script carries only
  `VRKO_SELINUX_BLOCK='auto'` (`timer.c:1765`), the 5.10-only `/proc/vrp` block, a no-op here.

The timer route is the only route this Image has. On 2026-11-29 the real CVE-2026-98260 tool was
run against the exact PD2507 Image with vr.ko active (`E1`, `qemu-timer/`): the exploit works, and
**vr.ko kills the victim in both endgames** — the default one at the `setuid(0)` return, and the
fake (handoff) one at the child's first report syscall, before the worker fork. The module's cred
hook only evaluates an untagged task; **tags are sticky**, so the module never clears a tagged
task and the exploit's own clear is the only escape. The GhostLock tail survives only because W2b
cleared the victim before W2.

This is the drift a shared implementation prevents: same probe, gate, offsets, failure rule and
reason strings, one place to keep correct.

## 2. Goals

1. One C implementation of the **policy**: `/proc/modules` probe (fail-closed), kernel-major gate,
   Auto/On/Off resolution, target plan, reason strings, all-or-nothing failure status.
2. Both callers **fail closed**: a clear failure stops the round before any credential change; the
   victim is never woken into a `(0,1)` state.
3. The user's tri-state choice reaches the timer path (today it reaches only the C++ backend).
4. Tests: a host unit test for the policy, and the existing QEMU timer lab as the end-to-end gate
   for the timer vehicle.

## 3. Non-goals

- Unifying the **write vehicles** (`attack_write<M>` vs `stage_write`/`run_plant`), the task
  discovery (perf leak vs trace cred leak), the retry loops, the logging sinks, or the two
  binaries (the timer must stay a standalone static C binary delivered over Shizuku).
- The SELinux-block countermeasure (`/proc/vrp`), which is dead on this generation.
- A byte-granular write vehicle: the 8-byte windows and their `flags`/`cpu` collateral stay as
  they are.
- Changing On-at-major-5 semantics: today On forces the writes with a warning; keep that unless
  decided otherwise (see §9).

## 4. Design — `src/core/vrko/{vrko_tag.h,vrko_tag.c}` (C11, no deps)

Both builds already compile C sources (`C_SRCS := core/profile/json.c` for the native build;
`TIMER_SRC` includes `core/profile/json.c`), so the module is added to both lists and the header is
`extern "C"` for the C++ caller.

```c
enum { VRKO_AUTO = 0, VRKO_ON = 1, VRKO_OFF = 2 };

struct vrko_probe { int readable; int present; };   /* unreadable => present = 1 */
struct vrko_decision {
    int clear;            /* effective */
    int recommended;      /* present && major >= 6 */
    int major;
    const char *reason;   /* "auto-no-module" | "auto-kernel-major" |
                             "auto-recommended" | "user-on" | "user-off" */
};
struct vrko_targets { unsigned long long flags_word, tag_b_word; };

int  vrko_mode_parse(const char *s);                     /* on/1/true, off/0/false, else Auto */
void vrko_scan_modules(FILE *f, struct vrko_probe *p);   /* testable; the probe below opens it */
void vrko_probe_modules(struct vrko_probe *p);           /* /proc/modules; fopen fail => present=1 */
int  vrko_major_from_release(const char *release);       /* "6.6.127-…" -> 6 */
struct vrko_decision vrko_decide(int mode, int major, const struct vrko_probe *p);
void vrko_plan(unsigned long long task, struct vrko_targets *t);

/* write_zero: 0 ok, -1 fail.  Writes flags_word first, then tag_b_word; stops at the
 * first failure.  Returns VRKO_CLEAR_OK / VRKO_CLEAR_FLAGS_FAILED / VRKO_CLEAR_TAGB_FAILED. */
enum { VRKO_CLEAR_OK = 0, VRKO_CLEAR_FLAGS_FAILED = 1, VRKO_CLEAR_TAGB_FAILED = 2 };
int vrko_clear(const struct vrko_targets *t,
               int (*write_zero)(void *ctx, unsigned long long addr, const char *what),
               void *ctx);
```

Semantics to preserve exactly:

- **Probe**: a `/proc/modules` line whose first two chars are `v`/`V`,`r`/`R` and whose third char
  is a space or `_` (same as `probe_vr_module`). `fopen` failure ⇒ `readable=0, present=1`
  (assume loaded, clear under Auto).
- **Decision**: `recommended = present && major >= 6`; On ⇒ clear always, Off ⇒ never, Auto ⇒
  recommended. The reason strings are byte-identical to today's log values.
- **Plan**: `flags_word = task + 0x0`, `tag_b_word = (task + 0x2c) & ~7ULL`. The header documents
  the BTF basis (`thread_info.flags@0`, tag A at `+0x6`, tag B in padding at `+0x2c`, `cpu@0x28`)
  and the hard rule: **never write at `+0x2c`** (its 8-byte window reaches `__state` at `+0x30`),
  and never run this on a 5.x kernel (`+0x28` is `scs_sp` there).
- **Clear**: write flags first, then tag B; no read-back (none exists). A partial result means the
  task is `(0,1)` — fatal at its next syscall return — so the caller must not wake/release it.

## 5. Call-site changes

### 5.1 GhostLock backend (W2b)

- Replace `probe_vr_module`/the mode switch/the two requests with `vrko_probe_modules` +
  `vrko_decide` + `vrko_plan` + `vrko_clear`; the callback wraps
  `attack_write<M>(session, WriteRequest::make(addr, WriteMode::Zero, 1), what)`.
- Keep the existing log line
  (`vr.ko tag clear: mode=… recommended=… effective=… kernel_major=… probe=… reason=…`) and the
  user-override warning; feed them from `vrko_decision`.
- **Fail closed**: on `VRKO_CLEAR_*FAILED`, log, retire the victim and return a retryable round
  failure (`VictimRound::Failed`/`Retry`); do **not** enter W2a. Today the code only warns and
  proceeds, which can end in the module killing the child during W2 verification.
- `capture_vr_module` stays where it is (it runs before the writes when `present`).
- `runtime_config`'s `parse_vr_ko_mode` becomes a thin wrapper over `vrko_mode_parse` (same
  accepted strings).

### 5.2 Timer engine (both endgames)

Add a helper in `timer.c`:

```c
static int vrko_clear_child(unsigned char *raw);   /* plan+clear on g_child_task */
```

- Call it once `g_child_task` is known and the plant has captured `V`, **before any credential
  write**:
  - default endgame: before `run_plant(R + CRED_UID_OFF, 1, 0, &r, raw)` (`timer.c:3538`);
  - fake endgame: before `stage_write(g_child_task + OFF_TASK_CRED, 2, "fake_cred", …)`
    (`timer.c:3561`).
- The callback wraps `stage_write(addr, 0, what, raw, NULL)`, which already retries
  `g_stage_attempts` inside the plant.
- On failure: log, **do not write the go byte**, and park per the tool's existing contract
  (`park_forever("tag clear failed")`; failed plants already park without reaping). The child is
  paused, so a `(0,1)` state never reaches a syscall return.
- Mode: parse `--vr-tag-clear <auto|on|off>` (new option next to `--profile`), with
  `GHOSTLOCK_VRKO_TAG_CLEAR` as a fallback so one preference feeds both binaries. Major comes from
  the profile release via `vrko_major_from_release`.
- Log in the timer's own format, e.g.
  `vr.ko tag clear: mode=… recommended=… effective=… major=… probe=… reason=…` and
  `[+] tags cleared` / `[!] tag clear failed (phase=flags|tagB) -- parking`.

### 5.3 App plumbing

`GhostlockUserService.kt:325` already builds the timer argv (`--profile`, `--handoff-targets`,
`mode`). Append `--vr-tag-clear <vrKoTagClear.wire>` from the same preference the native backend
uses (`AndroidGhostlockRepository.kt:1935` sets the env for the C++ path). This is the only app
change; the preference UI stays as is.

## 6. Failure policy (both callers)

- A clear failure is a **round failure**, not a warning. Retire the victim without releasing it.
- A partial clear (`flags` landed, `tagB` failed) is the dangerous state; it must never be woken.
- Neither vehicle can verify the write (the route reports the walk, the timer plant reports the
  plant; both can be "clean but unwritten"). The only verification remains the child's report /
  death. Do not add a claim the code cannot make.

## 7. Tests and gates

- **Host unit test** `vrko_tag_test` (C11, `HOST_CC`), added to `NATIVE_HOST_TESTS`:
  - `vrko_mode_parse`: on/1/true, off/0/false, auto/empty/garbage;
  - `vrko_scan_modules` on temp files: `vr …`, `vklp …`, `vr_x …`, `vr` alone, `Vr …`;
  - `vrko_decide`: present/absent × readable/unreadable × major 5/6 × Auto/On/Off, including the
    unreadable ⇒ assumed-present case and the exact reason strings;
  - `vrko_plan`: `task` odd/even low bits → `+0` and `(task+0x2c)&~7`;
  - `vrko_clear`: callback records order/addresses, fails on demand, verifies stop-on-first-
    failure and the three return codes.
- **Build gates**: `make -C src ghostlock` (0 warnings), `make -C src lint-tidy`,
  `make -C src native-host-tests`, `make -C src timer`.
- **Attack-path gates** (CLAUDE.md): `tools/cmp_disasm.py` (per-target instruction counts), the
  diting vr.ko smoke (Auto-no-module path, `E2` no module), and a PD2507 device gate when one
  exists.
- **QEMU end-to-end** (`qemu-timer/`): rebuild the tool, then
  - `verify`: expect `[child] woke uid=0 euid=2000`, `[child] setresgid(0)=0`, then
    `[child] setuid(0)=0 resuid=0/0/0` and the shell exec — no `scheduling while atomic`;
  - `fake`: expect `[fake] child uid=0 euid=0; forking worker`, the ksud stand-in run, and no
    `child report missing`;
  - both with `vr.ko tag clear: … effective=1 reason=auto-recommended` in the log.
- The before-state is recorded in `qemu-timer/excerpts/timer-{verify,fake}-killed.txt`; the
  after-state becomes the new excerpts.

## 8. Files touched

| file | change |
|---|---|
| `src/core/vrko/vrko_tag.h`, `vrko_tag.c` | new shared policy module |
| `src/Makefile` | `C_SRCS += core/vrko/vrko_tag.c`; `TIMER_SRC += …`; `vrko_tag_test` in `NATIVE_HOST_TESTS` |
| `src/core/session/backend/cve_2026_43499_backend.cpp` | W2b uses the module; fail closed |
| `src/core/session/runtime_config.h/.cpp` | `parse_vr_ko_mode` wrapper over `vrko_mode_parse` |
| `src/timer/timer.c` | `--vr-tag-clear` + env fallback; `vrko_clear_child()` in both endgames; fail-closed park |
| `app/src/main/kotlin/com/sesame/app/shizuku/GhostlockUserService.kt` | pass `--vr-tag-clear` from the preference |
| `src/core/tests/vrko_tag_test.cpp` (or `.c`) | host unit test |
| docs | this plan; a short implementation record under the session/KB after the gate |

## 9. Open decisions

1. **On at major 5**: keep the current force-with-warning semantics (this plan), or make On refuse
   below 6 (safer, changes the UI contract). Recommendation: keep, unless the operator prefers
   refuse.
2. **Timer cost**: the clear adds two plant cycles; a failed clear parks (reboot is the tool's
   cleanup). Accept, or attempt a single-write variant? Two 8-byte windows cannot be merged;
   accept.
3. **CPU-0 pinning** for the `+0x28` window is a later, separate policy item; not in this change.
4. **Should the timer also clear in `shell` mode?** The shell endgame also `setuid(0)`s, so yes
   (treat `shell` like `verify`); `leak`/`ids`/`probe`/`build` do not credential-change and need
   no clear.

## 10. Rollout

Plan approval → implement the shared module + host test → refactor W2b (fail closed) → port the
timer call sites + argv plumbing → build/lint/tests → `qemu-timer` verify/fake → `cmp_disasm` +
diting smoke → PD2507 device gate when available. No commits or pushes without the operator's
explicit ask.

## 11. What would falsify this

- If a clear-failure round still reaches W2/cred writes in either path, the fail-closed plumbing
  is wrong.
- If the timer `verify` run still dies at the `setuid(0)` return with `effective=1`, the shared
  plan/targets are wrong (offsets or task pointer), not the policy.
- If the timer `fake` run dies at the first report with the clear logged, the pointer-write ordering
  is wrong (clear must precede the mode-2 write).
- If the diting smoke changes behavior with no module present, the Auto probe/gate regressed.

## 12. Implementation record (2026-11-29)

Landed as designed, with one plumbing addition the plan did not name.

**What changed**

| file | change |
|---|---|
| `src/core/vrko/vrko_tag.h`, `vrko_tag.c` | the shared policy as specified: `vrko_mode_parse`/`vrko_mode_name`, `vrko_major_from_release`, `vrko_scan_modules`/`vrko_probe_modules` (name captured for the module copy; unreadable ⇒ present), `vrko_decide` (same reason strings), `vrko_plan`, `vrko_clear` (flags then tag B, stop on first failure). The legacy `-DVR_TAG_B_OFF` override is still honoured. |
| `src/core/session/backend/cve_2026_43499_backend.cpp` | W2b uses the shared probe/decision/plan/clear; the local `VrProbe` is now `vrko_probe`; the capture manifest is unchanged (`probe_needed` now carries `present`). A failed clear logs the phase, writes `X` to retire the victim, and returns `VictimRound::Failed` — not `Retry`: a clear failure is treated like a W2 failure (the round cannot root), so the run fails closed instead of proceeding to the handoff without root. |
| `src/core/session/runtime_config.h` | `parse_vr_ko_mode` is a thin wrapper over `vrko_mode_parse`; `static_assert`s pin the enum values. |
| `src/timer/timer.c` | `--vr-tag-clear <auto\|on\|off>` (also `--vr-tag-clear=…`), `GHOSTLOCK_VRKO_TAG_CLEAR` fallback, `g_vrko_mode`, `vrko_clear_child()` before the default endgame's plant loop (covers `verify` and `shell`) and before the fake endgame's `stage_write(…, "fake_cred")`; on failure it parks without the go byte. |
| `src/Makefile` | module in `C_SRCS`, `TIMER_SRC`/`TIMER_HDR`, `vrko_tag_test` in `NATIVE_HOST_TESTS`, and in `HOST_ATTACK_DATAFLOW_SOURCES` (see the note below). |
| `src/core/tests/vrko_tag_test.cpp` | new host test: parser, major, scan vectors, the decision matrix with exact reasons, the two targets, and write order/stop-on-failure. |
| `app/.../IGhostlockUserService.aidl`, `GhostlockUserService.kt`, `ShizukuExploitRunner.kt`, `AndroidGhostlockRepository.kt` | `runTimer` gained `in String vrTagClear`; the service appends `--vr-tag-clear <wire>` to the tool argv; both repository call sites pass `vrKoTagClear.wire`. The AIDL change is new relative to §5.3: the service process runs as uid 2000 and cannot read the app's private preference, so the value must ride the existing Binder call. App and service ship together and Shizuku restarts a UserService whose `version` differs. |

**Gates**

- `make -C src native-host-tests` — all green, including `vrko_tag_test` and `runtime_config_test`.
- `make -C src ghostlock` — zero warnings (also when `vrko_tag.c` was forced to recompile);
  `make -C src timer` — clean; `make -C src lint-tidy` — exit 0.
- App: `:app:assembleDebug` BUILD SUCCESSFUL (versionCode 982). The packaged `libtimer.so` is the
  stripped build and carries `--vr-tag-clear`, `auto-recommended` and the tag-clear logs.
- `tools/cmp_disasm.py` HEAD-vs-current (baseline built from a clean HEAD worktree with the same
  ONDK): `owner_thread`/`waiter_thread`/`consumer_thread`/`do_kernel5_fake_lock_route` are
  instruction-count identical (annotation-only shifts); `run_main_route_threads` and the two
  `multicast_*` symbols are the documented control misses (absent from **both** binaries).
  `do_one_write` grew 720 → 736 B in all four instantiations. Read further, not waved through:
  a normalized branch analysis shows the identical branch sequence with every in-function target
  shifted exactly +16 bytes, and the body differs only by one extra callee-saved register
  (one `str`/`ldr` pair and register renumbering) — LTO register allocation perturbed by the new
  TU, no CFG or operation-set change.
- `qemu-timer` against the exact PD2507 Image with vr.ko active, two fresh boots per endgame (n=2; every clear landed on the first plant attempt):
  - `verify`: `vr.ko tag clear: mode=auto … effective=1 reason=auto-recommended`, both plants land,
    `setuid(0)=0 errno=0 resuid=0/0/2000`, payload `uid=0 euid=0`, `TIMER exited=1` — the
    `setuid(0)` kill of `excerpts/timer-verify-killed.txt` is gone.
  - `fake`: tags cleared before the pointer write, child `uid=0 euid=0`, worker forked and exited 0,
    `stage tail: enforce=0`, parent parked by design (`TIMER timeout`).
  - Evidence: `external/port/vivo-pd2507-z10turbo-plus-2026-11-29/qemu-timer/excerpts/timer-{verify,fake}-cleared.txt`.

**Decisions taken**

- `On` below major 6 keeps the force-with-warning semantics (the timer logs the same warning; the
  native keeps its existing one).
- The timer pays two extra plant cycles per run; measured in the excerpts (~2× the spray per
  clear). Accepted.
- The fail-closed victim retire writes `X` rather than leaving it blocked: any teardown wakes the
  task anyway, and on a *partial* clear the module's kill at that wake is the expected cost of the
  failure, not a new hazard. `release_victim_spin` is not needed — a failed clear can only happen
  before the spin is armed.
- CPU-0 pinning for the `+0x28` window remains a separate item; the existing n=2 evidence and
  these two runs show the wake path repairs `cpu`.

**Still open**

- Real-device gate: no PD2507 unit exists here (E1). The cabled diting run would exercise only the
  Auto-no-module path (the changed code is skipped once `effective=0`), and installing build 982 on
  the rig is the operator's call.
- `make -C src host-attack-dataflow-test` **does not compile at HEAD**: `backend_dataflow_test.cpp:54`
  passes four arguments to the three-argument `Pipeline::run`. Proven pre-existing in a clean HEAD
  worktree. The module was added to that target's sources so the harness links once its call site is
  updated; fixing the harness is its own change.
