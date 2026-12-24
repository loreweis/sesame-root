# Timer route — the runtime slide's low 21 bits (physical-load misalignment) in the site scans (plan, 2026-12-21)

**Status (2026-12-21): operator-approved and implemented; QEMU gate passes on 5.10.236, 5.10.246,
6.1.138, 6.6.66, 6.12.69 and 6.18.21 (aligned control, `text_offset` misalignment sweep and
random KASLR boots). Device gate (issue #61 Y03 build) open.** Level: **L** (attack-critical path:
the timer scanners select the victim pointer, the fake-mode task pointer and `g_slide`; `src/timer/
timer.c`). No profile, extractor or wire-format change.

**Source:** GitHub issue [`Haoyu-UT/sesame-root#61`](https://github.com/Haoyu-UT/sesame-root/issues/61)
comment `7903685894` — vivo Y03 (`V2333C`, MT6769), kernel
`5.10.246-android12-9-00032-gc8d19ae79d9f-ab15925918`, app 1.2+1166. The report archive and the
memo are filed at
`external/github_error_reports/5.10.246-android12-9-00032-gc8d19ae79d9f-ab15925918/`
(`ghostlock-report-20261221-120742.zip`, commit `84b61c7` in the root repo).

Baseline: fork `external/ghostlock-app` at `3eefc310` (2026-12-21).

## 1. Current state and baseline

The issue's title points at `tracefs open errno=13`; that is only the post-failure diagnostic read
(`log_trace_file()`). All four complete runs die at `[-] base calibration failed` with:

```text
[base] diag raw=57344 d0=7 d1=7 made=512 pid_recs=1083 kmem_recs=1027
       low21_hits=0 size_hits=512 both=0 want_low21=0x7b618 want_size=264
[base] diag sample low21=0xfb618 req=264 alloc=264
[base] made=512 slab_recs=0 pfns=16 best=0 count=0
[-] base calibration failed
```

The 512 records are the 512 `timer_create()` `k_itimer` allocations (`bytes_req = bytes_alloc =
264`), all at call-site low21 `0xfb618`, while the profile's static site
(`timer.sites.timer.offset = 0x27b618`) has low21 `0x7b618`. Delta `0x80000` mod 2 MiB, identical
on all four boots; the low 12 bits match (`0x618`).

**Mechanism (arm64, `arch/arm64/kernel/head.S`, ACK 5.10.246 in `external/ack-5.10.246`).**

- `primary_entry`: `adrp x23, __PHYS_OFFSET; and x23, x23, MIN_KIMG_ALIGN - 1` — `x23` starts as
  the page-aligned physical load address of `_text` modulo 2 MiB (`MIN_KIMG_ALIGN = SZ_2M`).
- `__primary_switched`: `orr x23, x23, x0` with `kaslr_early_init()`'s 2 MiB-aligned offset (or
  `x0 = 0` under `nokaslr` — the misalignment low bits stay).
- `__create_page_tables` maps the kernel at `KIMAGE_VADDR + x23`; `__relocate_kernel` adds `x23`
  to every relocated pointer.

So runtime kernel VA = link VA + `slide`, where `slide = kaslr_offset | (phys_load & 0x1fffff)`.
The profile encodes the link-time image (`image_base` + static offsets) and the timer scanners
compare `(record.call_site & 0x1fffff)` against the static low21, which assumes
`slide & 0x1fffff == 0`. Every previously measured device and QEMU boot had a 2 MiB-aligned load,
so the assumption held.

**Affected code (`src/timer/timer.c`).**

| site | today | misaligned effect |
|---|---|---|
| `scan_timer_allocs()` `:1202`, filter `:1215` | `(site & 0x1fffff) == TIMER_SITE_LOW21` | drops all 512 timer records → `slab_recs=0` |
| `calibrate_base()` `:1868`, scan call `:1913` | passes `NULL` for `first_site`; never records a slide | base calibration returns 0 |
| `plant_base()` / `scan_timer_allocs()` in `run_plant()` `:4844` | same low21 filter on the exec thread's 4096 timers | `recs=0` → `plant1 victim not captured` |
| `g_slide = site0 - STATIC_TIMER_SITE` `:4912` | correct once a record is found (full `x23`) | not reached |
| `scan_task_allocs()` `:1280`, filter `:1292` | `(site & 0x1fffff) == COPY_PROCESS_LOW21` | fake stage's `task_recs=0` |
| `leak_cred()` `:5695` | calls `scan_task_allocs()` **before** `run_plant()` sets `g_slide` | slide must be discovered at calibration |
| `diag_task_scan()` `:1319`, `log_calibration_records()` `:1813` | static low21 in the diagnostics | `low21_hits=0` |

`profile_fields.c` already derives the full static site: `out->kb.static_timer_site =
image_base + timer_offset` (`:419`), with `image_base = 0xffffffc008000000` and `timer_offset =
0x27b618`. `TIMER_MATCH_BITS = 21`, `TIMER_MATCH_MASK = 0x1fffff` (`:14-15`). `task_alloc` stores
only `low_bits = 0x126544`, which is sufficient as a filter once `slide & 0x1fffff` is known.

**Reproduction on QEMU (verified 2026-12-21, scratch run in `/tmp/issue61-qemu`).** QEMU 10.2.1
honours the arm64 Image header `text_offset` field (u64 at offset 8). Patching it from `0` to
`0x80000` on the 5.10.236 diting Image (`external/test-kernels/5.10.236-…/Image-…`) and running
`scripts/qemu-timer-run.sh` with the bundled profile in `leak` mode (`nokaslr`, isolating the
physical component) reproduces the exact signature:

```text
[base] diag ... low21_hits=0 size_hits=512 both=0 want_low21=0x7bd00 want_size=264
[base] diag sample low21=0xfbd00 req=264 alloc=264
[base] made=512 slab_recs=0 pfns=17 best=0 count=0
[-] base calibration failed
```

`0xfbd00 = 0x7bd00 + 0x80000`. The aligned Image (`text_offset = 0`) is the control.

## 2. Goals and non-goals

**Goals**

1. Discover the boot's `slide` deterministically from the calibration trace without assuming
   `slide & 0x1fffff == 0`, and apply its low 21 bits to every site-low21 comparison in the timer
   tool.
2. Keep the aligned-device path unchanged: when the existing strict filter matches, the code takes
   the same branch with `slide_low21 = 0` and produces the same pointers and logs.
3. Fail closed: if the relaxed bootstrap cannot name a single plausible site unambiguously, base
   calibration fails as today. Never pick a site by bare plurality without validation.
4. No change to the critical window: no new syscalls, logs or timing changes between a carrier's
   waiter stamp and the PI walk. The new scan and its logs run in `calibrate_base()`, after
   `trace_stop()`, before any plant.

**Non-goals**

- No profile, extractor or schema change (`timer.match_bits` stays 21; `task_alloc.low_bits` stays
  21 bits; `timer.sites.timer.offset` stays the full static offset).
- No new profile field or runtime-measurement channel; the slide comes from the trace records the
  tool already reads.
- No change to `scan_cred_allocs()` (it has no site-low21 filter), the linear-map base vote, the
  plant/write primitives, the entry/W3/handoff code, or any non-timer route.
- Not fixing `tracefs open errno=13` (the diagnostic opens) and not changing what the diagnostics
  log on aligned devices beyond adding the discovered slide.

## 3. Design

### 3.1 Definitions and invariant

- `STATIC_TIMER_SITE = g_kbuild->static_timer_site = image_base + timer.sites.timer.offset`
  (already present; `0xffffffc00827b618` for this device).
- `g_slide` (already present): the full boot displacement `x23 = site0 - STATIC_TIMER_SITE`.
  It applies uniformly to every kernel static symbol: runtime VA = static VA + `g_slide`.
- New `g_slide_low21 = g_slide & 0x1fffff` (starts `0`, set once at calibration). Every low21
  comparison uses `expected_low21(static_low21) = (static_low21 + g_slide_low21) & 0x1fffff`.
  This is algebraically equivalent to the current comparison when `g_slide_low21 == 0`, and exact
  modulo 2 MiB otherwise (the only ambiguity is a 2 MiB alias, the same strength as today's
  low21 filter).

`slide` is a single 64-bit constant per boot; every genuine timer allocation record carries the
identical full `call_site`. One correct record determines the slide exactly — the slide itself is
read, never inferred. What is inferred is *which records are the timers*: the candidate set can in
principle contain a foreign same-size allocation, so selecting the site is a vote over record
multiplicity (§3.2), not a proof.

### 3.2 Bootstrap at calibration

`calibrate_base()` runs in this order:

1. **Strict pass (today's path).** Call `scan_timer_allocs()` with the current
   `expected_low21(TIMER_SITE_LOW21)` (initially `g_slide_low21 = 0`) and capture `first_site`.
   If it finds records (`c > 0`), proceed exactly as today (`g_slide_low21` stays 0; `run_plant()`
   later sets `g_slide` from `first_site`). This is every device that works today.
2. **Relaxed bootstrap (only when the strict pass found 0 records and `STATIC_TIMER_SITE != 0`).**
   Re-scan the same raw buffer for candidates:
   - `pid == getpid()` (the calibration thread), same kmem record field acceptance as
     `scan_timer_allocs()` (size at `i+16`, `i+24` or `i+32` — covers the 6.18 layout — equals
     `TIMER_ALLOC = timer.object_size`);
   - `site` and `ptr` pass `is_kernel_ptr()` (`(v >> 48) == 0xffff`);
   - the candidate's slide `s = site - STATIC_TIMER_SITE` is plausible:
     `s != 0`, `s < (1ULL << 52)` (generous arm64 KASLR+misalignment bound, no VA_BITS/page-size
     constant baked in), and `(s & 0xfff) == 0` — `adrp __PHYS_OFFSET` page-aligns the physical
     misalignment, so `site` and `STATIC_TIMER_SITE` always share their low 12 bits;
   - count candidate records per distinct `site` (bucket cap 16; overflow counts as ambiguous).
3. **Selection (`timer_slide_pick()`, pure, host-tested) — a dominance vote on *which records are
   the timers*.** The alignment/range filter above is a hard invariant (a genuine slide is
   `x23 = (__PHYS_OFFSET & 0xfff...0) | 2 MiB-aligned offset`, so `s & 0xfff == 0` always); it
   removes impossible records but cannot rule out a real same-size allocation from another call
   site. Because candidates can contain false positives, selecting the timer site is an inference
   — a vote on multiplicity — not a proof. The vote never estimates the slide: once a site is
   selected, the slide is read from its `call_site` by exact subtraction. Rules over the surviving
   site buckets:
   - **exact corroboration:** a unique bucket with `count == made` (the number of successful
     `timer_create()` calls this loop performed) and `count >= 4` is accepted;
   - **dominance over the runner-up:** otherwise the top bucket is accepted if `count >= 4` (the
     same floor `calibrate_base()` already requires for the base histogram) and `count >= 2 *
     second_count`, where `second_count` is the largest count among the other surviving buckets
     (0 if none). This is a relative margin, not an absolute share: fragmented false positives
     (e.g. top 50 %, next 10 %, the rest spread over many small sites) must not veto a clear
     plurality, while two comparable sites (e.g. per-call foreign allocations of the same size at
     512 vs 512, or 50 % vs 40 %) fail closed;
   - otherwise (close runners-up, equal counts, bucket-cap overflow) fail closed and log the
     bucket table. Two comparable competing sites cannot be resolved by any vote.
   **Measured false-positive rate (2026-12-21).** On the vivo Y03 (4 runs) and the QEMU
   reproducer (diting 5.10.236), `size_hits == made == 512` every time and every size-264 record
   carries one site: 0/512 false candidates. The same-pid kmem records that are *not* timers are
   real: `kmem_recs=1027` includes ~515 non-264 allocations the syscall makes alongside the
   `k_itimer` object (diagnostic samples: 80/80, 296/320, 4096/4096), and the size filter excludes
   them. The remaining false-positive source is a kernel path (or an IRQ attributed to our pid)
   that allocates an object of exactly `timer.object_size` in the window; none is known on 5.10
   GKI, its rate is kernel-dependent and unmeasured, and it is the reason for the vote and the
   fail-closed comparable-count case. Parse artifacts need a 4-byte pid match, two kernel-pointer
   fields, an exact 64-bit size match and the low-12 alignment in one window; none was observed.
4. On acceptance: `g_slide = s`, `g_slide_low21 = s & 0x1fffff`. Log one line after `trace_stop()`:
   `[base] slide boot=%#llx low21=%#llx site=%#llx count=%d candidates=%d made=%d` (aligned path
   logs `slide_low21=0` once or stays quiet — see §4).

```
flowchart TD
    A["calibrate_base: trace_stop, raw buffer of logger CPU(s)"] --> B["strict scan_timer_allocs<br/>(site & 0x1fffff) == expected_low21(static)"]
    B -->|c > 0| C["today's path:<br/>g_slide_low21 = 0<br/>base histogram → g_base"]
    B -->|c == 0 and STATIC_TIMER_SITE != 0| D["relaxed candidate scan:<br/>pid, size == TIMER_ALLOC, kernel ptr/site"]
    D --> E["bucket by full site;<br/>slide = site - STATIC_TIMER_SITE;<br/>slide != 0, % 0x1000 == 0, &lt; 2^52"]
    E --> F{"timer_slide_pick:<br/>unique count == made (≥ 4),<br/>or top ≥ 4 and ≥ 2× runner-up?"}
    F -->|no| G["log buckets; base calibration fails closed"]
    F -->|yes| H["g_slide = slide; g_slide_low21 = slide & 0x1fffff;<br/>rescan with expected_low21 → base histogram"]
    H --> I["leak_cred: scan_task_allocs uses<br/>expected_low21(COPY_PROCESS_LOW21)"]
    I --> J["run_plant: scan_timer_allocs uses<br/>expected_low21(TIMER_SITE_LOW21);<br/>g_slide = site0 - STATIC_TIMER_SITE;<br/>assert (g_slide & 0x1fffff) == g_slide_low21"]
    C --> I
```

### 3.3 Consumers after calibration

- `scan_timer_allocs()` and `scan_task_allocs()` compare against
  `expected_low21(TIMER_SITE_LOW21)` / `expected_low21(COPY_PROCESS_LOW21)` instead of the bare
  static constants. With `g_slide_low21 == 0` the compiled comparison is unchanged in effect.
- `leak_cred()` (`:5695`) runs before `run_plant()` and calls `scan_task_allocs()`; because the
  bootstrap happens in `calibrate_base()` this now has the right low21 in fake mode.
- `run_plant()` (`:4844`, `:4912`) still derives the full `g_slide` from the exec thread's first
  timer record (`site0 - STATIC_TIMER_SITE`). Add a fail-closed check:
  `(g_slide & 0x1fffff) == g_slide_low21`; on mismatch treat the capture as failed
  (`plant%d victim not captured`) rather than writing at a wrong slide.
- Diagnostics: `log_calibration_records()` and `diag_task_scan()` print the adjusted expected
  low21 and `slide_low21`; `log_calibration_records()`'s `low21_hits` uses the adjusted value so a
  misaligned boot's diagnostics stay meaningful.

### 3.4 Why this cannot silently break an aligned profile

For any boot where today's strict filter matches a record, that record's `site` has the same low21
as `STATIC_TIMER_SITE`, so `slide & 0x1fffff == 0`. The strict pass runs first, succeeds, leaves
`g_slide_low21 = 0`, and every comparison is identical to today. The bootstrap only executes on a
boot that returns 0 from the strict pass — i.e. a run that already fails at base calibration
today. The one way a currently-failing-for-another-reason boot can get past calibration is a
bootstrap that satisfies the page-alignment invariant and wins the dominance vote (or has the
unique `count == made` bucket); a wrong-profile image whose timer site differs by a non-page
offset, or competes with a comparable site, fails closed.

### 3.5 Residual risk

- A different-image profile whose call-site difference from the static site happens to be
  page-aligned, in range, and wins the dominance vote (or has the unique `count == made`) would
  be accepted and produce a wrong `g_slide` (wrong `STATIC + g_slide` write targets). This
  requires a profile whose uname matches but whose image is not the device's image with a
  same-page-offset timer site; the later `scan_task_allocs` low21 and the readback/verify stages
  would not catch a wrong write before it lands, so the plan treats `timer_slide_pick()` gates as
  the barrier and keeps the 2 MiB-alias strength no weaker than today.
- `slide` is not checked against the `page_alloc` side; the linear-map base vote is independent
  and unchanged. A future optional corroboration (task_alloc low21 after leak) is noted in §7.

## 4. Change list

| file | change |
|---|---|
| `src/timer/slide_scan.h` (new, header-only) | `struct timer_slide_bucket { unsigned long long site; int count; }`; `timer_slide_pick(static_site, made, buckets, n_buckets, n_candidates, *slide_out)` implementing the page-alignment/range filter, unique exact `count == made` acceptance, the `top >= 2 × runner-up` dominance rule and fail-closed ambiguity; returns 0/-1 with a reason enum for logging. |
| `src/timer/timer.c` | `static unsigned long long g_slide_low21;` next to `g_slide`; `expected_low21()` helpers; use them in `scan_timer_allocs()`, `scan_task_allocs()`, `diag_task_scan()`, `log_calibration_records()`; strict-first wrapper + relaxed bootstrap in `calibrate_base()`; cross-check in `run_plant()` after `:4912`; one `[base] slide ...` diagnostic line. |
| `src/core/tests/timer_slide_test.cpp` (new) + `src/Makefile` host-test target | Unit tests for `timer_slide_pick()`: aligned (slide low21 0), Y03-shaped 0x80000, arbitrary page offsets (0x1000, 0x180000), wrap across 2 MiB (static low21 + offset ≥ 2 MiB), non-page-aligned rejected, below-count rejected, fragmented minority accepted by the 2× runner-up rule (e.g. 50/10/many), close or equal competing sites rejected (50/40, 50/50), unique `count == made` accepted even against a large minority, 2^52 bound. |
| `scripts/qemu-timer-slide-gate.sh` (new, test-only) | Copies a store Image, patches `text_offset` to a requested page-aligned offset (default 0x80000), runs `qemu-timer-run.sh` in `leak` (nokaslr) and `fake` (KASLR on) for the aligned control and the patched Image, and asserts the markers (aligned: today's pass; misaligned: §5 rows). |

No changes to `profile_fields.c`, `timer/kbuilds*`, the extractor, the app Kotlin code, or any
profile asset.

## 5. Verification matrix

Gates per `AGENTS.md` (this is attack-critical native timer code):

1. **Build gates**: `make -C src timer` zero warnings; `make -C src native-host-tests` (including
   the new `timer_slide_test`) all pass; `make -C src lint-tidy` exit 0; `cmp_disasm.py` against
   the baseline `build/native/ghostlock` shows the attack binary unchanged (only `timer.c` +
   test files change; record the binary md5).
2. **Host unit tests**: the `timer_slide_pick()` table above.
3. **QEMU aligned control**: unpatched 5.10.236 diting Image + bundled profile, `leak`: no
   `[base] slide` line (strict path), markers and results equal to the pre-change baseline.
4. **QEMU misaligned reproducer**: 5.10.236 Image with `text_offset = 0x80000`:
   - pre-fix (recorded 2026-12-21): `want_low21=0x7bd00`, sample `0xfbd00`, `base calibration
     failed`;
   - post-fix `leak` (`nokaslr`): `[base] slide ... low21=0x80000`, calibration succeeds, leak
     succeeds (`[+] leak-only run complete`), including `task_recs=1`;
   - post-fix KASLR-on `leak` (same initramfs, `nokaslr` dropped from the append): two boots give
     different full slides with the same low21 `0x80000`, each equal to the kernel's own
     `SYM selinux_state − static` (`kernel-delta`). (`fake` mode is not used as the gate because
     the aligned control panics at the `fake_uid` stage with the baseline binary too — see §5a.)
5. **Other misalignment values**: `text_offset = 0x10000` and `0x180000` in `leak` → calibration
   succeeds; `0x1ff000` tests low21 wrap/carry. (Offsets below ~0x8000 overlap the DTB QEMU places
   at the RAM base — `0x1000`/`0x2000` produce no console — so `0x10000` is the smallest probe.)
6. **Cross-family aligned and misaligned controls**: one entry per family from the store
   (5.10.246-00021, 6.1.138, 6.6.66, 6.12.69, 6.18.21) in `leak` mode aligned → unchanged;
   5.10.246 and 6.18 (the `__string` record layout) with `text_offset = 0x80000` → calibration
   succeeds and the leak (including `scan_task_allocs`) completes; each with two KASLR-on boots
   whose slide matches the kernel's own `SYM selinux_state` minus the static profile value.
7. **Device gate**: the vivo Y03 report (issue #61) on a build carrying the fix — base calibration
   succeeds (`[base] slide ... low21=0x80000`), or an MTK device with a misaligned load; the diting
   control device must still complete as before (`slide` low21 = 0). The diting is 2 MiB-aligned,
   so it is the aligned control, not the misaligned witness.

## 5a. Results (2026-12-21)

`sh scripts/qemu-timer-slide-gate.sh` (diting 5.10.236 Image + bundled golden profile, current
`build/native/timer`):

```text
ok   offset 0 (aligned control): strict path, leak complete
ok   offset 0x80000: [base] slide boot=0x80000 low21=0x80000 site=0xffffffc0082fbd00 count=512 second=0 candidates=512 made=512
ok   offset 0x10000: [base] slide boot=0x10000 low21=0x10000 site=0xffffffc00828bd00 count=512 second=0 candidates=512 made=512
ok   offset 0x180000: [base] slide boot=0x180000 low21=0x180000 site=0xffffffc0083fbd00 count=512 second=0 candidates=512 made=512
ok   offset 0x1ff000: [base] slide boot=0x1ff000 low21=0x1ff000 site=0xffffffc00847ad00 count=512 second=0 candidates=512 made=512
ok   kaslr 1 (offset 0x80000): boot=0x2ff7480000 low21=0x80000 kernel-delta=0x2ff7480000
ok   kaslr 2 (offset 0x80000): boot=0x28da080000 low21=0x80000 kernel-delta=0x28da080000
qemu-timer-slide-gate: ok
```

Cross-family (`--offsets "0 0x80000"`, each also two KASLR boots; 6.12/6.18 with
`EXTRA=android_arch_task_struct_size=512`, 6.18 with `CPU=max`): 5.10.246-00021
(`0x1e53880000` / `0x2fa8c80000`), 6.1.138 (`0x29b5e80000` / `0x14e6480000`), 6.6.66
(`0x1127e80000` / `0x1104a80000`), 6.12.69 (`0x11e1e80000` / `0x2953e80000`), 6.18.21
(`0x1b1e280000` / `0x12ec480000`) — all pass, all leak runs find `R` and `task_recs=1`, and every
boot's slide equals `SYM selinux_state − static` with low21 `0x80000`.

Build gates: `make -C src timer` (0 warnings), `make -C src native-host-tests` (all pass, including
`timer_slide_test`), `make -C src lint-tidy` exit 0; `build/native/ghostlock` md5 unchanged
(`5419c8c8b6288ad24e020cd2b6f13b12`) before/after.

Note: QEMU `fake` mode on the aligned control panics at the `fake_uid` stage in
`selinux_bprm_creds_for_exec`/`security_compute_sid` with the **baseline** `HEAD` timer binary
too (verified 2026-12-21), so the gate uses `leak` mode and a KASLR-on `leak` boot (dropping
`nokaslr` from the append) to check the random slide. Evidence:
`external/port/issue61-slide-qemu-2026-12-21/`.

## 6. Compatibility and rollback

- Profiles: unchanged; every bundled golden profile and every `external/test-kernels` entry is
  read with the same fields and constants. All previously working runs have `slide_low21 = 0` and
  keep the existing branch.
- A misaligned device that failed today now proceeds; on any ambiguity the tool fails where it
  already failed (base calibration failed, verdict 1, no writes attempted).
- Rollback: revert the single `src/timer/timer.c` + `slide_scan.h` + test/script commit; no data,
  profile or store migration.

## 7. Explicitly preserved

- Profile schema and extractor output (full `timer.sites.timer.offset`, 21-bit
  `task_alloc.low_bits`, `match_bits = 21`).
- `scan_cred_allocs()` and the cred-leak path other than the adjusted low21 parameter on the
  task scan.
- The linear-map base vote, heap spray, plant/write primitives, and every timing constant and log
  position inside the critical window (`src/timer/timer.c` §critical window).
- The app↔native contract and all Kotlin/UI code.
- The diagnostic `errno=13` reads stay as they are.

Open follow-up (not this slice): optionally store the full static `task_alloc` offset instead of
21-bit `low_bits` in the profile (schema change, would allow a task-site slide cross-check); and
moving the scan helpers into a host-testable translation unit (only the pure selector is extracted
here).

## 8. Progress

- [x] Operator approval of this plan
- [x] `src/timer/slide_scan.h` + `timer_slide_test.cpp` + Makefile
- [x] `src/timer/timer.c` bootstrap and adjusted low21 comparisons
- [x] `scripts/qemu-timer-slide-gate.sh`
- [x] Build gates + host tests
- [x] QEMU aligned control, misaligned 0x80000/0x10000/0x180000/0x1ff000, cross-family controls
- [ ] Device gate (issue #61 Y03 build; diting aligned control)
- [x] Evidence record filed under `external/port/issue61-slide-qemu-2026-12-21/`
