# Physical-slide recovery — tracefs kmem site leak (P0 physical-page oracle deprecated)

Level: **L** (attack-critical path, profile document addition, new pre-W1 stage). Approval is
required before any code; this document is the design.

**Status (2026-12-22):** implemented and tested. The 2026-12-19 design used the public "P0
physical-page oracle" (a futex-PI write plus a forged `pipe_buffer.page` read); that design is
**deprecated** and kept in §8 as a fallback only. This revision uses the **tracefs kmem call-site
leak** (already planned for the timer route in `timer-runtime-slide-plan.md`) to recover the
boot's full runtime slide before W1, with no kernel write at all. QEMU full-chain passes on the
F956B 6.1.145 image (aligned and `text_offset=0x80000` misaligned, `slide=0x80000 phys=0x80000`)
and both A16 6.12 images; the diting 5.10.236 app-driven regression passes without the key.
Implementation notes discovered on the way: the `enable_event` trigger is armed by a deliberate
`rss_stat` page-fault priming pass (§4 item 2), and the UMH perf cross-check residual must
account for the physical low-21 bits of `x23` (§4 item 1).

**Filename** stays `phys-slide-oracle-plan.md` for link stability; the title is updated.

Target: Samsung SM-F956B / kernel `6.1.145-android14-11-33418572-abF956BXXS4DZF1` (issue #43),
where the ABL adds a per-boot physical load offset `(rand & 0x1f) << 16` = Δ ∈
{0, 0x10000, …, 0x1F0000} (32 values, redrawn every boot).

## 1. Problem

On the F956B the ABL `BootLinux` loads the kernel at `xbl_config`'s Kernel memory-map base
(`0xa8000000`) **plus** Δ. The profile stores only the static base, so
`ResolvedAddresses::data_alias_checked()` (`src/core/memory/address_space.cpp`) returns the
direct-map VA of image offset `off − Δ` — Δ bytes below the real content. Consequences seen in
issue #43:

- Every image-relative alias is wrong together: `selinux_state` (W1 target), `anchor`, `scratch`,
  `init_task` and every UMH/carrier offset.
- W1 writes the 8-byte value at true image offset `0x2521588 − Δ` (one of 31 live `.data`/`.bss`
  slots: fslog buffers, `kfence_metadata`, `allocated_irqs`, `__log_buf`, tracepoints,
  `tty_table`, …) and the route's `init_task` alias is shifted too.
- Anchor-based runs also touch the shifted `.bss` anchor: the walk spins ~149 ms on a nonzero
  shifted `wait_lock` word or, when zero, derefs the wrong lock's tree root and still writes to the
  wrong target. Two reporter runs (`092753`, `093043`) stopped at the first W1 attempt with the
  device going down (run state `interrupted`, boot id changed).

There is no unprivileged `/proc/iomem` read: `Kernel code` = `__pa_symbol(_stext)` is denied by the
`proc_iomem` SELinux neverallow, kallsyms expose only zeroed addresses, and the ABL value exists
only in RAM (not in the Image, boot.img, vendor_boot, dtbo or xbl_config). The decompiled ABL
stores `{0xcdefcdef, offset}` at `0xb01ff000` for the secure world; no kernel/module consumer
exists.

**Anchor rule (design premise).** Every direct-map alias shifts by the same unknown Δ, so the
anchor (a zeroed `.bss` image address) and every other image alias are unusable until the slide is
known. With this design no route write — and therefore no anchor or page-route choice — happens
before the slide is recovered; the leak below is pure tracefs. Once the slide is set on
`ResolvedAddresses`, the anchor, scratch and all other aliases become valid and W1/UMH proceed
unchanged.

## 2. Mechanism: tracefs kmem call-site leak

### 2.1 What the slide contains

arm64 `head.S` (`external/ack-6.1.138/arch/arm64/kernel/head.S`, `__primary_switch`, lines
804–814) computes the runtime displacement

```
x23 = (physical load address of _text mod 2 MiB) | (2 MiB-aligned virtual KASLR offset)
```

and maps/relocates the whole kernel at `link VA + x23`. Every runtime kernel-text pointer — in
particular `kmem:kmem_cache_alloc`'s `call_site` field (`_RET_IP_`, the return address after the
allocation call) — is therefore `link_base + static offset + x23`, where the profile's static
`offset` is relative to `_text` and `link_base = KIMAGE_TEXT_BASE + ghostlock.umh.text_base_delta`
(`= kernel.image_base`; `0xffffffc008000000` on the F956B, `0xffffffc080000000` on the A16).
Subtracting the bare image offset would leave `link_base` in the result.

For the F956B, the ABL adds Δ to the 2 MiB-aligned `0xa8000000`, so
`(physical load & 0x1fffff) = Δ` (all of ABL's 32 values fit in the low 21 bits):

- `text_slide = call_site − (link_base + static_offset) = x23`
- **Δ = `(text_slide & 0x1fffff) − (kernel_phys_load & 0x1fffff)` mod 2 MiB** — the
  `phys_slide` correction for `data_alias` (direct-map aliases); on the F956B
  `kernel_phys_load` is 2 MiB-aligned, so `phys_slide = text_slide & 0x1fffff`
- **virtual KASLR offset = `text_slide & ~0x1fffff`** — and the full text base is
  `link_base + text_slide`.

This also fixes a latent bug in `umh_derive_slide()`: it masks `ip − symbol_offset` with
`~0x1fffff` (`cve_2026_43499_backend.cpp:768`), so on a misaligned boot it would lose Δ from the
UMH `text_base` even if W1 had succeeded. The trace-derived full slide is the correct text
displacement; the perf sample can be cross-checked against `slide & ~0x1fffff`.

### 2.2 The site: `kmem_timer_create`

**Kind used for now:** `do_timer_create` → `posix_timers_cache` allocation through
`kmem_cache_alloc` (tracepoint `kmem:kmem_cache_alloc`, field `call_site`). On the F956B Image:
`do_timer_create` at image offset `0x1933bc`; `bl kmem_cache_alloc` at `0x193460`
(`do_timer_create+0xa4`) → **static site `0x193464`** (`+0xa8`).

- The extractor already derives this site: `tools/extract_rs/src/timer/derive.rs::derive_sites()`
  → `low21_site_rel("do_timer_create", posix_timers_cache, ["kmem_cache_alloc"])`. It is an image
  derivation, independent of the CVE-2026-98260 verdict and of KDP suppression — the
  `timer` block may be absent (patched timer, KDP), but the site is still derivable.
- The trigger is a plain unprivileged `timer_create()` burst; a patched CVE-2026-98260 does not
  remove the syscall or the `posix_timers_cache` allocation, and the extractor re-derives the call
  site from the exact patched Image.
- The tracefs capture path is the timer tool's already-proven shell-domain path
  (`src/timer/timer.c`): enable `kmem:kmem_cache_alloc` by writing
  `enable_event:kmem:kmem_cache_alloc` to `events/kmem/rss_stat/trigger`, toggle `tracing_on`,
  read `/sys/kernel/tracing/per_cpu/cpuN/trace_pipe_raw`, and parse `kmem_cache_alloc` records
  (`pid` at `[i-4]`, `call_site` at `[i]`, size at `[i+16]`/`[i+24]`). The event id file may be
  unreadable from shell; the timer code already tolerates that.

### 2.3 Capture, vote and commit

1. Enable the kmem event and tracing; call `timer_create()` N times (N ≈ 512, the timer
   calibration level); stop tracing; read the raw per-CPU buffers.
2. Collect `kmem_cache_alloc` records for `pid == getpid()` whose `call_site` is a kernel pointer;
   bucket by the full `call_site` and count. The genuine timer site's bucket has `count == made`
   (or the 2× dominance rule); selecting the site is a vote over record multiplicity, not an
   estimate of the slide (the same rule as `src/timer/slide_scan.h`):
   - unique bucket `count == made` and `count >= 4`, or
   - top bucket `count >= 4` and `count >= 2 × runner-up`;
   - otherwise fail closed.
   No object-size filter in this slice: the timer analysis is skipped on KDP images, so no
   `posix_timers_cache` object size is derived. The pid + kernel-pointer filter and the
   exact-count/dominance vote above are the selector.
3. Validate `text_slide = call_site − (link_base + static_offset)`: `(text_slide & 0xfff) == 0`
   (page-aligned) and `< 2^52`, then compute
   `phys_slide = ((text_slide & 0x1fffff) − (kernel_phys_load & 0x1fffff)) & 0x1fffff`.
   An exact static-site match (`call_site == link_base + static_offset`) yields `text_slide = 0`
   and is accepted for an aligned or `nokaslr` boot (and has `phys_slide = 0` when the profile's
   physical load is aligned); the strict timer path still rejects a zero slide. No device-specific
   grid check: the profile states no grid (a step-0x10000/≤0x1f0000 grid was mentioned here
   earlier but has no field in §3); the alignment and vote invariants are the guard.
4. Commit `phys_slide` and `text_slide` on `ResolvedAddresses` (see §4.1). No image-relative
   write has happened yet; W1 and the rest of the chain now run with corrected aliases.

### 2.4 Prerequisite: tracefs from the exploiting context

Tracefs is readable/writable only from the **shell domain** (in practice via Shizuku,
`GhostlockUserService`, uid 2000; the timer route is Shizuku-only for this reason). A direct
`untrusted_app` run cannot open `/sys/kernel/tracing`.

- Whether Samsung's F956B Android 16 policy lets shell write `tracing_on` / the
  `events/kmem/rss_stat/trigger` file and read `trace_pipe_raw` is **untested** (the timer route
  never runs on this KDP image). It is the first device gate: `adb shell` (same shell domain)
  probe, or the timer tool's own `tracefs: dir=… trigger_write=… raw_read=…` diagnostic
  (`timer.c:6215`).
- If denied on the F956B, this leak is unavailable in both GhostLock modes; the fallback is the
  deprecated P0 oracle (§8), which works from the app uid, or blocking GhostLock on the device.
- Consequence for KDP profiles: the leak is **not optional** there (W1 cannot run with an unknown
  slide), so a KDP GhostLock profile requires Shizuku. Enforced in two places: the unified profile
  validator (§3) and app pre-flight (§4.4).

## 3. Profile document addition

Block inside the existing `ghostlock.umh` block (schema **stays 4**):

```
ghostlock.umh.slide_leak {
  kind   = "kmem_timer_create"
  offset = 0x193464
}
```

- `kind` selects the whole method: trace event, raw-record parser and trigger. `offset` is the
  static image offset of the exposed pointer (integer, like the other `ghostlock.umh` fields).
  Only `kmem_timer_create` is defined now; a candidate list or further kinds (`kmem_fork_task`
  via `dup_task_struct` 0xac204 and `kmem:kmem_cache_alloc_node`; `sched_worker_blocked` via
  `sched:sched_blocked_reason` caller 0xdb1a0, event ID 106 = `__start_ftrace_events` entry 86 +
  dynamic base 20) are future fallbacks, not part of this slice.
- **No schema bump (stays 4):** the key is optional in the document format with a safe default
  (absent = current behaviour for non-KDP documents), so schema 4 stays
  (`external-profile-local-copy-plan.md` §6; schema 3 → 4 was for a *required* key,
  `sig_enforce`). Precedent at schema 4: `ghostlock.umh.delivery`,
  `devices.<id>.umh_carrier_nodes`, the `ghostlock.umh` block itself.
- **Validation makes it mandatory for KDP.** The unified profile validator —
  `tools/extract_rs/src/validate.rs` (`verify_document`), reached through the extractor's
  `--verify-profile` command and used by the app (`ProfileVerification` via `libextract.so`), the
  ship tool and the exporter — is the single authority. It must:
  - validate the block shape: keys exactly `{kind, offset}`, `kind == "kmem_timer_create"` (for
    now), `offset` a nonzero 4-byte-aligned image offset;
  - **require it for a KDP profile that carries the GhostLock/UMH stage**:
    `kernel.kdp == true` and `umh_stage_complete(document)` ⇒ a valid
    `ghostlock.umh.slide_leak` must be present. Missing or malformed ⇒ validation error at
    `ghostlock.umh.slide_leak`; `pipeline_order()` must not offer `ghostlock` for that KDP
    document (so the existing “KDP requires the DirtyFrag ladder or a complete UMH stage” rule
    fails closed). A KDP DirtyFrag-only document is unaffected; non-KDP documents (including the
    `--umh` lab/test profiles) keep the key optional.
  - This is what makes old/exported F956B profiles generated before `slide_leak` fail at load/
    import instead of reaching W1 and writing a wrong-target alias.
- Native `has_umh()` (`src/core/profile/model.h`) and Kotlin `umhStageComplete()` stay
  shape-complete for parsing; they do not need a copy of the KDP-required rule because the
  document never reaches the app/run past the validator (the native pre-W1 stage still fails
  closed if the key is present and the leak cannot be completed).
- Parsers: add `slide_leak` to `kUmhKeys` in `src/core/profile/json_profile.cpp`, parse
  `kind`/`offset` into a new `UmhSlideLeak` struct (`src/core/profile/model.h`, beside
  `UmhDeliveryFacts`) held as an optional field `UmhFacts::slide_leak` — both members set or the
  block is absent; check `kind` is a known enum (`umh_leak_kind`, first value
  `kmem_timer_create`) and `offset != 0`. `offset` is relative to `_text` like the other
  `ghostlock.umh` offsets; native derives `link_base = KIMAGE_TEXT_BASE + umh.text_base_delta`
  from the same block (no new field). Keep `profile-core` in step (it delegates verification to
  the extractor).
- **Emission (extractor):** no known-device table — the leak is safe and useful on every KDP
  image (a boot with no physical misalignment simply yields `phys_slide = 0`, and the virtual
  KASLR offset is still obtained), and the validator requires it for every KDP GhostLock
  profile. Emit `slide_leak` whenever the extractor emits `ghostlock.umh` for a KDP document
  (`kernel.kdp == true`): the F956B and the two bundled Galaxy A16 KDP profiles
  (`6.12.23-android16-5-abA165MUBS6CYL1-4k`,
  `6.12.38-android16-5-abA165MUBSBDZH6-4k`) are re-derived and shipped with it. Non-KDP
  `--umh` lab profiles do not get it (their QEMU lab runs stay tracefs-free). Derivation must
  run even when the timer block is suppressed (KDP or `Verdict::Patched`): call the site
  derivation directly (factor the `derive_sites`/`low21_site_rel` helper, accepting the timer
  site alone; today `derive_sites` requires both sites) rather than gating on `timer_analysis`;
  the 6.12 images call `kmem_cache_alloc_noprof`, already in the candidate list.
- **Derivation failure on a KDP image:** do not abort the whole extraction. Omit the `umh`
  block (and with it the GhostLock stage) so the image degrades to a DirtyFrag-only KDP profile
  when `dirtyfrag = "feasible"`; when DirtyFrag is not feasible the document then fails the
  existing KDP validation rule (no runnable GhostLock profile). Record the failure in the
  extraction notes/report.
- App: no UI change for the document; the two A16 KDP profiles are re-derived with
  `slide_leak` (their GhostLock run then needs Shizuku like the F956B, §4.4). Existing imported
  F956B/A16 profiles without `slide_leak` are refused at load/import by the validator above
  until regenerated.

## 4. Native implementation

1. **`ResolvedAddresses` (`memory/address_space.{h,cpp}`)**: add a runtime physical slide
   (`phys_slide`, default 0) applied at commit by adding it to `kernel_phys_load` (so
   `data_alias_checked()` keeps its exact prior code shape and instruction counts); everything
   deriving a direct-map alias (W1, anchor, scratch, UMH targets,
   `profile::slide_init_task()`, `w1_scratch_repair`) goes through it. Also
   expose the full runtime text displacement (`text_slide = x23`, default 0, low 21 physical
   bits included) for the UMH stage's text addresses: `text_base = link_base + text_slide`
   with `link_base = KIMAGE_TEXT_BASE + umh.text_base_delta` (the base already used for the
   `umh` offsets), replacing the slide vote in `umh_derive_slide()`; the perf probe still finds
   the comm task, and when perf samples are available verify
   `(perf_base − link_base) == (text_slide & ~0x1fffff)`. The perf vote's in-function residual
   gate must subtract the physical low-21 bits (`text_slide & 0x1fffff`), because the sampled
   runtime IP includes them (the unmodified rule rejected every true sample on a misaligned
   boot).
2. **Pre-W1 trace-slide stage** (backend, before `w1()`):
   - Gate: profile has `slide_leak` and the session slide is not yet known.
   - Capture: factor the timer tool's tracefs capture/parse routines into one shared unit used
     by both `src/timer/timer.c` and the backend (event enable via
     `events/kmem/rss_stat/trigger`, ring-buffer sizing, `tracing_on`, per-CPU `trace_pipe_raw`
     read for the CPU(s) the burst thread ran on, record parser), and include the existing
     `src/timer/slide_scan.h` for the bucket/validation vote; trigger `timer_create()` N times,
     bucket/vote (§2.3). No copy of the routines in two places.
   - Prime the `enable_event` trigger: the trigger clears `kmem_cache_alloc`'s soft-disable only
     when its owning `rss_stat` event fires, and `timer_create()` allocates kernel slab only
     (no user RSS change). With tracing on, fault 128 fresh anonymous pages (enough to cross
     the kernel's 64-event per-task RSS sync threshold), stop tracing, clear the priming
     records, then run the timer burst. Verified on the F956B 6.1 QEMU image: without priming
     the burst recorded zero events; with priming the burst records the full count.
   - Commit `phys_slide` and `text_slide` to `ResolvedAddresses`; log one line:
     `trace slide: kind=kmem_timer_create site=0x… count=N slide=0x… phys=0x…`.
   - Cleanup: `tracing_on=0`, drain/clear as the timer tool does; no route or heap state is
     touched.
   - Fail closed: if the profile has `slide_leak` and the leak cannot complete (tracefs denied,
     no records, ambiguous vote, invalid alignment), abort before W1 — never run an
     image-relative write with an unknown slide. Profiles without `slide_leak` are unchanged.
   - Note the stage requires the shell/Shizuku run context; a direct-app run with `slide_leak`
     will fail at the tracefs open and stop before W1.
3. **Startup ordering**: anything that writes through `data_alias` (W1, `sig_enforce`, scratch
   repair, UMH) runs after the trace-slide stage; startup logging that prints aliases should
   print the corrected values after the commit.
4. **App pre-flight — Shizuku is required for a profile that needs the leak.** A profile that
   carries `slide_leak` needs the shell domain for tracefs, so a direct-app run can never
   satisfy it. The condition is **`slide_leak` present in the resolved profile** (not
   `kernel.kdp` in general: a KDP DirtyFrag-only profile has no `slide_leak` and keeps its
   current behavior). Add a class-1 pre-flight refusal, alongside the existing enum
   (`app/src/main/kotlin/com/sesame/app/domain/model/Preflight.kt`, e.g.
   `PreflightFailure.SHIZUKU_REQUIRED`) with its notice/string in the UI mapping
   (`showPreflightNotice`), and check it in `AndroidGhostlockRepository.preflight(useShizuku)`
   / `GhostlockViewModel.runExploit()` (the repository loads the resolved profile, as
   `anchorFailure()` already does, or `runExploit()` passes the leak-required flag):
   - profile has `slide_leak` and `!useShizuku` ⇒ `PreflightResult.Blocked` with
     `SHIZUKU_REQUIRED`, asking to enable Shizuku (same UX as the timer route's
     `timerShizukuBlocker`; no run-store entry, no native process);
   - `useShizuku` but `ShizukuStatus != READY` ⇒ the existing Shizuku prompt/status flow blocks
     the start (no direct fallback);
   - pre-flight also probes tracefs through the Shizuku UserService before starting: add a
     lightweight `probeTracefs()` method to `IGhostlockUserService` / `GhostlockUserService`
     (the service is in the same APK and already runs shell-uid) that opens
     `/sys/kernel/tracing/per_cpu/cpu0/trace_pipe_raw` and writes
     `events/kmem/rss_stat/trigger` + `tracing_on` (the timer tool's `probe_note` probe),
     restoring state, and returns ok/diagnostic. A ROM that exposes Shizuku but denies tracefs
     is then refused with its own notice instead of starting and failing in the stage.

## 5. Gates

- Host unit tests: `slide_leak` parse/validation (known kind, nonzero offset, partial/bad block);
  slide computation (`call_site − (link_base + offset)`) and bucket/vote/alignment rules;
  `data_alias` with `phys_slide`; UMH `text_base` with `text_slide`; non-KDP profiles without
  the key unchanged.
- Unified validator (`--verify-profile` / `validate.rs`) tests: a KDP document with a complete
  `umh` stage and no `slide_leak` is rejected and loses the `ghostlock` pipeline entry; a KDP
  document with a valid `slide_leak` passes; malformed kind/offset rejected; non-KDP documents
  (including `--umh` lab profiles) without it still pass; an old exported F956B or A16 profile
  without the key is refused at load/import.
- Extractor: derive the F956B site from the exact Image (`do_timer_create` → `kmem_cache_alloc`,
  expect `0x193464`) and the sites for the two A16 6.12 images (`kmem_cache_alloc_noprof`
  variant); derivation when the timer block is suppressed/patched and on a KDP image; emission
  for every KDP document with a `umh` block, none for non-KDP `--umh` lab documents; failed
  derivation omits `umh` (DirtyFrag-only degradation) without aborting extraction; document
  schema tests; old documents still parse byte-identically.
- App: pre-flight unit test — a KDP profile needing the leak is blocked in direct mode
  (`SHIZUKU_REQUIRED`), passes only with Shizuku READY and a clean tracefs probe; non-KDP
  profiles keep the existing direct/Shizuku selection.
- Build: `make -C src ghostlock` (0 warnings), `make -C src lint-tidy`,
  `make -C src native-host-tests`; `tools/cmp_disasm.py` for any attack-path/route touch.
- QEMU/lab: existing golden-profile runs without the key unchanged; the timer plan's QEMU
  `text_offset = 0x80000` reproducer validates the slide math/record scan on a misaligned Image
  (`leak`/`fake` modes), plus aligned controls for the sampled families.
- Real device (F956B): first the tracefs shell-domain probe (§2.4, also surfaced by app
  pre-flight); then fresh-boot runs via Shizuku sampling several distinct nonzero Δ values —
  verify the `trace slide` log, W1 verify, UMH completion; confirm a direct-mode start is
  refused by pre-flight; diting/POCO regression (no key → identical behaviour). Only after the
  device gate, regenerate and ship the F956B profile.

## 6. Open risks (resolve before shipping)

1. **Tracefs from shell/Shizuku on the F956B is untested** (Samsung policy). If denied, this
   design cannot run on the device — fall back to the deprecated P0 oracle (§8) or block
   GhostLock generation for the device.
2. Event enablement via the `rss_stat/trigger` file and `tracing_on` writes may be ROM-restricted
   (the timer tool logs and fails closed on that; the same here).
3. Site derivation on the patched/rewritten timer path: the extractor re-derives from the exact
   Image and omits the `umh` stage if `do_timer_create` no longer has the allocation call; the
   6.12 (`kmem_cache_alloc_noprof`) and 6.1 (`kmem_cache_alloc`) forms were checked on the A16
   and F956B images; fallback kinds (`dup_task_struct` via `kmem_cache_alloc_node`,
   `sched_blocked_reason` caller) are future work.
4. Physical placement is recovered only **mod 2 MiB**; complete for the F956B ABL (Δ < 2 MiB on a
   2 MiB-aligned base) and any arm64 boot placing the Image with low-21-bit misalignment (arm64
   only folds the physical misalignment into `x23`; its separate `memstart_offset_seed` direct-map
   randomization does not apply with VA_BITS 39 / parange ≥ 40). A bootloader adding 2 MiB
   multiples would not be caught by the low bits — only the P0 image-fingerprint oracle would see
   that.
5. Trace-record layout differences across kernel families (6.18 record layout) — the timer
   scanner already covers the sampled families; the F956B is 6.1.
6. `ghostlock.umh.slide_leak` is additive on schema 4; old builds with the old strict key
   whitelist reject a document containing it (normal additive-key caveat; the extractor and app
   ship together). KDP profiles generated before this change (the issue #43 F956B profile and
   both bundled Galaxy A16 KDP profiles) become invalid at validation and must be regenerated
   with the extractor; the A16 profiles are re-derived in the same change.
7. KDP GhostLock ⇒ Shizuku: a user without Shizuku cannot run a KDP GhostLock profile at all
   (pre-flight refuses; no direct fallback), now including the Galaxy A16 profiles. KDP
   DirtyFrag-only profiles (no `slide_leak`) are unaffected. This is the price of the leak's
   shell-domain tracefs requirement — the deprecated P0 oracle was the only direct-app
   alternative.

## 7. Explicitly unchanged

- Schema version stays 4; no store/asset/golden-digest migration; the two A16 KDP profiles are
  re-derived and re-shipped with `slide_leak`; non-KDP profiles without `slide_leak` keep their
  exact current behaviour (KDP GhostLock profiles are validated as above).
- The anchor rule and all route mechanics: the leak uses no futex route, no heap spray, no
  anchor.
- The timer profile block remains the timer route's own (`timer.sites.*`); this design does not
  reuse it.

## 8. Deprecated: P0 physical-page oracle (2026-12-19 design — fallback only)

**Status: DEPRECATED — do not implement unless the tracefs leak is blocked on the target device
(or a direct-app, no-Shizuku path is required).** Kept here as the fallback design: it works from
the app uid without tracefs, but it is write-based and much heavier. The original 2026-12-19 text
is condensed below.

- **Mechanism.** Page-based route (no anchor — forced via `support::arm_page_route()`) gives the
  rb-erase write `{pc = value, right = 0, left = target}`. Reclaim an order-3 slab page as pipe
  ring arrays (pipes resized to 32 slots: `struct pipe_buffer[32]` = 32 × 40 B = 1280 B, allocated
  from kmalloc-cg-2k 0x800 objects, 16 per 32 KiB order-3 slab; 240 drain + 240 reclaim pipes) and
  overwrite a `pipe_buffer.page` field (`pipebuf_page_base + 0x800`, and `+0x828` for the probe)
  with a `struct page *` computed through the fixed vmemmap:
  `struct page * = VMEMMAP_START + ((direct_va − PAGE_OFFSET) >> 12) * sizeof(struct page)`.
- **Gate/probe/fingerprint.** Gate: point a pipe at the payload page, verify a payload marker and
  exactly one changed page/zero unexpected changes; refill pipes. Probe: point a pipe at the fixed
  physical page `kernel_phys_load + probe_offset` (0x1f0000); read 0xe08 B (8 qwords at offsets
  0x000,0x200,…,0xe00); match against 32 rows generated from the Image at `probe_offset − slide`
  for slide 0…0x1f0000 step 0x10000. Host check on F956B: truth row 8/8, all others ≤ 1/8;
  acceptance `best >= 6 && best > second + 2` and exactly one changed page. Commit Δ to
  `ResolvedAddresses`.
- **Hard parts / risks that motivated the deprecation.** The forged `pipe_buffer.page` is a
  foreign `struct page *`: reads release pages, so the public port pairs `tee()` holders with a
  parked ref-keeper child and restore slots (refcount risk on failure/exit); the erase's second
  store lands at `struct page + 8` (`compound_head`) of the gate payload and the image probe page
  and needs a later repair path (the target is vmemmap, outside the current `in_direct_map` write
  guard); two order-3 slab leaks per attempt (pipe-ring page + payload page) plus ~5 s heap prep
  and `code=137` exposure; the profile needs a 32×8 fingerprint table plus pipe/vmemmap/struct
  geometry; it exercises the futex write primitive pre-slide.
- **When it would return.** Only if the tracefs gate fails on the device (or for direct-app runs
  where no shell context exists) and the slide must still be recovered without tracefs.
