# Exynos physical layout — platform-agnostic image facts + policy plan (2026-12-23)

**Status: implemented (2026-12-24), operator-approved; verification recorded below.** Scope is the Exynos case (Samsung Exynos 1480 /
Galaxy A55 and Exynos 1380 / Galaxy F34). Motivation: GitHub issue
[#70](https://github.com/Haoyu-UT/sesame-root/issues/70), Samsung Galaxy A55 5G (SM-A556B/DS,
Exynos 1480, `6.1.43-android14-11`, firmware `A556BXXS3AXF2`). The exact firmware was fetched
from Samsung FUS and the Image reproduced the reporter's log line-for-line: primitive present,
`KDP` on, four feasible routes, `phys_source=unset`, exit 8, no sidecar prompt.

## Current baseline

The extractor resolves the physical pair inline in `collect_kernel_facts()`
(`tools/extract_rs/src/main.rs`):

| input | current parser | output |
|---|---|---|
| `xbl_config.img` / `.elf` | `fdt::recover_kernel_phys_load()` | Qualcomm `phys.load` from the FDT `mem-label` = `NOMAP`/`Kernel` map |
| `uefi.img` | `recover_kernel_phys_load_from_uefi()` | Qualcomm `phys.load` from the UEFI memory map |
| `vendor_boot.img` | `vendor_boot::recover_kernel_phys_from_vendor_boot()` | **MediaTek policy inline**: header `kernel_addr` load + embedded DTB `/memory` offset |
| `dtbo.img` | `dtbo::memory_base_from_path()` | `/memory` offset fallback |
| `--phys` / `--phys-offset` | CLI | explicit override |

Platform families are `qcom`, `mtk`, `google`, `xring`, `unknown` in three places: the app's
`socFamilyOf()` (`PhysicalLayout.kt`), the extractor's `classify_soc_family()`, and the native
`SocFamily` (`src/core/memory/address_space.cpp`). The app passes `--soc-family` on every
generation pass. Only Qualcomm has compiled physical defaults; every other family requires both
`phys.load` and `phys.offset` in the profile.

What goes wrong on Exynos today:

1. **Parsing and policy are mixed.** `vendor_boot.rs::resolve()` calls
   `header_phys_offset(header.kernel_addr)` before returning. On A55/F34 `vendor_boot.header`
   has `kernel_addr = 0x10008000` (mkbootimg base default), which fails the MediaTek alignment
   check (`low20 = 0x8000`, not `0x80000`/`0`) and returns `Err` — discarding the embedded DTB
   that already carries `/memory@80000000`.
2. **The platform table has no Exynos path.** `socFamilyOf("Samsung Exynos 1480")` returns
   `unknown`; `phys_blocked` emits `sidecar_required` only for `mtk`; the interactive loop asks
   sidecars only for `mtk` (physical pair) and `qcom` (calibration). On `unknown` the extractor
   prints `phys_required=1`, then exits 8 with no `ask` frame.
3. **Two facts are not exposed.** The arm64 Image header's `text_offset` (offset `0x8`) is not
   parsed (only `image_size` at `0x10` is, in `kallsyms_finder.rs`). The DTB root `compatible`
   property is not captured by the `dtbo.rs` walker.

Facts actually present in the Exynos images:

| fact | A55 (`A556BXXS3AXF2`) | F34 (`E346BXXUEGZK2`) |
|---|---|---|
| `vendor_boot.header.kernel_addr` | `0x10008000` (default; ignored) | `0x10008000` (default; ignored) |
| `vendor_boot.header.dtb_size` | `258920` | `234660` |
| embedded DTB root `compatible` | `samsung,armv8`, `samsung,s5e8845` | `samsung,armv8`, `samsung,s5e8825` |
| embedded DTB `/memory@80000000` | base `0x80000000`, size `0x80000000` | base `0x80000000` |
| embedded DTB `/chosen/bootargs` | includes `nokaslr` | includes `nokaslr` |
| `Image` header `text_offset` | `0` | `0` |
| `dtbo.img` | 6 entries; some `SAMSUNG,A55X_EUR_OPEN`/`SAMSUNG,S5E8845` compatible, **no `/memory`** | no `/memory` |
| `boot.img` | header v4; **no DTB** (no FDT magic in the image) | header v4; no DTB |
| `sboot.bin` jump site | `ldr w8,[global]; mov w9,#-0x80000000; add x8,x8,x9; blr x8` (same `+0x80000000` S-Boot shape as Exynos S24 FE) | S-Boot family |

## Goals and constraints

- **Separate facts from policy.** Every image is inspected for facts independently of platform;
  a platform policy consumes those facts into `phys.load`/`phys.offset`.
- **Exynos rule (accepted):**
  - `phys.offset = vendor_boot embedded DTB /memory base`;
  - `phys.load = offset + Image.text_offset` (S-Boot rule; A55/F34 `text_offset = 0` →
    `0x80000000 / 0x80000000`);
  - vendor_boot header `kernel_addr` is recorded as a fact and **ignored** on Exynos.
- **Exynos ask:** the only image asked for is `vendor_boot.img`; `dtbo.img` is not a physical
  provider on A55/F34 (no `/memory`), and no Qualcomm/Google image is relevant.
- **Fallback for an unclassified device:** if the family is still `unknown` and the physical
  pair is incomplete, emit `sidecar_required=vendor_boot` and ask for `vendor_boot.img` once.
  After attach, a DTB `compatible` (`samsung,s5e*` / `samsung,exynos*`, or `samsung,armv8`
  as a weak hint) can identify Exynos and let the rule resolve the pair. If it still does not
  resolve, fail with a specific reason.
- **DTB timing:** the DTB is not available before the first sidecar ask on a `boot.img`-only
  input, so it never chooses that first ask; it is used **after** attach (offset fact plus
  platform corroboration/fallback). See *How the DTB is used* below.
- **Preserve existing families.** All MediaTek and Qualcomm outputs and `phys_source` strings
  for the 76 store supersets must remain identical; Google/Xring/Unisoc policies are not added
  in this change. `--phys` / `--phys-offset` overrides remain explicit.
- **No native change.** The native `SocFamily` stays as-is (`Unknown` for Exynos, which requires
  both profile fields — already satisfied by an Exynos profile with an explicit pair). No route,
  waiter, attack-path or profile-schema change. No `cmp_disasm` gate is needed because no
  `src/core` file changes.

Non-goals:

- No Unisoc / Google / Xring physical policy in this change.
- No change to the Exynos KDP path or to `umh.slide_leak` consumption of `nokaslr` (a separate
  question).
- No bundling or declaring the A55 profile supported; it remains an unverified candidate until
  a device gate.

## Design

### 1. Platform-agnostic image facts

Introduce fact structures that keep the source of every field:

```text
DtbFacts {
  compatible: Vec<String>,      // NUL-separated root compatible, raw (case preserved)
  memory_base: Option<u64>,     // lowest /memory reg base; conflict = error
  memory_size: Option<u64>,
  bootargs: Vec<String>,        // /chosen/bootargs
}

VendorBootFacts {
  header_version, page_size, header_size,
  kernel_addr, ramdisk_addr, vendor_ramdisk_size,
  dtb_size, dtb_addr, cmdline,
  dtb: Option<DtbFacts>,        // plain FDT or DTBO table entries
  dtb_error: Option<String>,    // malformed/absent only, never platform mismatch
}

ImageFacts {
  text_offset: Option<u64>,     // arm64 Image header offset 0x8
  image_size: Option<u64>,      // offset 0x10 (already used by kallsyms)
  flags: Option<u64>,           // offset 0x18
  magic_ok: bool,               // arm64 magic at 0x38
}
```

- `vendor_boot.rs`: parse header and embedded DTB into `VendorBootFacts` without applying the
  MediaTek `header_phys_offset` check. Accept both container shapes (`DT_TABLE_MAGIC` table and
  plain FDT); collect `compatible` from every FDT and take the `/memory` base from the entry that
  carries it (conflicts remain errors). `kernel_addr` is just a fact.
- `dtbo.rs`: add a shared FDT fact walker (root `compatible`, `/memory`, `/chosen/bootargs`) used
  by both `dtbo.img` and `vendor_boot`'s embedded DTB. `compatible` is a NUL-separated list,
  compared ASCII-case-insensitively; A55's dtbo uses uppercase `SAMSUNG,S5E8845`.
- `boot.rs`: parse `ImageFacts` from the decompressed/raw `boot.kernel` bytes; missing or
  non-arm64 magic leaves `text_offset = None` rather than failing the whole image.
- Existing xbl_config / UEFI facts stay as they are and feed the same facts view.

### 2. Platform hints

- Add `exynos` to the extractor and app family vocabularies (and `ProfileVerification`'s
  `SocFamilies`); keep the native enum unchanged.
- Props (`ro.soc.manufacturer`, `ro.soc.model`, `ro.board.platform`) are the **pre-ask**
  classifier: match tokens `exynos*` or `s5e*` as `exynos`. Do **not** classify plain
  `samsung` as Exynos — Samsung MediaTek devices (Galaxy A16) must remain `mtk`, and the
  MediaTek check keeps precedence.
- `s5e*` is Samsung's internal SoC id, confirmed on the two target images (`s5e8845` = Exynos
  1480, `s5e8825` = Exynos 1380; the same vendor numbering names Exynos 2400 as `S5E9945`).
  It is **not** the only Exynos form: older/mainline DTs use `samsung,exynosXXXX`, and a
  future vendor DTB may differ, so match both `exynos*` and `s5e*` rather than `s5e*` alone.
- Fact hints, used only when the family is otherwise `unknown` (never overriding a known
  `qcom`/`mtk`/`google`/`xring` from props or CLI):
  - DTB `compatible` contains `samsung,s5e*` or `samsung,exynos*` → `exynos`
    (ASCII-case-insensitive; A55's dtbo uses uppercase `SAMSUNG,S5E8845`);
  - `samsung,armv8` alone → Samsung ARM64 hint, treated as Exynos only when no
    `mediatek,`/`qcom,`/`google,` compatible is present;
  - Image config `CONFIG_PLATFORM_EXYNOS=y` or `CONFIG_SOC_S5E*` (not `CONFIG_ARCH_EXYNOS`
    alone — the GKI config also sets `ARCH_QCOM`/`ARCH_SUNXI`).
- Store cross-check for false positives: a Samsung MediaTek Galaxy A16 `vendor_boot` DTB
  carries `compatible = mediatek,MT6789` (not `samsung,*`), so a DTB classification must let
  the MediaTek/Qualcomm/Google vendor prefix win before the Samsung hint.
- A55 `dtbo.img` entries and `vendor_boot` DTB both carry the Exynos compatible; only the
  `vendor_boot` base DTB carries `/memory`.

### 2b. How the DTB is used (and when it exists)

**Availability.** On a `boot.img`-only input there is no DTB before the first ask: Samsung
`boot.img` v4 has no DTB section (A55 contains no FDT magic). The DTB arrives only with
`vendor_boot.img` (embedded DTB section) or `dtbo.img` (overlay entries). On a `payload.bin` /
OTA input, `prepare_inputs()` already extracts `vendor_boot`/`dtbo`, so the DTB is present
before any prompt and no sidecar ask happens for an Exynos device.

**Parsing (`DtbFacts`).**

1. Locate the DTB section: `vendor_boot` header `header_size`/`page_size`/`vendor_ramdisk_size`
   give the section offset (the existing `dtb_section_offset` logic); accept a plain FDT or a
   `DT_TABLE_MAGIC` (`d7b7ab1e`) DTBO table (MTK/Samsung-MTK samples are tables; A55/F34
   Exynos and Qualcomm `vendor_boot` samples are plain FDT).
2. Walk the FDT root node (depth 1): read `compatible` as a NUL-separated string list, record
   raw and lowercase forms; `model` if present; root children `memory` / `memory@NAME` read
   `reg` using the parent's `#address-cells`/`#size-cells` (default 2/1).
3. For a DTBO table, collect facts from every FDT entry; platform hints are the union of
   `compatible` strings, but the `/memory` base must resolve to one unique value. A55's dtbo
   entries 0 and 16 carry `SAMSUNG,S5E8845` but no `/memory`; only the vendor_boot embedded DTB
   carries `/memory@80000000` (`reg = <0x0 0x80000000 0x0 0x80000000>` — one 2 GiB bank, not a
   total-RAM fact).
4. `/chosen/bootargs` is recorded as a fact (`nokaslr` on A55/F34); not consumed by the
   physical rule in this change.

**Consumption.**

- **Before attach:** only props + Image config bits are available. `exynos` props → ask
  `vendor_boot.img`; `unknown` → ask `vendor_boot.img` as the fallback. DTB `compatible` is
  never required to make the first ask.
- **After attach:** `dtb.memory_base` is the Exynos `phys.offset` fact; `compatible` is used as
  (a) confirmation when props already said `exynos`, and (b) an upgrade from `unknown` to
  `exynos` when the DTB has `samsung,s5e*`/`samsung,exynos*` (or `samsung,armv8` without any
  other vendor prefix). It never overrides a known non-unknown family.
- **If the attached vendor_boot has no DTB or no `/memory`:** there is no Exynos offset fact.
  Do not substitute the header default or ask for `dtbo` (A55/F34 dtbo has no `/memory`);
  report the specific missing-memory reason and fail closed.

### 3. Physical resolution

Replace the inline assignment in `collect_kernel_facts()` with a resolution step:

```text
resolve_phys(family, facts, cli_overrides) -> PhysResolution {
  load, offset, source,
  missing: { load, offset },
  missing_images: Vec<SidecarSlot>,
  reason: Option<String>,
}
```

- Keep the current precedence for the existing inputs (xbl_config → uefi → explicit `--phys`;
  vendor_boot → dtbo → explicit `--phys-offset`; MediaTek compressed-kernel fallback last) and
  reproduce the existing MediaTek source strings and values exactly.
- **Exynos consumer:** when family is `exynos` (or facts upgraded `unknown` to Exynos):
  - require `vendor_boot.dtb.memory_base` and `Image.text_offset`;
  - `offset = memory_base`; `load = memory_base + text_offset`;
  - ignore `vendor_boot.header.kernel_addr`;
  - `source = "vendor_boot DTB /memory + S-Boot rule"`;
  - validate `load >= offset`, `load - offset == text_offset`, and direct-map bounds.
  - `missing_images` is `[vendor_boot]` until both are present. If vendor_boot is attached but
    carries no `/memory`, `missing_images` is empty and `reason` states that the attached
    vendor_boot has no memory map (no `dtbo` ask on Exynos).
- **Unknown fallback:** if family is `unknown` and the pair is incomplete with `needs_phys`,
  `missing_images = [vendor_boot]`; after attach, fact hints may classify Exynos. If not, the
  existing fail-closed path exits 8 with a specific reason.
- MediaTek uses the same `VendorBootFacts` (header `kernel_addr` + DTB `/memory`, dtbo fallback)
  through its own consumer; Qualcomm is unchanged.
- The physical pair is a rule-derived **candidate**: the log prints `phys_source` and the load /
  offset; the profile is not marked device-verified by this change.

### 4. Ask flow

- Drive the interactive sidecar queue from `PhysResolution.missing_images` instead of the
  current `if soc_family == "mtk"` gate.
- Emit machine-readable `info: sidecar_required=<tokens>` for every family with a provider:
  - Exynos: `info: sidecar_required=vendor_boot`
  - unknown fallback: `info: sidecar_required=vendor_boot`
  - MediaTek: unchanged `vendor_boot,dtbo`
- Exynos interactive question: `Question::Sidecar { image: "vendor_boot", role: "required",
  reason: "phys_pair_exynos", skip_outcome: "no_profile" }`. On `Attach`, the existing pass
  restart adds the vendor_boot path and re-inspects facts; on `Skip`, exit 8 with a message
  naming the missing file.
- Fix the exit-8 message so it never says “attach the missing sidecar image(s)” when no provider
  was offered or after the user skipped a named one.
- App `sidecarDialog`: map `reason = "phys_pair_exynos"` to new en/zh strings
  (`vendor_boot.img required`; “carries the Exynos DRAM map; the load address is derived from
  the kernel image text_offset and the S-Boot base”). Existing vendor_boot required dialog
  mechanics and SAF picker are reused.
- App `socFamilyOf()` and `ProfileVerification.SocFamilies` add `exynos`; `ProfileConfig`
  and generation flows already pass `--soc-family`. The legacy
  `ParsePhys.nextPhysImage()` is not on the interactive generation path and is left alone
  except for test expectations if its types are touched.

### 5. Pass order (the order the implementation must follow)

1. **Inspect supplied inputs** into platform-agnostic facts: `ImageFacts` from
   `boot.img`/`Image` (`text_offset`, config, release), and whatever sidecars are already
   present (`VendorBootFacts`/`DtbFacts`/xbl/uefi). Record every field with its source
   string; parsing never applies a platform policy.
2. **Choose the pre-ask family** from the device classifier (`--soc-family` from the app's
   `socFamilyOf()` over props): a non-`unknown` answer wins. Only when it is `unknown`, fold
   in the Image config hint (`CONFIG_PLATFORM_EXYNOS` / `CONFIG_SOC_S5E*`). No DTB is
   required here, and on a `boot.img`-only input none exists.
3. **Run `resolve_phys(family, facts)`** on the current facts.
   - Pair complete → no sidecar question; continue to lock-plan / stride / verification.
   - Incomplete with `needs_phys`:
     - `exynos` → `missing_images = [vendor_boot]`;
     - `unknown` → fallback `missing_images = [vendor_boot]`;
     - `mtk` → `[vendor_boot]`, then `dtbo` only if still incomplete after `vendor_boot`;
     - `qcom` → calibration asks `xbl_config` → `uefi` (defaults let it proceed if skipped).
4. **Ask the first provider** via `Question::Sidecar`; `Attach` restarts the same pass with
   that image, `Skip` advances to the next provider or exits 8 per `skip_outcome`.
5. **Restarted pass after attach:** re-inspect facts. If the family is still `unknown`, apply
   the DTB-compatible hint now (`mediatek,`/`qcom,`/`google,` vendor prefixes first, then
   `samsung,s5e*` / `samsung,exynos*`, then `samsung,armv8` as a weak hint). A known family is
   never overridden. Re-run `resolve_phys`:
   - `exynos` → `offset = vendor_boot.dtb.memory_base`, `load = offset + Image.text_offset`
     (ignore header `kernel_addr`);
   - if the attached `vendor_boot` has no DTB or no `/memory` → no further image is asked;
     fail with the missing-memory reason (no `dtbo` ask on Exynos).
6. **Pair complete:** emit the profile/resolution fields, then continue the existing
   lock-plan → stride → validate → write flow. The source is printed in `phys_source` and the
   profile remains an unverified candidate until the device gate.

## Changes

| file | change | reason |
|---|---|---|
| `tools/extract_rs/src/vendor_boot.rs` | split header/DTB parsing into `VendorBootFacts`; expose embedded DTB facts; move the MediaTek header-pattern derivation into the MediaTek consumer; do not fail on non-MTK `kernel_addr` | gather facts first; Exynos vendor_boot stops discarding its DTB |
| `tools/extract_rs/src/dtbo.rs` | add shared FDT root `compatible` / `/memory` / bootargs fact extraction; reuse it for vendor_boot and dtbo; case-insensitive compatible matching; unique-`/memory` rule | DTB memory base is the Exynos offset fact; compatible is the post-attach corroboration/fallback platform hint |
| `tools/extract_rs/src/boot.rs` | parse arm64 Image `text_offset`/`image_size`/`flags` into `ImageFacts` | Exynos load rule needs `text_offset` |
| `tools/extract_rs/src/main.rs` | `classify_soc_family`: add `exynos` tokens and fact-hint upgrade of `unknown`; `resolve_phys` step with Exynos consumer and existing MediaTek/Qualcomm consumers; sidecar queue and `sidecar_required` from `missing_images`; Exynos/unknown vendor_boot ask; specific exit-8 reasons | implement the policy/ask split; preserve all existing `phys_source` values |
| `tools/extract_rs/src/interactive.rs` (if needed) | accept `reason = "phys_pair_exynos"`; keep existing sidecar protocol shape | no protocol break |
| `app/.../domain/model/PhysicalLayout.kt` | add `isExynosSoc` (`exynos*`/`s5e*` tokens, not bare `samsung`) and `exynos` branch in `socFamilyOf` (MediaTek precedence retained) | classify A55 as Exynos on-device before any ask |
| `profile-core/.../data/profile/ProfileVerification.kt` | add `exynos` to `SocFamilies` | verification must pass the family through |
| `app/.../ui/GhostlockViewModel.kt` + `res/values/strings.xml`, `values-zh/strings.xml` | handle `reason = "phys_pair_exynos"`; add the Exynos vendor_boot message | user sees the right reason and file |
| `app/src/test/.../PhysicalLayoutTest.kt` | Exynos vectors (`Samsung Exynos 1480`/`Exynos 2400` → `exynos`, Samsung MediaTek still `mtk`); keep non-QCOM pair-required assertions | pin app/native contract without adding native family |
| extractor tests (`vendor_boot.rs`, `dtbo.rs`, `main.rs` tests) | facts parse tests with A55-like and F34-like data; DTB case-insensitive `compatible` (plain FDT + DTBO table, A55 uppercase dtbo); Exynos resolver (ignores header `kernel_addr`, `load = base + text_offset`, missing `/memory` reason); ask tokens; Samsung-MTK `mediatek,MT6789` does not classify as Exynos; MTK/QCOM regressions | lock the split, the DTB usage and the ask order |

No change to `src/core/*` (native), profile schema, wire format, route/attack code, golden
membership, or QEMU harness.

## Data flow

```mermaid
flowchart TD
  I[boot.img / Image] --> F0[pre-attach facts:<br/>Image.text_offset, config, release<br/>+ device SoC props]
  F0 --> P0{pre-ask platform}
  P0 -->|props exynos| A1[ask vendor_boot.img only]
  P0 -->|unknown + incomplete| U[ask vendor_boot.img once]
  P0 -->|mtk / qcom| M0[existing MTK / QCOM ask paths]
  A1 --> V[vendor_boot.img attached]
  U --> V
  V --> F1[post-attach facts:<br/>DTB compatible + /memory + bootargs]
  D[dtbo.img attached] --> F1
  X[xbl_config / uefi] --> F1
  F1 --> P1{policy}
  P1 -->|exynos<br/>or unknown upgraded by DTB compatible| E[Exynos policy:<br/>offset = DTB /memory base<br/>load = offset + text_offset<br/>ignore header kernel_addr]
  P1 -->|mtk| M[MediaTek policy: header kernel_addr + DTB /memory]
  P1 -->|qcom| Q[Qualcomm policy: xbl/uefi load, default offset]
  E -->|resolved| R[phys pair + source]
  M --> R
  Q --> R
```

DTB facts are available only on the post-attach pass for a `boot.img`-only input; a
`payload.bin`/OTA input auto-extracts `vendor_boot`/`dtbo` before the pass, so its DTB is
already in `F1` with no ask.

## Compatibility and rollback

- **Store corpus:** every existing MTK/QCOM/Google/Unisoc superset must produce the same
  `phys.load`/`phys.offset` and `phys_source` as before; the MediaTek source strings
  (`vendor_boot header (MediaTek)`, `--phys`, etc.) are preserved. Add a corpus assertion or
  compare regenerated options against the committed supersets.
- **Existing CLI:** `--soc-family` gains one additive value `exynos`; `--phys`/`--phys-offset`
  semantics unchanged. Unknown-family generation now asks for `vendor_boot` once instead of
  immediately exiting 8; skip still exits 8.
- **Native:** untouched; an Exynos profile carries both `devices.<id>.phys` fields, so the
  native's `Unknown` non-QCOM pair requirement is satisfied.
- **Rollback:** revert the extractor fact/resolver commit and the app classifier/strings commit.
  No schema or persistent-state migration.
- **Candidate status:** the A55 generated profile remains an unverified candidate (no profile
  bundled, no claim of device support) until the device gate.

## Verification matrix

| check | command | expected |
|---|---|---|
| extractor unit tests | `cd external/ghostlock-app/tools/extract_rs && cargo test` | all pass; new facts/Exynos/ask tests; existing MTK/QCOM tests unchanged |
| store corpus | `cd external/ghostlock-app/tools/extract_rs && GHOSTLOCK_IMAGE_DIR=../../../../test-kernels cargo test --test options_ondevice -- --nocapture` | all supersets match; phys pairs/sources unchanged |
| cut regression | `cd external/ghostlock-app/tools/extract_rs && cargo test --test cut_cli` | all cuts equal CLI renders |
| golden shipping | `python3 external/ghostlock-app/tools/ship_golden_profiles.py --check` | unchanged bundled/exempt counts |
| app unit tests | `cd external/ghostlock-app && JAVA_HOME=~/Android/jdk-25 ./gradlew --offline :app:testDebugUnitTest` | all pass; Exynos classifier vectors |
| app build | `source env.sh && cd external/ghostlock-app && JAVA_HOME=~/Android/jdk-25 ./gradlew --offline :app:assembleDebug` | builds |
| A55 exact firmware | `ghostlock-extract /tmp/a556/ex/Image --vendor-boot /tmp/a556/vendor_boot.img --device a55x --soc-family exynos --format conf --anchor --explain` | `phys_source=vendor_boot DTB /memory + S-Boot rule`; `load=0x80000000`, `offset=0x80000000`; no `phys_required` |
| A55 interactive (app shape) | same args plus `--interactive --interactive-protocol json --no-root-probe`; send `attach` for the `vendor_boot` ask, then the normal lock-plan/stride answers | exactly one **sidecar** `ask` (vendor_boot), then the usual lock-plan/stride asks and result exit 0; profile verifies with the chosen stride (and `--allow-null-stride` when stride is skipped) |
| A55 with unknown family | same interactive run with `--soc-family unknown` | asks vendor_boot (no DTB needed for the ask); after attach DTB `samsung,s5e8845` upgrades to Exynos and resolves the pair |
| pre-ask / no-DTB check | `boot.img` only, `--soc-family unknown` and exynos-props variants, `--interactive` | emits the `vendor_boot` ask before any DTB exists; no dtbo/xbl/uefi ask |
| Samsung-MTK guard | A16 (`abA165MUBSBDZH6-4k`) `vendor_boot` + `--soc-family unknown` | DTB `compatible = mediatek,MT6789` classifies `mtk`, never `exynos`; existing MTK resolution unchanged |
| dtbo-only check | A55 `dtbo.img` attached without vendor_boot | uppercase `SAMSUNG,S5E8845` is recorded as a platform hint but supplies no `/memory`; offset stays missing |
| missing `/memory` check | Exynos `vendor_boot` with embedded DTB but no `/memory` node | specific missing-memory reason; no `dtbo` ask; exit 8 |
| F34 cross-check | `ghostlock-extract /tmp/e346/Image --soc-family unknown --vendor-boot E346.../vendor_boot.img --analysis` (full `--format conf` stops at exit 6: the F34 primitive is patched, unchanged) | `platform hint: exynos`, S-Boot rule gives `0x80000000 / 0x80000000`; DTB compatible `samsung,s5e8825` |
| no native gate | `git diff --stat` on `src/core` | empty (no `cmp_disasm` required) |

## Explicitly kept

- Native `src/core/memory/address_space.*`, `SocFamily`, route/waiter/stack code and all attack
  instructions.
- Profile schema v4, `devices.<id>.phys` fields, wire/transport code.
- MediaTek and Qualcomm extraction behavior and source labels.
- `--phys`, `--phys-offset`, `--soc-family` existing semantics.
- Existing golden profiles and `external/test-kernels` bytes; the A55 profile is not bundled.

## Progress

- [x] plan approved
- [x] extractor facts layer (`VendorBootFacts`, `DtbFacts`, `ImageFacts`)
- [x] extractor Exynos policy + ask flow + exit-8 wording
- [x] app Exynos classification, `SocFamilies`, dialog strings
- [x] tests and store corpus verification (`cargo test --lib`, `--bin`, `options_ondevice`
      281.73 s, `interactive_cli`, `verify_cli`, `cut_cli`; app `testDebugUnitTest`;
      `assembleDebug`; `ship_golden_profiles.py --check` 75 bundled / 15 exempt)
- [x] A55/F34 exact-firmware checks (`A556BXXS3AXF2`: interactive attach -> `0x80000000 /
      0x80000000`, lock-plan/stride, profile verifies; `E346BXXUEGZK2`: facts + rule via
      `--analysis`)
- [ ] issue #70 follow-up/memo (awaiting operator decision on the reply)
