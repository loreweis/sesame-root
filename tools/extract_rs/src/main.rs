use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use clap::Parser;

use ghostlock_extract::analysis;
use ghostlock_extract::anchor;
use ghostlock_extract::boot::{BootImage, MTK_DEFAULT_PHYS_LOAD, MTK_VADDR_BASE};
use ghostlock_extract::btf::Btf;
use ghostlock_extract::cache_sizes;
use ghostlock_extract::derive::{
    PSELECT_ROUTE_NFDS, derive_cred_5x, derive_nf_logger_registration, derive_pselect_layout,
    ensure_rtmutex_43499_unpatched, relative_symbols,
};
use ghostlock_extract::cmdline::{self, BuiltinCmdline, CmdlineEvidence};
use ghostlock_extract::cut;
use ghostlock_extract::document;
use ghostlock_extract::dtbo;
use ghostlock_extract::error::{ExtractError, Result};
use ghostlock_extract::fact;
use ghostlock_extract::family;
use ghostlock_extract::fdt::{recover_kernel_phys_load, recover_kernel_phys_load_from_uefi};
use ghostlock_extract::hocon;
use ghostlock_extract::ikconfig;
use ghostlock_extract::interactive;
use ghostlock_extract::kallsyms;
use ghostlock_extract::kallsyms::Kallsyms;
use ghostlock_extract::kallsyms_finder;
use ghostlock_extract::layout;
use ghostlock_extract::options;
use ghostlock_extract::payload;
use ghostlock_extract::phys;
use ghostlock_extract::pipeline;
use ghostlock_extract::probe;
use ghostlock_extract::proxy_exec::{self, CmdlineSource};
use ghostlock_extract::report;
use ghostlock_extract::structs;
use ghostlock_extract::symbols::{
    kernel_layout_verified, kernel_struct_macro, loggers_anchor_fallback, resolve_structs,
    resolve_symbols,
};
use ghostlock_extract::timer;
use ghostlock_extract::transport;
use ghostlock_extract::timer::facts::RuntimeFacts;
use ghostlock_extract::umh;
use ghostlock_extract::validate;
use ghostlock_extract::vendor_boot::{
    PhysOffsetSource, VendorBootFacts, recover_cmdline_from_vendor_boot,
    recover_vendor_boot_facts, vendor_boot_phys_from_facts,
};

#[derive(Parser, Debug)]
#[command(
    name = "ghostlock-extract",
    about = "Extract GhostLock kernel offsets from boot.img / arm64 Image / payload.bin / OTA URL",
    after_help = "examples:\n  ghostlock-extract boot.img --format conf --out profile.conf\n  ghostlock-extract --resolve-profile profile.conf --out transport.json\n  ghostlock-extract boot.img --interactive --out profile.conf\n  ghostlock-extract boot.img --interactive\n  ghostlock-extract boot.img --format json --out offsets.json\n  ghostlock-extract https://host/payload.bin --format json --out offsets.json\nWhen --kallsyms is omitted, the embedded kallsyms table is recovered from the kernel image itself (no root needed); on a rooted phone /proc/kallsyms is used first.\n--interactive implies --format conf and prompts (stderr/stdin) for a missing device codename, the SoC family when unresolved, missing sidecar images, the lock plan/source, the slab stride and (terminal mode, without --out) the output path; --lang auto|en|zh-CN sets the terminal prompt language; --interactive-protocol json speaks one JSON object per line (questions on stdout, answers on stdin) for a UI frontend and requires --out."
)]
struct Cli {
    /// boot.img, raw arm64 Image, gzip Image, payload.bin, OTA ZIP, or http(s) OTA URL
    image: Option<PathBuf>,
    /// kallsyms text file (e.g. dumped from /proc/kallsyms); when omitted the
    /// embedded kallsyms table is recovered from the kernel image
    #[arg(long)]
    kallsyms: Option<PathBuf>,
    /// optional XBL xbl_config.img; derive kernel physical load from its FDT
    #[arg(long)]
    xbl_config: Option<PathBuf>,
    /// optional UEFI uefi.img; derive kernel physical load from its platform
    /// memory-map table when xbl_config carries no FDT memory map
    #[arg(long)]
    uefi: Option<PathBuf>,
    /// vendor_boot.img: carries the kernel command line (header cmdline +
    /// embedded DTB /chosen/bootargs; required with boot header v3/v4 when
    /// the Image has command-line-dependent values) and, on MediaTek, the
    /// kernel physical load from its header kernel_addr and the offset from
    /// its embedded DTB
    #[arg(long)]
    vendor_boot: Option<PathBuf>,
    /// dtbo.img: the DTB fallback for the kernel command line
    /// (/chosen/bootargs) and, on MediaTek, kernel_phys_offset from its DTBs'
    /// /memory node when vendor_boot.img carries no embedded DTB (or is not
    /// supplied)
    #[arg(long)]
    dtbo: Option<PathBuf>,
    /// kernel physical load address (hex or decimal); overrides defaults
    #[arg(long, value_parser = parse_int)]
    phys: Option<u64>,
    /// kernel physical offset (DRAM base, hex or decimal); fallback when no
    /// vendor_boot/dtbo DTB supplies it. Explicit operator source.
    #[arg(long, value_parser = parse_int)]
    phys_offset: Option<u64>,
    /// SoC family of the target device: qcom, mtk, google, xring, exynos or
    /// unknown. Only qcom may leave the physical pair incomplete; the others
    /// fail closed. Default: inferred from the supplied sidecars (qcom for
    /// xbl_config/uefi, mtk for MediaTek images), else unknown.
    #[arg(long, value_parser = ["qcom", "mtk", "google", "xring", "exynos", "unknown"])]
    soc_family: Option<String>,
    /// the phone codename the physical pair belongs to; --format conf records
    /// it as `devices.<codename>.phys`. With --options-out the superset records
    /// this device's derivation; the store harness runs once per device and
    /// merges the entries.
    #[arg(long)]
    device: Option<String>,
    /// output format: text (JSON), json, or conf (the cleaned v4 profile
    /// document, HOCON); --interactive defaults to conf, otherwise text
    #[arg(
        long,
        value_parser = ["text", "json", "conf"],
        default_value = "text",
        default_value_if("interactive", "true", Some("conf"))
    )]
    format: String,
    /// route written to --format conf; defaults to the analysis suggestion
    #[arg(long, value_parser = ["tcp_zerocopy", "select_stack", "multicast_waiter", "sigreturn"])]
    route: Option<String>,
    /// single-pipeline override for diagnostics and tests; the profile's ladder
    /// is derived from `kernel.dirtyfrag` / `kernel.kdp` / `ghostlock.module` /
    /// `timer`. Mutually exclusive with --pipeline-order.
    #[arg(long, value_parser = ["ghostlock", "dirtyfrag"])]
    pipeline: Option<String>,
    /// ordered pipeline preference (`dirtyfrag,ghostlock`), highest first;
    /// defaults to the derived order (dirtyfrag first when both are feasible)
    #[arg(long, value_delimiter = ',', value_parser = ["ghostlock", "dirtyfrag"])]
    pipeline_order: Option<Vec<String>>,
    /// write the per-route feasibility verdicts as JSON (route, verdict,
    /// numbers, chosen route); exit 7 signals ambiguity
    #[arg(long)]
    feasible_out: Option<PathBuf>,
    /// write the option superset -- every feasible route with its geometry,
    /// every named anchor candidate with its page-free placement, and the
    /// page/auto/attested plans -- as JSON
    #[arg(long)]
    options_out: Option<PathBuf>,
    /// write the v4 profile document as JSON to PATH (the timer backend input)
    #[arg(long, value_name = "PATH")]
    document_out: Option<PathBuf>,
    /// write the decoded arm64 kernel Image to PATH (for QEMU -kernel)
    #[arg(long, value_name = "PATH")]
    kernel_out: Option<PathBuf>,
    /// write the QEMU boot inputs derived from the image to PATH as JSON:
    /// the bootloader-carried command line and the CPU model
    #[arg(long, value_name = "PATH")]
    qemu_info_out: Option<PathBuf>,
    /// derive the route's lock-anchor region and emit it in --format conf.
    /// Any family; the profile carries it only when the route uses an anchor,
    /// and the app asks page-vs-anchor before export.
    #[arg(long)]
    anchor: bool,
    /// treat every unresolved symbol as optional (emit 0)
    #[arg(long)]
    allow_missing: bool,
    /// write output to a file instead of stdout
    #[arg(long)]
    out: Option<PathBuf>,
    /// skip disassembly-based derivation (pselect/loggers heuristics)
    #[arg(long)]
    no_disasm: bool,
    /// analyse the kernel (family, waiter layout, primitive, route candidates)
    /// and print a report instead of offsets
    #[arg(long)]
    analysis: bool,
    /// emit the KDP-safe stage facts even when the image does not carry KDP.
    /// Test-profile generation for the diting stage-only gate; never implied
    /// by a release string.
    #[arg(long)]
    umh: bool,
    /// skip the CVE-2026-98260 (timer) analysis; the document is native-only
    #[arg(long)]
    no_timer: bool,
    /// labelled no-BTF layout template for the timer analysis (e.g. `5.10`)
    #[arg(long, value_name = "NAME")]
    timer_layout_template: Option<String>,
    /// explicit timer layout override, repeatable: --timer-layout k=v
    #[arg(long = "timer-layout", value_name = "KEY=VALUE")]
    timer_layout: Vec<String>,
    /// runtime facts file for the timer analysis (slab/config/probe lines)
    #[arg(long, value_name = "FILE")]
    timer_runtime_facts: Option<PathBuf>,
    /// run only the timer's two vulnerability checks
    #[arg(long)]
    timer_detect_only: bool,
    /// constant set the emitted timer block carries: real, fake or real,fake
    #[arg(long, value_name = "SPEC", default_value = "real,fake")]
    timer_endgame: String,
    /// write the cleaned timer fragment (HOCON) to PATH
    #[arg(long, value_name = "PATH")]
    timer_conf_out: Option<PathBuf>,
    /// with --format conf, print the per-key fact table (value/domain/source/
    /// confidence) to stderr; the profile output is unchanged
    #[arg(long)]
    explain: bool,
    /// scan .bss for a usable lock-anchor region and report the
    /// `ghostlock.anchor` triple (image/bytes/stride) instead of offsets
    #[arg(long)]
    anchor_scan: bool,
    /// minimum symbol extent considered by --anchor-scan
    #[arg(long, value_parser = parse_int, default_value = "256")]
    anchor_min_extent: u64,
    /// assess one named symbol instead of ranking candidates; this is how the
    /// acceptance test checks a known-good region
    #[arg(long)]
    anchor_symbol: Option<String>,
    /// operator-supplied lock-anchor image offset; overrides the derived
    /// candidate. Requires --anchor-bytes and --anchor-stride. Logged as not
    /// derived; never emitted without the bytes/stride pair.
    #[arg(long, value_parser = parse_int)]
    anchor_image: Option<u64>,
    /// operator-supplied lock-anchor usable length in bytes (must be >= stride)
    #[arg(long, value_parser = parse_int)]
    anchor_bytes: Option<u64>,
    /// operator-supplied lock-anchor slot pitch in bytes
    #[arg(long, value_parser = parse_int)]
    anchor_stride: Option<u64>,
    /// operator-supplied W1 scratch image offset (page-free); requires
    /// --anchor and is emitted only when the value predicate holds
    #[arg(long, value_parser = parse_int)]
    w1_scratch_image: Option<u64>,
    /// named W1 second region resolved from kallsyms (e.g. bm_pmd,
    /// serial8250_ports, s3c24xx_serial_ports); requires --anchor
    #[arg(long)]
    w1_scratch_symbol: Option<String>,
    /// operator acceptance of a conditioned page-free pair, named
    /// `<anchor>/<scratch>` (e.g. dump_skip.zeroes/s3c24xx_serial_ports);
    /// the addresses are re-derived and must match a feasible route's plan
    #[arg(long)]
    accept_conditioned: Option<String>,
    /// working directory for payload extraction and temp files; defaults to
    /// the system temp dir (pass an app-writable dir when running on Android)
    #[arg(long)]
    work_dir: Option<PathBuf>,
    /// slab stride in bytes written to kernel.heap.stride (64..=8192); the
    /// W1 chain needs this value and it is normally measured on the device
    #[arg(long, value_parser = parse_int)]
    stride: Option<u64>,
    /// native binary used by the interactive KernelSnitch stride probe
    /// (libghostlock.so); default: libghostlock.so or ghostlock next to this
    /// extractor binary. When absent or the image is not the running kernel,
    /// the stride is asked manually
    #[arg(long)]
    probe_binary: Option<PathBuf>,
    /// do not run the `su -c cat /proc/slabinfo` fallback for the root-measured
    /// stride (a frontend that already carries its own root measurement)
    #[arg(long)]
    no_root_probe: bool,
    /// run the interactive profile-generation session (requires --format conf):
    /// ask for missing sidecar images, the lock plan/source and the stride
    #[arg(long)]
    interactive: bool,
    /// resolve a v4 HOCON profile into the native transport JSON
    /// (--load-prebuilt-profile input): reduce devices, fill execution defaults,
    /// validate, prompt for the run choices (route, carrier, lock source) and
    /// write the canonical JSON to --out (or stdout)
    #[arg(long, value_name = "PROFILE")]
    resolve_profile: Option<PathBuf>,
    /// verify a v4 profile document (HOCON or JSON; '-' reads stdin) with the
    /// app's run-time rules; exit 0 when valid, 1 when it has errors. --format
    /// json prints the report as JSON (`errors`, `pipeline_order`,
    /// `requires_w1`, `timer_supported`); --soc-family enables the platform
    /// physical-pair rule (omitted = schema/core rules only)
    #[arg(long, value_name = "PATH")]
    verify_profile: Option<PathBuf>,
    /// additional device identity accepted by the profile's devices map
    /// (repeatable; used with --verify-profile)
    #[arg(long = "device-alias", value_name = "DEVICE")]
    device_aliases: Vec<String>,
    /// with --verify-profile, accept a W1 document with a null heap stride
    /// (the generation flow's probe frame)
    #[arg(long)]
    allow_null_stride: bool,
    /// directory searched for `include` targets of --resolve-profile
    /// (default: the profile's own directory)
    #[arg(long, value_name = "DIR")]
    include_dir: Option<PathBuf>,
    /// interactive prompt protocol: text (terminal menus on stderr, answers on
    /// stdin) or json (one JSON object per line on stdout, answers on stdin)
    #[arg(long, value_parser = ["text", "json"], default_value = "text")]
    interactive_protocol: String,
    /// language of the terminal interactive prompts: auto, en, or zh-CN (zh).
    /// `auto` reads LC_ALL/LC_MESSAGES/LANG, then the Android locale. The JSON
    /// protocol is language-neutral and carries no prose.
    #[arg(long, default_value = "auto")]
    lang: String,
}

fn parse_int(text: &str) -> Result<u64> {
    let trimmed = text.trim();
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u64::from_str_radix(hex, 16)
            .map_err(|_| ExtractError::new(format!("invalid --phys value: {text}")))
    } else {
        trimmed
            .parse::<u64>()
            .map_err(|_| ExtractError::new(format!("invalid --phys value: {text}")))
    }
}

/// Human-readable byte size for download progress lines.
fn format_size(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit + 1 < UNITS.len() {
        value /= 1024.0;
        unit += 1;
    }
    format!("{value:.1} {}", UNITS[unit])
}

/// Progress callback for the selective payload download; prints a line about
/// every 3 seconds so the app log shows the download is alive.
fn download_progress() -> Option<payload_extract::input::ProgressCallback> {
    static NEXT_PRINT: AtomicU64 = AtomicU64::new(0);
    Some(std::sync::Arc::new(move |done: u64, total: u64| {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        if now < NEXT_PRINT.load(Ordering::Relaxed) {
            return;
        }
        NEXT_PRINT.store(now + 3000, Ordering::Relaxed);
        let percent = if total > 0 {
            done as f64 / total as f64 * 100.0
        } else {
            0.0
        };
        eprintln!(
            "download: {} / {} ({percent:.1}%)",
            format_size(done),
            format_size(total)
        );
    }))
}

/// Returns the file-based kallsyms source (--kallsyms or a readable
/// /proc/kallsyms), or None when the caller should recover symbols from the
/// kernel image instead.
fn obtain_kallsyms(provided: Option<&Path>) -> Result<Option<PathBuf>> {
    if let Some(provided) = provided {
        if !provided.is_file() {
            return Err(ExtractError::new(format!(
                "kallsyms file not found: {}",
                provided.display()
            )));
        }
        return Ok(Some(provided.to_path_buf()));
    }
    // On a rooted phone /proc/kallsyms is the natural source.
    // procfs stat reports len 0 for it, so probe readability with File::open.
    let proc_ksyms = Path::new("/proc/kallsyms");
    if proc_ksyms.is_file() && std::fs::File::open(proc_ksyms).is_ok() {
        return Ok(Some(proc_ksyms.to_path_buf()));
    }
    Ok(None)
}

/// Read and parse a kallsyms text file.
fn parse_kallsyms_file(path: &Path) -> Result<Kallsyms> {
    let parsed = std::fs::read_to_string(path)
        .map_err(|err| ExtractError::new(format!("cannot read kallsyms: {err}")))?;
    kallsyms::parse(&parsed)
}

/// Resolve the symbol table: --kallsyms / /proc/kallsyms first, otherwise
/// recover the embedded kallsyms table from the kernel image (no root needed).
fn resolve_kallsyms(
    boot: &BootImage,
    btf_at: Option<(usize, usize)>,
    cli: &Cli,
) -> Result<Kallsyms> {
    if let Some(path) = obtain_kallsyms(cli.kallsyms.as_deref())? {
        if cli.kallsyms.is_some() {
            // an explicit --kallsyms fails loudly instead of falling back
            return parse_kallsyms_file(&path);
        }
        // kptr_restrict zeroes every address; treat that as a missing table
        if let Ok(ks) = parse_kallsyms_file(&path) {
            if ks
                .symbols
                .values()
                .any(|addrs| addrs.iter().any(|&a| a != 0))
            {
                return Ok(ks);
            }
        }
    }
    kallsyms_finder::recover(&boot.kernel, btf_at)
        .map_err(|err| ExtractError::kallsyms(err.to_string()))
}

/// `selinux_state`'s field facts: `(enforcing offset, the byte of the W1 value
/// that lands on initialized, source)`. The second value is relative: the write
/// starts at `selinux_state + enforcing`, so initialized's value byte is
/// `initialized - enforcing`.
///
/// BTF when present (any coherent layout, including a `disabled` byte); else
/// the measured release table. `None` = fail closed, the profile omits the
/// block and the native keeps its release-derived layout.
///
/// `5.4` keeps the unconditional `disabled` byte (enforcing@1, initialized@3);
/// `5.10` gates it out with `CONFIG_SECURITY_SELINUX_DISABLE` off
/// (enforcing@0, initialized@2). The config premises ride the source string as
/// provenance — never a gate. Measured on the venus 5.4.274 and star 5.4.233
/// Images (`docs/analysis/five-four-support-plan.md` §1.1).
fn selinux_layout(
    btf: Option<&Btf>,
    release: &str,
    config: Option<&ikconfig::KernelConfig>,
) -> Option<(u32, u32, String)> {
    if let Some(btf) = btf {
        let enforcing = btf.field("selinux_state", "enforcing")?;
        let initialized = btf.field("selinux_state", "initialized")?;
        if enforcing >= 8 || initialized >= 8 || initialized <= enforcing {
            eprintln!(
                "warning: unexpected selinux_state layout (enforcing {enforcing}, \
                 initialized {initialized}); the selinux block is omitted"
            );
            return None;
        }
        return Some((enforcing, initialized - enforcing, "btf".to_string()));
    }
    /* No BTF: the measured release table. A release not in it fails closed;
     * 5.15/6.1/6.6/6.12 carry BTF, so a no-BTF member of those families is
     * outside the measured set. */
    let mut parts = release.split('.');
    let major: u32 = parts.next()?.parse().ok()?;
    let minor: u32 = parts.next()?.parse().ok()?;
    let (enforcing, initialized) = match (major, minor) {
        (5, 10) => (0, 2),
        (5, 4) => (1, 2),
        _ => return None,
    };
    let source = match config {
        Some(config) => format!(
            "release-template {major}.{minor}; SELINUX={} DEVELOP={} DISABLE={}",
            config.value("CONFIG_SECURITY_SELINUX"),
            config.value("CONFIG_SECURITY_SELINUX_DEVELOP"),
            config.value("CONFIG_SECURITY_SELINUX_DISABLE"),
        ),
        None => format!("release-template {major}.{minor}; no IKCONFIG"),
    };
    Some((enforcing, initialized, source))
}

/// Removes the payload extraction directory when the pass ends (success or
/// error), so `--work-dir` (the app's filesDir) does not collect the images.
struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct PreparedInputs {
    boot: PathBuf,
    xbl_config: Option<PathBuf>,
    uefi: Option<PathBuf>,
    vendor_boot: Option<PathBuf>,
    dtbo: Option<PathBuf>,
    _payload_guard: Option<TempDirGuard>,
}

/// Resolve the analysis inputs from the CLI flags and, for a payload/OTA
/// input, extract the needed partitions once for the whole session.
fn prepare_inputs(cli: &Cli) -> Result<PreparedInputs> {
    let image = cli
        .image
        .as_ref()
        .ok_or_else(|| ExtractError::new("an input image is required"))?;
    let mut boot_path = image.clone();
    let mut xbl_path = cli.xbl_config.clone();
    let mut uefi_path = cli.uefi.clone();
    let mut vendor_boot_path = cli.vendor_boot.clone();
    let mut dtbo_path = cli.dtbo.clone();
    let work_root = cli.work_dir.clone().unwrap_or_else(std::env::temp_dir);
    let payload_work_dir = payload::looks_like_payload(image.to_string_lossy().as_ref())
        .then(|| work_root.join(format!("ghostlock-payload-{}", std::process::id())));
    /* Lives for the whole pass: the extracted boot/sidecar paths are read
     * after the payload block, so the directory must survive until the pass
     * (or, interactively, the session) returns. */
    let payload_guard = payload_work_dir
        .as_ref()
        .map(|dir| TempDirGuard(dir.clone()));

    if let Some(work_dir) = &payload_work_dir {
        let work_dir = work_dir.clone();
        let input = image.to_string_lossy();
        // Header + manifest only, then selective download of the partitions
        // the analysis needs; an empty list would pull the whole payload.
        let meta_view = payload::open_payload_meta(&input)
            .map_err(|err| ExtractError::new(format!("{err:#}")))?;
        let want = payload::analysis_partition_names(&meta_view)
            .map_err(|err| ExtractError::new(format!("{err:#}")))?;
        eprintln!("info: analyzing partitions: {}", want.join(", "));
        let payload_view = payload::open_payload_for(&input, &work_dir, &want, download_progress())
            .map_err(|err| ExtractError::new(format!("{err:#}")))?;
        let inputs = payload::extract_analysis_inputs(&payload_view, &work_dir)
            .map_err(|err| ExtractError::new(format!("{err:#}")))?;
        /* The payload's own partitions are authoritative; an explicitly
         * attached sidecar only fills a partition the payload lacks. */
        boot_path = inputs.boot;
        xbl_path = inputs.xbl_config.or(xbl_path);
        uefi_path = inputs.uefi.or(uefi_path);
        vendor_boot_path = inputs.vendor_boot.or(vendor_boot_path);
        dtbo_path = inputs.dtbo.or(dtbo_path);
        let show = |path: &Option<PathBuf>| {
            path.as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "none".to_string())
        };
        eprintln!(
            "info: extracted boot={} xbl_config={} uefi={} vendor_boot={} dtbo={} from payload",
            boot_path.display(),
            show(&xbl_path),
            show(&uefi_path),
            show(&vendor_boot_path),
            show(&dtbo_path)
        );
    }

    Ok(PreparedInputs {
        boot: boot_path,
        xbl_config: xbl_path,
        uefi: uefi_path,
        vendor_boot: vendor_boot_path,
        dtbo: dtbo_path,
        _payload_guard: payload_guard,
    })
}

fn run(cli: &Cli) -> Result<i32> {
    let sources = prepare_inputs(cli)?;
    match run_pass(cli, &sources, None)? {
        PassOutcome::Exit(code) => Ok(code),
        PassOutcome::Restart { .. } => unreachable!("non-interactive pass never restarts"),
    }
}

enum PassOutcome {
    Exit(i32),
    Restart {
        slot: interactive::SidecarSlot,
        path: PathBuf,
    },
}

enum PipelineOrderChoice {
    Order(Vec<String>),
    Exit(i32),
    EmptyAmbiguous,
}

/// Engine-independent kernel facts, collected once before any profile is built.
/// No route selection, anchor/stride decision, or GhostLock-only field belongs
/// here: the profile engines consume these facts and decide what can run.
struct KernelFacts {
    boot: BootImage,
    symbols: BTreeMap<String, BTreeSet<u64>>,
    btf: Option<Btf>,
    btf_size: usize,
    release: Option<String>,
    release_major: Option<u32>,
    base: u64,
    rel_symbols: BTreeMap<String, BTreeSet<u64>>,
    sorted_offsets: Vec<u64>,
    symbol_offsets: BTreeMap<String, Option<u64>>,
    struct_offsets: BTreeMap<String, Option<u32>>,
    field_sources: BTreeMap<String, String>,
    pselect_outcome: analysis::PselectOutcome,
    pselect_shift: Option<i64>,
    kernel_phys_load: Option<u64>,
    kernel_phys_offset: Option<u64>,
    phys_source: &'static str,
    phys_reason: Option<String>,
    primitive_ok: Option<u64>,
    primitive_refusal: Option<String>,
    primitive_error: Option<String>,
    cve_fixed: bool,
    umh_facts: Option<umh::UhmFacts>,
    kdp_enabled: bool,
    pipeline_facts: pipeline::PipelineFacts,
    timer_analysis: Option<timer::Analysis>,
    timer_fragment: Option<document::Node>,
    timer_evidence: Option<serde_json::Value>,
    proxy_guard: Option<String>,
    task_size_guard: Option<String>,
    pending_cmdline_sidecar: Option<Vec<&'static str>>,
    effective_family: &'static str,
    layouts: Option<layout::LayoutFacts>,
    cred: Vec<(String, String)>,
    extra_offsets: report::ConfExtraOffsets,
    selinux_fields: Option<(u32, u32, String)>,
}

fn emit_output(cli: &Cli, output: &str) -> Result<()> {
    if let Some(out) = &cli.out {
        std::fs::write(out, output).map_err(|err| ExtractError::new(format!("{err}")))?;
    } else {
        print!("{output}");
    }
    Ok(())
}

fn resolve_soc_family(
    cli: &Cli,
    effective_family: &'static str,
    mut interactive_session: Option<&mut interactive::Interactive>,
) -> Result<&'static str> {
    match interactive_session.as_deref_mut() {
        Some(session) => {
            if let Some(answered) = session.soc_family.as_deref() {
                soc_family_static(answered)
            } else if effective_family == "unknown"
                && cli.soc_family.is_none()
                && !session.soc_family_skipped
            {
                let question = interactive::Question::SocFamily {
                    options: vec!["qcom", "mtk", "google", "xring", "exynos", "unknown"],
                };
                match session.ask(&question)? {
                    interactive::Answer::Skip => {
                        session.soc_family_skipped = true;
                        eprintln!(
                            "info: interactive: soc_family=unknown (fail-closed; the \
                             physical pair is required)"
                        );
                        Ok("unknown")
                    }
                    interactive::Answer::Pick(choice) => {
                        let family = soc_family_static(&choice)?;
                        session.soc_family = Some(family.to_string());
                        eprintln!("info: interactive: soc_family={family}");
                        Ok(family)
                    }
                    other => Err(ExtractError::new(format!(
                        "unexpected SoC family answer: {other:?}"
                    ))),
                }
            } else {
                Ok(effective_family)
            }
        }
        None => Ok(effective_family),
    }
}

fn select_pipeline_order(
    cli: &Cli,
    pipeline_verdicts: &[pipeline::PipelineOption],
) -> Result<PipelineOrderChoice> {
    if let Some(order) = cli.pipeline_order.as_deref() {
        if cli.pipeline.is_some() {
            eprintln!("error: pass --pipeline or --pipeline-order, not both");
            return Ok(PipelineOrderChoice::Exit(3));
        }
        if order.is_empty() {
            eprintln!("error: --pipeline-order is empty");
            return Ok(PipelineOrderChoice::Exit(3));
        }
        for name in order {
            match pipeline_verdicts
                .iter()
                .find(|entry| entry.pipeline == *name)
            {
                Some(entry) if entry.verdict == "infeasible" => {
                    eprintln!(
                        "error: pipeline-order entry {name} is infeasible on this \
                         kernel: {}",
                        entry.reason
                    );
                    return Ok(PipelineOrderChoice::Exit(3));
                }
                Some(entry) if entry.verdict == "unknown" => {
                    eprintln!(
                        "warning: pipeline-order entry {name} is unverified (unknown): {}",
                        entry.reason
                    );
                }
                Some(_) => {}
                None => {
                    eprintln!("error: unknown pipeline {name}");
                    return Ok(PipelineOrderChoice::Exit(3));
                }
            }
        }
        Ok(PipelineOrderChoice::Order(order.to_vec()))
    } else if let Some(forced) = cli.pipeline.as_deref() {
        match pipeline_verdicts
            .iter()
            .find(|entry| entry.pipeline == forced)
        {
            Some(entry) if entry.verdict == "infeasible" => {
                eprintln!(
                    "error: forced pipeline {forced} is infeasible on this kernel: {}",
                    entry.reason
                );
                Ok(PipelineOrderChoice::Exit(3))
            }
            Some(entry) if entry.verdict == "unknown" => {
                eprintln!(
                    "warning: forced pipeline {forced} is unverified (unknown): {}",
                    entry.reason
                );
                Ok(PipelineOrderChoice::Order(vec![forced.to_string()]))
            }
            Some(_) => Ok(PipelineOrderChoice::Order(vec![forced.to_string()])),
            None => {
                eprintln!("error: unknown pipeline {forced}");
                Ok(PipelineOrderChoice::Exit(3))
            }
        }
    } else if cli.no_disasm {
        eprintln!("warning: --no-disasm: pipeline not measured; the profile omits it");
        Ok(PipelineOrderChoice::Order(Vec::new()))
    } else {
        let order = pipeline::default_order(pipeline_verdicts);
        if order.is_empty()
            && pipeline_verdicts
                .iter()
                .any(|entry| entry.pipeline == "timer" && entry.verdict == "feasible")
        {
            Ok(PipelineOrderChoice::Order(vec!["timer".to_string()]))
        } else if order.is_empty() {
            eprintln!(
                "error: no feasible pipeline on this kernel; the profile cannot \
                 select one"
            );
            if cli.options_out.is_some() {
                Ok(PipelineOrderChoice::EmptyAmbiguous)
            } else {
                Ok(PipelineOrderChoice::Exit(7))
            }
        } else {
            Ok(PipelineOrderChoice::Order(order))
        }
    }
}

fn emit_explain(cli: &Cli, facts: &KernelFacts, inputs: &report::ConfInputs<'_>) {
    if !cli.explain {
        return;
    }
    let Some(layouts) = facts.layouts.as_ref() else {
        return;
    };
    let provenance = fact::Provenance {
        btf_present: facts.btf.is_some(),
        phys_source: facts.phys_source,
        route_forced: cli.route.is_some(),
        field_sources: &facts.field_sources,
        release: inputs.release,
        layouts,
    };
    let mut table = fact::explain_conf(inputs, &provenance, cli.device.as_deref());
    if let Some(analysis) = facts.timer_analysis.as_ref() {
        timer::report::push_fact_rows(&mut table, analysis);
    }
    eprint!("{}", table.render());
}

/// Stage 1: collect the engine-independent facts from the image and sidecars.
fn collect_kernel_facts(
    cli: &Cli,
    sources: &PreparedInputs,
    interactive: bool,
) -> Result<KernelFacts> {
    let boot = BootImage::load(&sources.boot)?;
    if let Some(path) = &cli.kernel_out {
        std::fs::write(path, &boot.kernel)
            .map_err(|err| ExtractError::new(format!("{}: {err}", path.display())))?;
        eprintln!(
            "info: kernel Image written to {} ({} bytes)",
            path.display(),
            boot.kernel.len()
        );
    }
    let image_facts = boot.image_facts();
    /* The shared template's scope is the series that produced it. The image's
     * own embedded IKCONFIG is authoritative; the KDP fact is read before the
     * timer pass because a KDP image has no usable timer endgame. It is also
     * a platform hint for the physical pair (CONFIG_PLATFORM_EXYNOS /
     * CONFIG_SOC_S5E*), so it is read before the sidecar facts are consumed. */
    let kernel_config = match ikconfig::KernelConfig::from_image(&boot.kernel) {
        Ok(config) => Some(config),
        Err(err) => {
            eprintln!("info: embedded IKCONFIG unavailable: {err}");
            None
        }
    };

    /* Platform-agnostic facts from the supplied images. Parsing never applies
     * a platform policy; the consumer below decides what they mean. */
    let xbl_fact: Option<std::result::Result<u64, String>> = sources
        .xbl_config
        .as_deref()
        .map(|path| recover_kernel_phys_load(path).map_err(|err| err.to_string()));
    let uefi_fact: Option<std::result::Result<u64, String>> = sources
        .uefi
        .as_deref()
        .map(|path| recover_kernel_phys_load_from_uefi(path).map_err(|err| err.to_string()));
    let vendor_boot_facts: Option<VendorBootFacts> = match sources.vendor_boot.as_deref() {
        Some(vb) => match recover_vendor_boot_facts(vb) {
            Ok(facts) => Some(facts),
            Err(err) => {
                eprintln!("info: vendor_boot parse failed: {err}; trying other sources");
                None
            }
        },
        None => None,
    };
    let dtbo_facts: Option<std::result::Result<dtbo::DtbFacts, String>> = sources
        .dtbo
        .as_deref()
        .map(|path| dtbo::facts_from_path(path).map_err(|err| err.to_string()));
    let dtbo_facts_ok = dtbo_facts.as_ref().and_then(|result| result.as_ref().ok());

    let mut effective_family = effective_soc_family(
        cli,
        &boot,
        "unset",
        sources.xbl_config.is_some(),
        sources.uefi.is_some(),
    );
    if effective_family == "unknown"
        && phys::facts_hint_exynos(
            vendor_boot_facts.as_ref(),
            dtbo_facts_ok,
            kernel_config.as_ref(),
        )
    {
        effective_family = "exynos";
        eprintln!("info: platform hint: exynos (image facts)");
    }

    let mut phys_source = "unset";
    let mut kernel_phys_load: Option<u64> = None;
    let mut kernel_phys_offset: Option<u64> = None;
    let mut phys_reason: Option<String> = None;

    if let Some(result) = xbl_fact.as_ref() {
        match result {
            Ok(phys) => {
                phys_source = "xbl_config FDT";
                kernel_phys_load = Some(*phys);
            }
            Err(err) => {
                eprintln!("info: xbl_config FDT parse failed: {err}; trying the uefi memory map")
            }
        }
    }
    if kernel_phys_load.is_none() {
        if let Some(result) = uefi_fact.as_ref() {
            match result {
                Ok(phys) => {
                    phys_source = "uefi memory map";
                    eprintln!("info: kernel_phys_load=0x{phys:x} (uefi memory map)");
                    kernel_phys_load = Some(*phys);
                }
                Err(err) => eprintln!(
                    "warning: uefi memory-map parse failed: {err}; proceeding with boot-only analysis"
                ),
            }
        }
    }
    if kernel_phys_load.is_none() && cli.phys.is_some() {
        phys_source = "--phys";
        kernel_phys_load = cli.phys;
    }

    if effective_family == "exynos" {
        /* Exynos consumes the facts with the accepted S-Boot rule: the
         * vendor_boot embedded DTB /memory is the DRAM base (offset), the
         * load is base + arm64 Image text_offset. The vendor_boot header
         * kernel_addr is a default here and is ignored. */
        match vendor_boot_facts.as_ref() {
            Some(facts) => {
                if let Some(err) = &facts.dtb_error {
                    eprintln!("warning: vendor_boot embedded DTB unusable: {err}");
                }
                match phys::exynos_phys_from_facts(facts, &image_facts) {
                    Ok((load, offset)) => {
                        if kernel_phys_offset.is_none() {
                            kernel_phys_offset = Some(offset);
                        }
                        if kernel_phys_load.is_none() {
                            kernel_phys_load = Some(load);
                            phys_source = phys::EXYNOS_PHYS_SOURCE;
                        }
                        eprintln!(
                            "info: vendor_boot DTB /memory; kernel_phys_offset=0x{offset:x}"
                        );
                        eprintln!(
                            "info: exynos S-Boot rule; kernel_phys_load=0x{load:x} \
                             (DRAM base 0x{offset:x} + text_offset 0x{:x})",
                            image_facts.text_offset.unwrap_or(0)
                        );
                    }
                    Err(reason) => {
                        phys_reason = Some(
                            facts
                                .dtb_error
                                .clone()
                                .map(|err| format!("vendor_boot embedded DTB unusable: {err}"))
                                .unwrap_or(reason),
                        );
                        eprintln!(
                            "warning: exynos physical layout incomplete: {}",
                            phys_reason.as_deref().unwrap_or("")
                        );
                    }
                }
            }
            None => {
                phys_reason = Some(
                    "vendor_boot.img is required to derive the Exynos DRAM base".to_string(),
                );
            }
        }
        if kernel_phys_offset.is_none() {
            if let Some(offset) = cli.phys_offset {
                eprintln!("info: --phys-offset; kernel_phys_offset=0x{offset:x}");
                kernel_phys_offset = Some(offset);
            }
        }
        if kernel_phys_load.is_none() {
            if let (Some(offset), Some(text_offset)) =
                (kernel_phys_offset, image_facts.text_offset)
            {
                if let Some(load) = offset.checked_add(text_offset) {
                    kernel_phys_load = Some(load);
                    phys_source = phys::EXYNOS_PHYS_SOURCE;
                    eprintln!(
                        "info: exynos S-Boot rule; kernel_phys_load=0x{load:x} \
                         (DRAM base 0x{offset:x} + text_offset 0x{text_offset:x})"
                    );
                }
            }
        }
        if kernel_phys_load.is_some() && kernel_phys_offset.is_some() {
            phys_reason = None;
        }
    } else {
        // vendor_boot.img (MediaTek): kernel_addr supplies kernel_phys_load,
        // and the DTB in its dtb section supplies kernel_phys_offset from
        // /memory. The MediaTek consumer lives in vendor_boot_phys_from_facts;
        // other families do not consume these facts.
        let mut vendor_boot_phys_offset: Option<u64> = None;
        if let Some(facts) = vendor_boot_facts.as_ref() {
            match vendor_boot_phys_from_facts(facts) {
                Ok(info) => {
                    if kernel_phys_load.is_none() {
                        kernel_phys_load = Some(info.kernel_addr);
                        phys_source = "vendor_boot header (MediaTek)";
                        eprintln!(
                            "info: vendor_boot; kernel_phys_load=0x{:x}",
                            info.kernel_addr
                        );
                    } else {
                        eprintln!(
                            "info: vendor_boot; kernel_addr=0x{:x} \
                             (kernel_phys_load already resolved)",
                            info.kernel_addr
                        );
                    }
                    if let Some(err) = &info.dtb_error {
                        eprintln!("warning: vendor_boot embedded DTB unusable: {err}");
                    }
                    match info.source {
                        PhysOffsetSource::EmbeddedDtb => {
                            let offset = info.phys_offset.unwrap_or(0);
                            eprintln!(
                                "info: vendor_boot DTB /memory; \
                                 kernel_phys_offset=0x{offset:x}"
                            );
                            if let (Some(header), Some(dtb)) =
                                (info.header_offset, info.phys_offset)
                            {
                                if header != dtb {
                                    eprintln!(
                                        "warning: header alignment implies \
                                         kernel_phys_offset=0x{header:x}; the DTB \
                                         /memory node wins"
                                    );
                                }
                            }
                        }
                        PhysOffsetSource::HeaderAlignment => {
                            let offset = info.phys_offset.unwrap_or(0);
                            eprintln!(
                                "info: vendor_boot header alignment; \
                                 kernel_phys_offset=0x{offset:x}"
                            );
                        }
                        PhysOffsetSource::Unset => eprintln!(
                            "info: vendor_boot; kernel_phys_offset not provable \
                             (MiB-aligned kernel_addr and no usable embedded DTB); \
                             pass --dtbo to supply it"
                        ),
                    }
                    vendor_boot_phys_offset = info.phys_offset;
                }
                Err(err) => {
                    eprintln!("info: vendor_boot parse failed: {err}; trying other sources")
                }
            }
        }
        if vendor_boot_phys_offset.is_none() {
            if let Some(result) = dtbo_facts.as_ref() {
                match result {
                    Ok(facts) => {
                        if let Some(base) = facts.memory_base {
                            eprintln!("info: dtbo /memory; kernel_phys_offset=0x{base:x}");
                            vendor_boot_phys_offset = Some(base);
                        } else {
                            eprintln!(
                                "warning: dtbo parse failed: no /memory node with a reg \
                                 property in the DTB"
                            );
                        }
                    }
                    Err(err) => eprintln!("warning: dtbo parse failed: {err}"),
                }
            }
        }
        kernel_phys_offset = vendor_boot_phys_offset;
        if kernel_phys_offset.is_none() {
            if let Some(offset) = cli.phys_offset {
                eprintln!("info: --phys-offset; kernel_phys_offset=0x{offset:x}");
                kernel_phys_offset = Some(offset);
            }
        }
    }

    let btf_at = boot.embedded_btf_at();
    let ks = resolve_kallsyms(
        &boot,
        btf_at.as_ref().map(|(offset, blob)| (*offset, blob.len())),
        cli,
    )?;
    let btf_raw = btf_at.as_ref().map(|(_, blob)| blob.clone());
    let btf = btf_raw.as_deref().map(Btf::new).transpose()?;
    if btf.is_none() {
        eprintln!(
            "info: no embedded BTF; symbols from kallsyms, struct layout from image \
             derivation and labelled templates"
        );
    }

    let kdp_source = ikconfig::kdp_source(kernel_config.as_ref(), &ks.symbols);

    /* The 98260 timer analysis runs on the same parse: one pass, one document.
     * It is the only engine a CVE-2026-43499-refused image can still use, and
     * its fragment joins the shared kernel facts below. A timer failure is
     * logged and never fails the native derivation.
     *
     * A KDP image has no timer endgame: the fake cred panics in
     * security_integrity_current and the real uid write targets the KDP/RKP
     * read-only cred jar. Suppress the block (and every timer pipeline/evidence
     * artifact) so the profile cannot advertise a route KDP blocks. */
    /* The kernel command-line carriers (boot header, vendor_boot, DTB
     * /chosen/bootargs, built-in CONFIG_CMDLINE): the proxy-execution guard
     * and the dynamic task_struct size both depend on the merged line. */
    let (cmdline_evidence, missing_images) = collect_cmdline_evidence(
        &boot,
        sources.vendor_boot.as_deref(),
        sources.dtbo.as_deref(),
        kernel_config.as_ref(),
    );
    /* Set when a timer guard fails on the boot command-line carriers (not on
     * an image fact): the missing sidecars then decide whether retrying with
     * vendor_boot/dtbo can complete the pass. */
    let cmdline_blocked = std::cell::Cell::new(false);
    if let Some(path) = &cli.qemu_info_out {
        let cpu = cmdline::qemu_cpu_model(kernel_config.as_ref());
        let effective_cmdline = cmdline_evidence
            .effective()
            .iter()
            .map(|source| source.text.trim())
            .filter(|text| !text.is_empty())
            .collect::<Vec<_>>()
            .join(" ");
        let info = serde_json::json!({
            "release": boot.release(),
            "boot_cmdline": cmdline_evidence.bootloader_cmdline(),
            "effective_cmdline": effective_cmdline,
            "cmdline_complete": cmdline_evidence.complete,
            "incomplete_reason": cmdline_evidence.incomplete_reason,
            "cpu": cpu,
            "bti_kernel": cpu == "max",
            "builtin_cmdline": cmdline_evidence.builtin.text,
            "builtin_force": cmdline_evidence.builtin.force,
            "builtin_extend": cmdline_evidence.builtin.extend,
        });
        let text = serde_json::to_string_pretty(&info)
            .map_err(|err| ExtractError::new(format!("cannot serialize QEMU info: {err}")))?;
        std::fs::write(path, text + "\n")
            .map_err(|err| ExtractError::new(format!("{}: {err}", path.display())))?;
        eprintln!("info: QEMU boot info written to {}", path.display());
    }
    let timer_analysis = if kdp_source.is_some() {
        eprintln!(
            "info: timer: KDP is enabled; the timer route cannot bypass KDP; \
             timer block omitted"
        );
        None
    } else {
        analyze_timer(
            &boot,
            &ks,
            btf.as_ref(),
            cli,
            &cmdline_evidence,
            kernel_config.as_ref(),
        )?
    };
    let timer_endgame = timer::report::Endgame::parse(&cli.timer_endgame).ok_or_else(|| {
        ExtractError::new(format!(
            "--timer-endgame {}: expected real, fake or real,fake",
            cli.timer_endgame
        ))
    })?;
    /* 6.18 proxy-execution guard: the timer route's killable trigger needs
     * mmap_read_lock_killable() to fail with -EINTR after de_thread(), which
     * proxy execution defeats unless the effective boot command line carries
     * sched_proxy_exec=0. Emit no timer block unless that switch is proven. */
    let proxy_guard: Option<String> = timer_analysis.as_ref().and_then(|analysis| {
        let trigger = analysis.trigger.as_ref().map(|check| check.shape);
        let config_proxy = if analysis.has_ikconfig {
            analysis
                .config
                .get("CONFIG_SCHED_PROXY_EXEC")
                .map(String::as_str)
                .unwrap_or("n")
        } else if ks.symbols.contains_key("__sched_proxy_exec") {
            /* The static key exists only when CONFIG_SCHED_PROXY_EXEC=y; the
             * symbol is the compiled-in fact when IKCONFIG is unavailable. */
            "y"
        } else {
            "n"
        };
        if config_proxy != "y" || trigger != Some(timer::derive::TriggerShape::Killable) {
            return None;
        }
        if !analysis.has_ikconfig {
            return Some(
                "CONFIG_SCHED_PROXY_EXEC=y (the __sched_proxy_exec static key is in \
                 the image) but the image carries no IKCONFIG: the built-in \
                 CONFIG_CMDLINE (FORCE/EXTEND) is unreadable, so the effective \
                 proxy-execution state cannot be settled"
                    .to_string(),
            );
        }
        if let Some(reason) = cmdline_evidence.require_complete_reason() {
            cmdline_blocked.set(true);
            return Some(format!(
                "CONFIG_SCHED_PROXY_EXEC=y and the timer trigger is killable; the \
                 kernel command line cannot be settled: {reason}"
            ));
        }
        let decision = proxy_exec::sched_proxy_exec_decision(&cmdline_evidence.effective());
        if decision.state == Some(false) {
            eprintln!(
                "info: timer: sched_proxy_exec=0 found in {} ({})",
                decision.source.unwrap_or("cmdline"),
                decision.token.as_deref().unwrap_or("sched_proxy_exec=0")
            );
            return None;
        }
        let default_enabled = proxy_exec::default_enabled_from_image(&ks.symbols, &boot.kernel);
        proxy_exec::timer_proxy_exec_block(config_proxy, default_enabled, trigger, &decision)
    });
    /* Dynamic task_struct size (CONFIG_GKI_DYNAMIC_TASK_STRUCT_SIZE): the
     * cache is sizeof(struct task_struct) + the boot command line's
     * android_arch_task_struct_size. Emit no timer block unless the command
     * line is settled (or a runtime slabinfo measurement supplied the size). */
    let task_size_guard: Option<String> = timer_analysis.as_ref().and_then(|analysis| {
        if !matches!(analysis.verdict, timer::Verdict::Vulnerable) {
            return None;
        }
        let config_dynamic = analysis
            .config
            .get("CONFIG_GKI_DYNAMIC_TASK_STRUCT_SIZE")
            .map(String::as_str)
            == Some("y");
        if !analysis.task_struct_dynamic && !config_dynamic {
            return None;
        }
        let runtime_slab = analysis
            .runtime
            .as_ref()
            .and_then(|facts| facts.slab_size("task_struct"))
            .is_some();
        let measured = analysis.sources.get("task_alloc_size")
            == Some(&timer::facts::Source::Slabinfo)
            || analysis.corroborated.get("task_alloc_size")
                == Some(&timer::facts::Source::Slabinfo);
        if runtime_slab && measured {
            return None;
        }
        if !analysis.has_ikconfig {
            return Some(
                "the image's task_struct size is dynamic (arch_task_struct_size) but \
                 the image carries no IKCONFIG: CONFIG_GKI_TASK_STRUCT_VENDOR_SIZE_MAX \
                 and the built-in CONFIG_CMDLINE are unreadable; supply \
                 --timer-runtime-facts or an image with IKCONFIG"
                    .to_string(),
            );
        }
        if cmdline::vendor_size_max(kernel_config.as_ref()).is_none() {
            return Some(
                "CONFIG_GKI_DYNAMIC_TASK_STRUCT_SIZE=y but \
                 CONFIG_GKI_TASK_STRUCT_VENDOR_SIZE_MAX is missing from the image \
                 config; android_arch_task_struct_size cannot be bounded"
                    .to_string(),
            );
        }
        if let Some(reason) = cmdline_evidence.require_complete_reason() {
            cmdline_blocked.set(true);
            return Some(format!(
                "the image's task_struct size is dynamic \
                 (CONFIG_GKI_DYNAMIC_TASK_STRUCT_SIZE=y); the kernel command line \
                 (android_arch_task_struct_size=) cannot be settled: {reason}"
            ));
        }
        if analysis.sources.get("task_alloc_size") != Some(&timer::facts::Source::Bootarg) {
            return Some(
                "the image's task_struct size is dynamic but timer.task_alloc_size \
                 could not be derived (sizeof base missing or \
                 android_arch_task_struct_size not resolved)"
                    .to_string(),
            );
        }
        None
    });
    let timer_guard: Option<String> = match (&proxy_guard, &task_size_guard) {
        (Some(proxy), Some(size)) => Some(format!("{proxy}; {size}")),
        (Some(proxy), None) => Some(proxy.clone()),
        (None, Some(size)) => Some(size.clone()),
        (None, None) => None,
    };
    /* The interactive prompt for a missing command-line sidecar is deferred
     * until the pass knows whether the physical pair also needs it, so the
     * question states the combined outcome (the app parses one result). */
    let mut pending_cmdline_sidecar: Option<Vec<&'static str>> = None;
    let timer_fragment_json = if let Some(reason) = &timer_guard {
        eprintln!("warning: timer: {reason}; timer block omitted");
        if cmdline_blocked.get() && !missing_images.is_empty() {
            /* Machine-readable for the app's prompt flow: the images that
             * would complete the boot command-line carriers. */
            eprintln!("info: sidecar_required={}", missing_images.join(","));
            if interactive {
                pending_cmdline_sidecar = Some(missing_images.clone());
            }
        }
        None
    } else {
        match timer_analysis.as_ref() {
            Some(analysis) => match &analysis.verdict {
                timer::Verdict::Vulnerable => {
                    match timer::report::render_fragment(analysis, timer_endgame) {
                        Ok(fragment) => Some(fragment),
                        Err(err) => {
                            eprintln!("warning: timer: the block is not derivable: {err}");
                            None
                        }
                    }
                }
                timer::Verdict::Patched => {
                    eprintln!("info: timer: CVE-2026-98260 is patched on this image");
                    None
                }
                timer::Verdict::Unknown(reason) => {
                    eprintln!("warning: timer: vulnerability unknown ({reason})");
                    None
                }
            },
            None => None,
        }
    };
    let timer_fragment = timer_fragment_json.as_ref().map(document::Node::from_json);
    let timer_evidence = match (timer_analysis.as_ref(), timer_fragment_json.as_ref()) {
        (Some(analysis), Some(fragment)) => {
            let mut evidence = timer::report::render_superset(analysis);
            evidence["document"] = fragment.clone();
            Some(evidence)
        }
        _ => None,
    };
    if let (Some(path), Some(analysis)) = (&cli.timer_conf_out, timer_analysis.as_ref()) {
        if timer_fragment.is_some() {
            let block = timer::report::render_timer_conf(analysis, timer_endgame)?;
            std::fs::write(path, block)
                .map_err(|err| ExtractError::new(format!("{}: {err}", path.display())))?;
            eprintln!("info: timer fragment written to {}", path.display());
        }
    }

    let mut kdp_slide_leak_site: Option<u64> = None;
    if kdp_source.is_some() {
        kdp_slide_leak_site = timer::derive::derive_create_site(&boot.kernel, &ks);
    }
    let symbols = ks.symbols;
    let text_base = kallsyms::unique(&symbols, "_text");
    let base = text_base.or_else(|| kallsyms::unique(&symbols, "_head"));
    let Some(base) = base else {
        return Err(ExtractError::new("_text/_head is not unique in kallsyms"));
    };

    /* The image's release scopes the series template/IKCONFIG predicate below. */
    let release = boot.release();
    if interactive {
        if let Some(image_release) = release.as_deref() {
            if let Some(warning) =
                release_mismatch_warning(image_release, running_kernel_release().as_deref())
            {
                eprintln!("{warning}");
            }
        }
    }
    let (rel_symbols, sorted_offsets) = relative_symbols(&symbols, base);
    let primitive = ensure_rtmutex_43499_unpatched(&boot.kernel, &rel_symbols, &sorted_offsets);
    /* A CVE-refused image still yields a document when a non-native engine (the
     * 98260 timer) is open: `ghostlock = null`, the full shared kernel block,
     * and the timer block. With no engine at all the pass exits 6 below. */
    let cve_fixed = primitive.is_err();
    let primitive_ok = primitive.as_ref().ok().copied();
    let primitive_error = primitive.as_ref().err().map(|err| err.to_string());
    /* The refusal sentence is the pipeline verdict's reason: the pipeline
     * classifier must see the primitive fact, or it reports a native route
     * feasible on an image whose document says `ghostlock = null`. */
    let primitive_refusal: Option<String> = match &primitive {
        Ok(_) => None,
        Err(ExtractError::AlreadyFixed(reason)) => Some(reason.clone()),
        Err(err) => Some(err.to_string()),
    };
    match &primitive {
        Ok(remove_waiter) => eprintln!(
            "info: CVE-2026-43499 primitive present \
             (remove_waiter@{remove_waiter:#x} still uses current)"
        ),
        Err(err) => eprintln!("warning: {err}"),
    }
    // The patch range is only the lowest-priority fallback for a blob-less
    // image; the embedded IKCONFIG was read before the timer pass.
    let series = release
        .as_deref()
        .map(|release| ikconfig::series_5_10(kernel_config.as_ref(), release))
        .unwrap_or(ikconfig::SeriesMatch::None {
            reason: "boot image carries no release string".to_string(),
        });
    let series_matched = series.matched();
    /* Samsung KDP is a positive image fact (config or the signature's entry
     * point; read before the timer pass). The app refuses the credential stage
     * when the profile says `kdp = 1`; absence is every pre-KDP kernel. */
    /* The KDP-safe stage's facts. Emitted for a KDP image, or forced by
     * `--umh` for the diting stage-only test profile. A failure leaves the
     * block absent, which disables the stage (fail closed); the app refuses
     * the credential stage on `kdp = 1` regardless. */
    let layout_fallback = release
        .as_deref()
        .is_some_and(family::is_5_10)
        .then(umh::layout_5_10);
    let mut umh_facts = if kdp_source.is_some() || cli.umh {
        umh::derive(
            &boot.kernel,
            base,
            &symbols,
            btf.as_ref(),
            layout_fallback.as_ref(),
        )
    } else {
        None
    };
    /* A KDP document with the GhostLock/UMH stage must carry the runtime-slide
     * leak recipe: the validator requires it. A site that cannot be derived
     * omits the whole umh block, so the image degrades to a DirtyFrag-only
     * profile when feasible (and otherwise fails the existing KDP rule) rather
     * than aborting the extraction. Non-KDP `--umh` lab documents stay
     * unchanged (no slide_leak, tracefs-free). */
    let mut slide_leak_failed = false;
    if kdp_source.is_some() && umh_facts.is_some() {
        match kdp_slide_leak_site {
            Some(offset) => {
                if let Some(facts) = umh_facts.as_mut() {
                    facts.slide_leak = Some(umh::UmhSlideLeak {
                        kind: umh::UmhLeakKind::KmemTimerCreate,
                        offset,
                    });
                }
            }
            None => {
                slide_leak_failed = true;
                umh_facts = None;
                eprintln!(
                    "warning: KDP slide-leak site (do_timer_create -> \
                     kmem_cache_alloc(posix_timers_cache)) not found; the umh \
                     block is omitted so GhostLock is not offered"
                );
            }
        }
    }
    if (kdp_source.is_some() || cli.umh) && umh_facts.is_none() && !slide_leak_failed {
        eprintln!(
            "warning: the KDP-safe stage facts are incomplete \
             (BTF/layout, helper pointer form, or host symbols); no umh block \
             is emitted and the stage stays disabled"
        );
    }
    if release.as_deref().is_some_and(family::is_5_10) {
        match &series {
            ikconfig::SeriesMatch::Fingerprint { fingerprint } => eprintln!(
                "info: series ikconfig:{fingerprint} (layout fingerprint matches the \
                 measured 5.10 series)"
            ),
            ikconfig::SeriesMatch::PatchRange { range } => eprintln!(
                "warning: series patch-range:{range} (no IKCONFIG); every template value \
                 is a heuristic"
            ),
            ikconfig::SeriesMatch::None { reason } => {
                eprintln!("warning: series none: {reason}; template fields stay null")
            }
        }
        if let Some(config) = &kernel_config {
            eprintln!("info: IKCONFIG full hash {}", config.full_hash());
        }
    }
    match release.as_deref() {
        Some(release) => {
            // 5.10 route geometry is derived from the image, so the 6.x
            // "unverified family" warning would misstate what was emitted.
            if !kernel_layout_verified(Some(release)) && !family::is_5_10(release) {
                let template = kernel_struct_macro(Some(release));
                eprintln!(
                    "warning: {release} is unverified{}; no family-derived \
                     geometry will be emitted",
                    template.map_or(String::new(), |name| format!(" (template {name} only)"))
                );
            }
        }
        None => {
            eprintln!("warning: boot image carries no kernel release string");
        }
    }
    if kernel_phys_load.is_none() && (boot.mtk_lz4 || boot.mtk_gzip) {
        if let Some(text_base) = text_base {
            match text_base.checked_sub(MTK_VADDR_BASE) {
                Some(derived) if derived == MTK_DEFAULT_PHYS_LOAD => {
                    eprintln!(
                        "info: MediaTek compressed image; _text confirms \
                         kernel_phys_load=0x{derived:x} (DRAM base)"
                    );
                    kernel_phys_load = Some(derived);
                    phys_source = "MediaTek DRAM base";
                }
                _ => {
                    eprintln!(
                        "warning: _text=0x{text_base:x} does not match the mtk \
                         DRAM-base mapping; kernel_phys_load left unset so the \
                         runtime derives it (pass --phys to override)"
                    );
                }
            }
        } else {
            eprintln!(
                "info: MediaTek compressed image; _text unavailable, leaving \
                 kernel_phys_load unset so the runtime derives it"
            );
        }
    }
    if effective_family == "unknown"
        && cli.soc_family.is_none()
        && phys_source.contains("MediaTek")
    {
        effective_family = "mtk";
    }
    /* One canonical line for the app: which source supplied the physical pair.
     * The parse flow uses it to decide whether to ask for the next recommended
     * image (xbl_config -> uefi, vendor_boot -> dtbo). */
    eprintln!("info: phys_source={phys_source}");

    if cli.anchor && cli.format != "conf" {
        eprintln!("warning: --anchor only affects --format conf; ignoring");
    }
    if cli.route.is_some() && cli.format != "conf" {
        eprintln!("warning: --route only affects --format conf; ignoring");
    }

    let mut symbol_offsets = resolve_symbols(&symbols, base);

    let mut derived: BTreeMap<String, u64> = BTreeMap::new();
    let release_major = release
        .as_deref()
        .and_then(|release| release.split('.').next())
        .and_then(|part| part.parse::<u32>().ok());
    // The pselect derivation runs for every image with BTF, and for a 5.10
    // image without it (the waiter layout is a 5.10 codegen constant). A
    // derivation failure is Unknown; only a geometric impossibility is
    // Infeasible.
    let pselect_outcome = if cli.no_disasm {
        analysis::PselectOutcome::NotAttempted("--no-disasm")
    } else if btf.is_some() || release_major == Some(5) {
        match derive_pselect_layout(
            &boot.kernel,
            &rel_symbols,
            &sorted_offsets,
            btf.as_ref(),
            PSELECT_ROUTE_NFDS,
        ) {
            Ok(layout) => {
                let shift = layout.shift as i64 - 2;
                let frame_parts: Vec<String> = [
                    "frame_pselect_wrapper",
                    "frame_pselect_dispatch",
                    "frame_pselect_core",
                    "frame_futex_wrapper",
                    "frame_futex_dispatch",
                    "frame_futex_wait",
                ]
                .iter()
                .filter_map(|key| {
                    layout.frames.get(*key).map(|value| {
                        format!("{}={:#x}", key.split('_').nth(1).unwrap_or(key), value)
                    })
                })
                .collect();
                eprintln!(
                    "info: pselect chain {} frames={} buffer={:#x} waiter={:#x} \
                     shift={shift} (derived {} - 2)",
                    layout.chain,
                    frame_parts.join(" "),
                    layout.pselect_buffer,
                    layout.waiter_local,
                    layout.shift,
                );
                analysis::PselectOutcome::Derived(Box::new(layout))
            }
            Err(ExtractError::Infeasible { message, numbers }) => {
                eprintln!("info: pselect route not feasible on this kernel: {message}");
                analysis::PselectOutcome::Infeasible { message, numbers }
            }
            Err(err) => {
                eprintln!("info: pselect_waiter_shift derivation failed: {err}");
                analysis::PselectOutcome::Failed(err.to_string())
            }
        }
    } else {
        analysis::PselectOutcome::NotAttempted("no embedded BTF")
    };

    if !cli.no_disasm {
        match derive_nf_logger_registration(
            &boot.kernel,
            &rel_symbols,
            &sorted_offsets,
            btf.as_ref(),
        ) {
            Ok(info) => {
                derived.insert("off_slide_loggers_0_1".to_string(), info.loggers_0_1);
                eprintln!(
                    "info: nf_logger loggers={:#x} nfulnl_logger={:#x} ulog={} slot={:#x}{}",
                    info.loggers,
                    info.nfulnl_logger,
                    info.nf_log_type_ulog,
                    info.loggers_0_1,
                    if btf.is_none() {
                        " (no BTF; structure verified, measured anchor)"
                    } else {
                        ""
                    }
                );
            }
            Err(err) => eprintln!("warning: nf_logger derivation failed: {err}"),
        }
    } else {
        eprintln!("info: --no-disasm; nf_logger uses the family fallback");
    }

    /* `resolve_symbols` seeds the measured 5.10 anchor (`loggers+0x10`). Do
     * not let that constant reach another family: when the derivation did not
     * close, BTF supplies the enum index, 5.10 keeps the measured constant, and
     * every other family omits the field rather than shipping a foreign one. */
    if !derived.contains_key("off_slide_loggers_0_1") {
        let loggers =
            kallsyms::unique(&symbols, "loggers").and_then(|value| value.checked_sub(base));
        let ulog = btf
            .as_ref()
            .and_then(|btf| btf.enum_value("nf_log_type", "NF_LOG_TYPE_ULOG"));
        let (fallback, source) = loggers_anchor_fallback(
            loggers,
            ulog,
            release.as_deref().is_some_and(family::is_5_10),
        );
        symbol_offsets.insert("off_slide_loggers_0_1".to_string(), fallback);
        match source {
            "btf-enum" => eprintln!(
                "info: nf_logger anchor loggers+{:#x} from the BTF enum",
                ulog.unwrap_or(0) as u64 * 8
            ),
            "heuristic-5.10" => {
                eprintln!("info: nf_logger anchor uses the measured 5.10 heuristic loggers+0x10")
            }
            _ => eprintln!("warning: nf_logger anchor omitted; no BTF enum and no family fallback"),
        }
    }

    let pselect_shift = match &pselect_outcome {
        analysis::PselectOutcome::Derived(layout) => Some(layout.shift as i64 - 2),
        _ if release_major == Some(5) => None,
        _ => {
            let shift = report::pselect_waiter_shift_for(release.as_deref());
            if let Some(shift) = shift {
                eprintln!(
                    "info: using verified-family pselect_waiter_shift={shift}; \
                     image-specific disassembly derivation was unavailable"
                );
            } else {
                eprintln!(
                    "warning: pselect_waiter_shift unavailable; no family fallback \
                     is defined for this release"
                );
            }
            shift
        }
    };
    if let Some(slot) = derived.get("off_slide_loggers_0_1").copied() {
        symbol_offsets.insert("off_slide_loggers_0_1".to_string(), Some(slot));
    }
    let mut struct_offsets = resolve_structs(btf.as_ref());
    let mut field_sources: BTreeMap<String, String> = BTreeMap::new();
    // Per-image derivation first: init_task and copy_process locate the fields
    // the image itself can prove. A field that does not close stays absent.
    // With BTF the same anchors are the same-domain witness: agreement is
    // `verified`, a contradiction is `suspect` and the field is withheld.
    if cli.format == "conf"
        && !cli.no_disasm
        && (btf.is_none() || release.as_deref().is_some_and(family::is_5_10))
    {
        let init_task = kallsyms::unique(&symbols, "init_task");
        let init_cred = kallsyms::unique(&symbols, "init_cred");
        let root_task_group = kallsyms::unique(&symbols, "root_task_group");
        if let (Some(init_task_va), Some(init_task_off)) = (
            init_task,
            symbol_offsets.get("off_init_task").copied().flatten(),
        ) {
            let derived = structs::derive_task_struct_5_10(
                &boot.kernel,
                &rel_symbols,
                &sorted_offsets,
                init_task_off,
                init_task_va,
                init_cred.unwrap_or(0),
                root_task_group.unwrap_or(0),
            );
            if !derived.values.is_empty() {
                let mut witness_conflicts = 0usize;
                for (name, value) in &derived.values {
                    let source = derived
                        .sources
                        .get(name)
                        .map(|source| source.to_string())
                        .unwrap_or_else(|| "image".to_string());
                    match (btf.is_some(), struct_offsets.get(*name).copied().flatten()) {
                        (true, Some(btf_value)) if btf_value == *value => {
                            field_sources
                                .insert((*name).to_string(), format!("verified:btf+{source}"));
                        }
                        (true, Some(btf_value)) => {
                            eprintln!(
                                "warning: {name}: BTF says {btf_value}; the image anchor says \
                                 {value}; suspect, not emitted"
                            );
                            struct_offsets.insert((*name).to_string(), None);
                            field_sources
                                .insert((*name).to_string(), format!("suspect:btf+{source}"));
                            witness_conflicts += 1;
                        }
                        _ => {
                            struct_offsets.insert((*name).to_string(), Some(*value));
                            field_sources.insert((*name).to_string(), format!("derived:{source}"));
                        }
                    }
                }
                let label = if btf.is_some() {
                    format!("the image anchor agreed with BTF on {} fields, {witness_conflicts} suspected", derived.values.len())
                } else {
                    format!("no BTF; task_struct derived from the image ({} fields)", derived.values.len())
                };
                eprintln!("info: {label}");
            }
        }
    }
    // The template fills the profile contract, not the diagnostic report: the
    // JSON/text formats keep showing what the image itself yielded. It fills
    // only inside the measured series and only the fields the derivation did
    // not close; a fingerprint mismatch leaves the rest null.
    if btf.is_none() && cli.format == "conf" && series_matched {
        for (name, template_value) in family::TASK_FIELDS {
            match struct_offsets.get(*name).copied().flatten() {
                Some(derived) if derived != *template_value => eprintln!(
                    "info: derived {name}={derived} overrides the series template \
                     {template_value}"
                ),
                Some(_) => {}
                None => {
                    struct_offsets.insert((*name).to_string(), Some(*template_value));
                    let source = if series.is_heuristic() {
                        format!("template:{} heuristic", series.label())
                    } else {
                        format!("template:{}", series.label())
                    };
                    field_sources.insert((*name).to_string(), source);
                }
            }
        }
        eprintln!(
            "info: no BTF; task_struct template filled the remaining fields ({})",
            series.label()
        );
        if series.is_heuristic() {
            eprintln!(
                "warning: task_struct values are heuristic (patch-range series, no IKCONFIG)"
            );
        }
    }
    // Per-field provenance for the generation log. The app copies these lines
    // into the parse entry's meta; a later disagreement is reviewable without
    // re-running the extractor.
    if btf.is_none() && cli.format == "conf" {
        for name in struct_offsets.keys() {
            let source = field_sources
                .get(name)
                .map(String::as_str)
                .unwrap_or("null");
            eprintln!("info: field_source {name}={source}");
        }
    }

    let mut pipeline_facts = pipeline::measure(
        &boot.kernel,
        &symbols,
        &rel_symbols,
        &sorted_offsets,
        kernel_config.as_ref(),
        !cli.no_disasm,
    );
    /* The KDP-safe stage's completeness decides the full chain's verdict on a
     * KDP image (docs/analysis/kdp-delivery-oracle-plan.md §5.4). `umh_facts`
     * is derived exactly for those images above; a hollow block is not. */
    pipeline_facts.kdp_stage = umh_facts.is_some();
    if !cli.analysis && !cli.anchor_scan {
    let missing: Vec<String> = symbol_offsets
        .iter()
        .filter(|(_, value)| value.is_none())
        .map(|(key, _)| key.clone())
        .collect();
    let mut tolerated: BTreeSet<String> = report::optional_symbols()
        .into_iter()
        .map(str::to_string)
        .collect();
    if cli.allow_missing {
        tolerated.extend(missing.iter().cloned());
    }
    let mut tolerated_missing: Vec<String> = missing
        .iter()
        .filter(|key| tolerated.contains(*key))
        .cloned()
        .collect();
    tolerated_missing.sort();
    for key in tolerated_missing {
        if key == "off_sig_enforce" {
            /* Absent or followed inside 8 bytes: the document states null
             * (no countermeasure target), not a fake zero offset. */
            eprintln!(
                "info: sig_enforce symbol absent or unsafe for an 8-byte write; emitted null"
            );
            continue;
        }
        symbol_offsets.insert(key.clone(), Some(0));
        if report::optional_symbols().contains(key.as_str()) {
            let display = key.strip_prefix("off_").unwrap_or(&key);
            eprintln!(
                "info: optional field {display} absent from kallsyms; emitted 0 (unused)"
            );
        } else {
            eprintln!(
                "warning: {key} not found in kallsyms; emitted 0x00000000 (runtime \
                 falls back to target.h default)"
            );
        }
    }
    // A conf candidate carries whatever the image yielded; the app's
    // pre-execution validation reports the gaps. Every other format keeps the
    // hard requirement.
    let candidate = cli.format == "conf";
    let tolerated_refs: BTreeSet<&str> = tolerated.iter().map(String::as_str).collect();
    match report::require_fields(&symbol_offsets, &tolerated_refs) {
        Ok(()) => {}
        Err(err) if candidate => eprintln!(
            "warning: {err}; writing an unverified candidate (missing fields are omitted and \
             validated by the app)"
        ),
        Err(err) => return Err(err),
    }
    if btf.is_some() {
        let struct_fields_u64: BTreeMap<String, Option<u64>> = struct_offsets
            .iter()
            .map(|(key, value)| (key.clone(), value.map(|v| v as u64)))
            .collect();
        match report::require_fields(&struct_fields_u64, &report::optional_struct_fields()) {
            Ok(()) => {}
            Err(err) if candidate => eprintln!(
                "warning: {err}; writing an unverified candidate (missing fields are omitted and \
                 validated by the app)"
            ),
            Err(err) => return Err(err),
        }
    }
    if let Some(mm_size) = struct_offsets.get("struct_mm_struct").copied().flatten() {
        let note = if mm_size > 0x500 {
            "; exceeds the compiled 0x500 default"
        } else {
            ""
        };
        eprintln!(
            "info: sizeof(mm_struct)=0x{mm_size:X} (BTF{note}); the spray uses the \
             measured kernel.heap.stride, not sizeof"
        );
    }
    }

    let btf_size = btf_raw.as_ref().map(|b| b.len()).unwrap_or(0);
    if cli.explain && cli.format != "conf" {
        eprintln!("warning: --explain is only meaningful with --format conf; ignoring");
    }
    if cli.options_out.is_some() && cli.format != "conf" {
        eprintln!("warning: --options-out is only meaningful with --format conf; ignoring");
    }
    if cli.document_out.is_some() && cli.format != "conf" {
        eprintln!("warning: --document-out is only meaningful with --format conf; ignoring");
    }
    if cli.device.is_some() && cli.format != "conf" {
        eprintln!("warning: --device is only meaningful with --format conf; ignoring");
    }
    let layouts = if cli.format == "conf" {
        release
            .as_deref()
            .map(|release_text| layout::derive(btf.as_ref(), release_text))
    } else {
        None
    };
    let cred: Vec<(String, String)> = if cli.format == "conf" {
        let major = release_major;
        let cred = if major == Some(5) {
            /* Image first: `sizeof(cred)` from `cred_init` bounds the
             * `init_cred` scan, so the derivation no longer depends on the
             * measured-series fingerprint (which only gates the template). */
            let cache = cache_sizes::derive(&boot.kernel, &rel_symbols, &sorted_offsets);
            let init_cred_off = symbol_offsets.get("off_init_cred").copied().flatten();
            let btf_cred = btf.as_ref().and_then(|btf| {
                let offset = init_cred_off?;
                let size = btf.size("cred")?;
                match derive_cred_5x(btf, &boot.kernel, offset) {
                    Ok(cred) => Some(report::conf_cred_5x(&cred, size)),
                    Err(err) => {
                        eprintln!("warning: 5.x credential derivation failed: {err}");
                        None
                    }
                }
            });
            let image_cred = init_cred_off.and_then(|offset| {
                let bound = cache.cred.unwrap_or(family::CRED_COPY_SIZE as u64) as usize;
                structs::derive_cred_layout_5_10(&boot.kernel, offset, base, bound)
            });
            match btf_cred {
                Some(cred) => cred,
                None => {
                    let copy_size = cache.cred.unwrap_or(family::CRED_COPY_SIZE as u64) as u32;
                    let cred = match image_cred {
                        Some(cred) => {
                            eprintln!(
                                "info: no BTF; cred caps and refs derived from init_cred \
                                 ({} refs, caps at {:#x}, copy {copy_size})",
                                cred.refs.len(),
                                cred.caps_offset
                            );
                            field_sources.insert(
                                "cred_layout.caps".to_string(),
                                "derived:init_cred".to_string(),
                            );
                            field_sources.insert(
                                "cred_layout.refs".to_string(),
                                "derived:init_cred".to_string(),
                            );
                            field_sources.insert(
                                "cred_layout.copy_size".to_string(),
                                if cache.cred.is_some() {
                                    "image:cred_init".to_string()
                                } else {
                                    "family-constant:5.10".to_string()
                                },
                            );
                            Some(cred)
                        }
                        None if series_matched => {
                            let fallback = init_cred_off.and_then(|offset| {
                                family::cred_from_image(&boot.kernel, offset, base)
                            });
                            if fallback.is_some() {
                                eprintln!(
                                    "warning: cred layout derivation failed; using the \
                                     measured-series offsets ({})",
                                    series.label()
                                );
                                field_sources.insert(
                                    "cred_layout.caps".to_string(),
                                    format!("family-constant:{}", series.label()),
                                );
                                field_sources.insert(
                                    "cred_layout.refs".to_string(),
                                    format!("family-constant:{}", series.label()),
                                );
                            }
                            fallback
                        }
                        None => None,
                    };
                    if series_matched && !field_sources.contains_key("cred_layout.copy_size") {
                        field_sources.insert(
                            "cred_layout.copy_size".to_string(),
                            format!("template:{}", series.label()),
                        );
                    }
                    field_sources.insert(
                        "cred_layout.usage".to_string(),
                        "family-constant:5.10".to_string(),
                    );
                    match cred {
                        Some(cred) => {
                            let mut entries = report::conf_cred_5x(&cred, copy_size);
                            entries.push((
                                "usage_offset".to_string(),
                                family::CRED_USAGE_OFFSET.to_string(),
                            ));
                            entries.push(("ref3_offset".to_string(), "0".to_string()));
                            entries.push(("ref3_image".to_string(), "0".to_string()));
                            if series.is_heuristic() {
                                eprintln!(
                                    "warning: cred copy size and usage are heuristic \
                                     (patch-range series, no IKCONFIG)"
                                );
                            }
                            entries
                        }
                        None => {
                            eprintln!(
                                "warning: credential template omitted; init_cred reference \
                                 pointers are not canonical kernel VAs"
                            );
                            Vec::new()
                        }
                    }
                }
            }
        } else {
            report::conf_cred_6x()
        };
        for name in [
            "cred_layout.caps",
            "cred_layout.refs",
            "cred_layout.copy_size",
            "cred_layout.usage",
        ] {
            if let Some(source) = field_sources.get(name) {
                eprintln!("info: field_source {name}={source}");
            }
        }
        cred
    } else {
        Vec::new()
    };
    let extra_offsets = report::ConfExtraOffsets {
        empty_zero_page: kallsyms::unique(&symbols, "empty_zero_page")
            .and_then(|value| value.checked_sub(base)),
    };    let selinux_fields = if cli.format == "conf" {
        release.as_deref().and_then(|release_text| {
            selinux_layout(btf.as_ref(), release_text, kernel_config.as_ref())
        })
    } else {
        None
    };
    let kdp_enabled = kdp_source.is_some();
    Ok(KernelFacts {
        boot,
        symbols,
        btf,
        btf_size,
        release,
        release_major,
        base,
        rel_symbols,
        sorted_offsets,
        symbol_offsets,
        struct_offsets,
        field_sources,
        pselect_outcome,
        pselect_shift,
        kernel_phys_load,
        kernel_phys_offset,
        phys_source,
        phys_reason,
        primitive_ok,
        primitive_refusal,
        primitive_error,
        cve_fixed,
        umh_facts,
        kdp_enabled,
        pipeline_facts,
        timer_analysis,
        timer_fragment,
        timer_evidence,
        proxy_guard,
        task_size_guard,
        pending_cmdline_sidecar,
        effective_family,
        layouts,
        cred,
        extra_offsets,
        selinux_fields,
    })
}

fn run_pass(
    cli: &Cli,
    sources: &PreparedInputs,
    interactive_session: Option<&mut interactive::Interactive>,
) -> Result<PassOutcome> {
    let accepted = match cli.accept_conditioned.as_deref() {
        Some(text) => Some(options::Acceptance::parse(text).map_err(ExtractError::new)?),
        None => None,
    };
    if accepted.is_some() && cli.options_out.is_none() && !cli.anchor {
        return Err(ExtractError::new(
            "--accept-conditioned affects the superset document or the conf cut; pass --options-out or --anchor",
        ));
    }
    if cli.stride.is_some() && cli.format != "conf" {
        eprintln!("warning: --stride only affects --format conf; ignoring");
    }
    if cli.format == "conf" {
        if let Some(value) = cli.stride {
            validate_stride(value, "--stride")?;
        }
    }
    let facts = collect_kernel_facts(cli, sources, interactive_session.is_some())?;

    if cli.analysis {
        let primitive = match facts.primitive_ok {
            Some(offset) => Ok(offset),
            None => Err(ExtractError::new(
                facts.primitive_error.clone().unwrap_or_default(),
            )),
        };
        let analysis_report = analysis::build(analysis::Input {
            release: facts.release.as_deref(),
            kernel: &facts.boot.kernel,
            symbols: &facts.symbols,
            rel_symbols: &facts.rel_symbols,
            sorted_offsets: &facts.sorted_offsets,
            btf: facts.btf.as_ref(),
            phys: facts.kernel_phys_load,
            phys_source: facts.phys_source,
            primitive,
            allow_disasm: !cli.no_disasm,
        });
        let text = analysis::render(&analysis_report);
        if let Some(path) = &cli.feasible_out {
            write_feasible_out(
                path,
                facts.release.as_deref().unwrap_or(""),
                &analysis_report.verdicts,
                analysis_report.suggestion,
            )?;
        }
        if let Some(out) = &cli.out {
            std::fs::write(out, text).map_err(|err| ExtractError::new(format!("{err}")))?;
        } else {
            print!("{text}");
        }
        return Ok(PassOutcome::Exit(0));
    }

    if cli.anchor_scan {
        let text = anchor_scan(
            &facts.rel_symbols,
            &facts.boot.kernel,
            cli.anchor_min_extent,
            cli.anchor_symbol.as_deref(),
        );
        if let Some(out) = &cli.out {
            std::fs::write(out, text).map_err(|err| ExtractError::new(format!("{err}")))?;
        } else {
            print!("{text}");
        }
        return Ok(PassOutcome::Exit(0));
    }

    if cli.format == "conf" {
        return build_conf_profile(cli, &facts, &accepted, interactive_session);
    }

    let report_value = report::build_report(
        facts.release.as_deref(),
        facts.base,
        facts.kernel_phys_load,
        &facts.symbol_offsets,
        &facts.struct_offsets,
        facts.btf_size,
        facts.pselect_shift,
    );
    let output = serde_json::to_string_pretty(&report_value).unwrap() + "\n";
    emit_output(cli, &output)?;
    let remaining: Vec<String> = facts
        .symbol_offsets
        .iter()
        .map(|(key, value)| (key.clone(), value.map(|v| v as u64)))
        .chain(
            facts
                .struct_offsets
                .iter()
                .map(|(key, value)| (key.clone(), value.map(|v| v as u64))),
        )
        .filter(|(_, value)| value.is_none())
        .map(|(key, _)| key.clone())
        .collect();
    if !remaining.is_empty() {
        eprintln!("missing: {}", remaining.join(", "));
    }
    Ok(PassOutcome::Exit(0))
}

/// Timer-only profile: a GhostLock-refused image with a derivable 98260 timer
/// block. No native route is selected, analysed, or discussed.
fn build_timer_only_profile(
    cli: &Cli,
    facts: &KernelFacts,
    release_text: &str,
    major: Option<u32>,
    mut interactive_session: Option<&mut interactive::Interactive>,
) -> Result<PassOutcome> {
    let pending_cmdline_sidecar = &facts.pending_cmdline_sidecar;
    if facts.timer_fragment.is_none() {
        if let Some(session) = interactive_session.as_deref_mut() {
            if let Some(tokens) = pending_cmdline_sidecar.as_deref() {
                /* A raw image without a boot header cannot be fixed by a
                 * sidecar; the app reports that failure instead of asking. */
                if !tokens.contains(&"boot") {
                    if let Some(slot) = interactive::next_required_image(tokens, &session.offered)
                    {
                        session.mark_offered(slot);
                        let question = interactive::Question::Sidecar {
                            image: slot.id(),
                            role: "required",
                            reason: "cmdline",
                            skip_outcome: "no_profile",
                        };
                        match session.ask(&question)? {
                            interactive::Answer::Skip => {
                                eprintln!(
                                    "warning: skipped required {}; no profile can be generated",
                                    slot.file_name()
                                );
                            }
                            interactive::Answer::Attach(path) => {
                                return Ok(PassOutcome::Restart { slot, path });
                            }
                            other => {
                                return Err(ExtractError::new(format!(
                                    "unexpected answer for {}: {other:?}",
                                    slot.file_name()
                                )));
                            }
                        }
                    }
                }
            }
        }
        if facts.kdp_enabled {
            eprintln!(
                "error: no engine can run: the native route is patched and the \
                 timer route cannot bypass KDP"
            );
        } else if let Some(reason) = &facts.proxy_guard {
            eprintln!(
                "error: no engine can run: the native route is patched and the \
                 timer route is blocked by the proxy-execution guard: {reason}"
            );
        } else if let Some(reason) = &facts.task_size_guard {
            eprintln!(
                "error: no engine can run: the native route is patched and the \
                 timer route is blocked by the dynamic task_struct size guard: {reason}"
            );
        } else {
            eprintln!(
                "error: no engine can run: the native route is patched and the timer \
                 block is not derivable"
            );
        }
        return Ok(PassOutcome::Exit(6));
    }
    eprintln!(
        "info: the native route is patched; emitting ghostlock = null \
         (devices = null; not runnable natively)"
    );

    let mut pipeline_verdicts = pipeline::verdicts_with_primitive(
        &facts.pipeline_facts,
        &[],
        facts.primitive_refusal.as_deref(),
    );
    if let Some(reason) = facts
        .timer_evidence
        .as_ref()
        .and_then(|evidence| evidence.get("verdict_reason"))
        .and_then(|value| value.as_str())
    {
        pipeline_verdicts.push(pipeline::PipelineOption {
            pipeline: "timer".to_string(),
            verdict: "feasible".to_string(),
            reason: format!("CVE-2026-98260: {reason}"),
        });
    }
    for verdict in &pipeline_verdicts {
        eprintln!(
            "info: pipeline {} {}: {}",
            verdict.pipeline, verdict.verdict, verdict.reason
        );
    }
    let pipeline_order = match select_pipeline_order(cli, &pipeline_verdicts)? {
        PipelineOrderChoice::Order(order) => order,
        PipelineOrderChoice::Exit(code) => return Ok(PassOutcome::Exit(code)),
        PipelineOrderChoice::EmptyAmbiguous => Vec::new(),
    };
    if let Some(path) = &cli.feasible_out {
        write_feasible_out(path, release_text, &[], None)?;
    }

    let layouts = facts
        .layouts
        .as_ref()
        .ok_or_else(|| ExtractError::new("--format conf requires a kernel release string"))?;
    let stage1 = facts
        .selinux_fields
        .as_ref()
        .map(|(enforcing, initialized, source)| report::Stage1Conf {
            selinux_enforcing: *enforcing,
            selinux_initialized: *initialized,
            selinux_source: source.clone(),
            w1_scratch: None,
        });
    let inputs = report::ConfInputs {
        release: release_text,
        phys: facts.kernel_phys_load,
        phys_offset: facts.kernel_phys_offset,
        phys_source: facts.phys_source,
        image_base: Some(facts.base),
        symbols: &facts.symbol_offsets,
        structs: &facts.struct_offsets,
        pipeline_order: &pipeline_order,
        kdp: facts.pipeline_facts.kdp,
        route: None,
        route_geometry: &[],
        cred: &facts.cred,
        extra_offsets: &facts.extra_offsets,
        layouts: Some(layouts),
        stage1: stage1.clone(),
        umh: facts.umh_facts.as_ref(),
    };
    let document = report::conf_document(
        &inputs,
        cli.device.as_deref(),
        true,
        facts.timer_fragment.as_ref(),
    );
    let superset = options::Superset {
        schema_version: options::SCHEMA_VERSION,
        release: release_text.to_string(),
        kernel_major: major,
        image_base: Some(facts.base),
        routes: Vec::new(),
        pipeline_facts: facts.pipeline_facts.clone(),
        pipelines: pipeline_verdicts,
        pipeline_order: pipeline_order.clone(),
        document,
        device_analysis: Vec::new(),
        timer_analysis: facts.timer_evidence.clone(),
    };
    if let Some(path) = &cli.options_out {
        let text = serde_json::to_string_pretty(&superset)
            .map_err(|err| ExtractError::new(format!("cannot serialize options: {err}")))?;
        std::fs::write(path, text + "\n")
            .map_err(|err| ExtractError::new(format!("{err}")))?;
        eprintln!("info: options superset written to {}", path.display());
    }
    if let Some(path) = &cli.document_out {
        let text = serde_json::to_string_pretty(&superset.document)
            .map_err(|err| ExtractError::new(format!("cannot serialize profile document: {err}")))?;
        std::fs::write(path, text + "\n")
            .map_err(|err| ExtractError::new(format!("{err}")))?;
        eprintln!("info: profile document written to {}", path.display());
    }
    if interactive_session.is_some() {
        let soc_family = resolve_soc_family(
            cli,
            facts.effective_family,
            interactive_session.as_deref_mut(),
        )?;
        let mut node = report::conf_document(
            &inputs,
            cli.device.as_deref(),
            true,
            facts.timer_fragment.as_ref(),
        );
        if let Some(value) = cli.stride {
            document::set_stride(&mut node, value);
        }
        let devices: Vec<String> = cli.device.iter().cloned().collect();
        let errors = validate::verify_document(&node, true, Some(soc_family), &devices).errors;
        if !errors.is_empty() {
            return Err(ExtractError::new(format!(
                "generated profile failed validation:\n{}",
                errors
                    .iter()
                    .map(|error| format!("  {error}"))
                    .collect::<Vec<_>>()
                    .join("\n")
            )));
        }
    }
    emit_explain(cli, facts, &inputs);
    let output = report::render_conf_facts_only_with_timer_edit(
        &inputs,
        cli.device.as_deref(),
        facts.timer_fragment.as_ref(),
        |node| {
            if let Some(value) = cli.stride {
                document::set_stride(node, value);
            }
        },
    );
    emit_output(cli, &output)?;
    Ok(PassOutcome::Exit(0))
}

/// Stage 2: choose the profile engine and build its document. A GhostLock-
/// capable image goes through the native route/anchor/stride engine; a cut
/// primitive goes straight to the timer-only document.
fn build_conf_profile(
    cli: &Cli,
    facts: &KernelFacts,
    accepted: &Option<options::Acceptance>,
    mut interactive_session: Option<&mut interactive::Interactive>,
) -> Result<PassOutcome> {
    let release = &facts.release;
    let base = facts.base;
    let release_major = facts.release_major;
    let pending_cmdline_sidecar = &facts.pending_cmdline_sidecar;
    let release_text = release
        .as_deref()
        .ok_or_else(|| ExtractError::new("--format conf requires a kernel release string"))?;
    let major = release_text
        .split('.')
        .next()
        .and_then(|part| part.parse::<u32>().ok());
    if major != Some(5) && major != Some(6) {
        return Err(ExtractError::new(format!(
            "--format conf needs a 5.x/6.x release, got {release_text}"
        )));
    }
    // Candidate output: emit everything the image actually yielded and
    // leave the rest out. Whether the result is complete enough to run is
    // decided by the app's pre-execution validation, not here.
    if cli.no_disasm && cli.route.is_none() {
        return Err(ExtractError::new(
            "--no-disasm with --format conf requires --route",
        ));
    }
    /* With `--options-out` an ambiguous pass still has to reach the common
     * facts so the superset can carry a cuttable profile; it exits 7 after
     * writing the document instead of returning here. */
    if facts.cve_fixed {
        return build_timer_only_profile(
            cli,
            facts,
            release_text,
            major,
            interactive_session.as_deref_mut(),
        );
    }
    let boot = &facts.boot;
    let symbols = &facts.symbols;
    let btf = &facts.btf;
    let rel_symbols = &facts.rel_symbols;
    let sorted_offsets = &facts.sorted_offsets;
    let symbol_offsets = &facts.symbol_offsets;
    let struct_offsets = &facts.struct_offsets;
    let pselect_outcome = &facts.pselect_outcome;
    let pselect_shift = facts.pselect_shift;
    let kernel_phys_load = facts.kernel_phys_load;
    let kernel_phys_offset = facts.kernel_phys_offset;
    let phys_source = facts.phys_source;
    let phys_reason = facts.phys_reason.as_deref();
    let primitive_refusal = &facts.primitive_refusal;
    let umh_facts = &facts.umh_facts;
    let pipeline_facts = &facts.pipeline_facts;
    let timer_fragment = &facts.timer_fragment;
    let timer_evidence = &facts.timer_evidence;
    let effective_family = facts.effective_family;
    let cred = facts.cred.as_slice();
    let extra_offsets = &facts.extra_offsets;
    let selinux_fields = &facts.selinux_fields;
    let layouts = facts
        .layouts
        .as_ref()
        .ok_or_else(|| ExtractError::new("--format conf requires a kernel release string"))?;

    let route_verdicts = analysis::route_verdicts(
        &boot.kernel,
        rel_symbols,
        sorted_offsets,
        btf.as_ref(),
        pselect_outcome,
        !cli.no_disasm,
        release.as_deref(),
    );
    for verdict in &route_verdicts {
        eprintln!(
            "info: route {} {}: {}",
            verdict.route,
            verdict.verdict.label(),
            verdict.reason
        );
    }
    let pipeline_verdicts = pipeline::verdicts_with_primitive(
        pipeline_facts,
        &route_verdicts,
        primitive_refusal.as_deref(),
    );
    for verdict in &pipeline_verdicts {
        eprintln!(
            "info: pipeline {} {}: {}",
            verdict.pipeline, verdict.verdict, verdict.reason
        );
    }
    let mut ambiguous = false;
    /* True when the conf superset pass leaves the route choice deferred to
     * the app: the route-less render already carries every feasible route
     * and the anchor, so the no-route warnings below would be false. */
    let mut route_deferred = false;
    let route = if let Some(forced) = cli.route.as_deref() {
        match route_verdicts
            .iter()
            .find(|verdict| verdict.route == forced)
        {
            Some(verdict) if verdict.verdict == analysis::Feasibility::Infeasible => {
                eprintln!(
                    "error: forced route {forced} is infeasible on this kernel: {}",
                    verdict.reason
                );
                return Ok(PassOutcome::Exit(3));
            }
            Some(verdict) => {
                if verdict.verdict == analysis::Feasibility::Unknown {
                    eprintln!(
                        "warning: forced route {forced} is unverified (unknown): {}",
                        verdict.reason
                    );
                }
                Some(forced.to_string())
            }
            None => {
                eprintln!("error: unknown route {forced}");
                return Ok(PassOutcome::Exit(3));
            }
        }
    } else {
        /* The zero-feasible fallback: the image's own do_futex frame rule
         * first, then the path probes. Neither reads a version family. */
        let fallback = {
            let hint = if !cli.no_disasm {
                family::route_hint(&boot.kernel, &rel_symbols, &sorted_offsets)
            } else {
                None
            };
            hint.or_else(|| {
                let paths = analysis::probe_paths(
                    &symbols,
                    &boot.kernel,
                    &rel_symbols,
                    &sorted_offsets,
                );
                let (suggested, _, reasons) = analysis::suggest_route(&paths);
                suggested.map(|route| (route, reasons.first().cloned().unwrap_or_default()))
            })
        };
        match analysis::select_route(&route_verdicts, fallback) {
            analysis::RouteSelection::Chosen {
                route,
                basis,
                reason,
            } => {
                eprintln!("info: route {route} selected ({basis:?}): {reason}");
                Some(route.to_string())
            }
            analysis::RouteSelection::Ambiguous { routes } => {
                if let Some(path) = &cli.feasible_out {
                    write_feasible_out(path, release_text, &route_verdicts, None)?;
                }
                if cli.format == "conf" {
                    /* The storage/export form is the superset: every
                     * feasible route is written and the app's route picker
                     * resolves the choice at run time. */
                    eprintln!(
                        "info: more than one feasible route ({}); writing the superset",
                        routes.join(", ")
                    );
                    route_deferred = true;
                    None
                } else {
                    eprintln!(
                        "error: more than one feasible route ({}); pass --route",
                        routes.join(", ")
                    );
                    return Ok(PassOutcome::Exit(7));
                }
            }
            analysis::RouteSelection::None { reason } => {
                eprintln!("warning: {reason}");
                None
            }
        }
    };
    let pipeline_order = match select_pipeline_order(cli, &pipeline_verdicts)? {
        PipelineOrderChoice::Order(order) => order,
        PipelineOrderChoice::Exit(code) => return Ok(PassOutcome::Exit(code)),
        PipelineOrderChoice::EmptyAmbiguous => {
            ambiguous = true;
            Vec::new()
        }
    };
    if let Some(path) = &cli.feasible_out {
        write_feasible_out(path, release_text, &route_verdicts, route.as_deref())?;
    }
    // select_stack is the only route that needs the derived pselect layout;
    // the 5.10 path already refused a forced Infeasible route, so this is
    // the pre-5.10 (family) path.
    if release_major != Some(5)
        && route
            .as_deref()
            .is_some_and(analysis::route_depends_on_pselect_layout)
    {
        if let analysis::PselectOutcome::Infeasible { message, .. } = &pselect_outcome {
            eprintln!("error: pselect route not feasible on this kernel: {message}");
            return Ok(PassOutcome::Exit(3));
        }
    }
    /* The compat select variant has no 64-bit `waiter_shift`; it is placed
     * from the compat strip home. Keying the geometry on the verdict's own
     * marker keeps the render and the superset consistent. */
    let compat_geometry_for =
        |verdict: &analysis::RouteVerdict| -> Option<Vec<(&'static str, i64)>> {
            if !verdict.is_compat_carrier() {
                return None;
            }
            let home = *verdict.numbers.get("waiter_home")?;
            let dst = *verdict.numbers.get("select_dst_depth")?;
            let abi = *verdict.numbers.get("compat_futex_abi")?;
            Some(report::conf_compat_route_geometry(home, dst, abi))
        };
    let chosen_compat = route
        .as_deref()
        .and_then(|name| route_verdicts.iter().find(|verdict| verdict.route == name))
        .and_then(compat_geometry_for);
    let compat_select = chosen_compat.is_some();
    /* The compat multicast variant has no 64-bit `waiter_off`/`buffer_size`;
     * it is placed from the compat copy's own offset and ABI. Keying on
     * the verdict's marker keeps the render and the superset consistent. */
    let chosen_compat_multicast = route
        .as_deref()
        .and_then(|name| route_verdicts.iter().find(|verdict| verdict.route == name))
        .filter(|verdict| verdict.is_compat_multicast())
        .map(|verdict| {
            report::conf_compat_multicast_route_geometry(&verdict.numbers, &struct_offsets)
        });
    let route_shift = if compat_select {
        None
    } else if route.as_deref() == Some("select_stack") {
        pselect_shift.or_else(|| {
            if release_major == Some(5) {
                eprintln!(
                    "warning: select_stack has no derived geometry; emitting the \
                     family waiter_shift={} as a labelled heuristic",
                    family::SELECT_WAITER_SHIFT
                );
                Some(family::SELECT_WAITER_SHIFT)
            } else {
                None
            }
        })
    } else {
        pselect_shift
    };
    let sigreturn_offsets = route_verdicts
        .iter()
        .find(|verdict| {
            verdict.route == "sigreturn" && verdict.verdict == analysis::Feasibility::Feasible
        })
        .and_then(|verdict| {
            Some((
                *verdict.numbers.get("off_sve")?,
                *verdict.numbers.get("off_plain")?,
            ))
        });
    if route.as_deref() == Some("sigreturn") && sigreturn_offsets.is_none() {
        eprintln!(
            "warning: sigreturn geometry has no image derivation; using the 5.10 \
             patch-range constants as a heuristic"
        );
    }
    /* The multicast block has no release-keyed branch: it is built from the
     * route verdict's own numbers (the setsockopt copy window and the strip
     * home this image's code produced). A route without a feasible verdict
     * has no image derivation -- its block is omitted and the built-in
     * profile supplies it, never a family constant. */
    let multicast_numbers = route
        .as_deref()
        .filter(|name| *name == "multicast_waiter")
        .and_then(|name| {
            route_verdicts.iter().find(|verdict| {
                verdict.route == name && verdict.verdict == analysis::Feasibility::Feasible
            })
        })
        .map(|verdict| &verdict.numbers);
    /* The waiter shape is a per-image fact; the render and the superset
     * both take it from the same layout derivation. */
    let mut geometry = if let Some(compat) = chosen_compat.clone() {
        compat
    } else if let Some(compat) = chosen_compat_multicast.clone() {
        compat
    } else if let Some(numbers) = multicast_numbers {
        report::conf_multicast_route_geometry(numbers, &struct_offsets)
    } else if let Some(route) = route.as_deref() {
        report::conf_route_geometry_with_sigreturn(
            route,
            release_text,
            route_shift,
            sigreturn_offsets,
            layouts.waiter_compact.value,
        )
    } else {
        Vec::new()
    };
    // On-device derivation: the fake rt_mutex lives in a zeroed .bss
    // region; the anchor triple is per image (offset, safe length, slot
    // pitch). The pitch is the family's sizeof(rt_mutex): the anchor scan
    // does not derive it (docs/analysis/anchor-derivation-plan.md).
    let mut policy_scratch: Option<anchor::W1Scratch> = None;
    if cli.anchor {
        match (cli.anchor_image, cli.anchor_bytes, cli.anchor_stride) {
            (Some(image), Some(bytes), Some(stride)) => {
                if stride == 0 || bytes < stride {
                    eprintln!(
                        "warning: lock anchor +0x{image:x}: 0x{bytes:x} bytes cannot \
                         hold one {stride}-byte slot; the triple is omitted"
                    );
                } else {
                    eprintln!(
                        "warning: operator-supplied lock anchor +0x{image:x}, \
                         0x{bytes:x} bytes, stride {stride} -- NOT derived; the \
                         anchor gate for {release_text} stays closed until a device \
                         gate records a pass"
                    );
                    geometry.push(("lock_anchor_image", image as i64));
                    geometry.push(("lock_anchor_bytes", bytes as i64));
                    geometry.push(("lock_anchor_stride", stride as i64));
                }
            }
            (None, None, None) => {
                match route.as_deref() {
                    Some(route)
                        if route == "select_stack"
                            || route == "sigreturn"
                            || route == "multicast_waiter" =>
                    {
                        /* The policy chain (options::auto_plan): the
                         * first unconditioned region with a slot, then an
                         * unconditioned second region. The superset and
                         * the CLI must not disagree. */
                        let initialized = selinux_fields
                            .as_ref()
                            .map(|(_, initialized, _)| *initialized);
                        let candidates = options::scan_candidates(&options::CandidateInput {
                            kernel: &boot.kernel,
                            rel_symbols: &rel_symbols,
                            phys_load: kernel_phys_load,
                            phys_offset: kernel_phys_offset,
                            initialized,
                        });
                        let plan = options::select_plan(
                            &options::plans_for(route, &candidates),
                            accepted.as_ref(),
                        )
                        .clone();
                        match plan.anchor {
                            Some(anchor) => {
                                let name = candidates
                                    .iter()
                                    .find(|candidate| {
                                        candidate.anchor.as_ref().map(|a| a.image)
                                            == Some(anchor.image)
                                    })
                                    .map(|candidate| {
                                        /* The log states the scan result in
                                         * plain words; the raw verdict token
                                         * (`needs-review`) stays in the
                                         * options superset only. */
                                        let verdict = match candidate.verdict.as_str() {
                                            "needs-review" => "live-read region, accepted",
                                            other => other,
                                        };
                                        format!(
                                            "{} ({}{})",
                                            candidate.name,
                                            verdict,
                                            if candidate.conditioned {
                                                ", conditioned"
                                            } else {
                                                ""
                                            }
                                        )
                                    })
                                    .unwrap_or_else(|| "region".to_string());
                                eprintln!(
                                    "info: auto plan anchor {name} +0x{:x}, 0x{:x} bytes, \
                                     stride {}, page_free={} ({})",
                                    anchor.image,
                                    anchor.bytes,
                                    anchor.stride,
                                    plan.page_free,
                                    plan.reason
                                );
                                geometry.push(("lock_anchor_image", anchor.image as i64));
                                geometry.push(("lock_anchor_bytes", anchor.bytes as i64));
                                geometry.push(("lock_anchor_stride", anchor.stride as i64));
                                policy_scratch =
                                    plan.scratch.as_ref().map(|placement| anchor::W1Scratch {
                                        image: placement.image,
                                        window: placement.window,
                                        reserved_first: placement.reserved_first.unwrap_or(0),
                                        reserved_last: placement.reserved_last.unwrap_or(0),
                                        inside_anchor: placement.reserved_first.is_some(),
                                        source: anchor::ScratchSource::Policy,
                                    });
                                if let Some(scratch) = policy_scratch {
                                    eprintln!(
                                        "info: auto plan scratch +0x{:x} ({}; {})",
                                        scratch.image,
                                        if scratch.inside_anchor {
                                            "in-anchor"
                                        } else {
                                            "second region"
                                        },
                                        if scratch.inside_anchor {
                                            format!(
                                                "reserves anchor slots {}..{}",
                                                scratch.reserved_first, scratch.reserved_last
                                            )
                                        } else {
                                            "no slot reservation".to_string()
                                        }
                                    );
                                }
                            }
                            None => eprintln!(
                                "warning: --anchor found no unconditional anchor region; \
                                 the profile falls back to the reclaimed page -- pass \
                                 --anchor-image/--anchor-bytes/--anchor-stride for a known \
                                 region"
                            ),
                        }
                    }
                    Some(route) => eprintln!(
                        "info: route {route} uses no lock anchor; no anchor emitted"
                    ),
                    None if route_deferred => {}
                    None => {
                        eprintln!("warning: --anchor: no route selected; nothing emitted")
                    }
                }
            }
            _ => eprintln!(
                "warning: --anchor-image/--anchor-bytes/--anchor-stride must be given \
                 together; the anchor triple is omitted"
            ),
        }
    }
    match route.as_deref() {
        Some(route) if geometry.is_empty() => eprintln!(
            "warning: no image-derived geometry for route {route}; writing an unverified \
             candidate route branch"
        ),
        Some(_) => {}
        None if route_deferred => {}
        None => eprintln!(
            "warning: no route could be inferred; writing release/common fields only \
             (pass --route to select one)"
        ),
    }
    if route.as_deref() == Some("multicast_waiter")
        && !geometry.iter().any(|(key, _)| *key == "task_offset")
    {
        eprintln!(
            "warning: rt_mutex_waiter task/lock offsets are missing from BTF; the multicast \
             geometry is partial"
        );
    }
    eprintln!(
        "info: {release_text} profile is an unverified candidate; the app validates fields \
         before any execution"
    );
    let w1_scratch = (|| {
        if !cli.anchor {
            if cli.w1_scratch_image.is_some() || cli.w1_scratch_symbol.is_some() {
                eprintln!(
                    "warning: --w1-scratch-image/--w1-scratch-symbol require \
                     --anchor (the effective page-free flag needs the route's \
                     anchor); the W1 scratch block is omitted"
                );
            }
            return None;
        }
        let field = |name: &str| {
            geometry
                .iter()
                .find(|(key, _)| *key == name)
                .map(|(_, value)| *value as u64)
        };
        let anchor_image = field("lock_anchor_image")?;
        let anchor_bytes = field("lock_anchor_bytes")?;
        let stride = field("lock_anchor_stride")?;
        let initialized = selinux_fields.as_ref()?.1;
        let load = kernel_phys_load?;
        let offset = kernel_phys_offset.unwrap_or(0x8000_0000);
        let delta = load.checked_sub(offset)?;
        if delta & 0xffff != 0 {
            eprintln!(
                "warning: physical delta 0x{delta:x} is not 64 KiB-aligned; the \
                 W1 scratch block is omitted"
            );
            return None;
        }
        match (cli.w1_scratch_image, cli.w1_scratch_symbol.as_deref()) {
            (Some(_), Some(_)) => {
                eprintln!(
                    "warning: --w1-scratch-image and --w1-scratch-symbol are \
                     mutually exclusive; the W1 scratch block is omitted"
                );
                None
            }
            (Some(image), None) => anchor::pick_w1_scratch_at(
                image,
                anchor_image,
                anchor_bytes,
                stride,
                delta,
                initialized,
            ),
            (None, Some(symbol)) => {
                let Some(offset) = rel_symbols
                    .get(symbol)
                    .and_then(|offsets| offsets.iter().next().copied())
                else {
                    eprintln!(
                        "warning: --w1-scratch-symbol {symbol}: not in kallsyms; \
                         the W1 scratch block is omitted"
                    );
                    return None;
                };
                let Some(next) = sorted_offsets.iter().copied().find(|off| *off > offset)
                else {
                    eprintln!(
                        "warning: --w1-scratch-symbol {symbol}: no following symbol \
                         bounds the region; the W1 scratch block is omitted"
                    );
                    return None;
                };
                let scratch = anchor::pick_w1_scratch_in_symbol(
                    offset,
                    next - offset,
                    &boot.kernel,
                    delta,
                    initialized,
                );
                if scratch.is_none() {
                    eprintln!(
                        "warning: --w1-scratch-symbol {symbol}: no admissible window \
                         in 0x{:x} bytes; the W1 scratch block is omitted",
                        next - offset
                    );
                }
                scratch
            }
            (None, None) => policy_scratch.or_else(|| {
                anchor::pick_w1_scratch(anchor_image, anchor_bytes, stride, delta, initialized)
            }),
        }
    })();
    let stage1 = selinux_fields
        .as_ref()
        .map(|(enforcing, initialized, source)| report::Stage1Conf {
            selinux_enforcing: *enforcing,
            selinux_initialized: *initialized,
            selinux_source: source.clone(),
            w1_scratch,
        });
    let inputs = report::ConfInputs {
        release: release_text,
        phys: kernel_phys_load,
        /* DRAM base: from the vendor_boot/dtbo DTB /memory node, or left
         * null so the native's compiled default applies. */
        phys_offset: kernel_phys_offset,
        phys_source,
        image_base: Some(base),
        symbols: symbol_offsets,
        structs: struct_offsets,
        pipeline_order: &pipeline_order,
        kdp: pipeline_facts.kdp,
        route: route.as_deref(),
        route_geometry: &geometry,
        cred,
        extra_offsets,
        layouts: Some(layouts),
        stage1: stage1.clone(),
        umh: umh_facts.as_ref(),
    };
    /* Fail closed on non-Qualcomm platforms: a GhostLock document must
     * carry both physical fields there (only Qualcomm has compiled
     * defaults). A derived timer block becomes the loadable timer-only
     * document; without one no profile is written. */
    let soc_family: &'static str =
        resolve_soc_family(cli, effective_family, interactive_session.as_deref_mut())?;
    let needs_phys = pipeline_order
            .iter()
            .any(|pipeline| pipeline == "ghostlock" || pipeline == "dirtyfrag");
    let pair_complete = kernel_phys_load.is_some() && kernel_phys_offset.is_some();
    let phys_blocked = needs_phys && soc_family != "qcom" && !pair_complete;
    let phys_timer_only = phys_blocked && timer_fragment.is_some();
    if phys_blocked {
        eprintln!("info: phys_required=1");
        eprintln!(
            "warning: physical layout incomplete on {soc_family}: \
             kernel_phys_load and kernel_phys_offset are both required \
             (no compiled default on this platform)"
        );
        let provider_tokens = phys::phys_sidecar_tokens(soc_family);
        if !provider_tokens.is_empty() {
            eprintln!("info: sidecar_required={}", provider_tokens.join(","));
        }
        if let Some(session) = interactive_session.as_deref_mut() {
            if !ambiguous {
                let mut required_tokens: Vec<&'static str> = Vec::new();
                if let Some(tokens) = pending_cmdline_sidecar.as_deref() {
                    for token in tokens {
                        if (*token == "vendor_boot" || *token == "dtbo")
                            && !required_tokens.contains(token)
                        {
                            required_tokens.push(*token);
                        }
                    }
                }
                if phys_blocked {
                    for token in phys::phys_sidecar_tokens(soc_family) {
                        if !required_tokens.contains(token) {
                            required_tokens.push(token);
                        }
                    }
                }
                while let Some(slot) =
                    interactive::next_required_image(&required_tokens, &session.offered)
                {
                    session.mark_offered(slot);
                    let timer_open = timer_fragment.is_some();
                    let (reason, skip_outcome, skip_message): (
                        &'static str,
                        &'static str,
                        &'static str,
                    ) = if phys_blocked {
                        (
                            phys::sidecar_reason(soc_family),
                            if timer_open { "timer_only" } else { "no_profile" },
                            if timer_open {
                                "the physical layout is incomplete, so only the 98260 \
                                 timer route can be generated"
                            } else {
                                "the physical layout is incomplete, so no profile can be \
                                 generated"
                            },
                        )
                    } else {
                        (
                            "cmdline",
                            "timer_omitted",
                            "the boot command line is unknown, so the 98260 timer layout \
                             cannot be derived",
                        )
                    };
                    let question = interactive::Question::Sidecar {
                        image: slot.id(),
                        role: "required",
                        reason,
                        skip_outcome,
                    };
                    match session.ask(&question)? {
                        interactive::Answer::Skip => {
                            eprintln!(
                                "warning: skipped required {}; {skip_message}",
                                slot.file_name()
                            );
                        }
                        interactive::Answer::Attach(path) => {
                            return Ok(PassOutcome::Restart { slot, path });
                        }
                        other => {
                            return Err(ExtractError::new(format!(
                                "unexpected answer for {}: {other:?}",
                                slot.file_name()
                            )));
                        }
                    }
                }
            }
        }
        if timer_fragment.is_none() {
            match phys_reason {
                Some(reason) => eprintln!(
                    "error: refusing to write a GhostLock profile without the \
                     physical pair: {reason}"
                ),
                None => eprintln!(
                    "error: refusing to write a GhostLock profile without the \
                     physical pair"
                ),
            }
            return Ok(PassOutcome::Exit(8));
        }
        eprintln!(
            "info: physical pair incomplete; emitting the 98260 timer-only document"
        );
    }
    /* The option superset, built once the common profile facts exist: it
     * feeds the conf superset (the app's route picker) and, with
     * --options-out, the store document. A route ambiguity no longer stops
     * the pass; a pipeline-empty pass still exits 7 below. */
    let option_superset = {
        let mut all_geometry: BTreeMap<(String, String), BTreeMap<String, i64>> =
            BTreeMap::new();
        let build_geometry = |route: &str,
                              numbers: &BTreeMap<String, i64>,
                              compat: bool|
         -> BTreeMap<String, i64> {
            let shift = if route == "select_stack" && !compat {
                pselect_shift.or_else(|| {
                    // The family shift belongs to the 64-bit branch only.
                    (release_major == Some(5)).then_some(family::SELECT_WAITER_SHIFT)
                })
            } else {
                pselect_shift
            };
            if route == "multicast_waiter" && compat {
                report::conf_compat_multicast_route_geometry(numbers, &struct_offsets)
            } else if route == "multicast_waiter" {
                report::conf_multicast_route_geometry(numbers, &struct_offsets)
            } else if route == "select_stack" && compat {
                let home = *numbers.get("waiter_home").unwrap_or(&0);
                let dst = *numbers.get("select_dst_depth").unwrap_or(&0);
                let abi = *numbers.get("compat_futex_abi").unwrap_or(&0);
                report::conf_compat_route_geometry(home, dst, abi)
            } else {
                report::conf_route_geometry_with_sigreturn(
                    route,
                    release_text,
                    shift,
                    sigreturn_offsets,
                    layouts.waiter_compact.value,
                )
            }
            .into_iter()
            .map(|(key, value)| (key.to_string(), value))
            .collect()
        };
        for verdict in &route_verdicts {
            if verdict.verdict == analysis::Feasibility::Feasible {
                let compat = verdict.is_compat_carrier() || verdict.is_compat_multicast();
                let carrier = if compat { "compat" } else { "native" };
                all_geometry.insert(
                    (verdict.route.to_string(), carrier.to_string()),
                    build_geometry(verdict.route, &verdict.numbers, compat),
                );
            }
            for alt in &verdict.alternatives {
                if alt.verdict != analysis::Feasibility::Feasible {
                    continue;
                }
                all_geometry.insert(
                    (verdict.route.to_string(), alt.carrier.label().to_string()),
                    build_geometry(
                        verdict.route,
                        &alt.numbers,
                        alt.carrier == analysis::Carrier::Compat,
                    ),
                );
            }
        }
        let initialized = selinux_fields.as_ref().map(|(_, initialized, _)| *initialized);
        let input = options::Input {
            release: release_text,
            kernel_major: major,
            phys_load: kernel_phys_load,
            phys_offset: kernel_phys_offset,
            phys_source,
            image_base: Some(base),
            device: cli.device.as_deref(),
            verdicts: &route_verdicts,
            pipeline_facts,
            pipelines: &pipeline_verdicts,
            pipeline_order: &pipeline_order,
            geometry: &all_geometry,
            initialized,
            accepted: accepted.as_ref(),
            kernel: &boot.kernel,
            rel_symbols: &rel_symbols,
            facts: &inputs,
        };
        let mut superset = options::build(&input).map_err(ExtractError::new)?;
        if let Some(fragment) = timer_fragment.as_ref() {
            document::merge(&mut superset.document, fragment);
        }
        if phys_timer_only {
            /* No native route exists on this image (or its physical pair
             * cannot be resolved): a route superset would advertise
             * routes the kernel cannot run. State the loadable
             * facts/timer-only document instead. */
            superset.document = report::conf_document(
                &inputs,
                cli.device.as_deref(),
                true,
                timer_fragment.as_ref(),
            );
            superset.routes.clear();
            superset.device_analysis.clear();
        }
        superset.timer_analysis = (*timer_evidence).clone();
        if let Some(path) = &cli.options_out {
            let text = serde_json::to_string_pretty(&superset).map_err(|err| {
                ExtractError::new(format!("cannot serialize options: {err}"))
            })?;
            std::fs::write(path, text + "\n")
                .map_err(|err| ExtractError::new(format!("{err}")))?;
            eprintln!("info: options superset written to {}", path.display());
        }
        if let Some(path) = &cli.document_out {
            let text = serde_json::to_string_pretty(&superset.document).map_err(|err| {
                ExtractError::new(format!("cannot serialize profile document: {err}"))
            })?;
            std::fs::write(path, text + "\n")
                .map_err(|err| ExtractError::new(format!("{err}")))?;
            eprintln!("info: profile document written to {}", path.display());
        }
        superset
    };
    if ambiguous && !phys_timer_only {
        return Ok(PassOutcome::Exit(7));
    }
    let feasible_routes = option_superset
        .routes
        .iter()
        .filter(|route| route.verdict == "feasible")
        .count();
    if soc_family == "qcom" && !phys_timer_only {
        if let Some(session) = interactive_session.as_deref_mut() {
            while let Some(slot) =
                interactive::next_qualcomm_calibration(phys_source, &session.offered)
            {
                session.mark_offered(slot);
                let question = interactive::Question::Sidecar {
                    image: slot.id(),
                    role: "recommended",
                    reason: "calibration",
                    skip_outcome: "default_phys",
                };
                match session.ask(&question)? {
                    interactive::Answer::Skip => {
                        eprintln!(
                            "warning: skipped {}; the compiled default physical addresses \
                             remain in use",
                            slot.file_name()
                        );
                    }
                    interactive::Answer::Attach(path) => {
                        return Ok(PassOutcome::Restart { slot, path });
                    }
                    other => {
                        return Err(ExtractError::new(format!(
                            "unexpected answer for {}: {other:?}",
                            slot.file_name()
                        )));
                    }
                }
            }
        }
    }
    let mut anchor_edit = interactive::AnchorEdit::Keep;
    let mut stride_value: Option<u64> = cli.stride;
    if !phys_timer_only {
        if let Some(session) = interactive_session.as_deref_mut() {
            let anchor_plans = option_superset
                .routes
                .iter()
                .find(|route| route.verdict == "feasible" && route.anchor_capable)
                .and_then(|route| {
                    option_superset.device_analysis.first().and_then(|derivation| {
                        derivation
                            .plans
                            .iter()
                            .find(|plans| plans.route == route.route)
                    })
                });
            if let Some(plans) = anchor_plans {
                match interactive::plan_decision(plans, &session.manufacturer) {
                    interactive::PlanDecision::Auto { option } => {
                        eprintln!("info: option: {} (auto)", option.label);
                    }
                    interactive::PlanDecision::Offer {
                        options: choices,
                        page_offered,
                    } => {
                        let question = interactive::Question::LockPlan {
                            page_offered,
                            options: choices.clone(),
                        };
                        match session.ask(&question)? {
                            interactive::Answer::Pick(choice) if choice == "page" => {
                                let has_anchor =
                                    document::anchor_image(&option_superset.document).is_some();
                                if has_anchor && plans.anchor_only.is_some() {
                                    let question = lock_source_question(plans, &session.manufacturer);
                                    match session.ask(&question)? {
                                        interactive::Answer::Pick(choice)
                                            if choice == "anchor" =>
                                        {
                                            eprintln!("info: lock source: anchor");
                                        }
                                        interactive::Answer::Pick(choice)
                                            if choice == "page" =>
                                        {
                                            eprintln!(
                                                "info: lock source: page (lock anchor removed)"
                                            );
                                            anchor_edit = interactive::AnchorEdit::Strip;
                                        }
                                        other => {
                                            return Err(ExtractError::new(format!(
                                                "unexpected lock source answer: {other:?}"
                                            )));
                                        }
                                    }
                                } else {
                                    eprintln!("info: option: page (no page-free)");
                                }
                            }
                            interactive::Answer::Pick(choice) => {
                                let Some(option) = choices.iter().find(|item| item.id == choice)
                                else {
                                    return Err(ExtractError::new(format!(
                                        "unknown lock plan choice: {choice}"
                                    )));
                                };
                                let Some(anchor) = option.anchor.as_ref() else {
                                    return Err(ExtractError::new(
                                        "chosen lock plan has no anchor",
                                    ));
                                };
                                eprintln!(
                                    "info: option: {}{}",
                                    option.label,
                                    if option.conditioned { " (needs review)" } else { "" }
                                );
                                anchor_edit = interactive::AnchorEdit::Set {
                                    image: anchor.image,
                                    bytes: anchor.bytes,
                                    stride: anchor.stride,
                                    scratch: option.scratch,
                                };
                            }
                            other => {
                                return Err(ExtractError::new(format!(
                                    "unexpected lock plan answer: {other:?}"
                                )));
                            }
                        }
                    }
                    interactive::PlanDecision::NoPageFree => {
                        let has_anchor =
                            document::anchor_image(&option_superset.document).is_some();
                        if has_anchor {
                            let question = lock_source_question(plans, &session.manufacturer);
                            match session.ask(&question)? {
                                interactive::Answer::Pick(choice) if choice == "anchor" => {
                                    eprintln!("info: lock source: anchor");
                                }
                                interactive::Answer::Pick(choice) if choice == "page" => {
                                    eprintln!(
                                        "info: lock source: page (lock anchor removed)"
                                    );
                                    anchor_edit = interactive::AnchorEdit::Strip;
                                }
                                other => {
                                    return Err(ExtractError::new(format!(
                                        "unexpected lock source answer: {other:?}"
                                    )));
                                }
                            }
                        }
                    }
                }
            }
            if stride_value.is_none() && !session.stride_decided {
                let pre_stride_node = generated_document_node(
                    &option_superset,
                    &inputs,
                    cli,
                    phys_timer_only,
                    timer_fragment.as_ref(),
                    &anchor_edit,
                    feasible_routes,
                );
                /* Only the running kernel's slabinfo describes this image:
                 * a host's /proc/slabinfo is never a source for another
                 * kernel's probe. */
                let same_kernel =
                    running_kernel_release().as_deref() == Some(release_text);
                let root_measured = if same_kernel && !cli.no_root_probe {
                    probe::read_root_measured_stride()
                } else {
                    None
                };
                if let Some(value) = root_measured {
                    eprintln!(
                        "info: stride: root-measured mm_struct stride = {value} bytes \
                         (/proc/slabinfo)"
                    );
                }
                let probe_info = pre_stride_node
                    .as_ref()
                    .and_then(|node| try_stride_probe(cli, node, release_text, root_measured));
                let pre_stride_document = render_generated_document(
                    &option_superset,
                    &inputs,
                    cli,
                    release_text,
                    phys_timer_only,
                    timer_fragment.as_ref(),
                    &anchor_edit,
                    None,
                    feasible_routes,
                );
                let question = interactive::Question::Stride {
                    release: release_text.to_string(),
                    min: interactive::STRIDE_MIN,
                    max: interactive::STRIDE_MAX,
                    document: pre_stride_document,
                    root_measured,
                    probe: probe_info,
                };
                match session.ask(&question)? {
                    interactive::Answer::Skip => {
                        session.stride_decided = true;
                        eprintln!(
                            "warning: skipped slab stride; kernel.heap.stride stays \
                             null, so the W1 profile will fail validation and no \
                             profile will be written"
                        );
                    }
                    interactive::Answer::Value(value) => {
                        session.stride_decided = true;
                        session.stride = Some(value);
                        stride_value = Some(value);
                        eprintln!("info: stride: {value} written into kernel.heap.stride");
                    }
                    other => {
                        return Err(ExtractError::new(format!(
                            "unexpected stride answer: {other:?}"
                        )));
                    }
                }
            } else if stride_value.is_none() {
                stride_value = session.stride;
            }
        }
    }
    let final_node = final_document_node(
        &option_superset,
        &inputs,
        cli,
        phys_timer_only,
        timer_fragment.as_ref(),
        &anchor_edit,
        stride_value,
        feasible_routes,
    );
    let devices: Vec<String> = cli.device.iter().cloned().collect();
    let errors = validate::verify_document(
        &final_node,
        true,
        Some(soc_family),
        &devices,
    )
    .errors;
    if interactive_session.is_some() {
        if !errors.is_empty() {
            return Err(ExtractError::new(format!(
                "generated profile failed validation:\n{}",
                errors
                    .iter()
                    .map(|error| format!("  {error}"))
                    .collect::<Vec<_>>()
                    .join("\n")
            )));
        }
    } else if !errors.is_empty() {
        /* Non-interactive output is a candidate: the app's run path decides
         * whether it can run, and it refuses a W1 profile without the measured
         * `kernel.heap.stride`. Say so on stderr so an incomplete candidate
         * cannot leave looking runnable. */
        eprintln!(
            "warning: candidate profile fails the app's run-time validation \
             (the app will refuse it):"
        );
        for error in &errors {
            eprintln!("warning:   {error}");
        }
        if errors.iter().any(|error| error.path == "kernel.heap.stride") {
            eprintln!(
                "warning: pass --stride <bytes> (the device's /proc/slabinfo \
                 mm_struct objsize) to write kernel.heap.stride"
            );
        }
    }
    emit_explain(cli, facts, &inputs);
    let output = render_generated_document(
        &option_superset,
        &inputs,
        cli,
        release_text,
        phys_timer_only,
        timer_fragment.as_ref(),
        &anchor_edit,
        stride_value,
        feasible_routes,
    );
    emit_output(cli, &output)?;
    Ok(PassOutcome::Exit(0))
}

/// The kernel command-line carriers for the boot-time parameters (the
/// proxy-execution guard and the dynamic task_struct size), plus whether the
/// supplied carriers cover every place the boot format can carry a token.
///
/// Boot header v3/v4 splits the kernel command line across the boot image
/// header `cmdline`, the `vendor_boot` header `cmdline` and the DTB
/// `/chosen/bootargs` (vendor_boot's embedded DTBO, or dtbo overlays); the
/// Image's built-in `CONFIG_CMDLINE` is merged per FORCE/EXTEND. The
/// bootloader concatenates them and the kernel parses the merged line with
/// the last valid token winning.
fn collect_cmdline_evidence(
    boot: &BootImage,
    vendor_boot: Option<&Path>,
    dtbo_path: Option<&Path>,
    config: Option<&ikconfig::KernelConfig>,
) -> (CmdlineEvidence, Vec<&'static str>) {
    let builtin = BuiltinCmdline::from_config(config);
    let mut bootloader: Vec<CmdlineSource> = Vec::new();
    if let Some(cmdline) = boot.cmdline.as_deref() {
        bootloader.push(CmdlineSource {
            label: "boot image header cmdline",
            text: cmdline.to_string(),
        });
    }
    let mut vendor_ok = false;
    let mut vendor_has_dtb = false;
    let mut vendor_error: Option<String> = None;
    if let Some(vb) = vendor_boot {
        match recover_cmdline_from_vendor_boot(vb) {
            Ok(info) => {
                vendor_ok = true;
                vendor_has_dtb = info.has_dtb;
                if let Some(cmdline) = info.header_cmdline {
                    bootloader.push(CmdlineSource {
                        label: "vendor_boot header cmdline",
                        text: cmdline,
                    });
                }
                for bootargs in info.bootargs {
                    bootloader.push(CmdlineSource {
                        label: "vendor_boot dtb /chosen/bootargs",
                        text: bootargs,
                    });
                }
                if let Some(err) = info.bootargs_error {
                    eprintln!("warning: vendor_boot dtb bootargs unavailable: {err}");
                    vendor_error = Some(format!(
                        "vendor_boot DTB /chosen/bootargs unreadable ({err}); supply a \
                         vendor_boot whose DTB parses"
                    ));
                }
            }
            Err(err) => {
                eprintln!("warning: vendor_boot cmdline parse failed: {err}");
                vendor_error = Some(format!("vendor_boot cmdline parse failed: {err}"));
            }
        }
    }
    let mut dtbo_ok = false;
    let mut dtbo_error: Option<String> = None;
    if let Some(dtbo_path) = dtbo_path {
        match dtbo::chosen_bootargs_from_path(dtbo_path) {
            Ok(values) => {
                dtbo_ok = true;
                for bootargs in values {
                    bootloader.push(CmdlineSource {
                        label: "dtbo /chosen/bootargs",
                        text: bootargs,
                    });
                }
            }
            Err(err) => {
                eprintln!("warning: dtbo bootargs parse failed: {err}");
                dtbo_error = Some(format!("dtbo bootargs parse failed: {err}"));
            }
        }
    }
    let (complete, incomplete_reason, missing_images): (bool, Option<String>, Vec<&'static str>) =
        if builtin.known && builtin.force {
            /* CONFIG_CMDLINE_FORCE: the built-in replaces every bootloader carrier. */
            (true, None, Vec::new())
        } else if boot.header_version.is_none() {
            (
                false,
                Some(
                    "the input has no Android boot header (raw Image or gzip), so the \
                     boot header cmdline and the v3/v4 layout are unreadable; supply \
                     boot.img and --vendor-boot"
                        .to_string(),
                ),
                vec!["boot", "vendor_boot"],
            )
        } else if vendor_boot.is_none() {
            (
                false,
                Some(
                    "boot header v3/v4: the kernel command line is also assembled from \
                     vendor_boot (its header cmdline and embedded DTB /chosen/bootargs \
                     can override the boot header cmdline); supply --vendor-boot"
                        .to_string(),
                ),
                vec!["vendor_boot"],
            )
        } else if !vendor_ok {
            (
                false,
                Some(vendor_error.unwrap_or_else(|| {
                    "vendor_boot command line could not be read".to_string()
                })),
                vec!["vendor_boot"],
            )
        } else if let Some(err) = vendor_error {
            (false, Some(err), vec!["vendor_boot"])
        } else if !vendor_has_dtb {
            if dtbo_path.is_none() {
                (
                    false,
                    Some(
                        "vendor_boot carries no DTB (dtb_size=0): the base DTB and its \
                         /chosen/bootargs come from dtbo; supply --dtbo"
                            .to_string(),
                    ),
                    vec!["dtbo"],
                )
            } else if !dtbo_ok {
                (
                    false,
                    Some(dtbo_error.unwrap_or_else(|| {
                        "dtbo /chosen/bootargs could not be read".to_string()
                    })),
                    vec!["dtbo"],
                )
            } else {
                (true, None, Vec::new())
            }
        } else if let Some(err) = dtbo_error {
            (false, Some(err), vec!["dtbo"])
        } else {
            (true, None, Vec::new())
        };
    (
        CmdlineEvidence {
            bootloader,
            builtin,
            complete,
            incomplete_reason,
        },
        missing_images,
    )
}

/// Run the CVE-2026-98260 analysis over the image already parsed by this pass.
/// A failure is the analysis's, not the pass's: it is logged and the native
/// document is emitted without a timer block.
fn analyze_timer(
    boot: &BootImage,
    ks: &Kallsyms,
    btf: Option<&Btf>,
    cli: &Cli,
    cmdline_evidence: &CmdlineEvidence,
    kernel_config: Option<&ikconfig::KernelConfig>,
) -> Result<Option<timer::Analysis>> {
    if cli.no_timer {
        return Ok(None);
    }
    let runtime = match &cli.timer_runtime_facts {
        Some(path) => Some(RuntimeFacts::parse(
            &std::fs::read_to_string(path)
                .map_err(|err| ExtractError::new(format!("{}: {err}", path.display())))?,
        )?),
        None => None,
    };
    /* LSM-order command-line overrides (setup params parse the effective
     * command line: built-in + bootloader fragments, tokens after `--` are
     * init arguments). Later tokens win, as the kernel's __setup handlers. */
    let mut cmdline_lsm: Option<String> = None;
    let mut cmdline_security: Option<String> = None;
    let mut cmdline_selinux_off = false;
    if cmdline_evidence.complete {
        let text = cmdline_evidence
            .effective()
            .iter()
            .map(|source| source.text.as_str())
            .collect::<Vec<_>>()
            .join(" ");
        for token in text.split_whitespace() {
            if token == "--" {
                break;
            }
            if let Some(value) = token.strip_prefix("lsm=") {
                cmdline_lsm = Some(value.to_string());
            } else if let Some(value) = token.strip_prefix("security=") {
                cmdline_security = Some(value.to_string());
            } else if token == "selinux=0" {
                cmdline_selinux_off = true;
            } else if token == "selinux=1" {
                cmdline_selinux_off = false;
            }
        }
    }
    let options = timer::derive::Options {
        detect_only: cli.timer_detect_only,
        no_layout: false,
        layout_template: timer_layout_template(boot, btf, cli),
        overrides: parse_timer_layout(&cli.timer_layout)?,
        runtime,
        task_struct_bootarg: cmdline::resolve_task_struct_bootarg(
            cmdline_evidence,
            kernel_config,
        ),
        cmdline_lsm,
        cmdline_security,
        cmdline_selinux_off,
    };
    match timer::derive::analyze(&boot.kernel, boot.release(), ks, btf, &options) {
        Ok(analysis) => {
            if analysis.sources.get("task_alloc_size")
                == Some(&timer::facts::Source::Bootarg)
            {
                if let (Some(base), Some(sizes)) =
                    (analysis.task_struct_base, &analysis.sizes)
                {
                    eprintln!(
                        "info: timer: task_alloc_size: dynamic task_struct: sizeof \
                         {base} + android_arch_task_struct_size={} -> {} (boot command \
                         line)",
                        sizes.task_bytes.wrapping_sub(base),
                        sizes.task_bytes
                    );
                }
            }
            Ok(Some(analysis))
        }
        Err(err) => {
            eprintln!("warning: timer: analysis failed: {err}");
            Ok(None)
        }
    }
}

/// The labelled no-BTF layout template: the operator's choice, or the 5.10
/// template when the image has no BTF and is a 5.10 build. The timer analyzer
/// cannot derive the struct layout without BTF; generation on the diting (and
/// every 5.10 no-BTF image) therefore uses the labelled template, and the
/// document's fact sources say so.
fn timer_layout_template(boot: &BootImage, btf: Option<&Btf>, cli: &Cli) -> Option<String> {
    if let Some(name) = &cli.timer_layout_template {
        return Some(name.clone());
    }
    if btf.is_some() {
        return None;
    }
    let release = boot.release()?;
    if release.starts_with("5.10.") {
        eprintln!(
            "info: timer: no BTF; using the labelled 5.10 struct template \
             (cache sizes and node offset are image-derived when found)"
        );
        Some("5.10".to_string())
    } else {
        None
    }
}

/// `--timer-layout KEY=VALUE` (hex or decimal), repeatable.
fn parse_timer_layout(values: &[String]) -> Result<BTreeMap<String, u64>> {
    let mut out = BTreeMap::new();
    for item in values {
        let (key, value) = item.split_once('=').ok_or_else(|| {
            ExtractError::new(format!("--timer-layout {item}: expected key=value"))
        })?;
        let trimmed = value.trim();
        let parsed = if let Some(hex) = trimmed
            .strip_prefix("0x")
            .or_else(|| trimmed.strip_prefix("0X"))
        {
            u64::from_str_radix(hex, 16)
        } else {
            trimmed.parse()
        }
        .map_err(|_| {
            ExtractError::new(format!("--timer-layout {item}: {value} is not a number"))
        })?;
        out.insert(key.trim().to_string(), parsed);
    }
    Ok(out)
}

/// The SoC family used by the physical-pair fail-closed rule. An explicit
/// `--soc-family` wins; otherwise infer only from positive evidence (Qualcomm
/// xbl_config/uefi, or a MediaTek image/vendor_boot) and fall back to unknown.
fn effective_soc_family(
    cli: &Cli,
    boot: &BootImage,
    phys_source: &str,
    xbl_attached: bool,
    uefi_attached: bool,
) -> &'static str {
    if let Some(family) = cli.soc_family.as_deref() {
        return match family {
            "qcom" => "qcom",
            "mtk" => "mtk",
            "google" => "google",
            "xring" => "xring",
            "exynos" => "exynos",
            _ => "unknown",
        };
    }
    if xbl_attached
        || uefi_attached
        || phys_source.starts_with("xbl_config")
        || phys_source.starts_with("uefi")
    {
        "qcom"
    } else if boot.mtk_lz4 || boot.mtk_gzip || phys_source.contains("MediaTek") {
        "mtk"
    } else {
        "unknown"
    }
}

/// Map an answered `--soc-family` choice to the extractor's static vocabulary.
fn soc_family_static(value: &str) -> Result<&'static str> {
    match value {
        "qcom" => Ok("qcom"),
        "mtk" => Ok("mtk"),
        "google" => Ok("google"),
        "xring" => Ok("xring"),
        "exynos" => Ok("exynos"),
        "unknown" => Ok("unknown"),
        other => Err(ExtractError::new(format!(
            "invalid SoC family choice: {other}"
        ))),
    }
}

/// Validate the slab stride against the profile schema's plausible range.
fn validate_stride(value: u64, what: &str) -> Result<()> {
    if !(interactive::STRIDE_MIN..=interactive::STRIDE_MAX).contains(&value) {
        return Err(ExtractError::new(format!(
            "{what} {value}: outside the plausible stride range ({}..{})",
            interactive::STRIDE_MIN,
            interactive::STRIDE_MAX
        )));
    }
    Ok(())
}

fn lock_source_question(
    plans: &options::RoutePlans,
    manufacturer: &str,
) -> interactive::Question {
    let anchor_only = plans.anchor_only.as_ref();
    interactive::Question::LockSource {
        anchor_name: anchor_only.and_then(|plan| plan.anchor_name.clone()),
        anchor: anchor_only
            .and_then(|plan| plan.anchor.as_ref())
            .map(|anchor| interactive::AnchorChoice {
                image: anchor.image,
                bytes: anchor.bytes,
                stride: anchor.stride,
            }),
        anchor_grade: interactive::region_grade(
            anchor_only.and_then(|plan| plan.anchor_name.as_deref()),
            anchor_only.and_then(|plan| plan.scratch_source.as_deref()),
            manufacturer,
        ),
    }
}

/// The generated profile document as a tree before the stride is written
/// (mirrors [render_generated_document]'s non-facts paths). None for
/// timer-only/facts-only documents, which never ask for a stride.
#[allow(clippy::too_many_arguments)]
fn generated_document_node(
    option_superset: &options::Superset,
    inputs: &report::ConfInputs<'_>,
    cli: &Cli,
    timer_only: bool,
    timer_fragment: Option<&document::Node>,
    anchor_edit: &interactive::AnchorEdit,
    feasible_routes: usize,
) -> Option<document::Node> {
    if timer_only {
        return None;
    }
    let set_plan = matches!(anchor_edit, interactive::AnchorEdit::Set { .. });
    let superset_path = cli.route.is_none() && (feasible_routes > 1 || set_plan);
    let apply_edit = |node: &mut document::Node| match anchor_edit {
        interactive::AnchorEdit::Set {
            image,
            bytes,
            stride: anchor_stride,
            scratch,
        } => document::set_anchor(node, Some((*image, *bytes, *anchor_stride, *scratch))),
        interactive::AnchorEdit::Strip => document::set_anchor(node, None),
        interactive::AnchorEdit::Keep => {}
    };
    let mut node = if superset_path {
        option_superset.document.clone()
    } else {
        report::conf_document(inputs, cli.device.as_deref(), false, timer_fragment)
    };
    apply_edit(&mut node);
    if matches!(node, document::Node::Null) {
        node = report::conf_document(inputs, cli.device.as_deref(), false, timer_fragment);
        apply_edit(&mut node);
    }
    Some(node)
}

/// The final v4 document tree the interactive CLI is about to write
/// (anchor edit and stride included), for the validation gate.
#[allow(clippy::too_many_arguments)]
fn final_document_node(
    option_superset: &options::Superset,
    inputs: &report::ConfInputs<'_>,
    cli: &Cli,
    timer_only: bool,
    timer_fragment: Option<&document::Node>,
    anchor_edit: &interactive::AnchorEdit,
    stride: Option<u64>,
    feasible_routes: usize,
) -> document::Node {
    let mut node = if timer_only {
        report::conf_document(inputs, cli.device.as_deref(), true, timer_fragment)
    } else {
        generated_document_node(
            option_superset,
            inputs,
            cli,
            timer_only,
            timer_fragment,
            anchor_edit,
            feasible_routes,
        )
        .unwrap_or_else(|| report::conf_document(inputs, cli.device.as_deref(), false, timer_fragment))
    };
    if let Some(value) = stride {
        document::set_stride(&mut node, value);
    }
    node
}

/// A non-blocking warning for an interactive generation whose image targets a
/// kernel other than the one running on this device.
fn release_mismatch_warning(image_release: &str, running: Option<&str>) -> Option<String> {
    let running = running.filter(|value| !value.is_empty())?;
    if running == image_release {
        return None;
    }
    Some(format!(
        "warning: image kernel release {image_release} differs from this device's running \
         kernel {running}; the generated profile targets {image_release} and will not match here"
    ))
}

fn running_kernel_release() -> Option<String> {
    if let Ok(text) = std::fs::read_to_string("/proc/sys/kernel/osrelease") {
        let release = text.trim();
        if !release.is_empty() {
            return Some(release.to_string());
        }
    }
    /* Android restricts /proc/sys/kernel/osrelease for untrusted domains;
     * `uname -r` is the same fact and readable by shell/app. */
    for uname in ["/system/bin/uname", "uname"] {
        let Ok(output) = std::process::Command::new(uname).arg("-r").output() else {
            continue;
        };
        if !output.status.success() {
            continue;
        }
        let release = String::from_utf8_lossy(&output.stdout).trim().to_string();
        if !release.is_empty() {
            return Some(release);
        }
    }
    None
}

fn probe_binary_path(cli: &Cli) -> std::result::Result<Option<PathBuf>, String> {
    if let Some(path) = &cli.probe_binary {
        if path.is_file() {
            return Ok(Some(path.clone()));
        }
        return Err(format!("--probe-binary {} is not a file", path.display()));
    }
    let Ok(exe) = std::env::current_exe() else {
        return Ok(None);
    };
    let Some(dir) = exe.parent() else {
        return Ok(None);
    };
    for name in ["libghostlock.so", "ghostlock"] {
        let candidate = dir.join(name);
        if candidate.is_file() {
            return Ok(Some(candidate));
        }
    }
    Ok(None)
}

/// Run the native KernelSnitch stride probe for a generated W1 document when
/// the probe binary is available and the document targets the running kernel.
/// Any failure logs a warning and returns None so the manual stride question
/// remains the fallback.
fn try_stride_probe(
    cli: &Cli,
    node: &document::Node,
    release_text: &str,
    confirmed_stride: Option<u32>,
) -> Option<probe::StrideQuestionProbe> {
    let transport_document = match transport::transport_json(node, cli.device.as_deref()) {
        Ok(text) => text,
        Err(err) => {
            eprintln!("warning: stride: cannot render the probe document: {err}");
            return None;
        }
    };
    let running = running_kernel_release();
    if running.as_deref() != Some(release_text) {
        eprintln!(
            "info: stride: KernelSnitch probe skipped (image release {release_text}; \
             running kernel {})",
            running.as_deref().unwrap_or("unknown")
        );
        return None;
    }
    let binary = match probe_binary_path(cli) {
        Ok(Some(path)) => path,
        Ok(None) => {
            eprintln!(
                "info: stride: libghostlock.so not found next to the extractor; \
                 enter the stride manually"
            );
            return None;
        }
        Err(reason) => {
            eprintln!("warning: stride: {reason}; enter the stride manually");
            return None;
        }
    };
    eprintln!(
        "info: stride: running KernelSnitch probe via {}",
        binary.display()
    );
    let mut log_line = |line: &str| eprintln!("{line}");
    let run = match probe::run_native_probe(
        &binary,
        &transport_document,
        Duration::from_secs(900),
        &mut log_line,
    ) {
        Ok(run) => run,
        Err(err) => {
            eprintln!(
                "warning: stride: KernelSnitch probe failed to start: {err}; \
                 enter the stride manually"
            );
            return None;
        }
    };
    if run.timed_out {
        eprintln!("warning: stride: KernelSnitch probe timed out; enter the stride manually");
        return None;
    }
    if run.exit != Some(0) {
        eprintln!(
            "warning: stride: KernelSnitch probe exited {:?}; enter the stride manually",
            run.exit
        );
        return None;
    }
    let Some(parsed) = probe::parse_probe_output(&run.lines) else {
        eprintln!(
            "warning: stride: KernelSnitch probe produced no candidate table; \
             enter the stride manually"
        );
        return None;
    };
    let question_probe = probe::StrideQuestionProbe::from_probe(&parsed, confirmed_stride);
    eprintln!(
        "info: stride: KernelSnitch candidates={} samples={} gcd=0x{:x} recommended={}",
        question_probe.candidates.len(),
        question_probe.samples,
        question_probe.gcd,
        question_probe
            .recommended
            .map(|value| value.to_string())
            .unwrap_or_else(|| "none".to_string())
    );
    Some(question_probe)
}

/// Render the generated profile document, applying the interactive lock-plan
/// edit and stride. With no edits this is byte-identical to the one-shot
/// rendering paths.
#[allow(clippy::too_many_arguments)]
fn render_generated_document(
    option_superset: &options::Superset,
    inputs: &report::ConfInputs<'_>,
    cli: &Cli,
    release_text: &str,
    timer_only: bool,
    timer_fragment: Option<&document::Node>,
    anchor_edit: &interactive::AnchorEdit,
    stride: Option<u64>,
    feasible_routes: usize,
) -> String {
    if timer_only {
        return report::render_conf_facts_only_with_timer_edit(
            inputs,
            cli.device.as_deref(),
            timer_fragment,
            |node| {
                if let Some(value) = stride {
                    document::set_stride(node, value);
                }
            },
        );
    }
    let set_plan = matches!(anchor_edit, interactive::AnchorEdit::Set { .. });
    let superset_path = cli.route.is_none() && (feasible_routes > 1 || set_plan);
    let apply_edit = |node: &mut document::Node| match anchor_edit {
        interactive::AnchorEdit::Set {
            image,
            bytes,
            stride: anchor_stride,
            scratch,
        } => document::set_anchor(node, Some((*image, *bytes, *anchor_stride, *scratch))),
        interactive::AnchorEdit::Strip => document::set_anchor(node, None),
        interactive::AnchorEdit::Keep => {}
    };
    if superset_path {
        let mut node = option_superset.document.clone();
        apply_edit(&mut node);
        if let Some(value) = stride {
            document::set_stride(&mut node, value);
        }
        if !matches!(node, document::Node::Null) {
            return format!(
                "# GhostLock kernel profile: {release_text} (HOCON, self-contained, route superset).\n# The app's route picker reads this document; a run still cuts one route.\n{}",
                document::render_hocon(&node)
            );
        }
        return report::render_conf_with_timer_edit(
            inputs,
            cli.device.as_deref(),
            timer_fragment,
            |node| {
                apply_edit(node);
                if let Some(value) = stride {
                    document::set_stride(node, value);
                }
            },
        );
    }
    report::render_conf_with_timer_edit(
        inputs,
        cli.device.as_deref(),
        timer_fragment,
        |node| {
            apply_edit(node);
            if let Some(value) = stride {
                document::set_stride(node, value);
            }
        },
    )
}

/// One Android system property via `getprop`, when the binary is present.
fn getprop(key: &str) -> Option<String> {
    let output = std::process::Command::new("getprop").arg(key).output().ok()?;
    if !output.status.success() {
        return None;
    }
    let value = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if value.is_empty() { None } else { Some(value) }
}

fn soc_tokens(text: &str) -> Vec<String> {
    text.to_ascii_lowercase()
        .split(|ch: char| !ch.is_ascii_alphanumeric())
        .filter(|token| !token.is_empty())
        .map(str::to_string)
        .collect()
}

fn tokens_start_with_any(tokens: &[String], prefixes: &[&str]) -> bool {
    tokens
        .iter()
        .any(|token| prefixes.iter().any(|prefix| token.starts_with(prefix)))
}

/// The same SoC-family classification the app and native use (Google, MediaTek,
/// Xring, Qualcomm for explicit vendor or model/platform prefixes, else
/// unknown).
fn classify_soc_family(combined: &str) -> &'static str {
    let lower = combined.to_ascii_lowercase();
    let tokens = soc_tokens(combined);
    if tokens_start_with_any(&tokens, &["google", "tensor", "gs", "zuma"]) {
        "google"
    } else if lower.contains("mediatek")
        || lower.contains("mtk")
        || lower.starts_with("mt")
        || lower.contains("dimensity")
        || lower.contains("helio")
        || tokens_start_with_any(&tokens, &["mt"])
    {
        "mtk"
    } else if tokens_start_with_any(&tokens, &["xring", "o1"]) {
        "xring"
    } else if tokens_start_with_any(
        &tokens,
        &["qualcomm", "qcom", "qti", "snapdragon", "sm", "sdm", "msm", "qcs"],
    ) {
        "qcom"
    } else if tokens_start_with_any(&tokens, &["exynos", "s5e"]) {
        "exynos"
    } else {
        "unknown"
    }
}

/// Detect the SoC family from Android properties in the interactive session
/// when `--soc-family` was not given.
fn detect_soc_family_props() -> Option<String> {
    let manufacturer = getprop("ro.soc.manufacturer");
    let model = getprop("ro.soc.model");
    let platform = getprop("ro.board.platform");
    if manufacturer.is_none() && model.is_none() && platform.is_none() {
        return None;
    }
    let mut parts: Vec<String> = Vec::new();
    for value in [manufacturer, model].into_iter().flatten() {
        let lower = value.to_ascii_lowercase();
        if !lower.contains("unknown") && !lower.contains("null") {
            parts.push(value);
        }
    }
    if let Some(platform) = platform {
        parts.push(platform);
    }
    Some(classify_soc_family(&parts.join(" ")).to_string())
}

/// The device identity candidates in priority order (the app's
/// `DeviceIdentity.candidates(Build.DEVICE, aliases)`): the distinct non-empty
/// product, vendor and boot-image device properties, no generic filtering (the
/// profile map may name any of them).
fn detect_device_candidates_props() -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for key in [
        "ro.product.device",
        "ro.product.vendor.device",
        "ro.product.bootimage.device",
    ] {
        let Some(value) = getprop(key) else { continue };
        let name = value.trim();
        if name.is_empty() || out.iter().any(|entry| entry.eq_ignore_ascii_case(name)) {
            continue;
        }
        out.push(name.to_string());
    }
    out
}

/// Detect the device codename from Android properties in the interactive
/// session when `--device` was not given, with the app's generic-name filter.
fn detect_device_key_props() -> Option<String> {
    const GENERIC: &[&str] = &[
        "missi", "generic", "mainline", "unknown", "mivendor", "mgvi_", "ossi", "qssi", "alps",
    ];
    for key in [
        "ro.product.device",
        "ro.product.vendor.device",
        "ro.product.bootimage.device",
    ] {
        let Some(value) = getprop(key) else { continue };
        let name = value.trim().to_ascii_lowercase();
        if name.is_empty() || GENERIC.iter().any(|prefix| name.starts_with(prefix)) {
            continue;
        }
        return Some(value.trim().to_string());
    }
    None
}

/// Drive the interactive session: prepare the payload inputs once, then run
/// generation passes until one completes, answering prompts through the
/// selected frontend. An attached sidecar restarts the pass with the new input.
fn run_interactive(cli: &mut Cli) -> Result<i32> {
    let protocol_json = cli.interactive_protocol == "json";
    let android_locale = getprop("persist.sys.locale")
        .or_else(|| getprop("ro.product.locale"));
    let lang = interactive::Lang::resolve(&cli.lang, android_locale.as_deref())?;
    if protocol_json && cli.out.is_none() {
        return Err(ExtractError::new(
            "--interactive-protocol json requires --out",
        ));
    }
    if protocol_json && (cli.analysis || cli.anchor_scan) {
        return Err(ExtractError::new(
            "--interactive-protocol json cannot be combined with --analysis or --anchor-scan",
        ));
    }
    if let Some(value) = cli.stride {
        validate_stride(value, "--stride")?;
    }
    if !cli.anchor {
        cli.anchor = true;
        eprintln!("info: interactive: --anchor enabled for profile generation");
    }
    if cli.soc_family.is_none() {
        if let Some(family) = detect_soc_family_props() {
            eprintln!("info: interactive: soc_family={family} (getprop)");
            cli.soc_family = Some(family);
        }
    }
    if cli.device.is_none() {
        if let Some(device) = detect_device_key_props() {
            eprintln!("info: interactive: device={device} (getprop)");
            cli.device = Some(device);
        }
    }
    let frontend: Box<dyn interactive::Frontend> = if protocol_json {
        Box::new(interactive::JsonFrontend::new())
    } else {
        Box::new(interactive::TerminalFrontend::new(lang))
    };
    let offered = interactive::Offered {
        vendor_boot: cli.vendor_boot.is_some(),
        dtbo: cli.dtbo.is_some(),
        xbl_config: cli.xbl_config.is_some(),
        uefi: cli.uefi.is_some(),
    };
    let mut session = interactive::Interactive::new(frontend, offered, cli.stride);
    session.manufacturer = getprop("ro.product.manufacturer").unwrap_or_default();
    if !protocol_json && cli.out.is_none() {
        if let Some(path) = interactive::prompt_output_path(lang)? {
            cli.out = Some(path);
        }
    }
    if cli.device.is_none() {
        let question = interactive::Question::Device;
        match session.ask(&question)? {
            interactive::Answer::Skip => {
                eprintln!(
                    "info: interactive: no device codename; writing a device-less document"
                );
            }
            interactive::Answer::Text(name) => {
                eprintln!("info: interactive: device={name}");
                cli.device = Some(name);
            }
            other => {
                return Err(ExtractError::new(format!(
                    "unexpected device answer: {other:?}"
                )));
            }
        }
    }
    let mut sources = prepare_inputs(cli)?;
    session.offered.vendor_boot |= sources.vendor_boot.is_some();
    session.offered.dtbo |= sources.dtbo.is_some();
    session.offered.xbl_config |= sources.xbl_config.is_some();
    session.offered.uefi |= sources.uefi.is_some();
    let outcome = loop {
        match run_pass(cli, &sources, Some(&mut session)) {
            Ok(PassOutcome::Exit(code)) => break Ok(code),
            Ok(PassOutcome::Restart { slot, path }) => {
                match slot {
                    interactive::SidecarSlot::VendorBoot => sources.vendor_boot = Some(path.clone()),
                    interactive::SidecarSlot::Dtbo => sources.dtbo = Some(path.clone()),
                    interactive::SidecarSlot::XblConfig => {
                        sources.xbl_config = Some(path.clone())
                    }
                    interactive::SidecarSlot::Uefi => sources.uefi = Some(path.clone()),
                }
                eprintln!(
                    "info: interactive: attached {} from {}",
                    slot.file_name(),
                    path.display()
                );
            }
            Err(err) => break Err(err),
        }
    };
    if protocol_json {
        let (exit, error) = match &outcome {
            Ok(code) => (*code, None),
            Err(err) => (err.exit_code(), Some(err.to_string())),
        };
        let frame = serde_json::json!({
            "type": "result",
            "exit": exit,
            "document_path": cli.out.as_ref().map(|path| path.display().to_string()),
            "error": error,
        });
        println!("{frame}");
        let _ = std::io::Write::flush(&mut std::io::stdout());
    }
    outcome
}

/// `--resolve-profile`: cut a v4 HOCON profile into the native transport JSON,
/// prompting for the run choices (route, carrier, lock source) when needed.
fn run_resolve_profile(cli: &Cli) -> Result<i32> {
    let path = cli
        .resolve_profile
        .as_ref()
        .ok_or_else(|| ExtractError::new("--resolve-profile requires a profile path"))?;
    let release = running_kernel_release()
        .ok_or_else(|| ExtractError::new("cannot determine the running kernel release"))?;
    let devices = if let Some(device) = cli.device.as_deref() {
        vec![device.to_string()]
    } else {
        detect_device_candidates_props()
    };
    let soc_family = cli
        .soc_family
        .clone()
        .or_else(detect_soc_family_props)
        .unwrap_or_else(|| "unknown".to_string());
    let mut request = cut::CutRequest::new(release.clone(), devices, soc_family);
    request.route = cli.route.clone();
    let stdin = std::io::stdin();
    let stderr = std::io::stderr();
    let mut reader = stdin.lock();
    let mut writer = stderr.lock();
    let mut prompter = cut::TerminalPrompter::new(&mut reader, &mut writer);
    let result = cut::resolve_profile_file(
        path,
        cli.include_dir.as_deref(),
        &request,
        &mut prompter,
    )?;
    drop(prompter);
    drop(writer);
    eprintln!(
        "info: profile resolved: release={} device={} route={} carrier={} lock_source={} pipeline=ghostlock",
        release,
        result.device.as_deref().unwrap_or("(none)"),
        result.route,
        result.carrier,
        if result.lock_source.is_empty() {
            "(none)"
        } else {
            result.lock_source.as_str()
        },
    );
    if let Some(out) = &cli.out {
        std::fs::write(out, result.json.as_bytes())
            .map_err(|err| ExtractError::new(format!("{}: {err}", out.display())))?;
        eprintln!("info: transport document written to {}", out.display());
    } else {
        print!("{}", result.json);
    }
    Ok(0)
}

fn parse_verify_document(text: &str, base: Option<&Path>) -> Result<document::Node> {
    if text.trim_start().starts_with('{') {
        if let Ok(value) = serde_json::from_str::<serde_json::Value>(text) {
            return Ok(document::Node::from_json(&value));
        }
    }
    hocon::parse_profile_text(text, base, None)
}

fn run_verify_profile(cli: &Cli, path: &Path) -> Result<i32> {
    if cli.format == "conf" {
        return Err(ExtractError::new(
            "--verify-profile supports --format text or --format json",
        ));
    }
    let (text, base) = if path == Path::new("-") {
        use std::io::Read;
        let mut text = String::new();
        std::io::stdin()
            .read_to_string(&mut text)
            .map_err(|err| ExtractError::new(format!("stdin: {err}")))?;
        (text, None)
    } else {
        let text = std::fs::read_to_string(path)
            .map_err(|err| ExtractError::new(format!("{}: {err}", path.display())))?;
        (text, path.parent())
    };
    let document = parse_verify_document(&text, base)?;
    let devices: Vec<String> = cli
        .device
        .iter()
        .cloned()
        .chain(cli.device_aliases.iter().cloned())
        .collect();
    let report = validate::verify_document(
        &document,
        !cli.allow_null_stride,
        cli.soc_family.as_deref(),
        &devices,
    );
    let output = if cli.format == "json" {
        let errors: Vec<serde_json::Value> = report
            .errors
            .iter()
            .map(|error| {
                serde_json::json!({"path": error.path, "message": error.message})
            })
            .collect();
        let payload = serde_json::json!({
            "valid": report.errors.is_empty(),
            "errors": errors,
            "pipeline_order": report.pipeline_order,
            "requires_w1": report.requires_w1,
            "timer_supported": report.timer_supported,
        });
        format!(
            "{}\n",
            serde_json::to_string_pretty(&payload)
                .map_err(|err| ExtractError::new(format!("verify report: {err}")))?
        )
    } else {
        report
            .errors
            .iter()
            .map(|error| format!("{error}\n"))
            .collect::<String>()
    };
    emit_output(cli, &output)?;
    Ok(if report.errors.is_empty() { 0 } else { 1 })
}

fn main() {
    let mut cli = Cli::parse();
    if cli.interactive && cli.format != "conf" {
        eprintln!("error: --interactive requires --format conf");
        std::process::exit(2);
    }
    if cli.resolve_profile.is_some() && cli.interactive {
        eprintln!("error: --resolve-profile cannot be combined with --interactive");
        std::process::exit(2);
    }
    if cli.verify_profile.is_some()
        && (cli.interactive || cli.resolve_profile.is_some() || cli.image.is_some())
    {
        eprintln!(
            "error: --verify-profile cannot be combined with an image, --interactive or --resolve-profile"
        );
        std::process::exit(2);
    }
    let outcome = if let Some(path) = cli.verify_profile.as_deref() {
        run_verify_profile(&cli, path)
    } else if cli.resolve_profile.is_some() {
        run_resolve_profile(&cli)
    } else if cli.interactive {
        run_interactive(&mut cli)
    } else {
        run(&cli)
    };
    match outcome {
        Ok(code) => std::process::exit(code),
        Err(err) => {
            eprintln!("error: {err}");
            // Exit codes let the app distinguish failure classes:
            // 2 generic parse failure,
            // 3 pselect route infeasible,
            // 4 missing required offsets,
            // 5 kallsyms recovery failure,
            // 6 primitive already fixed.
            std::process::exit(err.exit_code());
        }
    }
}

/// Render the `--feasible-out` JSON: the per-route verdicts the app's
/// two-pass ambiguity flow reads, plus the route this pass chose (null when
/// the routes are ambiguous or none is feasible).
#[derive(serde::Serialize)]
struct FeasibleOut<'a> {
    release: &'a str,
    routes: &'a [analysis::RouteVerdict],
    chosen: Option<&'a str>,
}

fn write_feasible_out(
    path: &Path,
    release: &str,
    verdicts: &[analysis::RouteVerdict],
    chosen: Option<&str>,
) -> Result<()> {
    let text = serde_json::to_string_pretty(&FeasibleOut {
        release,
        routes: verdicts,
        chosen,
    })
    .map_err(|err| ExtractError::new(format!("cannot serialize feasible-out: {err}")))?;
    std::fs::write(path, text + "\n").map_err(|err| ExtractError::new(format!("{err}")))
}

/// Render the `--anchor-scan` report.
///
/// See `anchor.rs` for what is derived and `docs/analysis/anchor-derivation-plan.md`
/// for why: the length comes from extending until something live stands in the
/// way, not from a symbol size, because kallsyms does not store sizes and the
/// extent is an upper bound that was already wrong once.
fn anchor_scan(
    rel: &BTreeMap<String, BTreeSet<u64>>,
    kernel: &[u8],
    min_extent: u64,
    only: Option<&str>,
) -> String {
    let g = |n: &str| -> u64 {
        rel.get(n)
            .and_then(|s| s.iter().next().copied())
            .unwrap_or(0)
    };
    let bounds = anchor::Bounds {
        text_start: g("_text"),
        text_end: g("_etext"),
        init_start: g("_sinittext"),
        init_end: g("_einittext"),
        bss_start: g("__bss_start"),
        bss_end: g("__bss_stop"),
        ro_after_init_end: g("__end_ro_after_init"),
    };

    let mut out = String::new();
    out.push_str(&format!(
        "[anchor] .bss [+0x{:x}, +0x{:x}), writable from +0x{:x}; \
text [+0x{:x}, +0x{:x}), init [+0x{:x}, +0x{:x})\n",
        bounds.bss_start,
        bounds.bss_end,
        bounds.ro_after_init_end,
        bounds.text_start,
        bounds.text_end,
        bounds.init_start,
        bounds.init_end,
    ));

    let mut cands = anchor::candidates(rel, &bounds, min_extent);
    if let Some(name) = only {
        /* A named symbol does not have to clear the extent filter: the point of
         * asking about it is to check the scan against a region already known to
         * work, whatever its extent. */
        let mut all: Vec<(u64, String)> = Vec::new();
        for (n, offs) in rel {
            for o in offs {
                all.push((*o, n.clone()));
            }
        }
        all.sort();
        cands = all
            .iter()
            .enumerate()
            .filter(|(_, (_, n))| n == name)
            .map(|(i, (off, n))| anchor::Candidate {
                name: n.clone(),
                offset: *off,
                extent: all
                    .get(i + 1)
                    .map(|(o, _)| o.saturating_sub(*off))
                    .unwrap_or(bounds.bss_end.saturating_sub(*off)),
            })
            .collect();
        if cands.is_empty() {
            return format!("[anchor] symbol {name:?} not found in kallsyms\n");
        }
    }
    if cands.is_empty() {
        out.push_str("[anchor] no candidate symbols in writable .bss\n");
        return out;
    }

    let refs = anchor::scan_references(kernel, &bounds);
    out.push_str(&format!(
        "[anchor] {} candidate symbol(s); {} direct reference(s) found in text\n\n",
        cands.len(),
        refs.len()
    ));

    for cand in cands.iter().take(5) {
        let a = anchor::assess(cand, &refs, rel, &bounds);
        out.push_str(&format!(
            "[anchor] {}  image +0x{:x}  extent 0x{:x}\n",
            a.candidate.name, a.candidate.offset, a.candidate.extent
        ));
        out.push_str(&format!(
            "  references : {} live read, {} live write, {} init, {} materialized\n",
            a.live_reads.len(),
            a.live_writes.len(),
            a.init_refs.len(),
            a.materializations.len()
        ));
        for r in a.materializations.iter().take(3) {
            out.push_str(&format!(
                "     addr  +0x{:x} at +0x{:x} (materialized; indexed/call uses are invisible)\n",
                r.target, r.site
            ));
        }
        for r in a.live_reads.iter().take(3) {
            out.push_str(&format!(
                "     read  +0x{:x} width {} at +0x{:x}\n",
                r.target, r.width, r.site
            ));
        }
        for w in a.live_writes.iter().take(3) {
            out.push_str(&format!(
                "     write +0x{:x} width {} at +0x{:x}\n",
                w.target, w.width, w.site
            ));
        }
        out.push_str(&format!(
            "  safe length: 0x{:x}   (stopped by: {})\n",
            a.safe_len, a.stopped_by
        ));
        out.push_str(&format!(
            "  first access: {}\n",
            a.first_access
                .map(|o| format!("+0x{o:x}"))
                .unwrap_or_else(|| "none".to_string())
        ));
        out.push_str(&format!(
            "  clean prefix: 0x{:x}   (first read/write/init access, at stride {})\n",
            anchor::clean_prefix(&a, family::ANCHOR_STRIDE),
            family::ANCHOR_STRIDE,
        ));
        out.push_str(&format!("  verdict    : {}\n", a.verdict.label()));
        out.push_str(&format!(
            "  stride     : not derived -- the PI walk's lock-relative accesses need \
register provenance across branches; supply it in the profile (see the design doc)\n"
        ));
        match anchor::profile_triple(&a) {
            Some((image, bytes, stride)) => {
                out.push_str(&format!(
                    "  => ghostlock.anchor {{ image = {}, bytes = {}, stride = {} }}\n",
                    image, bytes, stride
                ));
                out.push_str(&format!(
                    "     (bytes is the safe prefix 0x{:x} rounded down)\n\n", a.safe_len
                ));
            }
            None => {
                out.push_str("  => no triple: the safe prefix is shorter than one lock slot\n\n")
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{classify_soc_family, effective_soc_family, selinux_layout, Cli};
    use clap::Parser;
    use ghostlock_extract::boot::BootImage;
    use std::path::PathBuf;

    fn cli_with_family(family: Option<&str>) -> Cli {
        let mut argv = vec!["ghostlock-extract".to_string(), "boot.img".to_string()];
        if let Some(family) = family {
            argv.push("--soc-family".to_string());
            argv.push(family.to_string());
        }
        let mut cli = Cli::parse_from(argv);
        cli.image = Some(PathBuf::from("boot.img"));
        cli
    }

    fn dummy_boot(mtk_lz4: bool, mtk_gzip: bool) -> BootImage {
        BootImage {
            kernel: Vec::new(),
            header_version: None,
            cmdline: None,
            mtk_lz4,
            mtk_gzip,
        }
    }

    #[test]
    fn soc_family_requires_positive_evidence_without_a_flag() {
        let bare = dummy_boot(false, false);
        let qc = dummy_boot(false, false);
        let mtk = dummy_boot(true, false);
        assert_eq!(effective_soc_family(&cli_with_family(None), &bare, "unset", false, false), "unknown");
        assert_eq!(effective_soc_family(&cli_with_family(None), &qc, "xbl_config FDT", true, false), "qcom");
        assert_eq!(effective_soc_family(&cli_with_family(None), &bare, "uefi memory map", false, true), "qcom");
        assert_eq!(effective_soc_family(&cli_with_family(None), &mtk, "unset", false, false), "mtk");
        assert_eq!(effective_soc_family(&cli_with_family(Some("qcom")), &mtk, "unset", false, false), "qcom");
        assert_eq!(effective_soc_family(&cli_with_family(Some("unknown")), &qc, "xbl_config FDT", true, false), "unknown");
        assert_eq!(effective_soc_family(&cli_with_family(Some("exynos")), &bare, "unset", false, false), "exynos");
    }

    #[test]
    fn soc_classifier_recognises_exynos_without_stealing_samsung_mtk() {
        assert_eq!(classify_soc_family("Samsung Exynos 1480"), "exynos");
        assert_eq!(classify_soc_family("Exynos 2400"), "exynos");
        assert_eq!(classify_soc_family("s5e8845"), "exynos");
        assert_eq!(classify_soc_family("Samsung MediaTek MT6789"), "mtk");
        assert_eq!(classify_soc_family("Mediatek MT6897 mt6897"), "mtk");
        assert_eq!(classify_soc_family("Samsung"), "unknown");
    }

    #[test]
    fn selinux_layout_reads_the_measured_release_table() {
        let layout = |release: &str| {
            selinux_layout(None, release, None)
                .map(|(enforcing, initialized, _)| (enforcing, initialized))
        };
        assert_eq!(
            layout("5.10.236-android12-9-00003-gfb24cf99ad97-ab14313284"),
            Some((0, 2))
        );
        assert_eq!(layout("5.4.274-qgki-g76ac0b265f44"), Some((1, 2)));
        assert_eq!(
            layout("5.15.194-android13-8-00019-gf4321180a397-ab15212794"),
            None
        );
        assert_eq!(layout("not-a-release"), None);
    }
}
