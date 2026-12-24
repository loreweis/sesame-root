//! The one v4 profile verification gate: the schema/core rules (the former
//! Kotlin `validateMerged` port), the platform physical-pair rule, device-map
//! selection and the derived pipeline facts. Every caller -- the extractor's
//! generation/cut paths, the `--verify-profile` command, the app pre-flight and
//! the ship tool's calls to that command -- goes through [verify_document].

use crate::document::Node;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidationError {
    pub path: String,
    pub message: String,
}

impl ValidationError {
    fn new(path: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            message: message.into(),
        }
    }
}

impl std::fmt::Display for ValidationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.path, self.message)
    }
}

const TOP_KEYS: &[&str] = &["schema_version", "release", "devices", "kernel", "ghostlock", "timer"];
const SYSCALLS: &[&str] = &["select_stack", "sigreturn", "multicast_waiter", "tcp_zerocopy"];
const CARRIERS: &[&str] = &["native", "compat"];
const SYMBOL_KEYS: &[&str] = &[
    "init_task", "init_cred", "root_task_group", "empty_zero_page",
    "selinux_state", "selinux_blob_sizes", "security_hook_heads", "nf_logger",
    "loggers_0_1", "boot_id", "panic_on_warn", "root_user", "init_user_ns",
    "init_ucounts", "init_groups", "sig_enforce",
];
const STRUCT_KEYS: &[&str] = &["task", "cred", "waiter", "rt_mutex", "selinux_state"];
const TASK_KEYS: &[&str] = &[
    "prio", "normal_prio", "sched_task_group", "pi_lock", "pi_waiters",
    "pi_top_task", "pi_blocked_on", "pid", "tgid", "atomic_flags", "real_cred",
    "cred", "comm", "tasks", "seccomp",
];
const CRED_KEYS: &[&str] = &[
    "copy_size", "usage", "uid", "security", "security_sid", "caps", "refs",
];
const OPTIONAL_CRED_KEYS: &[&str] = &["security_blob"];
const USAGE_KEYS: &[&str] = &["offset", "size", "value"];
const CAPS_KEYS: &[&str] = &["offset", "count", "mask"];
const REF_NAMES: &[&str] = &["user", "user_ns", "ucounts", "group_info"];
const REF_KEYS: &[&str] = &["offset", "image"];
const WAITER_KEYS: &[&str] = &["shape", "pi_tree", "task", "lock", "wake_state"];
const ANCHOR_KEYS: &[&str] = &["image", "bytes", "stride", "scratch"];
const GHOSTLOCK_KEYS: &[&str] = &[
    "syscall", "carrier", "anchor", "syscalls", "module", "execution",
];
const OPTIONAL_GHOSTLOCK_KEYS: &[&str] = &["umh"];
const UMH_SLIDE_LEAK_KEYS: &[&str] = &["kind", "offset"];
const MODULE_KEYS: &[&str] = &["asset", "sha256", "crcs", "vendor_files"];
const TIMER_KEYS: &[&str] = &[
    "trigger", "match_bits", "sites", "object_size", "task_alloc_size",
    "node_offset", "cred", "trace",
];
const TIMER_SITES_KEYS: &[&str] = &["timer", "task_alloc"];
const TIMER_SITE_KEYS: &[&str] = &["offset"];
const TASK_ALLOC_SITE_KEYS: &[&str] = &["low_bits"];
const TIMER_CRED_KEYS: &[&str] = &["request_size", "alloc_size"];
const TRACE_KEYS: &[&str] = &["gfp"];
const GFP_KEYS: &[&str] = &["offset", "size"];
const EXEC_KEYS: &[&str] = &[
    "recommended_cpus", "heap", "race", "stages", "handoff", "consumer", "routes",
];
const EXEC_CPUS_KEYS: &[&str] = &["main", "consumer"];
const EXEC_HEAP_KEYS: &[&str] = &[
    "prepare_max_attempts", "prepare_timeout_ms", "kernelsnitch_timeout_ms",
];
const EXEC_RACE_KEYS: &[&str] = &[
    "route_wait_ms", "route_done_timeout_ms", "setup_settle_us",
    "state_poll_interval_us",
];
const EXEC_STAGES_KEYS: &[&str] = &[
    "w1_attempts", "w1_settle_us", "w1_scratch_repair_attempts", "w2_attempts",
    "w2_settle_us", "w3_chain_rounds", "w3_attempts", "w3_settle_us",
];
const EXEC_HANDOFF_KEYS: &[&str] = &[
    "pre_dispatch_settle_ms", "module_poll_attempts", "module_poll_interval_ms",
    "enforce_poll_attempts", "enforce_poll_interval_ms",
];
const EXEC_CONSUMER_KEYS: &[&str] = &["max_calls", "burst_calls"];
const EXEC_SELECT_KEYS: &[&str] = &["enter_delay_us", "timeout_us"];
const EXEC_TCP_KEYS: &[&str] = &[
    "attempts", "arm_sequence", "post_receive_hold_iterations",
];
const SIG_WAITER_OFF_KEYS: &[&str] = &["plain", "sve"];

fn members(node: &Node) -> Option<&Vec<(String, Node)>> {
    match node {
        Node::Obj(entries) => Some(entries),
        _ => None,
    }
}

fn member<'a>(node: &'a Node, key: &str) -> Option<&'a Node> {
    members(node)?
        .iter()
        .find(|(name, _)| name == key)
        .map(|(_, value)| value)
}

fn contains(node: &Node, key: &str) -> bool {
    members(node).is_some_and(|entries| entries.iter().any(|(name, _)| name == key))
}

fn number(node: Option<&Node>) -> Option<i64> {
    match node? {
        Node::Int(value) => Some(*value),
        Node::Str(text) => {
            let text = text.trim();
            if let Some(hex) = text
                .strip_prefix("0x")
                .or_else(|| text.strip_prefix("0X"))
            {
                i64::from_str_radix(hex, 16).ok()
            } else {
                text.parse::<i64>().ok()
            }
        }
        _ => None,
    }
}

fn unsigned(node: Option<&Node>) -> Option<u64> {
    match node? {
        Node::Int(value) => Some(*value as u64),
        Node::Str(text) => {
            let text = text.trim();
            if let Some(hex) = text
                .strip_prefix("0x")
                .or_else(|| text.strip_prefix("0X"))
            {
                u64::from_str_radix(hex, 16).ok()
            } else {
                text.parse::<u64>().ok()
            }
        }
        _ => None,
    }
}

fn is_null(node: Option<&Node>) -> bool {
    matches!(node, None | Some(Node::Null))
}

fn block<'a>(
    parent: &'a Node,
    key: &str,
    path: &str,
    errors: &mut Vec<ValidationError>,
) -> Option<&'a Node> {
    match member(parent, key) {
        None => {
            errors.push(ValidationError::new(path, "missing required key"));
            None
        }
        Some(Node::Null) => None,
        Some(value @ Node::Obj(_)) => Some(value),
        Some(_) => {
            errors.push(ValidationError::new(path, "not an object"));
            None
        }
    }
}

fn check_keys(node: &Node, known: &[&str], path: &str, errors: &mut Vec<ValidationError>) {
    if let Some(entries) = members(node) {
        for (key, _) in entries {
            if !known.contains(&key.as_str()) {
                errors.push(ValidationError::new(format!("{path}.{key}"), "unknown key"));
            }
        }
    }
}

fn numbers(
    node: &Node,
    keys: &[&str],
    path: &str,
    errors: &mut Vec<ValidationError>,
    required: bool,
) {
    for key in keys {
        if !contains(node, key) {
            if required {
                errors.push(ValidationError::new(format!("{path}.{key}"), "missing"));
            }
            continue;
        }
        let value = member(node, key);
        if is_null(value) {
            continue;
        }
        if number(value).is_none() {
            errors.push(ValidationError::new(format!("{path}.{key}"), "not a number"));
        }
    }
}

fn validate_top(document: &Node, errors: &mut Vec<ValidationError>) {
    if let Some(entries) = members(document) {
        for (key, _) in entries {
            if !TOP_KEYS.contains(&key.as_str()) {
                errors.push(ValidationError::new(key.clone(), "unknown top-level key"));
            }
        }
        for key in TOP_KEYS {
            if !contains(document, key) {
                errors.push(ValidationError::new(*key, "missing required key"));
            }
        }
    }
    if !matches!(member(document, "schema_version"), Some(Node::Int(4))) {
        let value = match member(document, "schema_version") {
            Some(Node::Int(value)) => value.to_string(),
            _ => "absent".to_string(),
        };
        errors.push(ValidationError::new(
            "schema_version",
            format!("unsupported profile schema {value}; this build reads schema 4"),
        ));
    }
    match member(document, "release") {
        Some(Node::Str(release)) if !release.trim().is_empty() => {}
        _ => errors.push(ValidationError::new("release", "missing or empty")),
    }
}

fn validate_devices(document: &Node, errors: &mut Vec<ValidationError>) {
    let Some(value) = member(document, "devices") else {
        return;
    };
    if matches!(value, Node::Null) {
        return;
    }
    let Some(entries) = members(value) else {
        errors.push(ValidationError::new("devices", "not an object"));
        return;
    };
    for (name, entry) in entries {
        if !matches!(entry, Node::Obj(_)) {
            errors.push(ValidationError::new(format!("devices.{name}"), "not an object"));
            continue;
        }
        check_keys(
            entry,
            &["phys", "umh_carrier_nodes"],
            &format!("devices.{name}"),
            errors,
        );
        if let Some(phys) = member(entry, "phys") {
            if !matches!(phys, Node::Null) {
                if !matches!(phys, Node::Obj(_)) {
                    errors.push(ValidationError::new(
                        format!("devices.{name}.phys"),
                        "not an object",
                    ));
                    continue;
                }
                check_keys(
                    phys,
                    &["load", "offset"],
                    &format!("devices.{name}.phys"),
                    errors,
                );
                for key in ["load", "offset"] {
                    if !contains(phys, key) {
                        errors.push(ValidationError::new(
                            format!("devices.{name}.phys.{key}"),
                            "missing",
                        ));
                    } else if !is_null(member(phys, key)) && unsigned(member(phys, key)).is_none() {
                        errors.push(ValidationError::new(
                            format!("devices.{name}.phys.{key}"),
                            "not an address",
                        ));
                    }
                }
            }
        }
    }
}

fn validate_kernel(kernel: &Node, errors: &mut Vec<ValidationError>) {
    check_keys(kernel, &["image_base", "symbols", "struct", "heap", "dirtyfrag", "kdp"], "kernel", errors);
    for key in ["image_base", "symbols", "struct", "heap", "dirtyfrag", "kdp"] {
        if !contains(kernel, key) {
            errors.push(ValidationError::new(format!("kernel.{key}"), "missing"));
        }
    }
    if !is_null(member(kernel, "image_base")) && unsigned(member(kernel, "image_base")).is_none() {
        errors.push(ValidationError::new("kernel.image_base", "not an address"));
    }
    if let Some(symbols) = block(kernel, "symbols", "kernel.symbols", errors) {
        check_keys(symbols, SYMBOL_KEYS, "kernel.symbols", errors);
        for key in SYMBOL_KEYS {
            if !contains(symbols, key) {
                errors.push(ValidationError::new(format!("kernel.symbols.{key}"), "missing"));
            } else if !is_null(member(symbols, key)) && unsigned(member(symbols, key)).is_none() {
                errors.push(ValidationError::new(format!("kernel.symbols.{key}"), "not an address"));
            }
        }
    }
    if let Some(structure) = block(kernel, "struct", "kernel.struct", errors) {
        validate_struct(structure, errors);
    }
    if let Some(heap) = block(kernel, "heap", "kernel.heap", errors) {
        check_keys(heap, &["stride", "collisions"], "kernel.heap", errors);
        numbers(heap, &["stride", "collisions"], "kernel.heap", errors, false);
        if let Some(stride) = number(member(heap, "stride")) {
            if !(64..=8192).contains(&stride) {
                errors.push(ValidationError::new(
                    "kernel.heap.stride",
                    "outside the plausible stride range",
                ));
            }
        }
    }
    match member(kernel, "dirtyfrag") {
        None | Some(Node::Null) => {}
        Some(Node::Str(verdict)) => {
            if !["feasible", "infeasible", "unknown"].contains(&verdict.as_str()) {
                errors.push(ValidationError::new(
                    "kernel.dirtyfrag",
                    format!("unknown verdict {verdict}"),
                ));
            }
        }
        Some(_) => errors.push(ValidationError::new("kernel.dirtyfrag", "not a word")),
    }
    match member(kernel, "kdp") {
        None => errors.push(ValidationError::new("kernel.kdp", "missing")),
        Some(Node::Bool(_)) => {}
        Some(_) => errors.push(ValidationError::new("kernel.kdp", "not a boolean")),
    }
}

fn validate_struct(structure: &Node, errors: &mut Vec<ValidationError>) {
    check_keys(structure, STRUCT_KEYS, "kernel.struct", errors);
    for key in STRUCT_KEYS {
        if !contains(structure, key) {
            errors.push(ValidationError::new(format!("kernel.struct.{key}"), "missing"));
        }
    }
    if let Some(task) = block(structure, "task", "kernel.struct.task", errors) {
        check_keys(task, TASK_KEYS, "kernel.struct.task", errors);
        numbers(task, TASK_KEYS, "kernel.struct.task", errors, false);
    }
    if let Some(cred) = block(structure, "cred", "kernel.struct.cred", errors) {
        validate_cred(cred, errors);
    }
    if let Some(waiter) = block(structure, "waiter", "kernel.struct.waiter", errors) {
        check_keys(waiter, WAITER_KEYS, "kernel.struct.waiter", errors);
        for key in WAITER_KEYS {
            if !contains(waiter, key) {
                errors.push(ValidationError::new(format!("kernel.struct.waiter.{key}"), "missing"));
            }
        }
        match member(waiter, "shape") {
            None | Some(Node::Null) => {}
            Some(Node::Str(shape)) => {
                if shape != "compact" && shape != "node" {
                    errors.push(ValidationError::new(
                        "kernel.struct.waiter.shape",
                        format!("unknown shape {shape}"),
                    ));
                }
            }
            Some(_) => errors.push(ValidationError::new("kernel.struct.waiter.shape", "not a word")),
        }
        let keys_without_shape: Vec<&str> = WAITER_KEYS
            .iter()
            .copied()
            .filter(|key| *key != "shape")
            .collect();
        numbers(waiter, &keys_without_shape, "kernel.struct.waiter", errors, false);
    }
    if let Some(rt) = block(structure, "rt_mutex", "kernel.struct.rt_mutex", errors) {
        check_keys(rt, &["size"], "kernel.struct.rt_mutex", errors);
        numbers(rt, &["size"], "kernel.struct.rt_mutex", errors, false);
    }
    if let Some(selinux) = block(structure, "selinux_state", "kernel.struct.selinux_state", errors) {
        check_keys(selinux, &["enforcing", "initialized"], "kernel.struct.selinux_state", errors);
        for key in ["enforcing", "initialized"] {
            if let Some(value) = number(member(selinux, key)) {
                if !(0..=7).contains(&value) {
                    errors.push(ValidationError::new(
                        format!("kernel.struct.selinux_state.{key}"),
                        "must be a byte offset",
                    ));
                }
            }
        }
    }
    let waiter = member(structure, "waiter");
    let pi = number(waiter.and_then(|w| member(w, "pi_tree")));
    let task = number(waiter.and_then(|w| member(w, "task")));
    let lock = number(waiter.and_then(|w| member(w, "lock")));
    let wake = number(waiter.and_then(|w| member(w, "wake_state")));
    if let (Some(pi), Some(task)) = (pi, task) {
        if pi >= task {
            errors.push(ValidationError::new("kernel.struct.waiter.pi_tree", "must precede task"));
        }
    }
    if let (Some(task), Some(lock)) = (task, lock) {
        if task >= lock {
            errors.push(ValidationError::new("kernel.struct.waiter.task", "must precede lock"));
        }
    }
    if let (Some(lock), Some(wake)) = (lock, wake) {
        if lock >= wake {
            errors.push(ValidationError::new("kernel.struct.waiter.lock", "must precede wake_state"));
        }
    }
}

fn validate_cred(cred: &Node, errors: &mut Vec<ValidationError>) {
    let mut known = CRED_KEYS.to_vec();
    known.extend_from_slice(OPTIONAL_CRED_KEYS);
    check_keys(cred, &known, "kernel.struct.cred", errors);
    for key in CRED_KEYS {
        if !contains(cred, key) {
            errors.push(ValidationError::new(format!("kernel.struct.cred.{key}"), "missing"));
        }
    }
    if let Some(value) = member(cred, "security_blob") {
        if !matches!(value, Node::Null) {
            match number(Some(value)) {
                Some(blob) if (0..=0xFC).contains(&blob) => {}
                _ => errors.push(ValidationError::new(
                    "kernel.struct.cred.security_blob",
                    "out of range",
                )),
            }
        }
    }
    let copy = number(member(cred, "copy_size"));
    if let Some(usage) = block(cred, "usage", "kernel.struct.cred.usage", errors) {
        check_keys(usage, USAGE_KEYS, "kernel.struct.cred.usage", errors);
        numbers(usage, USAGE_KEYS, "kernel.struct.cred.usage", errors, false);
        let offset = number(member(usage, "offset")).unwrap_or(0);
        let size = number(member(usage, "size"));
        if let Some(size) = size {
            if size != 4 && size != 8 {
                errors.push(ValidationError::new(
                    "kernel.struct.cred.usage.size",
                    "must be 4 or 8",
                ));
            }
            if let Some(copy) = copy {
                if offset + size > copy {
                    errors.push(ValidationError::new(
                        "kernel.struct.cred.usage.size",
                        "does not fit copy_size",
                    ));
                }
            }
        }
    }
    if let Some(caps) = block(cred, "caps", "kernel.struct.cred.caps", errors) {
        check_keys(caps, CAPS_KEYS, "kernel.struct.cred.caps", errors);
        numbers(
            caps,
            &["offset", "count"],
            "kernel.struct.cred.caps",
            errors,
            false,
        );
        if !is_null(member(caps, "mask")) && unsigned(member(caps, "mask")).is_none() {
            errors.push(ValidationError::new("kernel.struct.cred.caps.mask", "not an address"));
        }
        let offset = number(member(caps, "offset"));
        let count = number(member(caps, "count"));
        if let (Some(offset), Some(count), Some(copy)) = (offset, count, copy) {
            if offset + count * 8 > copy {
                errors.push(ValidationError::new(
                    "kernel.struct.cred.caps.offset",
                    "does not fit copy_size",
                ));
            }
        }
    }
    let uid = number(member(cred, "uid"));
    let security = number(member(cred, "security"));
    if let (Some(uid), Some(copy)) = (uid, copy) {
        if uid + 4 > copy {
            errors.push(ValidationError::new(
                "kernel.struct.cred.uid",
                "does not fit copy_size",
            ));
        }
    }
    if let (Some(security), Some(copy)) = (security, copy) {
        if copy < security + 8 {
            errors.push(ValidationError::new(
                "kernel.struct.cred.copy_size",
                "must cover security + 8",
            ));
        }
    }
    if let Some(refs) = block(cred, "refs", "kernel.struct.cred.refs", errors) {
        check_keys(refs, REF_NAMES, "kernel.struct.cred.refs", errors);
        for name in REF_NAMES {
            let path = format!("kernel.struct.cred.refs.{name}");
            if !contains(refs, name) {
                errors.push(ValidationError::new(path, "missing"));
                continue;
            }
            let Some(body) = member(refs, name) else { continue };
            if matches!(body, Node::Null) {
                continue;
            }
            if !matches!(body, Node::Obj(_)) {
                errors.push(ValidationError::new(path, "not an object"));
                continue;
            }
            check_keys(body, REF_KEYS, &path, errors);
            for key in REF_KEYS {
                if !contains(body, key) {
                    errors.push(ValidationError::new(format!("{path}.{key}"), "missing"));
                }
            }
            let offset = number(member(body, "offset"));
            let image = member(body, "image");
            if !is_null(image) && unsigned(image).is_none() {
                errors.push(ValidationError::new(format!("{path}.image"), "not an address"));
            }
            if let (Some(offset), Some(copy)) = (offset, copy) {
                if !is_null(image) && offset + 8 > copy {
                    errors.push(ValidationError::new(
                        format!("{path}.offset"),
                        "does not fit copy_size",
                    ));
                }
            }
        }
    }
}

fn release_is_compact_waiter(release: Option<&str>) -> bool {
    let Some(release) = release else { return false };
    let mut parts = release.split('.');
    let Some(major) = parts.next().and_then(|part| part.parse::<u32>().ok()) else {
        return false;
    };
    let minor = parts
        .next()
        .map(|part| {
            part.chars()
                .take_while(|ch| ch.is_ascii_digit())
                .collect::<String>()
        })
        .and_then(|digits| digits.parse::<u32>().ok());
    major == 5 || (major == 6 && minor == Some(1))
}

fn release_line(release: Option<&str>) -> Option<String> {
    let release = release?.trim();
    let parts: Vec<&str> = release.split('.').collect();
    if parts.len() < 2 {
        return None;
    }
    let major: u32 = parts[0].parse().ok()?;
    let minor: u32 = parts[1]
        .chars()
        .take_while(|ch| ch.is_ascii_digit())
        .collect::<String>()
        .parse()
        .ok()?;
    Some(format!("{major}.{minor}"))
}

fn asset_line(asset: &str) -> Option<String> {
    let name = asset.rsplit('/').next()?;
    let mut parts = name.split(|ch| ch == '.' || ch == '-');
    let major = parts.next()?.parse::<u32>().ok()?;
    let minor = parts.next()?.parse::<u32>().ok()?;
    Some(format!("{major}.{minor}"))
}

fn rt_size(kernel: Option<&Node>) -> Option<i64> {
    let rt = kernel.and_then(|kernel| member(kernel, "struct"))
        .and_then(|structure| member(structure, "rt_mutex"))?;
    number(member(rt, "size"))
}

fn umh_stage_complete(document: &Node) -> bool {
    let Some(umh) = member(document, "ghostlock").and_then(|ghostlock| member(ghostlock, "umh")) else {
        return false;
    };
    if !matches!(umh, Node::Obj(_)) {
        return false;
    }
    let has = |node: &Node, key: &str| !is_null(member(node, key));
    let Some(sub) = member(umh, "subprocess_info") else { return false };
    if !matches!(sub, Node::Obj(_)) {
        return false;
    }
    let Some(comp) = member(umh, "completion") else { return false };
    if !matches!(comp, Node::Obj(_)) {
        return false;
    }
    let Some(carrier) = member(umh, "carrier") else { return false };
    if !matches!(carrier, Node::Obj(_)) {
        return false;
    }
    let Some(delivery) = member(umh, "delivery") else { return false };
    if !matches!(delivery, Node::Obj(_)) {
        return false;
    }
    ["text_base_delta", "exec_work", "work_func"]
        .iter()
        .all(|key| has(umh, key))
        && ["complete", "path", "argv", "envp", "wait", "init", "cleanup"]
            .iter()
            .all(|key| has(sub, key))
        && ["done", "wait", "task_list"].iter().all(|key| has(comp, key))
        && [
            "misc_list", "uinput_misc", "simple_attr_write", "simple_attr_read",
            "debugfs_u64_set", "debugfs_u64_get", "default_llseek", "miscdevice_minor",
            "miscdevice_fops", "miscdevice_list", "simple_attr_set", "simple_attr_data",
            "simple_attr_fmt", "simple_attr_mutex", "fops_owner", "fops_llseek",
            "fops_read", "fops_write",
        ]
        .iter()
        .all(|key| has(carrier, key))
        && ["entry_data", "value"].iter().all(|key| has(delivery, key))
}

/// Shape of `ghostlock.umh.slide_leak` (the KDP runtime-slide leak recipe).
/// Returns the first problem, or None when the block is valid.
fn slide_leak_error(leak: &Node) -> Option<String> {
    let Node::Obj(entries) = leak else {
        return Some("not an object".to_string());
    };
    for (key, _) in entries {
        if !UMH_SLIDE_LEAK_KEYS.contains(&key.as_str()) {
            return Some(format!("unknown key {key}"));
        }
    }
    for key in UMH_SLIDE_LEAK_KEYS {
        if !contains(leak, key) {
            return Some(format!("missing {key}"));
        }
    }
    match member(leak, "kind") {
        Some(Node::Str(kind)) if kind == "kmem_timer_create" => {}
        _ => return Some("kind must be kmem_timer_create".to_string()),
    }
    match number(member(leak, "offset")) {
        Some(offset) if offset > 0 && offset % 4 == 0 => {}
        _ => {
            return Some(
                "offset must be a nonzero 4-byte-aligned image offset".to_string(),
            )
        }
    }
    None
}

fn slide_leak_node(document: &Node) -> Option<&Node> {
    let ghostlock = object_member(document, "ghostlock")?;
    let umh = member(ghostlock, "umh")?;
    if !matches!(umh, Node::Obj(_)) {
        return None;
    }
    let leak = member(umh, "slide_leak")?;
    if is_null(Some(leak)) {
        return None;
    }
    Some(leak)
}

fn slide_leak_valid(document: &Node) -> bool {
    slide_leak_node(document).is_some_and(|leak| slide_leak_error(leak).is_none())
}

fn validate_module(module: &Node, release: Option<&str>, errors: &mut Vec<ValidationError>) {
    check_keys(module, MODULE_KEYS, "ghostlock.module", errors);
    let asset = match member(module, "asset") {
        None => {
            errors.push(ValidationError::new("ghostlock.module.asset", "missing"));
            None
        }
        Some(Node::Str(text)) => {
            let trimmed = text.trim();
            let valid = trimmed.starts_with("modules/")
                && trimmed.ends_with(".ko")
                && !trimmed.contains('\\')
                && !trimmed.contains('\0')
                && trimmed.split('/').all(|part| !part.is_empty() && part != "." && part != "..");
            if !valid {
                errors.push(ValidationError::new(
                    "ghostlock.module.asset",
                    "must be a relative modules/<name>.ko path",
                ));
            }
            Some(trimmed.to_string())
        }
        Some(_) => {
            errors.push(ValidationError::new("ghostlock.module.asset", "not a string"));
            None
        }
    };
    match member(module, "sha256") {
        None => errors.push(ValidationError::new("ghostlock.module.sha256", "missing")),
        Some(Node::Str(text)) => {
            let trimmed = text.trim();
            if trimmed.len() != 64 || !trimmed.chars().all(|ch| ch.is_ascii_hexdigit()) {
                errors.push(ValidationError::new(
                    "ghostlock.module.sha256",
                    "must be 64 hex characters",
                ));
            }
        }
        Some(_) => errors.push(ValidationError::new("ghostlock.module.sha256", "not a string")),
    }
    match member(module, "crcs") {
        None => errors.push(ValidationError::new("ghostlock.module.crcs", "missing")),
        Some(Node::Obj(entries)) => {
            if entries.is_empty() {
                errors.push(ValidationError::new("ghostlock.module.crcs", "empty"));
            }
            for (name, value) in entries {
                let valid_name = !name.is_empty()
                    && name.len() <= 55
                    && name.chars().next().is_some_and(|ch| ch.is_ascii_alphabetic() || ch == '_')
                    && name.chars().all(|ch| ch.is_ascii_alphanumeric() || ch == '_');
                if !valid_name {
                    errors.push(ValidationError::new(
                        "ghostlock.module.crcs",
                        format!("{name} is not a symbol name"),
                    ));
                } else {
                    match number(Some(value)) {
                        Some(crc) if crc == 0 => errors.push(ValidationError::new(
                            "ghostlock.module.crcs",
                            format!("{name} must be non-zero"),
                        )),
                        Some(crc) if (0..=0xFFFF_FFFF).contains(&crc) => {}
                        _ => errors.push(ValidationError::new(
                            "ghostlock.module.crcs",
                            format!("{name} does not fit in 32 bits or is not a number"),
                        )),
                    }
                }
            }
        }
        Some(_) => errors.push(ValidationError::new("ghostlock.module.crcs", "not an object")),
    }
    if let Some(vendor_files) = member(module, "vendor_files") {
        if !matches!(vendor_files, Node::Null) {
            match vendor_files {
                Node::Array(items) => {
                    if items.is_empty() {
                        errors.push(ValidationError::new(
                            "ghostlock.module.vendor_files",
                            "empty (omit the key to use the built-in list)",
                        ));
                    }
                    let mut seen: Vec<String> = Vec::new();
                    for item in items {
                        let text = match item {
                            Node::Str(text) => text.trim(),
                            _ => {
                                errors.push(ValidationError::new(
                                    "ghostlock.module.vendor_files",
                                    "entry is not a string",
                                ));
                                continue;
                            }
                        };
                        let valid = text.starts_with("/vendor/")
                            && !text.ends_with('/')
                            && text.chars().all(|ch| (' '..='~').contains(&ch))
                            && !text.split('/').any(|part| part == "." || part == "..")
                            && text.len() < 64;
                        if !valid {
                            errors.push(ValidationError::new(
                                "ghostlock.module.vendor_files",
                                format!("{text} is not a /vendor/ path shorter than 64 bytes"),
                            ));
                            continue;
                        }
                        if seen.iter().any(|entry| entry == text) {
                            errors.push(ValidationError::new(
                                "ghostlock.module.vendor_files",
                                format!("{text} is listed twice"),
                            ));
                            continue;
                        }
                        seen.push(text.to_string());
                    }
                }
                _ => errors.push(ValidationError::new(
                    "ghostlock.module.vendor_files",
                    "not a list",
                )),
            }
        }
    }
    if let Some(asset) = asset {
        if let (Some(asset_line), Some(release_line)) = (asset_line(&asset), release_line(release)) {
            if asset_line != release_line {
                errors.push(ValidationError::new(
                    "ghostlock.module.asset",
                    format!("asset line {asset_line} does not match release line {release_line}"),
                ));
            }
        }
    }
}

fn validate_execution(execution: &Node, errors: &mut Vec<ValidationError>) {
    check_keys(execution, EXEC_KEYS, "ghostlock.execution", errors);
    for key in ["heap", "race", "stages", "handoff", "routes"] {
        if !contains(execution, key) {
            errors.push(ValidationError::new(
                format!("ghostlock.execution.{key}"),
                "missing",
            ));
        }
    }
    for (name, keys) in [
        ("recommended_cpus", EXEC_CPUS_KEYS),
        ("heap", EXEC_HEAP_KEYS),
        ("race", EXEC_RACE_KEYS),
        ("stages", EXEC_STAGES_KEYS),
        ("handoff", EXEC_HANDOFF_KEYS),
        ("consumer", EXEC_CONSUMER_KEYS),
    ] {
        if !contains(execution, name) {
            continue;
        }
        let path = format!("ghostlock.execution.{name}");
        if let Some(body) = block(execution, name, &path, errors) {
            check_keys(body, keys, &path, errors);
            numbers(body, keys, &path, errors, true);
        }
    }
    if let Some(routes) = block(execution, "routes", "ghostlock.execution.routes", errors) {
        check_keys(routes, SYSCALLS, "ghostlock.execution.routes", errors);
        let app_keys = ["consumer_max_calls", "consumer_burst_calls"];
        for (name, keys) in [
            ("select_stack", EXEC_SELECT_KEYS),
            ("tcp_zerocopy", EXEC_TCP_KEYS),
            ("sigreturn", &[][..]),
            ("multicast_waiter", &[][..]),
        ] {
            if !contains(routes, name) {
                continue;
            }
            let path = format!("ghostlock.execution.routes.{name}");
            if let Some(body) = block(routes, name, &path, errors) {
                let mut allowed = keys.to_vec();
                allowed.extend_from_slice(&app_keys);
                check_keys(body, &allowed, &path, errors);
                numbers(body, keys, &path, errors, false);
                numbers(body, &app_keys, &path, errors, false);
            }
        }
    }
}

fn validate_branch(name: &str, branch: &Node, errors: &mut Vec<ValidationError>) {
    let path = format!("ghostlock.syscalls.{name}");
    check_keys(branch, CARRIERS, &path, errors);
    for carrier in CARRIERS {
        if !contains(branch, carrier) {
            errors.push(ValidationError::new(format!("{path}.{carrier}"), "missing"));
        }
    }
    for carrier in CARRIERS {
        let Some(body) = member(branch, carrier) else { continue };
        if matches!(body, Node::Null) {
            continue;
        }
        if !matches!(body, Node::Obj(_)) {
            errors.push(ValidationError::new(format!("{path}.{carrier}"), "not an object"));
            continue;
        }
        let allowed: &[&str] = match (name, *carrier) {
            ("select_stack", "native") => &["waiter_shift"],
            ("select_stack", "compat") => &["waiter_home", "dst_depth", "futex_abi"],
            ("sigreturn", "native") => &["waiter_off"],
            ("sigreturn", "compat") => &[],
            ("multicast_waiter", "native") => &["waiter_off", "buffer_size"],
            ("multicast_waiter", "compat") => &["waiter_off", "buffer_size", "futex_abi"],
            ("tcp_zerocopy", _) => &[],
            _ => &[],
        };
        let carrier_path = format!("{path}.{carrier}");
        check_keys(body, allowed, &carrier_path, errors);
        if name == "sigreturn" && *carrier == "native" {
            if let Some(off) = block(body, "waiter_off", &format!("{carrier_path}.waiter_off"), errors) {
                check_keys(off, SIG_WAITER_OFF_KEYS, &format!("{carrier_path}.waiter_off"), errors);
                numbers(off, SIG_WAITER_OFF_KEYS, &format!("{carrier_path}.waiter_off"), errors, false);
            }
        } else if (name == "select_stack" || name == "multicast_waiter") && *carrier == "compat" {
            match member(body, "futex_abi") {
                Some(Node::Str(abi)) if abi == "time32" || abi == "time64" => {}
                _ => errors.push(ValidationError::new(
                    format!("{carrier_path}.futex_abi"),
                    "must be time32 or time64",
                )),
            }
        }
        let required: &[&str] = match (name, *carrier) {
            ("select_stack", "compat") => &["waiter_home", "dst_depth"],
            ("select_stack", "native") => &["waiter_shift"],
            ("multicast_waiter", _) => &["waiter_off", "buffer_size"],
            ("sigreturn", _) => &["waiter_off.plain", "waiter_off.sve"],
            _ => &[],
        };
        for field in required {
            let field_path = format!("{carrier_path}.{field}");
            if let Some(sub) = field.strip_prefix("waiter_off.") {
                let ok = member(body, "waiter_off")
                    .filter(|off| matches!(off, Node::Obj(_)))
                    .and_then(|off| number(member(off, sub)))
                    .is_some();
                if !ok {
                    errors.push(ValidationError::new(field_path, "required"));
                }
            } else if number(member(body, field)).is_none() {
                errors.push(ValidationError::new(field_path, "required"));
            }
        }
        if name != "sigreturn" && name != "tcp_zerocopy" {
            let keys: Vec<&str> = allowed
                .iter()
                .copied()
                .filter(|key| *key != "futex_abi")
                .collect();
            numbers(body, &keys, &carrier_path, errors, false);
        }
    }
    if (name == "sigreturn" || name == "tcp_zerocopy") && !is_null(member(branch, "compat")) {
        errors.push(ValidationError::new(
            format!("{path}.compat"),
            "this syscall has no compat carrier",
        ));
    }
}

fn validate_route_waiter_shape(
    name: &str,
    kernel: Option<&Node>,
    release: Option<&str>,
    errors: &mut Vec<ValidationError>,
) {
    if name != "multicast_waiter" && name != "sigreturn" {
        return;
    }
    let shape = kernel
        .and_then(|kernel| member(kernel, "struct"))
        .and_then(|structure| member(structure, "waiter"))
        .and_then(|waiter| member(waiter, "shape"));
    let non_compact = match shape {
        Some(Node::Str(text)) if text == "compact" => false,
        Some(Node::Str(text)) if text == "node" => true,
        _ => !release_is_compact_waiter(release),
    };
    if non_compact {
        errors.push(ValidationError::new(
            format!("ghostlock.syscalls.{name}"),
            "needs the compact rt_mutex_waiter strip; this profile's waiter is the 6.6+ rt_waiter_node shape",
        ));
    }
}

fn validate_multicast_group(
    name: &str,
    branch: &Node,
    kernel: Option<&Node>,
    errors: &mut Vec<ValidationError>,
) {
    if name != "multicast_waiter" {
        return;
    }
    let Some(compat) = member(branch, "compat") else { return };
    if !matches!(compat, Node::Obj(_)) {
        return;
    }
    let lock = number(
        kernel
            .and_then(|kernel| member(kernel, "struct"))
            .and_then(|structure| member(structure, "waiter"))
            .and_then(|waiter| member(waiter, "lock")),
    );
    let off = number(member(compat, "waiter_off"));
    let bytes = number(member(compat, "buffer_size"));
    if let (Some(off), Some(bytes), Some(lock)) = (off, bytes, lock) {
        if off > 0 && off + lock + 8 > bytes {
            errors.push(ValidationError::new(
                "ghostlock.syscalls.multicast_waiter.compat.waiter_off",
                "the strip does not fit the compat buffer",
            ));
        }
    }
}

fn validate_w1_facts(kernel: Option<&Node>, errors: &mut Vec<ValidationError>) {
    let Some(kernel) = kernel else {
        errors.push(ValidationError::new("kernel", "required for a native chain"));
        return;
    };
    let symbols = member(kernel, "symbols");
    for name in ["init_task", "init_cred", "root_task_group", "selinux_state"] {
        if unsigned(symbols.and_then(|symbols| member(symbols, name))).is_none() {
            errors.push(ValidationError::new(
                format!("kernel.symbols.{name}"),
                "required for a native chain",
            ));
        }
    }
    let structure = member(kernel, "struct");
    let task = structure.and_then(|structure| member(structure, "task"));
    match task {
        Some(task) if matches!(task, Node::Obj(_)) => {
            for field in TASK_KEYS {
                if number(member(task, field)).is_none() {
                    errors.push(ValidationError::new(
                        format!("kernel.struct.task.{field}"),
                        "required for a native chain",
                    ));
                }
            }
        }
        _ => errors.push(ValidationError::new(
            "kernel.struct.task",
            "required for a native chain",
        )),
    }
    let cred = structure.and_then(|structure| member(structure, "cred"));
    match cred {
        Some(cred) if matches!(cred, Node::Obj(_)) => {
            if number(member(cred, "copy_size")).is_none_or(|size| size == 0) {
                errors.push(ValidationError::new(
                    "kernel.struct.cred.copy_size",
                    "required for a native chain",
                ));
            }
            let caps = member(cred, "caps");
            let caps_ok = caps.is_some_and(|caps| {
                matches!(caps, Node::Obj(_))
                    && number(member(caps, "offset")).is_some()
                    && number(member(caps, "count")).unwrap_or(0) != 0
            });
            if !caps_ok {
                errors.push(ValidationError::new(
                    "kernel.struct.cred.caps",
                    "required for a native chain",
                ));
            }
        }
        _ => errors.push(ValidationError::new(
            "kernel.struct.cred",
            "required for a native chain",
        )),
    }
}

fn validate_ghostlock(
    ghostlock: &Node,
    kernel: Option<&Node>,
    release: Option<&str>,
    errors: &mut Vec<ValidationError>,
) {
    let mut known = GHOSTLOCK_KEYS.to_vec();
    known.extend_from_slice(OPTIONAL_GHOSTLOCK_KEYS);
    check_keys(ghostlock, &known, "ghostlock", errors);
    for key in GHOSTLOCK_KEYS {
        if !contains(ghostlock, key) {
            errors.push(ValidationError::new(format!("ghostlock.{key}"), "missing"));
        }
    }
    if let Some(umh) = member(ghostlock, "umh") {
        if !is_null(Some(umh)) && !matches!(umh, Node::Obj(_)) {
            errors.push(ValidationError::new("ghostlock.umh", "not an object"));
        } else if let Some(leak) = member(umh, "slide_leak") {
            if !is_null(Some(leak)) {
                if let Some(problem) = slide_leak_error(leak) {
                    errors.push(ValidationError::new(
                        "ghostlock.umh.slide_leak",
                        problem,
                    ));
                }
            }
        }
    }
    let syscall = match member(ghostlock, "syscall") {
        None | Some(Node::Null) => None,
        Some(Node::Str(name)) if SYSCALLS.contains(&name.as_str()) => Some(name.clone()),
        Some(other) => {
            errors.push(ValidationError::new(
                "ghostlock.syscall",
                format!("unknown syscall {}", match other {
                    Node::Str(value) => value.clone(),
                    _ => "null".to_string(),
                }),
            ));
            None
        }
    };
    let carrier = match member(ghostlock, "carrier") {
        None | Some(Node::Null) => None,
        Some(Node::Str(name)) if CARRIERS.contains(&name.as_str()) => Some(name.clone()),
        Some(other) => {
            errors.push(ValidationError::new(
                "ghostlock.carrier",
                format!("unknown carrier {}", match other {
                    Node::Str(value) => value.clone(),
                    _ => "null".to_string(),
                }),
            ));
            None
        }
    };
    if let Some(anchor) = block(ghostlock, "anchor", "ghostlock.anchor", errors) {
        check_keys(anchor, ANCHOR_KEYS, "ghostlock.anchor", errors);
        for key in ANCHOR_KEYS {
            if !contains(anchor, key) {
                errors.push(ValidationError::new(
                    format!("ghostlock.anchor.{key}"),
                    "missing",
                ));
            }
        }
        let image = unsigned(member(anchor, "image"));
        let bytes = number(member(anchor, "bytes"));
        let stride = number(member(anchor, "stride"));
        let scratch = unsigned(member(anchor, "scratch"));
        if !is_null(member(anchor, "image")) && image.is_none() {
            errors.push(ValidationError::new("ghostlock.anchor.image", "not an address"));
        }
        if !is_null(member(anchor, "scratch")) && scratch.is_none() {
            errors.push(ValidationError::new("ghostlock.anchor.scratch", "not an address"));
        }
        if let (Some(image), Some(bytes), Some(scratch)) = (image, bytes, scratch) {
            if bytes >= 0 && scratch >= image && scratch < image + bytes as u64 {
                let window = (scratch - image) + 0x100;
                if window + 0x18 > bytes as u64 {
                    errors.push(ValidationError::new(
                        "ghostlock.anchor.scratch",
                        "collateral window leaves the anchor region",
                    ));
                }
            }
        }
        if let Some(rt_size) = rt_size(kernel) {
            if !(8..=256).contains(&rt_size) {
                errors.push(ValidationError::new(
                    "kernel.struct.rt_mutex.size",
                    "outside 8..256",
                ));
            }
            if let Some(stride) = stride {
                if stride < rt_size {
                    errors.push(ValidationError::new(
                        "ghostlock.anchor.stride",
                        "smaller than kernel.struct.rt_mutex.size",
                    ));
                }
                if rt_size != 0 && stride % rt_size != 0 {
                    errors.push(ValidationError::new(
                        "ghostlock.anchor.stride",
                        "not a multiple of kernel.struct.rt_mutex.size",
                    ));
                }
            }
        }
    }
    let syscalls = member(ghostlock, "syscalls");
    let module = member(ghostlock, "module");
    if is_null(syscalls) && is_null(module) {
        errors.push(ValidationError::new(
            "ghostlock.syscalls",
            "one of syscalls/module is required",
        ));
    }
    if !is_null(syscalls) && !is_null(module) {
        errors.push(ValidationError::new(
            "ghostlock.module",
            "not allowed with syscalls",
        ));
    }
    if let Some(syscalls) = syscalls.filter(|node| !matches!(node, Node::Null)) {
        if !matches!(syscalls, Node::Obj(_)) {
            errors.push(ValidationError::new("ghostlock.syscalls", "not an object"));
        } else {
            check_keys(syscalls, SYSCALLS, "ghostlock.syscalls", errors);
            for name in SYSCALLS {
                let path = format!("ghostlock.syscalls.{name}");
                if !contains(syscalls, name) {
                    errors.push(ValidationError::new(path, "missing"));
                    continue;
                }
                let Some(branch) = member(syscalls, name) else { continue };
                if matches!(branch, Node::Null) {
                    continue;
                }
                if !matches!(branch, Node::Obj(_)) {
                    errors.push(ValidationError::new(path, "not an object"));
                    continue;
                }
                validate_branch(name, branch, errors);
                validate_route_waiter_shape(name, kernel, release, errors);
                validate_multicast_group(name, branch, kernel, errors);
            }
            validate_w1_facts(kernel, errors);
            match syscall.as_deref() {
                None => errors.push(ValidationError::new("ghostlock.syscall", "no syscall selected")),
                Some(name) if SYSCALLS.contains(&name) => {
                    let branch = member(syscalls, name).filter(|branch| matches!(branch, Node::Obj(_)));
                    match branch {
                        None => errors.push(ValidationError::new(
                            "ghostlock.syscall",
                            format!("{name} is null in syscalls"),
                        )),
                        Some(branch) => {
                            if let Some(carrier) = carrier.as_deref() {
                                if !member(branch, carrier).is_some_and(|body| matches!(body, Node::Obj(_))) {
                                    errors.push(ValidationError::new(
                                        "ghostlock.carrier",
                                        format!("{name} declares no {carrier} carrier"),
                                    ));
                                }
                            }
                        }
                    }
                }
                Some(_) => {}
            }
        }
    }
    if let Some(module) = block(ghostlock, "module", "ghostlock.module", errors) {
        validate_module(module, release, errors);
    }
    if let Some(execution) = block(ghostlock, "execution", "ghostlock.execution", errors) {
        validate_execution(execution, errors);
    }
}

fn validate_timer_block(timer: Option<&Node>, errors: &mut Vec<ValidationError>) {
    let Some(timer) = timer else { return };
    check_keys(timer, TIMER_KEYS, "timer", errors);
    for key in TIMER_KEYS {
        if !contains(timer, key) {
            errors.push(ValidationError::new(format!("timer.{key}"), "missing"));
        }
    }
    match member(timer, "trigger") {
        Some(Node::Str(trigger)) if trigger == "killable" || trigger == "core_state" => {}
        _ => errors.push(ValidationError::new(
            "timer.trigger",
            "must be killable or core_state",
        )),
    }
    if number(member(timer, "match_bits")) != Some(21) {
        errors.push(ValidationError::new("timer.match_bits", "must be 21"));
    }
    if let Some(sites) = block(timer, "sites", "timer.sites", errors) {
        check_keys(sites, TIMER_SITES_KEYS, "timer.sites", errors);
        if let Some(site) = block(sites, "timer", "timer.sites.timer", errors) {
            check_keys(site, TIMER_SITE_KEYS, "timer.sites.timer", errors);
            if unsigned(member(site, "offset")).is_none() {
                errors.push(ValidationError::new("timer.sites.timer.offset", "not an address"));
            }
        }
        if let Some(site) = block(sites, "task_alloc", "timer.sites.task_alloc", errors) {
            check_keys(site, TASK_ALLOC_SITE_KEYS, "timer.sites.task_alloc", errors);
            let low = unsigned(member(site, "low_bits"));
            if low.is_none() || low.is_some_and(|value| value > 0x1F_FFFF) {
                errors.push(ValidationError::new(
                    "timer.sites.task_alloc.low_bits",
                    "must fit 21 bits",
                ));
            }
        }
    }
    if let Some(size) = number(member(timer, "object_size")) {
        if !(16..=4096).contains(&size) {
            errors.push(ValidationError::new("timer.object_size", "out of range"));
        }
    }
    if let Some(size) = number(member(timer, "task_alloc_size")) {
        if !(512..=16384).contains(&size) {
            errors.push(ValidationError::new("timer.task_alloc_size", "out of range"));
        }
    }
    if let Some(node) = number(member(timer, "node_offset")) {
        if !(0x40..=0x400).contains(&node) {
            errors.push(ValidationError::new("timer.node_offset", "out of range"));
        }
    }
    if let Some(cred) = block(timer, "cred", "timer.cred", errors) {
        check_keys(cred, TIMER_CRED_KEYS, "timer.cred", errors);
        let request = number(member(cred, "request_size"));
        let alloc = number(member(cred, "alloc_size"));
        if let Some(request) = request {
            if !(16..=1024).contains(&request) {
                errors.push(ValidationError::new("timer.cred.request_size", "out of range"));
            }
        }
        if let (Some(alloc), Some(request)) = (alloc, request) {
            if alloc < request || alloc > 1024 {
                errors.push(ValidationError::new("timer.cred.alloc_size", "out of range"));
            }
        }
    }
    if let Some(trace) = block(timer, "trace", "timer.trace", errors) {
        check_keys(trace, TRACE_KEYS, "timer.trace", errors);
        if let Some(gfp) = block(trace, "gfp", "timer.trace.gfp", errors) {
            check_keys(gfp, GFP_KEYS, "timer.trace.gfp", errors);
            if let Some(offset) = number(member(gfp, "offset")) {
                if !(8..=64).contains(&offset) {
                    errors.push(ValidationError::new("timer.trace.gfp.offset", "out of range"));
                }
            }
            if let Some(size) = number(member(gfp, "size")) {
                if size != 4 && size != 8 {
                    errors.push(ValidationError::new(
                        "timer.trace.gfp.size",
                        "must be 4 or 8",
                    ));
                }
            }
        }
    }
}

fn object_member<'a>(node: &'a Node, key: &str) -> Option<&'a Node> {
    member(node, key).filter(|value| matches!(value, Node::Obj(_)))
}

/// Mirror ProfileResolver.pipelineOrder: the fixed ladder derived from the
/// document, highest precedence first (module, then the KDP or native ladder).
pub fn pipeline_order(document: &Node) -> Vec<String> {
    let ghostlock = object_member(document, "ghostlock");
    let kernel = object_member(document, "kernel");
    let kdp = kernel
        .and_then(|kernel| member(kernel, "kdp"))
        == Some(&Node::Bool(true));
    let timer = if kdp { None } else { object_member(document, "timer") };
    let Some(ghostlock) = ghostlock else {
        return if timer.is_some() {
            vec!["timer".to_string()]
        } else {
            Vec::new()
        };
    };
    if object_member(ghostlock, "module").is_some() {
        return vec!["module".to_string()];
    }
    let dirty = kernel
        .and_then(|kernel| member(kernel, "dirtyfrag"))
        .is_some_and(|verdict| matches!(verdict, Node::Str(text) if text == "feasible"));
    if kdp {
        let mut order = Vec::new();
        if dirty {
            order.push("dirtyfrag".to_string());
        }
        if umh_stage_complete(document) && slide_leak_valid(document) {
            order.push("ghostlock".to_string());
        }
        return order;
    }
    if dirty {
        vec!["dirtyfrag".to_string(), "ghostlock".to_string()]
    } else {
        vec!["ghostlock".to_string()]
    }
}

/// Mirrors `ProfileResolver.requiresW1(pipelineOrder(document))` for the
/// generated shape: module-only and timer-only documents never spray.
pub fn requires_w1(document: &Node) -> bool {
    pipeline_order(document)
        .iter()
        .any(|name| name == "ghostlock" || name == "dirtyfrag")
}

/// Mirror the app's `Timer98260.fakeSupported`: the KDP-safe timer fake group
/// needs the shared kernel facts, the credential overlay and the timer block.
pub fn timer_fake_supported(document: &Node) -> bool {
    let Some(kernel) = object_member(document, "kernel") else {
        return false;
    };
    if member(kernel, "kdp") == Some(&Node::Bool(true)) {
        return false;
    }
    if unsigned(member(kernel, "image_base")).is_none() {
        return false;
    }
    let Some(symbols) = object_member(kernel, "symbols") else {
        return false;
    };
    for key in ["selinux_state", "panic_on_warn", "root_user", "init_user_ns", "init_groups"] {
        if unsigned(member(symbols, key)).is_none() {
            return false;
        }
    }
    let Some(structure) = object_member(kernel, "struct") else {
        return false;
    };
    let Some(cred) = object_member(structure, "cred") else {
        return false;
    };
    if number(member(cred, "security_sid")).is_none()
        || number(member(cred, "security")).is_none()
    {
        return false;
    }
    let Some(usage) = object_member(cred, "usage") else {
        return false;
    };
    if number(member(usage, "size")).is_none() {
        return false;
    }
    let Some(caps) = object_member(cred, "caps") else {
        return false;
    };
    if number(member(caps, "offset")).is_none() || number(member(caps, "count")).is_none() {
        return false;
    }
    let Some(refs) = object_member(cred, "refs") else {
        return false;
    };
    for name in ["user", "user_ns", "group_info"] {
        let Some(reference) = object_member(refs, name) else {
            return false;
        };
        if number(member(reference, "offset")).is_none() {
            return false;
        }
    }
    if let Some(ucounts) = object_member(refs, "ucounts") {
        if number(member(ucounts, "offset")).is_some()
            && unsigned(member(symbols, "init_ucounts")).is_none()
        {
            return false;
        }
    }
    let Some(timer) = object_member(document, "timer") else {
        return false;
    };
    let Some(sites) = object_member(timer, "sites") else {
        return false;
    };
    let Some(timer_site) = object_member(sites, "timer") else {
        return false;
    };
    let Some(task_site) = object_member(sites, "task_alloc") else {
        return false;
    };
    if unsigned(member(timer_site, "offset")).is_none()
        || unsigned(member(task_site, "low_bits")).is_none()
    {
        return false;
    }
    for key in ["object_size", "task_alloc_size"] {
        if number(member(timer, key)).is_none() {
            return false;
        }
    }
    let Some(timer_cred) = object_member(timer, "cred") else {
        return false;
    };
    if number(member(timer_cred, "request_size")).is_none()
        || number(member(timer_cred, "alloc_size")).is_none()
    {
        return false;
    }
    let Some(trace) = object_member(timer, "trace") else {
        return false;
    };
    let Some(gfp) = object_member(trace, "gfp") else {
        return false;
    };
    number(member(gfp, "offset")).is_some() && number(member(gfp, "size")).is_some()
}

fn push_platform_pair(entry: Option<&Node>, errors: &mut Vec<ValidationError>) {
    let phys = entry.and_then(|entry| member(entry, "phys"));
    let load = phys.and_then(|phys| member(phys, "load"));
    let offset = phys.and_then(|phys| member(phys, "offset"));
    if unsigned(load).is_none() {
        errors.push(ValidationError::new(
            "devices.<id>.phys.load",
            "missing: no compiled default on this platform",
        ));
    }
    if unsigned(offset).is_none() {
        errors.push(ValidationError::new(
            "devices.<id>.phys.offset",
            "missing: no compiled default on this platform",
        ));
    }
}

fn validate_platform_pair_devices(
    document: &Node,
    devices: &[String],
    soc_family: &str,
    errors: &mut Vec<ValidationError>,
) {
    if soc_family == "qcom" || !requires_w1(document) {
        return;
    }
    let entries = match member(document, "devices") {
        Some(Node::Obj(entries)) => entries,
        _ => {
            push_platform_pair(None, errors);
            return;
        }
    };
    let mut matched: Option<&Node> = None;
    for device in devices {
        let device = device.trim();
        if device.is_empty() {
            continue;
        }
        if let Some((_, entry)) = entries.iter().find(|(key, _)| key.eq_ignore_ascii_case(device)) {
            matched = Some(entry);
            break;
        }
    }
    if matched.is_none() {
        matched = entries.first().map(|(_, entry)| entry);
    }
    push_platform_pair(matched, errors);
}

fn validate_device_selection(
    document: &Node,
    devices: &[String],
    errors: &mut Vec<ValidationError>,
) {
    let entries = match member(document, "devices") {
        Some(Node::Obj(entries)) if !entries.is_empty() => entries,
        _ => return,
    };
    let candidates: Vec<&str> = devices
        .iter()
        .map(|device| device.trim())
        .filter(|device| !device.is_empty())
        .collect();
    if candidates.is_empty() {
        return;
    }
    if candidates.iter().any(|candidate| {
        entries
            .iter()
            .any(|(key, _)| key.eq_ignore_ascii_case(candidate))
    }) {
        return;
    }
    errors.push(ValidationError::new(
        "devices",
        format!("the profile's devices map does not name {}", candidates.join("/")),
    ));
}

pub struct VerifyReport {
    pub errors: Vec<ValidationError>,
    pub pipeline_order: Vec<String>,
    pub requires_w1: bool,
    pub timer_supported: bool,
}

/// The unified verification entry point (the `--verify-profile` command and
/// the app/ship callers): schema/core validation, the optional platform pair
/// rule and device-map selection, plus the derived pipeline facts.
pub fn verify_document(
    document: &Node,
    require_stride: bool,
    soc_family: Option<&str>,
    devices: &[String],
) -> VerifyReport {
    let mut errors = validate_core(document, require_stride);
    validate_device_selection(document, devices, &mut errors);
    if let Some(family) = soc_family {
        validate_platform_pair_devices(document, devices, family, &mut errors);
    }
    let order = pipeline_order(document);
    let requires_w1 = order
        .iter()
        .any(|name| name == "ghostlock" || name == "dirtyfrag");
    VerifyReport {
        errors,
        pipeline_order: order,
        requires_w1,
        timer_supported: timer_fake_supported(document),
    }
}

fn validate_core(document: &Node, require_stride: bool) -> Vec<ValidationError> {
    let mut errors = Vec::new();
    validate_top(document, &mut errors);
    if !errors.is_empty() {
        return errors;
    }
    validate_devices(document, &mut errors);
    let kernel = block(document, "kernel", "kernel", &mut errors);
    if let Some(kernel) = kernel {
        validate_kernel(kernel, &mut errors);
    }
    let kdp = kernel
        .and_then(|kernel| member(kernel, "kdp"))
        == Some(&Node::Bool(true));
    let ghostlock = block(document, "ghostlock", "ghostlock", &mut errors);
    if let Some(ghostlock) = ghostlock {
        let release = match member(document, "release") {
            Some(Node::Str(text)) => Some(text.as_str()),
            _ => None,
        };
        validate_ghostlock(ghostlock, kernel, release, &mut errors);
    }
    let timer = if kdp {
        None
    } else {
        block(document, "timer", "timer", &mut errors)
    };
    validate_timer_block(timer, &mut errors);
    if ghostlock.is_none() && timer.is_none() {
        errors.push(ValidationError::new(
            "ghostlock",
            "the profile selects no engine",
        ));
    }
    if kdp {
        let verdict = kernel
            .and_then(|kernel| member(kernel, "dirtyfrag"))
            .and_then(|verdict| match verdict {
                Node::Str(text) => Some(text.as_str()),
                _ => None,
            });
        if !matches!(verdict, Some("feasible") | Some("unknown")) && !umh_stage_complete(document) {
            errors.push(ValidationError::new(
                "kernel.dirtyfrag",
                "a KDP image requires the DirtyFrag ladder or a complete UMH stage",
            ));
        }
        /* The runtime-slide leak is mandatory for a KDP GhostLock profile:
         * without it W1's direct-map aliases are wrong on a misaligned boot
         * (docs/analysis/phys-slide-oracle-plan.md). */
        if umh_stage_complete(document) && !slide_leak_valid(document) {
            errors.push(ValidationError::new(
                "ghostlock.umh.slide_leak",
                "a KDP GhostLock profile requires a valid slide_leak block",
            ));
        }
    }
    if require_stride && requires_w1(document) {
        let heap = kernel.and_then(|kernel| member(kernel, "heap"));
        if let Some(heap) = heap {
            if number(member(heap, "stride")).is_none() {
                errors.push(ValidationError::new(
                    "kernel.heap.stride",
                    "missing: the chain needs W1, and the spray is sized by the measured stride",
                ));
            }
        }
    }
    errors
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::document::Node;

    fn parse_fixture(name: &str) -> Node {
        let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/transport")
            .join(name);
        let text = std::fs::read_to_string(path).unwrap();
        Node::from_json(&serde_json::from_str(&text).unwrap())
    }

    fn errors_for(
        document: &Node,
        require_stride: bool,
        soc_family: &str,
        device: Option<&str>,
    ) -> Vec<ValidationError> {
        let devices: Vec<String> = device.map(|name| vec![name.to_string()]).unwrap_or_default();
        verify_document(document, require_stride, Some(soc_family), &devices).errors
    }

    #[test]
    fn generated_golden_documents_pass_without_stride() {
        for (name, device) in [
            ("diting__5.10.236.document.json", Some("diting")),
            ("aristotle__6.12.38.document.json", Some("aristotle")),
            ("diting__5.10.101-sigreturn.document.json", Some("diting")),
            ("diting__nodevice-5.10.236.document.json", None),
        ] {
            let document = parse_fixture(name);
            let errors = errors_for(&document, false, "qcom", device);
            assert!(errors.is_empty(), "{name}: {errors:?}");
        }
    }

    #[test]
    fn a_w1_document_without_stride_is_refused() {
        let document = parse_fixture("diting__5.10.236.document.json");
        let errors = errors_for(&document, true, "qcom", Some("diting"));
        assert!(errors.iter().any(|error| error.path == "kernel.heap.stride"), "{errors:?}");
        let mut with_stride = document.clone();
        crate::document::set_stride(&mut with_stride, 960);
        let errors = errors_for(&with_stride, true, "qcom", Some("diting"));
        assert!(errors.is_empty(), "{errors:?}");
    }

    #[test]
    fn a_hollow_w1_document_is_refused() {
        let mut document = parse_fixture("diting__5.10.236.document.json");
        crate::document::set_stride(&mut document, 960);
        if let Node::Obj(entries) = &mut document {
            if let Some((_, Node::Obj(kernel))) = entries.iter_mut().find(|(key, _)| key == "kernel") {
                if let Some((_, Node::Obj(symbols))) =
                    kernel.iter_mut().find(|(key, _)| key == "symbols")
                {
                    if let Some((_, slot)) =
                        symbols.iter_mut().find(|(key, _)| key == "init_task")
                    {
                        *slot = Node::Null;
                    }
                }
            }
        }
        let errors = errors_for(&document, true, "qcom", Some("diting"));
        assert!(
            errors.iter().any(|error| error.path == "kernel.symbols.init_task"),
            "{errors:?}"
        );
    }

    #[test]
    fn non_qualcomm_requires_the_full_physical_pair() {
        let mut document = parse_fixture("diting__5.10.236.document.json");
        crate::document::set_stride(&mut document, 960);
        let errors = errors_for(&document, true, "mtk", Some("diting"));
        assert!(
            errors.iter().any(|error| error.path == "devices.<id>.phys.load")
                && errors.iter().any(|error| error.path == "devices.<id>.phys.offset"),
            "{errors:?}"
        );
        // A full pair on aristotle's document passes on mtk.
        let mut mtk = parse_fixture("aristotle__6.12.38.document.json");
        crate::document::set_stride(&mut mtk, 1024);
        let errors = errors_for(&mtk, true, "mtk", Some("aristotle"));
        assert!(errors.is_empty(), "{errors:?}");
    }

    /// A KDP document with a complete `umh` stage (diting fixture as the base)
    /// and an optional `slide_leak` block. `kernel.dirtyfrag` stays `unknown`,
    /// so the UMH stage is the only KDP engine.
    fn kdp_umh_document(kdp: bool, slide_leak: Option<Node>) -> Node {
        let mut document = parse_fixture("diting__5.10.236.document.json");
        crate::document::set_stride(&mut document, 960);
        let mut umh_entries = vec![
            ("text_base_delta".to_string(), Node::Int(0)),
            ("exec_work".to_string(), Node::Int(1)),
            ("work_func".to_string(), Node::Int(24)),
            (
                "subprocess_info".to_string(),
                Node::Obj(
                    ["complete", "path", "argv", "envp", "wait", "init", "cleanup"]
                        .iter()
                        .map(|key| (key.to_string(), Node::Int(8)))
                        .collect(),
                ),
            ),
            (
                "completion".to_string(),
                Node::Obj(vec![
                    ("done".to_string(), Node::Int(0)),
                    ("wait".to_string(), Node::Int(8)),
                    ("task_list".to_string(), Node::Int(16)),
                ]),
            ),
            (
                "carrier".to_string(),
                Node::Obj(
                    [
                        "misc_list", "uinput_misc", "simple_attr_write",
                        "simple_attr_read", "debugfs_u64_set", "debugfs_u64_get",
                        "default_llseek", "miscdevice_minor", "miscdevice_fops",
                        "miscdevice_list", "simple_attr_set", "simple_attr_data",
                        "simple_attr_fmt", "simple_attr_mutex", "fops_owner",
                        "fops_llseek", "fops_read", "fops_write",
                    ]
                    .iter()
                    .map(|key| (key.to_string(), Node::Int(8)))
                    .collect(),
                ),
            ),
            (
                "delivery".to_string(),
                Node::Obj(vec![
                    ("entry_data".to_string(), Node::Int(1)),
                    ("value".to_string(), Node::Int(2)),
                ]),
            ),
        ];
        if let Some(leak) = slide_leak {
            umh_entries.push(("slide_leak".to_string(), leak));
        }
        if let Node::Obj(entries) = &mut document {
            if let Some((_, Node::Obj(kernel))) =
                entries.iter_mut().find(|(key, _)| key == "kernel")
            {
                for (key, value) in kernel.iter_mut() {
                    if key == "kdp" {
                        *value = Node::Bool(kdp);
                    }
                    if key == "dirtyfrag" {
                        *value = Node::Str(if kdp { "unknown" } else { "feasible" }.into());
                    }
                }
            }
            if let Some((_, Node::Obj(ghostlock))) =
                entries.iter_mut().find(|(key, _)| key == "ghostlock")
            {
                ghostlock.push(("umh".to_string(), Node::Obj(umh_entries)));
            }
        }
        document
    }

    fn valid_slide_leak() -> Node {
        Node::Obj(vec![
            ("kind".to_string(), Node::Str("kmem_timer_create".into())),
            ("offset".to_string(), Node::Int(0x193464)),
        ])
    }

    #[test]
    fn kdp_ghostlock_requires_slide_leak() {
        let missing = kdp_umh_document(true, None);
        let errors = errors_for(&missing, true, "qcom", Some("diting"));
        assert!(
            errors.iter().any(|error| error.path == "ghostlock.umh.slide_leak"),
            "{errors:?}"
        );
        assert!(!pipeline_order(&missing).iter().any(|name| name == "ghostlock"));

        let valid = kdp_umh_document(true, Some(valid_slide_leak()));
        let errors = errors_for(&valid, true, "qcom", Some("diting"));
        assert!(errors.is_empty(), "{errors:?}");
        assert!(pipeline_order(&valid).iter().any(|name| name == "ghostlock"));
    }

    #[test]
    fn malformed_slide_leak_is_rejected() {
        for leak in [
            Node::Obj(vec![
                ("kind".to_string(), Node::Str("perf_sample".into())),
                ("offset".to_string(), Node::Int(0x193464)),
            ]),
            Node::Obj(vec![
                ("kind".to_string(), Node::Str("kmem_timer_create".into())),
                ("offset".to_string(), Node::Int(0)),
            ]),
            Node::Obj(vec![
                ("kind".to_string(), Node::Str("kmem_timer_create".into())),
                ("offset".to_string(), Node::Int(0x193465)),
            ]),
            Node::Obj(vec![
                ("kind".to_string(), Node::Str("kmem_timer_create".into())),
                ("offset".to_string(), Node::Int(0x193464)),
                ("extra".to_string(), Node::Int(1)),
            ]),
            Node::Obj(vec![("kind".to_string(), Node::Str("kmem_timer_create".into()))]),
            Node::Str("kmem_timer_create".into()),
        ] {
            let document = kdp_umh_document(true, Some(leak));
            let errors = errors_for(&document, true, "qcom", Some("diting"));
            assert!(
                errors.iter().any(|error| error.path == "ghostlock.umh.slide_leak"),
                "{errors:?}"
            );
            assert!(
                !pipeline_order(&document).iter().any(|name| name == "ghostlock"),
                "a malformed leak must not offer ghostlock"
            );
        }
    }

    #[test]
    fn non_kdp_umh_lab_document_still_passes_without_slide_leak() {
        let document = kdp_umh_document(false, None);
        let errors = errors_for(&document, true, "qcom", Some("diting"));
        assert!(errors.is_empty(), "{errors:?}");
        assert!(pipeline_order(&document).iter().any(|name| name == "ghostlock"));
    }

    #[test]
    fn pipeline_order_matches_the_app_rules() {
        let mut document = parse_fixture("diting__5.10.236.document.json");
        let module = Node::Obj(vec![(
            "module".to_string(),
            Node::Obj(vec![
                ("asset".to_string(), Node::Str("modules/5.10-line.ko".into())),
                ("sha256".to_string(), Node::Str("a".repeat(64))),
                (
                    "crcs".to_string(),
                    Node::Obj(vec![("module_layout".to_string(), Node::Int(0x4e974a74))]),
                ),
                ("vendor_files".to_string(), Node::Null),
            ]),
        )]);
        if let Node::Obj(entries) = &mut document {
            let ghostlock = entries
                .iter_mut()
                .find(|(key, _)| key == "ghostlock")
                .map(|(_, value)| value)
                .unwrap();
            *ghostlock = module;
        }
        assert_eq!(pipeline_order(&document), vec!["module".to_string()]);
        assert!(!requires_w1(&document));

        let timer_only = Node::Obj(vec![
            ("schema_version".to_string(), Node::Int(4)),
            ("release".to_string(), Node::Str("5.10.1".into())),
            ("devices".to_string(), Node::Null),
            (
                "kernel".to_string(),
                Node::Obj(vec![("kdp".to_string(), Node::Bool(false))]),
            ),
            ("ghostlock".to_string(), Node::Null),
            ("timer".to_string(), Node::Obj(vec![])),
        ]);
        assert_eq!(pipeline_order(&timer_only), vec!["timer".to_string()]);
        assert!(!requires_w1(&timer_only));
    }

    #[test]
    fn module_vendor_files_are_validated() {
        let mut document = parse_fixture("diting__5.10.236.document.json");
        let module = Node::Obj(vec![(
            "module".to_string(),
            Node::Obj(vec![
                ("asset".to_string(), Node::Str("modules/5.10-line.ko".into())),
                ("sha256".to_string(), Node::Str("a".repeat(64))),
                (
                    "crcs".to_string(),
                    Node::Obj(vec![("module_layout".to_string(), Node::Int(0x4e974a74))]),
                ),
                (
                    "vendor_files".to_string(),
                    Node::Array(vec![
                        Node::Str("/vendor/lib64/x.so".into()),
                        Node::Str("/vendor/lib64/x.so".into()),
                        Node::Str("relative.so".into()),
                    ]),
                ),
            ]),
        )]);
        if let Node::Obj(entries) = &mut document {
            let ghostlock = entries
                .iter_mut()
                .find(|(key, _)| key == "ghostlock")
                .map(|(_, value)| value)
                .unwrap();
            *ghostlock = module;
        }
        let errors = errors_for(&document, true, "qcom", Some("diting"));
        let vendor: Vec<_> = errors
            .iter()
            .filter(|error| error.path == "ghostlock.module.vendor_files")
            .collect();
        assert_eq!(vendor.len(), 2, "{errors:?}");
        assert!(vendor.iter().any(|error| error.message.contains("listed twice")));
        assert!(vendor.iter().any(|error| error.message.contains("/vendor/")));
    }

    #[test]
    fn verify_report_platform_rule_and_device_selection() {
        let mut document = parse_fixture("diting__5.10.236.document.json");
        crate::document::set_stride(&mut document, 960);
        let devices = vec!["diting".to_string()];
        let report = verify_document(&document, true, None, &devices);
        assert!(report.errors.is_empty(), "{:?}", report.errors);
        assert!(report.requires_w1);
        assert!(!report.pipeline_order.is_empty());
        let report = verify_document(&document, true, Some("mtk"), &devices);
        assert!(
            report
                .errors
                .iter()
                .any(|error| error.path == "devices.<id>.phys.load"),
            "{:?}",
            report.errors
        );
        let report = verify_document(&document, true, Some("qcom"), &["other".to_string()]);
        assert!(
            report
                .errors
                .iter()
                .any(|error| error.path == "devices"),
            "{:?}",
            report.errors
        );
    }

    #[test]
    fn timer_fake_support_matches_the_app_facts() {
        let mut document = parse_fixture("diting__5.10.236.document.json");
        crate::document::set_stride(&mut document, 960);
        if let Node::Obj(entries) = &mut document {
            if let Some((_, timer)) = entries.iter_mut().find(|(key, _)| key == "timer") {
                *timer = Node::Null;
            }
        }
        // No timer block: the fake group is unavailable.
        assert!(!timer_fake_supported(&document));
        if let Node::Obj(entries) = &mut document {
            let timer = entries
                .iter_mut()
                .find(|(key, _)| key == "timer")
                .map(|(_, value)| value)
                .unwrap();
            *timer = Node::Obj(vec![
                ("trigger".to_string(), Node::Str("killable".into())),
                ("match_bits".to_string(), Node::Int(21)),
                (
                    "sites".to_string(),
                    Node::Obj(vec![
                        (
                            "timer".to_string(),
                            Node::Obj(vec![("offset".to_string(), Node::Str("0x191af8".into()))]),
                        ),
                        (
                            "task_alloc".to_string(),
                            Node::Obj(vec![("low_bits".to_string(), Node::Str("0xab680".into()))]),
                        ),
                    ]),
                ),
                ("object_size".to_string(), Node::Int(264)),
                ("task_alloc_size".to_string(), Node::Int(4800)),
                ("node_offset".to_string(), Node::Int(120)),
                (
                    "cred".to_string(),
                    Node::Obj(vec![
                        ("request_size".to_string(), Node::Int(176)),
                        ("alloc_size".to_string(), Node::Int(192)),
                    ]),
                ),
                (
                    "trace".to_string(),
                    Node::Obj(vec![(
                        "gfp".to_string(),
                        Node::Obj(vec![
                            ("offset".to_string(), Node::Int(24)),
                            ("size".to_string(), Node::Int(8)),
                        ]),
                    )]),
                ),
            ]);
        }
        // The fixture's kernel facts are complete enough for the fake group.
        assert!(timer_fake_supported(&document));
    }
}
