/* Host test for the shared JSON tree and the ghostlock document mapper. The
 * document below is the v4 shape the app renders; the refusals are the ones
 * the parser and the mapper must produce before any attack code runs. */
#include "profile/json_profile.h"

#include "profile/pipeline_check.h"

#include <cstdint>
#include <cstdio>
#include <cstring>

#include <string>

namespace {
    const char *kDocument = R"JSON({
  "schema_version": 4,
  "release": "6.1.138-android14-11-g44bda9e8f6e9-ab13792638",
  "mode": "ghostlock",
  "safe_mode": true,
  "devices": {
    "duchamp": { "phys": { "load": "0x40000000", "offset": "0x40000000" } }
  },
  "kernel": {
    "image_base": "0xffffffc008000000",
    "symbols": {
      "init_task": "0x1ff0000",
      "init_cred": "0x2002000",
      "root_task_group": "0x21d5000",
      "empty_zero_page": "0x21cf000",
      "selinux_state": "0x222a000",
      "selinux_blob_sizes": "0x15b5000",
      "security_hook_heads": "0x15b3000",
      "nf_logger": "0x1fe2000",
      "loggers_0_1": "0x1fe1000",
      "boot_id": "0x22cc000",
      "panic_on_warn": "0x1fd0000",
      "root_user": "0x2001000",
      "init_user_ns": "0x2000000",
      "init_ucounts": "0x2003000",
      "init_groups": "0x2002000",
      "sig_enforce": "0x245dc60"
    },
    "struct": {
      "task": {
        "prio": 132, "normal_prio": 140, "sched_task_group": 840,
        "pi_lock": 2340, "pi_waiters": 2360, "pi_top_task": 2376,
        "pi_blocked_on": 2384, "pid": 1584, "tgid": 1588,
        "atomic_flags": 1520, "real_cred": 2096, "cred": 2104,
        "comm": 2120, "tasks": 1360, "seccomp": 2304
      },
      "cred": {
        "copy_size": 128,
        "usage": { "offset": null, "size": 4, "value": 1 },
        "uid": 4, "security": 120, "security_sid": 4,
        "caps": { "offset": 40, "count": 5, "mask": "0xffffffffffffffff" },
        "refs": {
          "user": { "offset": 128, "image": "0xffffffc0a0000000" },
          "user_ns": { "offset": 136, "image": null },
          "ucounts": { "offset": 144, "image": null },
          "group_info": { "offset": 152, "image": "0xffffffc0a0000100" }
        }
      },
      "waiter": { "shape": "compact", "pi_tree": 24, "task": 48, "lock": 56, "wake_state": 64 },
      "rt_mutex": { "size": 32 },
      "selinux_state": { "enforcing": 0, "initialized": 2 }
    },
    "heap": { "stride": 1024, "collisions": 4 },
    "dirtyfrag": "infeasible",
    "kdp": false
  },
  "ghostlock": {
    "syscall": "select_stack",
    "carrier": null,
    "anchor": { "image": "0x22260e8", "bytes": 4096, "stride": 32, "scratch": "0x2226100" },
    "syscalls": {
      "select_stack": {
        "native": { "waiter_shift": 1 },
        "compat": { "waiter_home": 488, "dst_depth": 496, "futex_abi": "time64" }
      },
      "sigreturn": {
        "native": { "waiter_off": { "plain": 152, "sve": 168 } },
        "compat": null
      },
      "multicast_waiter": {
        "native": { "waiter_off": 96, "buffer_size": 264 },
        "compat": { "waiter_off": 72, "buffer_size": 260, "futex_abi": "time64" }
      },
      "tcp_zerocopy": { "native": {}, "compat": null }
    },
    "module": null,
    "execution": {
      "recommended_cpus": { "main": 4, "consumer": 5 },
      "heap": {
        "prepare_max_attempts": 4, "prepare_timeout_ms": 240000,
        "kernelsnitch_timeout_ms": 60000
      },
      "race": {
        "route_wait_ms": 1000, "route_done_timeout_ms": 300000,
        "setup_settle_us": 50000, "state_poll_interval_us": 1000
      },
      "stages": {
        "w1_attempts": 15, "w1_settle_us": 100000,
        "w1_scratch_repair_attempts": 3, "w2_attempts": 15,
        "w2_settle_us": 100000, "w3_chain_rounds": 3, "w3_attempts": 6,
        "w3_settle_us": 50000
      },
      "handoff": {
        "pre_dispatch_settle_ms": 2000, "module_poll_attempts": 30,
        "module_poll_interval_ms": 100, "enforce_poll_attempts": 200,
        "enforce_poll_interval_ms": 100
      },
      "consumer": { "max_calls": 128, "burst_calls": 8 },
      "routes": {
        "select_stack": { "enter_delay_us": 5000, "timeout_us": 30000 },
        "tcp_zerocopy": {
          "attempts": 3, "arm_sequence": 1, "post_receive_hold_iterations": 100
        }
      }
    }
  },
  "timer": null
}
)JSON";

    bool replace_all(std::string *text, const std::string &from,
                     const std::string &to) {
        const size_t at = text->find(from);

        if (at == std::string::npos) return false;
        text->replace(at, from.size(), to);
        return true;
    }

    int parse(const std::string &document, ghostlock::profile::kernel_offsets *out,
              char *release, size_t release_cap,
              ghostlock::json_profile::component_ids *ids = nullptr) {
        char err[256] = {};
        const int rc = ghostlock::json_profile::parse(
            document, out, release, release_cap, ids, err, sizeof(err));

        if (rc != 0) std::fprintf(stderr, "parse refused: %s\n", err);
        return rc;
    }

    bool expect_refusal(const std::string &document, const char *label) {
        ghostlock::profile::kernel_offsets out = {};
        char release[128] = {};
        char err[256] = {};
        const int rc = ghostlock::json_profile::parse(
            document, &out, release, sizeof(release), nullptr, err, sizeof(err));

        if (rc == 0 || err[0] == 0) {
            std::fprintf(stderr, "refusal '%s' was not refused with a message\n",
                         label);
            return false;
        }
        return true;
    }
} // namespace

int32_t main(void) {
    using namespace ghostlock;
    profile::kernel_offsets decoded = {};
    char release[128] = {};
    json_profile::component_ids ids = {};
    std::string document(kDocument);

    if (parse(document, &decoded, release, sizeof(release), &ids) != 0) {
        std::fprintf(stderr, "the base document did not decode\n");
        return 1;
    }
    if (std::strcmp(release, "6.1.138-android14-11-g44bda9e8f6e9-ab13792638") != 0 ||
        decoded.uname_r != release) {
        std::fprintf(stderr, "release did not carry over\n");
        return 1;
    }
    if (decoded.route != profile::kRouteSelectStack ||
        decoded.meta.kernel_major != 6 ||
        decoded.meta.safe_mode != 1 ||
        decoded.meta.pipeline != profile::kPipelineGhostlock ||
        ids.middleware != profile::kRouteSelectStack) {
        std::fprintf(stderr, "route/mode/major decode wrong\n");
        return 1;
    }
    if (decoded.task.seccomp != 2304 || decoded.task.cred != 2104 ||
        decoded.credential.copy_size != 128 ||
        decoded.credential.caps_offset != 40 ||
        decoded.credential.caps_count != 5 ||
        decoded.credential.caps_value != 0xffffffffffffffffULL ||
        decoded.credential.uid_offset != 4 ||
        decoded.credential.security_offset != 120 ||
        decoded.credential.usage_size != 4 ||
        decoded.credential.usage_value != 1 ||
        /* The image-bearing references are compacted into slots 0..n-1;
         * the named-but-unwritten ones keep no slot. */
        decoded.credential.ref0_offset != 128 ||
        decoded.credential.ref0_image != 0xffffffc0a0000000ULL ||
        decoded.credential.ref1_offset != 152 ||
        decoded.credential.ref1_image != 0xffffffc0a0000100ULL ||
        decoded.credential.ref2_offset != 0 ||
        decoded.credential.ref3_offset != 0 ||
        decoded.credential.ref_count != 2) {
        std::fprintf(stderr, "cred/task decode wrong\n");
        return 1;
    }
    if (!decoded.misc.compact_waiter || *decoded.misc.compact_waiter != 1 ||
        !decoded.waiter.compact || decoded.waiter.lock != 56) {
        std::fprintf(stderr, "waiter decode wrong\n");
        return 1;
    }
    {
        /* The route entry's consumption-site gate reads these. */
        const profile::TargetProfile stated{decoded};
        if (!stated.waiter_layout_stated() ||
            !stated.release_has_wake_state() ||
            !stated.waiter_wake_state_stated()) {
            std::fprintf(stderr, "waiter facts not stated\n");
            return 1;
        }
        /* A document without the waiter block is loadable (the parser keeps
         * the block optional) but must not arm a route. */
        std::string hollow(kDocument);
        if (!replace_all(&hollow,
                         "\"waiter\": { \"shape\": \"compact\", "
                         "\"pi_tree\": 24, \"task\": 48, \"lock\": 56, "
                         "\"wake_state\": 64 }",
                         "\"waiter\": null")) {
            std::fprintf(stderr, "the waiter removal did not apply\n");
            return 1;
        }
        profile::kernel_offsets without = {};
        char release[128] = {};
        if (parse(hollow, &without, release, sizeof(release)) != 0) {
            std::fprintf(stderr, "the waiter-less document did not decode\n");
            return 1;
        }
        const profile::TargetProfile unstated{without};
        if (unstated.waiter_layout_stated()) {
            std::fprintf(stderr, "a waiter-less document states a layout\n");
            return 1;
        }
    }
    if (decoded.offsets.init_task != 0x1ff0000 ||
        decoded.offsets.selinux_enforcing != 0x222a000 ||
        decoded.offsets.slide_nfulnl_logger != 0x1fe2000 ||
        decoded.offsets.slide_loggers_0_1 != 0x1fe1000 ||
        decoded.offsets.slide_boot_id != 0x22cc000 ||
        decoded.offsets.sig_enforce != 0x245dc60) {
        std::fprintf(stderr, "symbol decode wrong\n");
        return 1;
    }
    {
        /* Optional key: absent/null is valid and decodes as 0; a non-address
         * value is refused. */
        std::string absent(kDocument);
        if (!replace_all(&absent, ",\n      \"sig_enforce\": \"0x245dc60\"", "")) {
            std::fprintf(stderr, "the sig_enforce removal did not apply\n");
            return 1;
        }
        profile::kernel_offsets without = {};
        char rel[128] = {};
        if (parse(absent, &without, rel, sizeof(rel)) != 0 ||
            without.offsets.sig_enforce != 0) {
            std::fprintf(stderr, "the absent sig_enforce document did not decode\n");
            return 1;
        }
        std::string bad(kDocument);
        if (!replace_all(&bad, "\"sig_enforce\": \"0x245dc60\"",
                         "\"sig_enforce\": \"not-an-address\"")) {
            std::fprintf(stderr, "the sig_enforce mutation did not apply\n");
            return 1;
        }
        if (!expect_refusal(bad, "malformed sig_enforce")) return 1;
    }
    if (!decoded.misc.mm_struct_sz || *decoded.misc.mm_struct_sz != 1024 ||
        !decoded.misc.kernelsnitch_collisions ||
        *decoded.misc.kernelsnitch_collisions != 4 ||
        !decoded.misc.rt_mutex_size || *decoded.misc.rt_mutex_size != 32 ||
        !decoded.selinux.enforcing || *decoded.selinux.enforcing != 0 ||
        !decoded.selinux.initialized || *decoded.selinux.initialized != 2) {
        std::fprintf(stderr, "heap/rt_mutex/selinux decode wrong\n");
        return 1;
    }
    if (!decoded.misc.kernel_phys_load ||
        *decoded.misc.kernel_phys_load != 0x40000000ULL ||
        !decoded.misc.kernel_phys_offset ||
        *decoded.misc.kernel_phys_offset != 0x40000000ULL) {
        std::fprintf(stderr, "device phys decode wrong\n");
        return 1;
    }
    if (!decoded.geometry.select_lock_anchor_image ||
        *decoded.geometry.select_lock_anchor_image != 0x22260e8ULL ||
        !decoded.geometry.select_lock_anchor_bytes ||
        *decoded.geometry.select_lock_anchor_bytes != 4096 ||
        !decoded.w1_scratch.image ||
        *decoded.w1_scratch.image != 0x2226100ULL) {
        std::fprintf(stderr, "anchor/scratch decode wrong\n");
        return 1;
    }
    if (!decoded.geometry.pselect_waiter_shift ||
        *decoded.geometry.pselect_waiter_shift != 1 ||
        !decoded.execution.select_enter_delay_us ||
        decoded.execution.select_enter_delay_us != 5000 ||
        decoded.execution.select_timeout_us != 30000 ||
        decoded.execution.recommended_main_cpu != 4 ||
        decoded.execution.recommended_consumer_cpu != 5 ||
        decoded.execution.w2_attempts != 15 ||
        decoded.execution.handoff_enforce_poll_interval_ms != 100 ||
        decoded.execution.select_consumer_max_calls != 128) {
        std::fprintf(stderr, "geometry/execution decode wrong\n");
        return 1;
    }

    /* The ladder's other chain. */
    {
        std::string dirty(kDocument);
        if (!replace_all(&dirty, "\"mode\": \"ghostlock\"",
                         "\"mode\": \"dirtyfrag\"")) {
            return 1;
        }
        profile::kernel_offsets other = {};
        char other_release[128] = {};
        if (parse(dirty, &other, other_release, sizeof(other_release)) != 0 ||
            other.meta.pipeline != profile::kPipelineDirtyfrag) {
            std::fprintf(stderr, "mode dirtyfrag did not map\n");
            return 1;
        }
    }

    /* The multicast compat carrier: its own geometry, and the waiter's
     * task/lock offsets deduplicated into the route. */
    {
        std::string multicast(kDocument);
        if (!replace_all(&multicast, "\"syscall\": \"select_stack\"",
                         "\"syscall\": \"multicast_waiter\"") ||
            !replace_all(&multicast, "\"carrier\": null",
                         "\"carrier\": \"compat\"")) {
            return 1;
        }
        profile::kernel_offsets other = {};
        char other_release[128] = {};
        if (parse(multicast, &other, other_release, sizeof(other_release)) != 0) {
            std::fprintf(stderr, "multicast compat did not decode\n");
            return 1;
        }
        if (other.route != profile::kRouteMulticastWaiter ||
            !other.geometry.mcast_compat_carrier ||
            *other.geometry.mcast_compat_carrier != 1 ||
            !other.geometry.mcast_compat_waiter_off ||
            *other.geometry.mcast_compat_waiter_off != 72 ||
            !other.geometry.mcast_compat_buffer_size ||
            *other.geometry.mcast_compat_buffer_size != 260 ||
            !other.geometry.mcast_compat_futex_abi ||
            *other.geometry.mcast_compat_futex_abi != 1 ||
            !other.geometry.mcast_task_offset ||
            *other.geometry.mcast_task_offset != 48 ||
            !other.geometry.mcast_lock_offset ||
            *other.geometry.mcast_lock_offset != 56 ||
            other.geometry.mcast_compat_waiter_off ==
                other.geometry.mcast_waiter_off) {
            std::fprintf(stderr, "multicast compat decode wrong\n");
            return 1;
        }
    }

    /* Sigreturn. */
    {
        std::string sig(kDocument);
        if (!replace_all(&sig, "\"syscall\": \"select_stack\"",
                         "\"syscall\": \"sigreturn\"")) {
            return 1;
        }
        profile::kernel_offsets other = {};
        char other_release[128] = {};
        if (parse(sig, &other, other_release, sizeof(other_release)) != 0 ||
            other.route != profile::kRouteSigreturn ||
            !other.geometry.sig_waiter_off_plain ||
            *other.geometry.sig_waiter_off_plain != 152 ||
            !other.geometry.sig_waiter_off_sve ||
            *other.geometry.sig_waiter_off_sve != 168) {
            std::fprintf(stderr, "sigreturn decode wrong\n");
            return 1;
        }
    }

    /* TCP's empty native carrier is a presence marker, not an error. */
    {
        std::string tcp(kDocument);
        if (!replace_all(&tcp, "\"syscall\": \"select_stack\"",
                         "\"syscall\": \"tcp_zerocopy\"")) {
            return 1;
        }
        profile::kernel_offsets other = {};
        char other_release[128] = {};
        if (parse(tcp, &other, other_release, sizeof(other_release)) != 0 ||
            other.route != profile::kRouteTcpZerocopy ||
            other.execution.tcp_attempts != 3 ||
            other.execution.tcp_post_receive_hold_iterations != 100) {
            std::fprintf(stderr, "tcp decode wrong\n");
            return 1;
        }
    }

    /* The KDP-safe stage block. A complete block arms the stage (has_umh);
     * a signed text_base_delta survives, and an unknown key inside the block
     * is refused before any attack code runs. */
    {
        const char *kUmh = R"UMH(  "umh": {
    "text_base_delta": -2013265920,
    "exec_work": 25419320,
    "work_func": 24,
    "subprocess_info": {
      "work": 0, "complete": 48, "path": 56, "argv": 64, "envp": 72,
      "wait": 80, "init": 88, "cleanup": 96, "data": 104
    },
    "completion": { "done": 0, "wait": 8, "task_list": 16 },
    "slide": { "getpid": 4096, "el0_svc_common": 8192 },
    "host": {
      "key_gc": {
        "symbol": 123456,
        "restorable": true,
        "original": { "func": 0, "path": 65536 }
      }
    },
    "carrier": {
      "misc_list": 111, "uinput_misc": 222,
      "simple_attr_write": 33, "simple_attr_read": 44,
      "debugfs_u64_set": 55, "debugfs_u64_get": 66,
      "default_llseek": 77,
      "miscdevice_minor": 0, "miscdevice_fops": 16, "miscdevice_list": 24,
      "simple_attr_set": 8, "simple_attr_data": 64, "simple_attr_fmt": 72,
      "simple_attr_mutex": 80,
      "fops_owner": 0, "fops_llseek": 8, "fops_read": 16, "fops_write": 24
    },
    "delivery": { "entry_data": 33552688, "value": 17094536 }
  }
)UMH";

        std::string with_umh(kDocument);
        /* The block is GhostLock-stage state: insert it inside the ghostlock
         * object, not at the document's top level (2026-12-13). */
        if (!replace_all(&with_umh, "\"module\": null,",
                         std::string("\"module\": null,\n") + kUmh + ",")) {
            std::fprintf(stderr, "the umh insertion did not apply\n");
            return 1;
        }
        profile::kernel_offsets other = {};
        char other_release[128] = {};
        if (parse(with_umh, &other, other_release, sizeof(other_release)) != 0) {
            std::fprintf(stderr, "the umh document did not decode\n");
            return 1;
        }
        const profile::TargetProfile stage{other};
        const profile::UmhFacts &f = stage.umh();

        if (!stage.has_umh() || !stage.has_carrier()) {
            std::fprintf(stderr, "a complete umh block did not arm the stage\n");
            return 1;
        }
        if (!f.text_base_delta || *f.text_base_delta !=
                INT64_C(-2013265920) ||
            !f.exec_work || *f.exec_work != 25419320 ||
            !f.work_func || *f.work_func != 24 ||
            !f.sub_complete || *f.sub_complete != 48 ||
            !f.sub_data || *f.sub_data != 104 ||
            !f.comp_task_list || *f.comp_task_list != 16 ||
            !f.slide.getpid || *f.slide.getpid != 4096 ||
            !f.key_gc.symbol || *f.key_gc.symbol != 123456 ||
            !f.key_gc.restorable || *f.key_gc.restorable != 1 ||
            !f.key_gc.func || *f.key_gc.func != 0 ||
            !f.key_gc.path || *f.key_gc.path != 65536 ||
            !f.carrier.misc_list || *f.carrier.misc_list != 111 ||
            !f.carrier.fops_write || *f.carrier.fops_write != 24 ||
            !f.delivery.entry_data || *f.delivery.entry_data != 33552688 ||
            !f.delivery.value || *f.delivery.value != 17094536) {
            std::fprintf(stderr, "umh decode wrong\n");
            return 1;
        }

        /* The probe is mandatory inside a umh block: a document that states
         * the stage but not its delivery channel must not arm it. */
        std::string hollow(with_umh);
        if (!replace_all(&hollow,
                         ",\n    \"delivery\": { \"entry_data\": 33552688, "
                         "\"value\": 17094536 }",
                         "")) {
            std::fprintf(stderr, "the delivery removal did not apply\n");
            return 1;
        }
        profile::kernel_offsets hollow_offsets = {};
        char hollow_release[128] = {};
        if (parse(hollow, &hollow_offsets, hollow_release,
                  sizeof(hollow_release)) != 0) {
            std::fprintf(stderr, "the hollow umh document did not decode\n");
            return 1;
        }
        const profile::TargetProfile hollow_stage{hollow_offsets};
        if (hollow_stage.has_umh() || hollow_stage.has_carrier()) {
            std::fprintf(stderr,
                         "a umh block without delivery armed the stage\n");
            return 1;
        }

        if (stage.has_slide_leak() || f.slide_leak.has_value()) {
            std::fprintf(stderr, "a umh block without slide_leak armed the leak\n");
            return 1;
        }

        /* The KDP runtime-slide leak recipe: both members are required, the
         * kind must be known and the offset a nonzero 4-byte-aligned image
         * offset. */
        const char *kDelivery =
                "\"delivery\": { \"entry_data\": 33552688, "
                "\"value\": 17094536 }";
        std::string with_leak(with_umh);
        if (!replace_all(&with_leak, kDelivery,
                         std::string(kDelivery) +
                                 ",\n    \"slide_leak\": { "
                                 "\"kind\": \"kmem_timer_create\", "
                                 "\"offset\": 1651812 }")) {
            std::fprintf(stderr, "the slide_leak insertion did not apply\n");
            return 1;
        }
        profile::kernel_offsets leak_offsets = {};
        char leak_release[128] = {};
        if (parse(with_leak, &leak_offsets, leak_release,
                  sizeof(leak_release)) != 0) {
            std::fprintf(stderr, "the slide_leak document did not decode\n");
            return 1;
        }
        const profile::TargetProfile leak_stage{leak_offsets};
        const profile::UmhFacts &lf = leak_stage.umh();
        if (!leak_stage.has_umh() || !leak_stage.has_slide_leak() ||
            !lf.slide_leak ||
            lf.slide_leak->kind != profile::UmhLeakKind::KmemTimerCreate ||
            lf.slide_leak->offset != 1651812) {
            std::fprintf(stderr, "slide_leak decode wrong\n");
            return 1;
        }
        {
            std::string bad(with_leak);
            if (!replace_all(&bad, "\"kmem_timer_create\"", "\"perf_sample\"") ||
                !expect_refusal(bad, "unknown slide_leak kind")) {
                return 1;
            }
            bad = with_leak;
            if (!replace_all(&bad, "\"offset\": 1651812", "\"offset\": 0") ||
                !expect_refusal(bad, "zero slide_leak offset")) {
                return 1;
            }
            bad = with_leak;
            if (!replace_all(&bad, "\"offset\": 1651812",
                             "\"offset\": 1651813") ||
                !expect_refusal(bad, "unaligned slide_leak offset")) {
                return 1;
            }
            bad = with_leak;
            if (!replace_all(&bad,
                             ", \"offset\": 1651812", "") ||
                !expect_refusal(bad, "missing slide_leak offset")) {
                return 1;
            }
        }

        std::string bad_umh(with_umh);
        if (!replace_all(&bad_umh, "\"work_func\": 24",
                         "\"work_func\": 24, \"surprise\": 1") ||
            !expect_refusal(bad_umh, "unknown umh key")) {
            return 1;
        }

        /* The per-device carrier pair is an optional, unchecked override: a
         * two-path array decodes, and any other shape is ignored without
         * refusing the document. */
        std::string with_nodes(with_umh);
        if (!replace_all(&with_nodes,
                         "\"duchamp\": { \"phys\"",
                         "\"duchamp\": { \"umh_carrier_nodes\": "
                         "[\"/dev/metis\", \"/dev/migt\"], \"phys\"")) {
            std::fprintf(stderr, "the carrier-node insertion did not apply\n");
            return 1;
        }
        profile::kernel_offsets node_offsets = {};
        char node_release[128] = {};
        if (parse(with_nodes, &node_offsets, node_release,
                  sizeof(node_release)) != 0) {
            std::fprintf(stderr, "the carrier-node document did not decode\n");
            return 1;
        }
        const profile::TargetProfile node_stage{node_offsets};
        if (node_stage.umh_carrier_nodes().size() != 2 ||
            node_stage.umh_carrier_nodes()[0] != "/dev/metis" ||
            node_stage.umh_carrier_nodes()[1] != "/dev/migt") {
            std::fprintf(stderr, "the carrier-node pair decoded wrong\n");
            return 1;
        }
        std::string one_node(with_nodes);
        if (!replace_all(&one_node, "[\"/dev/metis\", \"/dev/migt\"]",
                         "[\"/dev/metis\"]")) {
            return 1;
        }
        profile::kernel_offsets one_offsets = {};
        char one_release[128] = {};
        if (parse(one_node, &one_offsets, one_release,
                  sizeof(one_release)) != 0) {
            std::fprintf(stderr, "an optional malformed carrier pair was refused\n");
            return 1;
        }
        if (profile::TargetProfile{one_offsets}.umh_carrier_nodes().size() != 0) {
            std::fprintf(stderr, "a malformed carrier pair was not ignored\n");
            return 1;
        }
    }

    /* Refusals: the old wire bytes, malformed text, a duplicate key, an
     * unknown key, the wrong schema, a null syscall, a compat sigreturn, a
     * release with no major, an unknown mode, and two device entries. */
    {
        std::string old_wire("\x21\x07\x00\x0d\x02\x00", 6);
        std::string truncated(kDocument, 200);
        std::string duplicate(kDocument);
        std::string unknown(kDocument);
        std::string schema(kDocument);
        std::string no_syscall(kDocument);
        std::string sig_compat(kDocument);
        std::string bad_release(kDocument);
        std::string bad_mode(kDocument);
        std::string two_devices(kDocument);

        if (!replace_all(&duplicate, "\"release\": \"",
                         "\"release\": \"dup\", \"release\": \"") ||
            !replace_all(&unknown, "\"heap\": {", "\"bogus\": 1, \"heap\": {") ||
            !replace_all(&schema, "\"schema_version\": 4",
                         "\"schema_version\": 2") ||
            !replace_all(&no_syscall, "\"syscall\": \"select_stack\"",
                         "\"syscall\": null") ||
            !replace_all(&sig_compat, "\"syscall\": \"select_stack\"",
                         "\"syscall\": \"sigreturn\"") ||
            !replace_all(&sig_compat, "\"carrier\": null",
                         "\"carrier\": \"compat\"") ||
            !replace_all(&bad_release,
                         "\"release\": \"6.1.138-android14-11-g44bda9e8f6e9-ab13792638\"",
                         "\"release\": \"android14\"") ||
            !replace_all(&bad_mode, "\"mode\": \"ghostlock\"",
                         "\"mode\": \"surprise\"") ||
            !replace_all(&two_devices, "\"duchamp\": { \"phys\"",
                         "\"other\": { \"phys\": { \"load\": null, \"offset\": null } }, \"duchamp\": { \"phys\"")) {
            std::fprintf(stderr, "a mutation did not apply\n");
            return 1;
        }

        if (!expect_refusal(old_wire, "old wire") ||
            !expect_refusal(truncated, "truncated") ||
            !expect_refusal(duplicate, "duplicate key") ||
            !expect_refusal(unknown, "unknown key") ||
            !expect_refusal(schema, "schema 2") ||
            !expect_refusal(no_syscall, "null syscall") ||
            !expect_refusal(sig_compat, "sigreturn compat") ||
            !expect_refusal(bad_release, "release without major") ||
            !expect_refusal(bad_mode, "unknown mode") ||
            !expect_refusal(two_devices, "two devices")) {
            return 1;
        }
    }

    std::puts("json profile test passed");
    return 0;
}
