#ifndef GHOSTLOCK_PROFILE_H
#define GHOSTLOCK_PROFILE_H

#include <cstddef>
#include <cstdint>

#include <array>
#include <cstring>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace ghostlock::profile {
    /* PROFILE-SUGGEST-01: only kernel geometry (kernel_major, symbol and struct
     * offsets, waiter layout, credential template) is truly required. Kotlin merges
     * the shipped execution defaults and user overrides before the profile reaches
     * native; see docs/kernel_profiles/defaults*.md. */
    struct execution_settings {
        uint32_t recommended_main_cpu, recommended_consumer_cpu;
        uint32_t heap_prepare_max_attempts, heap_prepare_timeout_ms;
        uint32_t heap_kernelsnitch_timeout_ms;
        uint32_t race_route_wait_ms, race_route_done_timeout_ms;
        uint32_t race_setup_settle_us;
        uint32_t race_state_poll_interval_us;
        uint32_t w1_attempts, w1_settle_us, w1_scratch_repair_attempts;
        uint32_t w2_attempts, w2_settle_us;
        uint32_t w3_chain_rounds, w3_attempts, w3_settle_us;
        uint32_t tcp_attempts, tcp_arm_sequence;
        uint32_t tcp_post_receive_hold_iterations;
        uint32_t select_enter_delay_us, select_timeout_us;
        uint32_t select_consumer_max_calls, select_consumer_burst_calls;
        uint32_t handoff_pre_dispatch_settle_ms, handoff_module_poll_attempts;
        uint32_t handoff_module_poll_interval_ms, handoff_enforce_poll_attempts;
        uint32_t handoff_enforce_poll_interval_ms;
    };


    /* Explicit route selection written by the profile ("route": "<name>").
     * Geometry inference below exists only for profiles predating the field. */
    enum class RouteKind : uint8_t {
        Auto = 0,
        TcpZerocopy = 1,
        SelectStack = 2,
        MulticastWaiter = 3,
        /* A stamp delivered by rt_sigreturn's fpsimd copy instead of the pselect
         * fd_set buffer; the only route that reaches the pre-5.10.136 waiter
         * depth. See the fork's docs/analysis/sigreturn-stamp-route-plan.md. */
        Sigreturn = 4,
    };

    /* Wire values for the route catalog and the JSON profile reader. */
    inline constexpr uint8_t kRouteAuto = std::to_underlying(RouteKind::Auto);
    inline constexpr uint8_t kRouteTcpZerocopy =
            std::to_underlying(RouteKind::TcpZerocopy);
    inline constexpr uint8_t kRouteSelectStack =
            std::to_underlying(RouteKind::SelectStack);
    inline constexpr uint8_t kRouteMulticastWaiter =
            std::to_underlying(RouteKind::MulticastWaiter);
    inline constexpr uint8_t kRouteSigreturn =
            std::to_underlying(RouteKind::Sigreturn);

    /* Single native route catalog: token <-> wire value. Adding a route means
     * one entry here plus its RoutePolicy / procedure. */
    struct RouteCatalogEntry {
        std::string_view token;
        uint8_t wire;
    };

    inline constexpr RouteCatalogEntry kRouteCatalog[] = {
        {"tcp_zerocopy", kRouteTcpZerocopy},
        {"select_stack", kRouteSelectStack},
        {"multicast_waiter", kRouteMulticastWaiter},
        {"sigreturn", kRouteSigreturn},
    };

    [[nodiscard]] inline uint8_t route_kind_from_string(std::string_view name) {
        for (const RouteCatalogEntry &entry : kRouteCatalog) {
            if (name == entry.token) return entry.wire;
        }
        return kRouteAuto;
    }

    /* The decoded document's model objects, one per transport section.
     * Signedness/width mirror Kotlin (uint8_t->UByte, uint32_t->UInt,
     * uint64_t->ULong, int32_t->Int). Fields with a runtime fallback are
     * std::optional: `null` means "not provided", distinct from a provided 0
     * (kernel_phys_load = 0 is meaningful). */
    struct ProfileMeta {
        uint8_t kernel_major = 0;
        /* Reserved: the document carries no route fallback (the app resolves
         * the ladder before W1), so this is always 0. */
        uint8_t fallback_route = 0;
        uint8_t safe_mode = 0;
        /* The app's resolved pipeline (1 = GhostLock, 2 = DirtyFrag). Absent on
         * the parse/preview documents, which skip the cross-check. */
        std::optional<uint32_t> pipeline;
    };

    struct TaskStructOffsets {
        uint32_t prio = 0, normal_prio = 0, sched_task_group = 0;
        uint32_t pi_lock = 0, pi_waiters = 0, pi_top_task = 0, pi_blocked_on = 0;
        uint32_t pid = 0, tgid = 0, atomic_flags = 0;
        uint32_t real_cred = 0, cred = 0, comm = 0, tasks = 0, seccomp = 0;
    };

    struct CredTemplate {
        uint32_t copy_size = 0, usage_offset = 0, usage_value = 0;
        /* Stage-3 BTF facts; absent = the compiled/release fallback. */
        std::optional<uint8_t> usage_size;
        std::optional<uint32_t> uid_offset;
        std::optional<uint32_t> security_offset;
        uint32_t caps_offset = 0, caps_count = 0;
        uint64_t caps_value = 0;
        uint32_t ref_count = 0;
        uint32_t ref0_offset = 0, ref1_offset = 0, ref2_offset = 0, ref3_offset = 0;
        uint64_t ref0_image = 0, ref1_image = 0, ref2_image = 0, ref3_image = 0;
    };

    struct KernelOffsets {
        uint64_t init_task = 0, init_cred = 0, empty_zero_page = 0;
        uint64_t root_task_group = 0, selinux_enforcing = 0;
        uint64_t selinux_blob_sizes = 0, security_hook_heads = 0;
        uint64_t slide_nfulnl_logger = 0, slide_loggers_0_1 = 0, slide_boot_id = 0;
        /* Optional: 0 (absent) on kernels without CONFIG_MODULE_SIG. */
        uint64_t sig_enforce = 0;
    };

    struct KernelMisc {
        std::optional<uint64_t> kernel_phys_load;
        /* DRAM base (linear-map PHYS_OFFSET) used for image->direct-map
         * translation. Absence falls back to the compiled P0_PHYS_OFFSET, so
         * devices whose DRAM base differs from the built-in default can
         * override it without a rebuild. */
        std::optional<uint64_t> kernel_phys_offset;
        std::optional<uint8_t> compact_waiter;
        std::optional<uint32_t> kernelsnitch_collisions;
        /* The mm_struct SLUB object stride, written only from a measurement
         * (the generation picker or the root slabinfo read). Absence means
         * the compiled default and the stride-agnostic scan. */
        std::optional<uint32_t> mm_struct_sz;
        /* `sizeof(struct rt_mutex)` from BTF; the anchor's slot spacing must
         * not be smaller. Absent = the route's compiled minimum. */
        std::optional<uint32_t> rt_mutex_size;
        /* devices.<id>.umh_carrier_nodes: optional carrier-node override.
         * Empty = unstated; the engine then selects a pair at exploit time
         * (post-W1). The key is never validated. */
        std::vector<std::string> umh_carrier_nodes;
    };

    /* Per-image `struct rt_mutex_waiter` shape. The field offsets are emitted
     * for validation/future families; the behaviour gates are `compact` (the
     * 5.15/6.1 word shape vs the 6.6/6.12 rb_node shape) and `wake_state`
     * (whether the prio word is packed). Absent = the release fallback. */
    struct WaiterLayoutOffsets {
        std::optional<uint8_t> compact;
        std::optional<uint32_t> pi_tree;
        std::optional<uint32_t> task;
        std::optional<uint32_t> lock;
        std::optional<uint32_t> wake_state;
    };

    struct RouteGeometry {
        std::optional<int32_t> pselect_waiter_shift;
        std::optional<int32_t> mcast_waiter_off;
        std::optional<uint32_t> mcast_buffer_size;
        std::optional<uint32_t> mcast_task_offset;
        std::optional<uint32_t> mcast_lock_offset;
        /* Compat (AArch32) multicast carrier: when the 64-bit
         * `group_source_req` copy cannot reach the waiter, the route runs in
         * the armv7 helper whose `is_compat_task()` branch copies the 32-bit
         * struct to a different stack local. `compat_waiter_off` is the
         * derived strip offset inside that copy, `compat_buffer_size` the
         * compat struct size and `compat_futex_abi` 0/time32-1/time64.
         * Absent `compat_carrier` (or 0) keeps the 64-bit route.
         * See docs/analysis/compat-multicast-carrier-plan.md. */
        std::optional<uint8_t> mcast_compat_carrier;
        std::optional<int32_t> mcast_compat_waiter_off;
        std::optional<uint32_t> mcast_compat_buffer_size;
        std::optional<uint8_t> mcast_compat_futex_abi;
        /* Image-relative offset of a zero, writable, reference-free region used
         * as the walk's fake rt_mutex instead of the reclaimed page. Absent =>
         * the reclaimed page is used, i.e. the previous behaviour.
         * See docs/analysis/payload-page-option2-plan.md. */
        std::optional<uint64_t> select_lock_anchor_image;
        /* Length of the verified-safe part of that region, and the distance
         * between slots within it. Both are properties of one kernel build (a
         * symbol layout and `sizeof(struct rt_mutex)`), so both belong in the
         * profile rather than in the route's source. Absent => this build's
         * 0x1000 and 0x20. See the geometry check in select_stack_route.cpp. */
        std::optional<uint64_t> select_lock_anchor_bytes;
        std::optional<uint64_t> select_lock_anchor_stride;
        /* Compat (AArch32) select carrier: the select route runs in a 32-bit
         * helper because these kernels' strip is below the 64-bit pselect
         * buffer. `waiter_home` is the measured strip home below the compat
         * entry sp (0x1b0 futex_time32 / 0x1c0 futex_time64) and
         * `select_dst_depth` the measured compat _newselect buffer depth
         * (0x1e0). Absent `compat_carrier` (or 0) keeps the 64-bit route.
         * See docs/analysis/compat-select-carrier-plan.md. */
        std::optional<uint8_t> select_compat_carrier;
        std::optional<uint32_t> select_waiter_home;
        std::optional<uint32_t> select_select_dst_depth;
        /* The compat select carrier's futex ABI: 0 = futex_time32,
         * 1 = futex_time64. Absent => the built-in home table decides
         * (0x1b0/0x1c0); a 6.x home is not in that table, so the derived
         * profiles carry the key. */
        std::optional<uint8_t> select_compat_futex_abi;
        /* Sigreturn route: where waiter byte 0 sits inside the 0x200-byte fpsimd
         * copy window `rt_sigreturn`'s restore performs. The value is per build
         * and per restore helper -- the SVE path copies at sp+0x10, the plain
         * path at sp+0x00 -- and is derived mechanically:
         *   waiter_off = chain_sum - dst_offset - waiter_depth
         * (5.10.81: 0x150 / 0x140; 5.10.236: 0x100 / 0xf0). Absent => this
         * profile's build has no measured geometry, and the route refuses at
         * prepare() rather than stamping at an unverified depth. */
        std::optional<uint64_t> sig_waiter_off_sve;
        std::optional<uint64_t> sig_waiter_off_plain;
    };

    /* Native transport representation of one Kotlin-resolved profile. */
    /* `selinux_state`'s field offsets (page-free Stage 1). `offset.
     * selinux_enforcing` is the image offset of the struct itself; these are
     * the fields inside it that W1's value lands on. Absent => the
     * release-derived layout (enforcing 0; initialized 2 below 6.6, 1 from
     * 6.6 -- checkreqprot sat between them until it was removed at 6.6). */
    struct SelinuxFieldOffsets {
        std::optional<uint32_t> enforcing;
        std::optional<uint32_t> initialized;
    };

    /* W1's value source when the write does not use the reclaimed page: the
     * image offset of a zeroed region whose direct-map alias (+0x100) becomes
     * the value stored over selinux_state. Absent => the page path. */
    struct W1ScratchSpec {
        std::optional<uint64_t> image;
    };

    /* The KDP-safe stage's per-image facts (`umh.*`). All offsets are image
     * offsets from the image's real `_text`; the native adds
     * `KIMAGE_TEXT_BASE + text_base_delta + slide` where a text address is
     * needed and uses `data_alias()` where a data pointer is enough. Every
     * member is optional: a missing fact disables the stage (fail closed). */
    struct UmhSlideOffsets {
        /* Text symbols a perf sample can land on, used to recover the 2 MB
         * text slide from the sampled IPs. Absent when the image has none. */
        std::optional<uint64_t> getpid;
        std::optional<uint64_t> el0_svc_common;
        std::optional<uint64_t> syscall_trace_enter;
        std::optional<uint64_t> invoke_syscall;
        std::optional<uint64_t> do_el0_svc;
        std::optional<uint64_t> el0t_64_sync_handler;
    };

    struct UmhHostFacts {
        std::optional<uint64_t> symbol;
        std::optional<uint8_t> restorable;
        /* The original qwords of the fields the hijack overwrites. Present
         * only when the original is zero or an image pointer; an absent field
         * is not restorable by the page-free route. */
        std::optional<uint64_t> func;
        std::optional<uint64_t> complete;
        std::optional<uint64_t> path;
        std::optional<uint64_t> argv;
        std::optional<uint64_t> envp;
        std::optional<uint64_t> wait;
        std::optional<uint64_t> init;
        std::optional<uint64_t> cleanup;
    };

    /* The miscdevice/simple_attr page carrier: the stage's write vehicle for
     * the text `work.func` (the page-free route cannot store it). Symbols are
     * image offsets in the image's own pointer form; the layout fields are
     * struct-member offsets (0 for the first member is valid, hence
     * optional). */
    struct UmhCarrierFacts {
        std::optional<uint64_t> misc_list;
        std::optional<uint64_t> uinput_misc;
        std::optional<uint64_t> simple_attr_write;
        std::optional<uint64_t> simple_attr_read;
        std::optional<uint64_t> debugfs_u64_set;
        std::optional<uint64_t> debugfs_u64_get;
        std::optional<uint64_t> default_llseek;
        std::optional<uint32_t> miscdevice_minor;
        std::optional<uint32_t> miscdevice_fops;
        std::optional<uint32_t> miscdevice_list;
        std::optional<uint32_t> simple_attr_set;
        std::optional<uint32_t> simple_attr_data;
        std::optional<uint32_t> simple_attr_fmt;
        std::optional<uint32_t> simple_attr_mutex;
        std::optional<uint32_t> fops_owner;
        std::optional<uint32_t> fops_llseek;
        std::optional<uint32_t> fops_read;
        std::optional<uint32_t> fops_write;
    };

    /* The delivery probe's channel (docs/analysis/kdp-delivery-oracle-plan.md):
     * a read-only proc_dointvec sysctl entry whose `data` the stage redirects
     * at the candidate page, and the value symbol it is left at. Required by
     * a document that declares the umh stage; a document without `umh` is
     * unchanged (DirtyFrag/timer/module/preview stay valid). */
    struct UmhDeliveryFacts {
        std::optional<uint64_t> entry_data;
        std::optional<uint64_t> value;
    };

    /* The pre-W1 runtime-slide leak recipe
     * (docs/analysis/phys-slide-oracle-plan.md): `kind` picks the trace event,
     * raw-record parser and trigger; `offset` is the image offset from `_text`
     * of the exposed `call_site` pointer. Optional in the document format; the
     * unified validator requires it for a KDP GhostLock profile. Both members
     * are set when the block is present. */
    enum class UmhLeakKind : uint8_t {
        KmemTimerCreate = 1,
    };

    struct UmhSlideLeak {
        UmhLeakKind kind = UmhLeakKind::KmemTimerCreate;
        uint64_t offset = 0;
    };

    struct UmhFacts {
        std::optional<int64_t> text_base_delta;
        std::optional<UmhSlideLeak> slide_leak;
        std::optional<uint64_t> exec_work;
        std::optional<uint32_t> work_func;
        std::optional<uint32_t> sub_work;
        std::optional<uint32_t> sub_complete;
        std::optional<uint32_t> sub_path;
        std::optional<uint32_t> sub_argv;
        std::optional<uint32_t> sub_envp;
        std::optional<uint32_t> sub_wait;
        std::optional<uint32_t> sub_init;
        std::optional<uint32_t> sub_cleanup;
        std::optional<uint32_t> sub_data;
        std::optional<uint32_t> comp_done;
        std::optional<uint32_t> comp_wait;
        std::optional<uint32_t> comp_task_list;
        UmhSlideOffsets slide;
        UmhHostFacts key_gc;
        UmhHostFacts binder;
        UmhHostFacts netstamp;
        UmhHostFacts bio_dirty;
        UmhCarrierFacts carrier;
        UmhDeliveryFacts delivery;
    };

    struct kernel_offsets {
        const char *uname_r;
        uint8_t route;
        ProfileMeta meta;
        TaskStructOffsets task;
        CredTemplate credential;
        WaiterLayoutOffsets waiter;
        KernelOffsets offsets;
        KernelMisc misc;
        SelinuxFieldOffsets selinux;
        W1ScratchSpec w1_scratch;
        UmhFacts umh;
        RouteGeometry geometry;
        struct execution_settings execution;

        /* Typed view of the wire route field so callers need no cast. */
        [[nodiscard]] RouteKind route_kind() const noexcept {
            return static_cast<RouteKind>(route);
        }
    };

    struct MulticastWaiterLayout {
        std::optional<int32_t> waiter_offset;
        std::optional<uint32_t> buffer_size, task_offset, lock_offset;
        /* The AArch32 compat variant (docs/analysis/compat-multicast-carrier-plan.md):
         * the armv7 helper's `MCAST_BLOCK_SOURCE` copy carries the strip. */
        std::optional<uint8_t> compat_carrier;
        std::optional<int32_t> compat_waiter_off;
        std::optional<uint32_t> compat_buffer_size;
        std::optional<uint8_t> compat_futex_abi;
        /* The same anchor keys the other routes carry. The lock word is
         * route-independent, and a document never merges another route's
         * section, so this route's own section has to be able to state it.
         * Absent => the reclaimed payload page is used, i.e. the previous
         * behaviour. */
        std::optional<uint64_t> lock_anchor_image;
        std::optional<uint64_t> lock_anchor_bytes;
        std::optional<uint64_t> lock_anchor_stride;
    };

    struct SelectStackLayout {
        std::optional<int32_t> waiter_shift;
        std::optional<uint8_t> compact_waiter;
        /* When present, the waiter's `lock` word carries this anchor (image
         * offset) instead of fake_lock, so the walk's tree lives in a region we
         * know is zero and nobody writes. */
        std::optional<uint64_t> lock_anchor_image;
        std::optional<uint64_t> lock_anchor_bytes;
        std::optional<uint64_t> lock_anchor_stride;
        /* Compat carrier (AArch32 helper). `waiter_home`/`select_dst_depth`
         * are the measured geometry; the bitmap packer refuses any pair it
         * cannot cover (in particular 5.10.236's 0x200/0x210 strips). */
        std::optional<uint8_t> compat_carrier;
        std::optional<uint32_t> waiter_home;
        std::optional<uint32_t> select_dst_depth;
        /* 0 = futex_time32, 1 = futex_time64; absent => the native's built-in
         * home table. The 6.x carrier carries it because a novel home cannot
         * be mapped back to an ABI. */
        std::optional<uint8_t> compat_futex_abi;
    };

    struct TcpZerocopyLayout {
        std::optional<uint8_t> compact_waiter;
    };

    /* The sigreturn route's geometry: the two copy-window offsets, plus the same
     * anchor keys the select route uses (the lock word is route-independent --
     * both routes point the fake waiter's `lock` at the same zeroed .bss slot
     * grid). */
    struct SigreturnLayout {
        std::optional<uint64_t> waiter_off_sve;
        std::optional<uint64_t> waiter_off_plain;
        std::optional<uint64_t> lock_anchor_image;
        std::optional<uint64_t> lock_anchor_bytes;
        std::optional<uint64_t> lock_anchor_stride;
    };


    /* Immutable runtime snapshot copied from the transport representation.
     * The C++ value owns uname_r and rebinds the transport pointer after every
     * copy/move. The C layout remains available as a compatibility façade. */
    class TargetProfile final {
    public:
        TargetProfile() noexcept = default;

        explicit TargetProfile(const struct kernel_offsets &transport) noexcept
            : values_(transport), loaded_(true) {
            copy_release(transport.uname_r);
        }

        TargetProfile(const TargetProfile &other) noexcept
            : values_(other.values_), release_(other.release_),
              loaded_(other.loaded_) {
            rebind_release();
        }

        TargetProfile &operator=(const TargetProfile &other) noexcept {
            if (this != &other) {
                values_ = other.values_;
                release_ = other.release_;
                loaded_ = other.loaded_;
                rebind_release();
            }
            return *this;
        }

        /* `major.minor` of the release string, 0/0 when it does not parse. */
        void release_version(unsigned &major, unsigned &minor) const noexcept {
            major = 0;
            minor = 0;
            const char *p = release();
            while (*p >= '0' && *p <= '9') {
                major = major * 10U + static_cast<unsigned>(*p - '0');
                p++;
            }
            if (major != 0 && *p == '.') {
                p++;
                while (*p >= '0' && *p <= '9') {
                    minor = minor * 10U + static_cast<unsigned>(*p - '0');
                    p++;
                }
            }
        }

        /* Delegates to the copy constructor on purpose: rebinds the release buffer
       * and keeps the moved-from profile valid for the process-wide accessor. */
        TargetProfile(TargetProfile &&other) noexcept
            : TargetProfile(other) { // NOLINT(performance-move-constructor-init)
        }

        TargetProfile &operator=(TargetProfile &&other) noexcept {
            return *this = other;
        }

        [[nodiscard]] const struct kernel_offsets *values() const noexcept {
            return loaded_ ? &values_ : nullptr;
        }

        [[nodiscard]] bool loaded() const noexcept { return loaded_; }

        [[nodiscard]] RouteKind route() const noexcept {
            return loaded_ ? static_cast<RouteKind>(values_.route) : RouteKind::Auto;
        }

        [[nodiscard]] RouteKind fallback_route() const noexcept {
            return loaded_ ? static_cast<RouteKind>(values_.meta.fallback_route) : RouteKind::Auto;
        }

        [[nodiscard]] bool supports(RouteKind kind) const noexcept {
            return route() == kind;
        }

        [[nodiscard]] const char *release() const noexcept {
            return loaded_ && values_.uname_r ? values_.uname_r : "";
        }

        /* Which `struct rt_mutex_waiter` priority layout the device has.
         *
         * compact_waiter is a document-global boolean that covers three families,
         * but the word at waiter+0x40 is only `int prio` on 5.10: 5.15 added
         * `unsigned int wake_state` there and moved prio to +0x44. kernel_major
         * cannot discriminate them (both are major 5), so the minor comes from the
         * release string -- the resolved profile always carries the device's own
         * uname (ProfileMerger stamps it). A release that does not parse falls back
         * to the major alone, which is certain for 6.x and leaves a 5.x template on
         * the 5.10 shape (templates are not runnable profiles).
         *
         * See docs/analysis/waiter-layout-family-gating-plan.md. */
        /* The release's rt_mutex_waiter family: does its +0x40 word pack
         * `wake_state` with `prio` (5.15+), or is +0x40 a bare prio (5.10)?
         * Shared by the accessor below and by the route entry's fact gate so
         * the two readings cannot drift. */
        [[nodiscard]] bool release_has_wake_state() const noexcept {
            if (!loaded_) return false;
            unsigned major = 0;
            unsigned minor = 0;
            const char *p = release();
            while (*p >= '0' && *p <= '9') {
                major = major * 10U + static_cast<unsigned>(*p - '0');
                p++;
            }
            if (major != 0 && *p == '.') {
                p++;
                while (*p >= '0' && *p <= '9') {
                    minor = minor * 10U + static_cast<unsigned>(*p - '0');
                    p++;
                }
            }
            if (major == 0) return values_.meta.kernel_major >= 6;
            return major > 5U || (major == 5U && minor >= 15U);
        }

        [[nodiscard]] bool compact_waiter_has_wake_state() const noexcept {
            if (!loaded_) return false;
            /* A per-image waiter layout is authoritative when present: the
             * compact shape with a wake_state field is 5.15/6.1, the
             * non-compact shape is 6.6/6.12. The release predicate below
             * covers a document that leaves the per-image shape null. */
            if (values_.waiter.compact.has_value()) {
                return *values_.waiter.compact != 0 &&
                       values_.waiter.wake_state.has_value();
            }
            return release_has_wake_state();
        }

        /* Consumption-site fail-close (2026-12-12): the routes stamp the fake
         * waiter from these per-image facts, and a missing fact must not
         * become a default. Measured: a v4 document without the waiter block
         * ran the node stamp on a compact-waiter kernel, and the walk read
         * waiter->lock (waiter+0x38) from the wrong stack word --
         * rt_mutex_adjust_prio_chain+0x188. The route entry refuses instead. */
        [[nodiscard]] bool waiter_layout_stated() const noexcept {
            return loaded_ && values_.waiter.compact.has_value();
        }

        [[nodiscard]] bool waiter_wake_state_stated() const noexcept {
            return loaded_ && values_.waiter.wake_state.has_value();
        }

        [[nodiscard]] const struct execution_settings *execution() const noexcept {
            return loaded_ ? &values_.execution : nullptr;
        }

        /* Typed execution-config getters. Every execution field is an unsigned
         * 32-bit value both in `execution_settings` and on the wire (the legacy
         * JSON parser also rejects negatives), so each getter returns uint32_t
         * and no static_cast is required at the call site. */
#define GHOSTLOCK_EXEC_U32(name) \
        [[nodiscard]] uint32_t name() const noexcept { return values_.execution.name; }
        GHOSTLOCK_EXEC_U32(recommended_main_cpu)
        GHOSTLOCK_EXEC_U32(recommended_consumer_cpu)
        GHOSTLOCK_EXEC_U32(heap_prepare_max_attempts)
        GHOSTLOCK_EXEC_U32(heap_prepare_timeout_ms)
        GHOSTLOCK_EXEC_U32(heap_kernelsnitch_timeout_ms)
        GHOSTLOCK_EXEC_U32(race_route_wait_ms)
        [[nodiscard]] uint32_t race_route_done_timeout_ms() const noexcept {
            constexpr uint32_t kDefaultRouteDoneTimeoutMs = 300000;
            return or_default(values_.execution.race_route_done_timeout_ms,
                              kDefaultRouteDoneTimeoutMs);
        }
        GHOSTLOCK_EXEC_U32(race_setup_settle_us)
        GHOSTLOCK_EXEC_U32(race_state_poll_interval_us)
        GHOSTLOCK_EXEC_U32(w1_attempts)
        GHOSTLOCK_EXEC_U32(w1_settle_us)
        GHOSTLOCK_EXEC_U32(w1_scratch_repair_attempts)
        GHOSTLOCK_EXEC_U32(w2_attempts)
        GHOSTLOCK_EXEC_U32(w2_settle_us)
        GHOSTLOCK_EXEC_U32(w3_chain_rounds)
        GHOSTLOCK_EXEC_U32(w3_attempts)
        GHOSTLOCK_EXEC_U32(w3_settle_us)
        GHOSTLOCK_EXEC_U32(tcp_attempts)
        GHOSTLOCK_EXEC_U32(tcp_arm_sequence)
        GHOSTLOCK_EXEC_U32(tcp_post_receive_hold_iterations)
        GHOSTLOCK_EXEC_U32(select_enter_delay_us)
        GHOSTLOCK_EXEC_U32(select_timeout_us)
        GHOSTLOCK_EXEC_U32(select_consumer_max_calls)
        GHOSTLOCK_EXEC_U32(select_consumer_burst_calls)
        GHOSTLOCK_EXEC_U32(handoff_pre_dispatch_settle_ms)
        GHOSTLOCK_EXEC_U32(handoff_module_poll_attempts)
        GHOSTLOCK_EXEC_U32(handoff_module_poll_interval_ms)
        GHOSTLOCK_EXEC_U32(handoff_enforce_poll_attempts)
        GHOSTLOCK_EXEC_U32(handoff_enforce_poll_interval_ms)
#undef GHOSTLOCK_EXEC_U32

        [[nodiscard]] bool has_compact_waiter() const noexcept {
            if (!loaded_) return false;
            if (values_.waiter.compact.has_value()) {
                return *values_.waiter.compact != 0;
            }
            return values_.misc.compact_waiter.value_or(0) != 0;
        }

        /* Whether the device's `rt_mutex_waiter` is the compact 5.x-6.1 shape,
         * the one the multicast and sigreturn routes stamp as an eleven-word
         * strip. The per-image `waiter.compact` is authoritative; the release
         * family is the fallback when the document leaves it null (5.x and
         * 6.1 compact, 6.6+ the `rt_waiter_node` shape). The route-local
         * `compact_waiter` flag is deliberately not consulted. A document that
         * states neither is non-compact, so the route guard fails closed. */
        [[nodiscard]] bool waiter_is_compact() const noexcept {
            if (!loaded_) return false;
            if (values_.waiter.compact.has_value()) {
                return *values_.waiter.compact != 0;
            }
            unsigned major = 0;
            unsigned minor = 0;
            const char *p = release();
            while (*p >= '0' && *p <= '9') {
                major = major * 10U + static_cast<unsigned>(*p - '0');
                p++;
            }
            if (major == 0 || *p != '.') return false;
            p++;
            while (*p >= '0' && *p <= '9') {
                minor = minor * 10U + static_cast<unsigned>(*p - '0');
                p++;
            }
            return major == 5U || (major == 6U && minor == 1U);
        }

        [[nodiscard]] std::optional<uint8_t> cred_usage_size() const noexcept {
            return loaded_ ? values_.credential.usage_size : std::nullopt;
        }

        [[nodiscard]] std::optional<uint32_t> cred_uid_offset() const noexcept {
            return loaded_ ? values_.credential.uid_offset : std::nullopt;
        }

        [[nodiscard]] std::optional<uint32_t> cred_security_offset() const noexcept {
            return loaded_ ? values_.credential.security_offset : std::nullopt;
        }

        [[nodiscard]] std::optional<uint32_t> rt_mutex_size() const noexcept {
            return loaded_ ? values_.misc.rt_mutex_size : std::nullopt;
        }

        [[nodiscard]] const WaiterLayoutOffsets &waiter_layout() const noexcept {
            return values_.waiter;
        }

        [[nodiscard]] bool safe_mode() const noexcept {
            return loaded_ && values_.meta.safe_mode;
        }

        [[nodiscard]] uint8_t kernel_major() const noexcept {
            return loaded_ ? values_.meta.kernel_major : 0;
        }

        /* Page-free Stage 1: the image offset of W1's scratch region, absent
         * when the profile keeps the reclaimed-page value. */
        [[nodiscard]] std::optional<uint64_t> w1_scratch_image() const noexcept {
            return loaded_ ? values_.w1_scratch.image : std::nullopt;
        }

        /* The KDP-safe stage facts. A profile without a complete core set has
         * no stage: the caller must not substitute defaults. */
        [[nodiscard]] const UmhFacts &umh() const noexcept { return values_.umh; }

        [[nodiscard]] bool has_slide_leak() const noexcept {
            return loaded_ && values_.umh.slide_leak.has_value();
        }

        [[nodiscard]] std::optional<UmhSlideLeak> slide_leak() const noexcept {
            return loaded_ ? values_.umh.slide_leak : std::nullopt;
        }

        /* The optional carrier-node override (empty when unstated). When it is
         * absent or unusable the stage selects a pair at exploit time. */
        [[nodiscard]] const std::vector<std::string> &umh_carrier_nodes() const noexcept {
            return values_.misc.umh_carrier_nodes;
        }

        [[nodiscard]] bool has_umh() const noexcept {
            if (!loaded_) return false;
            const UmhFacts &u = values_.umh;
            const UmhCarrierFacts &c = u.carrier;
            return u.text_base_delta.has_value() && u.exec_work.has_value() &&
                   u.work_func.has_value() && u.sub_complete.has_value() &&
                   u.sub_path.has_value() && u.sub_argv.has_value() &&
                   u.sub_envp.has_value() && u.sub_wait.has_value() &&
                   u.sub_init.has_value() && u.sub_cleanup.has_value() &&
                   u.comp_done.has_value() && u.comp_wait.has_value() &&
                   u.comp_task_list.has_value() &&
                   c.misc_list.has_value() && c.uinput_misc.has_value() &&
                   c.simple_attr_write.has_value() &&
                   c.simple_attr_read.has_value() &&
                   c.debugfs_u64_set.has_value() &&
                   c.debugfs_u64_get.has_value() &&
                   c.default_llseek.has_value() &&
                   c.miscdevice_minor.has_value() &&
                   c.miscdevice_fops.has_value() &&
                   c.miscdevice_list.has_value() &&
                   c.simple_attr_set.has_value() &&
                   c.simple_attr_data.has_value() &&
                   c.simple_attr_fmt.has_value() &&
                   c.simple_attr_mutex.has_value() &&
                   c.fops_owner.has_value() && c.fops_llseek.has_value() &&
                   c.fops_read.has_value() && c.fops_write.has_value() &&
                   u.delivery.entry_data.has_value() &&
                   u.delivery.value.has_value();
        }

        /* The carrier is part of the stage: without it the host's text
         * `work.func` cannot be written, so a profile that states only the
         * core `umh` facts keeps the stage disabled (fail closed). */
        [[nodiscard]] bool has_carrier() const noexcept { return has_umh(); }

        /* The byte of the W1 value that lands on `selinux_state.initialized`.
         * A profile fact when the `selinux` block states it; otherwise
         * release-derived, which is what every pre-stage-1 profile resolves
         * to. */
        [[nodiscard]] uint32_t selinux_initialized_offset() const noexcept {
            if (!loaded_) return 2;
            if (values_.selinux.initialized.has_value()) {
                return *values_.selinux.initialized;
            }
            unsigned major = 0;
            unsigned minor = 0;
            release_version(major, minor);
            if (major == 0) return 2;
            return (major > 6U || (major == 6U && minor >= 6U)) ? 1U : 2U;
        }

        /* `selinux_state.enforcing`'s byte inside the struct. The profile states
         * it per image; the release fallback covers a profile without the
         * block — 5.4 keeps the unconditional `disabled` byte (enforcing at
         * +1), every sampled later family starts at enforcing. */
        [[nodiscard]] uint32_t selinux_enforcing_offset() const noexcept {
            if (loaded_ && values_.selinux.enforcing.has_value()) {
                return *values_.selinux.enforcing;
            }
            unsigned major = 0;
            unsigned minor = 0;
            release_version(major, minor);
            return (major == 5U && minor == 4U) ? 1U : 0U;
        }

        [[nodiscard]] MulticastWaiterLayout multicast_layout() const noexcept {
            return loaded_
                       ? (MulticastWaiterLayout){
                           .waiter_offset = values_.geometry.mcast_waiter_off,
                           .buffer_size = values_.geometry.mcast_buffer_size,
                           .task_offset = values_.geometry.mcast_task_offset,
                           .lock_offset = values_.geometry.mcast_lock_offset,
                           .compat_carrier = values_.geometry.mcast_compat_carrier,
                           .compat_waiter_off = values_.geometry.mcast_compat_waiter_off,
                           .compat_buffer_size = values_.geometry.mcast_compat_buffer_size,
                           .compat_futex_abi = values_.geometry.mcast_compat_futex_abi,
                           /* One shared anchor storage for every route (the
                            * sigreturn route already reuses these fields);
                            * only the transport section differs. */
                           .lock_anchor_image = values_.geometry.select_lock_anchor_image,
                           .lock_anchor_bytes = values_.geometry.select_lock_anchor_bytes,
                           .lock_anchor_stride = values_.geometry.select_lock_anchor_stride,
                       }
                       : MulticastWaiterLayout{};
        }

        [[nodiscard]] SelectStackLayout select_stack_layout() const noexcept {
            return loaded_
                       ? (SelectStackLayout){
                           .waiter_shift = values_.geometry.pselect_waiter_shift,
                           .compact_waiter = values_.misc.compact_waiter,
                           .lock_anchor_image = values_.geometry.select_lock_anchor_image,
                           .lock_anchor_bytes = values_.geometry.select_lock_anchor_bytes,
                           .lock_anchor_stride = values_.geometry.select_lock_anchor_stride,
                           .compat_carrier = values_.geometry.select_compat_carrier,
                           .waiter_home = values_.geometry.select_waiter_home,
                           .select_dst_depth = values_.geometry.select_select_dst_depth,
                           .compat_futex_abi = values_.geometry.select_compat_futex_abi,
                       }
                       : SelectStackLayout{};
        }

        [[nodiscard]] TcpZerocopyLayout tcp_zerocopy_layout() const noexcept {
            return (TcpZerocopyLayout){.compact_waiter = values_.misc.compact_waiter};
        }

        [[nodiscard]] SigreturnLayout sigreturn_layout() const noexcept {
            return loaded_
                       ? (SigreturnLayout){
                           .waiter_off_sve = values_.geometry.sig_waiter_off_sve,
                           .waiter_off_plain = values_.geometry.sig_waiter_off_plain,
                           .lock_anchor_image = values_.geometry.select_lock_anchor_image,
                           .lock_anchor_bytes = values_.geometry.select_lock_anchor_bytes,
                           .lock_anchor_stride = values_.geometry.select_lock_anchor_stride,
                       }
                       : SigreturnLayout{};
        }

        [[nodiscard]] uint32_t or_default(uint32_t value, uint32_t fallback)
        const noexcept {
            return (loaded_ && value) ? value : fallback;
        }

        [[nodiscard]] uint32_t mm_struct_stride(uint32_t fallback) const noexcept {
            return or_default(loaded_ ? values_.misc.mm_struct_sz.value_or(0) : 0, fallback);
        }

        [[nodiscard]] uint64_t image(uint64_t offset, uint64_t image_base,
                                     uint64_t fallback_offset) const noexcept {
            return image_base + ((loaded_ && offset) ? offset : fallback_offset);
        }

        static TargetProfile from(const struct kernel_offsets *values) {
            return values ? TargetProfile(*values) : TargetProfile();
        }

    private:
        void copy_release(const char *release) noexcept {
            release_.fill('\0');
            if (release) {
                const size_t length = std::strlen(release);
                const size_t copied =
                        length < release_.size() ? length : release_.size() - 1;
                std::memcpy(release_.data(), release, copied);
            }
            rebind_release();
        }

        void rebind_release() noexcept {
            values_.uname_r = loaded_ ? release_.data() : nullptr;
        }

        struct kernel_offsets values_{};
        std::array<char, 256> release_{};
        bool loaded_ = false;
    };
} // namespace ghostlock::profile

#endif
