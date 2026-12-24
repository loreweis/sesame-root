/* Host fixed-vector test for the shared vr.ko tag-clear policy.
 *
 * Locks the contract both write vehicles rely on: the lenient tri-state, the
 * /proc/modules scan, the Auto recommendation (module present AND major >= 6),
 * the single flags-word target, and the single flags-word write — tag B is
 * deliberately never written (its aligned window is thread_info.cpu/scs_sp).
 * There is no read-back, so the failure status is the only signal a caller
 * gets. */

#include "../vrko/vrko_tag.h"

#include <cassert>
#include <cstdio>
#include <cstring>

#include <string>

namespace {
    struct WriteLog {
        int calls = 0;
        int fail_call = 0; /* 1-based call number to fail, 0 = never */
        unsigned long long addr[4] = {};
        std::string what[4];
    };

    int record_write(void *ctx, unsigned long long addr, const char *what) {
        auto *log = static_cast<WriteLog *>(ctx);
        log->calls++;
        if (log->calls <= 4) {
            log->addr[log->calls - 1] = addr;
            log->what[log->calls - 1] = what != nullptr ? what : "";
        }
        return (log->fail_call == log->calls) ? -1 : 0;
    }

    void scan_text(const char *text, vrko_probe *p) {
        std::memset(p, 0, sizeof(*p));
        FILE *f = tmpfile();
        assert(f != nullptr);
        std::fputs(text, f);
        std::rewind(f);
        vrko_scan_modules(f, p);
        std::fclose(f);
    }
}

int32_t main(void) {
    /* --- the tri-state --------------------------------------------------- */
    assert(vrko_mode_parse(nullptr) == VRKO_MODE_AUTO);
    assert(vrko_mode_parse("") == VRKO_MODE_AUTO);
    assert(vrko_mode_parse("auto") == VRKO_MODE_AUTO);
    assert(vrko_mode_parse("garbage") == VRKO_MODE_AUTO);
    assert(vrko_mode_parse("ON") == VRKO_MODE_AUTO); /* exact, like the old parser */
    assert(vrko_mode_parse("on") == VRKO_MODE_ON);
    assert(vrko_mode_parse("1") == VRKO_MODE_ON);
    assert(vrko_mode_parse("true") == VRKO_MODE_ON);
    assert(vrko_mode_parse("off") == VRKO_MODE_OFF);
    assert(vrko_mode_parse("0") == VRKO_MODE_OFF);
    assert(vrko_mode_parse("false") == VRKO_MODE_OFF);
    assert(std::string(vrko_mode_name(VRKO_MODE_AUTO)) == "auto");
    assert(std::string(vrko_mode_name(VRKO_MODE_ON)) == "on");
    assert(std::string(vrko_mode_name(VRKO_MODE_OFF)) == "off");

    /* --- the kernel major ------------------------------------------------ */
    assert(vrko_major_from_release(nullptr) == 0);
    assert(vrko_major_from_release("") == 0);
    assert(vrko_major_from_release("garbage") == 0);
    assert(vrko_major_from_release("6") == 6);
    assert(vrko_major_from_release("6.6.127-android15-8-g3b723d0e8507-abogki558077879-4k") == 6);
    assert(vrko_major_from_release("5.10.236-android12-9-00003-gfb24cf99ad97-ab14313284") == 5);
    assert(vrko_major_from_release("16.1") == 16);

    /* --- the /proc/modules scan ------------------------------------------ */
    vrko_probe p{};

    scan_text("vr 213320 1 - Live 0x0000000000000000\n", &p);
    assert(p.present == 1);
    assert(std::string(p.name) == "vr");

    p = {};
    scan_text("vklp 100 1 - Live 0x0\nmrdump 200 1 - Live 0x0\n", &p);
    assert(p.present == 0);
    assert(p.name[0] == '\0');

    p = {};
    scan_text("vklp 100 1 - Live 0x0\nvr 213320 1 - Live 0x0\n", &p);
    assert(p.present == 1);
    assert(std::string(p.name) == "vr");

    /* A vr_ prefixed module matches, and the name keeps only path-safe bytes. */
    p = {};
    scan_text("vr_x 1 0 - Live 0x0\n", &p);
    assert(p.present == 1);
    assert(std::string(p.name) == "vr_x");

    p = {};
    scan_text("Vr_ko.weird/name 1 0 - Live 0x0\n", &p);
    assert(p.present == 1);
    assert(std::string(p.name) == "Vr_koweirdname");

    p = {};
    scan_text("Vr-ko 1 0 - Live 0x0\n", &p); /* third byte is '-' */
    assert(p.present == 0);

    p = {};
    scan_text("vrsomething 1 0 - Live 0x0\n", &p);
    assert(p.present == 0);

    p = {};
    scan_text("vr\n", &p);
    assert(p.present == 0);

    /* --- the decision matrix --------------------------------------------- */
    vrko_probe absent{};
    absent.present = 0;
    vrko_probe loaded{};
    loaded.present = 1;
    loaded.readable = 1;

    auto dec = [](int mode, int major, const vrko_probe *probe) {
        return vrko_decide(mode, major, probe);
    };

    /* Auto: module present AND major >= 6. */
    assert(dec(VRKO_MODE_AUTO, 6, &loaded).clear == 1);
    assert(dec(VRKO_MODE_AUTO, 6, &loaded).recommended == 1);
    assert(std::string(dec(VRKO_MODE_AUTO, 6, &loaded).reason) == "auto-recommended");
    assert(dec(VRKO_MODE_AUTO, 7, &loaded).clear == 1);
    assert(dec(VRKO_MODE_AUTO, 5, &loaded).clear == 0);
    assert(std::string(dec(VRKO_MODE_AUTO, 5, &loaded).reason) == "auto-kernel-major");
    assert(dec(VRKO_MODE_AUTO, 6, &absent).clear == 0);
    assert(std::string(dec(VRKO_MODE_AUTO, 6, &absent).reason) == "auto-no-module");
    assert(dec(VRKO_MODE_AUTO, 5, &absent).reason != nullptr);

    /* On and Off are final, and the reason ignores the probe. */
    assert(dec(VRKO_MODE_ON, 5, &absent).clear == 1);
    assert(dec(VRKO_MODE_ON, 5, &absent).recommended == 0);
    assert(std::string(dec(VRKO_MODE_ON, 5, &absent).reason) == "user-on");
    assert(dec(VRKO_MODE_OFF, 6, &loaded).clear == 0);
    assert(std::string(dec(VRKO_MODE_OFF, 6, &loaded).reason) == "user-off");

    /* The major is reported through even when it does not decide. */
    assert(dec(VRKO_MODE_ON, 5, &absent).major == 5);

    /* --- the plan --------------------------------------------------------- */
    vrko_targets t{};
    vrko_plan(0xffff888000001000ULL, &t);
    assert(t.flags_word == 0xffff888000001000ULL);

    /* The flags word target is task+0 regardless of tag A's +0x4/+0x6 byte. */
    vrko_plan(0xffff888000001004ULL, &t);
    assert(t.flags_word == 0xffff888000001004ULL);

    /* --- the clear: one flags-word write, fail closed ---------------------- */
    vrko_plan(0x1000, &t);
    // t.flags_word = 0x1000

    WriteLog log{};
    assert(vrko_clear(&t, record_write, &log) == VRKO_CLEAR_OK);
    assert(log.calls == 1); /* tag B is deliberately never written */
    assert(log.addr[0] == 0x1000ULL);
    assert(log.what[0] == "VR: flags+tagA");

    WriteLog flags_fail{};
    flags_fail.fail_call = 1;
    assert(vrko_clear(&t, record_write, &flags_fail) == VRKO_CLEAR_FLAGS_FAILED);
    assert(flags_fail.calls == 1);

    /* Guards. */
    assert(vrko_clear(nullptr, record_write, &log) == VRKO_CLEAR_FLAGS_FAILED);
    assert(vrko_clear(&t, nullptr, &log) == VRKO_CLEAR_FLAGS_FAILED);

    std::puts("vrko_tag_test: ok");
    return 0;
}
