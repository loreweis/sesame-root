/* GhostLock — the shared vivo vr.ko tag-clear policy. See vrko_tag.h.
 *
 * Kept C11 and C++-clean: the backend compiles it as C++, the timer and the
 * host test as C. No allocation, no state, no I/O beyond the probe stream. */

#include "vrko/vrko_tag.h"

#include <stdlib.h>
#include <string.h>

#ifndef VRKO_FLAGS_WORD_OFF
#define VRKO_FLAGS_WORD_OFF 0x0
#endif

int vrko_mode_parse(const char *s)
{
    if (s == NULL)
        return VRKO_MODE_AUTO;
    if (strcmp(s, "on") == 0 || strcmp(s, "1") == 0 || strcmp(s, "true") == 0)
        return VRKO_MODE_ON;
    if (strcmp(s, "off") == 0 || strcmp(s, "0") == 0 || strcmp(s, "false") == 0)
        return VRKO_MODE_OFF;
    return VRKO_MODE_AUTO;
}

const char *vrko_mode_name(int mode)
{
    switch (mode) {
    case VRKO_MODE_ON:
        return "on";
    case VRKO_MODE_OFF:
        return "off";
    default:
        return "auto";
    }
}

int vrko_major_from_release(const char *release)
{
    long major;

    if (release == NULL || release[0] < '0' || release[0] > '9')
        return 0;
    major = strtol(release, NULL, 10);
    if (major < 0 || major > 999)
        return 0;
    return (int)major;
}

void vrko_scan_modules(FILE *f, struct vrko_probe *p)
{
    char line[256];

    if (f == NULL || p == NULL)
        return;
    while (fgets(line, (int)sizeof(line), f) != NULL) {
        const size_t len = strlen(line);
        size_t kept = 0;
        size_t i;

        if (len < 3)
            continue;
        if (!((line[0] == 'v' || line[0] == 'V') &&
              (line[1] == 'r' || line[1] == 'R')))
            continue;
        if (!(line[2] == ' ' || line[2] == '_'))
            continue;

        p->present = 1;
        /* The name becomes a path component: keep [A-Za-z0-9_-] only. */
        for (i = 0; i < len && kept + 1 < sizeof(p->name); i++) {
            const char c = line[i];
            if (c == ' ' || c == '\t' || c == '\r' || c == '\n')
                break;
            if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                (c >= '0' && c <= '9') || c == '_' || c == '-')
                p->name[kept++] = c;
        }
        p->name[kept] = '\0';
        break;
    }
}

void vrko_probe_modules(struct vrko_probe *p)
{
    FILE *m;

    if (p == NULL)
        return;
    memset(p, 0, sizeof(*p));
    m = fopen("/proc/modules", "r");
    if (m == NULL) {
        /* Assume loaded: the clear is cheap and a missed tag is fatal. */
        p->present = 1;
        return;
    }
    p->readable = 1;
    vrko_scan_modules(m, p);
    (void)fclose(m);
}

struct vrko_decision vrko_decide(int mode, int major, const struct vrko_probe *p)
{
    struct vrko_decision d;
    const int present = (p != NULL) ? p->present : 1;

    d.major = major;
    d.recommended = (present && major >= 6) ? 1 : 0;
    d.clear = 0;
    d.reason = "auto-no-module";
    switch (mode) {
    case VRKO_MODE_ON:
        d.clear = 1;
        d.reason = "user-on";
        break;
    case VRKO_MODE_OFF:
        d.reason = "user-off";
        break;
    default:
        d.clear = d.recommended;
        if (!present)
            d.reason = "auto-no-module";
        else if (major < 6)
            d.reason = "auto-kernel-major";
        else
            d.reason = "auto-recommended";
        break;
    }
    return d;
}

void vrko_plan(unsigned long long task, struct vrko_targets *t)
{
    if (t == NULL)
        return;
    t->flags_word = task + (unsigned long long)VRKO_FLAGS_WORD_OFF;
}

int vrko_clear(const struct vrko_targets *t,
               int (*write_zero)(void *ctx, unsigned long long addr, const char *what),
               void *ctx)
{
    if (t == NULL || write_zero == NULL)
        return VRKO_CLEAR_FLAGS_FAILED;
    if (write_zero(ctx, t->flags_word, "VR: flags+tagA") != 0)
        return VRKO_CLEAR_FLAGS_FAILED;
    return VRKO_CLEAR_OK;
}
