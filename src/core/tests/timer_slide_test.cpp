/* Host test for the timer runtime-slide bootstrap helpers
 * (src/timer/slide_scan.h, docs/analysis/timer-runtime-slide-plan.md):
 * the arm64 page-alignment/range invariant and the site-bucket selector
 * (unique count == made, dominance over the runner-up, fail-closed
 * ambiguity).  No device, no timer.c dependency. */
#include "slide_scan.h"

#include <cstdio>
#include <cstring>

namespace {
int failures;

void check(bool cond, const char *what)
{
    if (!cond) {
        std::fprintf(stderr, "FAIL: %s\n", what);
        ++failures;
    }
}

/* The diting 5.10.236 static site (timer.sites.timer.offset 0x27bd00). */
constexpr unsigned long long kStatic = 0xffffffc00827bd00ULL;
/* Typical arm64 slide: 64 GiB (BIT(36)) + 2 MiB-aligned seed + 0x80000. */
constexpr unsigned long long kSlideY03 = 0x1000080000ULL;

struct Pick
{
    unsigned long long slide;
    int win;
    int second;
};

int call(unsigned long long static_site, int made,
         const struct timer_slide_bucket *buckets, int n, int overflow,
         enum timer_slide_result want_slide, Pick *out)
{
    unsigned long long slide = 0;
    int win = -1, second = -1;
    enum timer_slide_result r = timer_slide_pick(static_site, made, buckets,
                                                 n, overflow, &slide, &win,
                                                 &second);

    if (r != want_slide)
        return -1;
    if (r == TIMER_SLIDE_OK)
    {
        out->slide = slide;
        out->win = win;
        out->second = second;
    }
    return 0;
}
} // namespace

int main()
{
    unsigned long long slide = 0;

    /* --- timer_slide_site: the arm64 invariant --------------------------- */
    check(timer_slide_site(0, kStatic, &slide) != 0, "site: zero static");
    check(timer_slide_site(kStatic, kStatic, &slide) != 0, "site: zero slide");
    check(timer_slide_site(kStatic, kStatic - 0x1000, &slide) != 0,
          "site: negative slide");
    check(timer_slide_site(kStatic, kStatic + 0x80000, &slide) == 0 &&
              slide == 0x80000,
          "site: 0x80000 misalignment");
    check(timer_slide_site(kStatic, kStatic + kSlideY03, &slide) == 0 &&
              slide == kSlideY03,
          "site: 64 GiB + 0x80000");
    check(timer_slide_site(kStatic, kStatic + 0x1000, &slide) == 0 &&
              slide == 0x1000,
          "site: 0x1000 misalignment");
    check(timer_slide_site(kStatic, kStatic + 0x180000, &slide) == 0 &&
              slide == 0x180000,
          "site: 0x180000 misalignment");
    check(timer_slide_site(kStatic, kStatic + 0x100000001, &slide) != 0,
          "site: non-page-aligned delta rejected");
    /* The real static site sits near 2^64, so the bound is tested on a low
     * synthetic site to avoid unsigned wrap. */
    check(timer_slide_site(0x1000, 0x1000 + (1ULL << 52), &slide) != 0,
          "site: 2^52 bound rejected");
    check(timer_slide_site(0x1000, 1ULL << 52, &slide) == 0 &&
              slide == (1ULL << 52) - 0x1000,
          "site: just under 2^52 accepted");

    /* --- timer_slide_pick: exact corroboration --------------------------- */
    {
        const struct timer_slide_bucket b[] = {
            {kStatic + kSlideY03, 512},
        };
        Pick p{};

        check(call(kStatic, 512, b, 1, 0, TIMER_SLIDE_OK, &p) == 0 &&
                  p.slide == kSlideY03 && p.win == 512 && p.second == 0,
              "pick: Y03 512/512");
    }
    {
        /* unique count == made wins even against a larger count (e.g. a
         * foreign cache allocated twice per call). */
        const struct timer_slide_bucket b[] = {
            {kStatic + kSlideY03, 512},
            {kStatic + kSlideY03 + 0x4000, 1024},
        };
        Pick p{};

        check(call(kStatic, 512, b, 2, 0, TIMER_SLIDE_OK, &p) == 0 &&
                  p.slide == kSlideY03,
              "pick: unique count == made beats larger foreign bucket");
    }
    {
        /* two buckets both equal to made: not unique, falls to the vote. */
        const struct timer_slide_bucket b[] = {
            {kStatic + kSlideY03, 512},
            {kStatic + kSlideY03 + 0x4000, 512},
        };
        Pick p{};

        check(call(kStatic, 512, b, 2, 0, TIMER_SLIDE_AMBIGUOUS, &p) == 0,
              "pick: two count == made buckets ambiguous");
    }

    /* --- timer_slide_pick: dominance over the runner-up ------------------ */
    {
        /* fragmented false positives: 50 / 10 / 5x8 = 100 total, but the
         * largest alternative is 10, so the 50 bucket wins. */
        const struct timer_slide_bucket b[] = {
            {kStatic + kSlideY03, 50},
            {kStatic + kSlideY03 + 0x4000, 10},
            {kStatic + kSlideY03 + 0x8000, 8},
            {kStatic + kSlideY03 + 0xc000, 8},
            {kStatic + kSlideY03 + 0x10000, 8},
            {kStatic + kSlideY03 + 0x14000, 8},
            {kStatic + kSlideY03 + 0x18000, 8},
        };
        Pick p{};

        check(call(kStatic, 0, b, 7, 0, TIMER_SLIDE_OK, &p) == 0 &&
                  p.slide == kSlideY03 && p.win == 50 && p.second == 10,
              "pick: fragmented minority 50/10/8...");
    }
    {
        /* two comparable sites: 50 vs 40 -> fail closed. */
        const struct timer_slide_bucket b[] = {
            {kStatic + kSlideY03, 50},
            {kStatic + kSlideY03 + 0x4000, 40},
        };
        Pick p{};

        check(call(kStatic, 0, b, 2, 0, TIMER_SLIDE_AMBIGUOUS, &p) == 0,
              "pick: 50 vs 40 ambiguous");
    }
    {
        const struct timer_slide_bucket b[] = {
            {kStatic + kSlideY03, 512},
            {kStatic + kSlideY03 + 0x4000, 512},
        };
        Pick p{};

        check(call(kStatic, 0, b, 2, 0, TIMER_SLIDE_AMBIGUOUS, &p) == 0,
              "pick: 512 vs 512 ambiguous");
    }
    {
        /* exactly 2x margin is accepted. */
        const struct timer_slide_bucket b[] = {
            {kStatic + kSlideY03, 8},
            {kStatic + kSlideY03 + 0x4000, 4},
        };
        Pick p{};

        check(call(kStatic, 0, b, 2, 0, TIMER_SLIDE_OK, &p) == 0 &&
                  p.slide == kSlideY03 && p.win == 8 && p.second == 4,
              "pick: 8 vs 4 margin accepted");
    }
    {
        const struct timer_slide_bucket b[] = {
            {kStatic + kSlideY03, 7},
            {kStatic + kSlideY03 + 0x4000, 4},
        };
        Pick p{};

        check(call(kStatic, 0, b, 2, 0, TIMER_SLIDE_AMBIGUOUS, &p) == 0,
              "pick: 7 vs 4 margin rejected");
    }
    {
        /* all records at one site, made unknown (0): accepted. */
        const struct timer_slide_bucket b[] = {
            {kStatic + kSlideY03, 4},
        };
        Pick p{};

        check(call(kStatic, 0, b, 1, 0, TIMER_SLIDE_OK, &p) == 0 &&
                  p.slide == kSlideY03 && p.win == 4 && p.second == 0,
              "pick: single bucket at the minimum count");
    }
    {
        const struct timer_slide_bucket b[] = {
            {kStatic + kSlideY03, 3},
        };
        Pick p{};

        check(call(kStatic, 512, b, 1, 0, TIMER_SLIDE_TOO_FEW, &p) == 0,
              "pick: below minimum count");
    }

    /* --- invariant rejection inside the picker --------------------------- */
    {
        /* a non-page-aligned fake site with a huge count is dropped before
         * the vote; the valid site wins. */
        const struct timer_slide_bucket b[] = {
            {kStatic + kSlideY03 + 0x1, 1000},
            {kStatic + kSlideY03, 512},
        };
        Pick p{};

        check(call(kStatic, 512, b, 2, 0, TIMER_SLIDE_OK, &p) == 0 &&
                  p.slide == kSlideY03 && p.win == 512,
              "pick: non-page-aligned bucket dropped");
    }
    {
        const struct timer_slide_bucket b[] = {
            {kStatic + kSlideY03 + 0x1, 1000},
            {kStatic, 512},
        };
        Pick p{};

        check(call(kStatic, 512, b, 2, 0, TIMER_SLIDE_NONE, &p) == 0,
              "pick: only invalid sites -> none");
    }
    {
        const struct timer_slide_bucket b[] = {
            {kStatic + kSlideY03, 512},
        };
        Pick p{};

        check(call(kStatic, 512, b, 1, 1, TIMER_SLIDE_OVERFLOW, &p) == 0,
              "pick: bucket overflow fails closed");
        check(call(kStatic, 512, nullptr, 0, 0, TIMER_SLIDE_NONE, &p) == 0,
              "pick: no buckets");
        check(call(0, 512, b, 1, 0, TIMER_SLIDE_NONE, &p) == 0,
              "pick: no static site");
    }

    /* --- wrap across 2 MiB / arbitrary offsets --------------------------- */
    {
        const struct timer_slide_bucket b[] = {
            {kStatic + 0x1000000000ULL + 0x1ff000ULL, 512},
        };
        Pick p{};

        check(call(kStatic, 512, b, 1, 0, TIMER_SLIDE_OK, &p) == 0 &&
                  p.slide == 0x1000000000ULL + 0x1ff000ULL &&
                  ((p.slide & 0x1fffff) == 0x1ff000),
              "pick: low21 wrap offset");
    }

    if (failures)
    {
        std::fprintf(stderr, "%d failure(s)\n", failures);
        return 1;
    }
    std::printf("timer_slide_test: ok\n");
    return 0;
}
