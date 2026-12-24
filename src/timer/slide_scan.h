/* SPDX-License-Identifier: MIT */
#ifndef TIMER_SLIDE_SCAN_H
#define TIMER_SLIDE_SCAN_H

/*
 * Runtime-slide bootstrap for the timer scanners.
 *
 * The profile carries link-time call-site addresses and the scanners compare
 * their low 21 bits against the static values, which assumes the boot's KASLR
 * slide is 2 MiB aligned.  arm64 folds the physical Image load misalignment
 * into the slide (arch/arm64/kernel/head.S: x23 starts as
 * adrp __PHYS_OFFSET & (SZ_2M - 1) -- a page-aligned address, so its low 12
 * bits are zero -- and is OR'd with the 2 MiB-aligned kaslr offset), so on a
 * physically misaligned load every record's call-site low 21 bits differ from
 * the static value by slide & 0x1fffff.
 *
 * Once the timer allocations are identified by pid + object size, each
 * record's full call_site gives slide = site - static_site exactly.  Candidate
 * records can include false positives (a foreign same-size allocation from
 * another call site), so selecting the site is a vote over record
 * multiplicity: a page-aligned range filter (hard invariant), exact
 * count == made corroboration, then dominance over the runner-up; close or
 * equal competing sites fail closed.
 *
 * Design: docs/analysis/timer-runtime-slide-plan.md.
 */

#define TIMER_SLIDE_MAX_BUCKETS 16
/* Same floor calibrate_base() requires for the base histogram vote. */
#define TIMER_SLIDE_MIN_COUNT 4
/* Top bucket must be at least this many times the runner-up. */
#define TIMER_SLIDE_MARGIN 2
/* Generous arm64 KASLR + misalignment bound (no VA_BITS constant baked in). */
#define TIMER_SLIDE_MAX (1ULL << 52)
/* adrp page-aligns the physical misalignment (independent of kernel page size). */
#define TIMER_SLIDE_ALIGN 0xfffULL

struct timer_slide_bucket
{
    unsigned long long site;
    int count;
};

enum timer_slide_result
{
    TIMER_SLIDE_OK = 0,
    TIMER_SLIDE_NONE,      /* no candidate passed the invariant filter */
    TIMER_SLIDE_TOO_FEW,   /* top bucket below TIMER_SLIDE_MIN_COUNT */
    TIMER_SLIDE_AMBIGUOUS, /* no exact-count or dominance-margin winner */
    TIMER_SLIDE_OVERFLOW,  /* more distinct sites than buckets */
};

static inline const char *timer_slide_result_name(enum timer_slide_result r)
{
    switch (r)
    {
    case TIMER_SLIDE_OK:
        return "ok";
    case TIMER_SLIDE_NONE:
        return "no-candidate";
    case TIMER_SLIDE_TOO_FEW:
        return "too-few";
    case TIMER_SLIDE_AMBIGUOUS:
        return "ambiguous";
    case TIMER_SLIDE_OVERFLOW:
        return "bucket-overflow";
    }
    return "unknown";
}

/*
 * slide = site - static_site when it satisfies the arm64 invariant: positive,
 * below TIMER_SLIDE_MAX, and page-aligned (adrp clears the low 12 bits).
 * Returns 0 and fills *slide on success, -1 otherwise.
 */
static inline int timer_slide_site(unsigned long long static_site,
                                   unsigned long long site,
                                   unsigned long long *slide)
{
    unsigned long long s;

    if (!static_site || site <= static_site)
        return -1;
    s = site - static_site;
    if (s >= TIMER_SLIDE_MAX || (s & TIMER_SLIDE_ALIGN) != 0)
        return -1;
    *slide = s;
    return 0;
}

/*
 * Same invariant but accepts an exact site match (slide 0), which is a valid
 * boot with KASLR and physical placement aligned (and the F956B Δ = 0 case).
 */
static inline int timer_slide_site_allow_zero(unsigned long long static_site,
                                              unsigned long long site,
                                              unsigned long long *slide)
{
    if (!static_site)
        return -1;
    if (site == static_site)
    {
        *slide = 0;
        return 0;
    }
    return timer_slide_site(static_site, site, slide);
}

/*
 * Pick the boot slide from candidate site buckets.
 *
 *  1. A unique surviving bucket with count == made (the number of successful
 *     timer_create calls the calibration loop itself counted) and
 *     count >= TIMER_SLIDE_MIN_COUNT wins.
 *  2. Otherwise the top bucket wins if count >= TIMER_SLIDE_MIN_COUNT and
 *     count >= TIMER_SLIDE_MARGIN * second_count, where second_count is the
 *     largest count among the other surviving buckets (0 if none).
 *  3. Otherwise fail closed.
 *
 * Invalid sites are dropped, not fatal, unless no candidate survives.  Returns
 * TIMER_SLIDE_OK and fills the out parameters on success; otherwise returns
 * the failure reason and leaves the out parameters untouched.
 */
static inline enum timer_slide_result
timer_slide_pick_impl(unsigned long long static_site, int made,
                      const struct timer_slide_bucket *buckets, int n_buckets,
                      int overflow, int allow_zero,
                      unsigned long long *slide_out, int *win_count_out,
                      int *second_count_out)
{
    int top = -1, top_count = 0, second_count = 0;
    int made_idx = -1, made_buckets = 0;

    if (overflow)
        return TIMER_SLIDE_OVERFLOW;
    if (!static_site || !buckets || n_buckets <= 0)
        return TIMER_SLIDE_NONE;

    for (int i = 0; i < n_buckets; i++)
    {
        unsigned long long slide;
        int ok = allow_zero
                     ? timer_slide_site_allow_zero(static_site,
                                                   buckets[i].site, &slide)
                     : timer_slide_site(static_site, buckets[i].site, &slide);

        if (buckets[i].count <= 0)
            continue;
        if (ok != 0)
            continue;
        if (buckets[i].count > top_count)
        {
            second_count = top_count;
            top_count = buckets[i].count;
            top = i;
        }
        else if (buckets[i].count > second_count)
        {
            second_count = buckets[i].count;
        }
        if (made > 0 && buckets[i].count == made)
        {
            made_buckets++;
            made_idx = i;
        }
    }
    if (top < 0)
        return TIMER_SLIDE_NONE;

    if (made_buckets == 1 && made_idx >= 0 &&
        buckets[made_idx].count >= TIMER_SLIDE_MIN_COUNT)
    {
        unsigned long long slide;

        if (allow_zero)
            timer_slide_site_allow_zero(static_site, buckets[made_idx].site,
                                        &slide);
        else
            timer_slide_site(static_site, buckets[made_idx].site, &slide);
        *slide_out = slide;
        if (win_count_out)
            *win_count_out = buckets[made_idx].count;
        if (second_count_out)
            *second_count_out = second_count;
        return TIMER_SLIDE_OK;
    }
    if (top_count < TIMER_SLIDE_MIN_COUNT)
        return TIMER_SLIDE_TOO_FEW;
    if (top_count < TIMER_SLIDE_MARGIN * second_count)
        return TIMER_SLIDE_AMBIGUOUS;
    {
        unsigned long long slide;

        if (allow_zero)
            timer_slide_site_allow_zero(static_site, buckets[top].site, &slide);
        else
            timer_slide_site(static_site, buckets[top].site, &slide);
        *slide_out = slide;
        if (win_count_out)
            *win_count_out = top_count;
        if (second_count_out)
            *second_count_out = second_count;
    }
    return TIMER_SLIDE_OK;
}

static inline enum timer_slide_result
timer_slide_pick(unsigned long long static_site, int made,
                 const struct timer_slide_bucket *buckets, int n_buckets,
                 int overflow, unsigned long long *slide_out,
                 int *win_count_out, int *second_count_out)
{
    return timer_slide_pick_impl(static_site, made, buckets, n_buckets, overflow,
                                 0, slide_out, win_count_out, second_count_out);
}

static inline enum timer_slide_result
timer_slide_pick_allow_zero(unsigned long long static_site, int made,
                            const struct timer_slide_bucket *buckets,
                            int n_buckets, int overflow,
                            unsigned long long *slide_out,
                            int *win_count_out, int *second_count_out)
{
    return timer_slide_pick_impl(static_site, made, buckets, n_buckets, overflow,
                                 1, slide_out, win_count_out, second_count_out);
}

#endif /* TIMER_SLIDE_SCAN_H */
