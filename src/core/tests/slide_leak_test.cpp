/* Host test for the shared runtime-slide leak primitives
 * (src/core/support/trace_slide.{h,c}, docs/analysis/phys-slide-oracle-plan.md):
 * the pure slide computation with the link base, the raw record scanner and
 * the zero-slide (aligned boot) acceptance. No tracefs or device access. */
#include "support/trace_slide.h"

#include <cstdio>
#include <cstring>
#include <vector>

namespace {
int failures;

void check(bool cond, const char *what)
{
    if (!cond) {
        std::fprintf(stderr, "FAIL: %s\n", what);
        ++failures;
    }
}

void put32(std::vector<unsigned char> &b, size_t off, unsigned value)
{
    std::memcpy(&b[off], &value, 4);
}

void put64(std::vector<unsigned char> &b, size_t off, unsigned long long value)
{
    std::memcpy(&b[off], &value, 8);
}

/* One kmem_cache_alloc raw record: pid at i-4, site at i, ptr at i+8, sizes at
 * i+16/24/32. The record occupies [i-4, i+40). */
void put_kmem_record(std::vector<unsigned char> &b, size_t i, int pid,
                     unsigned long long site, unsigned long long ptr,
                     unsigned long long req, unsigned long long alloc)
{
    put32(b, i - 4, static_cast<unsigned>(pid));
    put64(b, i, site);
    put64(b, i + 8, ptr);
    put64(b, i + 16, req);
    put64(b, i + 24, alloc);
    put64(b, i + 32, 0);
}
} // namespace

int main()
{
    /* --- parse_kb -------------------------------------------------------- */
    {
        unsigned long v = 0;
        check(trace_slide_parse_kb("2048\n", &v) == 0 && v == 2048, "parse_kb");
        check(trace_slide_parse_kb("  4096  ", &v) == 0 && v == 4096, "parse_kb spaces");
        check(trace_slide_parse_kb("1 (expanded: 1408)", &v) != 0,
              "parse_kb unexpanded text rejected");
        check(trace_slide_parse_kb("X", &v) != 0, "parse_kb heterogeneous rejected");
    }

    /* --- compute: the F956B shape ---------------------------------------- */
    {
        const unsigned long long link_base = 0xffffffc008000000ULL;
        const unsigned long long offset = 0x193464ULL;
        const unsigned long long load = 0xa8000000ULL;
        const unsigned long long slide = 0x40000000ULL | 0x1f0000ULL;
        const unsigned long long call_site = link_base + offset + slide;
        uint64_t text = 0, phys = 0;

        check(trace_slide_compute(call_site, link_base, offset, load, &text,
                                  &phys) == 0,
              "compute F956B");
        check(text == slide, "compute F956B text slide");
        check(phys == 0x1f0000ULL, "compute F956B phys slide");
    }

    /* --- compute: aligned boot, slide 0 ---------------------------------- */
    {
        const unsigned long long link_base = 0xffffffc080000000ULL;
        const unsigned long long offset = 0x1e3a38ULL;
        const unsigned long long load = 0x40000000ULL;
        uint64_t text = 1, phys = 1;

        check(trace_slide_compute(link_base + offset, link_base, offset, load,
                                  &text, &phys) == 0,
              "compute aligned boot");
        check(text == 0 && phys == 0, "compute aligned boot zero");
    }

    /* --- compute: non-2 MiB-aligned profile load ------------------------- */
    {
        const unsigned long long link_base = 0xffffffc080000000ULL;
        const unsigned long long offset = 0x1000ULL;
        const unsigned long long load = 0x40080000ULL; /* low21 = 0x80000 */
        const unsigned long long slide = 0x20000000ULL | 0x0ULL;
        uint64_t text = 1, phys = 1;

        check(trace_slide_compute(link_base + offset + slide, link_base,
                                  offset, load, &text, &phys) == 0,
              "compute unaligned profile load");
        check(text == slide, "compute unaligned text slide");
        check(phys == 0x180000ULL, "compute unaligned phys slide");
    }

    /* --- compute: invariant refusals ------------------------------------- */
    {
        const unsigned long long link_base = 0xffffffc080000000ULL;
        const unsigned long long offset = 0x1000ULL;
        uint64_t text = 0, phys = 0;

        check(trace_slide_compute(link_base + offset - 0x1000, link_base,
                                  offset, 0x40000000ULL, &text, &phys) != 0,
              "compute below static site");
        check(trace_slide_compute(link_base + offset + 0x1001, link_base,
                                  offset, 0x40000000ULL, &text, &phys) != 0,
              "compute non-page-aligned slide");
        check(trace_slide_compute(link_base + offset + (1ULL << 52), link_base,
                                  offset, 0x40000000ULL, &text, &phys) != 0,
              "compute 2^52 bound");
        check(trace_slide_compute(link_base + offset, link_base, 0,
                                  0x40000000ULL, &text, &phys) != 0,
              "compute zero static offset");
        check(trace_slide_compute(link_base + offset + 0x1000, link_base, 0x1002,
                                  0x40000000ULL, &text, &phys) != 0,
              "compute unaligned static offset");
    }

    /* --- scan: pid / pointer / invariant filters ------------------------- */
    {
        const unsigned long long link_base = 0xffffffc080000000ULL;
        const unsigned long long offset = 0x2000ULL;
        const unsigned long long load = 0x40000000ULL;
        const unsigned long long static_site = link_base + offset;
        const unsigned long long slide = 0x10000000ULL | 0x80000ULL;
        const unsigned long long site = static_site + slide;
        const int pid = 4242;
        const unsigned long long kptr = 0xffffff8040000000ULL;
        const size_t record = 52; /* i-4 .. i+40 spans 44 bytes; keep aligned */
        const size_t count = 6;
        std::vector<unsigned char> b(count * record + 16, 0);

        put_kmem_record(b, 8, pid, site, kptr, 264, 272);                /* hit */
        put_kmem_record(b, 8 + record, pid + 1, site, kptr, 264, 272);   /* pid */
        put_kmem_record(b, 8 + 2 * record, pid, site, 0x1234, 264, 272); /* ptr */
        put_kmem_record(b, 8 + 3 * record, pid, site + 0x101, kptr, 264,
                        272);                                           /* align */
        /* A second valid site (same slide? no: different page delta). */
        const unsigned long long site2 = static_site + slide + 0x20000ULL;
        put_kmem_record(b, 8 + 4 * record, pid, site2, kptr, 264, 272);
        /* Exact static-site record (slide 0), only kept with allow_zero. */
        put_kmem_record(b, 8 + 5 * record, pid, static_site, kptr, 264, 272);

        struct timer_slide_bucket buckets[TIMER_SLIDE_MAX_BUCKETS] = {};
        int nb = 0, overflow = 0;
        const int total = trace_slide_scan_sites(
                b.data(), b.size(), pid, static_site, nullptr, 0, 0, buckets,
                TIMER_SLIDE_MAX_BUCKETS, &nb, &overflow);
        check(total == 2 && nb == 2 && !overflow, "scan strict filters");
        check(buckets[0].site == site && buckets[0].count == 1, "scan bucket 0");
        check(buckets[1].site == site2 && buckets[1].count == 1, "scan bucket 1");

        /* allow_zero admits the exact static-site record. */
        nb = 0;
        overflow = 0;
        const int total_zero = trace_slide_scan_sites(
                b.data(), b.size(), pid, static_site, nullptr, 0, 1, buckets,
                TIMER_SLIDE_MAX_BUCKETS, &nb, &overflow);
        check(total_zero == 3 && nb == 3, "scan allow_zero");
        bool zero_seen = false;
        for (int k = 0; k < nb; k++) {
            if (buckets[k].site == static_site && buckets[k].count == 1)
                zero_seen = true;
        }
        check(zero_seen, "scan allow_zero keeps the static site");

        /* Size filter: only records whose size field matches are kept. */
        const uint64_t sizes[] = {264};
        nb = 0;
        overflow = 0;
        const int total_size = trace_slide_scan_sites(
                b.data(), b.size(), pid, static_site, sizes, 1, 0, buckets,
                TIMER_SLIDE_MAX_BUCKETS, &nb, &overflow);
        check(total_size == 2, "scan size filter matches");
        const uint64_t wrong_size[] = {999};
        nb = 0;
        overflow = 0;
        check(trace_slide_scan_sites(b.data(), b.size(), pid, static_site,
                                     wrong_size, 1, 0, buckets,
                                     TIMER_SLIDE_MAX_BUCKETS, &nb, &overflow) == 0,
              "scan size filter excludes all");

        /* Bucket overflow fails closed. */
        nb = 0;
        overflow = 0;
        struct timer_slide_bucket small[1] = {};
        (void) trace_slide_scan_sites(b.data(), b.size(), pid, static_site,
                                      nullptr, 0, 0, small, 1, &nb, &overflow);
        check(overflow == 1 && nb == 1, "scan bucket overflow");

        /* The picker accepts the exact static site only with allow_zero. */
        struct timer_slide_bucket zero_bucket[1] = {};
        zero_bucket[0].site = static_site;
        zero_bucket[0].count = 8;
        unsigned long long picked = 1;
        int win = 0, second = 0;
        check(timer_slide_pick_allow_zero(static_site, 8, zero_bucket, 1, 0,
                                          &picked, &win, &second) ==
                      TIMER_SLIDE_OK &&
                  picked == 0 && win == 8,
              "pick allow_zero slide 0");
        check(timer_slide_pick(static_site, 8, zero_bucket, 1, 0, &picked,
                               &win, &second) == TIMER_SLIDE_NONE,
              "pick strict rejects slide 0");

        (void) load;
    }

    if (failures) {
        std::fprintf(stderr, "%d failure(s)\n", failures);
        return 1;
    }
    std::printf("slide_leak_test: ok\n");
    return 0;
}
