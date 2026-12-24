/* SPDX-License-Identifier: MIT */
#include "support/trace_slide.h"

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/mman.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define TR TRACE_SLIDE_ROOT
#define TRACE_SLIDE_TRIGGER TR "/events/kmem/rss_stat/trigger"

int trace_slide_write_file(const char *path, const char *text)
{
    int fd = open(path, O_WRONLY | O_CLOEXEC);
    if (fd < 0)
        return -1;
    int r = (int)write(fd, text, strlen(text));
    int saved = r < 0 ? errno : 0;
    close(fd);
    if (r < 0)
    {
        errno = saved;
        return -1;
    }
    return 0;
}

int trace_slide_enable_event(const char *event_write)
{
    return trace_slide_write_file(TRACE_SLIDE_TRIGGER, event_write);
}

int trace_slide_disable_event(const char *event_write)
{
    return trace_slide_write_file(TRACE_SLIDE_TRIGGER, event_write);
}

int trace_slide_parse_kb(const char *s, unsigned long *out)
{
    unsigned long v = 0;

    while (*s == ' ' || *s == '\t')
        s++;
    if (*s < '0' || *s > '9')
        return -1;
    while (*s >= '0' && *s <= '9')
    {
        if (v > 100000000UL)
            return -1;
        v = v * 10 + (unsigned long)(*s - '0');
        s++;
    }
    while (*s == ' ' || *s == '\t' || *s == '\n' || *s == '\r')
        s++;
    if (*s)
        return -1;
    *out = v;
    return 0;
}

unsigned long trace_slide_prepare_buffer(int kb, int *write_rc)
{
    char want[32];
    char buf[64];
    int fd, rc, parsed = 0;
    ssize_t r = -1;
    unsigned long value = 0;

    snprintf(want, sizeof want, "%d", kb > 0 ? kb : TRACE_SLIDE_DEFAULT_KB);
    rc = trace_slide_write_file(TR "/buffer_size_kb", want);
    if (write_rc)
        *write_rc = rc;
    fd = open(TR "/buffer_size_kb", O_RDONLY | O_CLOEXEC);
    if (fd >= 0)
    {
        r = read(fd, buf, sizeof(buf) - 1);
        close(fd);
    }
    if (r > 0)
    {
        buf[r] = 0;
        parsed = trace_slide_parse_kb(buf, &value) == 0;
    }
    return parsed ? value : 0;
}

int trace_slide_clear(void)
{
    int fd = open(TR "/trace", O_WRONLY | O_TRUNC | O_CLOEXEC);
    if (fd < 0)
        return -1;
    close(fd);
    return 0;
}

int trace_slide_tracing_on(int on)
{
    return trace_slide_write_file(TR "/tracing_on", on ? "1" : "0");
}

void trace_slide_drain_cpu(int cpu)
{
    unsigned char tmp[65536];
    char path[128];
    int fd;

    snprintf(path, sizeof(path), TR "/per_cpu/cpu%d/trace_pipe_raw", cpu);
    fd = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0)
        return;
    while (read(fd, tmp, sizeof(tmp)) > 0)
        ;
    close(fd);
}

long trace_slide_read_cpu(int cpu, unsigned char *buf, size_t cap)
{
    char path[128];
    size_t tot = 0;
    int fd;

    snprintf(path, sizeof(path), TR "/per_cpu/cpu%d/trace_pipe_raw", cpu);
    fd = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0)
        return -1;
    while (tot < cap)
    {
        ssize_t r = read(fd, buf + tot, cap - tot);
        if (r <= 0)
            break;
        tot += (size_t)r;
    }
    close(fd);
    return (long)tot;
}


int trace_slide_prime_event(void)
{
    const size_t page = 4096;
    const size_t pages = 128;
    unsigned char *p;

    /* Generating rss_stat events is what arms the enable_event trigger for
     * kmem_cache_alloc (the trigger fires on the owning event).  Faulting
     * 128 fresh anonymous pages crosses the kernel's per-task RSS sync
     * threshold (64) and produces at least one rss_stat tracepoint. */
    p = (unsigned char *) mmap(NULL, page * pages, PROT_READ | PROT_WRITE,
                               MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED)
        return -1;
    for (size_t i = 0; i < pages; i++)
        p[i * page] = (unsigned char) i;
    (void) munmap(p, page * pages);
    return 0;
}

int trace_slide_timer_burst(int count)
{
    int made = 0;

    for (int i = 0; i < count; i++)
    {
        struct sigevent ev;
        timer_t t;

        memset(&ev, 0, sizeof(ev));
        ev.sigev_notify = SIGEV_NONE;
        if (timer_create(CLOCK_MONOTONIC, &ev, &t) != 0)
            break;
        made++;
    }
    return made;
}

static unsigned u32(const unsigned char *b, size_t o)
{
    unsigned v;
    memcpy(&v, b + o, 4);
    return v;
}

static unsigned long long u64(const unsigned char *b, size_t o)
{
    unsigned long long v;
    memcpy(&v, b + o, 8);
    return v;
}

static int is_kernel_ptr(unsigned long long v)
{
    return (v >> 48) == 0xffffULL;
}

int trace_slide_scan_sites(const unsigned char *b, size_t n, int pid,
                           uint64_t static_site,
                           const uint64_t *sizes, int n_sizes, int allow_zero,
                           struct timer_slide_bucket *buckets, int max_buckets,
                           int *n_buckets, int *overflow)
{
    int total = 0, nb = 0;

    *n_buckets = 0;
    *overflow = 0;
    if (!static_site)
        return 0;
    for (size_t i = 8; i + 40 <= n; i += 4)
    {
        unsigned long long site, ptr, slide;
        int k, found = 0, site_ok;

        if (u32(b, i - 4) != (unsigned)pid)
            continue;
        site = u64(b, i);
        if (!is_kernel_ptr(site))
            continue;
        site_ok = allow_zero
                      ? timer_slide_site_allow_zero(static_site, site, &slide)
                      : timer_slide_site(static_site, site, &slide);
        if (site_ok != 0)
            continue;
        ptr = u64(b, i + 8);
        if (!is_kernel_ptr(ptr))
            continue;
        if (sizes != NULL && n_sizes > 0)
        {
            int size_ok = 0;

            for (int s = 0; s < n_sizes; s++)
            {
                if (u64(b, i + 16) == sizes[s] ||
                    u64(b, i + 24) == sizes[s] ||
                    u64(b, i + 32) == sizes[s])
                {
                    size_ok = 1;
                    break;
                }
            }
            if (!size_ok)
                continue;
        }
        total++;
        for (k = 0; k < nb; k++)
            if (buckets[k].site == site)
            {
                buckets[k].count++;
                found = 1;
                break;
            }
        if (!found)
        {
            if (nb < max_buckets)
            {
                buckets[nb].site = site;
                buckets[nb].count = 1;
                nb++;
            }
            else
                *overflow = 1;
        }
    }
    *n_buckets = nb;
    return total;
}

int trace_slide_compute(uint64_t call_site, uint64_t link_base,
                        uint64_t static_offset, uint64_t kernel_phys_load,
                        uint64_t *text_slide_out, uint64_t *phys_slide_out)
{
    uint64_t static_site;
    unsigned long long slide;

    if (static_offset == 0 || (static_offset & 3) != 0)
        return -1;
    if (static_offset > UINT64_MAX - link_base)
        return -1;
    static_site = link_base + static_offset;
    if (timer_slide_site_allow_zero(static_site, call_site, &slide) != 0)
        return -1;
    if (text_slide_out)
        *text_slide_out = slide;
    if (phys_slide_out)
        *phys_slide_out =
            ((slide & 0x1fffffULL) - (kernel_phys_load & 0x1fffffULL)) & 0x1fffffULL;
    return 0;
}
