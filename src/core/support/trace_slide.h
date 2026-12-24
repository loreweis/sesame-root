/* SPDX-License-Identifier: MIT */
#ifndef GHOSTLOCK_SUPPORT_TRACE_SLIDE_H
#define GHOSTLOCK_SUPPORT_TRACE_SLIDE_H

/*
 * Shared tracefs runtime-slide leak primitives
 * (docs/analysis/phys-slide-oracle-plan.md): the raw tracefs file operations,
 * the timer_create burst, the raw kmem_cache_alloc record scanner and the pure
 * slide computation. Used by both the timer tool (src/timer/timer.c) and the
 * GhostLock KDP pre-W1 stage so the capture/parse routines exist once.
 */

#include <stddef.h>
#include <stdint.h>

#include "slide_scan.h"

#ifdef __cplusplus
extern "C" {
#endif

#define TRACE_SLIDE_ROOT "/sys/kernel/tracing"
#define TRACE_SLIDE_DEFAULT_KB 2048

/* Write `text` to a tracefs file opened O_WRONLY. 0 on success (any
 * non-negative write), -1 with errno preserved otherwise. */
int trace_slide_write_file(const char *path, const char *text);

/* Enable/disable an event through the kmem rss_stat trigger file, the only
 * path that works from the shell domain (the per-event enable files are
 * root:readtracefs). `event_write` is the full trigger line. Returns 0/-1. */
int trace_slide_enable_event(const char *event_write);
int trace_slide_disable_event(const char *event_write);

/* Strict parser for the buffer_size_kb readback: a single decimal integer
 * with optional surrounding whitespace. Returns 0 and fills *out on success. */
int trace_slide_parse_kb(const char *s, unsigned long *out);

/* Size the per-CPU ring buffers: write buffer_size_kb and read it back.
 * Returns the parsed readback in kB (0 when unreadable) and stores the write
 * result in *write_rc when non-NULL. */
unsigned long trace_slide_prepare_buffer(int kb, int *write_rc);

/* Reset the trace buffers through the only path that performs a reset (an
 * O_TRUNC open of the trace file; writes to it are a no-op stub). */
int trace_slide_clear(void);

/* Write "0"/"1" to tracing_on. Returns 0/-1. */
int trace_slide_tracing_on(int on);

/* Discard whatever is pending in one CPU's raw trace pipe (nonblocking). */
void trace_slide_drain_cpu(int cpu);

/* Read up to cap bytes from one CPU's trace_pipe_raw (O_NONBLOCK). Returns
 * the byte count, or -1 when the file cannot be opened. */
long trace_slide_read_cpu(int cpu, unsigned char *buf, size_t cap);

/* Fault 128 fresh anonymous pages, generating the rss_stat events that arm
 * an enable_event trigger for kmem_cache_alloc. Returns 0, or -1 on mmap
 * failure. */
int trace_slide_prime_event(void);

/* Create up to `count` SIGEV_NONE CLOCK_MONOTONIC timers; returns the number
 * that succeeded (one posix_timers_cache allocation each). */
int trace_slide_timer_burst(int count);

/*
 * Scan raw trace bytes for same-pid kmem_cache_alloc records.
 * Record layout: pid at [i-4], call_site at [i], ptr at [i+8], bytes_req at
 * [i+16], bytes_alloc at [i+24], and the 6.18-shifted copy at [i+32]. When
 * `sizes` is non-NULL, one of those three fields must equal an entry. Only
 * records whose site is a kernel pointer passing the page-aligned slide
 * invariant against `static_site` are bucketed (by full site); ptr must also
 * be a kernel pointer. Returns the candidate record count and fills the
 * buckets; sets *overflow when more distinct sites appear than max_buckets.
 */
int trace_slide_scan_sites(const unsigned char *b, size_t n, int pid,
                           uint64_t static_site,
                           const uint64_t *sizes, int n_sizes, int allow_zero,
                           struct timer_slide_bucket *buckets, int max_buckets,
                           int *n_buckets, int *overflow);

/*
 * Pure slide computation:
 *   text_slide = call_site - (link_base + static_offset)
 * validated by the arm64 invariant (page-aligned, < 2^52; an exact static-site
 * match yields slide 0 for an aligned boot), and
 *   phys_slide = ((text_slide & 0x1fffff) - (kernel_phys_load & 0x1fffff))
 *                mod 2 MiB.
 * Returns 0 and fills the outputs, -1 when the invariant fails. Either output
 * pointer may be NULL.
 */
int trace_slide_compute(uint64_t call_site, uint64_t link_base,
                        uint64_t static_offset, uint64_t kernel_phys_load,
                        uint64_t *text_slide_out, uint64_t *phys_slide_out);

#ifdef __cplusplus
}
#endif

#endif
