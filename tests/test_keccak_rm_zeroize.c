/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * test_keccak_rm_zeroize.c - the prover side of the Keccak round-match
 * engine wipes its heap scratch before freeing it.
 *
 * voleith_keccak_rm_forward_poly and voleith_keccak_rm_segment_poly work on
 * polynomials that hold, per state bit, the VOLE tag and (in the top
 * coefficient) the clear Keccak state: witness-determining data.  The engine
 * allocates nine arrays of them per segment and freed them as they were; the
 * state after round 4 could be read from the freed blocks after prove
 * returned.  The caller (proof/prover.c) wipes its own arrays of the same
 * kind.
 *
 * The test intercepts malloc and free, records every block the engine
 * allocates during a call, and requires for the unfailed call and for the
 * call with each of its allocations failing in turn:
 *   1. every recorded block is all zero when it is freed;
 *   2. every recorded block is freed (no leak on an error exit);
 *   3. the call with a failed allocation returns -1.
 *
 * The allocator is intercepted with the linker's --wrap mechanism (GNU ld; the
 * CMake target is gated to non-Apple hosts, like test_qs_alloc_fail_bit).
 * Serial calls only: the recorder is not thread-safe.
 */

#include "keccak_roundmatch.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* The real allocators, provided by the linker under --wrap. */
extern void *__real_malloc(size_t);
extern void __real_free(void *);

#define MAX_BLOCKS 64

static struct {
    void *p;
    size_t n;
} g_blk[MAX_BLOCKS];
static int g_nblk;         /* blocks recorded in this call */
static int g_recording;    /* record and check while set */
static long g_seen;        /* allocations seen while recording */
static long g_fail_at;     /* allocation to fail, -1 for none */
static int g_fired;        /* the injected failure happened */
static long g_freed;       /* recorded blocks freed */
static long g_dirty;       /* recorded blocks freed with a non-zero byte */
static size_t g_dirty_max; /* most non-zero bytes in one such block */
static int g_overflow;     /* more than MAX_BLOCKS blocks in a call */

void *
__wrap_malloc(size_t n)
{
    void *p;

    if (!g_recording)
        return __real_malloc(n);
    if (g_seen++ == g_fail_at) {
        g_fired = 1;
        return NULL;
    }
    p = __real_malloc(n);
    if (p != NULL) {
        if (g_nblk < MAX_BLOCKS) {
            g_blk[g_nblk].p = p;
            g_blk[g_nblk].n = n;
            g_nblk++;
        } else
            g_overflow = 1;
    }
    return p;
}

void
__wrap_free(void *p)
{
    if (g_recording && p != NULL) {
        for (int i = 0; i < g_nblk; i++) {
            const uint8_t *b = p;
            size_t nz = 0;

            if (g_blk[i].p != p)
                continue;
            for (size_t k = 0; k < g_blk[i].n; k++)
                nz += (b[k] != 0);
            g_freed++;
            if (nz != 0) {
                g_dirty++;
                if (nz > g_dirty_max)
                    g_dirty_max = nz;
            }
            g_blk[i].p = NULL;
            break;
        }
    }
    __real_free(p);
}

static void
record_begin(long fail_at)
{
    g_nblk = 0;
    g_seen = 0;
    g_fired = 0;
    g_freed = 0;
    g_dirty = 0;
    g_dirty_max = 0;
    g_overflow = 0;
    g_fail_at = fail_at;
    g_recording = 1;
}

static void
record_end(void)
{
    g_recording = 0;
    g_fail_at = -1;
}

static int test_count = 0;
static int pass_count = 0;

static void
check(const char *name, int cond)
{
    test_count++;
    if (cond)
        pass_count++;
    else
        printf("FAIL: %s\n", name);
}

typedef uint8_t rm_poly[KECCAK_RM_COEFFS][KECCAK_RM_ROW];

static rm_poly *g_al, *g_bl, *g_out;

static uint64_t g_rng = 0x9E3779B97F4A7C15ull;

static uint8_t
rnd(void)
{
    g_rng ^= g_rng << 13;
    g_rng ^= g_rng >> 7;
    g_rng ^= g_rng << 17;
    return (uint8_t)(g_rng >> 24);
}

/* Degree-1 lines: coefficient 0 a tag, coefficient 1 a bit. */
static void
fill_lines(rm_poly *l, unsigned int nb)
{
    for (unsigned int p = 0; p < VOLEITH_KECCAK_STATE_BITS; p++) {
        memset(l[p], 0, sizeof(rm_poly));
        for (unsigned int b = 0; b < nb; b++)
            l[p][0][b] = rnd();
        l[p][1][0] = (uint8_t)(rnd() & 1u);
    }
}

static int
call(int which, unsigned int lambda)
{
    if (which == 0)
        return voleith_keccak_rm_forward_poly(g_al, g_out, lambda);
    return voleith_keccak_rm_segment_poly(g_al, g_bl, 6u, g_out, lambda);
}

static void
sweep(const char *fn, int which, unsigned int lambda)
{
    long n, err = 0, dirty = 0, leaked = 0, noerr = 0;
    size_t dirty_max = 0;
    char name[160];
    int rc;

    record_begin(-1);
    rc = call(which, lambda);
    record_end();
    n = g_seen;

    snprintf(name, sizeof(name), "%s lambda %u: unfailed call succeeds", fn,
             lambda);
    check(name, rc == 0);
    snprintf(name, sizeof(name), "%s lambda %u: allocations recorded", fn,
             lambda);
    check(name, n > 0 && g_nblk == n && !g_overflow);
    printf("  %-34s lambda %u: %ld blocks, %ld freed non-zero (most "
           "non-zero bytes in one: %zu)\n",
           fn, lambda, n, g_dirty, g_dirty_max);
    snprintf(name, sizeof(name), "%s lambda %u: every block is freed", fn,
             lambda);
    check(name, g_freed == n);
    snprintf(name, sizeof(name),
             "%s lambda %u: every block is all zero when freed", fn, lambda);
    check(name, g_dirty == 0);

    for (long k = 0; k < n; k++) {
        record_begin(k);
        rc = call(which, lambda);
        record_end();
        if (!g_fired)
            continue;
        err++;
        if (rc == 0)
            noerr++;
        if (g_freed != g_nblk)
            leaked++;
        dirty += g_dirty;
        if (g_dirty_max > dirty_max)
            dirty_max = g_dirty_max;
    }
    snprintf(name, sizeof(name), "%s lambda %u: each allocation failed in turn",
             fn, lambda);
    check(name, err == n);
    snprintf(name, sizeof(name), "%s lambda %u: a failed allocation returns -1",
             fn, lambda);
    check(name, noerr == 0);
    snprintf(name, sizeof(name), "%s lambda %u: error exits free every block",
             fn, lambda);
    check(name, leaked == 0);
    snprintf(name, sizeof(name),
             "%s lambda %u: error exits free only zeroed blocks", fn, lambda);
    check(name, dirty == 0);
    if (dirty != 0)
        printf("  %-34s lambda %u: error exits: %ld blocks freed non-zero "
               "(most non-zero bytes in one: %zu)\n",
               fn, lambda, dirty, dirty_max);
}

int
main(void)
{
    static const unsigned int lambdas[3] = {128u, 192u, 256u};

    printf("=== Keccak round-match engine: scratch wiped before free ===\n");

    g_al = __real_malloc((size_t)VOLEITH_KECCAK_STATE_BITS * sizeof(rm_poly));
    g_bl = __real_malloc((size_t)VOLEITH_KECCAK_STATE_BITS * sizeof(rm_poly));
    g_out = __real_malloc((size_t)VOLEITH_KECCAK_STATE_BITS * sizeof(rm_poly));
    if (!g_al || !g_bl || !g_out) {
        check("scratch allocation", 0);
        return 1;
    }

    for (int i = 0; i < 3; i++) {
        fill_lines(g_al, lambdas[i] / 8u);
        fill_lines(g_bl, lambdas[i] / 8u);
        sweep("voleith_keccak_rm_forward_poly", 0, lambdas[i]);
        sweep("voleith_keccak_rm_segment_poly", 1, lambdas[i]);
    }

    __real_free(g_al);
    __real_free(g_bl);
    __real_free(g_out);
    printf("%d/%d tests passed\n", pass_count, test_count);
    return pass_count == test_count ? 0 : 1;
}
