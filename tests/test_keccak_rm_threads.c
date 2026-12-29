/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * test_keccak_rm_threads.c - the Keccak round-match engine may be entered
 * for the first time by several threads at once.
 *
 * The engine undoes theta with a 320 x 320 parity table.  The table was
 * built at first use into a process-global array, with an entry point for
 * pool users to build it up front on one thread.  Two application threads
 * that each made their first Keccak prove or verify at the same time ran two
 * builds over the same memory: the pivot search of one could run off the
 * work matrix the other had just cleared and the row swap wrote past both
 * arrays (a crash), or the table stayed wrong for the rest of the process (a
 * valid proof rejected).  The table is now a generated constant and the
 * engine has no writable state.
 *
 * This process has not used the engine when the threads start.  Each thread
 * computes the verifier-side and the prover-side value of one segment on
 * its own copies of the same inputs; all results must equal the ones
 * computed afterwards on one thread.  Before the change the test crashed or
 * failed in a fraction of its runs; under ThreadSanitizer it reported the
 * race in every run.
 *
 * A table left wrong for the rest of the process would give the same wrong
 * result in every thread and on the thread that computes the reference
 * afterwards, and comparing them would pass.  So the reference is also
 * compared with two recorded digests (FNV-1a, 64 bits, over the lambda / 8
 * bytes of every field element), which fix the expected values outside this
 * process.  The inputs come from the fixed generator below; the digests were
 * recorded from the library at commit 3a04110.
 */

#include "keccak_roundmatch.h"

#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define NTHREADS 8
#define LAMBDA 128u
#define NB (LAMBDA / 8u)

typedef uint8_t rm_poly[KECCAK_RM_COEFFS][KECCAK_RM_ROW];
typedef uint8_t rm_fld[KECCAK_RM_ROW];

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

/* One caller's buffers. */
typedef struct {
    rm_fld *qa, *qb, *fout;
    rm_poly *al, *bl, *pout;
    int rc_field, rc_poly;
} job_t;

static atomic_int g_go;
static uint8_t g_delta[KECCAK_RM_ROW];

static uint64_t g_rng = 0x9E3779B97F4A7C15ull;

static uint8_t
rnd(void)
{
    g_rng ^= g_rng << 13;
    g_rng ^= g_rng >> 7;
    g_rng ^= g_rng << 17;
    return (uint8_t)(g_rng >> 24);
}

/* Recorded results for the inputs main() generates (see the header). */
#define REF_FIELD_DIGEST 0xff8682343c1c36d0ull
#define REF_POLY_DIGEST 0xd3c21c1d1f715e55ull

static uint64_t
fnv1a(uint64_t h, const uint8_t *p, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        h ^= p[i];
        h *= 0x100000001b3ull;
    }
    return h;
}

static int
job_alloc(job_t *j)
{
    size_t n = VOLEITH_KECCAK_STATE_BITS;

    j->qa = calloc(n, sizeof(rm_fld));
    j->qb = calloc(n, sizeof(rm_fld));
    j->fout = calloc(n, sizeof(rm_fld));
    j->al = calloc(n, sizeof(rm_poly));
    j->bl = calloc(n, sizeof(rm_poly));
    j->pout = calloc(n, sizeof(rm_poly));
    j->rc_field = j->rc_poly = -2;
    return (j->qa && j->qb && j->fout && j->al && j->bl && j->pout) ? 0 : -1;
}

static void
job_free(job_t *j)
{
    free(j->qa);
    free(j->qb);
    free(j->fout);
    free(j->al);
    free(j->bl);
    free(j->pout);
}

static void
job_copy_inputs(job_t *dst, const job_t *src)
{
    size_t n = VOLEITH_KECCAK_STATE_BITS;

    memcpy(dst->qa, src->qa, n * sizeof(rm_fld));
    memcpy(dst->qb, src->qb, n * sizeof(rm_fld));
    memcpy(dst->al, src->al, n * sizeof(rm_poly));
    memcpy(dst->bl, src->bl, n * sizeof(rm_poly));
}

static void
job_run(job_t *j)
{
    j->rc_field = voleith_keccak_rm_segment_field(j->qa, j->qb, g_delta, 6u,
                                                  j->fout, LAMBDA);
    j->rc_poly =
        voleith_keccak_rm_segment_poly(j->al, j->bl, 6u, j->pout, LAMBDA);
}

static void *
thread_main(void *arg)
{
    /* Start together: the first use of the engine is concurrent. */
    while (!atomic_load(&g_go))
        ;
    job_run(arg);
    return NULL;
}

int
main(void)
{
    size_t n = VOLEITH_KECCAK_STATE_BITS;
    job_t ref, jobs[NTHREADS];
    pthread_t tid[NTHREADS];
    int started = 0, rcs_ok = 1, field_same = 1, poly_same = 1;
    int nonzero = 0;
    uint64_t hf = 0xcbf29ce484222325ull, hp = 0xcbf29ce484222325ull;

    printf("=== Keccak round-match engine: concurrent first use ===\n");

    if (job_alloc(&ref) != 0) {
        check("allocation", 0);
        return 1;
    }
    for (unsigned int b = 0; b < NB; b++)
        g_delta[b] = rnd();
    for (size_t p = 0; p < n; p++) {
        for (unsigned int b = 0; b < NB; b++) {
            ref.qa[p][b] = rnd();
            ref.qb[p][b] = rnd();
            ref.al[p][0][b] = rnd();
            ref.bl[p][0][b] = rnd();
        }
        ref.al[p][1][0] = (uint8_t)(rnd() & 1u);
        ref.bl[p][1][0] = (uint8_t)(rnd() & 1u);
    }
    for (int i = 0; i < NTHREADS; i++) {
        if (job_alloc(&jobs[i]) != 0) {
            check("allocation", 0);
            return 1;
        }
        job_copy_inputs(&jobs[i], &ref);
    }

    atomic_store(&g_go, 0);
    for (int i = 0; i < NTHREADS; i++)
        if (pthread_create(&tid[i], NULL, thread_main, &jobs[i]) == 0)
            started++;
    atomic_store(&g_go, 1);
    for (int i = 0; i < started; i++)
        pthread_join(tid[i], NULL);
    check("threads started", started == NTHREADS);

    /* The reference, on this thread, after the concurrent calls. */
    job_run(&ref);
    check("reference calls succeed", ref.rc_field == 0 && ref.rc_poly == 0);
    for (size_t p = 0; p < n && !nonzero; p++)
        for (unsigned int b = 0; b < NB; b++)
            if (ref.fout[p][b] != 0)
                nonzero = 1;
    check("reference result is not all zero", nonzero);
    for (size_t p = 0; p < n; p++) {
        hf = fnv1a(hf, ref.fout[p], NB);
        for (unsigned int k = 0; k < KECCAK_RM_COEFFS; k++)
            hp = fnv1a(hp, ref.pout[p][k], NB);
    }
    check("verifier-side reference equals the recorded digest",
          hf == REF_FIELD_DIGEST);
    check("prover-side reference equals the recorded digest",
          hp == REF_POLY_DIGEST);

    for (int i = 0; i < started; i++) {
        if (jobs[i].rc_field != 0 || jobs[i].rc_poly != 0)
            rcs_ok = 0;
        if (memcmp(jobs[i].fout, ref.fout, n * sizeof(rm_fld)) != 0)
            field_same = 0;
        if (memcmp(jobs[i].pout, ref.pout, n * sizeof(rm_poly)) != 0)
            poly_same = 0;
    }
    check("every concurrent call succeeds", rcs_ok);
    check("verifier-side results equal the reference in every thread",
          field_same);
    check("prover-side results equal the reference in every thread", poly_same);

    for (int i = 0; i < NTHREADS; i++)
        job_free(&jobs[i]);
    job_free(&ref);
    printf("%d/%d tests passed\n", pass_count, test_count);
    return pass_count == test_count ? 0 : 1;
}
