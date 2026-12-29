/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * test_rs_opener_v3_gf8.c - R1: the V5 designated opener under the FAEST v3 CRT
 * prover.
 *
 * rs_gf8 dispatches by params->vole_kind.  The opener's syndrome and less-than
 * constraints put the circuit at degree idx_bits or above (d=15 at lambda128,
 * d=17 at lambda256), which a v2 set does not prove (test_v2_degree_limit), so
 * the opener runs on v3 sets only.  This test signs + verifies a full opener
 * signature with the degree-7 (d7) node hash and records the proof sizes, and
 * checks that the same signature and the same signing inputs are refused on the
 * matching v2 set.  The opener KDF/OTP hash has one form, degree 7.
 *
 * Security-level pairing: the opener set carries its OWN lambda (QC-MDPC
 * strength), independent of the proof soundness lambda; a coherent config
 * matches them, so the 128-bit opener runs under em_128f_v3 and the 256-bit
 * opener under em_256f_v3.  Slow (full opener proofs; the lambda256 one takes
 * minutes).
 *
 * Also times voleith_rs_sign single-threaded (opts NULL) against a worker
 * pool at lambda128: the prover is single-threaded by default, so the pool is
 * the primary lever for sub-second opener signing.
 */

/*
 * POSIX.1-2001 for clock_gettime / CLOCK_MONOTONIC (wall time for the pool
 * A/B).  200112L rather than the older 199309L: on Darwin the 1993 level
 * predates snprintf entering POSIX and the headers hide it, breaking the
 * build on macOS; 200112L is a strict superset that still supplies the
 * monotonic clock and exposes snprintf.
 */
#define _POSIX_C_SOURCE 200112L

#include "rs_gf8.h"
#include "node_hash_vt.h"
#include "proof.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/*
 * VOLEITH_TEST_THREADS is defined by the build only when VOLEITH_THREADS is on
 * (the same switch that lets ichor link pthreads).  With it, the two
 * independent proofs run concurrently, one worker thread each,
 * and check() guards the shared tally with a mutex; without it (the serial,
 * pthread-free build) the proofs run inline and the guard is a no-op.
 */
#ifdef VOLEITH_TEST_THREADS
#include <pthread.h>
static pthread_mutex_t check_mutex = PTHREAD_MUTEX_INITIALIZER;
#define CHECK_LOCK() pthread_mutex_lock(&check_mutex)
#define CHECK_UNLOCK() pthread_mutex_unlock(&check_mutex)
#else
#define CHECK_LOCK() ((void)0)
#define CHECK_UNLOCK() ((void)0)
#endif

static int test_count;
static int pass_count;

/* Monotonic wall-clock milliseconds (threading speedup is wall, not CPU). */
static double
now_ms(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1e3 + (double)ts.tv_nsec / 1e6;
}

static void
check(const char *name, int cond)
{
    CHECK_LOCK();
    test_count++;
    if (cond)
        pass_count++;
    else
        printf("  FAIL: %s\n", name);
    CHECK_UNLOCK();
}

#define N_MEMBERS 4u
#define DEPTH_M 2u

/*
 * Build a 4-member opener ring (leaf = OWF(sk || id) via `vt`), seal member 0,
 * sign + verify under `params`.  On success writes the proof length to
 * *len_out.  Widths derive from the opener set (key_bytes = lambda/8) and the
 * node hash (node_bytes).  `tag` labels the checks.  pool_nthreads
 * == 0 signs single-threaded (opts NULL); pool_nthreads > 0 signs with a pool
 * of that fixed worker count (so the test's core footprint is bounded and
 * matches its CTest PROCESSORS declaration).  The
 * sign wall-time is written to *ms_out when non-NULL.  Asserts the proof signs
 * and verifies, that verifying it and signing the same inputs on the v2 set of
 * the same level both fail, and returns 0 on success.  When sig_out != NULL the signature
 * is transferred to it (caller frees) instead of freed here, so the caller can
 * compare proof bytes across worker counts.
 */
static int
opener_prove(const char *tag, voleith_rs_opener_argus_set_t set,
             const voleith_node_hash_vt *vt, const voleith_params_t *params,
             size_t *len_out, unsigned int pool_nthreads, double *ms_out,
             voleith_rs_sig_t *sig_out)
{
    const voleith_rs_opener_argus_params_t *op =
        voleith_rs_opener_argus_params(set);
    voleith_rs_ring_builder_t *b = NULL;
    voleith_rs_config_t cfg;
    voleith_rs_path_t path;
    voleith_rs_public_t pub;
    voleith_rs_sig_t sig = {NULL, 0};
    const uint8_t m[] = "R1 opener best-v2 vs best-v3";
    size_t m_len = sizeof(m) - 1u;
    size_t kb, W, Mlen, i;
    uint8_t *M = NULL, *sks = NULL, *ids = NULL, *sib = NULL, *root = NULL;
    uint8_t *s = NULL, *tagb = NULL, *rnd = NULL;
    uint32_t *support = NULL;
    voleith_rs_path_t *paths = NULL;
    char nm[160];
    int rc = -1, signed_ok = 0;

    if (op == NULL || vt == NULL) {
        check("opener set / vt available", 0);
        return -1;
    }
    kb = op->key_bytes; /* lambda/8: sk + id width */
    W = vt->node_bytes;
    Mlen = (size_t)(op->n0 - 1u) * op->block_bytes;

    M = malloc(Mlen ? Mlen : 1u);
    sks = malloc(N_MEMBERS * kb);
    ids = malloc(N_MEMBERS * kb);
    sib = malloc(N_MEMBERS * DEPTH_M * W);
    root = malloc(W);
    paths = calloc(N_MEMBERS, sizeof(*paths));
    support = malloc((size_t)op->t * sizeof(uint32_t));
    s = malloc(op->block_bytes);
    tagb = malloc(op->key_bytes);
    rnd = malloc(kb);
    if (!M || !sks || !ids || !sib || !root || !paths || !support || !s ||
        !tagb || !rnd) {
        check("alloc", 0);
        goto done;
    }
    for (i = 0; i < Mlen; i++)
        M[i] = (uint8_t)(0x9eu * (unsigned)i + 0x37u);
    for (i = 0; i < N_MEMBERS * kb; i++) {
        sks[i] = (uint8_t)(0x40u + i);
        ids[i] = (uint8_t)(0xA0u + i);
    }
    for (i = 0; i < kb; i++)
        rnd[i] = (uint8_t)(0x5Au + i);

    memset(&cfg, 0, sizeof(cfg));
    cfg.membership.tree_hash = vt;
    cfg.membership.sk_bytes = kb;
    cfg.membership.depth_m = DEPTH_M;
    cfg.enable_opener = 1;
    cfg.opener_set = set;
    cfg.opener_pk = M;
    cfg.opener_pk_bytes = Mlen;

    if (voleith_rs_opener_seal(&cfg, rnd, kb, ids, kb, support, s, tagb) != 0) {
        check("opener seal", 0);
        goto done;
    }
    if (voleith_rs_ring_build_init(&b, &cfg, N_MEMBERS, root, paths, sib) !=
        0) {
        check("ring build init", 0);
        goto done;
    }
    for (i = 0; i < N_MEMBERS; i++) {
        if (voleith_rs_ring_member_begin(b) != 0 ||
            voleith_rs_ring_member_set(b, VOLEITH_RS_LEAF_FIELD_SK,
                                       sks + i * kb, kb) != 0 ||
            voleith_rs_ring_member_set(b, VOLEITH_RS_LEAF_FIELD_ID,
                                       ids + i * kb, kb) != 0 ||
            voleith_rs_ring_member_end(b) != 0) {
            voleith_rs_ring_build_free(b);
            check("ring member add", 0);
            goto done;
        }
    }
    if (voleith_rs_ring_build_final(b) != 0) { /* consumes b */
        check("ring build final", 0);
        goto done;
    }

    memset(&path, 0, sizeof(path));
    path.membership = paths[0].membership;
    path.opener_support = support;
    path.commit_id = ids; /* leaf 0's id */
    memset(&pub, 0, sizeof(pub));
    pub.membership_root = root;
    pub.opener_s = s;
    pub.opener_tag_ct = tagb;

    snprintf(nm, sizeof(nm), "%s: sign", tag);
    {
        double t0 = now_ms();

        if (pool_nthreads > 0u) {
            voleith_threading_opts_t opts = {pool_nthreads, NULL};

            signed_ok = voleith_rs_sign(&sig, &cfg, params, sks, NULL, &path,
                                        &pub, m, m_len, &opts, NULL) == 0;
        } else {
            signed_ok = voleith_rs_sign(&sig, &cfg, params, sks, NULL, &path,
                                        &pub, m, m_len, NULL, NULL) == 0;
        }
        if (ms_out != NULL)
            *ms_out = now_ms() - t0;
    }

    check(nm, signed_ok);
    if (signed_ok) {
        snprintf(nm, sizeof(nm), "%s: verify accepts", tag);
        check(nm,
              voleith_rs_verify(&sig, &cfg, params, &pub, m, m_len, NULL) == 0);

        /* The opener is v3-only: the v2 set of the same level refuses the
         * signature at verify and the same inputs at sign. */
        {
            const voleith_params_t *v2 = (params == &voleith_params_em_256f_v3)
                                             ? &voleith_params_em_256f
                                             : &voleith_params_em_128f;
            voleith_rs_sig_t sig_v2 = {NULL, 0};

            snprintf(nm, sizeof(nm), "%s: verify on the v2 set rejected", tag);
            check(nm, voleith_rs_verify(&sig, &cfg, v2, &pub, m, m_len, NULL) ==
                          -1);
            snprintf(nm, sizeof(nm), "%s: sign on the v2 set rejected", tag);
            check(nm, voleith_rs_sign(&sig_v2, &cfg, v2, sks, NULL, &path, &pub,
                                      m, m_len, NULL, NULL) == -1);
            voleith_rs_sig_free(&sig_v2);
        }
        if (len_out != NULL)
            *len_out = sig.len;
        if (sig_out != NULL) {
            *sig_out = sig;  /* transfer ownership to the caller */
            sig.data = NULL; /* so the free below is a no-op */
            sig.len = 0;
        }
        rc = 0;
    }

done:
    voleith_rs_sig_free(&sig);
    free(M);
    free(sks);
    free(ids);
    free(sib);
    free(root);
    free(paths);
    free(support);
    free(s);
    free(tagb);
    free(rnd);
    return rc;
}

/*
 * One proof, run on its own worker thread.  The proofs of a batch (one per
 * lambda level) are mutually independent (disjoint
 * buffers, read-only const params / CRT tables), so they run concurrently; each
 * proof itself stays single-threaded.  Wall time is then the single longest
 * proof (the lambda256 one), not the serial sum, without depending on how well
 * the prover's internal pool scales (it tops out ~2x on these heavy circuits,
 * docs/BENCHMARKS.md).  The pooled path is reserved for the A/B block below.
 */
typedef struct {
    const char *tag;
    voleith_rs_opener_argus_set_t set;
    const voleith_node_hash_vt *vt;
    const voleith_params_t *params;
    size_t len;
    int ok;
} proof_job_t;

static void *
proof_worker(void *arg)
{
    proof_job_t *j = arg;

    j->ok = opener_prove(j->tag, j->set, j->vt, j->params, &j->len, 0u, NULL,
                         NULL) == 0;
    return NULL;
}

/*
 * Launch up to four independent jobs concurrently (one single-threaded worker
 * thread each) when VOLEITH_TEST_THREADS is on, else run them inline.  Peak
 * concurrency is bounded by n (<= the test's CTest PROCESSORS budget).
 */
static void
run_jobs(proof_job_t *jobs, unsigned int n)
{
    unsigned int i;

#ifdef VOLEITH_TEST_THREADS
    pthread_t th[4];
    int spawned[4] = {0, 0, 0, 0};

    for (i = 0; i < n; i++) {
        if (pthread_create(&th[i], NULL, proof_worker, &jobs[i]) == 0)
            spawned[i] = 1;
        else {
            check("proof thread spawn", 0);
            proof_worker(&jobs[i]); /* inline fallback on spawn failure */
        }
    }
    for (i = 0; i < n; i++)
        if (spawned[i])
            pthread_join(th[i], NULL);
#else
    for (i = 0; i < n; i++)
        proof_worker(&jobs[i]);
#endif
}

int
main(void)
{
    /*
     * NODE HASH = the membership tree hash (cfg.membership.tree_hash), chosen
     * for the level's collision resistance: lambda128 -> Hirose (32B, 2^128 CR;
     * AES-DM's ~2^64 CR is inadequate), lambda256 -> Grostl-512 (64B, 2^256 CR;
     * the only 256-bit-CR node hash).  v3 uses the d7 twin.
     *
     * OTP HASH = the opener KDF (support -> OTP key): AES-DM at lambda128,
     * Grostl-256 at lambda256, both on the degree-7 S-box form (the only one).
     */
    proof_job_t jobs[2] = {
        {"lambda128 v3 (d7 Hirose/em_128f_v3)",
         VOLEITH_RS_OPENER_ARGUS_SET_128_5, &voleith_node_hash_hirose_d7,
         &voleith_params_em_128f_v3, 0u, 0},
        {"lambda256 v3 (d7 Grostl-512/em_256f_v3)",
         VOLEITH_RS_OPENER_ARGUS_SET_256_5,
         &voleith_node_hash_grostl512_fixed_d7, &voleith_params_em_256f_v3, 0u,
         0},
    };

    printf("test_rs_opener_v3_gf8 (R1: designated opener on v3 sets)\n");

    run_jobs(jobs, 2u); /* the two independent proofs concurrently. */

    if (jobs[0].ok)
        printf("-- lambda128 opener (set 128_5), d7 Hirose/em_128f_v3: %zu "
               "bytes --\n",
               jobs[0].len);
    if (jobs[1].ok)
        printf("-- lambda256 opener (set 256_5), d7 Grostl-512/em_256f_v3: "
               "%zu bytes --\n",
               jobs[1].len);

    /*
     * Threading A/B at lambda128 (d7 Hirose under em_128f_v3): single-threaded
     * voleith_rs_sign vs the same call with a pool.  Runs after the concurrent
     * block has joined, so the whole test never exceeds its CTest PROCESSORS
     * budget (4): the pool is capped to 4 workers.  The proof bytes must be
     * byte-identical (the pool, incl. the threaded syndrome accumulate, is
     * output-invariant); only wall time differs.  This is the opener-proof
     * serial-vs-pooled byte check (the generic qs determinism test has no
     * syndrome; this one does, so it exercises the threaded syndrome fold).
     */
    {
        size_t len = 0;
        double ms_single = 0.0, ms_pool = 0.0;
        voleith_rs_sig_t sig_single = {NULL, 0}, sig_pool = {NULL, 0};

        printf("-- threading A/B (lambda128, d7 Hirose, em_128f_v3) --\n");
        opener_prove("single-thread", VOLEITH_RS_OPENER_ARGUS_SET_128_5,
                     &voleith_node_hash_hirose_d7, &voleith_params_em_128f_v3,
                     &len, 0u, &ms_single, &sig_single);
        opener_prove("pooled (4 workers)", VOLEITH_RS_OPENER_ARGUS_SET_128_5,
                     &voleith_node_hash_hirose_d7, &voleith_params_em_128f_v3,
                     &len, 4u, &ms_pool, &sig_pool);
        printf("   sign wall: single %.1f ms | pooled %.1f ms | speedup "
               "%.2fx\n",
               ms_single, ms_pool, ms_pool > 0.0 ? ms_single / ms_pool : 0.0);
        check("pooled opener proof byte-identical to single-threaded",
              sig_single.data != NULL && sig_pool.data != NULL &&
                  sig_single.len == sig_pool.len &&
                  memcmp(sig_single.data, sig_pool.data, sig_single.len) == 0);
        voleith_rs_sig_free(&sig_single);
        voleith_rs_sig_free(&sig_pool);
    }

    printf("\n%d/%d passed\n", pass_count, test_count);
    return (pass_count == test_count) ? 0 : 1;
}
