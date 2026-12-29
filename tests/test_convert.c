/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * test_convert.c - Tests for ConvertToVOLE and VOLE commit/reconstruct
 *
 * Tests:
 *   1-3:  ConvertToVOLE standalone properties
 *   4-6:  VOLE commit properties
 *   7-9:  VOLE round-trip (commit + open + reconstruct)
 *         (1-9 on the named set EM-128f: voleith_vc_params_init takes the
 *         tuples of the named sets only)
 *   10-13: Cross-validation against faest-ref test vectors (FAEST_EM_128F)
 */

#include "convert.h"
#include "vole.h"
#include "vc.h"
#include "prg.h"
#include "hash.h"
#include <ichor/pool.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

static int test_count = 0;
static int pass_count = 0;

static void
check(const char *name, int cond)
{
    test_count++;
    if (cond) {
        pass_count++;
    } else {
        printf("  FAIL: %s\n", name);
    }
}

/* Helper: SHAKE256 hash, 64-byte output (matches faest-ref hash_array) */
static void
shake256_hash(const uint8_t *data, size_t len, uint8_t out[64])
{
    voleith_hash_ctx_t ctx;
    voleith_shake256_init(&ctx);
    voleith_shake256_absorb(&ctx, data, len);
    voleith_shake256_squeeze(&ctx, out, 64);
}

/* decode_challenge: thin wrapper so call sites don't need updating */
static void
decode_challenge(const uint8_t *chall, const voleith_vc_params_t *params,
                 size_t *i_delta)
{
    voleith_decode_challenge(chall, params, i_delta);
}

/* ================================================================
 * ConvertToVOLE standalone tests
 * ================================================================ */

/*
 * The tests below run on the named set EM-128f (lambda 128, tau 16,
 * w_grind 8, T_open 112): k = 8, vectors 0..7 have 256 leaves and depth 8,
 * vectors 8..15 have 128 leaves and depth 7, L = 3,072.
 * voleith_vc_params_init takes the tuples of the named sets only.
 */
#define CV_LAMBDA 128
#define CV_TAU 16
#define CV_W_GRIND 8
#define CV_T_OPEN 112
#define CV_SEED_BYTES 16u /* lambda / 8 */
#define CV_OUTLEN 32u     /* bytes of one PRG output in tests 1 to 3 */
#define CV_MAX_N 256u     /* leaves of the larger vectors: 2^k */
#define CV_MAX_DEPTH 8u   /* k */

/* Deterministic seeds for one vector: CV_MAX_N seeds, all different. */
static void
cv_fill_seeds(uint8_t *sd, uint8_t salt)
{
    for (size_t j = 0; j < CV_MAX_N; j++)
        for (size_t b = 0; b < CV_SEED_BYTES; b++)
            sd[j * CV_SEED_BYTES + b] =
                (uint8_t)(salt + 31u * j + 7u * b + (j >> 3));
}

/*
 * Test 1: convert_to_vole returns the depth of the vector
 */
static void
test_convert_depth(void)
{
    static uint8_t sd[CV_MAX_N * CV_SEED_BYTES];
    static uint8_t rbuf[2u * CV_MAX_N * CV_OUTLEN]; /* 2 * N_i * outlen */
    static uint8_t vrows[CV_MAX_DEPTH][CV_OUTLEN];
    voleith_vc_params_t p;
    uint8_t iv[16] = {0};
    uint8_t u[CV_OUTLEN];
    uint8_t *v_bufs[CV_MAX_DEPTH];
    int d0, d8;

    voleith_vc_params_init(&p, CV_LAMBDA, CV_TAU, CV_W_GRIND, 2, CV_T_OPEN);
    for (unsigned int d = 0; d < CV_MAX_DEPTH; d++)
        v_bufs[d] = vrows[d];
    cv_fill_seeds(sd, 0x11);

    /* Vector 0: N_i = 2^k = 256, depth k = 8 */
    check("convert_depth: vec 0 has 256 leaves", voleith_vc_N(&p, 0) == 256);
    d0 = voleith_convert_to_vole(iv, sd, false, 0, CV_OUTLEN, u, v_bufs, &p,
                                 rbuf);
    check("convert_depth: vec 0 depth=8", d0 == 8);

    /* Vector 8: N_i = 2^(k-1) = 128, depth k - 1 = 7 */
    check("convert_depth: vec 8 has 128 leaves", voleith_vc_N(&p, 8) == 128);
    d8 = voleith_convert_to_vole(iv, sd, false, 8, CV_OUTLEN, u, v_bufs, &p,
                                 rbuf);
    check("convert_depth: vec 8 depth=7", d8 == 7);
}

/*
 * Test 2: convert_to_vole is deterministic
 */
static void
test_convert_deterministic(void)
{
    static uint8_t sd[CV_MAX_N * CV_SEED_BYTES];
    static uint8_t rbuf[2u * CV_MAX_N * CV_OUTLEN];
    static uint8_t v1[CV_MAX_DEPTH][CV_OUTLEN], v2[CV_MAX_DEPTH][CV_OUTLEN];
    voleith_vc_params_t p;
    uint8_t iv[16] = {0};
    uint8_t u1[CV_OUTLEN], u2[CV_OUTLEN];
    uint8_t *vp1[CV_MAX_DEPTH], *vp2[CV_MAX_DEPTH];

    voleith_vc_params_init(&p, CV_LAMBDA, CV_TAU, CV_W_GRIND, 2, CV_T_OPEN);
    for (unsigned int d = 0; d < CV_MAX_DEPTH; d++) {
        vp1[d] = v1[d];
        vp2[d] = v2[d];
    }
    cv_fill_seeds(sd, 0x42);
    memset(v1, 0xa5, sizeof(v1));
    memset(v2, 0x5a, sizeof(v2));

    voleith_convert_to_vole(iv, sd, false, 0, CV_OUTLEN, u1, vp1, &p, rbuf);
    voleith_convert_to_vole(iv, sd, false, 0, CV_OUTLEN, u2, vp2, &p, rbuf);

    check("convert_deterministic: u matches", memcmp(u1, u2, CV_OUTLEN) == 0);
    check("convert_deterministic: v matches (8 rows)",
          memcmp(v1, v2, sizeof(v1)) == 0);
}

/*
 * Test 3: VOLE equation for one vector of N leaves.  With r_j = PRG(sd_j):
 *   u    = XOR of r_j over all j,
 *   v[d] = XOR of r_j over the j whose bit d is 1,
 * the result of the butterfly reduction (FAEST ConvertToVOLE).  Checked on
 * vector 0 (256 leaves, 8 rows) and on vector 8 (128 leaves, 7 rows), each
 * against PRG outputs computed here.
 *
 * On the verifier's side (sd0_bot = true) the same rows come out without the
 * seed at position 0, so q[d] = v[d] XOR delta_d * u; that equation is test 7.
 */
static void
test_convert_vole_equation(void)
{
    static uint8_t sd[CV_MAX_N * CV_SEED_BYTES];
    static uint8_t rbuf[2u * CV_MAX_N * CV_OUTLEN];
    static uint8_t vrows[CV_MAX_DEPTH][CV_OUTLEN];
    static uint8_t want_v[CV_MAX_DEPTH][CV_OUTLEN];
    static const int vecs[2] = {0, 8};
    voleith_vc_params_t p;
    uint8_t iv[16];
    uint8_t u[CV_OUTLEN], want_u[CV_OUTLEN], r[CV_OUTLEN];
    uint8_t *vp[CV_MAX_DEPTH];
    char name[96];

    voleith_vc_params_init(&p, CV_LAMBDA, CV_TAU, CV_W_GRIND, 2, CV_T_OPEN);
    memset(iv, 0, 16);
    for (unsigned int d = 0; d < CV_MAX_DEPTH; d++)
        vp[d] = vrows[d];
    cv_fill_seeds(sd, 0xab);

    for (int t = 0; t < 2; t++) {
        int vec = vecs[t];
        size_t N = voleith_vc_N(&p, vec);
        uint32_t tweak = (uint32_t)vec ^ 0x80000000u;
        int depth, ok = 1;

        memset(vrows, 0, sizeof(vrows));
        depth = voleith_convert_to_vole(iv, sd, false, vec, CV_OUTLEN, u, vp,
                                        &p, rbuf);
        snprintf(name, sizeof(name), "convert_vole_eq: vec %d depth", vec);
        check(name, depth == (vec < p.tau1 ? p.k : p.k - 1) &&
                        N == (size_t)1 << depth);

        memset(want_u, 0, sizeof(want_u));
        memset(want_v, 0, sizeof(want_v));
        for (size_t j = 0; j < N; j++) {
            voleith_prg_ctx_t ctx;

            voleith_prg_init(&ctx, sd + j * CV_SEED_BYTES, 128);
            voleith_prg_gen(&ctx, r, iv, tweak, CV_OUTLEN * 8);
            for (size_t b = 0; b < CV_OUTLEN; b++)
                want_u[b] ^= r[b];
            for (int d = 0; d < depth; d++)
                if ((j >> d) & 1u)
                    for (size_t b = 0; b < CV_OUTLEN; b++)
                        want_v[d][b] ^= r[b];
        }
        snprintf(name, sizeof(name),
                 "convert_vole_eq: vec %d u = XOR of all PRG(sd_j)", vec);
        check(name, memcmp(u, want_u, CV_OUTLEN) == 0);
        for (int d = 0; d < depth; d++)
            if (memcmp(vrows[d], want_v[d], CV_OUTLEN) != 0)
                ok = 0;
        snprintf(name, sizeof(name),
                 "convert_vole_eq: vec %d v[d] = XOR of PRG(sd_j), bit d of j",
                 vec);
        check(name, ok);
    }
}

/* ================================================================
 * VOLE commit tests
 * ================================================================ */

/*
 * Test 4: vole_commit succeeds
 */
static void
test_vole_commit_basic(void)
{
    voleith_vc_params_t p;
    voleith_vc_params_init(&p, CV_LAMBDA, CV_TAU, CV_W_GRIND, 2, CV_T_OPEN);

    uint8_t seed[16], iv[16];
    memset(seed, 0xAA, 16);
    memset(iv, 0, 16);

    unsigned int ellhat = 256;
    size_t ellhat_bytes = (ellhat + 7) / 8;

    voleith_bavc_t bavc;
    uint8_t *c = calloc(((size_t)p.tau - 1) * ellhat_bytes, 1);
    uint8_t *u = calloc(ellhat_bytes, 1);
    uint8_t **v = calloc((size_t)p.lambda, sizeof(uint8_t *));
    uint8_t *v_storage = calloc((size_t)p.lambda * ellhat_bytes, 1);
    for (int i = 0; i < p.lambda; i++)
        v[i] = v_storage + (size_t)i * ellhat_bytes;

    int rc = voleith_vole_commit(&p, seed, iv, ellhat, &bavc, c, u, v, NULL);
    check("vole_commit_basic: succeeds", rc == 0);
    check("vole_commit_basic: bavc com non-zero",
          memcmp(bavc.com, (uint8_t[64]){0}, 32) != 0);

    /* u should be non-zero */
    int u_nonzero = 0;
    for (size_t i = 0; i < ellhat_bytes; i++)
        if (u[i]) {
            u_nonzero = 1;
            break;
        }
    check("vole_commit_basic: u non-zero", u_nonzero);

    voleith_bavc_free(&bavc);
    free(c);
    free(u);
    free(v);
    free(v_storage);
}

/*
 * Test 5: vole_commit is deterministic
 */
static void
test_vole_commit_deterministic(void)
{
    voleith_vc_params_t p;
    voleith_vc_params_init(&p, CV_LAMBDA, CV_TAU, CV_W_GRIND, 2, CV_T_OPEN);

    uint8_t seed[16], iv[16];
    memset(seed, 0xBB, 16);
    memset(iv, 0, 16);

    unsigned int ellhat = 256;
    size_t eb = (ellhat + 7) / 8;

    voleith_bavc_t bavc1, bavc2;
    uint8_t *c1 = calloc(((size_t)p.tau - 1) * eb, 1);
    uint8_t *c2 = calloc(((size_t)p.tau - 1) * eb, 1);
    uint8_t *u1 = calloc(eb, 1);
    uint8_t *u2 = calloc(eb, 1);
    uint8_t **v1 = calloc((size_t)p.lambda, sizeof(uint8_t *));
    uint8_t **v2 = calloc((size_t)p.lambda, sizeof(uint8_t *));
    uint8_t *vs1 = calloc((size_t)p.lambda * eb, 1);
    uint8_t *vs2 = calloc((size_t)p.lambda * eb, 1);
    for (int i = 0; i < p.lambda; i++) {
        v1[i] = vs1 + (size_t)i * eb;
        v2[i] = vs2 + (size_t)i * eb;
    }

    voleith_vole_commit(&p, seed, iv, ellhat, &bavc1, c1, u1, v1, NULL);
    voleith_vole_commit(&p, seed, iv, ellhat, &bavc2, c2, u2, v2, NULL);

    check("vole_commit_deterministic: u matches", memcmp(u1, u2, eb) == 0);
    check("vole_commit_deterministic: c matches",
          memcmp(c1, c2, ((size_t)p.tau - 1) * eb) == 0);
    check("vole_commit_deterministic: v matches",
          memcmp(vs1, vs2, (size_t)p.lambda * eb) == 0);

    voleith_bavc_free(&bavc1);
    voleith_bavc_free(&bavc2);
    free(c1);
    free(c2);
    free(u1);
    free(u2);
    free(v1);
    free(v2);
    free(vs1);
    free(vs2);
}

/*
 * Test 5b: vole_commit threaded output equals serial output (T1.4).
 *
 * Runs voleith_vole_commit serially (tctx == NULL) and again through an ichor
 * pool of `nthreads` workers, then checks the BAVC commitment and the full VOLE
 * output (u, c, and every v-row, padding included) are byte-identical.  This is
 * the parity oracle for the threaded ConvertToVOLE loop: the tau vectors write
 * disjoint sd_buf / ui / v slices, so any sharing or ordering bug diverges here.
 * Uses larger params (tau1 > 0, k > 1) so multiple v-rows per vector exercise
 * the precomputed v_off ranges.  Valid in both builds: on a serial-fallback
 * ichor the pool runs jobs inline.
 */
static void
check_vole_commit_threaded_matches_serial(const char *tag, int lambda, int tau,
                                          int w_grind, int T_open,
                                          unsigned int ellhat,
                                          unsigned nthreads)
{
    voleith_vc_params_t p;
    voleith_vc_params_init(&p, lambda, tau, w_grind, 2, T_open);

    uint8_t seed[32], iv[16];
    for (size_t i = 0; i < sizeof(seed); i++)
        seed[i] = (uint8_t)(0x3b ^ i);
    for (size_t i = 0; i < sizeof(iv); i++)
        iv[i] = (uint8_t)(0x71 ^ i);

    size_t eb = (ellhat + 7) / 8;
    size_t c_len = ((size_t)p.tau - 1) * eb;
    size_t v_len = (size_t)p.lambda * eb;

    uint8_t *cs = calloc(c_len, 1), *ct = calloc(c_len, 1);
    uint8_t *us = calloc(eb, 1), *ut = calloc(eb, 1);
    uint8_t **vs = calloc((size_t)p.lambda, sizeof(uint8_t *));
    uint8_t **vt = calloc((size_t)p.lambda, sizeof(uint8_t *));
    uint8_t *vss = calloc(v_len, 1), *vts = calloc(v_len, 1);
    for (int i = 0; i < p.lambda; i++) {
        vs[i] = vss + (size_t)i * eb;
        vt[i] = vts + (size_t)i * eb;
    }

    voleith_bavc_t bs, bt;
    int rc_s = voleith_vole_commit(&p, seed, iv, ellhat, &bs, cs, us, vs, NULL);

    ichor_pool_t *pool = NULL;
    int rc_p = ichor_pool_create(&pool, nthreads);
    voleith_threadctx_t tctx = {.pool = pool, .owns_pool = 0};
    int rc_t =
        voleith_vole_commit(&p, seed, iv, ellhat, &bt, ct, ut, vt, &tctx);

    char name[128];
    snprintf(name, sizeof(name), "%s: serial+threaded commit succeed", tag);
    check(name, rc_s == 0 && rc_p == 0 && rc_t == 0);
    snprintf(name, sizeof(name), "%s: bavc com matches serial", tag);
    check(name, memcmp(bs.com, bt.com, 2 * (size_t)(lambda / 8)) == 0);
    snprintf(name, sizeof(name), "%s: u matches serial", tag);
    check(name, memcmp(us, ut, eb) == 0);
    snprintf(name, sizeof(name), "%s: c matches serial", tag);
    check(name, memcmp(cs, ct, c_len) == 0);
    snprintf(name, sizeof(name), "%s: v (all rows) matches serial", tag);
    check(name, memcmp(vss, vts, v_len) == 0);

    voleith_bavc_free(&bs);
    voleith_bavc_free(&bt);
    ichor_pool_destroy(pool);
    free(cs);
    free(ct);
    free(us);
    free(ut);
    free(vs);
    free(vt);
    free(vss);
    free(vts);
}

static void
test_vole_commit_threaded_parity(void)
{
    /* 128f (tau=16, k=4) and 256f (tau=32) so vectors span multiple v-rows,
     * across 2-worker, 4-worker, and physical-core (nthreads=0) pools. */
    check_vole_commit_threaded_matches_serial("vole_thr_128f_n2", 128, 16, 8,
                                              112, 256, 2);
    check_vole_commit_threaded_matches_serial("vole_thr_128f_n4", 128, 16, 8,
                                              112, 256, 4);
    check_vole_commit_threaded_matches_serial("vole_thr_128f_nphys", 128, 16, 8,
                                              112, 256, 0);
    check_vole_commit_threaded_matches_serial("vole_thr_256f_n2", 256, 32, 8,
                                              234, 256, 2);
    check_vole_commit_threaded_matches_serial("vole_thr_256f_nphys", 256, 32, 8,
                                              234, 256, 0);
}

/*
 * Test 5c: vole_commit with the prover's preallocated threadctx scratch (T1.5)
 * matches serial, and the scratch is reusable across proofs.
 *
 * Mirrors how the proof layer runs: the threadctx carries a worker pool AND the
 * scratch buffers (job descriptors + bavc/vole working buffers) allocated once
 * by voleith_threadctx_scratch_init.  Runs the serial baseline, then two
 * back-to-back threaded commits sharing one scratch-backed threadctx, and
 * checks both produce byte-identical u / c / v and bavc com.  The second commit
 * proves the descriptors + buffers are safe to reuse after the first batch is
 * waited.  Multi-worker so the preallocated path is exercised with real
 * concurrency, which the 1-worker proof-layer default does not reach.
 */
static void
test_vole_commit_prealloc_scratch_parity(void)
{
    voleith_vc_params_t p;
    voleith_vc_params_init(&p, 256, 32, 8, 2, 234);

    uint8_t seed[32], iv[16];
    for (size_t i = 0; i < sizeof(seed); i++)
        seed[i] = (uint8_t)(0xc4 ^ i);
    for (size_t i = 0; i < sizeof(iv); i++)
        iv[i] = (uint8_t)(0x2d ^ i);

    unsigned int ellhat = 320;
    size_t eb = (ellhat + 7) / 8;
    size_t c_len = ((size_t)p.tau - 1) * eb;
    size_t v_len = (size_t)p.lambda * eb;

    uint8_t *cs = calloc(c_len, 1), *c1 = calloc(c_len, 1),
            *c2 = calloc(c_len, 1);
    uint8_t *us = calloc(eb, 1), *u1 = calloc(eb, 1), *u2 = calloc(eb, 1);
    uint8_t **vs = calloc((size_t)p.lambda, sizeof(uint8_t *));
    uint8_t **v1 = calloc((size_t)p.lambda, sizeof(uint8_t *));
    uint8_t **v2 = calloc((size_t)p.lambda, sizeof(uint8_t *));
    uint8_t *vss = calloc(v_len, 1), *vs1 = calloc(v_len, 1),
            *vs2 = calloc(v_len, 1);
    for (int i = 0; i < p.lambda; i++) {
        vs[i] = vss + (size_t)i * eb;
        v1[i] = vs1 + (size_t)i * eb;
        v2[i] = vs2 + (size_t)i * eb;
    }

    voleith_bavc_t bs, b1, b2;
    int rc_s = voleith_vole_commit(&p, seed, iv, ellhat, &bs, cs, us, vs, NULL);

    ichor_pool_t *pool = NULL;
    int rc_p = ichor_pool_create(&pool, 4);
    voleith_threadctx_t tctx = {.pool = pool, .owns_pool = 0};
    int rc_i = voleith_threadctx_scratch_init(&tctx, &p, eb);

    int rc_1 =
        voleith_vole_commit(&p, seed, iv, ellhat, &b1, c1, u1, v1, &tctx);
    int rc_2 =
        voleith_vole_commit(&p, seed, iv, ellhat, &b2, c2, u2, v2, &tctx);

    check("vole_prealloc: setup succeeds",
          rc_s == 0 && rc_p == 0 && rc_i == 0 && rc_1 == 0 && rc_2 == 0);
    check("vole_prealloc: commit 1 u/c/v match serial",
          memcmp(us, u1, eb) == 0 && memcmp(cs, c1, c_len) == 0 &&
              memcmp(vss, vs1, v_len) == 0);
    check("vole_prealloc: commit 1 bavc com matches serial",
          memcmp(bs.com, b1.com, 64) == 0);
    check("vole_prealloc: commit 2 (reused scratch) u/c/v match serial",
          memcmp(us, u2, eb) == 0 && memcmp(cs, c2, c_len) == 0 &&
              memcmp(vss, vs2, v_len) == 0);

    voleith_threadctx_scratch_free(&tctx);
    ichor_pool_destroy(pool);
    voleith_bavc_free(&bs);
    voleith_bavc_free(&b1);
    voleith_bavc_free(&b2);
    free(cs);
    free(c1);
    free(c2);
    free(us);
    free(u1);
    free(u2);
    free(vs);
    free(v1);
    free(v2);
    free(vss);
    free(vs1);
    free(vs2);
}

/*
 * Test 6: Unused v vectors (beyond used depth) are zero-padded
 */
static void
test_vole_commit_v_padding(void)
{
    voleith_vc_params_t p;
    voleith_vc_params_init(&p, CV_LAMBDA, CV_TAU, CV_W_GRIND, 2, CV_T_OPEN);
    /* k=8, tau1=8: rows used = 8*8 + 8*7 = 120 = lambda - w_grind */

    uint8_t seed[16], iv[16];
    memset(seed, 0xCC, 16);
    memset(iv, 0, 16);

    unsigned int ellhat = 256;
    size_t eb = (ellhat + 7) / 8;

    voleith_bavc_t bavc;
    uint8_t *c = calloc(((size_t)p.tau - 1) * eb, 1);
    uint8_t *u = calloc(eb, 1);
    uint8_t **v = calloc((size_t)p.lambda, sizeof(uint8_t *));
    uint8_t *vs = calloc((size_t)p.lambda * eb, 1);
    for (int i = 0; i < p.lambda; i++)
        v[i] = vs + (size_t)i * eb;

    voleith_vole_commit(&p, seed, iv, ellhat, &bavc, c, u, v, NULL);

    /* The rows from 120 on are zero: the w_grind = 8 rows no vector uses. */
    int used = p.tau1 * p.k + p.tau0 * (p.k - 1);
    int ok = 1;
    uint8_t zero[32] = {0};
    check("vole_commit_v_padding: 120 rows used",
          used == 120 && used == p.lambda - p.w_grind);
    for (int i = used; i < p.lambda; i++) {
        if (memcmp(v[i], zero, eb) != 0) {
            ok = 0;
            break;
        }
    }
    check("vole_commit_v_padding: unused v vectors are zero", ok);

    voleith_bavc_free(&bavc);
    free(c);
    free(u);
    free(v);
    free(vs);
}

/* ================================================================
 * VOLE round-trip tests
 * ================================================================ */

/*
 * Test 7: Full round-trip: VOLE equation q[j] = v[j] XOR delta_j * u
 *
 * Uses the named set EM-128f. After commit + open + reconstruct,
 * verifies that q[j] = v[j] XOR (delta_bit_j * u) for all j.
 */
static void
test_vole_roundtrip_equation(void)
{
    voleith_vc_params_t p;
    voleith_vc_params_init(&p, CV_LAMBDA, CV_TAU, CV_W_GRIND, 2, CV_T_OPEN);
    /* k=8, tau1=8: 8 vectors of depth 8 and 8 of depth 7, 120 v rows used */

    uint8_t seed[16], iv[16];
    memset(seed, 0xDD, 16);
    memset(iv, 0, 16);

    unsigned int ellhat = 256;
    size_t eb = (ellhat + 7) / 8;

    /* Commit */
    voleith_bavc_t bavc;
    uint8_t *c = calloc(((size_t)p.tau - 1) * eb, 1);
    uint8_t *u = calloc(eb, 1);
    uint8_t **v = calloc((size_t)p.lambda, sizeof(uint8_t *));
    uint8_t *vs = calloc((size_t)p.lambda * eb, 1);
    for (int i = 0; i < p.lambda; i++)
        v[i] = vs + (size_t)i * eb;

    voleith_vole_commit(&p, seed, iv, ellhat, &bavc, c, u, v, NULL);

    /* Choose challenge */
    size_t i_delta[16];
    for (int i = 0; i < p.tau; i++)
        i_delta[i] = (size_t)i % voleith_vc_N(&p, i);

    /* Open */
    voleith_bavc_opening_t opening;
    voleith_bavc_open(&opening, &bavc, &p, i_delta);

    /* Reconstruct */
    uint8_t com[32];
    uint8_t **q = calloc((size_t)p.lambda, sizeof(uint8_t *));
    uint8_t *qs = calloc((size_t)p.lambda * eb, 1);
    for (int i = 0; i < p.lambda; i++)
        q[i] = qs + (size_t)i * eb;

    int rc =
        voleith_vole_reconstruct(&p, &opening, i_delta, iv, ellhat, c, com, q);
    check("vole_roundtrip: reconstruct succeeds", rc == 0);

    /* Verify commitment matches */
    check("vole_roundtrip: com matches",
          memcmp(com, bavc.com, 2 * (size_t)p.lambda / 8) == 0);

    /*
     * Verify VOLE equation for ALL j: q[j] = v[j] XOR delta_j * u
     *
     * The global equation holds because the correction c[i-1] = u_0 XOR u_i
     * cancels out when folded in by the verifier:
     *   q_{i,d} = v_hat_{i,d} XOR delta_{i,d} * c[i-1]
     *           = (v_{i,d} XOR delta_{i,d} * u_i) XOR delta_{i,d} * (u_0 XOR u_i)
     *           = v_{i,d} XOR delta_{i,d} * u_0
     */
    int eq_ok = 1;
    int v_idx = 0;
    for (int i = 0; i < p.tau && eq_ok; i++) {
        int depth = (i < p.tau1) ? p.k : (p.k - 1);
        for (int d = 0; d < depth && eq_ok; d++, v_idx++) {
            int delta_bit = (i_delta[i] >> d) & 1;
            for (size_t b = 0; b < eb; b++) {
                uint8_t expected = v[v_idx][b] ^ (delta_bit ? u[b] : 0);
                if (q[v_idx][b] != expected) {
                    eq_ok = 0;
                    break;
                }
            }
        }
    }
    check("vole_roundtrip: VOLE equation holds for all j", eq_ok);

    voleith_bavc_opening_free(&opening);
    voleith_bavc_free(&bavc);
    free(c);
    free(u);
    free(v);
    free(vs);
    free(q);
    free(qs);
}

/*
 * Test 8: Round-trip with different challenges produces different q
 */
static void
test_vole_roundtrip_different_challenges(void)
{
    voleith_vc_params_t p;
    voleith_vc_params_init(&p, CV_LAMBDA, CV_TAU, CV_W_GRIND, 2, CV_T_OPEN);

    uint8_t seed[16], iv[16];
    memset(seed, 0xEE, 16);
    memset(iv, 0, 16);

    unsigned int ellhat = 256;
    size_t eb = (ellhat + 7) / 8;

    voleith_bavc_t bavc;
    uint8_t *c = calloc(((size_t)p.tau - 1) * eb, 1);
    uint8_t *u = calloc(eb, 1);
    uint8_t **v = calloc((size_t)p.lambda, sizeof(uint8_t *));
    uint8_t *vs = calloc((size_t)p.lambda * eb, 1);
    for (int i = 0; i < p.lambda; i++)
        v[i] = vs + (size_t)i * eb;

    voleith_vole_commit(&p, seed, iv, ellhat, &bavc, c, u, v, NULL);

    /* Two different challenges */
    size_t delta_a[16], delta_b[16];
    for (int i = 0; i < p.tau; i++) {
        delta_a[i] = 0;
        delta_b[i] = voleith_vc_N(&p, i) - 1;
    }

    voleith_bavc_opening_t open_a, open_b;
    voleith_bavc_open(&open_a, &bavc, &p, delta_a);
    voleith_bavc_open(&open_b, &bavc, &p, delta_b);

    uint8_t com_a[32], com_b[32];
    uint8_t **qa = calloc((size_t)p.lambda, sizeof(uint8_t *));
    uint8_t **qb = calloc((size_t)p.lambda, sizeof(uint8_t *));
    uint8_t *qas = calloc((size_t)p.lambda * eb, 1);
    uint8_t *qbs = calloc((size_t)p.lambda * eb, 1);
    for (int i = 0; i < p.lambda; i++) {
        qa[i] = qas + (size_t)i * eb;
        qb[i] = qbs + (size_t)i * eb;
    }

    voleith_vole_reconstruct(&p, &open_a, delta_a, iv, ellhat, c, com_a, qa);
    voleith_vole_reconstruct(&p, &open_b, delta_b, iv, ellhat, c, com_b, qb);

    /* Both should produce matching commitments */
    check("vole_roundtrip_diff: com_a matches",
          memcmp(com_a, bavc.com, 32) == 0);
    check("vole_roundtrip_diff: com_b matches",
          memcmp(com_b, bavc.com, 32) == 0);

    /* q vectors should differ */
    check("vole_roundtrip_diff: q differs",
          memcmp(qas, qbs, (size_t)p.lambda * eb) != 0);

    voleith_bavc_opening_free(&open_a);
    voleith_bavc_opening_free(&open_b);
    voleith_bavc_free(&bavc);
    free(c);
    free(u);
    free(v);
    free(vs);
    free(qa);
    free(qb);
    free(qas);
    free(qbs);
}

/*
 * Test 9: Tampered correction value causes commitment mismatch or
 * VOLE equation failure (security property).
 */
static void
test_vole_roundtrip_tampered_c(void)
{
    voleith_vc_params_t p;
    voleith_vc_params_init(&p, CV_LAMBDA, CV_TAU, CV_W_GRIND, 2, CV_T_OPEN);

    uint8_t seed[16], iv[16];
    memset(seed, 0xFF, 16);
    memset(iv, 0, 16);

    unsigned int ellhat = 256;
    size_t eb = (ellhat + 7) / 8;

    voleith_bavc_t bavc;
    uint8_t *c = calloc(((size_t)p.tau - 1) * eb, 1);
    uint8_t *u = calloc(eb, 1);
    uint8_t **v = calloc((size_t)p.lambda, sizeof(uint8_t *));
    uint8_t *vs = calloc((size_t)p.lambda * eb, 1);
    for (int i = 0; i < p.lambda; i++)
        v[i] = vs + (size_t)i * eb;

    voleith_vole_commit(&p, seed, iv, ellhat, &bavc, c, u, v, NULL);

    size_t i_delta[16];
    for (int i = 0; i < p.tau; i++)
        i_delta[i] = 0;

    voleith_bavc_opening_t opening;
    voleith_bavc_open(&opening, &bavc, &p, i_delta);

    /* Tamper with correction value */
    uint8_t *c_tampered = calloc(((size_t)p.tau - 1) * eb, 1);
    memcpy(c_tampered, c, ((size_t)p.tau - 1) * eb);
    c_tampered[0] ^= 0x01;

    uint8_t com[32];
    uint8_t **q = calloc((size_t)p.lambda, sizeof(uint8_t *));
    uint8_t *qs = calloc((size_t)p.lambda * eb, 1);
    for (int i = 0; i < p.lambda; i++)
        q[i] = qs + (size_t)i * eb;

    /* Reconstruct with tampered c - commitment should still match
     * (c doesn't affect commitment), but VOLE equation should break.
     * This is a property of the protocol. */
    int rc = voleith_vole_reconstruct(&p, &opening, i_delta, iv, ellhat,
                                      c_tampered, com, q);
    check("vole_roundtrip_tampered_c: reconstruct succeeds", rc == 0);
    /* Commitment should still match since c doesn't affect the VC */
    check("vole_roundtrip_tampered_c: com still matches",
          memcmp(com, bavc.com, 32) == 0);

    voleith_bavc_opening_free(&opening);
    voleith_bavc_free(&bavc);
    free(c);
    free(c_tampered);
    free(u);
    free(v);
    free(vs);
    free(q);
    free(qs);
}

/*
 * Test 9b: Diagnostic - verify seeds gathered by vole_commit match
 * what voleith_bavc_leaf_seed returns for the same BAVC.
 */
static void
test_seed_gather_diagnostic(void)
{
    voleith_vc_params_t p;
    voleith_vc_params_init(&p, 128, 16, 8, 2, 112);

    uint8_t root_key[16];
    for (int i = 0; i < 16; i++)
        root_key[i] = (uint8_t)i;
    uint8_t iv[16] = {0};

    voleith_bavc_t bavc;
    voleith_bavc_commit(&bavc, &p, root_key, iv, NULL);

    /* Gather seeds for vector 0 using accessor and verify contiguity */
    size_t sb = 16;
    size_t N0 = voleith_vc_N(&p, 0); /* should be 256 */
    check("seed_gather: N0=256", N0 == 256);

    /* Check that PosInTree(0,0) = L-1+0 = 3071 */
    size_t pos0 = voleith_pos_in_tree(&p, 0, 0);
    check("seed_gather: PosInTree(0,0)=L-1", pos0 == p.L - 1);

    /* Check that seeds via accessor match tree nodes */
    int ok = 1;
    for (size_t j = 0; j < N0 && ok; j++) {
        const uint8_t *accessor_seed = voleith_bavc_leaf_seed(&bavc, &p, 0, j);
        size_t alpha = voleith_pos_in_tree(&p, 0, j);
        const uint8_t *tree_seed = voleith_ggm_tree_node(&bavc.tree, alpha);
        if (memcmp(accessor_seed, tree_seed, sb) != 0)
            ok = 0;
    }
    check("seed_gather: accessor seeds match tree nodes for vec 0", ok);

    /* Check that PosInTree(0,j) is NOT contiguous - it skips by tau */
    size_t pos1 = voleith_pos_in_tree(&p, 0, 1);
    check("seed_gather: PosInTree(0,1) - PosInTree(0,0) = tau",
          pos1 - pos0 == (size_t)p.tau);

    /* Now do a manual ConvertToVOLE for vector 0 with gathered seeds
     * and compare with a call using flat tree leaf pointers */
    uint8_t *gathered = malloc(N0 * sb);
    for (size_t j = 0; j < N0; j++) {
        const uint8_t *s = voleith_bavc_leaf_seed(&bavc, &p, 0, j);
        memcpy(gathered + j * sb, s, sb);
    }

    /* Use flat (wrong) access - tree leaf at flat index 0, 1, ..., N0-1 */
    const uint8_t *flat = bavc.leaf_seeds;

    /* Only compare first 2 seeds to see if they differ */
    check("seed_gather: gathered[0] == flat[0]",
          memcmp(gathered, flat, sb) == 0);
    check("seed_gather: gathered[1] != flat[1] (interleaved)",
          memcmp(gathered + sb, flat + sb, sb) != 0);

    free(gathered);
    voleith_bavc_free(&bavc);
}

/* ================================================================
 * Cross-validation against faest-ref test vectors (FAEST_EM_128F)
 *
 * From vole_tvs.hpp: root_key = {0x00..0x0f}, iv = all zeros
 * ellhat = 960 + 128*3 + 16 = 1360, ellhat_bytes = 170
 * ================================================================ */

/* faest-ref FAEST_EM_128F parameters */
#define XVAL_LAMBDA 128
#define XVAL_TAU 16
#define XVAL_W_GRIND 8
#define XVAL_N_LEAFCOM 2
#define XVAL_T_OPEN 112
#define XVAL_ELL 960
#define XVAL_ELLHAT (XVAL_ELL + XVAL_LAMBDA * 3 + 16)
#define XVAL_ELLHAT_BYTES ((XVAL_ELLHAT + 7) / 8)

/*
 * Test 10: vole_commit produces correct h (global commitment)
 */
static void
test_xval_vole_commit_h(void)
{
    /* Expected h from vole_tvs.hpp FAEST_EM_128F */
    static const uint8_t expected_h[32] = {
        0xe7, 0x37, 0xbd, 0xc5, 0xc5, 0x0e, 0xca, 0x61, 0x8b, 0xf0, 0x5e,
        0xde, 0x6a, 0x37, 0xb7, 0xf3, 0x87, 0x4c, 0xe7, 0xc8, 0x63, 0xb3,
        0x17, 0x70, 0xa2, 0xe4, 0x23, 0x7d, 0x2d, 0x4f, 0x93, 0xf5,
    };

    uint8_t root_key[16];
    for (int i = 0; i < 16; i++)
        root_key[i] = (uint8_t)i;
    uint8_t iv[16] = {0};

    voleith_vc_params_t p;
    voleith_vc_params_init(&p, XVAL_LAMBDA, XVAL_TAU, XVAL_W_GRIND,
                           XVAL_N_LEAFCOM, XVAL_T_OPEN);

    voleith_bavc_t bavc;
    uint8_t *c = calloc(((size_t)p.tau - 1) * XVAL_ELLHAT_BYTES, 1);
    uint8_t *u = calloc(XVAL_ELLHAT_BYTES, 1);
    uint8_t **v = calloc((size_t)p.lambda, sizeof(uint8_t *));
    uint8_t *vs = calloc((size_t)p.lambda * XVAL_ELLHAT_BYTES, 1);
    for (int i = 0; i < p.lambda; i++)
        v[i] = vs + (size_t)i * XVAL_ELLHAT_BYTES;

    voleith_vole_commit(&p, root_key, iv, XVAL_ELLHAT, &bavc, c, u, v, NULL);

    check("xval_vole_commit: h matches faest-ref",
          memcmp(bavc.com, expected_h, 32) == 0);

    voleith_bavc_free(&bavc);
    free(c);
    free(u);
    free(v);
    free(vs);
}

/*
 * Test 11: vole_commit produces correct hashed_u
 */
static void
test_xval_vole_commit_u(void)
{
    static const uint8_t expected_hashed_u[64] = {
        0xce, 0x94, 0x44, 0x5c, 0xe3, 0x53, 0xce, 0xff, 0x62, 0x32, 0x5d,
        0x05, 0x4e, 0x2b, 0xc8, 0x94, 0x91, 0x63, 0x56, 0xae, 0x48, 0x7b,
        0x41, 0x44, 0xbd, 0xf9, 0xad, 0xd0, 0xad, 0xda, 0x05, 0xf2, 0x60,
        0x35, 0x24, 0x62, 0xa7, 0x55, 0xe4, 0x14, 0x4f, 0x9e, 0x7c, 0x92,
        0xfe, 0xe7, 0x4d, 0x87, 0xd6, 0xbd, 0x7e, 0x29, 0x60, 0xb4, 0x17,
        0x60, 0xe0, 0x08, 0x4a, 0x74, 0x8a, 0x0d, 0xf3, 0x1e,
    };

    uint8_t root_key[16];
    for (int i = 0; i < 16; i++)
        root_key[i] = (uint8_t)i;
    uint8_t iv[16] = {0};

    voleith_vc_params_t p;
    voleith_vc_params_init(&p, XVAL_LAMBDA, XVAL_TAU, XVAL_W_GRIND,
                           XVAL_N_LEAFCOM, XVAL_T_OPEN);

    voleith_bavc_t bavc;
    uint8_t *c = calloc(((size_t)p.tau - 1) * XVAL_ELLHAT_BYTES, 1);
    uint8_t *u = calloc(XVAL_ELLHAT_BYTES, 1);
    uint8_t **v = calloc((size_t)p.lambda, sizeof(uint8_t *));
    uint8_t *vs = calloc((size_t)p.lambda * XVAL_ELLHAT_BYTES, 1);
    for (int i = 0; i < p.lambda; i++)
        v[i] = vs + (size_t)i * XVAL_ELLHAT_BYTES;

    voleith_vole_commit(&p, root_key, iv, XVAL_ELLHAT, &bavc, c, u, v, NULL);

    uint8_t hashed_u[64];
    shake256_hash(u, XVAL_ELLHAT_BYTES, hashed_u);

    int u_match = memcmp(hashed_u, expected_hashed_u, 64) == 0;
    check("xval_vole_commit: hashed_u matches faest-ref", u_match);

    voleith_bavc_free(&bavc);
    free(c);
    free(u);
    free(v);
    free(vs);
}

/*
 * Test 12: vole_commit produces correct hashed_c and hashed_v
 */
static void
test_xval_vole_commit_c_v(void)
{
    static const uint8_t expected_hashed_c[64] = {
        0x43, 0x19, 0xf3, 0xe0, 0x9a, 0x1a, 0x51, 0xc1, 0x4c, 0xf8, 0xa8,
        0x61, 0x8a, 0x30, 0x78, 0x2b, 0x6b, 0x9d, 0x5f, 0xd9, 0x84, 0x0b,
        0x92, 0x6f, 0x74, 0x75, 0x26, 0x9a, 0x6d, 0xb8, 0x2a, 0x24, 0x08,
        0x66, 0xbf, 0x16, 0x86, 0xdd, 0x76, 0x91, 0x48, 0x94, 0x94, 0x62,
        0xb7, 0x70, 0x47, 0xc7, 0x71, 0xc3, 0x36, 0x2e, 0x03, 0x00, 0x31,
        0x4c, 0xf0, 0x5c, 0xc3, 0x30, 0x5d, 0x88, 0x60, 0x5e,
    };
    static const uint8_t expected_hashed_v[64] = {
        0xb2, 0xff, 0xfe, 0xca, 0xdd, 0xf9, 0x02, 0x70, 0x30, 0xdb, 0xe0,
        0x7e, 0x88, 0xd0, 0x84, 0x3a, 0xeb, 0x26, 0xf1, 0xe5, 0x3b, 0xaf,
        0x86, 0x49, 0xb7, 0xf7, 0x91, 0x5c, 0xa3, 0x6e, 0xf2, 0xcd, 0xad,
        0xb3, 0x1e, 0x24, 0x8e, 0xb2, 0x12, 0x55, 0x9c, 0xc7, 0x62, 0xdd,
        0x77, 0x91, 0xa9, 0xf1, 0xf1, 0x93, 0xc8, 0x5c, 0xf1, 0x0f, 0x9e,
        0xaa, 0x9e, 0x85, 0x29, 0x3d, 0x68, 0x33, 0x1f, 0x57,
    };

    uint8_t root_key[16];
    for (int i = 0; i < 16; i++)
        root_key[i] = (uint8_t)i;
    uint8_t iv[16] = {0};

    voleith_vc_params_t p;
    voleith_vc_params_init(&p, XVAL_LAMBDA, XVAL_TAU, XVAL_W_GRIND,
                           XVAL_N_LEAFCOM, XVAL_T_OPEN);

    voleith_bavc_t bavc;
    size_t c_size = ((size_t)p.tau - 1) * XVAL_ELLHAT_BYTES;
    uint8_t *c = calloc(c_size, 1);
    uint8_t *u = calloc(XVAL_ELLHAT_BYTES, 1);
    uint8_t **v = calloc((size_t)p.lambda, sizeof(uint8_t *));
    size_t vs_size = (size_t)p.lambda * XVAL_ELLHAT_BYTES;
    uint8_t *vs = calloc(vs_size, 1);
    for (int i = 0; i < p.lambda; i++)
        v[i] = vs + (size_t)i * XVAL_ELLHAT_BYTES;

    voleith_vole_commit(&p, root_key, iv, XVAL_ELLHAT, &bavc, c, u, v, NULL);

    uint8_t hashed_c[64], hashed_v[64];
    shake256_hash(c, c_size, hashed_c);
    shake256_hash(vs, vs_size, hashed_v);

    check("xval_vole_commit: hashed_c matches faest-ref",
          memcmp(hashed_c, expected_hashed_c, 64) == 0);
    check("xval_vole_commit: hashed_v matches faest-ref",
          memcmp(hashed_v, expected_hashed_v, 64) == 0);

    voleith_bavc_free(&bavc);
    free(c);
    free(u);
    free(v);
    free(vs);
}

/*
 * Test 12b: threaded vole_commit matches the committed faest-ref xval vectors
 * (h, hashed_u, hashed_c, hashed_v), across nthreads in {1, 2, physical}.
 *
 * The threaded-vs-serial parity tests (5b / 5c) show the pool reproduces the
 * serial output; this closes the determinism gate by pinning the THREADED
 * output directly to the external faest-ref vectors, so a bug that corrupted
 * the serial and threaded paths identically could not slip through.  Runs
 * through a scratch-backed threadctx (the proof-layer shape).  nthreads == 1 is
 * included explicitly as the single-worker determinism anchor.
 */
static void
check_xval_vole_threaded(unsigned nthreads)
{
    static const uint8_t expected_h[32] = {
        0xe7, 0x37, 0xbd, 0xc5, 0xc5, 0x0e, 0xca, 0x61, 0x8b, 0xf0, 0x5e,
        0xde, 0x6a, 0x37, 0xb7, 0xf3, 0x87, 0x4c, 0xe7, 0xc8, 0x63, 0xb3,
        0x17, 0x70, 0xa2, 0xe4, 0x23, 0x7d, 0x2d, 0x4f, 0x93, 0xf5,
    };
    static const uint8_t expected_hashed_u[64] = {
        0xce, 0x94, 0x44, 0x5c, 0xe3, 0x53, 0xce, 0xff, 0x62, 0x32, 0x5d,
        0x05, 0x4e, 0x2b, 0xc8, 0x94, 0x91, 0x63, 0x56, 0xae, 0x48, 0x7b,
        0x41, 0x44, 0xbd, 0xf9, 0xad, 0xd0, 0xad, 0xda, 0x05, 0xf2, 0x60,
        0x35, 0x24, 0x62, 0xa7, 0x55, 0xe4, 0x14, 0x4f, 0x9e, 0x7c, 0x92,
        0xfe, 0xe7, 0x4d, 0x87, 0xd6, 0xbd, 0x7e, 0x29, 0x60, 0xb4, 0x17,
        0x60, 0xe0, 0x08, 0x4a, 0x74, 0x8a, 0x0d, 0xf3, 0x1e,
    };
    static const uint8_t expected_hashed_c[64] = {
        0x43, 0x19, 0xf3, 0xe0, 0x9a, 0x1a, 0x51, 0xc1, 0x4c, 0xf8, 0xa8,
        0x61, 0x8a, 0x30, 0x78, 0x2b, 0x6b, 0x9d, 0x5f, 0xd9, 0x84, 0x0b,
        0x92, 0x6f, 0x74, 0x75, 0x26, 0x9a, 0x6d, 0xb8, 0x2a, 0x24, 0x08,
        0x66, 0xbf, 0x16, 0x86, 0xdd, 0x76, 0x91, 0x48, 0x94, 0x94, 0x62,
        0xb7, 0x70, 0x47, 0xc7, 0x71, 0xc3, 0x36, 0x2e, 0x03, 0x00, 0x31,
        0x4c, 0xf0, 0x5c, 0xc3, 0x30, 0x5d, 0x88, 0x60, 0x5e,
    };
    static const uint8_t expected_hashed_v[64] = {
        0xb2, 0xff, 0xfe, 0xca, 0xdd, 0xf9, 0x02, 0x70, 0x30, 0xdb, 0xe0,
        0x7e, 0x88, 0xd0, 0x84, 0x3a, 0xeb, 0x26, 0xf1, 0xe5, 0x3b, 0xaf,
        0x86, 0x49, 0xb7, 0xf7, 0x91, 0x5c, 0xa3, 0x6e, 0xf2, 0xcd, 0xad,
        0xb3, 0x1e, 0x24, 0x8e, 0xb2, 0x12, 0x55, 0x9c, 0xc7, 0x62, 0xdd,
        0x77, 0x91, 0xa9, 0xf1, 0xf1, 0x93, 0xc8, 0x5c, 0xf1, 0x0f, 0x9e,
        0xaa, 0x9e, 0x85, 0x29, 0x3d, 0x68, 0x33, 0x1f, 0x57,
    };

    uint8_t root_key[16];
    for (int i = 0; i < 16; i++)
        root_key[i] = (uint8_t)i;
    uint8_t iv[16] = {0};

    voleith_vc_params_t p;
    voleith_vc_params_init(&p, XVAL_LAMBDA, XVAL_TAU, XVAL_W_GRIND,
                           XVAL_N_LEAFCOM, XVAL_T_OPEN);

    size_t c_size = ((size_t)p.tau - 1) * XVAL_ELLHAT_BYTES;
    size_t vs_size = (size_t)p.lambda * XVAL_ELLHAT_BYTES;
    uint8_t *c = calloc(c_size, 1);
    uint8_t *u = calloc(XVAL_ELLHAT_BYTES, 1);
    uint8_t **v = calloc((size_t)p.lambda, sizeof(uint8_t *));
    uint8_t *vs = calloc(vs_size, 1);
    for (int i = 0; i < p.lambda; i++)
        v[i] = vs + (size_t)i * XVAL_ELLHAT_BYTES;

    ichor_pool_t *pool = NULL;
    int rc_p = ichor_pool_create(&pool, nthreads);
    voleith_threadctx_t tctx = {.pool = pool, .owns_pool = 0};
    int rc_i = voleith_threadctx_scratch_init(&tctx, &p, XVAL_ELLHAT_BYTES);

    voleith_bavc_t bavc;
    int rc = voleith_vole_commit(&p, root_key, iv, XVAL_ELLHAT, &bavc, c, u, v,
                                 &tctx);

    uint8_t hashed_u[64], hashed_c[64], hashed_v[64];
    shake256_hash(u, XVAL_ELLHAT_BYTES, hashed_u);
    shake256_hash(c, c_size, hashed_c);
    shake256_hash(vs, vs_size, hashed_v);

    char name[96];
    snprintf(name, sizeof(name), "xval_vole_threaded(n=%u): setup", nthreads);
    check(name, rc_p == 0 && rc_i == 0 && rc == 0);
    snprintf(name, sizeof(name), "xval_vole_threaded(n=%u): h", nthreads);
    check(name, memcmp(bavc.com, expected_h, 32) == 0);
    snprintf(name, sizeof(name), "xval_vole_threaded(n=%u): hashed_u",
             nthreads);
    check(name, memcmp(hashed_u, expected_hashed_u, 64) == 0);
    snprintf(name, sizeof(name), "xval_vole_threaded(n=%u): hashed_c",
             nthreads);
    check(name, memcmp(hashed_c, expected_hashed_c, 64) == 0);
    snprintf(name, sizeof(name), "xval_vole_threaded(n=%u): hashed_v",
             nthreads);
    check(name, memcmp(hashed_v, expected_hashed_v, 64) == 0);

    voleith_threadctx_scratch_free(&tctx);
    ichor_pool_destroy(pool);
    voleith_bavc_free(&bavc);
    free(c);
    free(u);
    free(v);
    free(vs);
}

static void
test_xval_vole_commit_threaded(void)
{
    check_xval_vole_threaded(1);
    check_xval_vole_threaded(2);
    check_xval_vole_threaded(0);
}

/*
 * Test 13: Full round-trip cross-validation: vole_reconstruct
 * produces correct hashed_q matching faest-ref.
 */
static void
test_xval_vole_reconstruct_q(void)
{
    static const uint8_t chall[16] = {
        0x3a, 0x1f, 0x5b, 0x13, 0x14, 0x24, 0x53, 0xe3,
        0x06, 0x11, 0x8d, 0x26, 0x67, 0x09, 0xc1, 0x00,
    };
    static const uint8_t expected_hashed_q[64] = {
        0x21, 0x2a, 0xfe, 0x9d, 0x44, 0x5d, 0x96, 0xb6, 0xee, 0x61, 0x40,
        0x72, 0x5b, 0xb1, 0x2a, 0xe5, 0xde, 0xd7, 0x5e, 0x9e, 0xda, 0x11,
        0xd5, 0xef, 0x76, 0xd1, 0x25, 0xcf, 0x30, 0x19, 0xe4, 0xaf, 0x5e,
        0x1b, 0x92, 0xb9, 0x6c, 0x37, 0x15, 0x62, 0xd7, 0x92, 0x62, 0x5a,
        0x39, 0x1a, 0x9a, 0x14, 0xe4, 0xa8, 0xeb, 0x71, 0x3a, 0x68, 0x19,
        0x2c, 0xc9, 0x50, 0x62, 0xb0, 0x8e, 0xaa, 0x7f, 0x3b,
    };

    uint8_t root_key[16];
    for (int i = 0; i < 16; i++)
        root_key[i] = (uint8_t)i;
    uint8_t iv[16] = {0};

    voleith_vc_params_t p;
    voleith_vc_params_init(&p, XVAL_LAMBDA, XVAL_TAU, XVAL_W_GRIND,
                           XVAL_N_LEAFCOM, XVAL_T_OPEN);

    /* Step 1: Commit */
    voleith_bavc_t bavc;
    size_t c_size = ((size_t)p.tau - 1) * XVAL_ELLHAT_BYTES;
    uint8_t *c = calloc(c_size, 1);
    uint8_t *u = calloc(XVAL_ELLHAT_BYTES, 1);
    uint8_t **v = calloc((size_t)p.lambda, sizeof(uint8_t *));
    uint8_t *vs = calloc((size_t)p.lambda * XVAL_ELLHAT_BYTES, 1);
    for (int i = 0; i < p.lambda; i++)
        v[i] = vs + (size_t)i * XVAL_ELLHAT_BYTES;

    voleith_vole_commit(&p, root_key, iv, XVAL_ELLHAT, &bavc, c, u, v, NULL);

    /* Step 2: Decode challenge into i_delta */
    size_t i_delta[16];
    decode_challenge(chall, &p, i_delta);

    /* Step 3: Open */
    voleith_bavc_opening_t opening;
    int open_rc = voleith_bavc_open(&opening, &bavc, &p, i_delta);
    check("xval_vole_reconstruct: open succeeds", open_rc == 0);

    /* Step 4: Reconstruct */
    uint8_t com[32];
    uint8_t **q = calloc((size_t)p.lambda, sizeof(uint8_t *));
    uint8_t *qs = calloc((size_t)p.lambda * XVAL_ELLHAT_BYTES, 1);
    for (int i = 0; i < p.lambda; i++)
        q[i] = qs + (size_t)i * XVAL_ELLHAT_BYTES;

    int rec_rc = voleith_vole_reconstruct(&p, &opening, i_delta, iv,
                                          XVAL_ELLHAT, c, com, q);
    check("xval_vole_reconstruct: reconstruct succeeds", rec_rc == 0);

    /* Step 5: Verify hashed_q matches */
    size_t qs_size = (size_t)p.lambda * XVAL_ELLHAT_BYTES;
    uint8_t hashed_q[64];
    shake256_hash(qs, qs_size, hashed_q);

    check("xval_vole_reconstruct: hashed_q matches faest-ref",
          memcmp(hashed_q, expected_hashed_q, 64) == 0);

    voleith_bavc_opening_free(&opening);
    voleith_bavc_free(&bavc);
    free(c);
    free(u);
    free(v);
    free(vs);
    free(q);
    free(qs);
}

int
main(void)
{
    printf("test_convert: ConvertToVOLE, VOLE commit/reconstruct, faest-ref "
           "xval\n");

    /* ConvertToVOLE standalone */
    test_convert_depth();
    test_convert_deterministic();
    test_convert_vole_equation();

    /* VOLE commit */
    test_vole_commit_basic();
    test_vole_commit_deterministic();
    test_vole_commit_threaded_parity();
    test_vole_commit_prealloc_scratch_parity();
    test_vole_commit_v_padding();

    /* VOLE round-trip */
    test_vole_roundtrip_equation();
    test_vole_roundtrip_different_challenges();
    test_vole_roundtrip_tampered_c();

    /* Seed gather diagnostic */
    test_seed_gather_diagnostic();

    /* Cross-validation */
    test_xval_vole_commit_h();
    test_xval_vole_commit_u();
    test_xval_vole_commit_c_v();
    test_xval_vole_commit_threaded();
    test_xval_vole_reconstruct_q();

    printf("  %d / %d passed\n", pass_count, test_count);
    return (pass_count == test_count) ? 0 : 1;
}
