/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * example_v3_lowdeg_report.c - proof size and prove / verify time of the
 * low-degree circuit families on the v2 and the v3 prover (TRIM-7).
 *
 * Four families, each on em_128f and em_128s and on their v3 forms,
 * single-threaded:
 *
 *   range         GF(2^8)   low <= value <= high, 4-byte and 16-byte values
 *   RLNC          GF(2^16)  coded-packet membership with public coefficients,
 *                           with secret coefficients and public sources, and
 *                           with both secret (k = 16 sources of 64 elements)
 *   Reed-Solomon  GF(2^8)   chunk membership certificate, public and secret
 *                           index (CR-128, 256 chunks)
 *   Merkle        GF(2^8)   membership with a secret position, depth 10,
 *                           Hirose and Grostl-256 node hashes
 *
 * Range and RLNC use the same circuit on both provers.  The Reed-Solomon
 * certificate and the Merkle tree contain a node hash, which exists in one
 * form per prover: the norm twin on v2 and the d7 twin on v3.  Both twins
 * compute the same hash, so the statement is the same; the circuit and the
 * witness differ.  The "circuit" column says which was used.
 *
 * Every number printed is measured here: the proof size is the length of
 * the proof the prover returned, the committed bits are read from the
 * circuit, and the times are wall-clock (bench_util.h describes the
 * method).  Each proof is verified; a failure is reported and makes the
 * program exit non-zero.
 *
 * Output is a Markdown table.
 */

/* POSIX.1-2001: clock_gettime / CLOCK_MONOTONIC (via bench_util.h), and
 * snprintf in <stdio.h>, which macOS hides below this level. */
#define _POSIX_C_SOURCE 200112L
#include "voleith.h"
#include "voleith_gf8.h"
#include "voleith_gf16.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "bench_util.h"

#define BENCH_WARMUP 1
#define BENCH_PROVE_ITERS 5
#define BENCH_VERIFY_ITERS 10

static const uint8_t FS_SEED[] = "example_v3_lowdeg_report";
#define FS_SEED_LEN (sizeof(FS_SEED) - 1)

/*
 * Prover seed.  One-shot proving needs one when the circuit's witness is
 * under lambda bits (the 4-byte range statement: 12 witness bytes), and
 * otherwise makes the proof deterministic without it.  A constant here keeps
 * the report reproducible; it does not change any size.  A real prover passes
 * fresh randomness, used once.
 */
static const uint8_t PROVER_SEED[32] = "example_v3_lowdeg_report seed..";

/* The four parameter sets, v2 then v3 at each of the two shapes. */
static const struct {
    const char *name;
    const voleith_params_t *params;
    int v3;
} SETS[] = {
    {"em_128f", &voleith_params_em_128f, 0},
    {"em_128f_v3", &voleith_params_em_128f_v3, 1},
    {"em_128s", &voleith_params_em_128s, 0},
    {"em_128s_v3", &voleith_params_em_128s_v3, 1},
};
#define N_SETS (sizeof(SETS) / sizeof(SETS[0]))

/*
 * One statement on one prover: how to prove it, how to verify it, and what
 * to print about it.
 */
typedef struct {
    int (*prove)(void *ctx, const voleith_params_t *params,
                 voleith_proof_t *out);
    int (*verify)(void *ctx, const voleith_params_t *params,
                  const voleith_proof_t *proof);
    void *ctx;
    size_t committed_bits; /* 0 if the circuit is built inside the wrapper */
    const char *circuit;   /* which circuit form this prover gets */
} stmt_ops_t;

static int failures = 0;

static void
report(const char *family, const char *statement, const char *set,
       const stmt_ops_t *ops, const voleith_params_t *params)
{
    double prove_ms[BENCH_PROVE_ITERS], verify_ms[BENCH_VERIFY_ITERS];
    voleith_proof_t kept = {0};
    bench_stats_t ps, vs;
    char bits[32];
    int ok = 1;
    int i;

    for (i = 0; i < BENCH_WARMUP + BENCH_PROVE_ITERS; i++) {
        voleith_proof_t p = {0};
        uint64_t t0 = bench_now_ns();
        int rc = ops->prove(ops->ctx, params, &p);
        uint64_t t1 = bench_now_ns();

        if (rc != 0) {
            printf("| %s | %s | %s | %s | PROVE FAILED | | | | | |\n", family,
                   statement, set, ops->circuit);
            failures++;
            voleith_proof_free(&kept);
            return;
        }
        if (i >= BENCH_WARMUP)
            prove_ms[i - BENCH_WARMUP] = (double)(t1 - t0) / 1e6;
        voleith_proof_free(&kept);
        kept = p;
    }
    for (i = 0; i < BENCH_VERIFY_ITERS; i++) {
        uint64_t t0 = bench_now_ns();
        int rc = ops->verify(ops->ctx, params, &kept);
        uint64_t t1 = bench_now_ns();

        if (rc != 0)
            ok = 0;
        verify_ms[i] = (double)(t1 - t0) / 1e6;
    }
    if (!ok)
        failures++;

    ps = bench_compute(prove_ms, BENCH_PROVE_ITERS);
    vs = bench_compute(verify_ms, BENCH_VERIFY_ITERS);
    if (ops->committed_bits > 0)
        snprintf(bits, sizeof(bits), "%zu", ops->committed_bits);
    else
        snprintf(bits, sizeof(bits), "-");
    printf("| %s | %s | %s | %s | %s | %zu | %.2f | %.2f | %.2f | %.2f |%s\n",
           family, statement, set, ops->circuit, bits, kept.len, ps.min,
           ps.median, vs.min, vs.median, ok ? "" : " VERIFY FAILED");
    voleith_proof_free(&kept);
}

/* ================================================================
 * GF(2^8) statement given as circuit + witness + instance
 * ================================================================ */

typedef struct {
    voleith_gf8_circuit_t *c;
    uint8_t *witness;
    uint8_t *instance;
} gf8_stmt_t;

static int
gf8_prove_cb(void *ctx, const voleith_params_t *params, voleith_proof_t *out)
{
    gf8_stmt_t *s = ctx;

    return voleith_gf8_prove(out, params, s->c, s->witness,
                             voleith_gf8_circuit_witness_byte_len(s->c),
                             s->instance,
                             voleith_gf8_circuit_instance_byte_len(s->c),
                             FS_SEED, FS_SEED_LEN, NULL, PROVER_SEED);
}

static int
gf8_verify_cb(void *ctx, const voleith_params_t *params,
              const voleith_proof_t *proof)
{
    gf8_stmt_t *s = ctx;

    return voleith_gf8_verify(proof, params, s->c, s->instance,
                              voleith_gf8_circuit_instance_byte_len(s->c),
                              FS_SEED, FS_SEED_LEN, NULL);
}

static void
gf8_stmt_free(gf8_stmt_t *s)
{
    if (s->c != NULL)
        voleith_gf8_circuit_free(s->c);
    free(s->witness);
    free(s->instance);
    memset(s, 0, sizeof(*s));
}

static void
gf8_report_all(const char *family, const char *statement, gf8_stmt_t *v2,
               const char *v2_circuit, gf8_stmt_t *v3, const char *v3_circuit)
{
    size_t i;

    for (i = 0; i < N_SETS; i++) {
        gf8_stmt_t *s = SETS[i].v3 ? v3 : v2;
        stmt_ops_t ops = {gf8_prove_cb, gf8_verify_cb, s,
                          8u * voleith_gf8_qs_ell(s->c),
                          SETS[i].v3 ? v3_circuit : v2_circuit};

        report(family, statement, SETS[i].name, &ops, SETS[i].params);
    }
}

/* ================================================================
 * Range
 * ================================================================ */

static void
le_encode(uint8_t *out, uint64_t v, size_t n)
{
    size_t i;

    for (i = 0; i < n; i++)
        out[i] = (i < 8) ? (uint8_t)(v >> (8 * i)) : 0u;
}

static int
build_range(gf8_stmt_t *s, size_t n)
{
    voleith_gf8_wire_id vw[16], lw[16], hw[16];
    size_t i;

    memset(s, 0, sizeof(*s));
    if (n > 16)
        return -1;
    s->c = voleith_gf8_circuit_new();
    if (s->c == NULL)
        return -1;
    for (i = 0; i < n; i++)
        vw[i] = voleith_gf8_add_witness(s->c);
    for (i = 0; i < n; i++)
        lw[i] = voleith_gf8_add_witness(s->c);
    for (i = 0; i < n; i++)
        hw[i] = voleith_gf8_add_witness(s->c);
    voleith_assert_in_range_gf8(s->c, vw, lw, hw, n);
    if (!voleith_gf8_circuit_ok(s->c) ||
        voleith_gf8_circuit_witness_byte_len(s->c) != 3 * n)
        return -1;

    s->witness = calloc(3 * n, 1);
    if (s->witness == NULL)
        return -1;
    le_encode(s->witness, 150, n);
    le_encode(s->witness + n, 100, n);
    le_encode(s->witness + 2 * n, 200, n);
    return 0;
}

static void
run_range(void)
{
    static const size_t widths[] = {4, 16};
    size_t i;

    for (i = 0; i < sizeof(widths) / sizeof(widths[0]); i++) {
        gf8_stmt_t s;
        char name[48];

        snprintf(name, sizeof(name), "%zu-byte value in [low, high]",
                 widths[i]);
        if (build_range(&s, widths[i]) != 0) {
            printf("| range | %s | - | - | BUILD FAILED | | | | | |\n", name);
            failures++;
        } else {
            gf8_report_all("range", name, &s, "same", &s, "same");
        }
        gf8_stmt_free(&s);
    }
}

/* ================================================================
 * RLNC over GF(2^16)
 * ================================================================ */

#define RLNC_K 16u
#define RLNC_ELEMS 64u
#define RLNC_SYMBOL_BYTES (2u * RLNC_ELEMS)

typedef struct {
    voleith_gf16_circuit_t *c;
    voleith_gf16_t *witness;
    voleith_gf16_t y[RLNC_ELEMS];
} gf16_stmt_t;

static int
gf16_prove_cb(void *ctx, const voleith_params_t *params, voleith_proof_t *out)
{
    gf16_stmt_t *s = ctx;

    return voleith_gf16_prove(out, params, s->c, s->witness,
                              voleith_gf16_circuit_witness_len(s->c), s->y,
                              voleith_gf16_circuit_instance_len(s->c), FS_SEED,
                              FS_SEED_LEN, NULL, PROVER_SEED);
}

static int
gf16_verify_cb(void *ctx, const voleith_params_t *params,
               const voleith_proof_t *proof)
{
    gf16_stmt_t *s = ctx;

    return voleith_gf16_verify(proof, params, s->c, s->y,
                               voleith_gf16_circuit_instance_len(s->c), FS_SEED,
                               FS_SEED_LEN, NULL);
}

/* Deterministic sample stream for the generation. */
static uint64_t sm_state = UINT64_C(0x12345678);

static uint16_t
sm_next16(void)
{
    uint64_t z = (sm_state += UINT64_C(0x9E3779B97F4A7C15));

    z = (z ^ (z >> 30)) * UINT64_C(0xBF58476D1CE4E5B9);
    z = (z ^ (z >> 27)) * UINT64_C(0x94D049BB133111EB);
    z = z ^ (z >> 31);
    return (uint16_t)(z & 0xffff);
}

/*
 * mode 0: secret sources, public coefficients   (k * elems witnesses)
 * mode 1: public sources, secret coefficients   (k witnesses)
 * mode 2: both secret                           (k * elems + k witnesses)
 */
static int
build_rlnc(gf16_stmt_t *s, int mode)
{
    static uint8_t sources[RLNC_K * RLNC_SYMBOL_BYTES];
    static uint8_t
        packet[VOLEITH_RLNC_GEN_ID_BYTES + 2 * RLNC_K + RLNC_SYMBOL_BYTES];
    static voleith_gf16_wire_id src_w[RLNC_K * RLNC_ELEMS];
    static voleith_gf16_t src_elems[RLNC_K * RLNC_ELEMS];
    voleith_gf16_t coeffs[RLNC_K];
    voleith_gf16_wire_id coeff_w[RLNC_K], y_w[RLNC_ELEMS];
    const uint8_t *payload;
    size_t i, nwit;

    memset(s, 0, sizeof(*s));
    for (i = 0; i < sizeof(sources); i++)
        sources[i] = (uint8_t)(sm_next16() & 0xff);
    for (i = 0; i < RLNC_K; i++) {
        uint16_t v = sm_next16();

        coeffs[i] = (voleith_gf16_t)(v == 0 ? 1 : v);
    }
    if (voleith_rlnc_encode(0xABCD1234u, sources, RLNC_K, RLNC_SYMBOL_BYTES,
                            coeffs, packet) != 0)
        return -1;
    payload = voleith_rlnc_packet_payload(packet, RLNC_K);
    for (i = 0; i < RLNC_ELEMS; i++)
        s->y[i] = voleith_gf16_from_bytes(payload + 2 * i);
    if (voleith_rlnc_gf16_build_witness(sources, RLNC_K, RLNC_SYMBOL_BYTES,
                                        src_elems) != 0)
        return -1;

    s->c = voleith_gf16_circuit_new();
    if (s->c == NULL)
        return -1;
    if (mode != 1)
        for (i = 0; i < RLNC_K * RLNC_ELEMS; i++)
            src_w[i] = voleith_gf16_add_witness(s->c);
    if (mode != 0)
        for (i = 0; i < RLNC_K; i++)
            coeff_w[i] = voleith_gf16_add_witness(s->c);
    for (i = 0; i < RLNC_ELEMS; i++)
        y_w[i] = voleith_gf16_add_instance(s->c);

    if (mode == 0)
        voleith_rlnc_gf16_membership_circuit(s->c, src_w, coeffs, y_w, RLNC_K,
                                             RLNC_ELEMS);
    else if (mode == 1)
        voleith_rlnc_gf16_coded_vector_circuit(s->c, coeff_w, src_elems, y_w,
                                               RLNC_K, RLNC_ELEMS);
    else
        voleith_rlnc_gf16_membership_secret_circuit(s->c, src_w, coeff_w, y_w,
                                                    RLNC_K, RLNC_ELEMS);
    if (!voleith_gf16_circuit_ok(s->c))
        return -1;

    nwit = voleith_gf16_circuit_witness_len(s->c);
    s->witness = calloc(nwit, sizeof(voleith_gf16_t));
    if (s->witness == NULL)
        return -1;
    if (mode == 0) {
        if (nwit != RLNC_K * RLNC_ELEMS)
            return -1;
        memcpy(s->witness, src_elems, sizeof(src_elems));
    } else if (mode == 1) {
        if (nwit != RLNC_K)
            return -1;
        memcpy(s->witness, coeffs, sizeof(coeffs));
    } else {
        if (nwit != voleith_rlnc_gf16_membership_secret_n_witness(RLNC_K,
                                                                  RLNC_ELEMS) ||
            voleith_rlnc_gf16_membership_secret_build_witness(
                sources, RLNC_K, RLNC_SYMBOL_BYTES, coeffs, s->witness) != 0)
            return -1;
    }
    return 0;
}

static void
run_rlnc(void)
{
    static const char *const names[] = {
        "secret sources, public coefficients",
        "public sources, secret coefficients",
        "sources and coefficients secret",
    };
    int mode;
    size_t i;

    for (mode = 0; mode < 3; mode++) {
        gf16_stmt_t s;

        if (build_rlnc(&s, mode) != 0) {
            printf("| RLNC | %s | - | - | BUILD FAILED | | | | | |\n",
                   names[mode]);
            failures++;
        } else {
            for (i = 0; i < N_SETS; i++) {
                stmt_ops_t ops = {gf16_prove_cb, gf16_verify_cb, &s,
                                  16u * voleith_gf16_qs_ell(s.c), "same"};

                report("RLNC", names[mode], SETS[i].name, &ops, SETS[i].params);
            }
        }
        if (s.c != NULL)
            voleith_gf16_circuit_free(s.c);
        free(s.witness);
    }
}

/* ================================================================
 * Reed-Solomon chunk membership certificate
 * ================================================================ */

#define RS_N 256u
#define RS_INDEX 173u

typedef struct {
    const voleith_node_hash_vt *vt;
    int secret;
    size_t W, digb, depth;
    uint8_t fwk[32];
    uint8_t *digests;
    uint8_t root[64];
    uint8_t R[64];
    uint8_t *siblings;
    voleith_rs_metadata_t meta;
} cert_stmt_t;

static int
cert_init(cert_stmt_t *d)
{
    const voleith_rs_cr_profile_t cr = VOLEITH_RS_CR_128;
    /* Node width only: no parameter set needed. */
    const voleith_node_hash_vt *dflt = voleith_rs_chunk_node_vt(cr, NULL);
    size_t fwkb = voleith_rs_fwk_bytes(cr);
    size_t i, j;

    memset(d, 0, sizeof(*d));
    d->W = dflt->node_bytes;
    d->digb = voleith_rs_cr_digest_bytes(cr);
    d->depth = voleith_rs_tree_depth_for_n(RS_N);
    if (fwkb > sizeof(d->fwk))
        return -1;
    for (i = 0; i < fwkb; i++)
        d->fwk[i] = (uint8_t)(0x90 + i);

    d->digests = calloc(RS_N, d->digb);
    d->siblings = calloc(d->depth, d->W);
    if (d->digests == NULL || d->siblings == NULL)
        return -1;
    for (i = 0; i < RS_N; i++) {
        uint8_t chunk[48];

        for (j = 0; j < sizeof(chunk); j++)
            chunk[j] = (uint8_t)(i * 13u + j + 1u);
        if (voleith_rs_chunk_digest(cr, chunk, sizeof(chunk),
                                    d->digests + i * d->digb,
                                    d->digb) != VOLEITH_EC_OK)
            return -1;
    }
    /* The tree is the same under every twin of the node hash. */
    if (voleith_rs_tree_root(cr, NULL, d->fwk, d->digests, RS_N, d->root,
                             sizeof(d->root)) != VOLEITH_EC_OK ||
        voleith_rs_tree_sibling_path(cr, NULL, d->fwk, d->digests, RS_N,
                                     RS_INDEX, d->siblings,
                                     d->depth * d->W) != VOLEITH_EC_OK)
        return -1;

    d->meta.cr_profile = cr;
    d->meta.chunk_size = 1024;
    d->meta.file_len = (uint64_t)RS_N * 1024u;
    d->meta.n = (uint16_t)RS_N;
    d->meta.k = (uint16_t)(RS_N / 2u);
    if (voleith_rs_compute_R(d->root, d->W, &d->meta, d->R, sizeof(d->R)) !=
        VOLEITH_EC_OK)
        return -1;
    return 0;
}

static int
cert_prove_cb(void *ctx, const voleith_params_t *params, voleith_proof_t *out)
{
    cert_stmt_t *d = ctx;
    const uint8_t *digest = d->digests + RS_INDEX * d->digb;

    if (d->secret)
        return voleith_rs_chunk_cert_prove_secret_dir(
            out, params, VOLEITH_RS_CR_128, d->vt, RS_N, RS_INDEX, d->fwk,
            digest, d->root, d->siblings, &d->meta, NULL, NULL);
    return voleith_rs_chunk_cert_prove(out, params, VOLEITH_RS_CR_128, d->vt,
                                       RS_N, RS_INDEX, d->fwk, digest, d->root,
                                       d->siblings, &d->meta, NULL, NULL);
}

static int
cert_verify_cb(void *ctx, const voleith_params_t *params,
               const voleith_proof_t *proof)
{
    cert_stmt_t *d = ctx;
    const uint8_t *digest = d->digests + RS_INDEX * d->digb;

    if (d->secret)
        return voleith_rs_chunk_cert_verify_secret_dir(
            proof, params, VOLEITH_RS_CR_128, d->vt, RS_N, digest, d->root,
            &d->meta, d->R, d->W, NULL);
    return voleith_rs_chunk_cert_verify(proof, params, VOLEITH_RS_CR_128, d->vt,
                                        RS_N, RS_INDEX, digest, d->root,
                                        &d->meta, d->R, d->W, NULL);
}

static void
run_cert(void)
{
    static const char *const names[] = {
        "chunk certificate, public index",
        "chunk certificate, secret index",
    };
    cert_stmt_t d;
    int secret;
    size_t i;

    if (cert_init(&d) != 0) {
        printf("| Reed-Solomon | - | - | - | BUILD FAILED | | | | | |\n");
        failures++;
        goto out;
    }
    for (secret = 0; secret < 2; secret++) {
        for (i = 0; i < N_SETS; i++) {
            stmt_ops_t ops = {cert_prove_cb, cert_verify_cb, &d, 0,
                              SETS[i].v3 ? "grostl256-fixed d7"
                                         : "grostl256-fixed norm"};

            d.secret = secret;
            d.vt = SETS[i].v3 ? &voleith_node_hash_grostl256_fixed_d7
                              : &voleith_node_hash_grostl256_fixed_norm;
            report("Reed-Solomon", names[secret], SETS[i].name, &ops,
                   SETS[i].params);
        }
    }
out:
    free(d.digests);
    free(d.siblings);
}

/* ================================================================
 * Merkle membership, secret position, public root
 * ================================================================ */

#define MERKLE_DEPTH 10u
#define MERKLE_MEMBERS 8u
#define MERKLE_SIGNER 5u
#define MERKLE_SK_BYTES 32u

static int
build_merkle(gf8_stmt_t *s, const voleith_node_hash_vt *vt)
{
    voleith_rs_membership_config_t cfg;
    voleith_rs_membership_layout_t layout;
    voleith_rs_membership_path_t paths[MERKLE_MEMBERS];
    uint8_t sks[MERKLE_MEMBERS * MERKLE_SK_BYTES];
    uint8_t root[64];
    uint8_t *sib;
    size_t W = vt->node_bytes;
    size_t i, j;
    int rc = -1;

    memset(s, 0, sizeof(*s));
    memset(&cfg, 0, sizeof(cfg));
    cfg.tree_hash = vt;
    cfg.owf_hash = NULL;
    cfg.sk_bytes = MERKLE_SK_BYTES;
    cfg.depth_m = MERKLE_DEPTH;
    cfg.depth_r = 0;
    if (W > sizeof(root) || voleith_rs_membership_validate(&cfg) != 0)
        return -1;

    for (i = 0; i < MERKLE_MEMBERS; i++)
        for (j = 0; j < MERKLE_SK_BYTES; j++)
            sks[i * MERKLE_SK_BYTES + j] = (uint8_t)(i * 31u + j * 7u + 0x11u);

    sib = calloc((size_t)MERKLE_MEMBERS * MERKLE_DEPTH * W, 1);
    if (sib == NULL)
        return -1;
    if (voleith_rsv1_ring_build(&cfg, sks, MERKLE_MEMBERS, root, paths, sib) !=
        0)
        goto done;

    s->c = voleith_gf8_circuit_new();
    if (s->c == NULL ||
        voleith_rs_membership_build_circuit(s->c, &cfg, &layout) != 0)
        goto done;
    s->witness = calloc(layout.witness_bytes, 1);
    s->instance = calloc(layout.instance_bytes, 1);
    if (s->witness == NULL || s->instance == NULL)
        goto done;
    if (voleith_rs_membership_pack_witness(
            &cfg, &layout, sks + MERKLE_SIGNER * MERKLE_SK_BYTES,
            &paths[MERKLE_SIGNER], NULL, s->witness) != 0)
        goto done;
    memcpy(s->instance + layout.inst_root_off, root, layout.inst_root_bytes);
    rc = 0;

done:
    free(sib);
    return rc;
}

static void
run_merkle(void)
{
    static const struct {
        const char *name;
        const voleith_node_hash_vt *norm;
        const voleith_node_hash_vt *d7;
        const char *norm_label;
        const char *d7_label;
    } cfgs[] = {
        {"membership, depth 10, Hirose", &voleith_node_hash_hirose_norm,
         &voleith_node_hash_hirose_d7, "hirose norm", "hirose d7"},
        {"membership, depth 10, Grostl-256",
         &voleith_node_hash_grostl256_fixed_norm,
         &voleith_node_hash_grostl256_fixed_d7, "grostl256-fixed norm",
         "grostl256-fixed d7"},
    };
    size_t i;

    for (i = 0; i < sizeof(cfgs) / sizeof(cfgs[0]); i++) {
        gf8_stmt_t sn, sd;
        int bn = build_merkle(&sn, cfgs[i].norm);
        int bd = build_merkle(&sd, cfgs[i].d7);

        if (bn != 0 || bd != 0) {
            printf("| Merkle | %s | - | - | BUILD FAILED | | | | | |\n",
                   cfgs[i].name);
            failures++;
        } else {
            gf8_report_all("Merkle", cfgs[i].name, &sn, cfgs[i].norm_label, &sd,
                           cfgs[i].d7_label);
        }
        gf8_stmt_free(&sn);
        gf8_stmt_free(&sd);
    }
}

int
main(void)
{
    printf("Low-degree circuit families on the v2 and v3 provers.\n");
    printf("Single-threaded; %d prove and %d verify runs after %d warm-up; "
           "times in ms.\n\n",
           BENCH_PROVE_ITERS, BENCH_VERIFY_ITERS, BENCH_WARMUP);
    printf("| Family | Statement | Set | Circuit | Committed bits | "
           "Proof bytes | Prove min | Prove median | Verify min | "
           "Verify median |\n");
    printf("|---|---|---|---|---|---|---|---|---|---|\n");

    run_range();
    run_rlnc();
    run_cert();
    run_merkle();

    if (failures != 0)
        printf("\n%d FAILURE(S)\n", failures);
    return failures ? 1 : 0;
}
