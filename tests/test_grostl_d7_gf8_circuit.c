/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * test_grostl_d7_gf8_circuit.c - degree-7 Grostl circuit (ticket G1).
 *
 * Validates that the degree-7 twin produces a digest byte-identical to the
 * NIST-KAT-validated software path (core/grostl.c) and to the norm twin, that
 * it opens at QuickSilver degree 7, that its witness is smaller than the norm
 * twin, that the node variants match the norm node circuits, and that it round
 * trips through the prover / verifier on v3 sets (with tamper /
 * wrong-instance / wrong-witness rejection).  A v2 set does not prove a
 * degree-7 circuit (test_v2_degree_limit).
 */

#include "grostl_d7_gf8_circuit.h"
#include "grostl_norm_gf8_circuit.h"
#include "grostl_gf8_node_internal.h" /* the node functions are internal */
#include "gf8_proof.h"

#include "../core/grostl.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, msg)                                                       \
    do {                                                                       \
        if (cond) {                                                            \
            g_pass++;                                                          \
        } else {                                                               \
            printf("  FAIL: %s (line %d)\n", msg, __LINE__);                   \
            g_fail++;                                                          \
        }                                                                      \
    } while (0)

/* ================================================================
 * Digest parity: d7 circuit eval == software grostl == norm circuit eval.
 * ================================================================ */

static int
eval_d7_256(const uint8_t *msg, size_t msg_bytes, uint8_t md[32])
{
    voleith_gf8_circuit_t *c = voleith_gf8_circuit_new();
    voleith_gf8_wire_id out[32];
    voleith_gf8_wire_id *mw =
        (msg_bytes > 0) ? malloc(msg_bytes * sizeof(*mw)) : NULL;
    for (size_t i = 0; i < msg_bytes; i++)
        mw[i] = voleith_gf8_add_witness(c);
    voleith_grostl256_d7_gf8_circuit(c, mw, msg_bytes, out);

    size_t wbytes = voleith_grostl256_d7_gf8_witness_bytes(msg_bytes);
    uint8_t *w = malloc(wbytes);
    voleith_grostl256_d7_gf8_build_witness(msg, msg_bytes, w);
    size_t nw = voleith_gf8_circuit_wire_count(c);
    uint8_t *vals = calloc(nw ? nw : 1, 1);
    int ok = vals && voleith_gf8_circuit_eval(c, w, NULL, vals) == 1;
    if (ok)
        for (int i = 0; i < 32; i++)
            md[i] = vals[out[i]];

    free(mw);
    free(w);
    free(vals);
    voleith_gf8_circuit_free(c);
    return ok;
}

static int
eval_d7_512(const uint8_t *msg, size_t msg_bytes, uint8_t md[64])
{
    voleith_gf8_circuit_t *c = voleith_gf8_circuit_new();
    voleith_gf8_wire_id out[64];
    voleith_gf8_wire_id *mw =
        (msg_bytes > 0) ? malloc(msg_bytes * sizeof(*mw)) : NULL;
    for (size_t i = 0; i < msg_bytes; i++)
        mw[i] = voleith_gf8_add_witness(c);
    voleith_grostl512_d7_gf8_circuit(c, mw, msg_bytes, out);

    size_t wbytes = voleith_grostl512_d7_gf8_witness_bytes(msg_bytes);
    uint8_t *w = malloc(wbytes);
    voleith_grostl512_d7_gf8_build_witness(msg, msg_bytes, w);
    size_t nw = voleith_gf8_circuit_wire_count(c);
    uint8_t *vals = calloc(nw ? nw : 1, 1);
    int ok = vals && voleith_gf8_circuit_eval(c, w, NULL, vals) == 1;
    if (ok)
        for (int i = 0; i < 64; i++)
            md[i] = vals[out[i]];

    free(mw);
    free(w);
    free(vals);
    voleith_gf8_circuit_free(c);
    return ok;
}

static void
test_digest_parity(void)
{
    static const size_t shapes[] = {0, 3, 55, 56, 64, 200};
    uint8_t msg[256];
    for (size_t i = 0; i < sizeof(msg); i++)
        msg[i] = (uint8_t)(i * 7u + 1u);

    for (size_t s = 0; s < sizeof(shapes) / sizeof(shapes[0]); s++) {
        size_t n = shapes[s];
        uint8_t d7[32], sw[32];
        int ok = eval_d7_256(msg, n, d7);
        voleith_grostl256(sw, msg, n);
        CHECK(ok && memcmp(d7, sw, 32) == 0,
              "Grostl-256 d7 digest == software");
    }
    for (size_t s = 0; s < sizeof(shapes) / sizeof(shapes[0]); s++) {
        size_t n = shapes[s];
        uint8_t d7[64], sw[64];
        int ok = eval_d7_512(msg, n, d7);
        voleith_grostl512(sw, msg, n);
        CHECK(ok && memcmp(d7, sw, 64) == 0,
              "Grostl-512 d7 digest == software");
    }
}

/* ================================================================
 * qs_degree == 7 and witness smaller than the norm twin.
 * ================================================================ */

static void
test_shape(void)
{
    size_t n = 55; /* single block */
    voleith_gf8_circuit_t *c = voleith_gf8_circuit_new();
    voleith_gf8_wire_id out[32];
    voleith_gf8_wire_id mw[55];
    for (size_t i = 0; i < n; i++)
        mw[i] = voleith_gf8_add_witness(c);
    voleith_grostl256_d7_gf8_circuit(c, mw, n, out);
    CHECK(voleith_gf8_circuit_ok(c), "Grostl-256 d7 circuit built");
    CHECK(voleith_gf8_circuit_qs_degree(c) == 7u, "Grostl-256 qs_degree == 7");
    CHECK(voleith_gf8_circuit_witness_count(c) ==
              voleith_grostl256_d7_gf8_witness_bytes(n),
          "Grostl-256 witness_count matches layout");
    voleith_gf8_circuit_free(c);

    /* d7 witness < norm witness for the same message (per-byte win). */
    CHECK(voleith_grostl256_d7_gf8_witness_bytes(n) <
              voleith_grostl256_norm_gf8_witness_bytes(n),
          "Grostl-256 d7 witness smaller than norm");
    CHECK(voleith_grostl512_d7_gf8_witness_bytes(n) <
              voleith_grostl512_norm_gf8_witness_bytes(n),
          "Grostl-512 d7 witness smaller than norm");
    printf(
        "  [witness] Grostl-256 d7=%zu norm=%zu; Grostl-512 d7=%zu norm=%zu\n",
        voleith_grostl256_d7_gf8_witness_bytes(n),
        voleith_grostl256_norm_gf8_witness_bytes(n),
        voleith_grostl512_d7_gf8_witness_bytes(n),
        voleith_grostl512_norm_gf8_witness_bytes(n));
}

/* ================================================================
 * Node-circuit parity: d7 node == norm node, same iv / block.
 * ================================================================ */

static int
eval_node256(int d7, const uint8_t iv[64], const uint8_t block[64],
             uint8_t md[32])
{
    voleith_gf8_circuit_t *c = voleith_gf8_circuit_new();
    voleith_gf8_wire_id bw[64], out[32];
    for (int i = 0; i < 64; i++)
        bw[i] = voleith_gf8_add_witness(c);
    if (d7)
        voleith_grostl256_d7_gf8_node_circuit(c, iv, bw, out);
    else
        voleith_grostl256_norm_gf8_node_circuit(c, iv, bw, out);

    size_t invin = d7 ? voleith_grostl256_d7_gf8_node_invin_bytes()
                      : voleith_grostl256_norm_gf8_node_invin_bytes();
    uint8_t *w = malloc(64u + invin);
    memcpy(w, block, 64);
    if (d7)
        voleith_grostl256_d7_gf8_node_build_witness(iv, block, w + 64);
    else
        voleith_grostl256_norm_gf8_node_build_witness(iv, block, w + 64);

    size_t nw = voleith_gf8_circuit_wire_count(c);
    uint8_t *vals = calloc(nw ? nw : 1, 1);
    int ok = vals && voleith_gf8_circuit_eval(c, w, NULL, vals) == 1;
    if (ok)
        for (int i = 0; i < 32; i++)
            md[i] = vals[out[i]];

    free(w);
    free(vals);
    voleith_gf8_circuit_free(c);
    return ok;
}

static void
test_node_parity(void)
{
    uint8_t iv[64], block[64];
    for (int i = 0; i < 64; i++) {
        iv[i] = (uint8_t)(0x10u + i);
        block[i] = (uint8_t)(0xa0u ^ (i * 3u));
    }
    uint8_t d7[32], norm[32];
    int ok1 = eval_node256(1, iv, block, d7);
    int ok2 = eval_node256(0, iv, block, norm);
    CHECK(ok1 && ok2 && memcmp(d7, norm, 32) == 0,
          "Grostl-256 d7 node digest == norm node digest");
    CHECK(voleith_grostl256_d7_gf8_node_invin_bytes() <
              voleith_grostl256_norm_gf8_node_invin_bytes(),
          "Grostl-256 d7 node invin smaller than norm");
}

/* ================================================================
 * Two-phase proof round trip: prove knowledge of a message hashing to the
 * public digest (bound as an instance).
 * ================================================================ */

static void
test_roundtrip256(const voleith_params_t *params, const char *label)
{
    printf("\n[Grostl-256 d7 round trip: %s]\n", label);
    static const uint8_t MSG[3] = {0x61, 0x62, 0x63}; /* "abc" */
    size_t n = sizeof(MSG);

    voleith_gf8_circuit_t *c = voleith_gf8_circuit_new();
    voleith_gf8_wire_id mw[3], out[32];
    for (size_t i = 0; i < n; i++)
        mw[i] = voleith_gf8_add_witness(c);
    voleith_grostl256_d7_gf8_circuit(c, mw, n, out);
    for (int i = 0; i < 32; i++) {
        voleith_gf8_wire_id iv = voleith_gf8_add_instance(c);
        voleith_gf8_assert_equal(c, out[i], iv);
    }

    size_t wbytes = voleith_grostl256_d7_gf8_witness_bytes(n);
    uint8_t *w = malloc(wbytes);
    voleith_grostl256_d7_gf8_build_witness(MSG, n, w);
    uint8_t md[32];
    voleith_grostl256(md, MSG, n);

    uint8_t fs[16];
    memset(fs, 0x5c, sizeof(fs));

    voleith_proof_t proof;
    memset(&proof, 0, sizeof(proof));
    CHECK(voleith_gf8_prove(&proof, params, c, w,
                            voleith_gf8_circuit_witness_byte_len(c), md,
                            voleith_gf8_circuit_instance_byte_len(c), fs,
                            sizeof(fs), NULL, NULL) == 0,
          "prove ok");
    CHECK(voleith_gf8_verify(&proof, params, c, md,
                             voleith_gf8_circuit_instance_byte_len(c), fs,
                             sizeof(fs), NULL) == 0,
          "verify accepts valid degree-7 Grostl proof");
    printf("  [proof.len] %zu bytes\n", proof.len);

    if (proof.data && proof.len > 0) {
        int rej = 1;
        size_t step = proof.len / 16u + 1u;
        for (size_t i = 0; i < proof.len; i += step) {
            proof.data[i] ^= 0x01u;
            if (voleith_gf8_verify(&proof, params, c, md,
                                   voleith_gf8_circuit_instance_byte_len(c), fs,
                                   sizeof(fs), NULL) == 0)
                rej = 0;
            proof.data[i] ^= 0x01u;
        }
        CHECK(rej, "verify rejects tampered proof");
    }
    {
        uint8_t bad[32];
        memcpy(bad, md, 32);
        bad[0] ^= 0x01u;
        CHECK(voleith_gf8_verify(&proof, params, c, bad,
                                 voleith_gf8_circuit_instance_byte_len(c), fs,
                                 sizeof(fs), NULL) != 0,
              "verify rejects wrong digest");
    }
    voleith_proof_free(&proof);

    /* Wrong witness: corrupt a committed s_tilde byte; checked prover refuses. */
    {
        uint8_t *bw = malloc(wbytes);
        memcpy(bw, w, wbytes);
        bw[n] ^= 0x01u; /* first internal committed byte (after the msg) */
        voleith_proof_t bp;
        memset(&bp, 0, sizeof(bp));
        CHECK(voleith_gf8_prove(&bp, params, c, bw,
                                voleith_gf8_circuit_witness_byte_len(c), md,
                                voleith_gf8_circuit_instance_byte_len(c), fs,
                                sizeof(fs), NULL, NULL) != 0,
              "prove refuses inconsistent witness");
        voleith_proof_free(&bp);
        free(bw);
    }

    free(w);
    voleith_gf8_circuit_free(c);
}

static void
test_roundtrip512(const voleith_params_t *params, const char *label)
{
    printf("\n[Grostl-512 d7 round trip: %s]\n", label);
    static const uint8_t MSG[3] = {0x61, 0x62, 0x63};
    size_t n = sizeof(MSG);

    voleith_gf8_circuit_t *c = voleith_gf8_circuit_new();
    voleith_gf8_wire_id mw[3], out[64];
    for (size_t i = 0; i < n; i++)
        mw[i] = voleith_gf8_add_witness(c);
    voleith_grostl512_d7_gf8_circuit(c, mw, n, out);
    for (int i = 0; i < 64; i++) {
        voleith_gf8_wire_id iv = voleith_gf8_add_instance(c);
        voleith_gf8_assert_equal(c, out[i], iv);
    }

    size_t wbytes = voleith_grostl512_d7_gf8_witness_bytes(n);
    uint8_t *w = malloc(wbytes);
    voleith_grostl512_d7_gf8_build_witness(MSG, n, w);
    uint8_t md[64];
    voleith_grostl512(md, MSG, n);

    uint8_t fs[16];
    memset(fs, 0x3a, sizeof(fs));

    voleith_proof_t proof;
    memset(&proof, 0, sizeof(proof));
    CHECK(voleith_gf8_prove(&proof, params, c, w,
                            voleith_gf8_circuit_witness_byte_len(c), md,
                            voleith_gf8_circuit_instance_byte_len(c), fs,
                            sizeof(fs), NULL, NULL) == 0,
          "prove ok");
    CHECK(voleith_gf8_verify(&proof, params, c, md,
                             voleith_gf8_circuit_instance_byte_len(c), fs,
                             sizeof(fs), NULL) == 0,
          "verify accepts valid degree-7 Grostl-512 proof");
    voleith_proof_free(&proof);

    free(w);
    voleith_gf8_circuit_free(c);
}

int
main(void)
{
    printf("=== test_grostl_d7_gf8_circuit ===\n");

    test_digest_parity();
    test_shape();
    test_node_parity();
    test_roundtrip256(&voleith_params_em_128f_v3, "em_128f_v3");
    test_roundtrip512(&voleith_params_em_256f_v3, "em_256f_v3");

    printf("\n=== Results: %d passed, %d failed ===\n", g_pass, g_fail);
    return (g_fail > 0) ? 1 : 0;
}
