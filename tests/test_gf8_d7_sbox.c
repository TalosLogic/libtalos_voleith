/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * test_gf8_d7_sbox.c - degree-7 AES S-box evaluation primitive (ticket A1).
 *
 * Covers the cipher-agnostic d7 S-box core voleith_gf8_assert_d7_sbox:
 *   - exhaustive in-the-clear eval == standard AES S-box over all 256 inputs,
 *   - qs_degree == 7,
 *   - full round trip on v3 sets, with tamper / wrong-seed / wrong-witness
 *     rejection.  A v2 set does not prove a degree-7 circuit
 *     (test_v2_degree_limit).
 */

#include "gf8_circuit.h"
#include "gf8_proof.h"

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

/* Standard NIST AES S-box (public constant), the clear-domain oracle. */
static const uint8_t SBOX[256] = {
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b,
    0xfe, 0xd7, 0xab, 0x76, 0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0,
    0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0, 0xb7, 0xfd, 0x93, 0x26,
    0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2,
    0xeb, 0x27, 0xb2, 0x75, 0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0,
    0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84, 0x53, 0xd1, 0x00, 0xed,
    0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f,
    0x50, 0x3c, 0x9f, 0xa8, 0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5,
    0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2, 0xcd, 0x0c, 0x13, 0xec,
    0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14,
    0xde, 0x5e, 0x0b, 0xdb, 0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c,
    0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79, 0xe7, 0xc8, 0x37, 0x6d,
    0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f,
    0x4b, 0xbd, 0x8b, 0x8a, 0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e,
    0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e, 0xe1, 0xf8, 0x98, 0x11,
    0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f,
    0xb0, 0x54, 0xbb, 0x16};

/* Build a circuit of `n` d7 S-boxes: n input witnesses then n output
 * witnesses, asserted out[i] = Sbox(in[i]).  Witness layout: in[0..n-1] then
 * out[0..n-1]. */
static voleith_gf8_circuit_t *
build_d7_circuit(unsigned int n)
{
    voleith_gf8_circuit_t *c = voleith_gf8_circuit_new();
    voleith_gf8_wire_id *in, *out;
    unsigned int i;

    if (!c)
        return NULL;
    in = malloc((size_t)n * sizeof(*in));
    out = malloc((size_t)n * sizeof(*out));
    if (!in || !out) {
        free(in);
        free(out);
        voleith_gf8_circuit_free(c);
        return NULL;
    }
    for (i = 0; i < n; i++)
        in[i] = voleith_gf8_add_witness(c);
    for (i = 0; i < n; i++)
        out[i] = voleith_gf8_add_witness(c);
    voleith_gf8_assert_d7_sbox(c, in, out, n);
    free(in);
    free(out);
    return c;
}

static void
test_exhaustive_eval(void)
{
    printf("\n[d7 S-box: exhaustive eval vs AES S-box]\n");
    voleith_gf8_circuit_t *c = build_d7_circuit(1);
    if (!c || !voleith_gf8_circuit_ok(c)) {
        CHECK(0, "circuit build");
        voleith_gf8_circuit_free(c);
        return;
    }
    size_t n_wires = voleith_gf8_circuit_wire_count(c);
    uint8_t *wv = calloc(n_wires ? n_wires : 1, 1);
    int ok_all = 1, bad_all = 1;
    for (int x = 0; x < 256; x++) {
        uint8_t wit[2];
        wit[0] = (uint8_t)x;
        wit[1] = SBOX[x];
        if (voleith_gf8_circuit_eval(c, wit, NULL, wv) != 1)
            ok_all = 0;
        wit[1] = SBOX[x] ^ 0x01u; /* wrong output must be rejected */
        if (voleith_gf8_circuit_eval(c, wit, NULL, wv) != 0)
            bad_all = 0;
    }
    CHECK(ok_all, "eval accepts out == Sbox(in) for all 256 inputs");
    CHECK(bad_all, "eval rejects a wrong output for all 256 inputs");
    free(wv);
    voleith_gf8_circuit_free(c);
}

static void
test_qs_degree(void)
{
    printf("\n[d7 S-box: qs_degree]\n");
    voleith_gf8_circuit_t *c = build_d7_circuit(1);
    CHECK(c && voleith_gf8_circuit_qs_degree(c) == 7u,
          "qs_degree == 7 on a d7 S-box circuit");
    voleith_gf8_circuit_free(c);
}

static void
test_roundtrip(const voleith_params_t *params, const char *label)
{
    printf("\n[d7 S-box two-phase round trip: %s]\n", label);

    const unsigned int n = 32u; /* ell = 64 >= lambda/8 for all levels */
    voleith_gf8_circuit_t *c = build_d7_circuit(n);
    if (!c || !voleith_gf8_circuit_ok(c)) {
        CHECK(0, "circuit build");
        voleith_gf8_circuit_free(c);
        return;
    }
    size_t nwit = voleith_gf8_circuit_witness_count(c);
    uint8_t *witness = calloc(nwit ? nwit : 1, 1);
    for (unsigned int i = 0; i < n; i++) {
        uint8_t x = (uint8_t)(7u * i + 3u);
        witness[i] = x;           /* in[i]  */
        witness[n + i] = SBOX[x]; /* out[i] */
    }
    uint8_t fs_seed[16];
    memset(fs_seed, 0x4d, sizeof(fs_seed));

    voleith_proof_t proof;
    memset(&proof, 0, sizeof(proof));
    CHECK(voleith_gf8_prove(&proof, params, c, witness,
                            voleith_gf8_circuit_witness_byte_len(c), NULL,
                            voleith_gf8_circuit_instance_byte_len(c), fs_seed,
                            sizeof(fs_seed), NULL, NULL) == 0,
          "prove ok (valid witness)");
    CHECK(voleith_gf8_verify(&proof, params, c, NULL,
                             voleith_gf8_circuit_instance_byte_len(c), fs_seed,
                             sizeof(fs_seed), NULL) == 0,
          "verify accepts valid degree-7 proof");

    /* Tamper: a strided sample of flipped bytes must each break verification. */
    if (proof.data && proof.len > 0) {
        int all_rejected = 1;
        size_t step = proof.len / 24u + 1u;
        for (size_t i = 0; i < proof.len; i += step) {
            proof.data[i] ^= 0x01u;
            if (voleith_gf8_verify(&proof, params, c, NULL,
                                   voleith_gf8_circuit_instance_byte_len(c),
                                   fs_seed, sizeof(fs_seed), NULL) == 0)
                all_rejected = 0;
            proof.data[i] ^= 0x01u;
        }
        CHECK(all_rejected, "verify rejects tampered proof");
    }

    /* Wrong FS seed must be rejected. */
    {
        uint8_t bad_seed[16];
        memset(bad_seed, 0x99, sizeof(bad_seed));
        CHECK(voleith_gf8_verify(&proof, params, c, NULL,
                                 voleith_gf8_circuit_instance_byte_len(c),
                                 bad_seed, sizeof(bad_seed), NULL) != 0,
              "verify rejects wrong FS seed");
    }
    voleith_proof_free(&proof);

    /* Wrong witness: out[0] != Sbox(in[0]); the checked prover must refuse. */
    {
        voleith_gf8_circuit_t *c2 = build_d7_circuit(n);
        uint8_t *bad = calloc(nwit ? nwit : 1, 1);
        memcpy(bad, witness, nwit);
        bad[n] ^= 0x01u; /* corrupt out[0] */
        voleith_proof_t bp;
        memset(&bp, 0, sizeof(bp));
        CHECK(voleith_gf8_prove(&bp, params, c2, bad,
                                voleith_gf8_circuit_witness_byte_len(c2), NULL,
                                voleith_gf8_circuit_instance_byte_len(c2),
                                fs_seed, sizeof(fs_seed), NULL, NULL) != 0,
              "prove refuses witness with out != Sbox(in)");
        voleith_proof_free(&bp);
        free(bad);
        voleith_gf8_circuit_free(c2);
    }

    free(witness);
    voleith_gf8_circuit_free(c);
}

int
main(void)
{
    printf("=== test_gf8_d7_sbox ===\n");

    test_exhaustive_eval();
    test_qs_degree();
    test_roundtrip(&voleith_params_em_128f_v3, "em_128f_v3");
    test_roundtrip(&voleith_params_em_256f_v3, "em_256f_v3");

    printf("\n=== Results: %d passed, %d failed ===\n", g_pass, g_fail);
    return (g_fail > 0) ? 1 : 0;
}
