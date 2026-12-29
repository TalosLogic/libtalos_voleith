/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * test_aes_d7_gf8_circuit.c - degree-7 AES data-path clear-domain reference
 * and witness layout (ticket A2, chunk 1).  Validates the committed-state
 * tracing (spec Fig 7.13 / 7.17) by checking the produced ciphertext against
 * the FIPS-197 known-answer vectors, before the in-circuit proof layer exists.
 */

#include "aes_d7_gf8_circuit.h"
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

/* FIPS-197 Appendix B/C example vectors. */
static const uint8_t PT[16] = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
                               0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff};

static const uint8_t KEY128[16] = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05,
                                   0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b,
                                   0x0c, 0x0d, 0x0e, 0x0f};
static const uint8_t CT128[16] = {0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b,
                                  0x04, 0x30, 0xd8, 0xcd, 0xb7, 0x80,
                                  0x70, 0xb4, 0xc5, 0x5a};

static const uint8_t KEY256[32] = {
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a,
    0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15,
    0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f};
static const uint8_t CT256[16] = {0x8e, 0xa2, 0xb7, 0xca, 0x51, 0x67,
                                  0x45, 0xbf, 0xea, 0xfc, 0x49, 0x90,
                                  0x4b, 0x49, 0x60, 0x89};

/*
 * Build the in-circuit AES-d7 encryption (key = witness, plaintext = const),
 * eval it with the build_witness output, and check: all constraints satisfied,
 * qs_degree == 7, produced output == ciphertext, witness_count == layout, and a
 * tampered committed state is rejected.  Exercises the round-pair clear-domain
 * eval without the proof layer.
 */
static void
test_circuit128(void)
{
    voleith_gf8_circuit_t *c = voleith_gf8_circuit_new();
    voleith_gf8_wire_id key[16], pt[16], out[16];
    for (int i = 0; i < 16; i++)
        key[i] = voleith_gf8_add_witness(c);
    for (int i = 0; i < 16; i++)
        pt[i] = voleith_gf8_add_const(c, PT[i]);
    voleith_aes128_d7_gf8_circuit(c, key, pt, out);
    CHECK(voleith_gf8_circuit_ok(c), "AES-128 circuit built");
    CHECK(voleith_gf8_circuit_qs_degree(c) == 7u, "AES-128 qs_degree == 7");
    CHECK(voleith_gf8_circuit_witness_count(c) ==
              VOLEITH_AES128_D7_GF8_WITNESS_BYTES,
          "AES-128 witness_count matches layout");

    uint8_t w[VOLEITH_AES128_D7_GF8_WITNESS_BYTES], ct[16];
    voleith_aes128_d7_gf8_build_witness(KEY128, PT, w, ct);
    size_t nw = voleith_gf8_circuit_wire_count(c);
    uint8_t *wv = calloc(nw ? nw : 1, 1);
    CHECK(voleith_gf8_circuit_eval(c, w, NULL, wv) == 1,
          "AES-128 circuit satisfied by build_witness");
    int out_ok = 1;
    for (int i = 0; i < 16; i++)
        if (wv[out[i]] != ct[i])
            out_ok = 0;
    CHECK(out_ok, "AES-128 produced output equals ciphertext");

    /* Tamper a committed state byte (first state byte, after key+ks). */
    w[16 + 40] ^= 0x01u;
    CHECK(voleith_gf8_circuit_eval(c, w, NULL, wv) == 0,
          "AES-128 tampered committed state rejected");

    free(wv);
    voleith_gf8_circuit_free(c);
}

static void
test_circuit256(void)
{
    voleith_gf8_circuit_t *c = voleith_gf8_circuit_new();
    voleith_gf8_wire_id key[32], pt[16], out[16];
    for (int i = 0; i < 32; i++)
        key[i] = voleith_gf8_add_witness(c);
    for (int i = 0; i < 16; i++)
        pt[i] = voleith_gf8_add_const(c, PT[i]);
    voleith_aes256_d7_gf8_circuit(c, key, pt, out);
    CHECK(voleith_gf8_circuit_ok(c), "AES-256 circuit built");
    CHECK(voleith_gf8_circuit_qs_degree(c) == 7u, "AES-256 qs_degree == 7");
    CHECK(voleith_gf8_circuit_witness_count(c) ==
              VOLEITH_AES256_D7_GF8_WITNESS_BYTES,
          "AES-256 witness_count matches layout");

    uint8_t w[VOLEITH_AES256_D7_GF8_WITNESS_BYTES], ct[16];
    voleith_aes256_d7_gf8_build_witness(KEY256, PT, w, ct);
    size_t nw = voleith_gf8_circuit_wire_count(c);
    uint8_t *wv = calloc(nw ? nw : 1, 1);
    CHECK(voleith_gf8_circuit_eval(c, w, NULL, wv) == 1,
          "AES-256 circuit satisfied by build_witness");
    int out_ok = 1;
    for (int i = 0; i < 16; i++)
        if (wv[out[i]] != ct[i])
            out_ok = 0;
    CHECK(out_ok, "AES-256 produced output equals ciphertext");

    w[32 + 52] ^= 0x01u;
    CHECK(voleith_gf8_circuit_eval(c, w, NULL, wv) == 0,
          "AES-256 tampered committed state rejected");

    free(wv);
    voleith_gf8_circuit_free(c);
}

/*
 * Full two-phase proof round trip: prove knowledge of a key whose AES
 * encryption of the public plaintext equals the public ciphertext (bound as an
 * instance), through the degree-7 meet-in-the-middle prover / verifier.
 */
static void
test_roundtrip128(const voleith_params_t *params, const char *label)
{
    printf("\n[AES-128 d7 round trip: %s]\n", label);
    voleith_gf8_circuit_t *c = voleith_gf8_circuit_new();
    voleith_gf8_wire_id key[16], pt[16], out[16];
    for (int i = 0; i < 16; i++)
        key[i] = voleith_gf8_add_witness(c);
    for (int i = 0; i < 16; i++)
        pt[i] = voleith_gf8_add_const(c, PT[i]);
    voleith_aes128_d7_gf8_circuit(c, key, pt, out);
    for (int i = 0; i < 16; i++) {
        voleith_gf8_wire_id iv = voleith_gf8_add_instance(c);
        voleith_gf8_assert_equal(c, out[i], iv);
    }
    uint8_t w[VOLEITH_AES128_D7_GF8_WITNESS_BYTES], ct[16];
    voleith_aes128_d7_gf8_build_witness(KEY128, PT, w, ct);
    size_t nwit = voleith_gf8_circuit_witness_count(c);
    uint8_t fs[16];
    memset(fs, 0x5c, sizeof(fs));

    voleith_proof_t proof;
    memset(&proof, 0, sizeof(proof));
    CHECK(voleith_gf8_prove(&proof, params, c, w,
                            voleith_gf8_circuit_witness_byte_len(c), ct,
                            voleith_gf8_circuit_instance_byte_len(c), fs,
                            sizeof(fs), NULL, NULL) == 0,
          "prove ok");
    CHECK(voleith_gf8_verify(&proof, params, c, ct,
                             voleith_gf8_circuit_instance_byte_len(c), fs,
                             sizeof(fs), NULL) == 0,
          "verify accepts valid degree-7 AES proof");
    /* Tamper the proof body. */
    if (proof.data && proof.len > 0) {
        int rej = 1;
        size_t step = proof.len / 16u + 1u;
        for (size_t i = 0; i < proof.len; i += step) {
            proof.data[i] ^= 0x01u;
            if (voleith_gf8_verify(&proof, params, c, ct,
                                   voleith_gf8_circuit_instance_byte_len(c), fs,
                                   sizeof(fs), NULL) == 0)
                rej = 0;
            proof.data[i] ^= 0x01u;
        }
        CHECK(rej, "verify rejects tampered proof");
    }
    /* Wrong public ciphertext (instance bound). */
    {
        uint8_t bad[16];
        memcpy(bad, ct, 16);
        bad[0] ^= 0x01u;
        CHECK(voleith_gf8_verify(&proof, params, c, bad,
                                 voleith_gf8_circuit_instance_byte_len(c), fs,
                                 sizeof(fs), NULL) != 0,
              "verify rejects wrong ciphertext");
    }
    voleith_proof_free(&proof);

    /* Wrong witness: corrupt a committed state; checked prover must refuse. */
    {
        voleith_gf8_circuit_t *c2 = voleith_gf8_circuit_new();
        voleith_gf8_wire_id k2[16], p2[16], o2[16];
        for (int i = 0; i < 16; i++)
            k2[i] = voleith_gf8_add_witness(c2);
        for (int i = 0; i < 16; i++)
            p2[i] = voleith_gf8_add_const(c2, PT[i]);
        voleith_aes128_d7_gf8_circuit(c2, k2, p2, o2);
        for (int i = 0; i < 16; i++) {
            voleith_gf8_wire_id iv = voleith_gf8_add_instance(c2);
            voleith_gf8_assert_equal(c2, o2[i], iv);
        }
        uint8_t bw[VOLEITH_AES128_D7_GF8_WITNESS_BYTES];
        memcpy(bw, w, nwit);
        bw[16 + 40] ^= 0x01u; /* corrupt first committed state byte */
        voleith_proof_t bp;
        memset(&bp, 0, sizeof(bp));
        CHECK(voleith_gf8_prove(&bp, params, c2, bw,
                                voleith_gf8_circuit_witness_byte_len(c2), ct,
                                voleith_gf8_circuit_instance_byte_len(c2), fs,
                                sizeof(fs), NULL, NULL) != 0,
              "prove refuses inconsistent witness");
        voleith_proof_free(&bp);
        voleith_gf8_circuit_free(c2);
    }
    voleith_gf8_circuit_free(c);
}

static void
test_roundtrip256(const voleith_params_t *params, const char *label)
{
    printf("\n[AES-256 d7 round trip: %s]\n", label);
    voleith_gf8_circuit_t *c = voleith_gf8_circuit_new();
    voleith_gf8_wire_id key[32], pt[16], out[16];
    for (int i = 0; i < 32; i++)
        key[i] = voleith_gf8_add_witness(c);
    for (int i = 0; i < 16; i++)
        pt[i] = voleith_gf8_add_const(c, PT[i]);
    voleith_aes256_d7_gf8_circuit(c, key, pt, out);
    for (int i = 0; i < 16; i++) {
        voleith_gf8_wire_id iv = voleith_gf8_add_instance(c);
        voleith_gf8_assert_equal(c, out[i], iv);
    }
    uint8_t w[VOLEITH_AES256_D7_GF8_WITNESS_BYTES], ct[16];
    voleith_aes256_d7_gf8_build_witness(KEY256, PT, w, ct);
    uint8_t fs[16];
    memset(fs, 0x3a, sizeof(fs));

    voleith_proof_t proof;
    memset(&proof, 0, sizeof(proof));
    CHECK(voleith_gf8_prove(&proof, params, c, w,
                            voleith_gf8_circuit_witness_byte_len(c), ct,
                            voleith_gf8_circuit_instance_byte_len(c), fs,
                            sizeof(fs), NULL, NULL) == 0,
          "prove ok");
    CHECK(voleith_gf8_verify(&proof, params, c, ct,
                             voleith_gf8_circuit_instance_byte_len(c), fs,
                             sizeof(fs), NULL) == 0,
          "verify accepts valid degree-7 AES-256 proof");
    voleith_proof_free(&proof);
    voleith_gf8_circuit_free(c);
}

int
main(void)
{
    printf("=== test_aes_d7_gf8_circuit ===\n");

    /* AES-128 */
    {
        uint8_t w[VOLEITH_AES128_D7_GF8_WITNESS_BYTES], ct[16], w2[sizeof(w)],
            ct2[16];
        voleith_aes128_d7_gf8_build_witness(KEY128, PT, w, ct);
        CHECK(memcmp(ct, CT128, 16) == 0,
              "AES-128 ciphertext matches FIPS-197");
        CHECK(memcmp(w, KEY128, 16) == 0,
              "AES-128 witness begins with the key");
        /* Determinism. */
        voleith_aes128_d7_gf8_build_witness(KEY128, PT, w2, ct2);
        CHECK(memcmp(w, w2, sizeof(w)) == 0 && memcmp(ct, ct2, 16) == 0,
              "AES-128 build_witness is deterministic");
        /* Witness is smaller than the norm twin (176 bytes). */
        CHECK(VOLEITH_AES128_D7_GF8_WITNESS_BYTES < 176u,
              "AES-128 d7 witness smaller than norm (136 < 176)");
    }

    /* AES-256 */
    {
        uint8_t w[VOLEITH_AES256_D7_GF8_WITNESS_BYTES], ct[16];
        voleith_aes256_d7_gf8_build_witness(KEY256, PT, w, ct);
        CHECK(memcmp(ct, CT256, 16) == 0,
              "AES-256 ciphertext matches FIPS-197");
        CHECK(memcmp(w, KEY256, 32) == 0,
              "AES-256 witness begins with the key");
        CHECK(VOLEITH_AES256_D7_GF8_WITNESS_BYTES < 252u,
              "AES-256 d7 witness smaller than norm (196 < 252)");
    }

    test_circuit128();
    test_circuit256();
    test_roundtrip128(&voleith_params_em_128f_v3, "em_128f_v3");
    test_roundtrip256(&voleith_params_em_256f_v3, "em_256f_v3");

    printf("\n=== Results: %d passed, %d failed ===\n", g_pass, g_fail);
    return (g_fail > 0) ? 1 : 0;
}
