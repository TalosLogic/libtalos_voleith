/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * test_aes_cmac_kdf_d7_gf8.c - AES-CMAC and KDF-CTR(AES-CMAC) with the degree-7
 * S-box (ticket A2).  Checks that the d7 mode circuits produce the identical
 * tag / derived key material as the norm circuits (the mode is the same; only
 * the inner AES witness encoding differs), that the circuit is satisfied by its
 * build_witness, and that a full proof round trip validates under v3.
 */

#include "aes_cmac_d7_gf8_circuit.h"
#include "aes_cmac_norm_gf8_circuit.h" /* reference */
#include "kdf_ctr_cmac_d7_gf8_circuit.h"
#include "kdf_ctr_cmac_norm_gf8_circuit.h" /* reference */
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

static const uint8_t KEY[16] = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
                                0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f};
static const uint8_t MSG[16] = {0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
                                0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f};

static void
test_cmac_d7(void)
{
    printf("\n[CMAC-d7]\n");
    size_t mbytes = 16;

    /* Tag parity vs the norm circuit (same MAC). */
    uint8_t tag_n[16], tag_d[16];
    uint8_t *wn = malloc(voleith_aes_cmac_norm_gf8_witness_bytes(16, mbytes));
    voleith_aes_cmac_norm_gf8_build_witness(KEY, 16, MSG, mbytes, wn, tag_n);
    free(wn);
    uint8_t *wd = malloc(voleith_aes_cmac_d7_gf8_witness_bytes(16, mbytes));
    voleith_aes_cmac_d7_gf8_build_witness(KEY, 16, MSG, mbytes, wd, tag_d);
    CHECK(memcmp(tag_n, tag_d, 16) == 0, "d7 CMAC tag == norm CMAC tag");

    /* Build the circuit (key witness, message instance), bind tag, round trip. */
    voleith_gf8_circuit_t *c = voleith_gf8_circuit_new();
    voleith_gf8_wire_id key[16], msg[16], tag[16];
    for (int i = 0; i < 16; i++)
        key[i] = voleith_gf8_add_witness(c);
    for (size_t i = 0; i < mbytes; i++)
        msg[i] = voleith_gf8_add_instance(c);
    voleith_aes_cmac_d7_gf8_circuit(c, key, 16, msg, mbytes, tag);
    for (int i = 0; i < 16; i++) {
        voleith_gf8_wire_id iv = voleith_gf8_add_instance(c);
        voleith_gf8_assert_equal(c, tag[i], iv);
    }
    CHECK(voleith_gf8_circuit_ok(c) && voleith_gf8_circuit_qs_degree(c) == 7u,
          "d7 CMAC circuit built, qs_degree 7");
    CHECK(voleith_gf8_circuit_witness_count(c) ==
              voleith_aes_cmac_d7_gf8_witness_bytes(16, mbytes),
          "d7 CMAC witness_count matches helper");

    uint8_t instance[64];
    memcpy(instance, MSG, mbytes);
    memcpy(instance + mbytes, tag_d, 16);
    size_t nw = voleith_gf8_circuit_wire_count(c);
    uint8_t *wv = calloc(nw ? nw : 1, 1);
    CHECK(voleith_gf8_circuit_eval(c, wd, instance, wv) == 1,
          "d7 CMAC circuit satisfied");
    free(wv);

    uint8_t fs[16];
    memset(fs, 0x71, sizeof(fs));
    voleith_proof_t proof;
    memset(&proof, 0, sizeof(proof));
    CHECK(voleith_gf8_prove(&proof, &voleith_params_em_128f_v3, c, wd,
                            voleith_gf8_circuit_witness_byte_len(c), instance,
                            voleith_gf8_circuit_instance_byte_len(c), fs,
                            sizeof(fs), NULL, NULL) == 0,
          "d7 CMAC prove ok (v3)");
    CHECK(voleith_gf8_verify(&proof, &voleith_params_em_128f_v3, c, instance,
                             voleith_gf8_circuit_instance_byte_len(c), fs,
                             sizeof(fs), NULL) == 0,
          "d7 CMAC verify ok (v3)");
    voleith_proof_free(&proof);
    voleith_gf8_circuit_free(c);
    free(wd);
}

static void
test_kdf_d7(void)
{
    printf("\n[KDF-d7]\n");
    size_t fib = 8, obytes = 32;
    uint8_t fixed[8] = {0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27};

    /* Output parity vs the norm circuit. */
    uint8_t out_f[32], out_d[32];
    uint8_t *wf =
        malloc(voleith_kdf_ctr_cmac_norm_gf8_witness_bytes(16, obytes, fib));
    uint8_t *wd =
        malloc(voleith_kdf_ctr_cmac_d7_gf8_witness_bytes(16, obytes, fib));
    CHECK(voleith_kdf_ctr_cmac_norm_gf8_build_witness(KEY, 16, fixed, fib,
                                                      obytes, wf, out_f) == 0,
          "norm KDF witness ok");
    CHECK(voleith_kdf_ctr_cmac_d7_gf8_build_witness(KEY, 16, fixed, fib, obytes,
                                                    wd, out_d) == 0,
          "d7 KDF witness ok");
    CHECK(memcmp(out_f, out_d, 32) == 0, "d7 KDF output == norm KDF output");

    /* Circuit + round trip. */
    voleith_gf8_circuit_t *c = voleith_gf8_circuit_new();
    voleith_gf8_wire_id key[16], fx[8], out[32];
    for (int i = 0; i < 16; i++)
        key[i] = voleith_gf8_add_witness(c);
    for (size_t i = 0; i < fib; i++)
        fx[i] = voleith_gf8_add_instance(c);
    CHECK(voleith_kdf_ctr_cmac_d7_gf8_circuit(c, key, 16, fx, fib, out,
                                              obytes) == 0,
          "d7 KDF circuit built");
    for (size_t i = 0; i < obytes; i++) {
        voleith_gf8_wire_id iv = voleith_gf8_add_instance(c);
        voleith_gf8_assert_equal(c, out[i], iv);
    }
    CHECK(voleith_gf8_circuit_qs_degree(c) == 7u, "d7 KDF qs_degree 7");

    uint8_t instance[64];
    memcpy(instance, fixed, fib);
    memcpy(instance + fib, out_d, obytes);
    size_t nw = voleith_gf8_circuit_wire_count(c);
    uint8_t *wv = calloc(nw ? nw : 1, 1);
    CHECK(voleith_gf8_circuit_eval(c, wd, instance, wv) == 1,
          "d7 KDF circuit satisfied");
    free(wv);

    uint8_t fs[16];
    memset(fs, 0x44, sizeof(fs));
    voleith_proof_t proof;
    memset(&proof, 0, sizeof(proof));
    CHECK(voleith_gf8_prove(&proof, &voleith_params_em_128f_v3, c, wd,
                            voleith_gf8_circuit_witness_byte_len(c), instance,
                            voleith_gf8_circuit_instance_byte_len(c), fs,
                            sizeof(fs), NULL, NULL) == 0,
          "d7 KDF prove ok (v3)");
    CHECK(voleith_gf8_verify(&proof, &voleith_params_em_128f_v3, c, instance,
                             voleith_gf8_circuit_instance_byte_len(c), fs,
                             sizeof(fs), NULL) == 0,
          "d7 KDF verify ok (v3)");
    voleith_proof_free(&proof);
    voleith_gf8_circuit_free(c);
    free(wf);
    free(wd);
}

int
main(void)
{
    printf("=== test_aes_cmac_kdf_d7_gf8 ===\n");
    test_cmac_d7();
    test_kdf_d7();
    printf("\n=== Results: %d passed, %d failed ===\n", g_pass, g_fail);
    return (g_fail > 0) ? 1 : 0;
}
