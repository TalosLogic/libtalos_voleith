/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * test_aes_sha3_one_proof.c - AES and SHA-3 in one bit-level proof
 *
 * The bit-level (GF(2)) circuit is the only circuit type on which AES and
 * Keccak share one proof.  Statement used here: "I know a 16-byte key K with
 * AES-128_K(PT) = CT and SHA3-256(K) = D", with PT, CT and D public.
 *
 * Tests:
 *   1: AES + SHA3-256 proves and verifies on em_128f_v3 and em_128s_v3
 *   2: a wrong ciphertext or a wrong digest in the instance is rejected
 *   3: a wrong key in the witness is not accepted
 *   4: a v2 set refuses the circuit (Keccak needs the v3 prover)
 *   5: AES-128 alone proves and verifies on a v2 and on a v3 set
 *
 * Vectors: FIPS 197 Appendix C.1 (AES-128); SHA3-256 of the 16 key bytes
 * 00 01 .. 0f, computed with an independent implementation.
 */
#include "voleith.h"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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

static const uint8_t KEY[16] = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
                                0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f};
static const uint8_t PT[16] = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
                               0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff};
static const uint8_t CT[16] = {0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30,
                               0xd8, 0xcd, 0xb7, 0x80, 0x70, 0xb4, 0xc5, 0x5a};
/* SHA3-256(KEY) */
static const uint8_t DIGEST[32] = {
    0x39, 0x46, 0x2d, 0x2a, 0x23, 0x20, 0xf8, 0xda, 0x57, 0x2a, 0x97,
    0xb0, 0xb3, 0x94, 0x73, 0xd4, 0x31, 0x2e, 0x02, 0x28, 0xb2, 0x3e,
    0x2c, 0x2f, 0xe0, 0xae, 0x9b, 0x6c, 0x67, 0xf2, 0x34, 0x3c};

static const uint8_t FS_SEED[] = "test_aes_sha3_one_proof";

#define KEY_BITS 128u
#define DIGEST_BITS 256u
#define INST_AES_BYTES 32u /* PT || CT */
#define INST_ALL_BYTES 64u /* PT || CT || DIGEST */

/*
 * Build the circuit.  Witness order: the 128 key bits first, then (with
 * SHA-3) the committed Keccak states the sponge adds.  The AES circuit adds
 * no witness wires, so the witness is exactly what
 * voleith_keccak_sponge_build_witness() writes for message = key.
 * Instance order: PT, CT, then (with SHA-3) the digest.
 */
static voleith_circuit_t *
build(int with_sha3)
{
    voleith_circuit_t *c = voleith_circuit_new();
    voleith_wire_id digest[DIGEST_BITS], key[KEY_BITS], pt[128], ct[128];
    unsigned int i;

    if (c == NULL)
        return NULL;
    for (i = 0; i < KEY_BITS; i++)
        key[i] = voleith_circuit_add_witness(c);
    for (i = 0; i < 128; i++)
        pt[i] = voleith_circuit_add_instance(c);
    voleith_aes128_circuit(c, key, pt, ct);
    for (i = 0; i < 128; i++)
        voleith_circuit_assert_equal(c, ct[i], voleith_circuit_add_instance(c));
    if (with_sha3) {
        voleith_keccak_sponge_circuit(c, VOLEITH_KECCAK_SHA3_256, key, KEY_BITS,
                                      digest, DIGEST_BITS);
        for (i = 0; i < DIGEST_BITS; i++)
            voleith_circuit_assert_equal(c, digest[i],
                                         voleith_circuit_add_instance(c));
    }
    return c;
}

/* Witness for `key`; returns a calloc'd buffer of *len_out bytes. */
static uint8_t *
make_witness(const voleith_circuit_t *c, const uint8_t key[16], int with_sha3,
             size_t *len_out)
{
    size_t len = voleith_circuit_witness_byte_len(c);
    uint8_t *w = calloc(1, len);

    if (w == NULL)
        return NULL;
    if (with_sha3)
        voleith_keccak_sponge_build_witness(VOLEITH_KECCAK_SHA3_256, key,
                                            KEY_BITS, DIGEST_BITS, w);
    else
        memcpy(w, key, 16);
    *len_out = len;
    return w;
}

static void
make_instance(uint8_t inst[INST_ALL_BYTES])
{
    memcpy(inst, PT, 16);
    memcpy(inst + 16, CT, 16);
    memcpy(inst + 32, DIGEST, 32);
}

static int
prove(voleith_proof_t *proof, const voleith_params_t *params,
      const voleith_circuit_t *c, const uint8_t *wit, size_t wit_len,
      const uint8_t *inst)
{
    return voleith_prove(proof, params, c, wit, wit_len, inst,
                         voleith_circuit_instance_byte_len(c), FS_SEED,
                         sizeof(FS_SEED) - 1, NULL, NULL);
}

static int
verify(const voleith_proof_t *proof, const voleith_params_t *params,
       const voleith_circuit_t *c, const uint8_t *inst)
{
    return voleith_verify(proof, params, c, inst,
                          voleith_circuit_instance_byte_len(c), FS_SEED,
                          sizeof(FS_SEED) - 1, NULL);
}

/* Tests 1 - 3 on one v3 set. */
static void
test_aes_sha3_v3(const char *label, const voleith_params_t *params)
{
    voleith_circuit_t *c = build(1);
    voleith_proof_t proof = {0};
    uint8_t inst[INST_ALL_BYTES], bad[INST_ALL_BYTES], wrong_key[16];
    uint8_t *wit = NULL;
    size_t wit_len = 0;
    char name[128];
    int rc;

    check("circuit built", c != NULL && voleith_circuit_ok(c));
    if (c == NULL)
        return;
    wit = make_witness(c, KEY, 1, &wit_len);
    check("witness built", wit != NULL);
    if (wit == NULL) {
        voleith_circuit_free(c);
        return;
    }
    check("witness length is key plus sponge states",
          wit_len == voleith_keccak_sponge_witness_bytes(
                         VOLEITH_KECCAK_SHA3_256, KEY_BITS, DIGEST_BITS));
    check("instance length is PT, CT and digest",
          voleith_circuit_instance_byte_len(c) == INST_ALL_BYTES);
    make_instance(inst);

    rc = prove(&proof, params, c, wit, wit_len, inst);
    snprintf(name, sizeof(name), "%s: AES + SHA3-256 proves", label);
    check(name, rc == 0);
    if (rc == 0) {
        snprintf(name, sizeof(name), "%s: AES + SHA3-256 verifies", label);
        check(name, verify(&proof, params, c, inst) == 0);
        snprintf(name, sizeof(name), "%s: size function gives proof.len",
                 label);
        check(name, voleith_proof_byte_size(params, c) == proof.len);

        memcpy(bad, inst, sizeof(bad));
        bad[16] ^= 0x01; /* ciphertext */
        snprintf(name, sizeof(name), "%s: wrong ciphertext rejected", label);
        check(name, verify(&proof, params, c, bad) != 0);

        memcpy(bad, inst, sizeof(bad));
        bad[32] ^= 0x01; /* digest */
        snprintf(name, sizeof(name), "%s: wrong digest rejected", label);
        check(name, verify(&proof, params, c, bad) != 0);
    }
    voleith_proof_free(&proof);
    free(wit);

    /* A key that satisfies neither relation must not yield an accepted
     * proof: either proving fails or the proof does not verify. */
    memcpy(wrong_key, KEY, 16);
    wrong_key[0] ^= 0x01;
    wit = make_witness(c, wrong_key, 1, &wit_len);
    check("wrong-key witness built", wit != NULL);
    if (wit != NULL) {
        memset(&proof, 0, sizeof(proof));
        rc = prove(&proof, params, c, wit, wit_len, inst);
        snprintf(name, sizeof(name), "%s: wrong key not accepted", label);
        check(name, rc != 0 || verify(&proof, params, c, inst) != 0);
        voleith_proof_free(&proof);
        free(wit);
    }
    voleith_circuit_free(c);
}

/* Test 4: Keccak's degree-16 constraints are above what a v2 set proves. */
static void
test_aes_sha3_v2_refused(void)
{
    voleith_circuit_t *c = build(1);
    voleith_proof_t proof = {0};
    uint8_t inst[INST_ALL_BYTES];
    uint8_t *wit;
    size_t wit_len = 0;

    if (c == NULL) {
        check("circuit built", 0);
        return;
    }
    wit = make_witness(c, KEY, 1, &wit_len);
    if (wit == NULL) {
        check("witness built", 0);
        voleith_circuit_free(c);
        return;
    }
    make_instance(inst);
    check("em_128f (v2): size function returns 0 for AES + SHA3-256",
          voleith_proof_byte_size(&voleith_params_em_128f, c) == 0);
    check("em_128f (v2): AES + SHA3-256 refused at prove",
          prove(&proof, &voleith_params_em_128f, c, wit, wit_len, inst) != 0);
    voleith_proof_free(&proof);
    free(wit);
    voleith_circuit_free(c);
}

/* Test 5: AES alone is baseline degree and runs on both provers. */
static void
test_aes_alone(const char *label, const voleith_params_t *params)
{
    voleith_circuit_t *c = build(0);
    voleith_proof_t proof = {0};
    uint8_t inst[INST_ALL_BYTES], bad[INST_ALL_BYTES];
    uint8_t *wit;
    size_t wit_len = 0;
    char name[128];
    int rc;

    if (c == NULL) {
        check("circuit built", 0);
        return;
    }
    wit = make_witness(c, KEY, 0, &wit_len);
    if (wit == NULL) {
        check("witness built", 0);
        voleith_circuit_free(c);
        return;
    }
    check("AES-only instance length is PT and CT",
          voleith_circuit_instance_byte_len(c) == INST_AES_BYTES);
    make_instance(inst);

    rc = prove(&proof, params, c, wit, wit_len, inst);
    snprintf(name, sizeof(name), "%s: AES-128 alone proves", label);
    check(name, rc == 0);
    if (rc == 0) {
        snprintf(name, sizeof(name), "%s: AES-128 alone verifies", label);
        check(name, verify(&proof, params, c, inst) == 0);
        snprintf(name, sizeof(name), "%s: size function gives proof.len",
                 label);
        check(name, voleith_proof_byte_size(params, c) == proof.len);
        memcpy(bad, inst, sizeof(bad));
        bad[16] ^= 0x01;
        snprintf(name, sizeof(name), "%s: wrong ciphertext rejected", label);
        check(name, verify(&proof, params, c, bad) != 0);
    }
    voleith_proof_free(&proof);
    free(wit);
    voleith_circuit_free(c);
}

int
main(void)
{
    printf("test_aes_sha3_one_proof: AES and SHA-3 in one bit-level proof\n");

    test_aes_sha3_v3("em_128f_v3", &voleith_params_em_128f_v3);
    test_aes_sha3_v3("em_128s_v3", &voleith_params_em_128s_v3);
    test_aes_sha3_v2_refused();
    test_aes_alone("em_128f", &voleith_params_em_128f);
    test_aes_alone("em_128f_v3", &voleith_params_em_128f_v3);

    printf("  %d / %d passed\n", pass_count, test_count);
    return (pass_count == test_count) ? 0 : 1;
}
