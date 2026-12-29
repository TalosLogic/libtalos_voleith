/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * example_aes_d7_gf8.c - the recommended-path AES: degree-7 meet-in-the-middle
 * S-box under the v3 (CRT) prover.
 *
 * Proves "I know K such that AES(K, PT) = CT" with the GF(2^8) circuit using
 * the FAEST v3 degree-7 S-box and meet-in-the-middle round matching
 * (aes128/256_d7_gf8_circuit), under the v3 parameter sets.  This is the
 * recommended path (design decision D3); the legacy (degree-2 bit commitment)
 * and norm (degree-3) circuits remain available and byte-for-byte unchanged for
 * callers that name them.
 *
 * The d7 data path commits only the post-ShiftRows state of each even round, so
 * its witness is smaller than norm's (AES-128: 136 vs 176 bytes; AES-256: 196
 * vs 252), at the cost of a degree-7 opening (vs degree-2 / degree-3).  All
 * three produce the identical ciphertext; only the proof-side encoding differs.
 *
 * Run it to see witness bytes, the actual degree-7 proof size, and prove /
 * verify timing on your machine.  bench_util.h documents the methodology.
 */

/* POSIX.1b for clock_gettime / CLOCK_MONOTONIC (via bench_util.h) */
#define _POSIX_C_SOURCE 199309L
#include "voleith_gf8.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "bench_util.h"

#define BENCH_WARMUP 2
#define BENCH_PROVE_ITERS 10
#define BENCH_VERIFY_ITERS 25

static const uint8_t KEY[32] = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
                                0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
                                0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
                                0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f};
static const uint8_t PT[16] = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
                               0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff};

/* Build the d7 AES circuit, prove / verify under `params`, print the cost,
 * actual proof size, and timing.  `norm_witness` is the norm twin's witness
 * size for the side-by-side comparison. */
static int
run_d7(const char *label, int key_bits, const voleith_params_t *params,
       unsigned int norm_witness)
{
    voleith_gf8_circuit_t *c = voleith_gf8_circuit_new();
    size_t key_bytes = (key_bits == 256) ? 32u : 16u;
    voleith_gf8_wire_id key_wires[32], pt_wires[16], ct_computed[16];
    uint8_t witness[VOLEITH_AES256_D7_GF8_WITNESS_BYTES];
    uint8_t ct_ref[16], instance[32];
    double prove_ms[BENCH_PROVE_ITERS], verify_ms[BENCH_VERIFY_ITERS];
    voleith_proof_t kept = {0};
    int verify_ok = 1;

    if (c == NULL)
        return 1;
    for (size_t i = 0; i < key_bytes; i++)
        key_wires[i] = voleith_gf8_add_witness(c);
    for (int i = 0; i < 16; i++)
        pt_wires[i] = voleith_gf8_add_instance(c);

    if (key_bits == 256) {
        voleith_aes256_d7_gf8_circuit(c, key_wires, pt_wires, ct_computed);
        voleith_aes256_d7_gf8_build_witness(KEY, PT, witness, ct_ref);
    } else {
        voleith_aes128_d7_gf8_circuit(c, key_wires, pt_wires, ct_computed);
        voleith_aes128_d7_gf8_build_witness(KEY, PT, witness, ct_ref);
    }
    for (int i = 0; i < 16; i++) {
        voleith_gf8_wire_id ct_inst = voleith_gf8_add_instance(c);
        voleith_gf8_assert_equal(c, ct_computed[i], ct_inst);
    }
    if (!voleith_gf8_circuit_ok(c)) {
        fprintf(stderr, "%s: circuit build failed\n", label);
        voleith_gf8_circuit_free(c);
        return 1;
    }

    memcpy(instance, PT, 16);
    memcpy(instance + 16, ct_ref, 16);
    size_t wlen = voleith_gf8_circuit_witness_byte_len(c);
    size_t ilen = voleith_gf8_circuit_instance_byte_len(c);

    printf("  [%s]\n", label);
    printf("    qs degree:      %u  (degree-7 meet-in-the-middle)\n",
           voleith_gf8_circuit_qs_degree(c));
    printf("    witness bytes:  %zu  (norm twin: %u)\n",
           voleith_gf8_circuit_witness_count(c), norm_witness);
    printf("    round pairs:    %zu  (x 16-byte matches)\n",
           voleith_gf8_circuit_aes_d7_count(c));
    printf("    ell:            %zu\n", voleith_gf8_qs_ell(c));

    for (int w = 0; w < BENCH_WARMUP; w++) {
        voleith_proof_t p = {0};
        if (voleith_gf8_prove(&p, params, c, witness,
                              voleith_gf8_circuit_witness_byte_len(c), instance,
                              voleith_gf8_circuit_instance_byte_len(c), label,
                              strlen(label), NULL, NULL) != 0) {
            fprintf(stderr, "%s: prove failed (warmup)\n", label);
            voleith_gf8_circuit_free(c);
            return 1;
        }
        voleith_gf8_verify(&p, params, c, instance,
                           voleith_gf8_circuit_instance_byte_len(c), label,
                           strlen(label), NULL);
        voleith_proof_free(&p);
    }
    for (int i = 0; i < BENCH_PROVE_ITERS; i++) {
        voleith_proof_t p = {0};
        uint64_t t0 = bench_now_ns();
        int rc = voleith_gf8_prove(
            &p, params, c, witness, voleith_gf8_circuit_witness_byte_len(c),
            instance, voleith_gf8_circuit_instance_byte_len(c), label,
            strlen(label), NULL, NULL);
        uint64_t t1 = bench_now_ns();
        if (rc != 0) {
            fprintf(stderr, "%s: prove failed\n", label);
            voleith_gf8_circuit_free(c);
            return 1;
        }
        prove_ms[i] = (double)(t1 - t0) / 1e6;
        if (i == BENCH_PROVE_ITERS - 1)
            kept = p;
        else
            voleith_proof_free(&p);
    }
    (void)wlen;
    (void)ilen;
    for (int i = 0; i < BENCH_VERIFY_ITERS; i++) {
        uint64_t t0 = bench_now_ns();
        int rc = voleith_gf8_verify(&kept, params, c, instance,
                                    voleith_gf8_circuit_instance_byte_len(c),
                                    label, strlen(label), NULL);
        uint64_t t1 = bench_now_ns();
        if (rc != 0)
            verify_ok = 0;
        verify_ms[i] = (double)(t1 - t0) / 1e6;
    }

    bench_stats_t ps = bench_compute(prove_ms, BENCH_PROVE_ITERS);
    bench_stats_t vs = bench_compute(verify_ms, BENCH_VERIFY_ITERS);
    printf("    proof size:     %zu bytes (verify %s)\n", kept.len,
           verify_ok ? "PASS" : "FAIL");
    bench_print("    prove", ps);
    bench_print("    verify", vs);
    printf("\n");

    voleith_proof_free(&kept);
    voleith_gf8_circuit_free(c);
    return verify_ok ? 0 : 1;
}

int
main(void)
{
    int rc = 0;

    printf("=== Recommended-path AES: degree-7 S-box (v3 CRT prover) ===\n");
    printf(
        "Statement: knowledge of K s.t. AES(K, PT) = CT.  degree-7 is the\n");
    printf("default; legacy / norm remain selectable and unchanged.\n\n");

    rc |= run_d7("aes128-d7 (em_128f_v3)", 128, &voleith_params_em_128f_v3,
                 VOLEITH_AES128_NORM_GF8_WITNESS_BYTES);
    rc |= run_d7("aes256-d7 (em_256f_v3)", 256, &voleith_params_em_256f_v3,
                 VOLEITH_AES256_NORM_GF8_WITNESS_BYTES);

    return (rc == 0) ? 0 : 1;
}
