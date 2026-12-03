/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * example_aes_norm_d7_gf8.c - frozen vs norm vs degree-7 AES S-box, side by
 * side, under both the v2 and v3 provers.
 *
 * Proves "I know K such that AES(K, PT) = CT" with the GF(2^8) circuit, three
 * ways, for AES-128 and AES-256:
 *   - frozen: the per-call 8-bit-inverse S-box (degree 2).
 *   - norm:   the FAEST paired-round norm S-box (degree 3); ~0.8 of the frozen
 *             witness (the key schedule stays frozen, so the data-path 0.75
 *             dilutes to ~0.8 overall).
 *   - d7:     the FAEST v3 degree-7 meet-in-the-middle S-box; the smallest
 *             witness of the three.
 * All three produce the identical ciphertext; only the proof-side
 * witness/circuit differ.
 *
 * Each S-box is benched on the prover it is meant for:
 *   - frozen + norm: the v2-era constructions, benched under v2 (em_128f).
 *   - d7: the v3 recommended path, benched under v3 (em_128f_v3), where the
 *     cheap BAVC-committed masks (nmask = dzk + 3) make its degree-7 S-box
 *     affordable and its smaller witness becomes the smaller proof.
 * Pairing frozen/norm with v3 is not shown: it buys nothing (d7 is much
 * smaller), and v3 does not accept the norm S-box family at all (the norm
 * constraint family is value-form only; see proof/gf8_proof.c
 * gf8_v3_rejects_norm_family).
 *
 * Run it to see the witness-byte, proof-size, and prove/verify-time deltas on
 * your machine.  bench_util.h documents the timing methodology.
 */

/* POSIX.1b for clock_gettime / CLOCK_MONOTONIC (via bench_util.h) */
#define _POSIX_C_SOURCE 199309L

#include "aes_gf8_circuit.h"
#include "aes_norm_gf8_circuit.h"
#include "aes_d7_gf8_circuit.h"
#include "gf8_circuit.h"
#include "gf8_proof.h"
#include "proof.h" /* v2 / v3 param globals */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "bench_util.h"

#define BENCH_WARMUP 2
#define BENCH_PROVE_ITERS 25
#define BENCH_VERIFY_ITERS 100

/* Data-path selector, matching the node-hash internal convention. */
#define VARIANT_FROZEN 0
#define VARIANT_NORM 1
#define VARIANT_D7 2

/* Arbitrary key/plaintext; the ciphertext is taken from build_witness, so no
 * hardcoded KAT is needed (output parity vs NIST is covered by the tests). */
static const uint8_t KEY[32] = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
                                0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
                                0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
                                0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f};
static const uint8_t PT[16] = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
                               0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff};

/* Bench one built circuit + witness/instance under `params` (the dispatching
 * prover selects v2 / v3 from params->vole_kind), print size + timing. */
static int
bench_report(const char *label, const voleith_params_t *params,
             voleith_gf8_circuit_t *c, const uint8_t *witness,
             const uint8_t *instance)
{
    size_t ell = voleith_gf8_qs_ell(c);
    double prove_ms[BENCH_PROVE_ITERS];
    double verify_ms[BENCH_VERIFY_ITERS];
    voleith_proof_t kept = {0};
    int verify_ok = 1;

    printf("  [%s]\n", label);
    printf("    witness bytes:  %zu\n", voleith_gf8_circuit_witness_count(c));
    printf("    mul gates:      %zu\n", voleith_gf8_circuit_mul_count(c));
    printf("    ell:            %zu\n", ell);

    for (int w = 0; w < BENCH_WARMUP; w++) {
        voleith_proof_t p = {0};
        if (voleith_gf8_prove(&p, params, c, witness, instance, label,
                              strlen(label)) != 0) {
            fprintf(stderr, "prove failed (warmup) [%s]\n", label);
            return 1;
        }
        voleith_gf8_verify(&p, params, c, instance, label, strlen(label));
        voleith_proof_free(&p);
    }

    for (int i = 0; i < BENCH_PROVE_ITERS; i++) {
        voleith_proof_t p = {0};
        uint64_t t0 = bench_now_ns();
        int rc = voleith_gf8_prove(&p, params, c, witness, instance, label,
                                   strlen(label));
        uint64_t t1 = bench_now_ns();
        if (rc != 0) {
            fprintf(stderr, "prove failed [%s]\n", label);
            return 1;
        }
        prove_ms[i] = (double)(t1 - t0) / 1e6;
        if (i == BENCH_PROVE_ITERS - 1)
            kept = p;
        else
            voleith_proof_free(&p);
    }
    for (int i = 0; i < BENCH_VERIFY_ITERS; i++) {
        uint64_t t0 = bench_now_ns();
        int rc = voleith_gf8_verify(&kept, params, c, instance, label,
                                    strlen(label));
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
    return verify_ok ? 0 : 1;
}

/* key_bits is 128 or 256; variant is VARIANT_{FROZEN,NORM,D7}. */
static int
run_aes(const char *label, const voleith_params_t *params, int key_bits,
        int variant)
{
    voleith_gf8_circuit_t *c = voleith_gf8_circuit_new();
    size_t key_bytes = (key_bits == 256) ? 32u : 16u;
    gf8_wire_id key_wires[32];
    gf8_wire_id pt_wires[16];
    gf8_wire_id ct_computed[16];
    uint8_t witness[AES256_NORM_GF8_WITNESS_BYTES > 512
                        ? AES256_NORM_GF8_WITNESS_BYTES
                        : 512];
    uint8_t ct_ref[16];
    uint8_t instance[32];
    int rc;

    if (c == NULL)
        return 1;

    for (size_t i = 0; i < key_bytes; i++)
        key_wires[i] = voleith_gf8_add_witness(c);
    for (int i = 0; i < 16; i++)
        pt_wires[i] = voleith_gf8_add_instance(c);

    if (key_bits == 256) {
        switch (variant) {
        case VARIANT_D7:
            aes256_d7_gf8_circuit(c, key_wires, pt_wires, ct_computed);
            break;
        case VARIANT_NORM:
            aes256_norm_gf8_circuit(c, key_wires, pt_wires, ct_computed);
            break;
        default:
            aes256_gf8_circuit(c, key_wires, pt_wires, ct_computed);
            break;
        }
    } else {
        switch (variant) {
        case VARIANT_D7:
            aes128_d7_gf8_circuit(c, key_wires, pt_wires, ct_computed);
            break;
        case VARIANT_NORM:
            aes128_norm_gf8_circuit(c, key_wires, pt_wires, ct_computed);
            break;
        default:
            aes128_gf8_circuit(c, key_wires, pt_wires, ct_computed);
            break;
        }
    }

    for (int i = 0; i < 16; i++) {
        gf8_wire_id ct_inst = voleith_gf8_add_instance(c);
        voleith_gf8_assert_equal(c, ct_computed[i], ct_inst);
    }

    if (key_bits == 256) {
        switch (variant) {
        case VARIANT_D7:
            aes256_d7_gf8_build_witness(KEY, PT, witness, ct_ref);
            break;
        case VARIANT_NORM:
            aes256_norm_gf8_build_witness(KEY, PT, witness, ct_ref);
            break;
        default:
            aes256_gf8_build_witness(KEY, PT, witness, ct_ref);
            break;
        }
    } else {
        switch (variant) {
        case VARIANT_D7:
            aes128_d7_gf8_build_witness(KEY, PT, witness, ct_ref);
            break;
        case VARIANT_NORM:
            aes128_norm_gf8_build_witness(KEY, PT, witness, ct_ref);
            break;
        default:
            aes128_gf8_build_witness(KEY, PT, witness, ct_ref);
            break;
        }
    }

    memcpy(instance, PT, 16);
    memcpy(instance + 16, ct_ref, 16);

    rc = bench_report(label, params, c, witness, instance);
    voleith_gf8_circuit_free(c);
    return rc;
}

/*
 * Run all three variants for one key size.  Each S-box is benched on the prover
 * it is meant for: frozen and norm are the v2-era constructions; d7 is the v3
 * recommended path.  (v3 does not accept the norm S-box family, and there is no
 * reason to put frozen/norm on v3 anyway: it buys nothing and d7 is much
 * smaller.)  Labels are caller-supplied literals (no snprintf: macOS gates it
 * behind a feature level the _POSIX_C_SOURCE define here suppresses).
 */
static int
run_key_size(int key_bits, const voleith_params_t *v2,
             const voleith_params_t *v3, const char *frozen_label,
             const char *norm_label, const char *d7_label)
{
    int rc = 0;

    rc |= run_aes(frozen_label, v2, key_bits, VARIANT_FROZEN);
    rc |= run_aes(norm_label, v2, key_bits, VARIANT_NORM);
    rc |= run_aes(d7_label, v3, key_bits, VARIANT_D7);
    return rc;
}

int
main(void)
{
    int rc = 0;

    printf("=== AES frozen vs norm vs d7 S-box (GF(2^8) circuit) ===\n");
    printf("Statement: knowledge of K s.t. AES(K, PT) = CT.  Same CT all three "
           "ways; only the witness/circuit differ.\n");
    printf("Each S-box on the prover it is meant for: frozen + norm are the "
           "v2-era constructions (em_128f); d7 is the v3 recommended path "
           "(em_128f_v3).\n");
    printf("Witness bytes are prover-independent (frozen > norm > d7); on its "
           "v3 path d7's smaller witness also yields the smaller proof.\n");
    printf("(v3 does not accept the norm S-box family, and pairing frozen/norm "
           "with v3 buys nothing, so those combinations are not shown.)\n\n");

    printf("AES-128:\n");
    rc |= run_key_size(128, &voleith_params_em_128f, &voleith_params_em_128f_v3,
                       "aes128-frozen [v2]", "aes128-norm [v2]",
                       "aes128-d7 [v3]");
    printf("AES-256:\n");
    rc |= run_key_size(256, &voleith_params_em_128f, &voleith_params_em_128f_v3,
                       "aes256-frozen [v2]", "aes256-norm [v2]",
                       "aes256-d7 [v3]");

    return rc ? 1 : 0;
}
