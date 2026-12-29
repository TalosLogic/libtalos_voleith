/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * example_keccak_sponge.c - ZK proof of a FIPS 202 preimage (SHA3-256, SHAKE256)
 *
 * Statement: "I know a message M such that SHA3-256(M) = D" (and likewise for
 * SHAKE256 with a chosen output length), where D is public and M is private.
 *
 * Public  (instance): D (the digest)
 * Private (witness):  M (the preimage)
 *
 * The Keccak sponge is a degree-16 GF(2) circuit: it commits only every 6th
 * permutation state and proves Round^4 = Round^-2 per segment, so the proof
 * opens at QS degree 16 on the v3 CRT prover (the cheap-mask path - each
 * permutation carries nmask = dzk + 3 = 19 masks, which only v3 makes
 * affordable).  This example reports the circuit-cost breakdown, the actual
 * proof size, and prove/verify timing so the cost of a Keccak proof is visible.
 *
 * Both proofs below use the message "abc"; the digests are the published NIST
 * FIPS 202 KAT values.
 */

/* POSIX.1-2001 for clock_gettime via bench_util.h. */
#define _POSIX_C_SOURCE 200112L
#include "voleith.h"
#include "bench_util.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define BENCH_WARMUP 2
#define BENCH_ITERS 10

static const uint8_t MSG[3] = {'a', 'b', 'c'};

static const uint8_t SHA3_256_ABC[32] = {
    0x3a, 0x98, 0x5d, 0xa7, 0x4f, 0xe2, 0x25, 0xb2, 0x04, 0x5c, 0x17,
    0x2d, 0x6b, 0xd3, 0x90, 0xbd, 0x85, 0x5f, 0x08, 0x6e, 0x3e, 0x9d,
    0x52, 0x5b, 0x46, 0xbf, 0xe2, 0x45, 0x11, 0x43, 0x15, 0x32};

static const uint8_t SHAKE256_ABC64[64] = {
    0x48, 0x33, 0x66, 0x60, 0x13, 0x60, 0xa8, 0x77, 0x1c, 0x68, 0x63,
    0x08, 0x0c, 0xc4, 0x11, 0x4d, 0x8d, 0xb4, 0x45, 0x30, 0xf8, 0xf1,
    0xe1, 0xee, 0x4f, 0x94, 0xea, 0x37, 0xe7, 0x8b, 0x57, 0x39, 0xd5,
    0xa1, 0x5b, 0xef, 0x18, 0x6a, 0x53, 0x86, 0xc7, 0x57, 0x44, 0xc0,
    0x52, 0x7e, 0x1f, 0xaa, 0x9f, 0x87, 0x26, 0xe4, 0x62, 0xa1, 0x2a,
    0x4f, 0xeb, 0x06, 0xbd, 0x88, 0x01, 0xe7, 0x51, 0xe4};

static const uint8_t FS_SEED[] = "example_keccak_sponge:FIPS202-abc";

/*
 * Build the preimage circuit for `fn`, prove / verify knowledge of `msg`
 * hashing to `digest`, and print the cost, size, and timing breakdown.
 * Returns 0 on success.
 */
static int
run_case(const char *label, voleith_keccak_fn_t fn, const uint8_t *msg,
         size_t msg_len, const uint8_t *digest, size_t digest_len,
         const voleith_params_t *params)
{
    voleith_circuit_t *c = voleith_circuit_new();
    size_t msg_bits = msg_len * 8u;
    size_t out_bits = digest_len * 8u;
    voleith_wire_id *msg_w =
        (msg_bits ? malloc(msg_bits * sizeof(voleith_wire_id)) : NULL);
    voleith_wire_id *out_w = malloc(out_bits * sizeof(voleith_wire_id));
    size_t wbytes, perms, ell;
    uint8_t *witness = NULL;
    voleith_proof_t proof = {0};
    double ps[BENCH_ITERS], vs[BENCH_ITERS];
    bench_stats_t P, V;
    int rc = 1;

    if (!c || (msg_bits && !msg_w) || !out_w) {
        fprintf(stderr, "%s: alloc failed\n", label);
        goto out;
    }

    /* Message = private witness; digest = public instance bound to the output. */
    for (size_t i = 0; i < msg_bits; i++)
        msg_w[i] = voleith_circuit_add_witness(c);
    voleith_keccak_sponge_circuit(c, fn, msg_w, msg_bits, out_w, out_bits);
    for (size_t i = 0; i < out_bits; i++) {
        voleith_wire_id d_inst = voleith_circuit_add_instance(c);
        voleith_circuit_assert_equal(c, out_w[i], d_inst);
    }
    if (!voleith_circuit_ok(c)) {
        fprintf(stderr, "%s: circuit build failed\n", label);
        goto out;
    }

    perms = voleith_keccak_sponge_perms(fn, msg_bits, out_bits);
    ell = voleith_qs_ell(c);

    /* Witness: the sponge layout (message bytes, then committed states). */
    wbytes = voleith_circuit_witness_byte_len(c);
    witness = calloc(wbytes ? wbytes : 1u, 1);
    if (!witness) {
        fprintf(stderr, "%s: witness alloc failed\n", label);
        goto out;
    }
    if (voleith_keccak_sponge_build_witness(fn, msg, msg_bits, out_bits,
                                            witness) != 0) {
        fprintf(stderr, "%s: witness build refused its arguments\n", label);
        goto out;
    }

    printf("=== %s ===\n", label);
    printf(
        "Statement: knowledge of M s.t. digest(M) matches the public value\n");
    printf("Circuit cost:\n");
    printf("  QS degree:         %u  (degree-16 meet-in-the-middle)\n",
           voleith_circuit_qs_degree(c));
    printf("  Permutations:      %zu  (x %u committed states each)\n", perms,
           (unsigned int)VOLEITH_KECCAK_PERM_COMMITTED_STATES);
    printf("  Committed states:  %zu of a possible %zu  (every-6th-state"
           " commitment)\n",
           perms * VOLEITH_KECCAK_PERM_COMMITTED_STATES,
           perms * (size_t)VOLEITH_KECCAK_D16_NSNAP);
    printf("  AND gates:         %zu  (sponge + permutation are pure XOR +"
           " the degree-16 sink)\n",
           voleith_circuit_and_gate_count(c));
    printf("  Witness wires:     %zu  (%zu message bits + committed states)\n",
           voleith_circuit_witness_count(c), msg_bits);
    printf("  Instance wires:    %zu  (digest bits)\n",
           voleith_circuit_instance_count(c));
    printf("  ell (VOLE slots):  %zu\n", ell);
    printf("  Witness bytes:     %zu\n", wbytes);

    /* ---- prove ---- */
    for (int w = 0; w < BENCH_WARMUP; w++) {
        voleith_proof_t p = {0};
        if (voleith_prove(&p, params, c, witness, wbytes, digest, digest_len,
                          FS_SEED, sizeof(FS_SEED) - 1u, NULL, NULL) != 0) {
            fprintf(stderr, "%s: prove failed\n", label);
            goto out;
        }
        voleith_proof_free(&p);
    }
    for (int i = 0; i < BENCH_ITERS; i++) {
        voleith_proof_t p = {0};
        uint64_t t0 = bench_now_ns();
        int r =
            voleith_prove(&p, params, c, witness, wbytes, digest, digest_len,
                          FS_SEED, sizeof(FS_SEED) - 1u, NULL, NULL);
        uint64_t t1 = bench_now_ns();
        if (r != 0) {
            voleith_proof_free(&p);
            goto out;
        }
        ps[i] = (double)(t1 - t0) / 1e6;
        if (i == 0)
            proof = p; /* keep one for verify + size */
        else
            voleith_proof_free(&p);
    }

    printf("Proof size:          %zu bytes  (proof soundness lambda=%u,"
           " dzk=16, nmask=%u)\n",
           proof.len, params->lambda, voleith_circuit_qs_degree(c) + 3u);

    /* ---- verify ---- */
    for (int w = 0; w < BENCH_WARMUP; w++)
        (void)voleith_verify(&proof, params, c, digest, digest_len, FS_SEED,
                             sizeof(FS_SEED) - 1u, NULL);
    for (int i = 0; i < BENCH_ITERS; i++) {
        uint64_t t0 = bench_now_ns();
        rc = voleith_verify(&proof, params, c, digest, digest_len, FS_SEED,
                            sizeof(FS_SEED) - 1u, NULL);
        uint64_t t1 = bench_now_ns();
        vs[i] = (double)(t1 - t0) / 1e6;
        if (rc != 0)
            break;
    }

    P = bench_compute(ps, BENCH_ITERS);
    V = bench_compute(vs, BENCH_ITERS);
    printf("Speed (%d iters):\n", BENCH_ITERS);
    bench_print("prove", P);
    bench_print("verify", V);
    printf("Verification: %s\n\n", rc == 0 ? "PASS" : "FAIL");

out:
    voleith_proof_free(&proof);
    voleith_circuit_free(c);
    free(msg_w);
    free(out_w);
    free(witness);
    return rc;
}

int
main(void)
{
    int rc;

    printf("FIPS 202 preimage proofs (degree-16 Keccak, v3 CRT prover)\n");
    printf("The proof-soundness lambda (the VOLEitH proof-system security\n");
    printf("parameter) is a separate knob from the hash function's own "
           "security,\n");
    printf(
        "but the sensible pairing matches them: proving SHAKE256 under only\n");
    printf("128-bit soundness would waste it (you would use SHAKE128 instead), "
           "so\n");
    printf("SHA3-256 runs at em_128f_v3 and SHAKE256 at em_256f_v3.\n\n");

    rc = run_case("SHA3-256(abc)", VOLEITH_KECCAK_SHA3_256, MSG, 3,
                  SHA3_256_ABC, 32, &voleith_params_em_128f_v3);
    if (rc == 0)
        rc = run_case("SHAKE256(abc, 64 bytes)", VOLEITH_KECCAK_SHAKE256, MSG,
                      3, SHAKE256_ABC64, 64, &voleith_params_em_256f_v3);

    return (rc == 0) ? 0 : 1;
}
