/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * test_bit_qs_thread_determinism.c - base-GF(2) QuickSilver accumulate threading.
 *
 * The base-GF(2) v3 prover threads the QuickSilver accumulate: the ordered
 * zk_hash update stream [bit-ness | AND | assert | high-degree | syndrome] is
 * split into contiguous blocks hashed in parallel and folded back in order
 * (zk_hash_3_fold).  The result must be bit-identical to the serial Horner, so
 * a proof produced with N workers must equal, byte for byte, the serial
 * (1-worker) proof, and still verify.
 *
 * The circuit is a FIPS 202 sponge (SHA3-256), which under em_128f_v3 exercises
 * the degree-16 Keccak round-match high-degree group plus the bit-ness and AND
 * groups, so the accumulate is genuinely partitioned into more than one block.
 *
 * On a software-only (non-threaded) ichor the pool is size 1, so the threaded
 * runs degrade to the serial path and the equality holds trivially; the test is
 * meaningful on a threaded build, where N > 1 workers actually split the stream.
 */

#include "keccak_sponge_circuit.h"
#include "circuit.h"
#include "proof.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg)                                                       \
    do {                                                                       \
        if (cond) {                                                            \
            g_pass++;                                                          \
        } else {                                                               \
            g_fail++;                                                          \
            printf("  FAIL: %s\n", (msg));                                     \
        }                                                                      \
    } while (0)

/* Worker counts to sweep against the serial baseline (0 = physical cores). */
static const unsigned int NTHREADS[] = {2, 4, 8, 0};

int
main(void)
{
    const voleith_keccak_fn_t fn = VOLEITH_KECCAK_SHA3_256;
    const voleith_params_t *params = &voleith_params_em_128f_v3;
    const uint8_t msg[3] = {'a', 'b', 'c'};
    size_t msg_bits = sizeof(msg) * 8u;
    size_t out_bits = voleith_keccak_fn_fixed_out_bits(fn);
    voleith_circuit_t *c = voleith_circuit_new();
    voleith_wire_id *msg_w = malloc(msg_bits * sizeof(voleith_wire_id));
    voleith_wire_id *out_w = malloc(out_bits * sizeof(voleith_wire_id));
    size_t wbytes = voleith_keccak_sponge_witness_bytes(fn, msg_bits, out_bits);
    uint8_t *witness = calloc(wbytes ? wbytes : 1u, 1);
    size_t ibytes;
    uint8_t *instance = NULL;
    uint8_t fs_seed[16];
    voleith_proof_t base;

    printf("test_bit_qs_thread_determinism: base-GF(2) QS accumulate "
           "thread invariance (SHA3-256 / em_128f_v3)\n");

    if (!c || !msg_w || !out_w || !witness) {
        printf("  FAIL: allocation\n");
        g_fail++;
        goto out;
    }

    for (size_t i = 0; i < msg_bits; i++)
        msg_w[i] = voleith_circuit_add_witness(c);
    voleith_keccak_sponge_circuit(c, fn, msg_w, msg_bits, out_w, out_bits);
    voleith_keccak_sponge_build_witness(fn, msg, msg_bits, out_bits, witness);

    ibytes = voleith_circuit_instance_byte_len(c);
    instance = calloc(ibytes ? ibytes : 1u, 1);
    if (!instance) {
        printf("  FAIL: allocation\n");
        g_fail++;
        goto out;
    }

    memset(fs_seed, 0xCD, sizeof(fs_seed));
    memset(&base, 0, sizeof(base));

    CHECK(voleith_prove(&base, params, c, witness, wbytes, instance, ibytes,
                        fs_seed, sizeof(fs_seed), NULL, NULL) == 0,
          "serial baseline prove succeeds");
    CHECK(base.data != NULL &&
              voleith_verify(&base, params, c, instance, ibytes, fs_seed,
                             sizeof(fs_seed), NULL) == 0,
          "serial baseline verifies");

    for (size_t t = 0; t < sizeof(NTHREADS) / sizeof(NTHREADS[0]); t++) {
        voleith_threading_opts_t opts = {NTHREADS[t], NULL};
        voleith_proof_t mt;
        char m[96];

        memset(&mt, 0, sizeof(mt));
        snprintf(m, sizeof(m), "threaded(n=%u) prove succeeds", NTHREADS[t]);
        CHECK(voleith_prove(&mt, params, c, witness, wbytes, instance, ibytes,
                            fs_seed, sizeof(fs_seed), &opts, NULL) == 0,
              m);

        snprintf(m, sizeof(m), "threaded(n=%u) proof byte-identical to serial",
                 NTHREADS[t]);
        CHECK(base.data != NULL && mt.data != NULL && mt.len == base.len &&
                  memcmp(mt.data, base.data, base.len) == 0,
              m);

        snprintf(m, sizeof(m), "threaded(n=%u) proof verifies", NTHREADS[t]);
        CHECK(mt.data != NULL &&
                  voleith_verify(&mt, params, c, instance, ibytes, fs_seed,
                                 sizeof(fs_seed), NULL) == 0,
              m);

        /* Threaded verify accepts the serial proof (reconstruct + QS-verify
         * accumulate threaded; verdict independent of worker count). */
        snprintf(m, sizeof(m), "threaded(n=%u) verify accepts serial proof",
                 NTHREADS[t]);
        CHECK(voleith_verify(&base, params, c, instance, ibytes, fs_seed,
                             sizeof(fs_seed), &opts) == 0,
              m);
        voleith_proof_free(&mt);
    }

    voleith_proof_free(&base);

out:
    free(witness);
    free(instance);
    free(msg_w);
    free(out_w);
    voleith_circuit_free(c);

    printf("\n%d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
