/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * test_proof_crt.c - End-to-end round trip for the base GF(2) FAEST v3 (CRT)
 * proof path (spec Figs 8.2 / 8.3), selected through the vole_kind == V3_CRT
 * header discriminator (FAEST_V3_MIGRATION_DESIGN.md T3.1).
 *
 * Uses a circuit with ell >= lambda: the v3 free-XOR label reuses the first
 * lambda witness VOLE rows (spec Fig 6.2 line 22), so a witness of at least
 * lambda bits is required (every real circuit satisfies this; the proof layer
 * rejects ell < lambda).  em_256f (tau = 33) is omitted: it exceeds the current
 * tau <= 32 engine cap (tracked separately).
 */

#include "circuit.h"
#include "proof.h"

#include <stdio.h>
#include <stdint.h>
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

/*
 * n_wit witness bits, AND adjacent pairs, assert each product is zero:
 * satisfied by the all-zero witness (every product 0), broken by setting any
 * paired bits.  ell = n_wit + n_wit/2 (one AND slot per pair), so n_wit = 256
 * gives ell = 384 >= lambda for all levels.
 */
static voleith_circuit_t *
build_circuit(unsigned int n_wit)
{
    voleith_circuit_t *c = voleith_circuit_new();
    voleith_wire_id *w;
    unsigned int i;

    if (!c)
        return NULL;
    w = malloc((size_t)n_wit * sizeof(*w));
    if (!w) {
        voleith_circuit_free(c);
        return NULL;
    }
    for (i = 0; i < n_wit; i++)
        w[i] = voleith_circuit_add_witness(c);
    for (i = 0; i + 1u < n_wit; i += 2u) {
        voleith_wire_id a = voleith_circuit_add_and(c, w[i], w[i + 1u]);
        voleith_circuit_assert_zero(c, a);
    }
    free(w);
    return c;
}

static void
run(const char *name, const voleith_params_t *v3,
    const voleith_params_t *v2_twin)
{
    const unsigned int n_wit = 256u;
    size_t wit_bytes = n_wit / 8u;
    voleith_circuit_t *c = build_circuit(n_wit);
    uint8_t *witness = calloc(wit_bytes, 1); /* all zero: valid */
    uint8_t fs_seed[16];
    voleith_proof_t proof;
    char msg[96];

    if (!c || !witness) {
        CHECK(0, "circuit/witness alloc");
        goto out;
    }
    memset(fs_seed, 0x5a, sizeof(fs_seed));

    int pr = voleith_prove(&proof, v3, c, witness,
                           voleith_circuit_witness_byte_len(c), NULL,
                           voleith_circuit_instance_byte_len(c), fs_seed,
                           sizeof(fs_seed), NULL, NULL);
    snprintf(msg, sizeof(msg), "%s: v3 prove ok", name);
    CHECK(pr == 0, msg);
    if (pr != 0)
        goto out;

    int vr = voleith_verify(&proof, v3, c, NULL,
                            voleith_circuit_instance_byte_len(c), fs_seed,
                            sizeof(fs_seed), NULL);
    snprintf(msg, sizeof(msg), "%s: v3 verify ok", name);
    CHECK(vr == 0, msg);

    /* Tamper: a strided sample of flipped bytes must each break verification. */
    {
        int all_rejected = 1;
        size_t step = proof.len / 24u + 1u;
        for (size_t i = 0; i < proof.len; i += step) {
            proof.data[i] ^= 0x01u;
            if (voleith_verify(&proof, v3, c, NULL,
                               voleith_circuit_instance_byte_len(c), fs_seed,
                               sizeof(fs_seed), NULL) == 0)
                all_rejected = 0;
            proof.data[i] ^= 0x01u;
        }
        snprintf(msg, sizeof(msg), "%s: tamper rejected", name);
        CHECK(all_rejected, msg);
    }

    /* Wrong vole_kind: the v2 twin must reject the v3 proof (discriminator is
     * bound into the params fingerprint in the header). */
    if (v2_twin) {
        int wr = voleith_verify(&proof, v2_twin, c, NULL,
                                voleith_circuit_instance_byte_len(c), fs_seed,
                                sizeof(fs_seed), NULL);
        snprintf(msg, sizeof(msg), "%s: v2-twin rejects v3 proof", name);
        CHECK(wr != 0, msg);
    }

    voleith_proof_free(&proof);

    /* Wrong witness: set a paired pair to 1 so its product is 1 != 0. */
    {
        voleith_proof_t bad;
        witness[0] = 0x03u; /* w[0]=w[1]=1 -> AND = 1 -> assert_zero fails */
        int br = voleith_prove(&bad, v3, c, witness,
                               voleith_circuit_witness_byte_len(c), NULL,
                               voleith_circuit_instance_byte_len(c), fs_seed,
                               sizeof(fs_seed), NULL, NULL);
        snprintf(msg, sizeof(msg), "%s: wrong witness rejected", name);
        if (br == 0) {
            int bv = voleith_verify(&bad, v3, c, NULL,
                                    voleith_circuit_instance_byte_len(c),
                                    fs_seed, sizeof(fs_seed), NULL);
            CHECK(bv != 0, msg);
            voleith_proof_free(&bad);
        } else {
            CHECK(1, msg);
        }
        witness[0] = 0x00u;
    }

out:
    free(witness);
    voleith_circuit_free(c);
}

int
main(void)
{
    /* Each lambda, both variants represented, incl. em_256f (tau = 33, the
     * largest, now within VOLEITH_MAX_TAU).  256s (slowest prover) is left to
     * the T2 round-trip tests to keep this end-to-end check quick. */
    run("em_128f", &voleith_params_em_128f_v3, &voleith_params_em_128f);
    run("em_128s", &voleith_params_em_128s_v3, &voleith_params_em_128s);
    run("em_192f", &voleith_params_em_192f_v3, &voleith_params_em_192f);
    run("em_256f", &voleith_params_em_256f_v3, &voleith_params_em_256f);

    printf("test_proof_crt: %d/%d checks passed\n", g_pass, g_pass + g_fail);
    return g_fail == 0 ? 0 : 1;
}
