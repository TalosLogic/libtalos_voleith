/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * test_gf16_proof_crt.c - End-to-end round trip for the GF(2^16) FAEST v3
 * (CRT) proof path (spec Figs 8.2 / 8.3), selected through the
 * vole_kind == V3_CRT header discriminator (FAEST_V3_MIGRATION_DESIGN.md T3.1).
 *
 * The v3 free-XOR label reuses the first lambda committed VOLE bits; a GF(2^16)
 * element contributes 16 committed bits, so the circuit needs >= lambda/16
 * elements (the proof layer rejects fewer).  em_256f (tau = 33) exercises the
 * largest tau.
 */

#include "gf16_circuit.h"
#include "gf16_proof.h"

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
 * n_wit GF(2^16) witness elements, MUL adjacent pairs, assert each product is
 * zero: satisfied by the all-zero witness, broken by setting a paired pair.
 * ell = n_wit + n_wit/2; n_wit = 64 gives ell = 96 >= lambda/16 for all levels.
 */
static voleith_gf16_circuit_t *
build_circuit(unsigned int n_wit)
{
    voleith_gf16_circuit_t *c = voleith_gf16_circuit_new();
    voleith_gf16_wire_id *w;
    unsigned int i;

    if (!c)
        return NULL;
    w = malloc((size_t)n_wit * sizeof(*w));
    if (!w) {
        voleith_gf16_circuit_free(c);
        return NULL;
    }
    for (i = 0; i < n_wit; i++)
        w[i] = voleith_gf16_add_witness(c);
    for (i = 0; i + 1u < n_wit; i += 2u) {
        voleith_gf16_wire_id m = voleith_gf16_add_mul(c, w[i], w[i + 1u]);
        voleith_gf16_assert_zero(c, m);
    }
    free(w);
    return c;
}

static void
run(const char *name, const voleith_params_t *v3,
    const voleith_params_t *v2_twin)
{
    const unsigned int n_wit = 64u;
    voleith_gf16_circuit_t *c = build_circuit(n_wit);
    voleith_gf16_t *witness = calloc(n_wit, sizeof(*witness)); /* all zero */
    uint8_t fs_seed[16];
    voleith_proof_t proof;
    char msg[96];

    if (!c || !witness) {
        CHECK(0, "circuit/witness alloc");
        goto out;
    }
    memset(fs_seed, 0x5a, sizeof(fs_seed));

    int pr = voleith_gf16_prove(&proof, v3, c, witness,
                                voleith_gf16_circuit_witness_len(c), NULL,
                                voleith_gf16_circuit_instance_len(c), fs_seed,
                                sizeof(fs_seed), NULL, NULL);
    snprintf(msg, sizeof(msg), "%s: v3 prove ok", name);
    CHECK(pr == 0, msg);
    if (pr != 0)
        goto out;
    snprintf(msg, sizeof(msg), "%s: size function gives the v3 proof length",
             name);
    CHECK(voleith_gf16_proof_byte_size(v3, c) == proof.len, msg);

    int vr = voleith_gf16_verify(&proof, v3, c, NULL,
                                 voleith_gf16_circuit_instance_len(c), fs_seed,
                                 sizeof(fs_seed), NULL);
    snprintf(msg, sizeof(msg), "%s: v3 verify ok", name);
    CHECK(vr == 0, msg);

    /* Tamper: a strided sample of flipped bytes must each break verification. */
    {
        int all_rejected = 1;
        size_t step = proof.len / 24u + 1u;
        for (size_t i = 0; i < proof.len; i += step) {
            proof.data[i] ^= 0x01u;
            if (voleith_gf16_verify(&proof, v3, c, NULL,
                                    voleith_gf16_circuit_instance_len(c),
                                    fs_seed, sizeof(fs_seed), NULL) == 0)
                all_rejected = 0;
            proof.data[i] ^= 0x01u;
        }
        snprintf(msg, sizeof(msg), "%s: tamper rejected", name);
        CHECK(all_rejected, msg);
    }

    /* Wrong vole_kind: the v2 twin must reject the v3 proof. */
    if (v2_twin) {
        int wr = voleith_gf16_verify(&proof, v2_twin, c, NULL,
                                     voleith_gf16_circuit_instance_len(c),
                                     fs_seed, sizeof(fs_seed), NULL);
        snprintf(msg, sizeof(msg), "%s: v2-twin rejects v3 proof", name);
        CHECK(wr != 0, msg);
    }

    voleith_proof_free(&proof);

    /* Wrong witness: a nonzero paired pair makes its product nonzero. */
    {
        voleith_proof_t bad;
        witness[0] = 0x0003u;
        witness[1] = 0x0005u;
        int br = voleith_gf16_prove(&bad, v3, c, witness,
                                    voleith_gf16_circuit_witness_len(c), NULL,
                                    voleith_gf16_circuit_instance_len(c),
                                    fs_seed, sizeof(fs_seed), NULL, NULL);
        snprintf(msg, sizeof(msg), "%s: wrong witness rejected", name);
        if (br == 0) {
            int bv = voleith_gf16_verify(&bad, v3, c, NULL,
                                         voleith_gf16_circuit_instance_len(c),
                                         fs_seed, sizeof(fs_seed), NULL);
            CHECK(bv != 0, msg);
            voleith_proof_free(&bad);
        } else {
            CHECK(1, msg);
        }
        witness[0] = 0x0000u;
        witness[1] = 0x0000u;
    }

out:
    free(witness);
    voleith_gf16_circuit_free(c);
}

int
main(void)
{
    run("em_128f", &voleith_params_em_128f_v3, &voleith_params_em_128f);
    run("em_128s", &voleith_params_em_128s_v3, &voleith_params_em_128s);
    run("em_192f", &voleith_params_em_192f_v3, &voleith_params_em_192f);
    run("em_256f", &voleith_params_em_256f_v3, &voleith_params_em_256f);

    printf("test_gf16_proof_crt: %d/%d checks passed\n", g_pass,
           g_pass + g_fail);
    return g_fail == 0 ? 0 : 1;
}
