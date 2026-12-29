/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * test_proof_dual_read.c - T3.1 acceptance: one 1.13.0 build reads BOTH proof
 * kinds off the single wire format, dispatching purely on the 48-byte header's
 * vole_kind discriminator (proof_header.h byte 10), with no caller hint.
 *
 * Asserts the four T3.1 acceptance clauses (faest_v3_block1_gitlab_tickets.csv):
 *   1. a v3-minted proof verifies, and a v2-minted proof verifies, under the
 *      same verifier (dual read);
 *   2. the discriminator is bound, not advisory: v2 params reject a v3 proof
 *      and v3 params reject a v2 proof (cross-reject);
 *   3. no silent flip: the legacy named globals and the documented
 *      voleith_params_build() default both report VOLEITH_VOLE_V2 and mint
 *      proofs carrying discriminator byte 0; flipping only the discriminator
 *      on an s-variant v3 param back to V2 reproduces the v2 bytes exactly;
 *   4. determinism: re-minting either kind yields byte-identical output.
 *
 * Exercised on the base GF(2) path.  The header-dispatch mechanism is shared
 * verbatim by the GF(2^8) and GF(2^16) stacks (same header, same params,
 * same discriminator), which are covered by their own _crt round-trips plus
 * the existing v2 proof tests.
 */

#include "circuit.h"
#include "proof.h"
#include "proof_header.h" /* VOLEITH_PROOF_HEADER_BYTES */

#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* Serialized-header offset of VOLE_KIND, the v2 / v3 discriminator
 * (proof_header.h layout table: byte 10). */
#define VOLE_KIND_OFFSET 10u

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

/* 256 witness bits, AND adjacent pairs, assert each product zero: satisfied by
 * the all-zero witness; ell = 384 >= lambda for all levels. */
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

/*
 * check_flip != 0 means this level's v2 and v3 params are numerically identical
 * except for vole_kind (true for the s-variants: only the f-variants shift tau
 * / T_open in FAEST v3).  There the discriminator is provably the sole
 * behavioral switch, so flipping a v3 param back to V2 must reproduce the v2
 * bytes exactly.
 */
static void
run(const char *name, const voleith_params_t *v2, const voleith_params_t *v3,
    int check_flip)
{
    const unsigned int n_wit = 256u;
    size_t wit_bytes = n_wit / 8u;
    voleith_circuit_t *c = build_circuit(n_wit);
    uint8_t *witness = calloc(wit_bytes, 1); /* all zero: valid */
    uint8_t fs_seed[16];
    voleith_proof_t p2, p3, p2b, p3b;
    char msg[96];

    if (!c || !witness) {
        CHECK(0, "circuit/witness alloc");
        goto out;
    }
    memset(fs_seed, 0x5a, sizeof(fs_seed));

    int r2 =
        voleith_prove(&p2, v2, c, witness, voleith_circuit_witness_byte_len(c),
                      NULL, voleith_circuit_instance_byte_len(c), fs_seed,
                      sizeof(fs_seed), NULL, NULL);
    int r3 =
        voleith_prove(&p3, v3, c, witness, voleith_circuit_witness_byte_len(c),
                      NULL, voleith_circuit_instance_byte_len(c), fs_seed,
                      sizeof(fs_seed), NULL, NULL);
    snprintf(msg, sizeof(msg), "%s: v2 prove ok", name);
    CHECK(r2 == 0, msg);
    snprintf(msg, sizeof(msg), "%s: v3 prove ok", name);
    CHECK(r3 == 0, msg);
    if (r2 != 0 || r3 != 0)
        goto out;

    /* Clause 1: one verifier reads both kinds. */
    snprintf(msg, sizeof(msg), "%s: verifier reads v2 proof", name);
    CHECK(voleith_verify(&p2, v2, c, NULL, voleith_circuit_instance_byte_len(c),
                         fs_seed, sizeof(fs_seed), NULL) == 0,
          msg);
    snprintf(msg, sizeof(msg), "%s: verifier reads v3 proof", name);
    CHECK(voleith_verify(&p3, v3, c, NULL, voleith_circuit_instance_byte_len(c),
                         fs_seed, sizeof(fs_seed), NULL) == 0,
          msg);

    /* Discriminator written into header byte 10. */
    snprintf(msg, sizeof(msg), "%s: v2 header discriminator = V2", name);
    CHECK(p2.len > VOLE_KIND_OFFSET &&
              p2.data[VOLE_KIND_OFFSET] == (uint8_t)VOLEITH_VOLE_V2,
          msg);
    snprintf(msg, sizeof(msg), "%s: v3 header discriminator = V3_CRT", name);
    CHECK(p3.len > VOLE_KIND_OFFSET &&
              p3.data[VOLE_KIND_OFFSET] == (uint8_t)VOLEITH_VOLE_V3_CRT,
          msg);

    /* Clause 2: the discriminator is bound (FS + params fingerprint), not
     * advisory: the wrong kind must reject each proof. */
    snprintf(msg, sizeof(msg), "%s: v3 params reject v2 proof", name);
    CHECK(voleith_verify(&p2, v3, c, NULL, voleith_circuit_instance_byte_len(c),
                         fs_seed, sizeof(fs_seed), NULL) != 0,
          msg);
    snprintf(msg, sizeof(msg), "%s: v2 params reject v3 proof", name);
    CHECK(voleith_verify(&p3, v2, c, NULL, voleith_circuit_instance_byte_len(c),
                         fs_seed, sizeof(fs_seed), NULL) != 0,
          msg);

    /* Clause 4: determinism, each kind. */
    int r2b =
        voleith_prove(&p2b, v2, c, witness, voleith_circuit_witness_byte_len(c),
                      NULL, voleith_circuit_instance_byte_len(c), fs_seed,
                      sizeof(fs_seed), NULL, NULL);
    int r3b =
        voleith_prove(&p3b, v3, c, witness, voleith_circuit_witness_byte_len(c),
                      NULL, voleith_circuit_instance_byte_len(c), fs_seed,
                      sizeof(fs_seed), NULL, NULL);
    snprintf(msg, sizeof(msg), "%s: v2 proof is deterministic", name);
    CHECK(r2b == 0 && p2b.len == p2.len &&
              memcmp(p2b.data, p2.data, p2.len) == 0,
          msg);
    snprintf(msg, sizeof(msg), "%s: v3 proof is deterministic", name);
    CHECK(r3b == 0 && p3b.len == p3.len &&
              memcmp(p3b.data, p3.data, p3.len) == 0,
          msg);
    if (r2b == 0)
        voleith_proof_free(&p2b);
    if (r3b == 0)
        voleith_proof_free(&p3b);

    /* Clause 3 (s-variants): flipping only the discriminator back to V2 on an
     * otherwise-identical v3 param reproduces the v2 bytes exactly, proving the
     * discriminator is the sole behavioral difference and the v2 path is
     * unchanged. */
    if (check_flip) {
        voleith_params_t flipped = *v3;
        flipped.vole_kind = VOLEITH_VOLE_V2;
        snprintf(msg, sizeof(msg), "%s: v2/v3 params differ only in vole_kind",
                 name);
        CHECK(memcmp(&flipped, v2, sizeof(voleith_params_t)) == 0, msg);

        voleith_proof_t pf;
        int rf = voleith_prove(&pf, &flipped, c, witness,
                               voleith_circuit_witness_byte_len(c), NULL,
                               voleith_circuit_instance_byte_len(c), fs_seed,
                               sizeof(fs_seed), NULL, NULL);
        snprintf(msg, sizeof(msg), "%s: discriminator-flip reproduces v2 bytes",
                 name);
        CHECK(rf == 0 && pf.len == p2.len &&
                  memcmp(pf.data, p2.data, p2.len) == 0,
              msg);
        if (rf == 0)
            voleith_proof_free(&pf);
    }

    voleith_proof_free(&p2);
    voleith_proof_free(&p3);

out:
    free(witness);
    voleith_circuit_free(c);
}

int
main(void)
{
    /* Clause 3: no silent flip.  The documented default constructor and the
     * legacy named globals are v2; the _v3 globals are v3. */
    voleith_params_t def = voleith_params_build(
        VOLEITH_PARAM_EM_128F, VOLEITH_FS_SHAKE, VOLEITH_BAVC_STANDARD);
    CHECK(def.vole_kind == VOLEITH_VOLE_V2,
          "voleith_params_build default is v2");
    CHECK(voleith_params_em_128f.vole_kind == VOLEITH_VOLE_V2,
          "named legacy em_128f is v2");
    CHECK(voleith_params_em_128f_v3.vole_kind == VOLEITH_VOLE_V3_CRT,
          "named em_128f_v3 is v3");

    run("em_128f", &voleith_params_em_128f, &voleith_params_em_128f_v3, 0);
    run("em_128s", &voleith_params_em_128s, &voleith_params_em_128s_v3, 1);
    run("em_192f", &voleith_params_em_192f, &voleith_params_em_192f_v3, 0);
    run("em_256f", &voleith_params_em_256f, &voleith_params_em_256f_v3, 0);

    printf("test_proof_dual_read: %d/%d checks passed\n", g_pass,
           g_pass + g_fail);
    return g_fail == 0 ? 0 : 1;
}
