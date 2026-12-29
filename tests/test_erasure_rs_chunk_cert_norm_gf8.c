/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * test_erasure_rs_chunk_cert_norm_gf8.c - node-hash selection in the RS
 * chunk-membership certificate.
 *
 * The chunk tree's node hash is a caller-supplied conforming vt.  NULL
 * selects the default, which follows the parameter set: the norm form of
 * fixed-input Grostl on a v2 set, the d7 form on a v3 set.  This test
 * exercises the selection at eval level (the vt-test convention:
 * circuit_eval satisfaction, not a full prove/verify):
 *
 *   - a named form yields the same Merkle root as the default (same hash,
 *     different circuit),
 *   - the certificate circuit + witness for a named form satisfy
 *     circuit_eval, and have the size of the default circuit for the
 *     parameter set that form belongs to,
 *   - a tampered witness byte is rejected,
 *   - the resolver returns norm for a v2 set, d7 for a v3 set, norm when
 *     there is no parameter set (hash-only use), and a named vt unchanged,
 *   - a non-conforming vt (wrong node width / strength) is rejected.
 *
 * Grostl fixed-input node hashes only (CR_128 -> grostl256_fixed, CR_256 ->
 * grostl512_fixed); these are the node hashes the chunk tree uses.
 */

#include "rs_chunk_cert_circuit.h"
#include "rs_membership.h"

#include "gf8_circuit.h"
#include "node_hash_vt.h"

#include <assert.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define N_CHUNKS 5u
#define TARGET 2u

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

/*
 * One eval-level pass for (cr, vt), where vt is the form `params` proves.
 * Returns on first hard failure.
 */
static void
run_case(const char *label, const voleith_params_t *params,
         voleith_rs_cr_profile_t cr, const voleith_node_hash_vt *vt)
{
    char name[96];
    size_t fwkb = voleith_rs_fwk_bytes(cr);
    size_t digb = voleith_rs_cr_digest_bytes(cr);
    size_t W = vt->node_bytes;
    size_t depth = voleith_rs_tree_depth_for_n(N_CHUNKS);
    uint8_t fwk[32];
    uint8_t *digests = NULL, *siblings = NULL, *witness = NULL,
            *instance = NULL;
    uint8_t *wires = NULL;
    uint8_t root_norm[VOLEITH_MERKLE_VT_MAX_NODE_BYTES];
    uint8_t root_def[VOLEITH_MERKLE_VT_MAX_NODE_BYTES];
    voleith_gf8_circuit_t *c = NULL, *cd = NULL;
    voleith_rs_chunk_cert_layout_t layout, layout_def;

    assert(fwkb <= sizeof(fwk));
    for (size_t i = 0; i < fwkb; i++)
        fwk[i] = (uint8_t)(0x40u + i);

    /* Deterministic chunk digests. */
    digests = calloc(N_CHUNKS, digb);
    assert(digests != NULL);
    for (size_t i = 0; i < N_CHUNKS; i++) {
        uint8_t chunk[16];
        for (size_t j = 0; j < sizeof(chunk); j++)
            chunk[j] = (uint8_t)(i * 17u + j);
        if (voleith_rs_chunk_digest(cr, chunk, sizeof(chunk),
                                    digests + i * digb,
                                    digb) != VOLEITH_EC_OK) {
            check("chunk_digest", 0);
            goto done;
        }
    }

    /* Root parity: the named form and the default produce the same root. */
    if (voleith_rs_tree_root(cr, vt, fwk, digests, N_CHUNKS, root_norm,
                             sizeof(root_norm)) != VOLEITH_EC_OK ||
        voleith_rs_tree_root(cr, NULL, fwk, digests, N_CHUNKS, root_def,
                             sizeof(root_def)) != VOLEITH_EC_OK) {
        check("tree_root", 0);
        goto done;
    }
    snprintf(name, sizeof(name), "%s: named root == default root", label);
    check(name, memcmp(root_norm, root_def, W) == 0);

    /* Sibling path for the target, built with the named vt. */
    siblings = calloc(depth ? depth : 1, W);
    assert(siblings != NULL);
    if (voleith_rs_tree_sibling_path(cr, vt, fwk, digests, N_CHUNKS, TARGET,
                                     siblings, depth * W) != VOLEITH_EC_OK) {
        check("sibling_path", 0);
        goto done;
    }

    /* Build the cert circuit + witness for the named vt and eval. */
    c = voleith_gf8_circuit_new();
    assert(c != NULL);
    if (voleith_rs_chunk_cert_build_circuit(c, params, cr, vt, N_CHUNKS, TARGET,
                                            &layout) != 0) {
        check("build_circuit(named)", 0);
        goto done;
    }

    /* The default circuit for this parameter set is the same circuit. */
    cd = voleith_gf8_circuit_new();
    assert(cd != NULL);
    if (voleith_rs_chunk_cert_build_circuit(cd, params, cr, NULL, N_CHUNKS,
                                            TARGET, &layout_def) != 0) {
        check("build_circuit(default)", 0);
        goto done;
    }
    snprintf(name, sizeof(name), "%s: default circuit == named circuit", label);
    check(name, layout_def.witness_bytes == layout.witness_bytes &&
                    voleith_gf8_circuit_wire_count(cd) ==
                        voleith_gf8_circuit_wire_count(c) &&
                    voleith_gf8_circuit_qs_degree(cd) ==
                        voleith_gf8_circuit_qs_degree(c));

    witness = calloc(layout.witness_bytes, 1);
    instance = calloc(layout.instance_bytes, 1);
    assert(witness && instance);
    if (voleith_rs_chunk_cert_build_witness(params, cr, vt, N_CHUNKS, TARGET,
                                            fwk, digests + TARGET * digb,
                                            siblings, &layout, witness) != 0) {
        check("build_witness(named)", 0);
        goto done;
    }
    memcpy(instance + layout.inst_root_off, root_norm, layout.inst_root_bytes);
    memcpy(instance + layout.inst_digest_off, digests + TARGET * digb,
           layout.inst_digest_bytes);

    wires = calloc(voleith_gf8_circuit_wire_count(c), 1);
    assert(wires != NULL);

    snprintf(name, sizeof(name), "%s: witness satisfies circuit", label);
    check(name, voleith_gf8_circuit_eval(c, witness, instance, wires) == 1);

    /* Tamper a witness byte (first FWK byte): eval must reject. */
    witness[layout.fwk_off] ^= 0x01;
    snprintf(name, sizeof(name), "%s: tampered witness rejected", label);
    check(name, voleith_gf8_circuit_eval(c, witness, instance, wires) == 0);
    witness[layout.fwk_off] ^= 0x01;

done:
    free(digests);
    free(siblings);
    free(witness);
    free(instance);
    free(wires);
    voleith_gf8_circuit_free(c);
    voleith_gf8_circuit_free(cd);
}

/*
 * The default follows the parameter set; with no parameter set (hash-only
 * use) it is the norm form.  A named conforming vt is returned unchanged,
 * whatever the parameter set.
 */
static void
test_default_selection(void)
{
    const voleith_params_t *v2 = &voleith_params_em_128f;
    const voleith_params_t *v3 = &voleith_params_em_128f_v3;

    check("default: v2 set -> norm (CR_128)",
          voleith_rs_chunk_node_vt(VOLEITH_RS_CR_128, v2) ==
              &voleith_node_hash_grostl256_fixed_norm);
    check("default: v2 set -> norm (CR_256)",
          voleith_rs_chunk_node_vt(VOLEITH_RS_CR_256, v2) ==
              &voleith_node_hash_grostl512_fixed_norm);
    check("default: v3 set -> d7 (CR_128)",
          voleith_rs_chunk_node_vt(VOLEITH_RS_CR_128, v3) ==
              &voleith_node_hash_grostl256_fixed_d7);
    check("default: v3 set -> d7 (CR_256)",
          voleith_rs_chunk_node_vt(VOLEITH_RS_CR_256, v3) ==
              &voleith_node_hash_grostl512_fixed_d7);
    check("default: no set -> norm (CR_128)",
          voleith_rs_chunk_node_vt(VOLEITH_RS_CR_128, NULL) ==
              &voleith_node_hash_grostl256_fixed_norm);
    check("default: unknown profile -> NULL",
          voleith_rs_chunk_node_vt((voleith_rs_cr_profile_t)0x7f, v2) == NULL);

    check("resolve: NULL -> default (CR_128, v2)",
          voleith_rs_chunk_node_vt_resolve(VOLEITH_RS_CR_128, NULL, v2) ==
              &voleith_node_hash_grostl256_fixed_norm);
    check("resolve: NULL -> default (CR_256, v3)",
          voleith_rs_chunk_node_vt_resolve(VOLEITH_RS_CR_256, NULL, v3) ==
              &voleith_node_hash_grostl512_fixed_d7);
    check("resolve: named vt returned unchanged (d7 named, v2 set)",
          voleith_rs_chunk_node_vt_resolve(
              VOLEITH_RS_CR_128, &voleith_node_hash_grostl256_fixed_d7, v2) ==
              &voleith_node_hash_grostl256_fixed_d7);
}

/*
 * A non-conforming vt (wrong node width / strength for the profile) is
 * rejected by the resolver.  aes-dm is 16-byte / 64-bit CR, which matches
 * neither CR_128 (32-byte / 128-bit) nor CR_256.
 */
static void
test_conformance_rejection(void)
{
    const voleith_params_t *v2 = &voleith_params_em_128f;

    check("resolve: conforming norm vt accepted (CR_128)",
          voleith_rs_chunk_node_vt_resolve(
              VOLEITH_RS_CR_128, &voleith_node_hash_grostl256_fixed_norm, v2) ==
              &voleith_node_hash_grostl256_fixed_norm);

    check("resolve: wrong-width vt rejected (CR_128 vs aes-dm 16B)",
          voleith_rs_chunk_node_vt_resolve(
              VOLEITH_RS_CR_128, &voleith_node_hash_aes_dm_norm, v2) == NULL);
    check("resolve: wrong-width vt rejected (CR_256 vs grostl256 32B)",
          voleith_rs_chunk_node_vt_resolve(
              VOLEITH_RS_CR_256, &voleith_node_hash_grostl256_fixed_norm, v2) ==
              NULL);
}

int
main(void)
{
    printf("test_erasure_rs_chunk_cert_norm_gf8: starting\n");
    run_case("grostl256-fixed norm (v2)", &voleith_params_em_128f,
             VOLEITH_RS_CR_128, &voleith_node_hash_grostl256_fixed_norm);
    run_case("grostl512-fixed norm (v2)", &voleith_params_em_128f,
             VOLEITH_RS_CR_256, &voleith_node_hash_grostl512_fixed_norm);
    run_case("grostl256-fixed d7 (v3)", &voleith_params_em_128f_v3,
             VOLEITH_RS_CR_128, &voleith_node_hash_grostl256_fixed_d7);
    run_case("grostl512-fixed d7 (v3)", &voleith_params_em_128f_v3,
             VOLEITH_RS_CR_256, &voleith_node_hash_grostl512_fixed_d7);
    test_default_selection();
    test_conformance_rejection();
    printf("test_erasure_rs_chunk_cert_norm_gf8: %d/%d passed\n", pass_count,
           test_count);
    return (pass_count == test_count) ? 0 : 1;
}
