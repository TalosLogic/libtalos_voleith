/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * test_node_hash_bit_vt_conformance.c - base-GF(2) SHAKE / SHA-3 node
 * hashes and the generic vt-driven Merkle path (ticket N2).
 *
 * Coverage:
 *  1. Oracle domain check: vt->leaf_hash / vt->inode_hash equal the ichor
 *     SHAKE / SHA-3 of the dom-suffixed preimage (leaf 0x00, inode 0x01),
 *     pinning the domain byte, the function selection, and the output
 *     length for each vt.
 *  2. Cross-path FIPS anchor: the vt oracle equals the K2 sponge CIRCUIT
 *     evaluated over the identical dom-suffixed preimage.  The sponge
 *     circuit is NIST-KAT'd end to end against the published FIPS 202
 *     "abc" vectors in test_keccak_sponge.c, so this transitively
 *     NIST-anchors the vt (an independent code path from the ichor
 *     oracle) without a hardcoded vector for the odd dom-suffixed input.
 *  3. Node-hash circuit parity + soundness: the in-circuit leaf / inode
 *     hash equals the oracle (eval == 1), and flipping one committed-state
 *     witness byte breaks it (eval == 0) - the committed Keccak states are
 *     real.
 *  4. Merkle path: a round-trip membership proof under the v3 base prover
 *     (public-dir) verifies and a wrong root is rejected; a secret-dir
 *     walk evaluates correctly (byte-aligned depth).
 */

#include "merkle_bit_vt_circuit.h"
#include "indexed_merkle_bit_vt_circuit.h"
#include "node_hash_bit_vt.h"
#include "keccak_sponge_circuit.h"
#include "keccak_circuit.h" /* VOLEITH_KECCAK_STATE_BYTES, VOLEITH_KECCAK_PERM_WITNESS_BYTES */
#include "circuit.h"
#include "proof.h"

#include <ichor/hash.h>

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures;

static void
check(const char *name, int ok)
{
    printf("  %s: %s\n", ok ? "ok  " : "FAIL", name);
    if (!ok)
        failures++;
}

/* ---- the three shipped bit vts ---- */
static const voleith_node_hash_bit_vt *const VTS[] = {
    &voleith_node_hash_bit_shake128_256,
    &voleith_node_hash_bit_shake256_512,
    &voleith_node_hash_bit_sha3_256,
    &voleith_node_hash_bit_sha3_512,
};
#define N_VTS (sizeof(VTS) / sizeof(VTS[0]))

/*
 * Independent reference over an explicit byte buffer, via ichor.  Returns
 * 0 on success, -1 for a function ichor does not expose (SHA3-512), for
 * which the K2 sponge-circuit cross-path is the anchor instead.
 */
static int
ichor_ref(const voleith_node_hash_bit_vt *h, const uint8_t *msg, size_t msg_len,
          uint8_t *out)
{
    ichor_hash_ctx_t ctx;

    if (h == &voleith_node_hash_bit_shake128_256) {
        ichor_shake128_init(&ctx);
        ichor_shake128_absorb(&ctx, msg, msg_len);
        ichor_shake128_squeeze(&ctx, out, h->node_bytes);
    } else if (h == &voleith_node_hash_bit_shake256_512) {
        ichor_shake256_init(&ctx);
        ichor_shake256_absorb(&ctx, msg, msg_len);
        ichor_shake256_squeeze(&ctx, out, h->node_bytes);
    } else if (h == &voleith_node_hash_bit_sha3_256) {
        ichor_sha3_256(out, msg, msg_len);
    } else {
        return -1; /* SHA3-512: ichor does not expose it */
    }
    return 0;
}

/* The sponge function + output width this vt uses, for the cross-path check. */
static voleith_keccak_fn_t
vt_fn(const voleith_node_hash_bit_vt *h)
{
    if (h == &voleith_node_hash_bit_shake128_256)
        return VOLEITH_KECCAK_SHAKE128;
    if (h == &voleith_node_hash_bit_shake256_512)
        return VOLEITH_KECCAK_SHAKE256;
    if (h == &voleith_node_hash_bit_sha3_512)
        return VOLEITH_KECCAK_SHA3_512;
    return VOLEITH_KECCAK_SHA3_256;
}

/*
 * Evaluate the K2 sponge circuit over `msg` and return its digest (out_len
 * bytes).  Returns 1 on success.  Independent of the ichor oracle path.
 */
static int
sponge_circuit_digest(voleith_keccak_fn_t fn, const uint8_t *msg,
                      size_t msg_len, uint8_t *out, size_t out_len)
{
    voleith_circuit_t *c = voleith_circuit_new();
    size_t msg_bits = msg_len * 8u;
    size_t out_bits = out_len * 8u;
    voleith_wire_id *msg_w =
        msg_bits ? malloc(msg_bits * sizeof(voleith_wire_id)) : NULL;
    voleith_wire_id *out_w = malloc(out_bits * sizeof(voleith_wire_id));
    size_t wbytes = voleith_keccak_sponge_witness_bytes(fn, msg_bits, out_bits);
    uint8_t *witness = calloc(wbytes ? wbytes : 1u, 1);
    uint8_t *wire_vals = NULL;
    uint8_t inst[1] = {0};
    size_t wc, b, i;
    int ok = 0;

    if (!c || (msg_bits && !msg_w) || !out_w || !witness)
        goto out;
    for (i = 0; i < msg_bits; i++)
        msg_w[i] = voleith_circuit_add_witness(c);
    voleith_keccak_sponge_circuit(c, fn, msg_w, msg_bits, out_w, out_bits);
    if (!voleith_circuit_ok(c))
        goto out;

    voleith_keccak_sponge_build_witness(fn, msg, msg_bits, out_bits, witness);
    wc = voleith_circuit_wire_count(c);
    wire_vals = calloc((wc + 7u) / 8u, 1);
    if (!wire_vals || voleith_circuit_eval(c, witness, inst, wire_vals) != 1)
        goto out;

    memset(out, 0, out_len);
    for (b = 0; b < out_bits; b++) {
        voleith_wire_id w = out_w[b];
        unsigned int bit = (wire_vals[w >> 3] >> (w & 7u)) & 1u;
        out[b >> 3] |= (uint8_t)(bit << (b & 7u));
    }
    ok = 1;

out:
    voleith_circuit_free(c);
    free(msg_w);
    free(out_w);
    free(witness);
    free(wire_vals);
    return ok;
}

/* ---- 1 + 2: oracle domain check and cross-path FIPS anchor ---- */
static void
test_oracle(const voleith_node_hash_bit_vt *h)
{
    uint8_t leaf_data[40];
    uint8_t left[64], right[64];
    uint8_t pre[2u * 64u + 1u];
    uint8_t got[64], ref[64], scir[64];
    size_t W = h->node_bytes;
    size_t i;
    char name[96];

    for (i = 0; i < sizeof(leaf_data); i++)
        leaf_data[i] = (uint8_t)(0x10u + i);
    for (i = 0; i < W; i++) {
        left[i] = (uint8_t)(0xA0u + i);
        right[i] = (uint8_t)(0x50u + i);
    }

    /* leaf: oracle == ichor(leaf_data || 0x00) == sponge-circuit path. */
    h->leaf_hash(leaf_data, sizeof(leaf_data), got);
    memcpy(pre, leaf_data, sizeof(leaf_data));
    pre[sizeof(leaf_data)] = 0x00u;
    if (ichor_ref(h, pre, sizeof(leaf_data) + 1u, ref) == 0) {
        snprintf(name, sizeof(name), "%s leaf oracle == ichor(data||0x00)",
                 h->name);
        check(name, memcmp(got, ref, W) == 0);
    }
    snprintf(name, sizeof(name), "%s leaf oracle == sponge circuit", h->name);
    check(name, sponge_circuit_digest(vt_fn(h), pre, sizeof(leaf_data) + 1u,
                                      scir, W) &&
                    memcmp(got, scir, W) == 0);

    /* inode: oracle == ichor(L || R || 0x01) == sponge-circuit path. */
    h->inode_hash(left, right, got);
    memcpy(pre, left, W);
    memcpy(pre + W, right, W);
    pre[2u * W] = 0x01u;
    if (ichor_ref(h, pre, 2u * W + 1u, ref) == 0) {
        snprintf(name, sizeof(name), "%s inode oracle == ichor(L||R||0x01)",
                 h->name);
        check(name, memcmp(got, ref, W) == 0);
    }
    snprintf(name, sizeof(name), "%s inode oracle == sponge circuit", h->name);
    check(name, sponge_circuit_digest(vt_fn(h), pre, 2u * W + 1u, scir, W) &&
                    memcmp(got, scir, W) == 0);
}

/* ---- 3: node-hash circuit parity + soundness ----
 *
 * Build a one-node circuit (leaf or inode), bind the oracle output as the
 * public instance, assert equality, and evaluate.  A correct witness must
 * satisfy it; flipping one committed-state byte must break it.
 */
static void
test_node_circuit(const voleith_node_hash_bit_vt *h, int is_inode)
{
    voleith_circuit_t *c = voleith_circuit_new();
    size_t W = h->node_bytes;
    size_t nbits = W * 8u;
    size_t leaf_bytes = 24u;
    size_t in_bytes = is_inode ? 2u * W : leaf_bytes;
    size_t states =
        is_inode ? h->inode_invin_bytes() : h->leaf_invin_bytes(leaf_bytes);
    size_t wbytes = in_bytes + states;
    uint8_t *in = calloc(in_bytes, 1);
    uint8_t *witness = calloc(wbytes, 1);
    uint8_t *inst = calloc(W, 1);
    uint8_t *wire_vals = NULL;
    uint8_t expect[64];
    voleith_wire_id *in_w = malloc(in_bytes * 8u * sizeof(voleith_wire_id));
    voleith_wire_id node[VOLEITH_NODE_HASH_BIT_VT_MAX_NODE_BITS];
    voleith_proof_t p = {0};
    uint8_t fs[16];
    size_t wc, i, out_off;
    char name[96];
    int rc, pr, vr;

    memset(fs, 0x27, sizeof(fs));

    if (!c || !in || !witness || !inst || !in_w) {
        check("node circuit alloc", 0);
        goto out;
    }
    for (i = 0; i < in_bytes; i++)
        in[i] = (uint8_t)(0x30u + i);

    /* external input wires (byte-aligned), then the node circuit. */
    for (i = 0; i < in_bytes * 8u; i++)
        in_w[i] = voleith_circuit_add_witness(c);
    if (is_inode)
        h->inode_circuit(c, in_w, in_w + nbits, node);
    else
        h->leaf_circuit(c, in_w, leaf_bytes * 8u, node);

    /* bind oracle output as instance, assert equality wire by wire. */
    for (i = 0; i < nbits; i++) {
        voleith_wire_id iv = voleith_circuit_add_instance(c);
        voleith_circuit_assert_equal(c, node[i], iv);
    }
    if (!voleith_circuit_ok(c)) {
        check("node circuit build ok", 0);
        goto out;
    }

    /* witness = input bytes || committed states. */
    memcpy(witness, in, in_bytes);
    rc = is_inode ? h->inode_build_witness(in, in + W, witness + in_bytes)
                  : h->leaf_build_witness(in, leaf_bytes, witness + in_bytes);
    if (rc != 0) {
        check("node build_witness", 0);
        goto out;
    }

    /* instance = oracle output. */
    if (is_inode)
        h->inode_hash(in, in + W, expect);
    else
        h->leaf_hash(in, leaf_bytes, expect);
    memcpy(inst, expect, W);

    wc = voleith_circuit_wire_count(c);
    wire_vals = calloc((wc + 7u) / 8u, 1);
    if (!wire_vals) {
        check("node wire_vals alloc", 0);
        goto out;
    }
    snprintf(name, sizeof(name), "%s %s circuit == oracle", h->name,
             is_inode ? "inode" : "leaf");
    check(name, voleith_circuit_eval(c, witness, inst, wire_vals) == 1);

    /*
     * Binding: corrupt the committed OUTPUT state and confirm eval
     * rejects.  The node wires alias the LAST permutation's st24 rate bits,
     * so a flip there breaks the assert_equal against the oracle output.
     * (Since 2.0.0 voleith_circuit_eval also checks the Keccak degree-16
     * round-match, so it would refuse this flip for that reason as well; a
     * flip the output wires do not see is exercised below.)  The
     * output st24 is the 4th committed state of the last of (states /
     * VOLEITH_KECCAK_PERM_WITNESS_BYTES) permutations - SHA3-512's inode spans two.
     */
    out_off = in_bytes +
              (states / (size_t)VOLEITH_KECCAK_PERM_WITNESS_BYTES - 1u) *
                  (size_t)VOLEITH_KECCAK_PERM_WITNESS_BYTES +
              3u * (size_t)VOLEITH_KECCAK_STATE_BYTES;
    witness[out_off] ^= 0x01u;
    snprintf(name, sizeof(name), "%s %s rejects tampered output state", h->name,
             is_inode ? "inode" : "leaf");
    check(name, voleith_circuit_eval(c, witness, inst, wire_vals) == 0);
    witness[out_off] ^= 0x01u;

    /* Prover-level round trip under the v3 base prover. */
    pr = voleith_prove(&p, &voleith_params_em_128f_v3, c, witness,
                       voleith_circuit_witness_byte_len(c), inst,
                       voleith_circuit_instance_byte_len(c), fs, sizeof(fs),
                       NULL, NULL);
    snprintf(name, sizeof(name), "%s %s prove (v3)", h->name,
             is_inode ? "inode" : "leaf");
    check(name, pr == 0);
    if (pr == 0) {
        vr = voleith_verify(&p, &voleith_params_em_128f_v3, c, inst,
                            voleith_circuit_instance_byte_len(c), fs,
                            sizeof(fs), NULL);
        snprintf(name, sizeof(name), "%s %s verify (v3)", h->name,
                 is_inode ? "inode" : "leaf");
        check(name, vr == 0);
    }
    voleith_proof_free(&p);

    /*
     * Round-match soundness: flip an INTERMEDIATE committed state (st6,
     * byte 0 - the input-side committed state) and confirm the prover /
     * verifier rejects.  Unlike the output-state flip above, this leaves
     * every output wire correct; only the Keccak degree-16 round-match (a
     * QuickSilver high-degree sink) catches it.  Since 2.0.0 the evaluator
     * checks the round-match, so the library's prover refuses this witness
     * before it commits, and that refusal is what is required here.  The
     * verifier's own rejection of a proof made from such a witness is in
     * test_keccak_proof.c (the unchecked prover).
     */
    witness[in_bytes] ^= 0x01u;
    {
        voleith_proof_t pt = {0};
        int ptr = voleith_prove(&pt, &voleith_params_em_128f_v3, c, witness,
                                voleith_circuit_witness_byte_len(c), inst,
                                voleith_circuit_instance_byte_len(c), fs,
                                sizeof(fs), NULL, NULL);
        snprintf(name, sizeof(name),
                 "%s %s prover rejects tampered intermediate state", h->name,
                 is_inode ? "inode" : "leaf");
        check(name, ptr != 0);
        voleith_proof_free(&pt);
    }
    witness[in_bytes] ^= 0x01u;

out:
    voleith_circuit_free(c);
    free(in);
    free(witness);
    free(inst);
    free(in_w);
    free(wire_vals);
}

/* ---- 4: Merkle membership path ----
 *
 * Build a depth-D tree in the clear (public direction = leaf-index bits),
 * then prove membership with voleith_merkle_bit_vt_path_circuit under the v3 base
 * prover.  Also evaluate a secret-dir walk at a byte-aligned depth so the
 * committed states stay byte-aligned in the packed witness.
 */
static void
build_tree(const voleith_node_hash_bit_vt *inode_h,
           const voleith_node_hash_bit_vt *leaf_h, const uint8_t *leaf_data,
           size_t leaf_bytes, size_t depth, uint32_t index,
           uint8_t *path_nodes /* depth*W */, uint8_t *root /* W */,
           uint8_t *leaf_states, uint8_t *inode_states /* depth * istate */)
{
    size_t W = inode_h->node_bytes;
    size_t istate = inode_h->inode_invin_bytes();
    uint8_t cur[64], sib[64], left[64], right[64];
    size_t level, i;

    /* leaf hashed by leaf_h (may differ from inode_h), same node width. */
    leaf_h->leaf_hash(leaf_data, leaf_bytes, cur);
    leaf_h->leaf_build_witness(leaf_data, leaf_bytes, leaf_states);

    for (level = 0; level < depth; level++) {
        for (i = 0; i < W; i++)
            sib[i] = (uint8_t)(0x5Au + level * 7u + i);
        memcpy(path_nodes + level * W, sib, W);

        if ((index >> level) & 1u) {
            memcpy(left, sib, W);
            memcpy(right, cur, W);
        } else {
            memcpy(left, cur, W);
            memcpy(right, sib, W);
        }
        inode_h->inode_build_witness(left, right,
                                     inode_states + level * istate);
        inode_h->inode_hash(left, right, cur);
    }
    memcpy(root, cur, W);
}

static void
test_membership(const voleith_node_hash_bit_vt *h, int do_prove)
{
    size_t W = h->node_bytes;
    size_t depth = 4u;
    uint32_t index = 0x0Bu; /* dirs 1,1,0,1 */
    size_t leaf_bytes = 16u;
    uint8_t leaf_data[16];
    uint8_t path_nodes[4u * 64u];
    uint8_t root[64];
    size_t istate = h->inode_invin_bytes();
    size_t lstate = h->leaf_invin_bytes(leaf_bytes);
    uint8_t *leaf_states = malloc(lstate);
    uint8_t *inode_states = malloc(depth * istate);
    uint8_t path_dirs[4];
    voleith_circuit_t *c = voleith_circuit_new();
    voleith_wire_id *leaf_w = malloc(leaf_bytes * 8u * sizeof(voleith_wire_id));
    voleith_wire_id *node_w = malloc(depth * W * 8u * sizeof(voleith_wire_id));
    voleith_wire_id rootw[VOLEITH_NODE_HASH_BIT_VT_MAX_NODE_BITS];
    uint8_t *witness = NULL;
    uint8_t *instance = NULL;
    uint8_t fs[16];
    voleith_proof_t p = {0};
    size_t wbits, wbytes, off, i;
    char name[96];
    int rc, pr, vr;

    if (!leaf_states || !inode_states || !c || !leaf_w || !node_w) {
        check("membership alloc", 0);
        goto out;
    }
    for (i = 0; i < leaf_bytes; i++)
        leaf_data[i] = (uint8_t)(0x01u + i);
    for (i = 0; i < depth; i++)
        path_dirs[i] = (uint8_t)((index >> i) & 1u);
    memset(fs, 0x3c, sizeof(fs));

    build_tree(h, h, leaf_data, leaf_bytes, depth, index, path_nodes, root,
               leaf_states, inode_states);

    /* external wires: leaf data, then sibling nodes (byte-aligned). */
    for (i = 0; i < leaf_bytes * 8u; i++)
        leaf_w[i] = voleith_circuit_add_witness(c);
    for (i = 0; i < depth * W * 8u; i++)
        node_w[i] = voleith_circuit_add_witness(c);

    rc = voleith_merkle_bit_vt_path_circuit(c, h, NULL, leaf_w, leaf_bytes * 8u,
                                            node_w, path_dirs, depth, rootw);
    check("membership path_circuit built", rc == 0);

    for (i = 0; i < W * 8u; i++) {
        voleith_wire_id iv = voleith_circuit_add_instance(c);
        voleith_circuit_assert_equal(c, rootw[i], iv);
    }
    if (rc != 0 || !voleith_circuit_ok(c)) {
        check("membership circuit ok", 0);
        goto out;
    }

    /* pack witness: leaf_data || path_nodes || leaf_states || inode_states. */
    wbits = voleith_circuit_witness_count(c);
    wbytes = (wbits + 7u) / 8u;
    witness = calloc(wbytes, 1);
    instance = calloc(W, 1);
    if (!witness || !instance) {
        check("membership pack alloc", 0);
        goto out;
    }
    off = 0;
    memcpy(witness + off, leaf_data, leaf_bytes);
    off += leaf_bytes;
    memcpy(witness + off, path_nodes, depth * W);
    off += depth * W;
    memcpy(witness + off, leaf_states, lstate);
    off += lstate;
    memcpy(witness + off, inode_states, depth * istate);
    off += depth * istate;
    memcpy(instance, root, W);

    /* sanity: the packed witness satisfies the circuit in the clear. */
    {
        uint8_t *wire_vals =
            calloc((voleith_circuit_wire_count(c) + 7u) / 8u, 1);
        int ev = wire_vals &&
                 voleith_circuit_eval(c, witness, instance, wire_vals) == 1;
        snprintf(name, sizeof(name), "%s membership eval", h->name);
        check(name, ev);
        free(wire_vals);
    }

    /* v3 base prover round trip (run once; a Keccak tree is expensive). */
    if (!do_prove)
        goto out;
    pr = voleith_prove(&p, &voleith_params_em_128f_v3, c, witness,
                       voleith_circuit_witness_byte_len(c), instance,
                       voleith_circuit_instance_byte_len(c), fs, sizeof(fs),
                       NULL, NULL);
    snprintf(name, sizeof(name), "%s membership prove (v3)", h->name);
    check(name, pr == 0);
    if (pr == 0) {
        vr = voleith_verify(&p, &voleith_params_em_128f_v3, c, instance,
                            voleith_circuit_instance_byte_len(c), fs,
                            sizeof(fs), NULL);
        snprintf(name, sizeof(name), "%s membership verify (v3)", h->name);
        check(name, vr == 0);

        instance[0] ^= 0x01u; /* wrong root */
        vr = voleith_verify(&p, &voleith_params_em_128f_v3, c, instance,
                            voleith_circuit_instance_byte_len(c), fs,
                            sizeof(fs), NULL);
        snprintf(name, sizeof(name), "%s membership rejects wrong root",
                 h->name);
        check(name, vr != 0);
        instance[0] ^= 0x01u;

        /*
         * Round-match soundness on the composed tree: flip an intermediate
         * committed state (st6, byte 0 of the leaf permutation, the first
         * byte of the committed-states region) and confirm the prover
         * refuses it.  This leaves every node output - and the root -
         * correct, so the root binding cannot see it; only the Keccak
         * degree-16 round-match catches it (at prove since 2.0.0: the
         * evaluator checks the round-match).
         */
        {
            voleith_proof_t pt = {0};
            size_t toff = leaf_bytes + depth * W; /* start of leaf states */
            int ptr;

            witness[toff] ^= 0x01u;
            ptr = voleith_prove(&pt, &voleith_params_em_128f_v3, c, witness,
                                voleith_circuit_witness_byte_len(c), instance,
                                voleith_circuit_instance_byte_len(c), fs,
                                sizeof(fs), NULL, NULL);
            snprintf(name, sizeof(name),
                     "%s membership: prove refuses a tampered intermediate "
                     "state",
                     h->name);
            check(name, ptr != 0);
            voleith_proof_free(&pt);
            witness[toff] ^= 0x01u;
        }
    }

out:
    voleith_proof_free(&p);
    voleith_circuit_free(c);
    free(leaf_states);
    free(inode_states);
    free(leaf_w);
    free(node_w);
    free(witness);
    free(instance);
}

/*
 * Secret-direction walk at a byte-aligned depth (8), evaluated in the
 * clear.  The direction wires are witness bits; depth 8 keeps the
 * committed states byte-aligned in the packed witness.
 */
static void
test_membership_secret_dir(const voleith_node_hash_bit_vt *h)
{
    size_t W = h->node_bytes;
    size_t depth = 8u;
    uint32_t index = 0xA5u;
    size_t leaf_bytes = 16u;
    uint8_t leaf_data[16];
    uint8_t path_nodes[8u * 64u];
    uint8_t root[64];
    size_t istate = h->inode_invin_bytes();
    size_t lstate = h->leaf_invin_bytes(leaf_bytes);
    uint8_t *leaf_states = malloc(lstate);
    uint8_t *inode_states = malloc(depth * istate);
    voleith_circuit_t *c = voleith_circuit_new();
    voleith_wire_id *leaf_w = malloc(leaf_bytes * 8u * sizeof(voleith_wire_id));
    voleith_wire_id *node_w = malloc(depth * W * 8u * sizeof(voleith_wire_id));
    voleith_wire_id dir_w[8];
    voleith_wire_id rootw[VOLEITH_NODE_HASH_BIT_VT_MAX_NODE_BITS];
    uint8_t *witness = NULL;
    uint8_t *instance = NULL;
    uint8_t *wire_vals = NULL;
    size_t wbytes, off, i;
    char name[96];
    int rc, ev;

    if (!leaf_states || !inode_states || !c || !leaf_w || !node_w) {
        check("secret-dir alloc", 0);
        goto out;
    }
    for (i = 0; i < leaf_bytes; i++)
        leaf_data[i] = (uint8_t)(0x11u + i);

    build_tree(h, h, leaf_data, leaf_bytes, depth, index, path_nodes, root,
               leaf_states, inode_states);

    for (i = 0; i < leaf_bytes * 8u; i++)
        leaf_w[i] = voleith_circuit_add_witness(c);
    for (i = 0; i < depth * W * 8u; i++)
        node_w[i] = voleith_circuit_add_witness(c);
    for (i = 0; i < depth; i++)
        dir_w[i] = voleith_circuit_add_witness(c);

    rc = voleith_merkle_bit_vt_path_circuit_secret_dir(
        c, h, NULL, leaf_w, leaf_bytes * 8u, node_w, dir_w, depth, rootw);
    for (i = 0; i < W * 8u; i++) {
        voleith_wire_id iv = voleith_circuit_add_instance(c);
        voleith_circuit_assert_equal(c, rootw[i], iv);
    }
    if (rc != 0 || !voleith_circuit_ok(c)) {
        check("secret-dir circuit ok", 0);
        goto out;
    }

    /* witness: leaf_data || path_nodes || dir(1 byte) || leaf_states ||
     * inode_states.  depth==8 makes the dir block exactly one byte, so the
     * committed states stay byte-aligned. */
    wbytes = (voleith_circuit_witness_count(c) + 7u) / 8u;
    witness = calloc(wbytes, 1);
    instance = calloc(W, 1);
    if (!witness || !instance) {
        check("secret-dir pack alloc", 0);
        goto out;
    }
    off = 0;
    memcpy(witness + off, leaf_data, leaf_bytes);
    off += leaf_bytes;
    memcpy(witness + off, path_nodes, depth * W);
    off += depth * W;
    witness[off] = (uint8_t)index; /* 8 direction bits, LSB-first */
    off += 1u;
    memcpy(witness + off, leaf_states, lstate);
    off += lstate;
    memcpy(witness + off, inode_states, depth * istate);
    memcpy(instance, root, W);

    wire_vals = calloc((voleith_circuit_wire_count(c) + 7u) / 8u, 1);
    ev =
        wire_vals && voleith_circuit_eval(c, witness, instance, wire_vals) == 1;
    snprintf(name, sizeof(name), "%s secret-dir eval", h->name);
    check(name, ev);

out:
    voleith_circuit_free(c);
    free(leaf_states);
    free(inode_states);
    free(leaf_w);
    free(node_w);
    free(witness);
    free(instance);
    free(wire_vals);
}

/*
 * Mixed leaf / inode hashes: a FIPS SHA3-512 leaf under a single-
 * permutation SHAKE256-512b inode (both 64-byte nodes).  Exercises the
 * leaf/inode split end to end under the v3 base prover.
 */
static void
test_membership_mixed(void)
{
    const voleith_node_hash_bit_vt *inode_h =
        &voleith_node_hash_bit_shake256_512;
    const voleith_node_hash_bit_vt *leaf_h = &voleith_node_hash_bit_sha3_512;
    size_t W = inode_h->node_bytes; /* 64 */
    size_t depth = 4u;
    uint32_t index = 0x06u;
    size_t leaf_bytes = 16u; /* <= 70: single-permutation SHA3-512 leaf */
    uint8_t leaf_data[16];
    uint8_t path_nodes[4u * 64u];
    uint8_t root[64];
    size_t istate = inode_h->inode_invin_bytes();
    size_t lstate = leaf_h->leaf_invin_bytes(leaf_bytes);
    uint8_t *leaf_states = malloc(lstate);
    uint8_t *inode_states = malloc(depth * istate);
    uint8_t path_dirs[4];
    voleith_circuit_t *c = voleith_circuit_new();
    voleith_wire_id *leaf_w = malloc(leaf_bytes * 8u * sizeof(voleith_wire_id));
    voleith_wire_id *node_w = malloc(depth * W * 8u * sizeof(voleith_wire_id));
    voleith_wire_id rootw[VOLEITH_NODE_HASH_BIT_VT_MAX_NODE_BITS];
    uint8_t *witness = NULL;
    uint8_t *instance = NULL;
    uint8_t fs[16];
    voleith_proof_t p = {0};
    size_t off, i;
    int rc, pr;

    if (!leaf_states || !inode_states || !c || !leaf_w || !node_w) {
        check("mixed alloc", 0);
        goto out;
    }
    for (i = 0; i < leaf_bytes; i++)
        leaf_data[i] = (uint8_t)(0x21u + i);
    for (i = 0; i < depth; i++)
        path_dirs[i] = (uint8_t)((index >> i) & 1u);
    memset(fs, 0x44, sizeof(fs));

    build_tree(inode_h, leaf_h, leaf_data, leaf_bytes, depth, index, path_nodes,
               root, leaf_states, inode_states);

    for (i = 0; i < leaf_bytes * 8u; i++)
        leaf_w[i] = voleith_circuit_add_witness(c);
    for (i = 0; i < depth * W * 8u; i++)
        node_w[i] = voleith_circuit_add_witness(c);

    rc = voleith_merkle_bit_vt_path_circuit(c, inode_h, leaf_h, leaf_w,
                                            leaf_bytes * 8u, node_w, path_dirs,
                                            depth, rootw);
    check("mixed path_circuit built (sha3-512 leaf / shake256 inode)", rc == 0);
    for (i = 0; i < W * 8u; i++) {
        voleith_wire_id iv = voleith_circuit_add_instance(c);
        voleith_circuit_assert_equal(c, rootw[i], iv);
    }
    if (rc != 0 || !voleith_circuit_ok(c)) {
        check("mixed circuit ok", 0);
        goto out;
    }

    witness = calloc((voleith_circuit_witness_count(c) + 7u) / 8u, 1);
    instance = calloc(W, 1);
    if (!witness || !instance) {
        check("mixed pack alloc", 0);
        goto out;
    }
    off = 0;
    memcpy(witness + off, leaf_data, leaf_bytes);
    off += leaf_bytes;
    memcpy(witness + off, path_nodes, depth * W);
    off += depth * W;
    memcpy(witness + off, leaf_states, lstate);
    off += lstate;
    memcpy(witness + off, inode_states, depth * istate);
    memcpy(instance, root, W);

    pr = voleith_prove(&p, &voleith_params_em_128f_v3, c, witness,
                       voleith_circuit_witness_byte_len(c), instance,
                       voleith_circuit_instance_byte_len(c), fs, sizeof(fs),
                       NULL, NULL);
    check("mixed membership prove (v3)", pr == 0);
    if (pr == 0)
        check("mixed membership verify (v3)",
              voleith_verify(&p, &voleith_params_em_128f_v3, c, instance,
                             voleith_circuit_instance_byte_len(c), fs,
                             sizeof(fs), NULL) == 0);

out:
    voleith_proof_free(&p);
    voleith_circuit_free(c);
    free(leaf_states);
    free(inode_states);
    free(leaf_w);
    free(node_w);
    free(witness);
    free(instance);
}

/* Little-endian: set bytes[0..n-1] to the low n bytes of v. */
static void
u32_le(uint8_t *bytes, size_t n, uint32_t v)
{
    size_t i;

    for (i = 0; i < n; i++)
        bytes[i] = (uint8_t)(v >> (8u * i));
}

/*
 * Indexed-Merkle non-membership: an adjacent record (low_value, low_next,
 * next_index) brackets target, and its leaf is in the tree.  A valid proof
 * verifies; an out-of-range target fails the ordering comparators (which
 * voleith_circuit_eval does check, unlike the round-match).
 */
static void
test_imt_nonmember(void)
{
    const voleith_node_hash_bit_vt *h = &voleith_node_hash_bit_shake128_256;
    size_t W = h->node_bytes; /* 32 */
    size_t depth = 3u;
    uint32_t index = 0x05u;
    size_t vbytes = 4u, ibytes = 2u; /* 32-bit value, 16-bit index */
    size_t vbits = vbytes * 8u, ibits = ibytes * 8u;
    uint32_t low_value = 0x00001000u, target = 0x00002000u;
    uint32_t low_next = 0x00003000u, next_index = 0x0007u;
    uint8_t leaf_pre[10]; /* low_value || low_next || next_index, LE */
    uint8_t path_nodes[3u * 32u];
    uint8_t root[32];
    size_t istate = h->inode_invin_bytes();
    size_t lstate = h->leaf_invin_bytes(sizeof(leaf_pre));
    uint8_t *leaf_states = malloc(lstate);
    uint8_t *inode_states = malloc(depth * istate);
    uint8_t path_dirs[3];
    voleith_circuit_t *c = voleith_circuit_new();
    voleith_wire_id tgt_w[32], lv_w[32], ln_w[32], ni_w[16];
    voleith_wire_id *node_w = malloc(depth * W * 8u * sizeof(voleith_wire_id));
    voleith_wire_id rootw[VOLEITH_NODE_HASH_BIT_VT_MAX_NODE_BITS];
    uint8_t *witness = NULL;
    uint8_t *instance = NULL;
    uint8_t *wire_vals = NULL;
    uint8_t fs[16];
    voleith_proof_t p = {0};
    size_t off, i;
    int rc, pr;

    if (!leaf_states || !inode_states || !c || !node_w) {
        check("imt alloc", 0);
        goto out;
    }
    u32_le(leaf_pre, vbytes, low_value);
    u32_le(leaf_pre + vbytes, vbytes, low_next);
    u32_le(leaf_pre + 2u * vbytes, ibytes, next_index);
    for (i = 0; i < depth; i++)
        path_dirs[i] = (uint8_t)((index >> i) & 1u);
    memset(fs, 0x55, sizeof(fs));

    build_tree(h, h, leaf_pre, sizeof(leaf_pre), depth, index, path_nodes, root,
               leaf_states, inode_states);

    /* external wires: target, low_value, low_next, next_index, siblings. */
    for (i = 0; i < vbits; i++)
        tgt_w[i] = voleith_circuit_add_witness(c);
    for (i = 0; i < vbits; i++)
        lv_w[i] = voleith_circuit_add_witness(c);
    for (i = 0; i < vbits; i++)
        ln_w[i] = voleith_circuit_add_witness(c);
    for (i = 0; i < ibits; i++)
        ni_w[i] = voleith_circuit_add_witness(c);
    for (i = 0; i < depth * W * 8u; i++)
        node_w[i] = voleith_circuit_add_witness(c);

    rc = voleith_indexed_merkle_bit_vt_nonmember_circuit(
        c, h, NULL, tgt_w, vbits, lv_w, ln_w, ni_w, ibits, node_w, path_dirs,
        depth, rootw);
    check("imt nonmember_circuit built", rc == 0);
    for (i = 0; i < W * 8u; i++) {
        voleith_wire_id iv = voleith_circuit_add_instance(c);
        voleith_circuit_assert_equal(c, rootw[i], iv);
    }
    if (rc != 0 || !voleith_circuit_ok(c)) {
        check("imt circuit ok", 0);
        goto out;
    }

    witness = calloc((voleith_circuit_witness_count(c) + 7u) / 8u, 1);
    instance = calloc(W, 1);
    if (!witness || !instance) {
        check("imt pack alloc", 0);
        goto out;
    }
    off = 0;
    u32_le(witness + off, vbytes, target);
    off += vbytes;
    memcpy(witness + off, leaf_pre, sizeof(leaf_pre)); /* lv || ln || ni */
    off += sizeof(leaf_pre);
    memcpy(witness + off, path_nodes, depth * W);
    off += depth * W;
    memcpy(witness + off, leaf_states, lstate);
    off += lstate;
    memcpy(witness + off, inode_states, depth * istate);
    memcpy(instance, root, W);

    wire_vals = calloc((voleith_circuit_wire_count(c) + 7u) / 8u, 1);
    check("imt eval (bracketed target)",
          wire_vals &&
              voleith_circuit_eval(c, witness, instance, wire_vals) == 1);

    /* Out-of-range target (> low_next): the ordering comparator must fail. */
    u32_le(witness, vbytes, 0x00005000u);
    check("imt rejects target above interval",
          voleith_circuit_eval(c, witness, instance, wire_vals) == 0);
    u32_le(witness, vbytes, target); /* restore */

    pr = voleith_prove(&p, &voleith_params_em_128f_v3, c, witness,
                       voleith_circuit_witness_byte_len(c), instance,
                       voleith_circuit_instance_byte_len(c), fs, sizeof(fs),
                       NULL, NULL);
    check("imt nonmember prove (v3)", pr == 0);
    if (pr == 0)
        check("imt nonmember verify (v3)",
              voleith_verify(&p, &voleith_params_em_128f_v3, c, instance,
                             voleith_circuit_instance_byte_len(c), fs,
                             sizeof(fs), NULL) == 0);

out:
    voleith_proof_free(&p);
    voleith_circuit_free(c);
    free(leaf_states);
    free(inode_states);
    free(node_w);
    free(witness);
    free(instance);
    free(wire_vals);
}

int
main(void)
{
    size_t v;

    printf("test_node_hash_bit_vt_conformance: base-GF(2) SHAKE / SHA-3\n");

    for (v = 0; v < N_VTS; v++) {
        printf("[%s]\n", VTS[v]->name);
        test_oracle(VTS[v]);
        test_node_circuit(VTS[v], 0);
        test_node_circuit(VTS[v], 1);
        test_membership(VTS[v], VTS[v] == &voleith_node_hash_bit_shake128_256);
        test_membership_secret_dir(VTS[v]);
    }

    printf("[mixed leaf/inode]\n");
    test_membership_mixed();

    printf("[indexed-merkle non-membership]\n");
    test_imt_nonmember();

    printf("%s\n", failures == 0 ? "PASS" : "FAIL");
    return failures == 0 ? 0 : 1;
}
