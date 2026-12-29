/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * test_rs_opener_shake.c - base-GF(2) SHAKE-XOF designated-opener DEM.
 *
 * Part A (software oracle): real Argus 128_5 params; keystream is deterministic
 * and a well-formed (M, s, ct) tag verifies, while a corrupted syndrome or
 * ciphertext is rejected with the right code.
 *
 * Part B (DEM leaf circuit): small synthetic params; the in-circuit sponge +
 * one-time-pad reproduces the oracle keystream, so the clear-domain eval accepts
 * ct = id XOR keystream and rejects a flipped ciphertext bit.  The committed
 * support bits are shared the way the syndrome constraint shares them.
 */

#include "circuit.h"
#include "rs_opener_dem_shake_bit.h"
#include "rs_opener_shake.h"

#include <ichor/hash.h>
#include <ichor/util.h>

#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static int test_count = 0;
static int pass_count = 0;

static void
check(const char *name, int cond)
{
    test_count++;
    if (cond)
        pass_count++;
    else
        printf("  FAIL: %s\n", name);
}

static void
set_bit(uint8_t *b, size_t i, unsigned int v)
{
    if (v)
        b[i >> 3] |= (uint8_t)(1u << (i & 7u));
    else
        b[i >> 3] &= (uint8_t) ~(1u << (i & 7u));
}

/* ---- Part A: software oracle over real Argus 128_5 params ------------------ */

static void
part_a(void)
{
    const voleith_rs_opener_argus_params_t *p =
        voleith_rs_opener_argus_params(VOLEITH_RS_OPENER_ARGUS_SET_128_5);
    uint32_t *indices;
    uint8_t *M, *s, *ks, *id, *ct;
    size_t id_len = 20;
    int rc;

    if (p == NULL) {
        check("128_5 params present", 0);
        return;
    }
    check("128_5 params present", 1);

    indices = calloc(p->t, sizeof(uint32_t));
    /* all-zero circulant blocks are a valid public matrix: (n0-1)*block_bytes */
    M = calloc((size_t)(p->n0 - 1u) * p->block_bytes, 1);
    s = calloc(p->block_bytes, 1);
    ks = calloc(id_len, 1);
    id = calloc(id_len, 1);
    ct = calloc(id_len, 1);
    if (!indices || !M || !s || !ks || !id || !ct) {
        check("part A alloc", 0);
        goto out;
    }

    /* t distinct ascending support positions in [0, n) (1,12,23,...< n). */
    for (uint32_t k = 0; k < p->t; k++)
        indices[k] = k * 11u + 1u;

    rc = voleith_rs_opener_argus_syndrome(p, s, M, indices);
    check("A: syndrome computed", rc == VOLEITH_RS_OPENER_OK);

    rc = voleith_rs_opener_shake_keystream(p, ks, id_len, indices);
    check("A: keystream computed", rc == VOLEITH_RS_OPENER_OK);

    /* keystream is deterministic. */
    {
        uint8_t *ks2 = calloc(id_len, 1);
        int same = 0;
        if (ks2 && voleith_rs_opener_shake_keystream(p, ks2, id_len, indices) ==
                       VOLEITH_RS_OPENER_OK)
            same = (memcmp(ks, ks2, id_len) == 0);
        check("A: keystream deterministic", same);
        free(ks2);
    }

    for (size_t i = 0; i < id_len; i++) {
        id[i] = (uint8_t)(0x40u + i);
        ct[i] = (uint8_t)(id[i] ^ ks[i]);
    }

    rc = voleith_rs_opener_shake_verify(p, M, s, ct, indices, id, id_len);
    check("A: well-formed tag verifies", rc == VOLEITH_RS_OPENER_OK);

    s[0] ^= 0x01u;
    rc = voleith_rs_opener_shake_verify(p, M, s, ct, indices, id, id_len);
    check("A: corrupted syndrome rejected", rc == VOLEITH_RS_OPENER_ESYNDROME);
    s[0] ^= 0x01u;

    ct[0] ^= 0x01u;
    rc = voleith_rs_opener_shake_verify(p, M, s, ct, indices, id, id_len);
    check("A: corrupted ciphertext rejected",
          rc == VOLEITH_RS_OPENER_EIDENTITY);
    ct[0] ^= 0x01u;

out:
    free(indices);
    free(M);
    free(s);
    free(ks);
    free(id);
    free(ct);
}

/* ---- Part B: DEM leaf circuit, small synthetic params ---------------------- */

/* keystream oracle for the synthetic params (SHAKE128 over ds_iv || pack(e)). */
static void
synth_keystream(const uint8_t *ds_iv, size_t ds_iv_len, const uint32_t *indices,
                uint32_t t, uint32_t idx_bits, size_t msg_bytes, uint8_t *ks,
                size_t id_len)
{
    uint8_t preimage[64];
    ichor_hash_ctx_t ctx;
    size_t msg_len = ds_iv_len + msg_bytes;

    memset(preimage, 0, sizeof(preimage));
    memcpy(preimage, ds_iv, ds_iv_len);
    ichor_bitpack_le32(preimage + ds_iv_len, msg_bytes, indices, t, idx_bits);
    ichor_shake128_init(&ctx);
    ichor_shake128_absorb(&ctx, preimage, msg_len);
    ichor_shake128_squeeze(&ctx, ks, id_len);
}

static void
part_b(void)
{
    const uint32_t t = 4, idx_bits = 4; /* 16 support bits -> byte-aligned */
    const size_t msg_bytes = 2;         /* ceil(16/8) */
    const size_t id_len = 4;            /* 32 id/ct bits */
    const uint32_t indices[4] = {1, 5, 10, 14};
    uint8_t ds_iv[16];
    uint8_t ks[16], id[4], ct[4];
    const voleith_keccak_fn_t fn = VOLEITH_KECCAK_SHAKE128;

    for (size_t i = 0; i < sizeof(ds_iv); i++)
        ds_iv[i] = (uint8_t)(0xA0u + i);
    for (size_t i = 0; i < id_len; i++)
        id[i] = (uint8_t)(0x11u * (i + 1u));

    synth_keystream(ds_iv, sizeof(ds_iv), indices, t, idx_bits, msg_bytes, ks,
                    id_len);
    for (size_t i = 0; i < id_len; i++)
        ct[i] = (uint8_t)(id[i] ^ ks[i]);

    voleith_circuit_t *c = voleith_circuit_new();
    size_t nib = (size_t)t * idx_bits; /* 16 */
    voleith_wire_id idx_w[16], id_w[32], ct_w[32];
    for (size_t i = 0; i < nib; i++)
        idx_w[i] = voleith_circuit_add_witness(c);
    for (size_t i = 0; i < id_len * 8u; i++)
        id_w[i] = voleith_circuit_add_witness(c);
    for (size_t i = 0; i < id_len * 8u; i++)
        ct_w[i] = voleith_circuit_add_instance(c);

    voleith_rs_opener_dem_shake_bit(c, fn, ds_iv, sizeof(ds_iv), idx_w, t,
                                    idx_bits, msg_bytes, id_w, ct_w, id_len);
    check("B: circuit built", voleith_circuit_ok(c));

    size_t state_bytes = voleith_rs_opener_dem_shake_bit_state_bytes(
        fn, sizeof(ds_iv), msg_bytes, id_len);
    /* witness layout: idx (16b) | id (32b) | states; 48 bits = 6 bytes aligned */
    size_t pre_bytes = (nib + id_len * 8u) / 8u; /* 6 */
    size_t wbytes = pre_bytes + state_bytes;
    size_t inst_bytes = (id_len * 8u + 7u) / 8u;
    uint8_t *witness = calloc(wbytes, 1);
    uint8_t *instance = calloc(inst_bytes, 1);
    uint8_t *states = calloc(state_bytes, 1);
    uint8_t *wire_vals = NULL;
    int rc, ok;

    if (!witness || !instance || !states) {
        check("B: alloc", 0);
        goto out;
    }

    /* idx bits MSB-first per index. */
    for (uint32_t k = 0; k < t; k++)
        for (uint32_t b = 0; b < idx_bits; b++)
            set_bit(witness, k * idx_bits + b,
                    (indices[k] >> (idx_bits - 1u - b)) & 1u);
    /* id bits LSB-first per byte, right after the idx bits. */
    for (size_t i = 0; i < id_len * 8u; i++)
        set_bit(witness, nib + i, (id[i >> 3] >> (i & 7u)) & 1u);
    /* ct instance bits. */
    for (size_t i = 0; i < id_len * 8u; i++)
        set_bit(instance, i, (ct[i >> 3] >> (i & 7u)) & 1u);

    rc = voleith_rs_opener_dem_shake_bit_build_states(
        fn, ds_iv, sizeof(ds_iv), indices, t, idx_bits, msg_bytes, id_len,
        states);
    check("B: states built", rc == 0);
    memcpy(witness + pre_bytes, states, state_bytes); /* 48 bits aligned */

    wire_vals = calloc((voleith_circuit_wire_count(c) + 7u) / 8u, 1);
    if (!wire_vals) {
        check("B: wire_vals alloc", 0);
        goto out;
    }

    ok = (voleith_circuit_eval(c, witness, instance, wire_vals) == 1);
    check("B: correct ct accepted (clear domain)", ok);

    /* Flip one ciphertext bit -> the XOR==ct assert must fail. */
    set_bit(instance, 0, !((instance[0]) & 1u));
    ok = (voleith_circuit_eval(c, witness, instance, wire_vals) == 0);
    check("B: wrong ct rejected (clear domain)", ok);

out:
    voleith_circuit_free(c);
    free(witness);
    free(instance);
    free(states);
    free(wire_vals);
}

int
main(void)
{
    printf("test_rs_opener_shake: base GF(2) SHAKE-XOF opener DEM\n");
    part_a();
    part_b();
    printf("  %d / %d passed\n", pass_count, test_count);
    return (pass_count == test_count) ? 0 : 1;
}
