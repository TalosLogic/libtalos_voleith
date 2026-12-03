/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * rs_opener_dem_shake_bit.c - base-GF(2) SHAKE-XOF opener DEM leaf (in circuit).
 * See rs_opener_dem_shake_bit.h for the contract.
 */

#include "rs_opener_dem_shake_bit.h"

#include "keccak_circuit.h" /* KECCAK_PERM_WITNESS_BYTES */

#include <ichor/util.h> /* ichor_bitpack_le32 */

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/*
 * Build the sponge message wire array for ds_iv || pack(e).  The ds_iv bytes
 * and the pad past the support bits become const wires; each support bit maps
 * to its shared idx wire.  Returns the wire array (caller frees) and sets
 * *msg_bits_out, or NULL on allocation failure.  Bit order matches the sponge
 * convention (msg[8*B+k] = bit k, LSB-first, of message byte B) and the oracle's
 * ichor_bitpack_le32 (stream bit k*idx_bits+j = bit j, LSB-first, of index k).
 */
static wire_id *
dem_shake_msg_wires(voleith_circuit_t *c, const uint8_t *ds_iv,
                    size_t ds_iv_len, const wire_id *idx_bit_wires, uint32_t t,
                    uint32_t idx_bits, size_t msg_bytes, size_t *msg_bits_out)
{
    size_t msg_bits = (ds_iv_len + msg_bytes) * 8u;
    size_t iv_bits = ds_iv_len * 8u;
    size_t support_bits = (size_t)t * idx_bits;
    wire_id *msg = calloc(msg_bits, sizeof(wire_id));
    size_t sp;

    if (msg == NULL)
        return NULL;

    for (size_t b = 0; b < iv_bits; b++)
        msg[b] = voleith_circuit_add_const(c, (ds_iv[b >> 3] >> (b & 7u)) & 1u);

    for (sp = 0; sp < msg_bytes * 8u; sp++) {
        if (sp < support_bits) {
            uint32_t k = (uint32_t)(sp / idx_bits);
            uint32_t j = (uint32_t)(sp % idx_bits);
            /* idx wires are MSB-first; LSB index j sits at MSB pos idx_bits-1-j. */
            msg[iv_bits + sp] =
                idx_bit_wires[(size_t)k * idx_bits + (idx_bits - 1u - j)];
        } else {
            msg[iv_bits + sp] = voleith_circuit_add_const(c, 0u);
        }
    }

    *msg_bits_out = msg_bits;
    return msg;
}

void
voleith_rs_opener_dem_shake_bit(voleith_circuit_t *c, voleith_keccak_fn_t fn,
                                const uint8_t *ds_iv, size_t ds_iv_len,
                                const wire_id *idx_bit_wires, uint32_t t,
                                uint32_t idx_bits, size_t msg_bytes,
                                const wire_id *id_wires,
                                const wire_id *ct_wires, size_t id_len)
{
    wire_id *msg;
    wire_id *out;
    size_t msg_bits, out_bits, i;

    if (c == NULL || ds_iv == NULL || idx_bit_wires == NULL ||
        id_wires == NULL || ct_wires == NULL || t == 0u || idx_bits == 0u ||
        id_len == 0u)
        return; /* no-op on a bad argument, matching the sponge convention */

    out_bits = id_len * 8u;
    out = calloc(out_bits, sizeof(wire_id));
    if (out == NULL)
        return;

    msg = dem_shake_msg_wires(c, ds_iv, ds_iv_len, idx_bit_wires, t, idx_bits,
                              msg_bytes, &msg_bits);
    if (msg == NULL) {
        free(out);
        return;
    }

    voleith_keccak_sponge_circuit(c, fn, msg, msg_bits, out, out_bits);

    /* ct == id XOR keystream, bit by bit (LSB-first within each byte). */
    for (i = 0; i < out_bits; i++) {
        wire_id x = voleith_circuit_add_xor(c, out[i], id_wires[i]);
        voleith_circuit_assert_equal(c, x, ct_wires[i]);
    }

    free(msg);
    free(out);
}

size_t
voleith_rs_opener_dem_shake_bit_state_bytes(voleith_keccak_fn_t fn,
                                            size_t ds_iv_len, size_t msg_bytes,
                                            size_t id_len)
{
    size_t msg_bits = (ds_iv_len + msg_bytes) * 8u;
    size_t perms = voleith_keccak_sponge_perms(fn, msg_bits, id_len * 8u);

    return perms * (size_t)KECCAK_PERM_WITNESS_BYTES;
}

int
voleith_rs_opener_dem_shake_bit_build_states(
    voleith_keccak_fn_t fn, const uint8_t *ds_iv, size_t ds_iv_len,
    const uint32_t *indices, uint32_t t, uint32_t idx_bits, size_t msg_bytes,
    size_t id_len, uint8_t *states_out)
{
    size_t msg_len = ds_iv_len + msg_bytes;
    size_t msg_bits = msg_len * 8u;
    size_t out_bits = id_len * 8u;
    size_t full;
    uint8_t *preimage;
    uint8_t *tmp;

    if (ds_iv == NULL || indices == NULL || states_out == NULL)
        return -1;
    if (voleith_keccak_sponge_perms(fn, msg_bits, out_bits) == 0u)
        return -1;

    preimage = calloc(msg_len, 1);
    if (preimage == NULL)
        return -1;
    memcpy(preimage, ds_iv, ds_iv_len);
    if (ichor_bitpack_le32(preimage + ds_iv_len, msg_bytes, indices, t,
                           idx_bits) != 0) {
        free(preimage);
        return -1;
    }

    full = voleith_keccak_sponge_witness_bytes(fn, msg_bits, out_bits);
    tmp = malloc(full);
    if (tmp == NULL) {
        free(preimage);
        return -1;
    }
    voleith_keccak_sponge_build_witness(fn, preimage, msg_bits, out_bits, tmp);
    /* Drop the external message prefix; keep only the committed states. */
    memcpy(states_out, tmp + msg_len, full - msg_len);

    free(tmp);
    free(preimage);
    return 0;
}
