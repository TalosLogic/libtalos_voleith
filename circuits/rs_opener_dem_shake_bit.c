/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * rs_opener_dem_shake_bit.c - base-GF(2) SHAKE-XOF opener DEM leaf (in circuit).
 * See rs_opener_dem_shake_bit.h for the contract.
 */

#include "rs_opener_dem_shake_bit.h"

#include "keccak_circuit.h" /* VOLEITH_KECCAK_PERM_WITNESS_BYTES */
#include "circuit_fail.h"
#include "../core/util.h"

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
/*
 * Lengths whose bit counts (ds_iv_len + msg_bytes) * 8 and id_len * 8 do not
 * wrap.  With msg_bytes = 2^61 the message bit count wrapped to that of the
 * prefix alone: the circuit was built over a message without the support and
 * the loop over msg_bytes * 8 wrote past the wire array.
 */
static int
dem_shake_lengths_ok(size_t ds_iv_len, size_t msg_bytes, size_t id_len)
{
    return ds_iv_len <= SIZE_MAX / 8u &&
           msg_bytes <= SIZE_MAX / 8u - ds_iv_len && id_len <= SIZE_MAX / 8u;
}

static voleith_wire_id *
dem_shake_msg_wires(voleith_circuit_t *c, const uint8_t *ds_iv,
                    size_t ds_iv_len, const voleith_wire_id *idx_bit_wires,
                    uint32_t t, uint32_t idx_bits, size_t msg_bytes,
                    size_t *msg_bits_out)
{
    size_t msg_bits = (ds_iv_len + msg_bytes) * 8u;
    size_t iv_bits = ds_iv_len * 8u;
    size_t support_bits = (size_t)t * idx_bits;
    voleith_wire_id *msg = calloc(msg_bits, sizeof(voleith_wire_id));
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
                                const voleith_wire_id *idx_bit_wires,
                                uint32_t t, uint32_t idx_bits, size_t msg_bytes,
                                const voleith_wire_id *id_wires,
                                const voleith_wire_id *ct_wires, size_t id_len)
{
    voleith_wire_id *msg;
    voleith_wire_id *out;
    size_t msg_bits, out_bits, i;

    if (c == NULL)
        return;

    /*
     * From here on a return that leaves the relation out clears the circuit's
     * ok flag, matching the sponge: a caller that goes on would otherwise hold
     * a circuit that passes as ok without the ciphertext relation.
     */
    if (ds_iv == NULL || idx_bit_wires == NULL || id_wires == NULL ||
        ct_wires == NULL || t == 0u || idx_bits == 0u || id_len == 0u ||
        !dem_shake_lengths_ok(ds_iv_len, msg_bytes, id_len)) {
        voleith_circuit_fail(c);
        return;
    }
    /* A message shorter than the packed support would leave the last support
     * bits out of the hash. */
    if (msg_bytes < ((size_t)t * idx_bits + 7u) / 8u) {
        voleith_circuit_fail(c);
        return;
    }

    out_bits = id_len * 8u;
    out = calloc(out_bits, sizeof(voleith_wire_id));
    if (out == NULL) {
        voleith_circuit_fail(c);
        return;
    }

    msg = dem_shake_msg_wires(c, ds_iv, ds_iv_len, idx_bit_wires, t, idx_bits,
                              msg_bytes, &msg_bits);
    if (msg == NULL) {
        free(out);
        voleith_circuit_fail(c);
        return;
    }

    voleith_keccak_sponge_circuit(c, fn, msg, msg_bits, out, out_bits);

    /* ct == id XOR keystream, bit by bit (LSB-first within each byte). */
    for (i = 0; i < out_bits; i++) {
        voleith_wire_id x = voleith_circuit_add_xor(c, out[i], id_wires[i]);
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
    size_t msg_bits, perms;

    if (!dem_shake_lengths_ok(ds_iv_len, msg_bytes, id_len))
        return 0; /* the builders refuse these lengths */
    msg_bits = (ds_iv_len + msg_bytes) * 8u;
    perms = voleith_keccak_sponge_perms(fn, msg_bits, id_len * 8u);
    return perms * (size_t)VOLEITH_KECCAK_PERM_WITNESS_BYTES;
}

int
voleith_rs_opener_dem_shake_bit_build_states(
    voleith_keccak_fn_t fn, const uint8_t *ds_iv, size_t ds_iv_len,
    const uint32_t *indices, uint32_t t, uint32_t idx_bits, size_t msg_bytes,
    size_t id_len, uint8_t *states_out)
{
    size_t msg_len, msg_bits, out_bits;
    size_t full;
    uint8_t *preimage;
    uint8_t *tmp;
    int rc;

    if (ds_iv == NULL || indices == NULL || states_out == NULL ||
        !dem_shake_lengths_ok(ds_iv_len, msg_bytes, id_len))
        return -1;
    msg_len = ds_iv_len + msg_bytes;
    msg_bits = msg_len * 8u;
    out_bits = id_len * 8u;
    if (t == 0u || idx_bits == 0u || id_len == 0u ||
        msg_bytes < ((size_t)t * idx_bits + 7u) / 8u)
        return -1;
    if (voleith_keccak_sponge_perms(fn, msg_bits, out_bits) == 0u)
        return -1;

    preimage = calloc(msg_len, 1);
    if (preimage == NULL)
        return -1;
    memcpy(preimage, ds_iv, ds_iv_len);
    /* preimage holds the packed support (the secret error positions) and
     * tmp every sponge state of it: both are wiped on every way out. */
    if (ichor_bitpack_le32(preimage + ds_iv_len, msg_bytes, indices, t,
                           idx_bits) != 0) {
        voleith_secure_zero(preimage, msg_len);
        free(preimage);
        return -1;
    }

    full = voleith_keccak_sponge_witness_bytes(fn, msg_bits, out_bits);
    tmp = malloc(full);
    if (tmp == NULL) {
        voleith_secure_zero(preimage, msg_len);
        free(preimage);
        return -1;
    }
    rc = voleith_keccak_sponge_build_witness(fn, preimage, msg_bits, out_bits,
                                             tmp);
    /* Drop the external message prefix; keep only the committed states. */
    if (rc == 0)
        memcpy(states_out, tmp + msg_len, full - msg_len);

    voleith_secure_zero(tmp, full);
    voleith_secure_zero(preimage, msg_len);
    free(tmp);
    free(preimage);
    return rc;
}
