/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * rs_opener_dem_shake_bit.h - base-GF(2) SHAKE-XOF designated-opener DEM leaf
 * (in circuit).
 *
 * In-circuit counterpart of the rs_opener_shake oracle: proves that the public
 * opener ciphertext ct is the one-time-pad encryption of the committed opaque
 * identity id under the keystream SHAKE_lambda(ds_iv || bitpack_le(support(e))),
 * where the support bits are SHARED with the syndrome constraint (that sharing
 * binds the DEM to the syndrome).  Built on the parameterized FIPS-202 sponge
 * (keccak_sponge_circuit.h): absorb ds_iv || pack(e), squeeze id_len bytes of
 * keystream, XOR the committed id wires, assert equal to the public ct wires.
 *
 * Wire kinds (caller-declared):
 *   idx_bit_wires  t*idx_bits committed support bits, MSB-first per index -
 *                  the SAME wires passed to voleith_assert_syndrome_bit.
 *   id_wires       id_len*8 committed (witness) identity bits, LSB-first/byte.
 *   ct_wires       id_len*8 public (instance) ciphertext bits, LSB-first/byte.
 *
 * The keystream/out wires alias the sponge's committed rate bits; the sponge's
 * internal permutation-state witness is produced by the _build_states helper.
 */

#ifndef VOLEITH_RS_OPENER_DEM_SHAKE_BIT_H
#define VOLEITH_RS_OPENER_DEM_SHAKE_BIT_H

#include "circuit.h"
#include "keccak_sponge_circuit.h"

#include <stddef.h>
#include <stdint.h>

/*
 * Emit the DEM leaf into the circuit.  fn selects SHAKE128 (lambda=128) or
 * SHAKE256 (lambda=256).  ds_iv is ds_iv_len public domain-separation bytes
 * (16 for the Argus sets).  msg_bytes = ceil(t*idx_bits/8) is the packed-support
 * byte count (the sponge message is ds_iv || that).  id_len bytes of identity /
 * ciphertext (id_len <= rate so a single squeeze covers it).  On a NULL or
 * zero argument, a msg_bytes below ceil(t*idx_bits/8) or an allocation failure
 * the relation is not added and voleith_circuit_ok() returns 0 from then on.
 * No-op when c is NULL.
 */
void voleith_rs_opener_dem_shake_bit(
    voleith_circuit_t *c, voleith_keccak_fn_t fn, const uint8_t *ds_iv,
    size_t ds_iv_len, const voleith_wire_id *idx_bit_wires, uint32_t t,
    uint32_t idx_bits, size_t msg_bytes, const voleith_wire_id *id_wires,
    const voleith_wire_id *ct_wires, size_t id_len);

/*
 * Byte length of the sponge committed-state witness this leaf contributes (the
 * sponge's permutation states; the external message prefix is NOT part of the
 * leaf witness, since the message wires are shared / const).  0 for an unknown
 * fn.
 */
size_t voleith_rs_opener_dem_shake_bit_state_bytes(voleith_keccak_fn_t fn,
                                                   size_t ds_iv_len,
                                                   size_t msg_bytes,
                                                   size_t id_len);

/*
 * Fill the committed-state witness (state_bytes long) for the clear support
 * `indices` (t ascending positions) and ds_iv.  Mirrors the in-circuit sponge
 * exactly.  Returns 0 on success; -1 on a NULL argument, t, idx_bits or
 * id_len equal to 0, an msg_bytes shorter than the packed support
 * (ceil(t * idx_bits / 8)), an unknown fn or an allocation failure, with
 * nothing written.  The circuit builder refuses the same arguments.
 */
int voleith_rs_opener_dem_shake_bit_build_states(
    voleith_keccak_fn_t fn, const uint8_t *ds_iv, size_t ds_iv_len,
    const uint32_t *indices, uint32_t t, uint32_t idx_bits, size_t msg_bytes,
    size_t id_len, uint8_t *states_out);

#endif /* VOLEITH_RS_OPENER_DEM_SHAKE_BIT_H */
