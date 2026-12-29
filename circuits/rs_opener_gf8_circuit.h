/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * rs_opener_gf8_circuit.h - V5 designated-opener in-circuit relation.
 *
 * OP.CIRC.2: the syndrome half of the opener relation.  Given the committed
 * bit-packed support of the QC-MDPC error e and the public syndrome s, emit
 * the degree-d QuickSilver constraints that bind s = M * e^T to the committed
 * support and enforce UNIFORM weight-t well-formedness (distinct + ascending +
 * canonical + in-range), and pin the padding bits of the packing to zero.
 *
 * OP.CIRC.3: the KDF gadget (K = argus_kdf(support)) and the DEM clause
 * (tag_ct == K XOR id), on the degree-7 S-box form.
 */

#ifndef VOLEITH_RS_OPENER_GF8_CIRCUIT_H
#define VOLEITH_RS_OPENER_GF8_CIRCUIT_H

#include "gf8_circuit.h"

#include <stdint.h>

/*
 * voleith_rs_opener_syndrome_gf8 - emit s = M * e^T + well-formedness over a
 * committed bit-packed support.
 *
 *   support_wires  msg_bytes = ceil(t*idx_bits/8) GF(2^8) byte wires holding
 *                  the support bit-packed LSB-first at idx_bits per index
 *                  (ichor_bitpack_le32 / contract A3).  Secret (witness); the
 *                  same bytes the KDF gadget will consume in OP.CIRC.3.
 *   s_bit_wires    p syndrome bit wires (public / instance), s_j at [j].
 *   t, idx_bits, p, n0, M   the Argus (M, s) parameters; M is the (n0-1)
 *                  circulant first-row blocks of ceil(p/8) bytes, baked into
 *                  the syndrome constraints.  M is NULL only if n0 == 1.
 *
 * Extracts the t*idx_bits MSB-first index bit wires from the packed support via
 * free linear maps (each selects one packed bit into byte bit 0), then emits
 * voleith_gf8_assert_syndrome plus the strict-ascending less-than chain
 * (distinct + ascending + canonical) and the range check idx[t-1] < n against a
 * baked constant n = n0*p.  When t*idx_bits is not a multiple of 8, also
 * asserts that the bits of the last support byte above the t*idx_bits support
 * bits are zero: the KDF of OP.CIRC.3 absorbs the packed bytes whole, so the
 * packing has to be the one the opener recomputes from the decoded support.
 * Zero VOLE slots; raises the circuit's QS opening degree to idx_bits + 1 (the
 * less-than gadget).
 *
 * Returns 0 on success, -1 on a NULL required argument, a zero dimension,
 * an index width above VOLEITH_QS_D_MAX - 1, a product n0 * p that does not
 * fit in 32 bits or in idx_bits bits (n0 * p >= 2^idx_bits: the baked n
 * would be truncated), or allocation failure.
 */
int voleith_rs_opener_syndrome_gf8(voleith_gf8_circuit_t *c,
                                   const voleith_gf8_wire_id *support_wires,
                                   const voleith_gf8_wire_id *s_bit_wires,
                                   uint32_t t, uint32_t idx_bits, uint32_t p,
                                   uint32_t n0, const uint8_t *M);

/*
 * The KDF + XOR-OTP DEM clause (OP.CIRC.3).  Both forms below use the FAEST v3
 * degree-7 S-box relations (voleith_aes128_d7_gf8_circuit, grostl256_d7_gf8), so an
 * opener circuit proves on a v3 parameter set only; voleith_rs_build_circuit
 * refuses an opener config on a v2 set.  There is no other form.
 */

/*
 * voleith_rs_opener_dem_aesdm_d7_gf8 - the lambda=128 KDF + XOR-OTP DEM clause
 * (OP.CIRC.3a).  Emits K = AES-DM(ds_iv, support) over the committed packed
 * support, then asserts tag_ct == K XOR id byte-for-byte.
 *
 * The KDF is standard message-keyed Davies-Meyer, byte-exact to ichor_aesdm_*
 * (init_iv / absorb / finalize_fixed): h = ds_iv; per 16-byte support block M,
 * h = AES_M(h) XOR h; the final partial block is zero-padded and run through one
 * more iteration (an exact block multiple adds none); K = the final h.  NOT the
 * chaining-value-keyed MMO of the AES node hashes' leaf/inode compressions.
 *
 *   support_wires  msg_bytes packed support byte wires (the OP.CIRC.2 witness).
 *   ds_iv          the 16-byte (lambda, prim, n0) domain-separation IV
 *                  (params->ds_iv).
 *   id_wires       key_bytes id wires (the leaf-preimage handle, OP.CIRC.1).
 *   tag_ct_wires   key_bytes tag_ct instance wires.
 *   key_bytes      = lambda/8; MUST be 16 (this is the AES-DM / lambda=128
 *                   primitive; Grostl-256 / lambda=256 is OP.CIRC.3b).
 *
 * Adds one degree-7 AES-128 gadget per absorbed block
 * (VOLEITH_AES128_D7_GF8_WITNESS_BYTES - 16 = 120 inv_in witnesses each); the DEM XOR +
 * equality is free.  Returns 0 on success, -1 on a NULL argument, msg_bytes
 * == 0 (the key would be the public ds_iv), key_bytes != 16, or allocation
 * failure.  The builder takes no t or idx_bits: that msg_bytes is the length
 * of the packed support is the caller's to pass.
 */
int voleith_rs_opener_dem_aesdm_d7_gf8(voleith_gf8_circuit_t *c,
                                       const voleith_gf8_wire_id *support_wires,
                                       size_t msg_bytes,
                                       const uint8_t ds_iv[16],
                                       const voleith_gf8_wire_id *id_wires,
                                       const voleith_gf8_wire_id *tag_ct_wires,
                                       size_t key_bytes);

/*
 * inv_in witness byte count the AES-DM KDF emits for an msg_bytes-long packed
 * support: (msg_bytes/16 + (msg_bytes % 16 != 0)) * 120.  Zero for msg_bytes 0.
 */
size_t voleith_rs_opener_kdf_aesdm_d7_invin_bytes(size_t msg_bytes);

/*
 * voleith_rs_opener_kdf_aesdm_d7_build_witness - fill the AES-DM KDF inv_in
 * witness (voleith_rs_opener_kdf_aesdm_d7_invin_bytes(msg_bytes) bytes) for the
 * given ds_iv and packed support msg, in the order the gadget emits.  Software
 * mirror of the in-circuit chain (each block's inv_in via
 * voleith_aes128_d7_gf8_build_witness, chained by the Davies-Meyer feed-forward).
 * Returns 0, or -1 for a NULL argument or an empty support (msg_bytes 0), as
 * the circuit twin; nothing is written then.  It returned nothing before
 * 2.0.0.
 */
int voleith_rs_opener_kdf_aesdm_d7_build_witness(const uint8_t ds_iv[16],
                                                 const uint8_t *msg,
                                                 size_t msg_bytes,
                                                 uint8_t *out_invin);

/*
 * voleith_rs_opener_dem_grostl256_d7_gf8 - the lambda=256 KDF + XOR-OTP DEM
 * clause (OP.CIRC.3b).  Emits K = Grostl-256(ds_iv, support) then asserts
 * tag_ct == K XOR id byte-for-byte.
 *
 * The KDF is byte-exact to ichor_grostl256_init_iv / absorb / finalize_fixed:
 * the 64-byte IV is ds_iv zero-padded to 64; the support is the message,
 * compressed 64 bytes per block; the final partial block is zero-filled to 64
 * and compressed (an exact block multiple adds none; an empty message
 * compresses a single zero block); K = Omega(final state), truncated to 32.
 *
 *   support_wires  msg_bytes packed support byte wires (the OP.CIRC.2 witness).
 *   ds_iv          the 16-byte domain-separation IV (params->ds_iv).
 *   id_wires       key_bytes id wires.
 *   tag_ct_wires   key_bytes tag_ct instance wires.
 *   key_bytes      = lambda/8; MUST be 32 (Grostl-256 / lambda=256).
 *
 * Returns 0 on success, -1 on a NULL argument, msg_bytes == 0, key_bytes !=
 * 32, or allocation failure.
 */
int voleith_rs_opener_dem_grostl256_d7_gf8(
    voleith_gf8_circuit_t *c, const voleith_gf8_wire_id *support_wires,
    size_t msg_bytes, const uint8_t ds_iv[16],
    const voleith_gf8_wire_id *id_wires,
    const voleith_gf8_wire_id *tag_ct_wires, size_t key_bytes);

/*
 * inv_in witness byte count the Grostl-256 KDF emits for an msg_bytes-long
 * packed support, and the software mirror of the chain's inv_in (in the order
 * the gadget emits).  Same block accounting as ichor_grostl_finalize_fixed.
 *
 * The builder allocates a padded copy of msg.  It returns 0 on success and -1
 * on a NULL argument, msg_bytes == 0 or a failed allocation; on -1 out_invin is not written
 * and the caller must not prove from it.
 */
size_t voleith_rs_opener_kdf_grostl256_d7_invin_bytes(size_t msg_bytes);
int voleith_rs_opener_kdf_grostl256_d7_build_witness(const uint8_t ds_iv[16],
                                                     const uint8_t *msg,
                                                     size_t msg_bytes,
                                                     uint8_t *out_invin);

#endif /* VOLEITH_RS_OPENER_GF8_CIRCUIT_H */
