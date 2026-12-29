/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * rs_opener_shake.h - base-GF(2) SHAKE-XOF designated-opener DEM (out-of-circuit
 * oracle).
 *
 * The SHA-3 / FIPS-202 analogue of the gf8 Argus KDF+DEM (rs_opener_argus_gf8):
 * same QC-MDPC KEM contract and the same parameter sets (reused verbatim via
 * voleith_rs_opener_argus_params_t), but the AES-DM / Grostl-256 KDF and the
 * AES-CTR OTP are replaced by a single SHAKE XOF used as both KDF and stream
 * cipher.  The opaque identity is one-time-padded with
 *
 *     keystream = SHAKE_lambda( ds_iv || bitpack_le(support(e)) )   squeezed id_len
 *     ct        = id XOR keystream[0:id_len]
 *
 * SHAKE128 for lambda=128, SHAKE256 otherwise.  Because id_max (3*lambda/8) is
 * below one squeeze rate (168 / 136 bytes), a single squeeze covers the whole
 * identity, so the XOF deletes the AES-CTR keystream-extension stage the gf8 DEM
 * needs (id_max > key_bytes there).  bitpack_le is the SAME LSB-first packing of
 * the sparse support the KDF message uses on the gf8 side (ichor_bitpack_le32),
 * so those error-index bits are exactly the ones the syndrome constraint reads
 * in circuit - that sharing is the binding between the syndrome and the DEM.
 *
 * The QC-MDPC syndrome (decode-side recovery) is unchanged: this module reuses
 * voleith_rs_opener_argus_syndrome.  Only the KDF/DEM primitive differs.
 */

#ifndef VOLEITH_RS_OPENER_SHAKE_H
#define VOLEITH_RS_OPENER_SHAKE_H

#include "rs_opener_argus_gf8.h" /* params, syndrome, error codes */

#include <stddef.h>
#include <stdint.h>

/*
 * Fill ds_iv_out[0:VOLEITH_RS_OPENER_ARGUS_DS_IV_BYTES] with the SHAKE-DEM
 * domain-separation IV for params: the set's A7 IV with the prim_id byte (at
 * VOLEITH_RS_OPENER_ARGUS_DS_IV_PRIM_OFF) overridden to the SHAKE primitive id
 * (PRIM_SHAKE128 for lambda 128, else PRIM_SHAKE256).  This is the single
 * source of the IV for both the oracle below and the in-circuit DEM, so the
 * two cannot drift; the SHAKE prim_id keeps the tag domain-separated from the
 * AES-family default at the same (lambda, n0).  No-op (leaves ds_iv_out
 * unwritten) if params or ds_iv_out is NULL, or if params is not the pointer
 * voleith_rs_opener_argus_params() returns (see there).
 */
void
voleith_rs_opener_shake_ds_iv(const voleith_rs_opener_argus_params_t *params,
                              uint8_t *ds_iv_out);

/*
 * The SHAKE prim_id for params' lambda (PRIM_SHAKE128 / PRIM_SHAKE256), the
 * value this module puts into the IV (voleith_rs_opener_shake_ds_iv).  It is
 * not the first byte of a tag: that byte is the set's own hash id
 * (prim_default), and voleith_rs_opener_argus_tag_parse refuses any other.
 * Returns 0 if params is NULL or is not the pointer
 * voleith_rs_opener_argus_params() returns.
 */
uint8_t
voleith_rs_opener_shake_prim_id(const voleith_rs_opener_argus_params_t *params);

/*
 * Keystream = SHAKE_lambda(ds_iv || bitpack_le(indices, t, idx_bits)) squeezed
 * pad_len bytes.  pad_len must be in 1..id_max.  indices are the t ascending
 * support positions of the error vector; the keystream is that of the order
 * given (voleith_rs_opener_shake_verify accepts the ascending order only).
 * Returns VOLEITH_RS_OPENER_OK or an error code (EARGS also for a params that
 * is not the pointer voleith_rs_opener_argus_params() returns).
 */
int voleith_rs_opener_shake_keystream(
    const voleith_rs_opener_argus_params_t *params, uint8_t *pad_out,
    size_t pad_len, const uint32_t *indices);

/*
 * Verify one SHAKE opener tag: recompute s' = M*e^T and require s' == s, then
 * require id == tag_ct XOR keystream(e).  id_len in 1..id_max.  Returns
 * VOLEITH_RS_OPENER_OK on a full match, VOLEITH_RS_OPENER_ESYNDROME on a
 * syndrome mismatch, VOLEITH_RS_OPENER_EIDENTITY on an identity mismatch, or an
 * EARGS/ENOMEM error.  EARGS also when `indices` is not strictly ascending
 * (another order of the same support has the same syndrome and another
 * keystream, so it would pass with another id) and when params is not the
 * pointer voleith_rs_opener_argus_params() returns.
 *
 * Both stages always run, and the status is chosen at the end: a call that
 * returns OK, ESYNDROME or EIDENTITY executes the same instructions, so its
 * time does not say which of the three it was.  With both checks failing the
 * status is ESYNDROME.  EARGS returns at once, and that shows in the time.
 */
int
voleith_rs_opener_shake_verify(const voleith_rs_opener_argus_params_t *params,
                               const uint8_t *M, const uint8_t *s,
                               const uint8_t *tag_ct, const uint32_t *indices,
                               const uint8_t *id, size_t id_len);

#endif /* VOLEITH_RS_OPENER_SHAKE_H */
