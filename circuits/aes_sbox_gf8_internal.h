/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * aes_sbox_gf8_internal.h - the AES S-box and the norm nibble of one byte,
 * computed.
 *
 * Internal to the witness builders of circuits/ (AES key schedule, AES norm
 * and degree-7 data paths, Groestl).  A witness builder runs the cipher on
 * secret data, so the S-box is computed here and never looked up:
 *
 *     S(x) = A * x^{-1} + 0x63
 *
 * with x^{-1} from voleith_gf8_inv (a fixed chain of 13 multiplications,
 * the same work for every input, 0 for x = 0) and the affine map A applied
 * as eight parities.  There is no branch on x and no table indexed by x.
 * Do not replace this by a 256-byte table: the index would be a secret
 * byte (the builders did that for the degree-7 form until 2.0.0).
 */

#ifndef VOLEITH_AES_SBOX_GF8_INTERNAL_H
#define VOLEITH_AES_SBOX_GF8_INTERNAL_H

#include "aes_key_schedule_gf8_circuit.h" /* VOLEITH_AES_GF8_AFFINE_MATRIX */
#include "../core/field.h"                /* voleith_gf8_inv */

#include <stdint.h>

/* AES S-box byte: affine(inv(x)) XOR 0x63. */
static inline uint8_t
aes_sbox_byte(uint8_t x)
{
    uint8_t t = voleith_gf8_inv(x);
    uint8_t result = 0;

    for (int i = 0; i < 8; i++) {
        uint8_t masked = (uint8_t)(VOLEITH_AES_GF8_AFFINE_MATRIX[i] & t);

        /* parity of the eight bits */
        masked ^= (uint8_t)(masked >> 4);
        masked ^= (uint8_t)(masked >> 2);
        masked ^= (uint8_t)(masked >> 1);
        result |= (uint8_t)((masked & 1u) << i);
    }
    return (uint8_t)(result ^ 0x63u);
}

/*
 * Norm nibble of one byte: the 4-bit code n of a^-17 in the GF(2^4) basis
 * B = {0x01, 0x50, 0xb0, 0x0c}, that is a^-17 = XOR of B[k] over the set
 * bits k of n (0 for a == 0).  The norm-form witnesses of AES and of
 * Groestl commit it for every S-box input, which is secret.
 *
 * a^-17 lies in GF(2^4) (its 15th power is a^-255 = 1), so it is in the
 * span of B and its code is read off by four coordinate bits, one per
 * basis element, each set in that element and in no other:
 *
 *     bit 0: B[0] = 0x01 only      bit 6: B[1] = 0x50 only
 *     bit 5: B[2] = 0xb0 only      bit 2: B[3] = 0x0c only
 *
 * (0x01 = bit 0; 0x50 = bits 4, 6; 0xb0 = bits 4, 5, 7; 0x0c = bits 2, 3.)
 * No branch on a and no table indexed by a.  Do not replace this by a
 * search over the 16 codes that stops at the match: the AES builder had one
 * until 2.0.0 and the Groestl builder kept its own copy a little longer.
 * tests/test_aes_witness_sbox.c puts all 256 byte values through this and
 * checks the nibbles against the circuit's norm constraint.
 */
static inline uint8_t
aes_norm_nibble_byte(uint8_t a)
{
    uint8_t c = voleith_gf8_inv(a); /* a^-1, 0 for 0 */
    uint8_t cc = c;

    for (int i = 0; i < 4; i++) /* c^17 = c * c^16 */
        cc = voleith_gf8_mul(cc, cc);
    cc = voleith_gf8_mul(cc, c); /* (a^-1)^17 = a^-17 */
    return (uint8_t)((cc & 1u) | (((cc >> 6) & 1u) << 1) |
                     (((cc >> 5) & 1u) << 2) | (((cc >> 2) & 1u) << 3));
}

#endif /* VOLEITH_AES_SBOX_GF8_INTERNAL_H */
