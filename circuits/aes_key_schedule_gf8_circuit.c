/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * aes_key_schedule_gf8_circuit.c - AES S-box and AES-128/256 key
 * schedule as GF(2⁸) element circuits
 *
 * Each wire represents one byte (GF(2⁸) element).  The S-box inversion uses
 * Proposition 6.4 from the FAEST spec (Section 6.2): two assert_product
 * degree-3 checks prove y = x⁻¹ without any add_mul gate, costing just one
 * witness slot for inv_in.  The affine transform, RotWord and the word XORs
 * of the key schedule are GF(2)-linear and cost zero VOLE slots.
 */

#include "aes_key_schedule_gf8_circuit.h"
#include "aes_sbox_gf8_internal.h"
#include "../core/field.h"
#include "../core/stack_scrub.h"
#include "../core/util.h"
#include <string.h>
#include <stdint.h>

/* ================================================================
 * Constants
 * ================================================================ */

/*
 * AES affine transform matrix (row-major 8×8 GF(2)).
 * Row i: output bit i = XOR of input bits j where bit j of matrix[i] is set.
 * From FIPS 197 Section 4.2.1:
 *   out_i = a_i ⊕ a_{i+4 mod 8} ⊕ a_{i+5 mod 8} ⊕ a_{i+6 mod 8} ⊕ a_{i+7 mod 8}
 */
const uint8_t VOLEITH_AES_GF8_AFFINE_MATRIX[8] = {
    0xF1, /* row 0: bits {0,4,5,6,7} */
    0xE3, /* row 1: bits {0,1,5,6,7} */
    0xC7, /* row 2: bits {0,1,2,6,7} */
    0x8F, /* row 3: bits {0,1,2,3,7} */
    0x1F, /* row 4: bits {0,1,2,3,4} */
    0x3E, /* row 5: bits {1,2,3,4,5} */
    0x7C, /* row 6: bits {2,3,4,5,6} */
    0xF8, /* row 7: bits {3,4,5,6,7} */
};

/*
 * AES-128 round constants for key schedule (FIPS 197 Table 5).
 */
static const uint8_t RCON128[10] = {0x01, 0x02, 0x04, 0x08, 0x10,
                                    0x20, 0x40, 0x80, 0x1b, 0x36};

/*
 * AES-256 round constants for key schedule.
 */
static const uint8_t RCON256[7] = {0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40};

/* ================================================================
 * AES S-box at element level
 * ================================================================ */

voleith_gf8_wire_id
voleith_aes_gf8_sbox(voleith_gf8_circuit_t *c, voleith_gf8_wire_id in)
{
    /* Prover supplies the inverse of `in` (or 0 if in = 0) as a new witness.
     * This consumes exactly 1 VOLE slot. */
    voleith_gf8_wire_id inv_in = voleith_gf8_add_witness(c);

    /* Frobenius squarings: x² is GF(2)-linear, costs zero VOLE slots. */
    voleith_gf8_wire_id in_sq = voleith_gf8_add_square(c, in);
    voleith_gf8_wire_id inv_in_sq = voleith_gf8_add_square(c, inv_in);

    /* Inversion constraints (Proposition 6.4, FAEST spec Section 6.2).
     * These check existing wires - zero new VOLE slots. */
    voleith_gf8_assert_product(c, in_sq, inv_in,
                               in); /* in² · inv_in = in     */
    voleith_gf8_assert_product(c, in, inv_in_sq,
                               inv_in); /* in · inv_in² = inv_in */

    /* AES affine transform: 8×8 GF(2) linear map - free. */
    voleith_gf8_wire_id after_affine =
        voleith_gf8_add_linear_map(c, inv_in, VOLEITH_AES_GF8_AFFINE_MATRIX);
    /* XOR constant 0x63 - free. */
    return voleith_gf8_add_xor_const(c, after_affine, 0x63);
}

/* ================================================================
 * Key-schedule building blocks at element level
 * ================================================================ */

/*
 * sub_word_gf8 - apply S-box to each of 4 bytes in a word.
 * in[4], out[4]: one wire per byte.
 */
static void
sub_word_gf8(voleith_gf8_circuit_t *c, const voleith_gf8_wire_id in[4],
             voleith_gf8_wire_id out[4])
{
    for (int b = 0; b < 4; b++)
        out[b] = voleith_aes_gf8_sbox(c, in[b]);
}

/*
 * rot_word_gf8 - rotate a 4-byte word left by 1 byte - free (wire permutation).
 * (b0,b1,b2,b3) → (b1,b2,b3,b0)
 */
static void
rot_word_gf8(const voleith_gf8_wire_id in[4], voleith_gf8_wire_id out[4])
{
    out[0] = in[1];
    out[1] = in[2];
    out[2] = in[3];
    out[3] = in[0];
}

/* ================================================================
 * Public API: AES-128 key schedule (gate-level)
 * ================================================================ */

void
voleith_aes128_gf8_expand_key(voleith_gf8_circuit_t *c,
                              const voleith_gf8_wire_id key[16],
                              voleith_gf8_wire_id rk[11][16])
{
    /* Round 0: original key. */
    for (int k = 0; k < 16; k++)
        rk[0][k] = key[k];

    /* Working words (4 words × 4 bytes each). */
    voleith_gf8_wire_id w[4][4];
    for (int word = 0; word < 4; word++)
        for (int b = 0; b < 4; b++)
            w[word][b] = key[4 * word + b];

    for (int round = 1; round <= 10; round++) {
        /* temp = RotWord(w[3]) */
        voleith_gf8_wire_id rot[4];
        rot_word_gf8(w[3], rot);

        /* temp = SubWord(temp) - adds 4 witness slots + 8 assert_products */
        voleith_gf8_wire_id sw[4];
        sub_word_gf8(c, rot, sw);

        /* XOR round constant into byte 0 of sw - free */
        sw[0] = voleith_gf8_add_xor_const(c, sw[0], RCON128[round - 1]);

        /* Expand words: w[i] = w[i] XOR w[i-1] (or sw for i=0) */
        voleith_gf8_wire_id new_w[4][4];
        for (int b = 0; b < 4; b++)
            new_w[0][b] = voleith_gf8_add_xor(c, w[0][b], sw[b]);
        for (int word = 1; word < 4; word++)
            for (int b = 0; b < 4; b++)
                new_w[word][b] =
                    voleith_gf8_add_xor(c, w[word][b], new_w[word - 1][b]);

        /* Pack round key and advance words. */
        for (int word = 0; word < 4; word++) {
            for (int b = 0; b < 4; b++) {
                rk[round][4 * word + b] = new_w[word][b];
                w[word][b] = new_w[word][b];
            }
        }
    }
}

/* ================================================================
 * Public API: AES-256 key schedule (gate-level)
 * ================================================================ */

void
voleith_aes256_gf8_expand_key(voleith_gf8_circuit_t *c,
                              const voleith_gf8_wire_id key[32],
                              voleith_gf8_wire_id rk[15][16])
{
    /* Store all 60 key-schedule words. */
    voleith_gf8_wire_id w[60][4];

    /* w[0..7] from the key. */
    for (int word = 0; word < 8; word++)
        for (int b = 0; b < 4; b++)
            w[word][b] = key[4 * word + b];

    /* Generate w[8..59]. */
    for (int i = 8; i < 60; i++) {
        voleith_gf8_wire_id temp[4];
        for (int b = 0; b < 4; b++)
            temp[b] = w[i - 1][b];

        if (i % 8 == 0) {
            /* RotWord + SubWord + Rcon XOR */
            voleith_gf8_wire_id rot[4];
            rot_word_gf8(temp, rot);
            voleith_gf8_wire_id sw[4];
            sub_word_gf8(c, rot, sw);
            sw[0] = voleith_gf8_add_xor_const(c, sw[0], RCON256[i / 8 - 1]);
            for (int b = 0; b < 4; b++)
                temp[b] = sw[b];
        } else if (i % 8 == 4) {
            /* SubWord only */
            voleith_gf8_wire_id sw[4];
            sub_word_gf8(c, temp, sw);
            for (int b = 0; b < 4; b++)
                temp[b] = sw[b];
        }

        for (int b = 0; b < 4; b++)
            w[i][b] = voleith_gf8_add_xor(c, w[i - 8][b], temp[b]);
    }

    /* Extract 15 round keys from the 60 words. */
    for (int n = 0; n < 15; n++)
        for (int word = 0; word < 4; word++)
            for (int b = 0; b < 4; b++)
                rk[n][4 * word + b] = w[4 * n + word][b];
}

/* ================================================================
 * Witness builders - byte-level key schedule to produce inv_in values
 * ================================================================ */

/*
 * Compute GF(2⁸) inverse for the witness builder.  Delegates to the
 * constant-time Fermat-based primitive in core/field.h: a^254 via a
 * fixed addition chain of 7 squarings + 6 multiplications.  Returns
 * 0 for x = 0, matching the Prop. 6.4 fix-up convention.
 *
 * Previously this was a 255-iteration brute-force scan; the Fermat
 * form is ~20x faster and identical-output, freeing the witness
 * builder for dudect timing validation (see step 9 in
 * docs/GROSTL_PRIMITIVE_DESIGN.md).
 */
static inline uint8_t
gf8_inv_byte(uint8_t x)
{
    return voleith_gf8_inv(x);
}

/* The S-box byte is aes_sbox_byte (aes_sbox_gf8_internal.h): affine(inv(x))
 * XOR 0x63, computed, shared with the data-path and Groestl builders. */

VOLEITH_SECRET_BODY static void
voleith_aes128_gf8_expand_key_witness_body(
    const uint8_t key[16], uint8_t inv_out[VOLEITH_AES128_GF8_KS_INVIN_BYTES],
    uint8_t rk_out[11][16])
{
    voleith_builder_enter();
    uint8_t *inv_slot = inv_out;

    /* Byte-level key schedule: track w[0..3] as 4×4 bytes. */
    uint8_t w[4][4];
    for (int word = 0; word < 4; word++)
        memcpy(w[word], key + 4 * word, 4);

    memcpy(rk_out[0], key, 16);

    uint8_t rot[4], sw[4], new_w[4][4];

    for (int round = 1; round <= 10; round++) {
        /* RotWord(w[3]) */
        rot[0] = w[3][1];
        rot[1] = w[3][2];
        rot[2] = w[3][3];
        rot[3] = w[3][0];

        /* SubWord: record inv_in in circuit evaluation order (b=0,1,2,3). */
        for (int b = 0; b < 4; b++) {
            *inv_slot++ = gf8_inv_byte(rot[b]);
            sw[b] = aes_sbox_byte(rot[b]);
        }

        /* XOR Rcon into byte 0. */
        sw[0] ^= RCON128[round - 1];

        /* Expand words. */
        for (int b = 0; b < 4; b++)
            new_w[0][b] = w[0][b] ^ sw[b];
        for (int word = 1; word < 4; word++)
            for (int b = 0; b < 4; b++)
                new_w[word][b] = w[word][b] ^ new_w[word - 1][b];

        for (int word = 0; word < 4; word++) {
            memcpy(w[word], new_w[word], 4);
            memcpy(rk_out[round] + 4 * word, new_w[word], 4);
        }
    }

    /* CIR-11: clear the expanded-words scratch.  The caller is
     * responsible for clearing rk_out at the appropriate point. */
    voleith_secure_zero(w, sizeof(w));
    voleith_secure_zero(rot, sizeof(rot));
    voleith_secure_zero(sw, sizeof(sw));
    voleith_secure_zero(new_w, sizeof(new_w));
}

/* Public entry of the body above; the stack it used is wiped on the way
 * out (core/stack_scrub.h). */
void
voleith_aes128_gf8_expand_key_witness(
    const uint8_t key[16], uint8_t inv_out[VOLEITH_AES128_GF8_KS_INVIN_BYTES],
    uint8_t rk_out[11][16])
{
    voleith_aes128_gf8_expand_key_witness_body(key, inv_out, rk_out);
    voleith_builder_leave();
}

VOLEITH_SECRET_BODY static void
voleith_aes256_gf8_expand_key_witness_body(
    const uint8_t key[32], uint8_t inv_out[VOLEITH_AES256_GF8_KS_INVIN_BYTES],
    uint8_t rk_out[15][16])
{
    voleith_builder_enter();
    uint8_t *inv_slot = inv_out;

    /* All 60 key-schedule words. */
    uint8_t w[60][4];
    for (int word = 0; word < 8; word++)
        memcpy(w[word], key + 4 * word, 4);

    uint8_t temp[4], rot[4], sw[4];

    for (int i = 8; i < 60; i++) {
        memcpy(temp, w[i - 1], 4);

        if (i % 8 == 0) {
            rot[0] = temp[1];
            rot[1] = temp[2];
            rot[2] = temp[3];
            rot[3] = temp[0];
            for (int b = 0; b < 4; b++) {
                *inv_slot++ = gf8_inv_byte(rot[b]);
                sw[b] = aes_sbox_byte(rot[b]);
            }
            sw[0] ^= RCON256[i / 8 - 1];
            memcpy(temp, sw, 4);
        } else if (i % 8 == 4) {
            for (int b = 0; b < 4; b++) {
                *inv_slot++ = gf8_inv_byte(temp[b]);
                sw[b] = aes_sbox_byte(temp[b]);
            }
            memcpy(temp, sw, 4);
        }

        for (int b = 0; b < 4; b++)
            w[i][b] = w[i - 8][b] ^ temp[b];
    }

    /* Build round key table from w. */
    for (int n = 0; n < 15; n++)
        for (int word = 0; word < 4; word++)
            memcpy(rk_out[n] + 4 * word, w[4 * n + word], 4);

    /* CIR-11: clear the expanded-words scratch.  The caller is
     * responsible for clearing rk_out at the appropriate point. */
    voleith_secure_zero(w, sizeof(w));
    voleith_secure_zero(temp, sizeof(temp));
    voleith_secure_zero(rot, sizeof(rot));
    voleith_secure_zero(sw, sizeof(sw));
}

/* Public entry of the body above; the stack it used is wiped on the way
 * out (core/stack_scrub.h). */
void
voleith_aes256_gf8_expand_key_witness(
    const uint8_t key[32], uint8_t inv_out[VOLEITH_AES256_GF8_KS_INVIN_BYTES],
    uint8_t rk_out[15][16])
{
    voleith_aes256_gf8_expand_key_witness_body(key, inv_out, rk_out);
    voleith_builder_leave();
}
