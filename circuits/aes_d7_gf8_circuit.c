/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * aes_d7_gf8_circuit.c - AES-128/256 GF(2^8) degree-7 S-box + meet-in-the-
 * middle circuits (ticket A2).  See aes_d7_gf8_circuit.h.
 *
 * This file currently provides the clear-domain reference and witness builder
 * (FAEST v3.0 spec Fig 7.13 / 7.17), tracing the committed post-ShiftRows
 * even-round states and producing a ciphertext byte-identical to the frozen
 * AES circuit.  The in-circuit builder and the degree-7 meet-in-the-middle
 * constraint family are added in a following step.
 */

#include "aes_d7_gf8_circuit.h"

#include "aes_gf8_circuit.h" /* frozen key schedule witness helpers */
#include "../core/field.h"
#include "../core/util.h"

#include <string.h>

/* xtime (multiply by 0x02) as an 8x8 GF(2) matrix, row-major. */
static const uint8_t D7_XTIME[8] = {0x80, 0x81, 0x02, 0x84,
                                    0x88, 0x10, 0x20, 0x40};

/* Standard AES S-box (public constant). */
static const uint8_t D7_SBOX[256] = {
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b,
    0xfe, 0xd7, 0xab, 0x76, 0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0,
    0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0, 0xb7, 0xfd, 0x93, 0x26,
    0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2,
    0xeb, 0x27, 0xb2, 0x75, 0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0,
    0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84, 0x53, 0xd1, 0x00, 0xed,
    0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f,
    0x50, 0x3c, 0x9f, 0xa8, 0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5,
    0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2, 0xcd, 0x0c, 0x13, 0xec,
    0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14,
    0xde, 0x5e, 0x0b, 0xdb, 0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c,
    0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79, 0xe7, 0xc8, 0x37, 0x6d,
    0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f,
    0x4b, 0xbd, 0x8b, 0x8a, 0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e,
    0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e, 0xe1, 0xf8, 0x98, 0x11,
    0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f,
    0xb0, 0x54, 0xbb, 0x16};

/* ShiftRows: new[k] = old[SRP[k]] (column-major state). */
static const unsigned int D7_SRP[16] = {0, 5,  10, 15, 4,  9, 14, 3,
                                        8, 13, 2,  7,  12, 1, 6,  11};

static void
d7_sub_bytes(uint8_t s[16])
{
    for (int i = 0; i < 16; i++)
        s[i] = D7_SBOX[s[i]];
}

static void
d7_shift_rows(uint8_t s[16])
{
    uint8_t t[16];
    for (int k = 0; k < 16; k++)
        t[k] = s[D7_SRP[k]];
    memcpy(s, t, 16);
}

static void
d7_mix_columns(uint8_t s[16])
{
    for (int col = 0; col < 4; col++) {
        uint8_t a0 = s[4 * col], a1 = s[4 * col + 1], a2 = s[4 * col + 2],
                a3 = s[4 * col + 3];
        s[4 * col] = (uint8_t)(voleith_gf8_mul(2, a0) ^ voleith_gf8_mul(3, a1) ^
                               a2 ^ a3);
        s[4 * col + 1] = (uint8_t)(a0 ^ voleith_gf8_mul(2, a1) ^
                                   voleith_gf8_mul(3, a2) ^ a3);
        s[4 * col + 2] = (uint8_t)(a0 ^ a1 ^ voleith_gf8_mul(2, a2) ^
                                   voleith_gf8_mul(3, a3));
        s[4 * col + 3] = (uint8_t)(voleith_gf8_mul(3, a0) ^ a1 ^ a2 ^
                                   voleith_gf8_mul(2, a3));
    }
}

static void
d7_add_round_key(uint8_t s[16], const uint8_t k[16])
{
    for (int i = 0; i < 16; i++)
        s[i] = (uint8_t)(s[i] ^ k[i]);
}

/* ================================================================
 * In-circuit builder (wire level)
 * ================================================================ */

/* MixColumns on 16 state wires (free: linear maps + XOR), matching the
 * byte-level d7_mix_columns and aes_gf8_circuit::mix_columns_gf8. */
static void
d7_mix_columns_wires(voleith_gf8_circuit_t *c, gf8_wire_id s[16])
{
    for (int col = 0; col < 4; col++) {
        gf8_wire_id a0 = s[4 * col], a1 = s[4 * col + 1], a2 = s[4 * col + 2],
                    a3 = s[4 * col + 3];
        gf8_wire_id x0 = voleith_gf8_add_linear_map(c, a0, D7_XTIME);
        gf8_wire_id x1 = voleith_gf8_add_linear_map(c, a1, D7_XTIME);
        gf8_wire_id x2 = voleith_gf8_add_linear_map(c, a2, D7_XTIME);
        gf8_wire_id x3 = voleith_gf8_add_linear_map(c, a3, D7_XTIME);
        gf8_wire_id t0 = voleith_gf8_add_xor(c, x0, a0); /* 3*a0 */
        gf8_wire_id t1 = voleith_gf8_add_xor(c, x1, a1);
        gf8_wire_id t2 = voleith_gf8_add_xor(c, x2, a2);
        gf8_wire_id t3 = voleith_gf8_add_xor(c, x3, a3);
        gf8_wire_id tmp;
        tmp = voleith_gf8_add_xor(c, x0, t1);
        tmp = voleith_gf8_add_xor(c, tmp, a2);
        s[4 * col + 0] = voleith_gf8_add_xor(c, tmp, a3);
        tmp = voleith_gf8_add_xor(c, a0, x1);
        tmp = voleith_gf8_add_xor(c, tmp, t2);
        s[4 * col + 1] = voleith_gf8_add_xor(c, tmp, a3);
        tmp = voleith_gf8_add_xor(c, a0, a1);
        tmp = voleith_gf8_add_xor(c, tmp, x2);
        s[4 * col + 2] = voleith_gf8_add_xor(c, tmp, t3);
        tmp = voleith_gf8_add_xor(c, t0, a1);
        tmp = voleith_gf8_add_xor(c, tmp, a2);
        s[4 * col + 3] = voleith_gf8_add_xor(c, tmp, x3);
    }
}

/*
 * Shared data path: R/2 meet-in-the-middle round pairs.  Commits the
 * post-ShiftRows state of every even round (including the final round R),
 * emits one round-pair assert each, and produces the ciphertext output from
 * the final committed state.  Witness order per pair: 16 committed s_tilde
 * bytes, matching d7_witness.
 */
static void
d7_encrypt(voleith_gf8_circuit_t *c, const gf8_wire_id (*rk)[16],
           unsigned int R, const gf8_wire_id plaintext[16],
           gf8_wire_id output[16])
{
    unsigned int half = R / 2u;
    gf8_wire_id state[16];
    for (int i = 0; i < 16; i++)
        state[i] = voleith_gf8_add_xor(c, plaintext[i], rk[0][i]);

    for (unsigned int r = 0; r < half; r++) {
        gf8_wire_id s_tilde[16];
        for (int i = 0; i < 16; i++)
            s_tilde[i] = voleith_gf8_add_witness(c);

        voleith_gf8_assert_aes_d7_roundpair(c, state, s_tilde, rk[2 * r + 1],
                                            16);

        if (r != half - 1u) {
            /* next S-box inputs = MixColumns(s_tilde) XOR rk[2r+2]. */
            gf8_wire_id mc[16];
            for (int i = 0; i < 16; i++)
                mc[i] = s_tilde[i];
            d7_mix_columns_wires(c, mc);
            for (int i = 0; i < 16; i++)
                state[i] = voleith_gf8_add_xor(c, mc[i], rk[2 * r + 2][i]);
        } else {
            /* ciphertext = s_tilde XOR rk[R] (final round, no MixColumns). */
            for (int i = 0; i < 16; i++)
                output[i] = voleith_gf8_add_xor(c, s_tilde[i], rk[R][i]);
        }
    }
}

void
aes128_d7_gf8_circuit(voleith_gf8_circuit_t *c, const gf8_wire_id key[16],
                      const gf8_wire_id plaintext[16], gf8_wire_id output[16])
{
    gf8_wire_id rk[11][16];
    aes128_gf8_expand_key(c, key, rk); /* frozen 8-bit key schedule */
    d7_encrypt(c, (const gf8_wire_id(*)[16])rk, 10u, plaintext, output);
}

void
aes256_d7_gf8_circuit(voleith_gf8_circuit_t *c, const gf8_wire_id key[32],
                      const gf8_wire_id plaintext[16], gf8_wire_id output[16])
{
    gf8_wire_id rk[15][16];
    aes256_gf8_expand_key(c, key, rk); /* frozen 8-bit key schedule */
    d7_encrypt(c, (const gf8_wire_id(*)[16])rk, 14u, plaintext, output);
}

void
aes128_d7_gf8_encrypt_rk(voleith_gf8_circuit_t *c, const gf8_wire_id rk[11][16],
                         const gf8_wire_id plaintext[16],
                         gf8_wire_id output[16])
{
    d7_encrypt(c, rk, 10u, plaintext, output);
}

void
aes256_d7_gf8_encrypt_rk(voleith_gf8_circuit_t *c, const gf8_wire_id rk[15][16],
                         const gf8_wire_id plaintext[16],
                         gf8_wire_id output[16])
{
    d7_encrypt(c, rk, 14u, plaintext, output);
}

/* ================================================================
 * Byte-level reference + witness builder
 * ================================================================ */

/*
 * Trace the data path (spec Fig 7.17 clear-domain), writing the committed
 * post-ShiftRows states of even rounds 2, 4, ..., R-2 into `states_out` (one
 * 16-byte block per committed state, in iteration order) and the ciphertext.
 */
static void
d7_witness(const uint8_t (*rk)[16], unsigned int R, const uint8_t plaintext[16],
           uint8_t *states_out, uint8_t ciphertext[16])
{
    uint8_t state[16], s_tilde[16];
    unsigned int half = R / 2u;

    memcpy(state, plaintext, 16);
    d7_add_round_key(state, rk[0]); /* round-1 S-box inputs */

    for (unsigned int r = 0; r < half; r++) {
        /* Round 2r+1 (forward): SubBytes, ShiftRows, MixColumns, AddRoundKey. */
        d7_sub_bytes(state);
        d7_shift_rows(state);
        d7_mix_columns(state);
        d7_add_round_key(state, rk[2 * r + 1]); /* round-(2r+2) S-box inputs */

        /* Round 2r+2: SubBytes, ShiftRows -> post-ShiftRows state s_tilde.
         * Every even-round state is committed, including the final round R, so
         * the output is PRODUCED (output = s_tilde_R XOR kR) as committed wires
         * usable downstream by CMAC / KDF / Merkle / multi-block.  (FAEST's
         * single-block OWF leaves round R public; this library composes AES, so
         * the output is a secret intermediate and must be produced, not
         * reconstructed from a public value.) */
        memcpy(s_tilde, state, 16);
        d7_sub_bytes(s_tilde);
        d7_shift_rows(s_tilde);
        memcpy(states_out, s_tilde, 16);
        states_out += 16;

        if (r == half - 1u) {
            /* Final round R = 2r+2: no MixColumns; ct = s_tilde XOR kR.
             * ciphertext is optional (NULL when the caller only needs the
             * committed states, e.g. the DM-inode / CMAC node-hash witness
             * builders), matching the norm builder's contract. */
            if (ciphertext) {
                memcpy(ciphertext, s_tilde, 16);
                d7_add_round_key(ciphertext, rk[R]);
            }
        } else {
            /* Advance to round 2r+3: next S-box inputs = MC(s_tilde) XOR k. */
            memcpy(state, s_tilde, 16);
            d7_mix_columns(state);
            d7_add_round_key(state, rk[2 * r + 2]);
        }
    }
    voleith_secure_zero(state, sizeof(state));
    voleith_secure_zero(s_tilde, sizeof(s_tilde));
}

void
aes128_d7_gf8_build_witness(const uint8_t key[16], const uint8_t plaintext[16],
                            uint8_t witness[AES128_D7_GF8_WITNESS_BYTES],
                            uint8_t ciphertext[16])
{
    uint8_t rk[11][16];
    memcpy(witness, key, 16);
    aes128_gf8_expand_key_witness(key, witness + 16, rk);
    d7_witness((const uint8_t(*)[16])rk, 10u, plaintext,
               witness + 16 + AES128_GF8_KS_INVIN_BYTES, ciphertext);
    voleith_secure_zero(rk, sizeof(rk));
}

void
aes256_d7_gf8_build_witness(const uint8_t key[32], const uint8_t plaintext[16],
                            uint8_t witness[AES256_D7_GF8_WITNESS_BYTES],
                            uint8_t ciphertext[16])
{
    uint8_t rk[15][16];
    memcpy(witness, key, 32);
    aes256_gf8_expand_key_witness(key, witness + 32, rk);
    d7_witness((const uint8_t(*)[16])rk, 14u, plaintext,
               witness + 32 + AES256_GF8_KS_INVIN_BYTES, ciphertext);
    voleith_secure_zero(rk, sizeof(rk));
}

void
aes128_d7_gf8_encrypt_rk_witness(
    const uint8_t rk[11][16], const uint8_t plaintext[16],
    uint8_t states_out[AES128_D7_GF8_ENC_STATE_BYTES], uint8_t ciphertext[16])
{
    d7_witness(rk, 10u, plaintext, states_out, ciphertext);
}

void
aes256_d7_gf8_encrypt_rk_witness(
    const uint8_t rk[15][16], const uint8_t plaintext[16],
    uint8_t states_out[AES256_D7_GF8_ENC_STATE_BYTES], uint8_t ciphertext[16])
{
    d7_witness(rk, 14u, plaintext, states_out, ciphertext);
}

void
aes_d7_gf8_solve_pair(const uint8_t state_in[16], const uint8_t k_odd[16],
                      uint8_t s_tilde_out[16])
{
    uint8_t st[16];

    memcpy(st, state_in, 16);
    /* Round 2r+1 forward: SubBytes, ShiftRows, MixColumns, AddRoundKey. */
    d7_sub_bytes(st);
    d7_shift_rows(st);
    d7_mix_columns(st);
    d7_add_round_key(st, k_odd); /* = round-(2r+2) S-box inputs */
    /* Round 2r+2: SubBytes, ShiftRows -> post-ShiftRows committed state. */
    d7_sub_bytes(st);
    d7_shift_rows(st);
    memcpy(s_tilde_out, st, 16);
    voleith_secure_zero(st, sizeof(st));
}
