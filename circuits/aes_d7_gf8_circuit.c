/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * aes_d7_gf8_circuit.c - AES-128/256 GF(2^8) degree-7 S-box + meet-in-the-
 * middle circuits (ticket A2).  See aes_d7_gf8_circuit.h.
 *
 * The clear-domain reference and witness builder (FAEST v3.0 spec Fig 7.13 /
 * 7.17) trace the committed post-ShiftRows even-round states and produce the
 * AES ciphertext; the in-circuit builder emits one degree-7 round-pair
 * constraint per round pair.
 */

#include "aes_d7_gf8_circuit.h"

#include "aes_key_schedule_gf8_circuit.h"
#include "aes_sbox_gf8_internal.h"
#include "../core/field.h"
#include "../core/stack_scrub.h"
#include "../core/util.h"

#include <string.h>

/* xtime (multiply by 0x02) as an 8x8 GF(2) matrix, row-major. */
static const uint8_t D7_XTIME[8] = {0x80, 0x81, 0x02, 0x84,
                                    0x88, 0x10, 0x20, 0x40};

/* ShiftRows: new[k] = old[SRP[k]] (column-major state). */
static const unsigned int D7_SRP[16] = {0, 5,  10, 15, 4,  9, 14, 3,
                                        8, 13, 2,  7,  12, 1, 6,  11};

/*
 * SubBytes on the clear state.  The state depends on the key, so the S-box
 * is computed (aes_sbox_byte: fixed inversion chain and eight parities) and
 * not looked up.  Until 2.0.0 this was a 256-byte table indexed by the
 * state byte.
 */
static void
d7_sub_bytes(uint8_t s[16])
{
    for (int i = 0; i < 16; i++)
        s[i] = aes_sbox_byte(s[i]);
}

static void
d7_shift_rows(uint8_t s[16])
{
    uint8_t t[16];
    for (int k = 0; k < 16; k++)
        t[k] = s[D7_SRP[k]];
    memcpy(s, t, 16);
    voleith_secure_zero(t, sizeof(t));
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
d7_mix_columns_wires(voleith_gf8_circuit_t *c, voleith_gf8_wire_id s[16])
{
    for (int col = 0; col < 4; col++) {
        voleith_gf8_wire_id a0 = s[4 * col], a1 = s[4 * col + 1],
                            a2 = s[4 * col + 2], a3 = s[4 * col + 3];
        voleith_gf8_wire_id x0 = voleith_gf8_add_linear_map(c, a0, D7_XTIME);
        voleith_gf8_wire_id x1 = voleith_gf8_add_linear_map(c, a1, D7_XTIME);
        voleith_gf8_wire_id x2 = voleith_gf8_add_linear_map(c, a2, D7_XTIME);
        voleith_gf8_wire_id x3 = voleith_gf8_add_linear_map(c, a3, D7_XTIME);
        voleith_gf8_wire_id t0 = voleith_gf8_add_xor(c, x0, a0); /* 3*a0 */
        voleith_gf8_wire_id t1 = voleith_gf8_add_xor(c, x1, a1);
        voleith_gf8_wire_id t2 = voleith_gf8_add_xor(c, x2, a2);
        voleith_gf8_wire_id t3 = voleith_gf8_add_xor(c, x3, a3);
        voleith_gf8_wire_id tmp;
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
d7_encrypt(voleith_gf8_circuit_t *c, const voleith_gf8_wire_id (*rk)[16],
           unsigned int R, const voleith_gf8_wire_id plaintext[16],
           voleith_gf8_wire_id output[16])
{
    unsigned int half = R / 2u;
    voleith_gf8_wire_id state[16];
    for (int i = 0; i < 16; i++)
        state[i] = voleith_gf8_add_xor(c, plaintext[i], rk[0][i]);

    for (unsigned int r = 0; r < half; r++) {
        voleith_gf8_wire_id s_tilde[16];
        for (int i = 0; i < 16; i++)
            s_tilde[i] = voleith_gf8_add_witness(c);

        voleith_gf8_assert_aes_d7_roundpair(c, state, s_tilde, rk[2 * r + 1],
                                            16);

        if (r != half - 1u) {
            /* next S-box inputs = MixColumns(s_tilde) XOR rk[2r+2]. */
            voleith_gf8_wire_id mc[16];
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
voleith_aes128_d7_gf8_circuit(voleith_gf8_circuit_t *c,
                              const voleith_gf8_wire_id key[16],
                              const voleith_gf8_wire_id plaintext[16],
                              voleith_gf8_wire_id output[16])
{
    voleith_gf8_wire_id rk[11][16];
    voleith_aes128_gf8_expand_key(c, key, rk);
    d7_encrypt(c, (const voleith_gf8_wire_id(*)[16])rk, 10u, plaintext, output);
}

void
voleith_aes256_d7_gf8_circuit(voleith_gf8_circuit_t *c,
                              const voleith_gf8_wire_id key[32],
                              const voleith_gf8_wire_id plaintext[16],
                              voleith_gf8_wire_id output[16])
{
    voleith_gf8_wire_id rk[15][16];
    voleith_aes256_gf8_expand_key(c, key, rk);
    d7_encrypt(c, (const voleith_gf8_wire_id(*)[16])rk, 14u, plaintext, output);
}

void
voleith_aes128_d7_gf8_encrypt_rk(voleith_gf8_circuit_t *c,
                                 const voleith_gf8_wire_id rk[11][16],
                                 const voleith_gf8_wire_id plaintext[16],
                                 voleith_gf8_wire_id output[16])
{
    d7_encrypt(c, rk, 10u, plaintext, output);
}

void
voleith_aes256_d7_gf8_encrypt_rk(voleith_gf8_circuit_t *c,
                                 const voleith_gf8_wire_id rk[15][16],
                                 const voleith_gf8_wire_id plaintext[16],
                                 voleith_gf8_wire_id output[16])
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

VOLEITH_SECRET_BODY static void
voleith_aes128_d7_gf8_build_witness_body(
    const uint8_t key[16], const uint8_t plaintext[16],
    uint8_t witness[VOLEITH_AES128_D7_GF8_WITNESS_BYTES],
    uint8_t ciphertext[16])
{
    voleith_builder_enter();
    uint8_t rk[11][16];
    memcpy(witness, key, 16);
    voleith_aes128_gf8_expand_key_witness(key, witness + 16, rk);
    d7_witness((const uint8_t(*)[16])rk, 10u, plaintext,
               witness + 16 + VOLEITH_AES128_GF8_KS_INVIN_BYTES, ciphertext);
    voleith_secure_zero(rk, sizeof(rk));
}

/* Public entry of the body above; the stack it used is wiped on the way
 * out (core/stack_scrub.h). */
void
voleith_aes128_d7_gf8_build_witness(
    const uint8_t key[16], const uint8_t plaintext[16],
    uint8_t witness[VOLEITH_AES128_D7_GF8_WITNESS_BYTES],
    uint8_t ciphertext[16])
{
    voleith_aes128_d7_gf8_build_witness_body(key, plaintext, witness,
                                             ciphertext);
    voleith_builder_leave();
}

VOLEITH_SECRET_BODY static void
voleith_aes256_d7_gf8_build_witness_body(
    const uint8_t key[32], const uint8_t plaintext[16],
    uint8_t witness[VOLEITH_AES256_D7_GF8_WITNESS_BYTES],
    uint8_t ciphertext[16])
{
    voleith_builder_enter();
    uint8_t rk[15][16];
    memcpy(witness, key, 32);
    voleith_aes256_gf8_expand_key_witness(key, witness + 32, rk);
    d7_witness((const uint8_t(*)[16])rk, 14u, plaintext,
               witness + 32 + VOLEITH_AES256_GF8_KS_INVIN_BYTES, ciphertext);
    voleith_secure_zero(rk, sizeof(rk));
}

/* Public entry of the body above; the stack it used is wiped on the way
 * out (core/stack_scrub.h). */
void
voleith_aes256_d7_gf8_build_witness(
    const uint8_t key[32], const uint8_t plaintext[16],
    uint8_t witness[VOLEITH_AES256_D7_GF8_WITNESS_BYTES],
    uint8_t ciphertext[16])
{
    voleith_aes256_d7_gf8_build_witness_body(key, plaintext, witness,
                                             ciphertext);
    voleith_builder_leave();
}

VOLEITH_SECRET_BODY static void
voleith_aes128_d7_gf8_encrypt_rk_witness_body(
    const uint8_t rk[11][16], const uint8_t plaintext[16],
    uint8_t states_out[VOLEITH_AES128_D7_GF8_ENC_STATE_BYTES],
    uint8_t ciphertext[16])
{
    voleith_builder_enter();
    d7_witness(rk, 10u, plaintext, states_out, ciphertext);
}

/* Public entry of the body above; the stack it used is wiped on the way
 * out (core/stack_scrub.h). */
void
voleith_aes128_d7_gf8_encrypt_rk_witness(
    const uint8_t rk[11][16], const uint8_t plaintext[16],
    uint8_t states_out[VOLEITH_AES128_D7_GF8_ENC_STATE_BYTES],
    uint8_t ciphertext[16])
{
    voleith_aes128_d7_gf8_encrypt_rk_witness_body(rk, plaintext, states_out,
                                                  ciphertext);
    voleith_builder_leave();
}

VOLEITH_SECRET_BODY static void
voleith_aes256_d7_gf8_encrypt_rk_witness_body(
    const uint8_t rk[15][16], const uint8_t plaintext[16],
    uint8_t states_out[VOLEITH_AES256_D7_GF8_ENC_STATE_BYTES],
    uint8_t ciphertext[16])
{
    voleith_builder_enter();
    d7_witness(rk, 14u, plaintext, states_out, ciphertext);
}

/* Public entry of the body above; the stack it used is wiped on the way
 * out (core/stack_scrub.h). */
void
voleith_aes256_d7_gf8_encrypt_rk_witness(
    const uint8_t rk[15][16], const uint8_t plaintext[16],
    uint8_t states_out[VOLEITH_AES256_D7_GF8_ENC_STATE_BYTES],
    uint8_t ciphertext[16])
{
    voleith_aes256_d7_gf8_encrypt_rk_witness_body(rk, plaintext, states_out,
                                                  ciphertext);
    voleith_builder_leave();
}

VOLEITH_SECRET_BODY static void
voleith_aes_d7_gf8_solve_pair_body(const uint8_t state_in[16],
                                   const uint8_t k_odd[16],
                                   uint8_t s_tilde_out[16])
{
    voleith_builder_enter();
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

/* Public entry of the body above; the stack it used is wiped on the way
 * out (core/stack_scrub.h). */
void
voleith_aes_d7_gf8_solve_pair(const uint8_t state_in[16],
                              const uint8_t k_odd[16], uint8_t s_tilde_out[16])
{
    voleith_aes_d7_gf8_solve_pair_body(state_in, k_odd, s_tilde_out);
    voleith_builder_leave();
}
