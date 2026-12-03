/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * aes_d7_gf8_circuit.h - AES-128/256 GF(2^8) element circuits with the FAEST
 * v3 degree-7 S-box and meet-in-the-middle round matching (ticket A2).
 *
 * The recommended-path-default AES S-box strategy, a third alongside legacy
 * (degree-2 bit commitment) and norm (degree-3).  Adapted from FAEST v3.0 spec
 * Fig 7.13 / 7.17: the data path commits the post-ShiftRows state of every even
 * round 2, 4, ..., R, and each meet-in-the-middle iteration matches one forward
 * degree-7 S-box against one backward degree-7 inverse-S-box (both built on
 * A1's gf8p_d7_sbox_line).  The key schedule is the existing frozen 8-bit
 * schedule (legacy S-box); d7 applies to the data path only, as the norm twin.
 *
 * DEVIATION from the FAEST single-block OWF: the spec stops at round R-2 and
 * reconstructs the final round from the PUBLIC output y.  This library composes
 * AES into CMAC / KDF-CTR / Merkle node hashes / multi-block modes, where an
 * inner block's output is a SECRET intermediate feeding the next block, not a
 * public value.  So d7 commits the final round R state too and PRODUCES a
 * committed output (output = s_tilde_R XOR rk[R]), usable downstream exactly
 * like the norm / legacy twins.  Cost: one extra committed state per block;
 * still smaller than norm.
 *
 * Byte-identical ciphertext to the frozen / norm circuits (same NIST vectors);
 * the difference is witness encoding only.
 *
 * Witness layout (A2):
 *   AES-128: [16 key][40 key-schedule inv_in][5 committed states * 16]  = 136
 *   AES-256: [32 key][52 key-schedule inv_in][7 committed states * 16]  = 196
 * The committed states are the post-ShiftRows state (after SubBytes + ShiftRows,
 * before MixColumns) of even rounds 2, 4, ..., R, in column-major order.
 * X_1 = plaintext XOR rk0 is derived.
 */
#ifndef VOLEITH_AES_D7_GF8_CIRCUIT_H
#define VOLEITH_AES_D7_GF8_CIRCUIT_H

#include "../proof/gf8_circuit.h"

#include <stdint.h>

/* 5 committed even-round states (rounds 2,4,6,8,10) for AES-128's 10 rounds. */
#define AES128_D7_GF8_STATES 5u
/* 7 committed even-round states (rounds 2..14) for AES-256's 14 rounds. */
#define AES256_D7_GF8_STATES 7u

#define AES128_D7_GF8_WITNESS_BYTES 136u /* 16 + 40 + 5*16  */
#define AES256_D7_GF8_WITNESS_BYTES 196u /* 32 + 52 + 7*16  */

/* Committed-state bytes for the precomputed-round-key (encrypt_rk) data path:
 * just the per-even-round states, no key or key schedule. */
#define AES128_D7_GF8_ENC_STATE_BYTES 80u  /* 5*16 */
#define AES256_D7_GF8_ENC_STATE_BYTES 112u /* 7*16 */

/*
 * In-circuit AES-128/256 encryption with the degree-7 meet-in-the-middle S-box.
 * `key` and `plaintext` are caller-declared wire arrays (the caller chooses
 * each wire's kind); `output` receives the produced ciphertext byte wires,
 * composable downstream exactly like the norm / legacy twins.  The circuit
 * commits the key schedule (frozen 8-bit) and the per-even-round post-ShiftRows
 * states, and emits one voleith_gf8_assert_aes_d7_roundpair per round pair.
 * The matching build_witness produces the committed values in the same order.
 */
void aes128_d7_gf8_circuit(voleith_gf8_circuit_t *c, const gf8_wire_id key[16],
                           const gf8_wire_id plaintext[16],
                           gf8_wire_id output[16]);

void aes256_d7_gf8_circuit(voleith_gf8_circuit_t *c, const gf8_wire_id key[32],
                           const gf8_wire_id plaintext[16],
                           gf8_wire_id output[16]);

/*
 * d7 AES encryption over a precomputed round-key schedule (no in-circuit key
 * schedule); the data-path sibling of aes128/256_gf8_encrypt_rk.  Commits only
 * the per-even-round states; the witness is AES{128,256}_D7_GF8_ENC_STATE_BYTES.
 * Used by CMAC / KDF and the Shipshape encrypt_rounds entries.
 */
void aes128_d7_gf8_encrypt_rk(voleith_gf8_circuit_t *c,
                              const gf8_wire_id rk[11][16],
                              const gf8_wire_id plaintext[16],
                              gf8_wire_id output[16]);
void aes256_d7_gf8_encrypt_rk(voleith_gf8_circuit_t *c,
                              const gf8_wire_id rk[15][16],
                              const gf8_wire_id plaintext[16],
                              gf8_wire_id output[16]);

void aes128_d7_gf8_encrypt_rk_witness(
    const uint8_t rk[11][16], const uint8_t plaintext[16],
    uint8_t states_out[AES128_D7_GF8_ENC_STATE_BYTES], uint8_t ciphertext[16]);
void aes256_d7_gf8_encrypt_rk_witness(
    const uint8_t rk[15][16], const uint8_t plaintext[16],
    uint8_t states_out[AES256_D7_GF8_ENC_STATE_BYTES], uint8_t ciphertext[16]);

/*
 * Byte-level witness builders (clear-domain reference for the data path).
 * Fill `witness` with [key || key-schedule inv_in || committed states] and
 * return the resulting ciphertext.  The ciphertext is byte-identical to the
 * frozen AES circuit (checkable against NIST vectors) independently of the
 * proof layer.
 */
void aes128_d7_gf8_build_witness(const uint8_t key[16],
                                 const uint8_t plaintext[16],
                                 uint8_t witness[AES128_D7_GF8_WITNESS_BYTES],
                                 uint8_t ciphertext[16]);

void aes256_d7_gf8_build_witness(const uint8_t key[32],
                                 const uint8_t plaintext[16],
                                 uint8_t witness[AES256_D7_GF8_WITNESS_BYTES],
                                 uint8_t ciphertext[16]);

/*
 * Solve one d7 meet-in-the-middle round pair's committed post-ShiftRows state
 * from its inputs, for the generic witness generator (Shipshape).  Mirror of
 * aes_norm_gf8_solve_pair: given the round-(2r+1) S-box input state and the
 * odd round key k_odd (= k_{2r+1}), compute s_tilde = ShiftRows(SubBytes(
 * AddRoundKey(MixColumns(ShiftRows(SubBytes(state_in))), k_odd))).
 */
void aes_d7_gf8_solve_pair(const uint8_t state_in[16], const uint8_t k_odd[16],
                           uint8_t s_tilde_out[16]);

#endif /* VOLEITH_AES_D7_GF8_CIRCUIT_H */
