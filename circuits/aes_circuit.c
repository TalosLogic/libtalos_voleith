/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * aes_circuit.c - AES S-box and AES-128/256 as Boolean circuits
 *
 * The S-box is the Boyar-Peralta circuit with 32 AND gates:
 *
 *   Joan Boyar and Rene Peralta, "A new combinational logic minimization
 *   technique with applications to cryptology", IACR Cryptology ePrint
 *   Archive, Report 2009/191, https://eprint.iacr.org/2009/191.
 *   Appendix C, Figures 2, 3 and 4.
 *
 * The circuit is the S-box circuit of that appendix: 115 gates, of which
 * 32 are AND and 83 are XOR / XNOR (79 XOR, 4 XNOR).  It has three parts:
 * the top linear transformation (Figure 2, 23 XOR), the middle non-linear
 * section (Figure 3, 32 AND and 30 XOR) and the bottom linear
 * transformation (Figure 4, 26 XOR and 4 XNOR).  The gates below are
 * written one per line, in the order of the figures read row by row and
 * with the paper's names (x, y, t, z, s).  The listing was compared with
 * the figures gate by gate (2026-12-16) and is identical.
 *
 * Section 5 of the paper says the middle section has 32 XOR gates; its
 * Figure 3 has 30, which is also what the paper's total of 115 gates gives.
 *
 * Only the AND gates cost anything in the proof (one multiplication check
 * each).  XOR and NOT gates are free.  An XNOR is built as XOR then NOT.
 *
 * AND gate accounting:
 *   AES S-box:   32 AND gates
 *   AES-128:    200 S-box calls (160 SubBytes + 40 key schedule) =  6 400
 *   AES-256:    276 S-box calls (224 SubBytes + 52 key schedule) =  8 832
 */

#include "aes_circuit.h"
#include "circuit.h"
#include <string.h>
#include <stdint.h>

/* ================================================================
 * Public API: AES S-box circuit
 * ================================================================ */

#define BP_XOR(a, b) voleith_circuit_add_xor(c, (a), (b))
#define BP_AND(a, b) voleith_circuit_add_and(c, (a), (b))
#define BP_XNOR(a, b) voleith_circuit_add_not(c, BP_XOR((a), (b)))

/*
 * voleith_aes_sbox_circuit - the Boyar-Peralta forward S-box, 32 AND gates.
 *
 * Bit order.  The paper does not say which end of the byte x0 and s0 are.
 * The circuit of its figures is the AES S-box when x[0] is the most
 * significant input bit (the coefficient of x^7) and s[0] the most
 * significant output bit; the four XNOR outputs s1, s2, s6, s7 are then the
 * set bits of the affine constant 0x63.  tests/test_aes_circuit.c checks
 * all 256 inputs.  This library puts the least significant bit first
 * (in[0], out[0]), so x[i] = in[7 - i] and out[7 - i] = s[i].
 *
 * y[0] and t[0], t[1] follow the paper's names: t[0] and t[1] belong to the
 * top linear transformation, and there is no y[0].
 */
void
voleith_aes_sbox_circuit(voleith_circuit_t *c, const voleith_wire_id in[8],
                         voleith_wire_id out[8])
{
    voleith_wire_id t[68], y[22], z[18], s[8], x[8];
    int i;

    for (i = 0; i < 8; i++)
        x[i] = in[7 - i];

    /* Top linear transformation: 23 XOR. */
    y[14] = BP_XOR(x[3], x[5]);
    y[13] = BP_XOR(x[0], x[6]);
    y[9] = BP_XOR(x[0], x[3]);
    y[8] = BP_XOR(x[0], x[5]);
    t[0] = BP_XOR(x[1], x[2]);
    y[1] = BP_XOR(t[0], x[7]);
    y[4] = BP_XOR(y[1], x[3]);
    y[12] = BP_XOR(y[13], y[14]);
    y[2] = BP_XOR(y[1], x[0]);
    y[5] = BP_XOR(y[1], x[6]);
    y[3] = BP_XOR(y[5], y[8]);
    t[1] = BP_XOR(x[4], y[12]);
    y[15] = BP_XOR(t[1], x[5]);
    y[20] = BP_XOR(t[1], x[1]);
    y[6] = BP_XOR(y[15], x[7]);
    y[10] = BP_XOR(y[15], t[0]);
    y[11] = BP_XOR(y[20], y[9]);
    y[7] = BP_XOR(x[7], y[11]);
    y[17] = BP_XOR(y[10], y[11]);
    y[19] = BP_XOR(y[10], y[8]);
    y[16] = BP_XOR(t[0], y[11]);
    y[21] = BP_XOR(y[13], y[16]);
    y[18] = BP_XOR(x[0], y[16]);

    /* Middle non-linear section: 32 AND, 30 XOR. */
    t[2] = BP_AND(y[12], y[15]);
    t[3] = BP_AND(y[3], y[6]);
    t[4] = BP_XOR(t[3], t[2]);
    t[5] = BP_AND(y[4], x[7]);
    t[6] = BP_XOR(t[5], t[2]);
    t[7] = BP_AND(y[13], y[16]);
    t[8] = BP_AND(y[5], y[1]);
    t[9] = BP_XOR(t[8], t[7]);
    t[10] = BP_AND(y[2], y[7]);
    t[11] = BP_XOR(t[10], t[7]);
    t[12] = BP_AND(y[9], y[11]);
    t[13] = BP_AND(y[14], y[17]);
    t[14] = BP_XOR(t[13], t[12]);
    t[15] = BP_AND(y[8], y[10]);
    t[16] = BP_XOR(t[15], t[12]);
    t[17] = BP_XOR(t[4], t[14]);
    t[18] = BP_XOR(t[6], t[16]);
    t[19] = BP_XOR(t[9], t[14]);
    t[20] = BP_XOR(t[11], t[16]);
    t[21] = BP_XOR(t[17], y[20]);
    t[22] = BP_XOR(t[18], y[19]);
    t[23] = BP_XOR(t[19], y[21]);
    t[24] = BP_XOR(t[20], y[18]);
    t[25] = BP_XOR(t[21], t[22]);
    t[26] = BP_AND(t[21], t[23]);
    t[27] = BP_XOR(t[24], t[26]);
    t[28] = BP_AND(t[25], t[27]);
    t[29] = BP_XOR(t[28], t[22]);
    t[30] = BP_XOR(t[23], t[24]);
    t[31] = BP_XOR(t[22], t[26]);
    t[32] = BP_AND(t[31], t[30]);
    t[33] = BP_XOR(t[32], t[24]);
    t[34] = BP_XOR(t[23], t[33]);
    t[35] = BP_XOR(t[27], t[33]);
    t[36] = BP_AND(t[24], t[35]);
    t[37] = BP_XOR(t[36], t[34]);
    t[38] = BP_XOR(t[27], t[36]);
    t[39] = BP_AND(t[29], t[38]);
    t[40] = BP_XOR(t[25], t[39]);
    t[41] = BP_XOR(t[40], t[37]);
    t[42] = BP_XOR(t[29], t[33]);
    t[43] = BP_XOR(t[29], t[40]);
    t[44] = BP_XOR(t[33], t[37]);
    t[45] = BP_XOR(t[42], t[41]);
    z[0] = BP_AND(t[44], y[15]);
    z[1] = BP_AND(t[37], y[6]);
    z[2] = BP_AND(t[33], x[7]);
    z[3] = BP_AND(t[43], y[16]);
    z[4] = BP_AND(t[40], y[1]);
    z[5] = BP_AND(t[29], y[7]);
    z[6] = BP_AND(t[42], y[11]);
    z[7] = BP_AND(t[45], y[17]);
    z[8] = BP_AND(t[41], y[10]);
    z[9] = BP_AND(t[44], y[12]);
    z[10] = BP_AND(t[37], y[3]);
    z[11] = BP_AND(t[33], y[4]);
    z[12] = BP_AND(t[43], y[13]);
    z[13] = BP_AND(t[40], y[5]);
    z[14] = BP_AND(t[29], y[2]);
    z[15] = BP_AND(t[42], y[9]);
    z[16] = BP_AND(t[45], y[14]);
    z[17] = BP_AND(t[41], y[8]);

    /* Bottom linear transformation: 26 XOR, 4 XNOR. */
    t[46] = BP_XOR(z[15], z[16]);
    t[47] = BP_XOR(z[10], z[11]);
    t[48] = BP_XOR(z[5], z[13]);
    t[49] = BP_XOR(z[9], z[10]);
    t[50] = BP_XOR(z[2], z[12]);
    t[51] = BP_XOR(z[2], z[5]);
    t[52] = BP_XOR(z[7], z[8]);
    t[53] = BP_XOR(z[0], z[3]);
    t[54] = BP_XOR(z[6], z[7]);
    t[55] = BP_XOR(z[16], z[17]);
    t[56] = BP_XOR(z[12], t[48]);
    t[57] = BP_XOR(t[50], t[53]);
    t[58] = BP_XOR(z[4], t[46]);
    t[59] = BP_XOR(z[3], t[54]);
    t[60] = BP_XOR(t[46], t[57]);
    t[61] = BP_XOR(z[14], t[57]);
    t[62] = BP_XOR(t[52], t[58]);
    t[63] = BP_XOR(t[49], t[58]);
    t[64] = BP_XOR(z[4], t[59]);
    t[65] = BP_XOR(t[61], t[62]);
    t[66] = BP_XOR(z[1], t[63]);
    s[0] = BP_XOR(t[59], t[63]);
    s[6] = BP_XNOR(t[56], t[62]);
    s[7] = BP_XNOR(t[48], t[60]);
    t[67] = BP_XOR(t[64], t[65]);
    s[3] = BP_XOR(t[53], t[66]);
    s[4] = BP_XOR(t[51], t[66]);
    s[5] = BP_XOR(t[47], t[65]);
    s[1] = BP_XNOR(t[64], s[3]);
    s[2] = BP_XNOR(t[55], t[67]);

    for (i = 0; i < 8; i++)
        out[7 - i] = s[i];
}

#undef BP_XOR
#undef BP_AND
#undef BP_XNOR

/* ================================================================
 * AES building blocks: xtime, MixColumns, ShiftRows, SubBytes,
 * AddRoundKey, key schedule
 * ================================================================ */

/*
 * xtime - multiply a byte by x in AES GF(2^8) - free (all XOR).
 *
 * xtime(b)[0] = b[7]
 * xtime(b)[1] = b[0] XOR b[7]
 * xtime(b)[2] = b[1]
 * xtime(b)[3] = b[2] XOR b[7]
 * xtime(b)[4] = b[3] XOR b[7]
 * xtime(b)[5] = b[4]
 * xtime(b)[6] = b[5]
 * xtime(b)[7] = b[6]
 */
static void
xtime_byte(voleith_circuit_t *c, const voleith_wire_id b[8],
           voleith_wire_id out[8])
{
    out[0] = b[7];
    out[1] = voleith_circuit_add_xor(c, b[0], b[7]);
    out[2] = b[1];
    out[3] = voleith_circuit_add_xor(c, b[2], b[7]);
    out[4] = voleith_circuit_add_xor(c, b[3], b[7]);
    out[5] = b[4];
    out[6] = b[5];
    out[7] = b[6];
}

/*
 * xor_bytes - XOR two 8-wire bytes - free.
 */
static void
xor_bytes(voleith_circuit_t *c, const voleith_wire_id a[8],
          const voleith_wire_id b[8], voleith_wire_id out[8])
{
    for (int i = 0; i < 8; i++)
        out[i] = voleith_circuit_add_xor(c, a[i], b[i]);
}

/* AES state: 16 bytes × 8 bits = 128 wire IDs.
 * State layout: state[b] = bit b%8 of byte b/8, byte k = state[k%4][k/4].
 * The flat array maps directly to plaintext/ciphertext bit arrays. */
typedef voleith_wire_id aes_state[128];

/* Pointer into state for byte (row, col), bit b. */
#define STATE_BIT(row, col, b) ((4 * (col) + (row)) * 8 + (b))

/* Access byte (row, col) of state as a pointer to 8 wire IDs. */
static void
state_get_byte(const aes_state s, int row, int col, voleith_wire_id out[8])
{
    const voleith_wire_id *p = &s[STATE_BIT(row, col, 0)];
    for (int b = 0; b < 8; b++)
        out[b] = p[b];
}

static void
state_set_byte(aes_state s, int row, int col, const voleith_wire_id in[8])
{
    voleith_wire_id *p = &s[STATE_BIT(row, col, 0)];
    for (int b = 0; b < 8; b++)
        p[b] = in[b];
}

/* SubBytes: apply S-box to each byte of the state - 16 × 32 = 512 AND gates. */
static void
sub_bytes(voleith_circuit_t *c, aes_state s)
{
    for (int row = 0; row < 4; row++) {
        for (int col = 0; col < 4; col++) {
            voleith_wire_id in[8], out[8];
            state_get_byte(s, row, col, in);
            voleith_aes_sbox_circuit(c, in, out);
            state_set_byte(s, row, col, out);
        }
    }
}

/* ShiftRows: row r is shifted left by r positions - free (permutation). */
static void
shift_rows(aes_state s)
{
    aes_state tmp;
    for (int row = 0; row < 4; row++) {
        for (int col = 0; col < 4; col++) {
            voleith_wire_id src[8];
            state_get_byte(s, row, (col + row) % 4, src);
            /* Compute destination after shift into tmp. */
            voleith_wire_id *dst = &tmp[STATE_BIT(row, col, 0)];
            for (int b = 0; b < 8; b++)
                dst[b] = src[b];
        }
    }
    memcpy(s, tmp, sizeof(aes_state));
}

/*
 * mix_column - apply AES MixColumns to one column - free (all XOR).
 *
 * [b0]   [2 3 1 1] [a0]
 * [b1] = [1 2 3 1] [a1]
 * [b2]   [1 1 2 3] [a2]
 * [b3]   [3 1 1 2] [a3]
 *
 * 2*a = xtime(a), 3*a = xtime(a) XOR a.
 */
static void
mix_column(voleith_circuit_t *c, const voleith_wire_id a0[8],
           const voleith_wire_id a1[8], const voleith_wire_id a2[8],
           const voleith_wire_id a3[8], voleith_wire_id b0[8],
           voleith_wire_id b1[8], voleith_wire_id b2[8], voleith_wire_id b3[8])
{
    voleith_wire_id x0[8], x1[8], x2[8], x3[8]; /* xtime of each input */
    xtime_byte(c, a0, x0);
    xtime_byte(c, a1, x1);
    xtime_byte(c, a2, x2);
    xtime_byte(c, a3, x3);

    /* t[k] = xtime(a[k]) XOR a[k] = 3*a[k] */
    voleith_wire_id t0[8], t1[8], t2[8], t3[8];
    xor_bytes(c, x0, a0, t0);
    xor_bytes(c, x1, a1, t1);
    xor_bytes(c, x2, a2, t2);
    xor_bytes(c, x3, a3, t3);

    /* b0 = 2*a0 XOR 3*a1 XOR a2 XOR a3 */
    voleith_wire_id tmp[8];
    xor_bytes(c, x0, t1, tmp);
    xor_bytes(c, tmp, a2, tmp);
    xor_bytes(c, tmp, a3, b0);

    /* b1 = a0 XOR 2*a1 XOR 3*a2 XOR a3 */
    xor_bytes(c, a0, x1, tmp);
    xor_bytes(c, tmp, t2, tmp);
    xor_bytes(c, tmp, a3, b1);

    /* b2 = a0 XOR a1 XOR 2*a2 XOR 3*a3 */
    xor_bytes(c, a0, a1, tmp);
    xor_bytes(c, tmp, x2, tmp);
    xor_bytes(c, tmp, t3, b2);

    /* b3 = 3*a0 XOR a1 XOR a2 XOR 2*a3 */
    xor_bytes(c, t0, a1, tmp);
    xor_bytes(c, tmp, a2, tmp);
    xor_bytes(c, tmp, x3, b3);
}

/* MixColumns: apply mix_column to each of the 4 columns - free. */
static void
mix_columns(voleith_circuit_t *c, aes_state s)
{
    for (int col = 0; col < 4; col++) {
        voleith_wire_id a0[8], a1[8], a2[8], a3[8];
        voleith_wire_id b0[8], b1[8], b2[8], b3[8];
        state_get_byte(s, 0, col, a0);
        state_get_byte(s, 1, col, a1);
        state_get_byte(s, 2, col, a2);
        state_get_byte(s, 3, col, a3);
        mix_column(c, a0, a1, a2, a3, b0, b1, b2, b3);
        state_set_byte(s, 0, col, b0);
        state_set_byte(s, 1, col, b1);
        state_set_byte(s, 2, col, b2);
        state_set_byte(s, 3, col, b3);
    }
}

/* AddRoundKey: XOR state with a 128-bit round key - free. */
static void
add_round_key(voleith_circuit_t *c, aes_state s, const voleith_wire_id rk[128])
{
    for (int i = 0; i < 128; i++)
        s[i] = voleith_circuit_add_xor(c, s[i], rk[i]);
}

/*
 * sub_word - apply S-box to each of 4 bytes in a 32-bit word.
 * in[0..31]: 4 bytes × 8 bits (byte 0 = bits 0..7).
 * out[0..31]: S-box applied to each byte.
 */
static void
sub_word(voleith_circuit_t *c, const voleith_wire_id in[32],
         voleith_wire_id out[32])
{
    for (int byte = 0; byte < 4; byte++) {
        voleith_wire_id bin[8], bout[8];
        for (int b = 0; b < 8; b++)
            bin[b] = in[byte * 8 + b];
        voleith_aes_sbox_circuit(c, bin, bout);
        for (int b = 0; b < 8; b++)
            out[byte * 8 + b] = bout[b];
    }
}

/*
 * rot_word - rotate a 32-bit word left by 8 bits (one byte) - free.
 * Byte 0 → byte 1, byte 1 → byte 2, byte 2 → byte 3, byte 3 → byte 0.
 */
static void
rot_word(const voleith_wire_id in[32], voleith_wire_id out[32])
{
    /* out byte 0 = in byte 1, ..., out byte 3 = in byte 0 */
    for (int b = 0; b < 8; b++) {
        out[0 * 8 + b] = in[1 * 8 + b];
        out[1 * 8 + b] = in[2 * 8 + b];
        out[2 * 8 + b] = in[3 * 8 + b];
        out[3 * 8 + b] = in[0 * 8 + b];
    }
}

/*
 * xor_word - XOR two 32-bit words - free.
 */
static void
xor_word(voleith_circuit_t *c, const voleith_wire_id a[32],
         const voleith_wire_id b[32], voleith_wire_id out[32])
{
    for (int i = 0; i < 32; i++)
        out[i] = voleith_circuit_add_xor(c, a[i], b[i]);
}

/* ================================================================
 * AES-128 round constant words (FIPS 197 Table 5).
 * Only byte 0 (bits 0..7) is nonzero; bytes 1..3 are zero.
 * Rcon[0] corresponds to round 1.
 * ================================================================ */
static const uint8_t RCON128[10] = {0x01, 0x02, 0x04, 0x08, 0x10,
                                    0x20, 0x40, 0x80, 0x1b, 0x36};

/*
 * aes128_key_schedule - expand a 128-bit key to 11 round keys.
 *
 * key[0..127]: wire IDs for key bytes 0..15 (bit b of byte k = key[8*k+b]).
 * rk[round][0..127]: wire IDs for round key `round` (round 0 = original key).
 *
 * Each of 10 key-expansion steps calls SubWord (4 S-box calls = 128 ANDs total).
 */
static void
aes128_key_schedule(voleith_circuit_t *c, const voleith_wire_id key[128],
                    voleith_wire_id rk[11][128])
{
    /* Round 0: copy key verbatim. */
    for (int i = 0; i < 128; i++)
        rk[0][i] = key[i];

    /* Words of current round key as 4×32-bit arrays. */
    voleith_wire_id w[4][32];
    for (int word = 0; word < 4; word++)
        for (int b = 0; b < 32; b++)
            w[word][b] = key[word * 32 + b];

    for (int round = 1; round <= 10; round++) {
        /* temp = RotWord(w[3]) */
        voleith_wire_id temp[32];
        rot_word(w[3], temp);

        /* temp = SubWord(temp) */
        voleith_wire_id temp2[32];
        sub_word(c, temp, temp2);

        /* temp = temp XOR Rcon[round-1] (XOR first word's byte 0 only) */
        uint8_t rcon = RCON128[round - 1];
        for (int b = 0; b < 8; b++) {
            if ((rcon >> b) & 1)
                temp2[b] = voleith_circuit_add_xor(
                    c, temp2[b], voleith_circuit_add_const(c, 1));
        }

        /* w[0] = w[0] XOR temp */
        voleith_wire_id new_w[4][32];
        xor_word(c, w[0], temp2, new_w[0]);

        /* w[1] = w[1] XOR new_w[0], etc. */
        xor_word(c, w[1], new_w[0], new_w[1]);
        xor_word(c, w[2], new_w[1], new_w[2]);
        xor_word(c, w[3], new_w[2], new_w[3]);

        /* Pack new round key. */
        for (int word = 0; word < 4; word++) {
            for (int b = 0; b < 32; b++)
                rk[round][word * 32 + b] = new_w[word][b];
            for (int b = 0; b < 32; b++)
                w[word][b] = new_w[word][b];
        }
    }
}

/* ================================================================
 * Public API: AES-128 circuit
 * ================================================================ */

void
voleith_aes128_circuit(voleith_circuit_t *c, const voleith_wire_id key[128],
                       const voleith_wire_id plaintext[128],
                       voleith_wire_id output[128])
{
    /* Expand key schedule: 11 round keys. */
    voleith_wire_id rk[11][128];
    aes128_key_schedule(c, key, rk);

    /* Initialize state from plaintext. */
    aes_state state;
    for (int i = 0; i < 128; i++)
        state[i] = plaintext[i];

    /* Round 0: AddRoundKey. */
    add_round_key(c, state, rk[0]);

    /* Rounds 1-9: SubBytes + ShiftRows + MixColumns + AddRoundKey. */
    for (int round = 1; round <= 9; round++) {
        sub_bytes(c, state);
        shift_rows(state);
        mix_columns(c, state);
        add_round_key(c, state, rk[round]);
    }

    /* Round 10: SubBytes + ShiftRows + AddRoundKey (no MixColumns). */
    sub_bytes(c, state);
    shift_rows(state);
    add_round_key(c, state, rk[10]);

    /* Copy state to output. */
    for (int i = 0; i < 128; i++)
        output[i] = state[i];
}

/* ================================================================
 * AES-256 round constants (14 rounds, 7 SubWord calls per expansion).
 * Rcon[k] is used when i/8 - 1 == k (i.e., i = 8*(k+1)).
 * ================================================================ */
static const uint8_t RCON256[7] = {0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40};

/*
 * aes256_key_schedule - expand a 256-bit key to 15 round keys.
 *
 * key[0..255]: wire IDs for key bytes 0..31.
 * rk[round][0..127]: round key for round `round`.
 *
 * AES-256 key schedule generates 60 32-bit words (w[0..59]).
 * w[i] for i >= 8:
 *   if i % 8 == 0: w[i] = w[i-8] XOR SubWord(RotWord(w[i-1])) XOR Rcon[i/8-1]
 *   if i % 8 == 4: w[i] = w[i-8] XOR SubWord(w[i-1])
 *   else:          w[i] = w[i-8] XOR w[i-1]
 * Round key n = w[4n..4n+3].
 */
static void
aes256_key_schedule(voleith_circuit_t *c, const voleith_wire_id key[256],
                    voleith_wire_id rk[15][128])
{
    /* Store all 60 key-schedule words: w[word][bit 0..31]. */
    voleith_wire_id w[60][32];

    /* w[0..7] come directly from the key. */
    for (int word = 0; word < 8; word++)
        for (int b = 0; b < 32; b++)
            w[word][b] = key[word * 32 + b];

    /* Generate w[8..59]. */
    for (int i = 8; i < 60; i++) {
        voleith_wire_id temp[32];
        for (int b = 0; b < 32; b++)
            temp[b] = w[i - 1][b];

        if (i % 8 == 0) {
            voleith_wire_id rot[32];
            rot_word(temp, rot);
            voleith_wire_id sw[32];
            sub_word(c, rot, sw);
            /* XOR Rcon into byte 0 (bits 0..7) of sw. */
            uint8_t rcon = RCON256[i / 8 - 1];
            for (int b = 0; b < 8; b++) {
                if ((rcon >> b) & 1)
                    sw[b] = voleith_circuit_add_xor(
                        c, sw[b], voleith_circuit_add_const(c, 1));
            }
            for (int b = 0; b < 32; b++)
                temp[b] = sw[b];
        } else if (i % 8 == 4) {
            voleith_wire_id sw[32];
            sub_word(c, temp, sw);
            for (int b = 0; b < 32; b++)
                temp[b] = sw[b];
        }

        xor_word(c, w[i - 8], temp, w[i]);
    }

    /* Extract 15 round keys from the 60 words. */
    for (int n = 0; n < 15; n++)
        for (int word = 0; word < 4; word++)
            for (int b = 0; b < 32; b++)
                rk[n][word * 32 + b] = w[n * 4 + word][b];
}

void
voleith_aes256_circuit(voleith_circuit_t *c, const voleith_wire_id key[256],
                       const voleith_wire_id plaintext[128],
                       voleith_wire_id output[128])
{
    voleith_wire_id rk[15][128];
    aes256_key_schedule(c, key, rk);

    aes_state state;
    for (int i = 0; i < 128; i++)
        state[i] = plaintext[i];

    add_round_key(c, state, rk[0]);

    for (int round = 1; round <= 13; round++) {
        sub_bytes(c, state);
        shift_rows(state);
        mix_columns(c, state);
        add_round_key(c, state, rk[round]);
    }

    /* Round 14: no MixColumns. */
    sub_bytes(c, state);
    shift_rows(state);
    add_round_key(c, state, rk[14]);

    for (int i = 0; i < 128; i++)
        output[i] = state[i];
}
