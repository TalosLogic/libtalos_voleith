/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * keccak_circuit.c - Keccak-f[1600] as a GF(2) circuit
 *
 * This file currently implements the in-the-clear Keccak-f[1600] reference used
 * as the circuit's witness generator (see keccak_circuit.h).  The in-circuit
 * gate construction and the degree-16 round-match assert build on top of it.
 *
 * Clean-room from FIPS 202 (Sections 3.2.1-3.2.5, Algorithms 1-6).  The round
 * constants and rotation offsets are the public FIPS 202 values.
 */

#include "keccak_circuit.h"
#include "../core/keccak_wiring.h"
#include "../proof/circuit_highdeg.h"
#include <stdlib.h>
#include <string.h>

/* Round constants and rho offsets are the shared FIPS 202 wiring. */
#define KECCAK_RC voleith_keccak_rc
#define KECCAK_RHO voleith_keccak_rho

/* 64-bit left rotation; n in [0, 64).  n == 0 returns x unchanged (shifting a
 * 64-bit value by 64 is undefined). */
static uint64_t
rotl64(uint64_t x, unsigned int n)
{
    return n ? ((x << n) | (x >> (64u - n))) : x;
}

/* theta - FIPS 202 Algorithm 1.  Column parity folded back into every lane. */
static void
keccak_theta(uint64_t a[25])
{
    uint64_t c[5], d[5];

    for (unsigned int x = 0; x < 5; x++)
        c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
    for (unsigned int x = 0; x < 5; x++)
        d[x] = c[(x + 4u) % 5u] ^ rotl64(c[(x + 1u) % 5u], 1u);
    for (unsigned int y = 0; y < 5; y++)
        for (unsigned int x = 0; x < 5; x++)
            a[x + 5u * y] ^= d[x];
}

/* rho + pi - FIPS 202 Algorithms 2 and 3, combined.
 * pi: A'[x, y] = A[(x + 3y) mod 5, x]; with dest lane (y, (2x + 3y) mod 5):
 *   b[y + 5*((2x + 3y) % 5)] = rotl64(a[x + 5y], RHO[x + 5y]). */
static void
keccak_rho_pi(const uint64_t a[25], uint64_t b[25])
{
    for (unsigned int y = 0; y < 5; y++)
        for (unsigned int x = 0; x < 5; x++)
            b[y + 5u * ((2u * x + 3u * y) % 5u)] =
                rotl64(a[x + 5u * y], KECCAK_RHO[x + 5u * y]);
}

/* chi - FIPS 202 Algorithm 4.  The only nonlinear step (degree 2 per row). */
static void
keccak_chi(uint64_t a[25], const uint64_t b[25])
{
    for (unsigned int y = 0; y < 5; y++) {
        unsigned int base = 5u * y;
        for (unsigned int x = 0; x < 5; x++)
            a[base + x] = b[base + x] ^ ((~b[base + (x + 1u) % 5u]) &
                                         b[base + (x + 2u) % 5u]);
    }
}

void
voleith_keccak_f1600_round(uint64_t state[25], unsigned int round_idx)
{
    uint64_t b[25];

    keccak_theta(state);
    keccak_rho_pi(state, b);
    keccak_chi(state, b);
    state[0] ^= KECCAK_RC[round_idx]; /* iota - FIPS 202 Algorithm 6 */
}

void
voleith_keccak_f1600(uint64_t state[25])
{
    for (unsigned int r = 0; r < KECCAK_F1600_ROUNDS; r++)
        voleith_keccak_f1600_round(state, r);
}

/* ================================================================
 * Bit-level round (the wiring the degree-16 symbolic engine reuses)
 * ================================================================ */

/* State bit (x,y,z) index: the shared FIPS wiring (lane L = x+5y, bit 64*L+z). */
#define kbit voleith_keccak_bit

/* theta at the bit level: column parity C[x][z] = XOR over y; D[x][z] =
 * C[x-1][z] ^ C[x+1][z-1] (the z-1 is rho's +1 lane rotation); a ^= D. */
static void
theta_bits(const uint8_t in[1600], uint8_t out[1600])
{
    uint8_t c[5][64], d[5][64];

    for (unsigned int x = 0; x < 5; x++)
        for (unsigned int z = 0; z < 64; z++)
            c[x][z] = in[kbit(x, 0, z)] ^ in[kbit(x, 1, z)] ^
                      in[kbit(x, 2, z)] ^ in[kbit(x, 3, z)] ^ in[kbit(x, 4, z)];
    for (unsigned int x = 0; x < 5; x++)
        for (unsigned int z = 0; z < 64; z++)
            d[x][z] = c[(x + 4u) % 5u][z] ^ c[(x + 1u) % 5u][(z + 63u) % 64u];
    for (unsigned int x = 0; x < 5; x++)
        for (unsigned int y = 0; y < 5; y++)
            for (unsigned int z = 0; z < 64; z++)
                out[kbit(x, y, z)] = in[kbit(x, y, z)] ^ d[x][z];
}

/* rho + pi at the bit level: dest lane L' = y + 5*((2x+3y)%5) receives source
 * lane L = x+5y rotated left by RHO[L] (so out bit z = in bit (z-RHO[L])). */
static void
rho_pi_bits(const uint8_t in[1600], uint8_t out[1600])
{
    for (unsigned int y = 0; y < 5; y++)
        for (unsigned int x = 0; x < 5; x++) {
            unsigned int l = x + 5u * y;
            unsigned int lp = y + 5u * ((2u * x + 3u * y) % 5u);
            unsigned int r = KECCAK_RHO[l];
            for (unsigned int z = 0; z < 64; z++)
                out[64u * lp + z] = in[64u * l + ((z + 64u - r) % 64u)];
        }
}

/* chi at the bit level: per row (fixed y,z), a'_x = a_x ^ ((~a_{x+1}) & a_{x+2}),
 * bitwise over z. */
static void
chi_bits(const uint8_t in[1600], uint8_t out[1600])
{
    for (unsigned int y = 0; y < 5; y++)
        for (unsigned int z = 0; z < 64; z++)
            for (unsigned int x = 0; x < 5; x++)
                out[kbit(x, y, z)] =
                    in[kbit(x, y, z)] ^ ((in[kbit((x + 1u) % 5u, y, z)] ^ 1u) &
                                         in[kbit((x + 2u) % 5u, y, z)]);
}

void
voleith_keccak_f1600_round_bits(const uint8_t in[1600], uint8_t out[1600],
                                unsigned int round_idx)
{
    uint8_t t1[1600], t2[1600];

    theta_bits(in, t1);
    rho_pi_bits(t1, t2);
    chi_bits(t2, out);
    for (unsigned int z = 0; z < 64; z++) /* iota */
        out[kbit(0, 0, z)] ^= (uint8_t)((KECCAK_RC[round_idx] >> z) & 1u);
}

void
voleith_keccak_f1600_snapshots(const uint64_t in[25],
                               uint64_t snaps[KECCAK_D16_NSNAP][25])
{
    uint64_t s[25];

    memcpy(s, in, sizeof(s));
    memcpy(snaps[0], s, sizeof(s)); /* st0 = input */
    for (unsigned int seg = 0; seg < KECCAK_D16_NSEG; seg++) {
        for (unsigned int k = 0; k < KECCAK_D16_SEGMENT; k++)
            voleith_keccak_f1600_round(s, seg * KECCAK_D16_SEGMENT + k);
        memcpy(snaps[seg + 1u], s, sizeof(s));
    }
}

void
voleith_keccak_lanes_to_bytes(const uint64_t state[25], uint8_t out[200])
{
    for (unsigned int l = 0; l < KECCAK_STATE_LANES; l++)
        for (unsigned int b = 0; b < 8; b++)
            out[8u * l + b] = (uint8_t)(state[l] >> (8u * b));
}

void
voleith_keccak_bytes_to_lanes(const uint8_t in[200], uint64_t state[25])
{
    for (unsigned int l = 0; l < KECCAK_STATE_LANES; l++) {
        uint64_t v = 0;
        for (unsigned int b = 0; b < 8; b++)
            v |= (uint64_t)in[8u * l + b] << (8u * b);
        state[l] = v;
    }
}

/* ================================================================
 * Standalone Keccak-f[1600] permutation circuit (degree-16)
 * ================================================================ */

void
voleith_keccak_f1600_circuit(voleith_circuit_t *c)
{
    const size_t total = (size_t)KECCAK_D16_NSNAP * KECCAK_STATE_BITS;
    wire_id *w;

    if (!c)
        return;

    /* Declare the committed-state witness wires: state s bit b at wire
     * s*1600 + b, snapshot order.  The returned ids are sequential, but record
     * them so the round-match wire lists are explicit. */
    w = calloc(total, sizeof(wire_id));
    if (!w)
        return; /* add_witness not called; voleith_circuit_ok() stays as-is */
    for (size_t i = 0; i < total; i++)
        w[i] = voleith_circuit_add_witness(c);

    /* Segment g couples committed states g and g+1 (consecutive, hence a
     * contiguous 2*1600 wire range starting at g*1600). */
    for (unsigned int g = 0; g < KECCAK_D16_NSEG; g++)
        voleith_circuit_add_highdeg(c, VOLEITH_HIGHDEG_KECCAK_ROUNDMATCH,
                                    w + (size_t)g * KECCAK_STATE_BITS,
                                    2u * KECCAK_STATE_BITS, KECCAK_D16_DEGREE,
                                    g * KECCAK_D16_SEGMENT);

    free(w);
}

void
voleith_keccak_f1600_build_witness(
    const uint64_t in[25], uint8_t witness[KECCAK_CIRCUIT_WITNESS_BYTES])
{
    uint64_t snaps[KECCAK_D16_NSNAP][25];

    voleith_keccak_f1600_snapshots(in, snaps);
    for (unsigned int s = 0; s < KECCAK_D16_NSNAP; s++)
        voleith_keccak_lanes_to_bytes(snaps[s],
                                      witness + (size_t)s * KECCAK_STATE_BYTES);
}

/* ================================================================
 * I/O-wired permutation instance (for the K2 sponge)
 * ================================================================ */

void
voleith_keccak_f1600_perm_circuit(voleith_circuit_t *c,
                                  const wire_id in[KECCAK_STATE_BITS],
                                  wire_id out[KECCAK_STATE_BITS])
{
    const wire_id *snap[KECCAK_D16_NSNAP];
    wire_id *committed;
    wire_id *seg;
    size_t b;

    if (!c || !in || !out)
        return;

    /* snap[0] aliases the caller's input; snap[1..4] are committed states. */
    committed = malloc((size_t)KECCAK_PERM_COMMITTED_STATES *
                       KECCAK_STATE_BITS * sizeof(wire_id));
    seg = malloc((size_t)2u * KECCAK_STATE_BITS * sizeof(wire_id));
    if (!committed || !seg) {
        free(committed);
        free(seg);
        return; /* add_witness not reached; voleith_circuit_ok() stays as-is */
    }

    snap[0] = in;
    for (unsigned int s = 1; s < KECCAK_D16_NSNAP; s++) {
        wire_id *row = committed + (size_t)(s - 1u) * KECCAK_STATE_BITS;
        for (b = 0; b < KECCAK_STATE_BITS; b++)
            row[b] = voleith_circuit_add_witness(c);
        snap[s] = row;
    }

    /* Segment g couples snap[g] (ws[0..1599]) and snap[g+1] (ws[1600..3199]). */
    for (unsigned int g = 0; g < KECCAK_D16_NSEG; g++) {
        for (b = 0; b < KECCAK_STATE_BITS; b++) {
            seg[b] = snap[g][b];
            seg[KECCAK_STATE_BITS + b] = snap[g + 1u][b];
        }
        voleith_circuit_add_highdeg(c, VOLEITH_HIGHDEG_KECCAK_ROUNDMATCH, seg,
                                    2u * KECCAK_STATE_BITS, KECCAK_D16_DEGREE,
                                    g * KECCAK_D16_SEGMENT);
    }

    for (b = 0; b < KECCAK_STATE_BITS; b++)
        out[b] = snap[KECCAK_D16_NSNAP - 1u][b];

    free(committed);
    free(seg);
}

void
voleith_keccak_f1600_perm_build_witness(
    const uint8_t in_state[KECCAK_STATE_BYTES],
    uint8_t committed[KECCAK_PERM_WITNESS_BYTES])
{
    uint64_t lanes[25];
    uint64_t snaps[KECCAK_D16_NSNAP][25];

    voleith_keccak_bytes_to_lanes(in_state, lanes);
    voleith_keccak_f1600_snapshots(lanes, snaps);
    for (unsigned int s = 1; s < KECCAK_D16_NSNAP; s++)
        voleith_keccak_lanes_to_bytes(
            snaps[s], committed + (size_t)(s - 1u) * KECCAK_STATE_BYTES);
}
