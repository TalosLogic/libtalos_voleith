/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * test_keccak_circuit.c - in-the-clear Keccak-f[1600] reference
 *
 * Validates the witness-generator layer of the Keccak GF(2) circuit:
 *   1: Keccak-f[1600] on the all-zero state matches the public permutation KAT.
 *   2: snapshots capture the committed states and the last equals the full
 *      permutation output (st24).
 *   3: lane <-> byte serialization round-trips and is little-endian per lane.
 *   4: the standalone permutation circuit's shape (committed-state wires,
 *      round-match constraints, qs_degree) and build_witness match the
 *      snapshots.
 */

#include "keccak_circuit.h"
#include "circuit.h"
#include "circuit_highdeg.h"
#include <stdio.h>
#include <string.h>

static int test_count = 0;
static int pass_count = 0;

static void
check(const char *name, int cond)
{
    test_count++;
    if (cond)
        pass_count++;
    else
        printf("  FAIL: %s\n", name);
}

/*
 * Public known-answer vector: Keccak-f[1600] applied to the all-zero state
 * (XKCP TestVectors/KeccakF-1600, first permutation), lanes as 64-bit
 * little-endian values indexed L = x + 5*y.
 */
static const uint64_t KECCAK_ZERO_STATE_KAT[25] = {
    0xF1258F7940E1DDE7ULL, 0x84D5CCF933C0478AULL, 0xD598261EA65AA9EEULL,
    0xBD1547306F80494DULL, 0x8B284E056253D057ULL, 0xFF97A42D7F8E6FD4ULL,
    0x90FEE5A0A44647C4ULL, 0x8C5BDA0CD6192E76ULL, 0xAD30A6F71B19059CULL,
    0x30935AB7D08FFC64ULL, 0xEB5AA93F2317D635ULL, 0xA9A6E6260D712103ULL,
    0x81A57C16DBCF555FULL, 0x43B831CD0347C826ULL, 0x01F22F1A11A5569FULL,
    0x05E5635A21D9AE61ULL, 0x64BEFEF28CC970F2ULL, 0x613670957BC46611ULL,
    0xB87C5A554FD00ECBULL, 0x8C3EE88A1CCF32C8ULL, 0x940C7922AE3A2614ULL,
    0x1841F924A2C509E4ULL, 0x16F53526E70465C2ULL, 0x75F644E97F30A13BULL,
    0xEAF1FF7B5CECA249ULL,
};

static void
test_permutation_kat(void)
{
    uint64_t state[25];

    memset(state, 0, sizeof(state));
    voleith_keccak_f1600(state);
    check("Keccak-f[1600] on zero state matches public KAT",
          memcmp(state, KECCAK_ZERO_STATE_KAT, sizeof(state)) == 0);
}

static void
test_snapshots(void)
{
    uint64_t in[25];
    uint64_t snaps[VOLEITH_KECCAK_D16_NSNAP][25];
    uint64_t full[25];

    /* A non-trivial, deterministic input. */
    for (unsigned int l = 0; l < 25; l++)
        in[l] = 0x0101010101010101ULL * (l + 1u);

    voleith_keccak_f1600_snapshots(in, snaps);

    check("snapshots: st0 is the unmodified input",
          memcmp(snaps[0], in, sizeof(in)) == 0);

    memcpy(full, in, sizeof(full));
    voleith_keccak_f1600(full);
    check("snapshots: st24 equals the full permutation output",
          memcmp(snaps[VOLEITH_KECCAK_D16_NSEG], full, sizeof(full)) == 0);

    /* Each committed state equals 6 rounds applied to the previous one. */
    int seg_ok = 1;
    for (unsigned int seg = 0; seg < VOLEITH_KECCAK_D16_NSEG; seg++) {
        uint64_t s[25];
        memcpy(s, snaps[seg], sizeof(s));
        for (unsigned int k = 0; k < VOLEITH_KECCAK_D16_SEGMENT; k++)
            voleith_keccak_f1600_round(s, seg * VOLEITH_KECCAK_D16_SEGMENT + k);
        if (memcmp(s, snaps[seg + 1u], sizeof(s)) != 0)
            seg_ok = 0;
    }
    check("snapshots: each committed state is 6 rounds from the previous",
          seg_ok);
}

static void
test_byte_lane_roundtrip(void)
{
    uint64_t state[25], back[25];
    uint8_t bytes[200];

    memcpy(state, KECCAK_ZERO_STATE_KAT, sizeof(state));
    voleith_keccak_lanes_to_bytes(state, bytes);
    voleith_keccak_bytes_to_lanes(bytes, back);
    check("byte<->lane round-trip is the identity",
          memcmp(state, back, sizeof(state)) == 0);

    /* Lane 0 is little-endian: byte b is bits [8b, 8b+8) of lane 0. */
    int le_ok = 1;
    for (unsigned int b = 0; b < 8; b++)
        if (bytes[b] != (uint8_t)(KECCAK_ZERO_STATE_KAT[0] >> (8u * b)))
            le_ok = 0;
    check("lane 0 serializes little-endian", le_ok);
}

static void
test_circuit_shape(void)
{
    voleith_circuit_t *c = voleith_circuit_new();
    voleith_keccak_f1600_circuit(c);

    check("circuit: committed-state witness wire count",
          voleith_circuit_witness_count(c) ==
              (size_t)VOLEITH_KECCAK_D16_NSNAP * VOLEITH_KECCAK_STATE_BITS);
    check("circuit: one round-match per segment",
          voleith_circuit_highdeg_count(c) == VOLEITH_KECCAK_D16_NSEG);
    check("circuit: qs_degree == 16", voleith_circuit_qs_degree(c) == 16u);
    check("circuit: builder did not fail", voleith_circuit_ok(c));
    voleith_circuit_free(c);

    /* build_witness serializes the committed states in snapshot order. */
    uint64_t in[25], snaps[VOLEITH_KECCAK_D16_NSNAP][25];
    for (unsigned int l = 0; l < 25; l++)
        in[l] = 0x0706050403020100ULL ^ ((uint64_t)(l + 1u) << 32);
    voleith_keccak_f1600_snapshots(in, snaps);

    uint8_t witness[VOLEITH_KECCAK_CIRCUIT_WITNESS_BYTES];
    voleith_keccak_f1600_build_witness(in, witness);

    int layout_ok = 1;
    for (unsigned int s = 0; s < VOLEITH_KECCAK_D16_NSNAP; s++) {
        uint64_t got[25];
        voleith_keccak_bytes_to_lanes(
            witness + (size_t)s * VOLEITH_KECCAK_STATE_BYTES, got);
        if (memcmp(got, snaps[s], sizeof(got)) != 0)
            layout_ok = 0;
    }
    check("circuit: build_witness matches committed snapshots", layout_ok);
}

static void
lanes_to_bits(const uint64_t lanes[25], uint8_t bits[1600])
{
    for (unsigned int l = 0; l < 25; l++)
        for (unsigned int z = 0; z < 64; z++)
            bits[64u * l + z] = (uint8_t)((lanes[l] >> z) & 1u);
}

/* The bit-level round (the wiring the degree-16 engine reuses) must match the
 * lane-level round bit-for-bit, across all 24 rounds. */
static void
test_bit_round(void)
{
    uint64_t lanes[25];
    uint8_t bits[1600], obits[1600], expect[1600];

    for (unsigned int l = 0; l < 25; l++)
        lanes[l] = 0x0123456789ABCDEFULL * (l + 1u) ^ ((uint64_t)l << 17);
    lanes_to_bits(lanes, bits);

    int ok = 1;
    for (unsigned int r = 0; r < VOLEITH_KECCAK_F1600_ROUNDS; r++) {
        voleith_keccak_f1600_round(lanes, r);
        voleith_keccak_f1600_round_bits(bits, obits, r);
        memcpy(bits, obits, sizeof(bits));
        lanes_to_bits(lanes, expect);
        if (memcmp(bits, expect, sizeof(bits)) != 0)
            ok = 0;
    }
    check("bit-level round matches lane-level over 24 rounds", ok);
}

int
main(void)
{
    printf("test_keccak_circuit: in-the-clear Keccak-f[1600] reference\n");

    test_permutation_kat();
    test_snapshots();
    test_byte_lane_roundtrip();
    test_circuit_shape();
    test_bit_round();

    printf("  %d / %d passed\n", pass_count, test_count);
    return (pass_count == test_count) ? 0 : 1;
}
