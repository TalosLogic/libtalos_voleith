/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * keccak_wiring.h - FIPS 202 Keccak-f[1600] constants and bit-index wiring.
 *
 * Shared, arithmetic-agnostic Keccak wiring: the round constants, the rho
 * rotation offsets, and the state-bit index map.  Used by the in-the-clear
 * reference (circuits/keccak_circuit.c) and the degree-16 symbolic round-match
 * engine (proof/keccak_roundmatch.c) so both drive identical theta/rho/pi/chi
 * wiring from one source.  Clean-room from FIPS 202 (Sections 3.2.1-3.2.5).
 *
 * State layout (FIPS 202 Section 3.1): lane (x, y), x,y in [0,5), is index
 * L = x + 5*y of the 25-lane state; bit z in [0,64) of that lane is state bit
 * 64*L + z.
 */

#ifndef VOLEITH_KECCAK_WIRING_H
#define VOLEITH_KECCAK_WIRING_H

#include <stdint.h>

/* Permutation geometry (FIPS 202, Keccak-f[1600]). */
#define VOLEITH_KECCAK_F1600_ROUNDS 24u
#define VOLEITH_KECCAK_STATE_LANES 25u
#define VOLEITH_KECCAK_STATE_BITS 1600u
#define VOLEITH_KECCAK_STATE_BYTES 200u

/*
 * Degree-16 meet-in-the-middle geometry.
 *   SEGMENT  - rounds per committed segment (commit every 6th state).
 *   NSEG     - number of 6-round segments over the 24-round permutation.
 *   NSNAP    - committed states: st0, st6, st12, st18, st24 (NSEG + 1).
 *   FWD/BACK - the forward/backward round split within a segment (Round^4 vs
 *              Round^{-2}); FWD + BACK == SEGMENT.
 *   DEGREE   - the opening degree of the round-match (2^FWD).
 */
#define VOLEITH_KECCAK_D16_SEGMENT 6u
#define VOLEITH_KECCAK_D16_NSEG 4u
#define VOLEITH_KECCAK_D16_NSNAP 5u
#define VOLEITH_KECCAK_D16_FWD 4u
#define VOLEITH_KECCAK_D16_BACK 2u
#define VOLEITH_KECCAK_D16_DEGREE 16u

/* FIPS 202 round constants (Section 3.2.5, Algorithm 6). */
extern const uint64_t voleith_keccak_rc[24];

/* FIPS 202 rho rotation offsets (Section 3.2.2, Table 2), indexed [x + 5*y]. */
extern const unsigned int voleith_keccak_rho[25];

/* State bit (x,y,z) index: lane L = x + 5*y, bit 64*L + z. */
static inline unsigned int
voleith_keccak_bit(unsigned int x, unsigned int y, unsigned int z)
{
    return 64u * (x + 5u * y) + z;
}

#endif /* VOLEITH_KECCAK_WIRING_H */
