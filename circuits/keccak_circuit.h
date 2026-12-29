/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * keccak_circuit.h - Keccak-f[1600] as a GF(2) (bit-level) circuit
 *
 * Net-new GF(2) circuit for FIPS 202 (SHA-3 / SHAKE).  The permutation is the
 * nonlinear core; the sponge and the SHAKE/SHA-3 functions layer on top (K2).
 *
 * Degree-16 commitment strategy (the reason this is a dedicated circuit rather
 * than a plain AND/XOR netlist):
 *
 *   A Keccak round R = iota . chi . pi . rho . theta is degree 2 (only chi is
 *   nonlinear; theta/rho/pi are GF(2)-linear and iota is a public-constant XOR).
 *   Committing every round's state as witness would keep the proof at degree 2
 *   but is far too large to be usable in VOLE-in-the-Head.  Instead we commit
 *   only every 6th state (st0, st6, st12, st18, st24) and, per 6-round segment,
 *   prove the meet-in-the-middle relation
 *
 *       Round^4(st_i) == Round^{-2}(st_{i+6})
 *
 *   which meets at the intermediate state st_{i+4}.  Round^4 has degree 2^4 = 16
 *   forward; Round^{-2} has degree 3^2 = 9 backward (chi^{-1} is degree 3).  The
 *   4-forward / 2-backward split minimizes the maximum degree (16), and the
 *   proof opens at that degree via the degree-d QuickSilver engine
 *   (16 <= VOLEITH_QS_D_MAX); the circuit declares it with
 *   voleith_circuit_set_max_qs_degree(c, 16).  Committing 5 states instead of 25
 *   is the ~75% reduction in committed state.
 *
 * This header's first layer (below) is the in-the-clear Keccak-f[1600]
 * reference: the witness generator for this circuit.  Exactly as the AES circuit
 * module computes AES in the clear (voleith_aes128_norm_gf8_build_witness) to
 * fill its
 * committed wire values, the Keccak circuit computes the permutation in the
 * clear to fill the committed state bits and the intra-segment states the
 * degree-16 coefficient accumulation reads.  It is clean-room from FIPS 202;
 * ichor's sponge KATs and the public Keccak-f[1600] permutation vector are the
 * dev-time oracle only (not a runtime dependency).
 *
 * State layout (FIPS 202 Section 3.1): the 1600-bit state is 25 lanes of 64
 * bits.  Lane (x, y), x,y in [0,5), is stored at index L = x + 5*y of a
 * uint64_t[25]; bit z in [0,64) of that lane is bit (64*L + z) of the state
 * string, i.e. (state[L] >> z) & 1.  The 200-byte serialization is little-endian
 * per lane: byte (8*L + b) = (state[L] >> (8*b)) & 0xff.
 */

#ifndef VOLEITH_KECCAK_CIRCUIT_H
#define VOLEITH_KECCAK_CIRCUIT_H

#include "../core/keccak_wiring.h"
#include "../proof/circuit.h"
#include <stdint.h>
#include <stddef.h>

/* Permutation / degree-16 geometry constants (VOLEITH_KECCAK_F1600_ROUNDS,
 * KECCAK_STATE_*, KECCAK_D16_*) and the shared wiring come from
 * core/keccak_wiring.h. */

/* ================================================================
 * In-the-clear Keccak-f[1600] reference (the witness generator)
 * ================================================================ */

/*
 * One Keccak-f[1600] round applied in place: theta, then rho+pi, then chi, then
 * iota with round constant RC[round_idx].  round_idx in [0, 24).
 */
void voleith_keccak_f1600_round(uint64_t state[25], unsigned int round_idx);

/*
 * The full 24-round Keccak-f[1600] permutation applied in place.  Equivalent to
 * voleith_keccak_f1600_round for round_idx = 0..23 in order.
 */
void voleith_keccak_f1600(uint64_t state[25]);

/*
 * One Keccak-f[1600] round at the single-bit level: in / out are 1600 bytes,
 * one byte per state bit (0/1), bit (x,y,z) at index 64*(x+5*y) + z (FIPS
 * order).  Structurally identical to voleith_keccak_f1600_round but expressed
 * per bit; this is the exact wiring the degree-16 symbolic round-match engine
 * reuses (theta/rho/pi/chi/iota at the bit granularity).  in and out must not
 * alias.
 */
void voleith_keccak_f1600_round_bits(const uint8_t in[1600], uint8_t out[1600],
                                     unsigned int round_idx);

/*
 * Run the permutation on `in` and capture the committed states for the
 * degree-16 strategy.  snaps[0] = in (st0), snaps[k] = state after 6*k rounds,
 * so snaps[VOLEITH_KECCAK_D16_NSEG] (= snaps[4]) is the full permutation output (st24).
 * `in` is not modified.
 */
void
voleith_keccak_f1600_snapshots(const uint64_t in[25],
                               uint64_t snaps[VOLEITH_KECCAK_D16_NSNAP][25]);

/*
 * Serialize the 25-lane state to its 200-byte little-endian-per-lane form, and
 * the inverse.  This is the byte order FIPS 202 absorbs/squeezes in (and the
 * order the committed state bits are laid out in the witness).
 */
void voleith_keccak_lanes_to_bytes(const uint64_t state[25], uint8_t out[200]);
void voleith_keccak_bytes_to_lanes(const uint8_t in[200], uint64_t state[25]);

/* ================================================================
 * Standalone Keccak-f[1600] permutation circuit (degree-16)
 * ================================================================ */

/*
 * Witness byte length for voleith_keccak_f1600_circuit: the VOLEITH_KECCAK_D16_NSNAP
 * committed states, each VOLEITH_KECCAK_STATE_BYTES, serialized in snapshot order.
 * Each state is byte-aligned (1600 bits = 200 bytes), so committed state s
 * occupies witness bytes [s*200, s*200+200).
 */
#define VOLEITH_KECCAK_CIRCUIT_WITNESS_BYTES                                   \
    (VOLEITH_KECCAK_D16_NSNAP * VOLEITH_KECCAK_STATE_BYTES)

/*
 * Build the standalone Keccak-f[1600] permutation circuit.  Declares the
 * VOLEITH_KECCAK_D16_NSNAP committed states as witness wires (NSNAP*1600 wires, snapshot
 * order: committed state s bit b is witness wire s*1600 + b, with bit b in FIPS
 * order 64*lane + z) and registers the VOLEITH_KECCAK_D16_NSEG degree-16 round-match
 * constraints (segment g couples committed states g and g+1).  No instance wires
 * or output binding: the caller (e.g. the K2 sponge) binds st0 / st24 as needed.
 * On an allocation failure nothing is added and voleith_circuit_ok() returns 0
 * from then on.
 */
void voleith_keccak_f1600_circuit(voleith_circuit_t *c);

/*
 * Fill the witness for voleith_keccak_f1600_circuit given the permutation input
 * `in` (25 lanes): runs the permutation and serializes the NSNAP committed
 * states (st0, st6, st12, st18, st24) in order.  `in` is not modified.
 */
void voleith_keccak_f1600_build_witness(
    const uint64_t in[25],
    uint8_t witness[VOLEITH_KECCAK_CIRCUIT_WITNESS_BYTES]);

/* ================================================================
 * I/O-wired permutation instance (for the K2 sponge)
 * ================================================================ */

/*
 * The standalone circuit above commits all VOLEITH_KECCAK_D16_NSNAP states (st0..st24)
 * and is self-contained.  A sponge instead chains many permutations and must
 * feed each one a derived input state (the previous output XOR an absorbed
 * message block) and read its output.  This variant exposes that I/O: st0 is
 * supplied by the caller as VOLEITH_KECCAK_STATE_BITS input wires (witness, instance,
 * const, or XOR-gate outputs - the degree-16 round-match sink reads any wire's
 * degree-1 line), and st24 is returned as VOLEITH_KECCAK_STATE_BITS output wires.
 */

/* Committed states per I/O-wired permutation: st6, st12, st18, st24 (st0 is the
 * caller-supplied input, not committed here). */
#define VOLEITH_KECCAK_PERM_COMMITTED_STATES                                   \
    (VOLEITH_KECCAK_D16_NSNAP - 1u) /* 4 */
#define VOLEITH_KECCAK_PERM_WITNESS_BYTES                                      \
    (VOLEITH_KECCAK_PERM_COMMITTED_STATES *                                    \
     VOLEITH_KECCAK_STATE_BYTES) /* 800 */

/*
 * Wire one Keccak-f[1600] permutation into the circuit.  `in` is the st0 input
 * (VOLEITH_KECCAK_STATE_BITS wire ids, FIPS bit order).  Commits st6/st12/st18/st24 as
 * witness wires and adds the VOLEITH_KECCAK_D16_NSEG degree-16 round-match constraints
 * (segment 0 couples `in` and st6, ..., segment 3 couples st18 and st24).
 * Writes the committed st24 wire ids into `out`.  On a NULL `in` or `out` or an
 * allocation failure nothing is added, `out` is filled with
 * VOLEITH_WIRE_ID_INVALID and voleith_circuit_ok() returns 0 from then on.
 */
void voleith_keccak_f1600_perm_circuit(
    voleith_circuit_t *c, const voleith_wire_id in[VOLEITH_KECCAK_STATE_BITS],
    voleith_wire_id out[VOLEITH_KECCAK_STATE_BITS]);

/*
 * Fill the VOLEITH_KECCAK_PERM_WITNESS_BYTES committed-state bytes for one I/O-wired
 * permutation given the clear input state `in_state` (200 bytes): runs the
 * permutation and serializes st6, st12, st18, st24 in that order.
 */
void voleith_keccak_f1600_perm_build_witness(
    const uint8_t in_state[VOLEITH_KECCAK_STATE_BYTES],
    uint8_t committed[VOLEITH_KECCAK_PERM_WITNESS_BYTES]);

#endif /* VOLEITH_KECCAK_CIRCUIT_H */
