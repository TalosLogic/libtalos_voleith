/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * circuit_syndrome.h - base GF(2) stack QC-MDPC syndrome constraint sink
 * (internal).
 *
 * NOT part of the public circuit API (circuit.h).  This is the base-GF(2)
 * analogue of the GF(2^8) voleith_gf8_syndrome_entry_t / voleith_gf8_assert_syndrome
 * machinery: a dedicated side-table (kept separate from the generic high-degree
 * sink in circuit_highdeg.h, whose uint32_t aux has no room for the public
 * matrix M or the QC-MDPC params) that asserts the designated-opener syndrome
 *
 *     s = M * e^T
 *
 * over committed bit wires.  M is the public circulant matrix (systematic form,
 * implicit-identity last block not stored); e is the sparse error vector given
 * as t support indices, each idx_bits = ceil(log2 n) bits MSB-first; s is the p
 * public syndrome bits.
 *
 * The constraint opens at QuickSilver degree idx_bits; registering one raises
 * the circuit's qs_degree to idx_bits via voleith_circuit_set_max_qs_degree.
 * The coefficient builder (prover) and evaluator (verifier) live in prover.c /
 * verifier.c and reuse the qs_highdeg.h degree-d arithmetic over the base per-
 * bit line L_w(X) = tag[w] + bit[w]*X (no gf8 byte_combine of 8 sub-bit tags).
 *
 * Shared bit pool layout per entry (indices into the pool returned by
 * voleith_circuit_syndrome_bit_wires):
 *   pool[idx_off + k*idx_bits + b]   MSB-first bit b of support index g_k
 *   pool[s_off + j]                  syndrome bit s_j (public / instance)
 */

#ifndef VOLEITH_CIRCUIT_SYNDROME_H
#define VOLEITH_CIRCUIT_SYNDROME_H

#include "circuit.h"
#include <stddef.h>
#include <stdint.h>

/*
 * One syndrome constraint.  The t*idx_bits support bit wires and the p syndrome
 * bit wires are stored contiguously in the circuit's shared syndrome bit pool at
 * idx_off / s_off.  M is a private owned copy of the public circulant matrix:
 * (n0-1) blocks of block_bytes = ceil(p/8) each (the first row of each circulant
 * block), exactly the buffer voleith_rs_opener_argus_syndrome() consumes.
 */
typedef struct {
    size_t idx_off;    /* pool offset of the t*idx_bits support bit wires */
    size_t s_off;      /* pool offset of the p syndrome bit wires         */
    uint32_t t;        /* support weight                                  */
    uint32_t idx_bits; /* bits per global index = ceil(log2 n)            */
    uint32_t p;        /* circulant block length (syndrome bit count)     */
    uint32_t n0;       /* number of circulant blocks; n = n0 * p          */
    const uint8_t *M;  /* owned copy: (n0-1) * block_bytes                 */
    size_t m_bytes;    /* length of the M copy                            */
} voleith_syndrome_entry_bit_t;

/*
 * Register a syndrome constraint over the committed bit wires: idx_bit_wires are
 * the t*idx_bits support bits (MSB-first per index), s_bit_wires are the p
 * syndrome bits, each of which MUST be public (an instance wire, a constant,
 * or XOR / NOT gates over public wires; voleith_circuit_validate refuses a
 * committed one).  t, idx_bits, p, n0 are the QC-MDPC params; M is the public
 * circulant matrix ((n0-1)*ceil(p/8) bytes; NULL only when n0 == 1).  Copies M,
 * grows the side-table and bit pool, and raises qs_degree to idx_bits.  On any
 * allocation failure or invalid argument the circuit's alloc_ok flag is cleared
 * (callers check voleith_circuit_ok()).
 */
void voleith_assert_syndrome_bit(voleith_circuit_t *c,
                                 const voleith_wire_id *idx_bit_wires,
                                 const voleith_wire_id *s_bit_wires, uint32_t t,
                                 uint32_t idx_bits, uint32_t p, uint32_t n0,
                                 const uint8_t *M);

/* Number of syndrome constraints. */
size_t voleith_circuit_syndrome_bit_count(const voleith_circuit_t *c);

/* The syndrome constraint table (voleith_circuit_syndrome_bit_count() entries). */
const voleith_syndrome_entry_bit_t *
voleith_circuit_syndrome_bit_constraints(const voleith_circuit_t *c);

/* The shared bit-wire pool each entry's idx_off / s_off indexes into. */
const voleith_wire_id *
voleith_circuit_syndrome_bit_wires(const voleith_circuit_t *c);

/*
 * Test-only mode flag (defined in prover.c, shared with verifier.c).  0 = the
 * collapsed production accumulator; nonzero = the reference (pre-collapse)
 * accumulator.  The verdict cross-check test runs both and asserts identical
 * accept/reject.  Never set outside tests.  Mirrors voleith_gf8_syndrome_ref_mode.
 */
extern int voleith_syndrome_bit_ref_mode;

#endif /* VOLEITH_CIRCUIT_SYNDROME_H */
