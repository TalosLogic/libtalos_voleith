/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * syndrome_eval.h - clear-domain check of a syndrome constraint (internal).
 *
 * NOT part of the public API.  The three circuit evaluators
 * (voleith_circuit_eval, voleith_gf8_circuit_eval, voleith_gf16_circuit_eval)
 * decode the index bits of a syndrome entry from their wire values and call
 * this to check s = M * e^T.
 */

#ifndef VOLEITH_SYNDROME_EVAL_H
#define VOLEITH_SYNDROME_EVAL_H

#include <stdint.h>

/*
 * Check s = M * e^T for the error vector e given by its support.
 *
 *   idx       t global bit indexes, each below 2^idx_bits.  An index at or
 *             above n0 * p selects no column.  Two equal indexes cancel.
 *   M         the (n0 - 1) circulant first rows, ceil(p / 8) bytes each, bit
 *             a of a row being bit a mod 8 of its byte a / 8.  The last block
 *             is the identity and is not stored.  NULL when n0 == 1.
 *   s         the p claimed syndrome bits, packed the same way.  Bits above
 *             p in the last byte are ignored.
 *
 * Requires t, idx_bits, p, n0 >= 1, idx_bits <= 31 and n0 * p <= UINT32_MAX,
 * which the circuit validators enforce.
 *
 * The indexes are secret (the opener's error positions).  No branch and no
 * memory address depends on them: each index is placed by a scan of the
 * whole error vector with a mask, and the products with the rows of M are
 * driven by the bits of M, which are public.  The work is about
 * t * min(n0 * p, 2^idx_bits) / 64 + ones(M) * p / 64 word operations.
 *
 * Returns 1 if s is the syndrome, 0 if it is not, -1 if an allocation
 * failed.
 */
int voleith_syndrome_eval(const uint32_t *idx, uint32_t t, uint32_t idx_bits,
                          uint32_t p, uint32_t n0, const uint8_t *M,
                          const uint8_t *s);

#endif /* VOLEITH_SYNDROME_EVAL_H */
