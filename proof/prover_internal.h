/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * prover_internal.h - Test-only seam into the GF(2) prover.
 *
 * The function declared here is voleith_qs_prove_crt EXCEPT that it does
 * not reject a witness that violates a circuit constraint:
 * voleith_circuit_eval returning 0 is allowed to proceed, while an error
 * (eval < 0) is still rejected.
 *
 * It exists so that a soundness test can give the verifier a proof MADE
 * from a violating witness (a Keccak state that is not the permutation of
 * the one before it, say) and confirm that the verifier rejects it.  The
 * public prover refuses such a witness, which is right for production and
 * hides the verifier's own check from a black-box test: a bit changed in
 * the d of an honest proof is rejected whatever the circuit is.
 *
 * NOT part of the public API.  No production code path calls it.
 */

#ifndef VOLEITH_PROVER_INTERNAL_H
#define VOLEITH_PROVER_INTERNAL_H

#include "circuit.h"
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Like voleith_qs_prove_crt, but does not reject a constraint-violating
 * witness (eval == 0 proceeds; eval < 0 still fails). */
int voleith_qs_prove_crt_unchecked(const voleith_circuit_t *circuit,
                                   const uint8_t *witness,
                                   const uint8_t *instance, unsigned int lambda,
                                   const uint8_t *u, const uint8_t **V,
                                   const uint8_t *ubar, const uint8_t *vbar,
                                   const uint8_t *chall_2, uint8_t *d_out,
                                   uint8_t *const *a_out);

#ifdef __cplusplus
}
#endif

#endif /* VOLEITH_PROVER_INTERNAL_H */
