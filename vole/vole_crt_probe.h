/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * vole_crt_probe.h - harness-only prototypes for the internal CRT mask-layer
 * helpers.
 *
 * These functions are statics in vole_crt.c in every production build.  They
 * are exposed with external linkage ONLY in the tools/dudect core build (which
 * compiles vole_crt.c with -DVOLEITH_CRT_PROBE) so the T3.2 constant-time
 * timing harness (tools/dudect/targets_vole_crt_ct.c) can measure them in
 * isolation.  This header is NOT part of the public API and must not be
 * included by production code; doing so would not link outside the probe build.
 */

#ifndef VOLEITH_VOLE_CRT_PROBE_H
#define VOLEITH_VOLE_CRT_PROBE_H

#include "crt_paramvole.h"
#include "gf2x.h"

#include <stddef.h>
#include <stdint.h>

/* Free-XOR label fold (branches on the public G row; XORs the secret cols). */
void voleith_crt_label(uint8_t **cols, const gf2x_t *Grow, unsigned int n_delta,
                       size_t lambda_bytes, uint8_t *out);

/* Per-instance residues r_tilde_{m,i} mod M_i (secret cols in, via the CT
 * masked reduction). */
void voleith_crt_residues(const vcrt_paramvole_t *pv, uint8_t **cols, size_t lm,
                          gf2x_t *rtilde);

/* Recombine a mask share: Wtree . rtilde XOR Wgate . gatebits (secret in). */
void voleith_crt_combine(const vcrt_paramvole_t *pv, const gf2x_t *rtilde,
                         const uint64_t *gatebits, unsigned int lambda,
                         uint8_t *out);

/* Row-wise CRT lift of one witness row through Wcrt (secret cols in). */
void voleith_crt_lift_row(const vcrt_paramvole_t *pv, uint8_t **cols,
                          size_t row, size_t lambda_bytes, uint8_t *out);

#endif /* VOLEITH_VOLE_CRT_PROBE_H */
