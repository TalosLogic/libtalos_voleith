/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * prover_ct_probe.h - harness-only entry points to static prover loops.
 *
 * The functions below are defined only when the prover sources are compiled
 * with -DVOLEITH_PROVER_PROBE, which the tools/dudect core build does and no
 * production build does.  Each one calls a static loop of a prover so that
 * tools/dudect/targets_prover_ct.c can time it on its own.  This header is
 * not part of the public API and production code must not include it.
 */

#ifndef VOLEITH_PROVER_CT_PROBE_H
#define VOLEITH_PROVER_CT_PROBE_H

#include "circuit.h"

#include <stddef.h>
#include <stdint.h>

/* GF(2) prover (prover.c).  The transpose returns a calloc'd buffer. */
uint8_t *voleith_probe_transpose_bit(const uint8_t **V, unsigned int lambda,
                                     unsigned int nb, size_t n_cols);
void voleith_probe_sum_poly_cols_bit(uint8_t *out, uint8_t *tmp,
                                     const uint8_t *V_T, unsigned int lambda,
                                     unsigned int nb, size_t start_col,
                                     unsigned int count);
void voleith_probe_syn_setup_facbuf_bit(uint8_t *facbuf,
                                        const voleith_wire_id *idx, uint32_t k,
                                        unsigned int w, const uint8_t *tags,
                                        const uint8_t *bits, const uint8_t *one,
                                        unsigned int nb);

/* GF(2^8) prover (gf8_prover.c).  V_T holds n_cols * nb bytes. */
void voleith_probe_transpose_gf8(const uint8_t **V, uint8_t *V_T,
                                 unsigned int lambda, unsigned int nb,
                                 size_t n_cols);
void voleith_probe_sum_poly_cols_gf8(uint8_t *out, uint8_t *tmp,
                                     const uint8_t *V_T, unsigned int lambda,
                                     unsigned int nb, size_t start_col,
                                     unsigned int count);

/* GF(2^16) prover (gf16_prover.c).  V_T holds n_cols * nb bytes. */
void voleith_probe_transpose_gf16(const uint8_t **V, uint8_t *V_T,
                                  unsigned int lambda, unsigned int nb,
                                  size_t n_cols);
void voleith_probe_sum_poly_cols_gf16(uint8_t *out, uint8_t *tmp,
                                      const uint8_t *V_T, unsigned int lambda,
                                      unsigned int nb, size_t start_col,
                                      unsigned int count);

#endif /* VOLEITH_PROVER_CT_PROBE_H */
