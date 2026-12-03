/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * vole_crt.h - FAEST v3 CRT-based VOLE commitment and reconstruction
 * (spec Section 6, Figs 6.2 / 6.3).
 *
 * The v3 VOLE layer: it extends the v2 small-VOLE machinery (BAVC +
 * ConvertToVOLE, in vole/convert.c) with the CRT-based mask commitments and
 * the KOS-style free-XOR gate masking.  It consumes the per-parameter-set
 * CRT tables (moduli + F/G/Wtree/Wgate) through a const vcrt_paramvole_t
 * supplied by the proof layer (via proof/crt_params.h); crt/ sits below
 * vole/, so this module depends only downward and never on proof.h.
 *
 * Built in blocks: this header starts with H5 (the new domain-separated
 * gate-label hash); VOLECommit and VOLEReconstruct are added alongside.
 */

#ifndef VOLEITH_VOLE_CRT_H
#define VOLEITH_VOLE_CRT_H

#include <stddef.h>
#include <stdint.h>

#include "crt_paramvole.h"
#include "vc.h"

/*
 * H5 (spec Section 3, instance 5):
 *   H5(iv, e, L) := SHAKE(iv || BitDec(e, 32) || L || 0x05, nmask)
 * the domain-separated hash applied to free-XOR gate labels.  `iv` is 16
 * bytes; `e` is the gate index, absorbed as a 32-bit little-endian word
 * (= BitDec(e, 32)); `label` is the lambda-bit label L (lambda/8 bytes);
 * the domain separator byte 0x05 follows.  SHAKE128 is used at lambda=128,
 * SHAKE256 otherwise (matching the other FAEST hash instances).
 *
 * Writes ceil(nmask/8) bytes to `out`; the unused high bits of the final
 * byte are cleared, so `out` holds exactly the nmask output bits.
 */
void voleith_crt_h5(unsigned int lambda, const uint8_t iv[16], uint32_t e,
                    const uint8_t *label, unsigned int nmask, uint8_t *out);

/*
 * FAEST.VOLECommit (spec Fig 6.2), serial.  Produces the v3 small VOLEs plus
 * the CRT-based mask commitments and the free-XOR gate masking for one
 * parameter set.  The vc params `vcp` and CRT tables `pv` must describe the
 * same v3 set (same tau / k); the proof layer fetches `pv` via
 * proof/crt_params.h.  `ell` is the witness length in bits; the full VOLE
 * length is ell_hat = ell + nmask * d0 (d0 = pv->tables.k).  `nmask` is the
 * number of CRT masks (= dzk + 3); `nmult = pv->assembled.nmult`.
 *
 * All field elements (V rows, ubar, vbar) are lambda-bit, lambda/8 bytes.
 * Caller allocates every output:
 *   bavc  : BAVC commit state, for voleith_bavc_open; free with
 *           voleith_bavc_free (holds the GGM tree / secret seeds).
 *   com   : 2*lambda/8
 *   c     : (tau-1) * ceil(ell/8)          witness corrections (ell bits)
 *   cmult : nmask * ceil(nmult/8)          gate correction bits
 *   u     : ceil(ell/8)                    witness u
 *   V     : ell pointers, each lambda/8    CRT-lifted witness tags
 *   ubar  : nmask * (lambda/8)             mask values
 *   vbar  : nmask * (lambda/8)             mask v-shares
 * Returns 0 on success, -1 on error.
 */
int voleith_vole_commit_crt(const voleith_vc_params_t *vcp,
                            const vcrt_paramvole_t *pv, unsigned int lambda,
                            const uint8_t *root_seed, const uint8_t iv[16],
                            size_t ell, unsigned int nmask,
                            voleith_bavc_t *bavc, uint8_t *com, uint8_t *c,
                            uint8_t *cmult, uint8_t *u, uint8_t **V,
                            uint8_t *ubar, uint8_t *vbar);

/*
 * As voleith_vole_commit_crt, with a threading context: threads the BAVC
 * leaf-commitment loop (and the per-instance ConvertToVOLE) across tctx->pool.
 * The commit outputs are bit-identical to the serial call at any worker count;
 * voleith_vole_commit_crt is the tctx == NULL special case.  tctx may carry the
 * prover's preallocated per-worker scratch (voleith_threadctx_scratch_init);
 * without it the threaded paths fall back to local per-worker allocation.
 */
int voleith_vole_commit_crt_ex(const voleith_vc_params_t *vcp,
                               const vcrt_paramvole_t *pv, unsigned int lambda,
                               const uint8_t *root_seed, const uint8_t iv[16],
                               size_t ell, unsigned int nmask,
                               voleith_bavc_t *bavc, uint8_t *com, uint8_t *c,
                               uint8_t *cmult, uint8_t *u, uint8_t **V,
                               uint8_t *ubar, uint8_t *vbar,
                               const voleith_threadctx_t *tctx);

/*
 * FAEST.VOLEReconstruct (spec Fig 6.3), serial.  The verifier-side mirror of
 * voleith_vole_commit_crt: from a BAVC opening, the challenge indices
 * `i_delta` (one per instance, the Delta_i), and the prover's corrections
 * `c` / `cmult`, it reconstructs Q, the mask q-shares, Delta and com.  Same
 * `ell` / `nmask` / sizing as the commit.
 *
 * Caller allocates every output:
 *   com   : 2*lambda/8                     reconstructed commitment
 *   Q     : ell pointers, each lambda/8    CRT-lifted witness q-tags
 *   qbar  : nmask * (lambda/8)             mask q-shares
 *   delta : lambda/8                       Delta = ToField(Wcrt . Delta')
 * Returns 0 on success, -1 on error (bad opening / decode).
 */
int voleith_vole_reconstruct_crt(
    const voleith_vc_params_t *vcp, const vcrt_paramvole_t *pv,
    unsigned int lambda, const voleith_bavc_opening_t *opening,
    const size_t *i_delta, const uint8_t iv[16], size_t ell, unsigned int nmask,
    const uint8_t *c, const uint8_t *cmult, uint8_t *com, uint8_t **Q,
    uint8_t *qbar, uint8_t *delta);

/*
 * As voleith_vole_reconstruct_crt, with a threading context: threads the BAVC
 * reconstruct leaf-commitment loop across tctx->pool.  Output bit-identical to
 * the serial call at any worker count; voleith_vole_reconstruct_crt is the
 * tctx == NULL case.
 */
int voleith_vole_reconstruct_crt_ex(
    const voleith_vc_params_t *vcp, const vcrt_paramvole_t *pv,
    unsigned int lambda, const voleith_bavc_opening_t *opening,
    const size_t *i_delta, const uint8_t iv[16], size_t ell, unsigned int nmask,
    const uint8_t *c, const uint8_t *cmult, uint8_t *com, uint8_t **Q,
    uint8_t *qbar, uint8_t *delta, const voleith_threadctx_t *tctx);

#endif /* VOLEITH_VOLE_CRT_H */
