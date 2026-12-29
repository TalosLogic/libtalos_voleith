/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * crt_params.h - proof-layer bridge to the CRT paramVOLE data.
 *
 * Maps the public param-set id (voleith_param_set_id_t, proof layer) onto the
 * CRT engine's set enum (vcrt_set_t) and the compiled-in paramVOLE bundle.
 * This bridge lives in the proof layer because it depends on both proof.h and
 * crt_paramvole.h; the crt layer carries no proof-layer dependency.  The v3
 * (vole_kind == VOLEITH_VOLE_V3_CRT) commit / reconstruct path uses it to
 * fetch the moduli + assembled tables for a param set, keeping BAVC, VOLE and
 * CRT on the same tau: a v3 params struct carries the v3 tau (e.g. 17 for
 * EM-128f), voleith_params_set_id maps it to the id, and this selects the
 * matching CRT tables (also built at that tau).
 */

#ifndef VOLEITH_PROOF_CRT_PARAMS_H
#define VOLEITH_PROOF_CRT_PARAMS_H

#include "crt_paramvole.h"
#include "proof.h"

/*
 * Map a public param-set id to the CRT engine's set enum.  Returns
 * VCRT_SET_COUNT for an out-of-range id (which vcrt_paramvole_get rejects).
 * The two enums order f/s oppositely, so this is an explicit remap, not a
 * cast.
 */
vcrt_set_t voleith_param_set_to_vcrt(voleith_param_set_id_t id);

/*
 * paramVOLE bundle (moduli + assembled tables) for a param-set id, or NULL if
 * the id is out of range.
 */
const vcrt_paramvole_t *voleith_paramvole_for_id(voleith_param_set_id_t id);

/*
 * N4 (SEC-8): the largest consistency-hash input length ell' the v3 proof
 * may use at a given w_grind (the VOLEITH_V3_MAX_HASH_ROWS_W* values, see
 * proof.h).  Returns 0 for a w_grind with no derived limit, which the check
 * below treats as "reject": only 6, 7 and 8 occur in the CRT tables.
 */
size_t voleith_crt_max_hash_rows(unsigned int w_grind);

/*
 * N4 (SEC-8): 0 if a v3 proof with `ell` committed elements of `elem_bits`
 * bits each (prefix included) and QuickSilver degree `dzk` is within the
 * limit, i.e. ell * elem_bits + dzk - 1 <= voleith_crt_max_hash_rows(w),
 * with w read from the CRT tables in force; -1 otherwise.  Called by the
 * three v3 commit paths and the three v3 reconstruct paths before any
 * allocation sized by ell.  Does not overflow for any ell.
 */
int voleith_crt_length_check(const vcrt_paramvole_t *pv, size_t ell,
                             unsigned int elem_bits, unsigned int dzk);

#endif /* VOLEITH_PROOF_CRT_PARAMS_H */
