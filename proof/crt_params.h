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
 * EM-128f), params_to_id maps it to the id, and this selects the matching CRT
 * tables (also built at that tau).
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

#endif /* VOLEITH_PROOF_CRT_PARAMS_H */
