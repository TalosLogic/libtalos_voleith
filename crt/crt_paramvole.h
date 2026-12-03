/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * crt_paramvole.h - FAEST v3 per-parameter-set VOLE data ("paramVOLE").
 *
 * paramVOLE is the spec's internal parameter bundle (distinct from the
 * public voleith_params_t): the CRT quantities the v3 VOLE commit and
 * reconstruct need for one FAEST-EM set.  It carries both the small-VOLE
 * layout and per-instance tree moduli (vcrt_tables_t: M_i, Mtree, and the
 * d_i / start_i / d0 = k / tau1 / n_delta layout) and the assembled gate
 * tables (vcrt_assembled_t: F, G, Wtree, Wgate) that VOLECommit's mask
 * assembly and free-XOR gates consume.
 *
 * The data is produced offline by the clean-room engine (crt_tables.c /
 * crt_places.c / crt_bilinear.c / crt_assemble.c) via tools/crt_emit and
 * compiled in as const (generated at build time, see CMakeLists.txt): our
 * own engine is the single source of truth, nothing is copied from
 * faest-ref, and no table is built at runtime.  The bundle is keyed by the
 * engine's vcrt_set_t so this header carries no dependency on the proof
 * layer; the proof layer maps its param set onto vcrt_set_t.
 */

#ifndef VOLEITH_CRT_PARAMVOLE_H
#define VOLEITH_CRT_PARAMVOLE_H

#include "crt_assemble.h"
#include "crt_tables.h"

typedef struct {
    vcrt_tables_t tables; /* moduli M_i, Mtree, the d_i / start_i layout */
    vcrt_assembled_t assembled; /* gate tables F, G, Wtree, Wgate */
} vcrt_paramvole_t;

/*
 * Compiled-in paramVOLE data for all six FAEST-EM sets, indexed by
 * vcrt_set_t.  Defined in the generated crt_tables_data.c (emitted by
 * tools/crt_emit from the engine; wired in CMakeLists.txt).
 */
extern const vcrt_paramvole_t voleith_crt_paramvole[VCRT_SET_COUNT];

/*
 * Return the paramVOLE bundle for `set`, or NULL if `set` is out of range.
 */
static inline const vcrt_paramvole_t *
vcrt_paramvole_get(vcrt_set_t set)
{
    if ((unsigned int)set >= VCRT_SET_COUNT)
        return NULL;
    return &voleith_crt_paramvole[set];
}

#endif /* VOLEITH_CRT_PARAMVOLE_H */
