/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * voleith_parsers.h - VOLEitH zero-knowledge proof library, circuit file
 * parsers (umbrella header)
 *
 * One of the four umbrella headers that make up the public API (see
 * voleith.h and docs/PUBLIC_API.md).
 *
 *   bristol.h                       - Bristol Fashion files into a bit-level
 *                                     circuit
 *   shipshape.h                     - Shipshape files (format major 2) into
 *                                     a GF(2^8) circuit
 *   shipshape_witness.h             - witness generation for a parsed
 *                                     Shipshape file
 *   shipshape_witgen_dispatch.h     - registration of native witness
 *                                     backends for registry entries
 *   shipshape_witgen_construction.h - the backends for the Merkle path,
 *                                     indexed non-membership and ring
 *                                     signature entries
 */

#ifndef VOLEITH_PARSERS_H
#define VOLEITH_PARSERS_H

#include "voleith_version.h"

#include "bristol.h"
#include "shipshape.h"
#include "shipshape_witness.h"
#include "shipshape_witgen_dispatch.h"
#include "shipshape_witgen_construction.h"

#endif /* VOLEITH_PARSERS_H */
