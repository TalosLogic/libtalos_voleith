/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * node_hash_grostl_norm_gf8.h - fixed-input Grostl node-hash vts, FAEST
 * paired-round norm S-box data path.
 *
 * voleith_node_hash_grostl256_fixed_norm / _grostl512_fixed_norm /
 * _grostl256_fixed128_norm / _grostl512_fixed256_norm.  The node output
 * is that of the 1.x vts of the same names without the suffix (same
 * fixed-input Grostl compression, same IV constants, same collision
 * resistance), so a 1.x tree keeps its root.  Each permutation
 * round-pair commits packed 4-bit subfield norms and the odd-round reset
 * state.  The construction bodies are shared verbatim with the d7 vts
 * through node_hash_grostl_gf8_internal.h.
 *
 * The vt instances are declared in node_hash_vt.h (the umbrella vt
 * header).
 */

#ifndef VOLEITH_NODE_HASH_GROSTL_NORM_GF8_H
#define VOLEITH_NODE_HASH_GROSTL_NORM_GF8_H

#include "node_hash_vt.h"

#endif /* VOLEITH_NODE_HASH_GROSTL_NORM_GF8_H */
