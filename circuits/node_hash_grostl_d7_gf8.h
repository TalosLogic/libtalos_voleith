/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * node_hash_grostl_d7_gf8.h - fixed-input Grostl node-hash vts, FAEST
 * v3 degree-7 S-box data path (ticket N1).
 *
 * Siblings of the _norm vts of node_hash_grostl_norm_gf8.h
 * (grostl256_fixed, grostl512_fixed, grostl256_fixed128,
 * grostl512_fixed256): same node output (same fixed-input Grostl
 * compression, same IV constants, same collision resistance), but each
 * permutation round-pair commits only the odd-round reset state s_tilde
 * and proves both S-box layers with the degree-7 conjugate / Frobenius
 * evaluation (ticket G1).  Grostl has no key schedule, so the d7 witness
 * is 2/3 of the norm one.  The construction bodies are shared verbatim
 * with the norm vts through node_hash_grostl_gf8_internal.h.
 *
 * The vt instances are declared in node_hash_vt.h (the umbrella vt
 * header).
 */

#ifndef VOLEITH_NODE_HASH_GROSTL_D7_GF8_H
#define VOLEITH_NODE_HASH_GROSTL_D7_GF8_H

#include "node_hash_vt.h"

#endif /* VOLEITH_NODE_HASH_GROSTL_D7_GF8_H */
