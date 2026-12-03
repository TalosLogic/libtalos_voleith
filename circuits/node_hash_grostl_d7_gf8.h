/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * node_hash_grostl_d7_gf8.h - fixed-input Grostl node-hash vts, FAEST
 * v3 degree-7 S-box data path (ticket N1).
 *
 * Drop-in siblings of voleith_node_hash_grostl256_fixed /
 * _grostl512_fixed / _grostl256_fixed128 / _grostl512_fixed256 (and the
 * _norm twins): same node output (same fixed-input Grostl compression,
 * same IV constants, same collision resistance), but each permutation
 * round-pair commits only the odd-round reset state s_tilde and proves
 * both S-box layers with the degree-7 conjugate / Frobenius evaluation
 * (ticket G1).  Grostl has no key schedule, so the d7 witness is about
 * half the frozen one (and 2/3 of the norm one).  The construction
 * bodies are shared verbatim with the frozen / norm vts through
 * node_hash_grostl_gf8_internal.h.
 *
 * The four DEPRECATED Merkle-Damgard variants (grostl256 / _t27 / 512 /
 * _t59) have no d7 twin.  The vt instances are declared in
 * node_hash_vt.h (the umbrella vt header).
 */

#ifndef VOLEITH_NODE_HASH_GROSTL_D7_GF8_H
#define VOLEITH_NODE_HASH_GROSTL_D7_GF8_H

#include "node_hash_vt.h"

#endif /* VOLEITH_NODE_HASH_GROSTL_D7_GF8_H */
