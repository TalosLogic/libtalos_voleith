/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * node_hash_aes_norm_gf8.h - AES-DM node-hash vt, FAEST paired-round
 * norm S-box data path.
 *
 * The node output is that of the 1.x AES-DM node hash (same MMO
 * construction, same domain constants, same 2^64 collision resistance),
 * so a 1.x tree keeps its root.  Each inner AES call commits packed
 * 4-bit subfield norms on its data path, so the per-call inv_in is 160
 * bytes (VOLEITH_AES128_NORM_GF8_WITNESS_BYTES - 16: 40 for the key
 * schedule, 120 for the data path).  The construction bodies are shared
 * verbatim with the d7 vt through node_hash_aes_gf8_internal.h.
 *
 * The vt instances themselves are declared in node_hash_vt.h (the
 * umbrella vt header); this file is the implementation-side anchor for
 * the AES-family norm vts.
 */

#ifndef VOLEITH_NODE_HASH_AES_NORM_GF8_H
#define VOLEITH_NODE_HASH_AES_NORM_GF8_H

#include "node_hash_vt.h"

#endif /* VOLEITH_NODE_HASH_AES_NORM_GF8_H */
