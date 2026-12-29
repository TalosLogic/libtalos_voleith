/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * node_hash_aes_d7_gf8.h - AES-DM node-hash vt, FAEST v3 degree-7
 * meet-in-the-middle S-box data path (ticket N1).
 *
 * Sibling of voleith_node_hash_aes_dm_norm: same node output (same MMO
 * construction, same domain constants, same 2^64 collision resistance),
 * but each inner AES-128 call uses the degree-7 data path, so the
 * per-call inv_in is 120 bytes (VOLEITH_AES128_D7_GF8_WITNESS_BYTES - 16)
 * instead of the norm 160.  The AES key schedule is the same in both;
 * only the encryption data path differs.  The round-pair MitM is
 * internal to the single AES call, so the chaining composes exactly as
 * for norm.  The construction bodies are shared verbatim with the norm
 * vt through node_hash_aes_gf8_internal.h.
 *
 * The vt instances themselves are declared in node_hash_vt.h (the
 * umbrella vt header); this file is the implementation-side anchor for
 * the AES-family d7 vts.
 */

#ifndef VOLEITH_NODE_HASH_AES_D7_GF8_H
#define VOLEITH_NODE_HASH_AES_D7_GF8_H

#include "node_hash_vt.h"

#endif /* VOLEITH_NODE_HASH_AES_D7_GF8_H */
