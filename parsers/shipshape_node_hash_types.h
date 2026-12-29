/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * shipshape_node_hash_types.h - node-hash type-id table for the Shipshape
 * bracket selector (format major 2, stdlib crypto-v1).
 *
 * Sixteen types: the eight node hashes of circuits/node_hash_vt.h, each in
 * the norm S-box form (even id) and the degree-7 form (odd id).  The norm
 * form is for the v2 parameter sets and the d7 form for the v3 sets; both
 * forms of one hash give the same node bytes.
 *
 * The ids were numbered once for format major 2.  They are part of the
 * frozen registry rows (parsers/shipshape_registry_table.c): within major 2
 * an id is never renumbered or reused, and a new type takes the next id.
 * The major 1 ids, the frozen-S-box types and the two fixed-key AES-CMAC
 * types of major 1 do not exist here (CHANGELOG 2.0.0).
 */

#ifndef VOLEITH_PARSERS_SHIPSHAPE_NODE_HASH_TYPES_H
#define VOLEITH_PARSERS_SHIPSHAPE_NODE_HASH_TYPES_H

#include <stddef.h>
#include <stdint.h>
#include "node_hash_vt.h" /* voleith_node_hash_vt + the extern node-hash vts */

/* Type ids of format major 2.  Even = norm, odd = d7. */
#define VOLEITH_SHIPSHAPE_NHT_AES_DM_NORM 0
#define VOLEITH_SHIPSHAPE_NHT_AES_DM_D7 1
#define VOLEITH_SHIPSHAPE_NHT_HIROSE_NORM 2
#define VOLEITH_SHIPSHAPE_NHT_HIROSE_D7 3
#define VOLEITH_SHIPSHAPE_NHT_HIROSE_FIXED_32_NORM 4
#define VOLEITH_SHIPSHAPE_NHT_HIROSE_FIXED_32_D7 5
#define VOLEITH_SHIPSHAPE_NHT_HIROSE_FIXED_96_NORM 6
#define VOLEITH_SHIPSHAPE_NHT_HIROSE_FIXED_96_D7 7
#define VOLEITH_SHIPSHAPE_NHT_GROSTL_256_FIXED_NORM 8
#define VOLEITH_SHIPSHAPE_NHT_GROSTL_256_FIXED_D7 9
#define VOLEITH_SHIPSHAPE_NHT_GROSTL_512_FIXED_NORM 10
#define VOLEITH_SHIPSHAPE_NHT_GROSTL_512_FIXED_D7 11
#define VOLEITH_SHIPSHAPE_NHT_GROSTL_256_FIXED_128_NORM 12
#define VOLEITH_SHIPSHAPE_NHT_GROSTL_256_FIXED_128_D7 13
#define VOLEITH_SHIPSHAPE_NHT_GROSTL_512_FIXED_256_NORM 14
#define VOLEITH_SHIPSHAPE_NHT_GROSTL_512_FIXED_256_D7 15

/* Number of node-hash types in the table. */
#define VOLEITH_SHIPSHAPE_NHT_COUNT 16

typedef struct {
    const char *name; /* surface name, snake_case */
    uint16_t type_id;
    const voleith_node_hash_vt *vt;
    uint8_t introduced_version; /* min stdlib version (crypto-vN) */
} voleith_shipshape_node_hash_type_t;

extern const voleith_shipshape_node_hash_type_t
    voleith_shipshape_node_hash_types[];
extern const size_t voleith_shipshape_node_hash_types_count;

/* Resolve a name slice [name, name+len).  Returns the entry or NULL. */
const voleith_shipshape_node_hash_type_t *
voleith_shipshape_node_hash_type_by_name(const char *name, size_t len);

/* Resolve by id.  Returns the entry or NULL. */
const voleith_shipshape_node_hash_type_t *
voleith_shipshape_node_hash_type_by_id(uint16_t type_id);

#endif /* VOLEITH_PARSERS_SHIPSHAPE_NODE_HASH_TYPES_H */
