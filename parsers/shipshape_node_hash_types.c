/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * shipshape_node_hash_types.c - node-hash type-id table for the Shipshape
 * bracket selector (format major 2, stdlib crypto-v1).
 *
 * The table is ordered by type_id and must remain so.  Within format major
 * 2 an id is never renumbered or reused; a new type takes the next id.
 */

#include "shipshape_node_hash_types.h"
#include "util.h"

#include <stddef.h>
#include <stdint.h>
#include <string.h>

/*
 * The table, in strict type_id order (0..15).  The .name field is the
 * surface name used in .ship bracket selectors, e.g.
 * merkle/path_secret[aes_dm_norm].  The .vt pointer references the extern
 * vt declared in node_hash_vt.h.  Every type is in stdlib crypto-v1.
 */
const voleith_shipshape_node_hash_type_t voleith_shipshape_node_hash_types[] = {
    {"aes_dm_norm", VOLEITH_SHIPSHAPE_NHT_AES_DM_NORM,
     &voleith_node_hash_aes_dm_norm, 1},
    {"aes_dm_d7", VOLEITH_SHIPSHAPE_NHT_AES_DM_D7, &voleith_node_hash_aes_dm_d7,
     1},
    {"hirose_norm", VOLEITH_SHIPSHAPE_NHT_HIROSE_NORM,
     &voleith_node_hash_hirose_norm, 1},
    {"hirose_d7", VOLEITH_SHIPSHAPE_NHT_HIROSE_D7, &voleith_node_hash_hirose_d7,
     1},
    {"hirose_fixed_32_norm", VOLEITH_SHIPSHAPE_NHT_HIROSE_FIXED_32_NORM,
     &voleith_node_hash_hirose_fixed32_norm, 1},
    {"hirose_fixed_32_d7", VOLEITH_SHIPSHAPE_NHT_HIROSE_FIXED_32_D7,
     &voleith_node_hash_hirose_fixed32_d7, 1},
    {"hirose_fixed_96_norm", VOLEITH_SHIPSHAPE_NHT_HIROSE_FIXED_96_NORM,
     &voleith_node_hash_hirose_fixed96_norm, 1},
    {"hirose_fixed_96_d7", VOLEITH_SHIPSHAPE_NHT_HIROSE_FIXED_96_D7,
     &voleith_node_hash_hirose_fixed96_d7, 1},
    {"grostl_256_fixed_norm", VOLEITH_SHIPSHAPE_NHT_GROSTL_256_FIXED_NORM,
     &voleith_node_hash_grostl256_fixed_norm, 1},
    {"grostl_256_fixed_d7", VOLEITH_SHIPSHAPE_NHT_GROSTL_256_FIXED_D7,
     &voleith_node_hash_grostl256_fixed_d7, 1},
    {"grostl_512_fixed_norm", VOLEITH_SHIPSHAPE_NHT_GROSTL_512_FIXED_NORM,
     &voleith_node_hash_grostl512_fixed_norm, 1},
    {"grostl_512_fixed_d7", VOLEITH_SHIPSHAPE_NHT_GROSTL_512_FIXED_D7,
     &voleith_node_hash_grostl512_fixed_d7, 1},
    {"grostl_256_fixed_128_norm",
     VOLEITH_SHIPSHAPE_NHT_GROSTL_256_FIXED_128_NORM,
     &voleith_node_hash_grostl256_fixed128_norm, 1},
    {"grostl_256_fixed_128_d7", VOLEITH_SHIPSHAPE_NHT_GROSTL_256_FIXED_128_D7,
     &voleith_node_hash_grostl256_fixed128_d7, 1},
    {"grostl_512_fixed_256_norm",
     VOLEITH_SHIPSHAPE_NHT_GROSTL_512_FIXED_256_NORM,
     &voleith_node_hash_grostl512_fixed256_norm, 1},
    {"grostl_512_fixed_256_d7", VOLEITH_SHIPSHAPE_NHT_GROSTL_512_FIXED_256_D7,
     &voleith_node_hash_grostl512_fixed256_d7, 1},
};

const size_t voleith_shipshape_node_hash_types_count =
    sizeof(voleith_shipshape_node_hash_types) /
    sizeof(voleith_shipshape_node_hash_types[0]);

/*
 * Resolve a name slice [name, name+len) to a registry entry.
 * Uses an exact-length compare: no prefix or fuzzy matching.
 * Returns the entry or NULL if not found.
 *
 * Mirrors registry_lookup() in parsers/shipshape.c.
 */
const voleith_shipshape_node_hash_type_t *
voleith_shipshape_node_hash_type_by_name(const char *name, size_t len)
{
    size_t i;

    for (i = 0; i < voleith_shipshape_node_hash_types_count; i++) {
        const char *entry_name = voleith_shipshape_node_hash_types[i].name;
        if (strlen(entry_name) == len &&
            voleith_const_memcmp(entry_name, name, len) == 0)
            return &voleith_shipshape_node_hash_types[i];
    }
    return NULL;
}

/*
 * Resolve a type_id to a registry entry.
 * Returns the entry or NULL if type_id >= count.
 */
const voleith_shipshape_node_hash_type_t *
voleith_shipshape_node_hash_type_by_id(uint16_t type_id)
{
    size_t i;

    for (i = 0; i < voleith_shipshape_node_hash_types_count; i++) {
        if (voleith_shipshape_node_hash_types[i].type_id == type_id)
            return &voleith_shipshape_node_hash_types[i];
    }
    return NULL;
}

_Static_assert(
    sizeof(voleith_shipshape_node_hash_types) /
            sizeof(voleith_shipshape_node_hash_types[0]) ==
        VOLEITH_SHIPSHAPE_NHT_COUNT,
    "node-hash type table must hold VOLEITH_SHIPSHAPE_NHT_COUNT rows");
