/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * test_shipshape_node_hash_types.c - node-hash type table tests (format
 * major 2: sixteen types, eight hashes each as norm and d7).
 *
 * Four test groups:
 *
 *   1. by_name for all surface names: returns the right type_id and a
 *      non-NULL vt whose node_bytes and leaf capacity match.
 *
 *   2. by_name for "grostl256", "aes-dm", "", and a truncated slice
 *      returns NULL (no prefix or fuzzy matching).
 *
 *   3. by_id round-trips 0..15; by_id(16) returns NULL.
 *
 *   4. GOLDEN ORDER: voleith_shipshape_node_hash_types[i].type_id == i
 *      and .name at each index equals the expected literal, so any
 *      reorder or insertion is caught (ids are fixed within major 2).
 *
 */

#include "shipshape_node_hash_types.h"

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int test_count = 0;
static int pass_count = 0;

static void
check(const char *name, int cond)
{
    test_count++;
    if (cond) {
        pass_count++;
    } else {
        printf("  FAIL: %s\n", name);
    }
}

/*
 * Expected surface names, in type_id order.  Index == type_id.  Even ids
 * are the norm form, odd ids the degree-7 form of the same hash.
 */
static const char *expected_names[] = {
    "aes_dm_norm",               /* 0 */
    "aes_dm_d7",                 /* 1 */
    "hirose_norm",               /* 2 */
    "hirose_d7",                 /* 3 */
    "hirose_fixed_32_norm",      /* 4 */
    "hirose_fixed_32_d7",        /* 5 */
    "hirose_fixed_96_norm",      /* 6 */
    "hirose_fixed_96_d7",        /* 7 */
    "grostl_256_fixed_norm",     /* 8 */
    "grostl_256_fixed_d7",       /* 9 */
    "grostl_512_fixed_norm",     /* 10 */
    "grostl_512_fixed_d7",       /* 11 */
    "grostl_256_fixed_128_norm", /* 12 */
    "grostl_256_fixed_128_d7",   /* 13 */
    "grostl_512_fixed_256_norm", /* 14 */
    "grostl_512_fixed_256_d7",   /* 15 */
};

/* Expected node_bytes per type_id, in the same order. */
static const size_t expected_node_bytes[] = {
    16, 16, /* aes_dm */
    32, 32, /* hirose */
    32, 32, /* hirose_fixed_32 */
    32, 32, /* hirose_fixed_96 */
    32, 32, /* grostl_256_fixed */
    64, 64, /* grostl_512_fixed */
    32, 32, /* grostl_256_fixed_128 */
    64, 64, /* grostl_512_fixed_256 */
};

/* Expected leaf capacity (vt leaf_block_bytes); 0 = variable leaf. */
static const size_t expected_leaf_capacity[] = {
    0,   0,   /* aes_dm */
    0,   0,   /* hirose */
    32,  32,  /* hirose_fixed_32 */
    96,  96,  /* hirose_fixed_96 */
    64,  64,  /* grostl_256_fixed */
    128, 128, /* grostl_512_fixed */
    128, 128, /* grostl_256_fixed_128 */
    256, 256, /* grostl_512_fixed_256 */
};

/* Minimum stdlib version: every type of format major 2 is in crypto-v1. */
static const uint8_t expected_version[] = {1, 1, 1, 1, 1, 1, 1, 1,
                                           1, 1, 1, 1, 1, 1, 1, 1};

#define N_TYPES 16

static void
test_by_name_all(void)
{
    const voleith_shipshape_node_hash_type_t *e;
    char label[96];
    size_t i;

    for (i = 0; i < N_TYPES; i++) {
        const char *n = expected_names[i];
        e = voleith_shipshape_node_hash_type_by_name(n, strlen(n));

        snprintf(label, sizeof(label), "by_name(%s) non-NULL", n);
        check(label, e != NULL);

        if (e == NULL)
            continue;

        snprintf(label, sizeof(label), "by_name(%s) type_id==%u", n,
                 (unsigned)i);
        check(label, e->type_id == (uint16_t)i);

        snprintf(label, sizeof(label), "by_name(%s) vt non-NULL", n);
        check(label, e->vt != NULL);

        if (e->vt == NULL)
            continue;

        snprintf(label, sizeof(label), "by_name(%s) node_bytes==%zu", n,
                 expected_node_bytes[i]);
        check(label, e->vt->node_bytes == expected_node_bytes[i]);

        snprintf(label, sizeof(label), "by_name(%s) leaf capacity==%zu", n,
                 expected_leaf_capacity[i]);
        check(label, e->vt->leaf_block_bytes == expected_leaf_capacity[i]);
    }
}

static void
test_by_name_no_fuzzy(void)
{
    const voleith_shipshape_node_hash_type_t *e;

    /* "grostl256" is missing the underscore before "256" */
    e = voleith_shipshape_node_hash_type_by_name("grostl256", 9);
    check("by_name(grostl256) == NULL", e == NULL);

    /* "aes-dm" uses a hyphen, not underscore */
    e = voleith_shipshape_node_hash_type_by_name("aes-dm", 6);
    check("by_name(aes-dm) == NULL", e == NULL);

    /* empty string must not match anything */
    e = voleith_shipshape_node_hash_type_by_name("", 0);
    check("by_name(\"\") == NULL", e == NULL);

    /*
     * Truncated slice: "aes" (first 3 bytes of "aes_dm_norm").  Passing the
     * full pointer but a shorter length exercises the exact-length check.
     */
    e = voleith_shipshape_node_hash_type_by_name("aes_dm_norm", 3);
    check("by_name(\"aes\", 3) == NULL", e == NULL);

    /* The names of format major 1 do not resolve: no bare hash name, no
     * frozen-form type, no Merkle-Damgard Grostl type, no CMAC type. */
    e = voleith_shipshape_node_hash_type_by_name("aes_dm", 6);
    check("by_name(aes_dm) == NULL", e == NULL);
    e = voleith_shipshape_node_hash_type_by_name("hirose", 6);
    check("by_name(hirose) == NULL", e == NULL);
    e = voleith_shipshape_node_hash_type_by_name("grostl_256", 10);
    check("by_name(grostl_256) == NULL", e == NULL);
    e = voleith_shipshape_node_hash_type_by_name("grostl_256_t27", 14);
    check("by_name(grostl_256_t27) == NULL", e == NULL);
    e = voleith_shipshape_node_hash_type_by_name("aes_cmac_128", 12);
    check("by_name(aes_cmac_128) == NULL", e == NULL);
    e = voleith_shipshape_node_hash_type_by_name("aes_cmac_128_norm", 17);
    check("by_name(aes_cmac_128_norm) == NULL", e == NULL);
}

static void
test_by_id_roundtrip(void)
{
    const voleith_shipshape_node_hash_type_t *e;
    char label[96];
    size_t i;

    for (i = 0; i < N_TYPES; i++) {
        e = voleith_shipshape_node_hash_type_by_id((uint16_t)i);

        snprintf(label, sizeof(label), "by_id(%zu) non-NULL", i);
        check(label, e != NULL);

        if (e == NULL)
            continue;

        snprintf(label, sizeof(label), "by_id(%zu) type_id==%zu", i, i);
        check(label, e->type_id == (uint16_t)i);

        snprintf(label, sizeof(label), "by_id(%zu) name matches", i);
        check(label, strcmp(e->name, expected_names[i]) == 0);
    }

    /* id N_TYPES is out of range */
    e = voleith_shipshape_node_hash_type_by_id(N_TYPES);
    check("by_id(N_TYPES) == NULL", e == NULL);
}

static void
test_golden_order(void)
{
    char label[96];
    size_t i;

    check("count == 16", voleith_shipshape_node_hash_types_count == N_TYPES);
    check("VOLEITH_SHIPSHAPE_NHT_COUNT == 16",
          VOLEITH_SHIPSHAPE_NHT_COUNT == N_TYPES);

    for (i = 0; i < N_TYPES; i++) {
        snprintf(label, sizeof(label), "table[%zu].type_id == %zu", i, i);
        check(label,
              voleith_shipshape_node_hash_types[i].type_id == (uint16_t)i);

        snprintf(label, sizeof(label), "table[%zu].name == \"%s\"", i,
                 expected_names[i]);
        check(label, strcmp(voleith_shipshape_node_hash_types[i].name,
                            expected_names[i]) == 0);

        snprintf(label, sizeof(label), "table[%zu].introduced_version == %u", i,
                 expected_version[i]);
        check(label, voleith_shipshape_node_hash_types[i].introduced_version ==
                         expected_version[i]);
    }
}

int
main(void)
{
    printf("test_shipshape_node_hash_types: starting\n");

    test_by_name_all();
    test_by_name_no_fuzzy();
    test_by_id_roundtrip();
    test_golden_order();

    printf("test_shipshape_node_hash_types: %d/%d passed\n", pass_count,
           test_count);
    return (pass_count == test_count) ? 0 : 1;
}
