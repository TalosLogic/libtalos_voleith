/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * test_shipshape_crypto_v2_region_name.c - region-name contract test.
 *
 * Pins that the parsed region name for every hash-parametric entry is
 * exactly the bracketed FQN `stdlib/crypto/<name>[<type>]`, across the six
 * entries and the sixteen node-hash types of format major 2 (96 calls).
 * The witness-generator dispatch keys on `region.name`, so the bracket must
 * carry the type name verbatim.
 *
 * The type names and node widths are written out here, not read from the
 * library's type table, so a change to that table is seen by this test.
 */

#include "shipshape.h"

#include <stddef.h>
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

#define HDR                                                                    \
    ".shipshape 2\n"                                                           \
    "field GF(2^8) irreducible 0x11B\n"                                        \
    "stdlib crypto-v1\n"

/*
 * Parse a NUL-terminated buffer with default limits.  On success, fills *p
 * and returns 0.  On failure, *p is zeroed (parse contract) and a negative
 * error code is returned.  The caller must call voleith_shipshape_parsed_free
 * on success.
 */
static int
parse_into(const char *buf, voleith_shipshape_parsed_t *p)
{
    return voleith_shipshape_parse_buffer(p, buf, 0, NULL);
}

/*
 * The sixteen node-hash types.  For every one of them a leaf of node_bytes
 * bytes is accepted: the variable-leaf types take any width, and the fixed
 * leaf width of each fixed-leaf type equals its node width.
 */
static const struct {
    const char *name;
    unsigned int node;
} TYPES[] = {
    {"aes_dm_norm", 16},
    {"aes_dm_d7", 16},
    {"hirose_norm", 32},
    {"hirose_d7", 32},
    {"hirose_fixed_32_norm", 32},
    {"hirose_fixed_32_d7", 32},
    {"hirose_fixed_96_norm", 32},
    {"hirose_fixed_96_d7", 32},
    {"grostl_256_fixed_norm", 32},
    {"grostl_256_fixed_d7", 32},
    {"grostl_512_fixed_norm", 64},
    {"grostl_512_fixed_d7", 64},
    {"grostl_256_fixed_128_norm", 32},
    {"grostl_256_fixed_128_d7", 32},
    {"grostl_512_fixed_256_norm", 64},
    {"grostl_512_fixed_256_d7", 64},
};

#define N_TYPES (sizeof(TYPES) / sizeof(TYPES[0]))

/*
 * Parse `src` and check that it yields one region named
 * `stdlib/crypto/<entry>[<type>]`.
 */
static void
check_region_name(const char *entry, const char *type, const char *src)
{
    voleith_shipshape_parsed_t p;
    char expected[160], label[256];
    int r;

    snprintf(expected, sizeof(expected), "stdlib/crypto/%s[%s]", entry, type);

    r = parse_into(src, &p);
    snprintf(label, sizeof(label), "%s[%s]: parse returns 0", entry, type);
    check(label, r == 0);
    snprintf(label, sizeof(label), "%s[%s]: one region", entry, type);
    check(label, r == 0 && p.n_regions == 1);
    snprintf(label, sizeof(label), "%s[%s]: region name == %s", entry, type,
             expected);
    check(label, r == 0 && p.n_regions == 1 &&
                     strcmp(p.regions[0].name, expected) == 0);
    if (r == 0)
        voleith_shipshape_parsed_free(&p);
}

/*
 * merkle/path_secret: (leaf : byte[L], siblings : byte[depth*node],
 * dirs : byte[depth]) -> root.  depth=2, L=node.
 */
static void
test_merkle_path_secret(const char *type, unsigned int node)
{
    char src[640];

    snprintf(src, sizeof(src),
             HDR "WITNESS  -> %%leaf : byte[%u]\n"
                 "WITNESS  -> %%sib  : byte[%u]\n"
                 "WITNESS  -> %%dirs : byte[2]\n"
                 "stdlib/crypto/merkle/path_secret[%s]"
                 "(%%leaf, %%sib, %%dirs) -> %%root\n",
             node, 2 * node, type);
    check_region_name("merkle/path_secret", type, src);
}

/*
 * indexed_merkle/nonmember_secret: (target, low, hi : byte[tb], next_index :
 * byte[ib], siblings : byte[depth*node], dirs : byte[depth], root :
 * byte[node]).  depth=2, ib=8, tb=(node-8)/2, so the leaf record 2*tb+ib is
 * node bytes.
 */
static void
test_indexed_nonmember(const char *type, unsigned int node)
{
    unsigned int tb = (node - 8) / 2;
    char src[896];

    snprintf(src, sizeof(src),
             HDR "WITNESS  -> %%target : byte[%u]\n"
                 "WITNESS  -> %%low    : byte[%u]\n"
                 "WITNESS  -> %%hi     : byte[%u]\n"
                 "WITNESS  -> %%nidx   : byte[8]\n"
                 "WITNESS  -> %%sib    : byte[%u]\n"
                 "WITNESS  -> %%dirs   : byte[2]\n"
                 "INSTANCE -> %%root   : byte[%u]\n"
                 "stdlib/crypto/indexed_merkle/nonmember_secret[%s]"
                 "(%%target, %%low, %%hi, %%nidx, %%sib, %%dirs, %%root)\n",
             tb, tb, tb, 2 * node, node, type);
    check_region_name("indexed_merkle/nonmember_secret", type, src);
}

/*
 * ring_sig/v1: (sk : byte[skb], dirs : byte[depth], siblings :
 * byte[depth*node], root : byte[node]).  depth=2, skb=node.
 */
static void
test_ring_sig(const char *type, unsigned int node)
{
    char src[640];

    snprintf(src, sizeof(src),
             HDR "WITNESS  -> %%sk   : byte[%u]\n"
                 "WITNESS  -> %%dirs : byte[2]\n"
                 "WITNESS  -> %%sib  : byte[%u]\n"
                 "INSTANCE -> %%root : byte[%u]\n"
                 "stdlib/crypto/ring_sig/v1[%s](%%sk, %%dirs, %%sib, %%root)\n",
             node, 2 * node, node, type);
    check_region_name("ring_sig/v1", type, src);
}

/* node_hash/leaf: (data : byte[L]) -> node.  L=node. */
static void
test_node_hash_leaf(const char *type, unsigned int node)
{
    char src[384];

    snprintf(src, sizeof(src),
             HDR "WITNESS -> %%data : byte[%u]\n"
                 "stdlib/crypto/node_hash/leaf[%s](%%data) -> %%n\n",
             node, type);
    check_region_name("node_hash/leaf", type, src);
}

/* node_hash/inode: (left : byte[node], right : byte[node]) -> node. */
static void
test_node_hash_inode(const char *type, unsigned int node)
{
    char src[384];

    snprintf(src, sizeof(src),
             HDR "WITNESS -> %%l : byte[%u]\n"
                 "WITNESS -> %%r : byte[%u]\n"
                 "stdlib/crypto/node_hash/inode[%s](%%l, %%r) -> %%n\n",
             node, node, type);
    check_region_name("node_hash/inode", type, src);
}

/*
 * merkle/path_from_leaf: (leaf_node : byte[node], siblings :
 * byte[depth*node], dirs : byte[depth]) -> root.  depth=2.
 */
static void
test_merkle_path_from_leaf(const char *type, unsigned int node)
{
    char src[640];

    snprintf(src, sizeof(src),
             HDR "WITNESS -> %%ln   : byte[%u]\n"
                 "WITNESS -> %%sib  : byte[%u]\n"
                 "WITNESS -> %%dirs : byte[2]\n"
                 "stdlib/crypto/merkle/path_from_leaf[%s]"
                 "(%%ln, %%sib, %%dirs) -> %%root\n",
             node, 2 * node, type);
    check_region_name("merkle/path_from_leaf", type, src);
}

int
main(void)
{
    printf("test_shipshape_crypto_v2_region_name\n");

    for (size_t i = 0; i < N_TYPES; i++) {
        test_merkle_path_secret(TYPES[i].name, TYPES[i].node);
        test_indexed_nonmember(TYPES[i].name, TYPES[i].node);
        test_ring_sig(TYPES[i].name, TYPES[i].node);
        test_node_hash_leaf(TYPES[i].name, TYPES[i].node);
        test_node_hash_inode(TYPES[i].name, TYPES[i].node);
        test_merkle_path_from_leaf(TYPES[i].name, TYPES[i].node);
    }

    printf("%d/%d tests passed\n", pass_count, test_count);
    return pass_count == test_count ? 0 : 1;
}
