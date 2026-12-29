/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * test_shipshape_crypto_v2_parse.c - parse tests for the hash-parametric
 * entries of format major 2: each of the six entries parses under a bracket
 * type selector and produces the region name `<fqn>[<type>]`.
 *
 * Also checks that:
 *   - A standalone entry with a bracket is rejected (ERR_REGISTRY).
 *   - A hash-parametric entry without a bracket is rejected (ERR_REGISTRY).
 *   - An unknown type name is rejected (ERR_REGISTRY).
 *   - A two-type bracket form is rejected (ERR_REGISTRY).
 *   - A length that contradicts the signature is rejected (ERR_TYPE).
 *   - The leaf rule of each entry is applied (ERR_TYPE): leaf data at most
 *     the leaf capacity for merkle/path_secret, node_hash/leaf and the
 *     indexed record, exactly the fixed leaf width for ring_sig/v1.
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
 * Parse a buffer and immediately release on success; return the code.
 * Useful for error-path checks.
 */
static int
parse_str(const char *buf)
{
    voleith_shipshape_parsed_t p;
    int r;

    r = voleith_shipshape_parse_buffer(&p, buf, 0, NULL);
    voleith_shipshape_parsed_free(&p);
    return r;
}

/*
 * Parse `src` and check that it yields exactly one region named `want`.
 */
static void
smoke(const char *label, const char *src, const char *want)
{
    voleith_shipshape_parsed_t p;
    char line[192];
    int r;

    r = parse_into(src, &p);
    snprintf(line, sizeof(line), "smoke: %s parses", label);
    check(line, r == 0);
    snprintf(line, sizeof(line), "smoke: %s produces one region", label);
    check(line, r == 0 && p.n_regions == 1);
    snprintf(line, sizeof(line), "smoke: %s region name", label);
    check(line,
          r == 0 && p.n_regions == 1 && strcmp(p.regions[0].name, want) == 0);
    voleith_shipshape_parsed_free(&p);
}

/*
 * Group A: the three path / membership entries.
 *
 * grostl_256_fixed_norm has node_bytes=32, fixed leaf 32, leaf capacity 64.
 * aes_dm_norm and aes_dm_d7 have node_bytes=16 and a variable leaf.
 */
static void
test_smoke_paths(void)
{
    /* merkle/path_secret, depth=2, L=32: siblings byte[64], dirs byte[2]. */
    smoke("merkle/path_secret[grostl_256_fixed_norm]",
          HDR "WITNESS  -> %leaf : byte[32]\n"
              "WITNESS  -> %sib  : byte[64]\n"
              "WITNESS  -> %dirs : byte[2]\n"
              "stdlib/crypto/merkle/path_secret[grostl_256_fixed_norm]"
              "(%leaf, %sib, %dirs) -> %root\n",
          "stdlib/crypto/merkle/path_secret[grostl_256_fixed_norm]");

    /* ring_sig/v1, sk=16, depth=2: sib byte[32], dirs byte[2].  root is an
     * INSTANCE (public root; assertion-only entry). */
    smoke("ring_sig/v1[aes_dm_norm]",
          HDR "WITNESS  -> %sk   : byte[16]\n"
              "WITNESS  -> %dirs : byte[2]\n"
              "WITNESS  -> %sib  : byte[32]\n"
              "INSTANCE -> %root : byte[16]\n"
              "stdlib/crypto/ring_sig/v1[aes_dm_norm]"
              "(%sk, %dirs, %sib, %root)\n",
          "stdlib/crypto/ring_sig/v1[aes_dm_norm]");

    /* indexed_merkle/nonmember_secret, tb=8, ib=8, depth=2. */
    smoke("indexed_merkle/nonmember_secret[aes_dm_d7]",
          HDR "WITNESS  -> %target : byte[8]\n"
              "WITNESS  -> %low    : byte[8]\n"
              "WITNESS  -> %hi     : byte[8]\n"
              "WITNESS  -> %nidx   : byte[8]\n"
              "WITNESS  -> %sib    : byte[32]\n"
              "WITNESS  -> %dirs   : byte[2]\n"
              "INSTANCE -> %root   : byte[16]\n"
              "stdlib/crypto/indexed_merkle/nonmember_secret[aes_dm_d7]"
              "(%target, %low, %hi, %nidx, %sib, %dirs, %root)\n",
          "stdlib/crypto/indexed_merkle/nonmember_secret[aes_dm_d7]");
}

/*
 * Group B: the three node-hash building blocks.
 *
 * hirose_norm has node_bytes=32 and a variable leaf; aes_dm_d7 has
 * node_bytes=16.
 */
static void
test_smoke_node_hash(void)
{
    voleith_shipshape_parsed_t p;
    int r;

    /* node_hash/leaf: (data : byte[L]) -> (node : byte[node]), L=40. */
    smoke("node_hash/leaf[hirose_norm]",
          HDR "WITNESS -> %data : byte[40]\n"
              "stdlib/crypto/node_hash/leaf[hirose_norm](%data) -> %n\n",
          "stdlib/crypto/node_hash/leaf[hirose_norm]");

    /* node_hash/inode: (left, right : byte[node]) -> (node : byte[node]). */
    smoke("node_hash/inode[aes_dm_d7]",
          HDR "WITNESS -> %l : byte[16]\n"
              "WITNESS -> %r : byte[16]\n"
              "stdlib/crypto/node_hash/inode[aes_dm_d7](%l, %r) -> %n\n",
          "stdlib/crypto/node_hash/inode[aes_dm_d7]");

    /* merkle/path_from_leaf: (leaf_node : byte[node], siblings :
     * byte[depth*node], dirs : byte[depth]) -> (root : byte[node]). */
    smoke("merkle/path_from_leaf[aes_dm_norm]",
          HDR "WITNESS -> %ln   : byte[16]\n"
              "WITNESS -> %sib  : byte[48]\n"
              "WITNESS -> %dirs : byte[3]\n"
              "stdlib/crypto/merkle/path_from_leaf[aes_dm_norm]"
              "(%ln, %sib, %dirs) -> %root\n",
          "stdlib/crypto/merkle/path_from_leaf[aes_dm_norm]");

    /* The output of each is node_bytes wide: index 31 legal, 32 not. */
    r = parse_into(HDR
                   "WITNESS -> %data : byte[40]\n"
                   "stdlib/crypto/node_hash/leaf[hirose_norm](%data) -> %n\n"
                   "ADD %n[31] %n[31] -> %t\n",
                   &p);
    check("node_hash/leaf: output index 31 ok", r == 0);
    voleith_shipshape_parsed_free(&p);
    r = parse_into(HDR
                   "WITNESS -> %data : byte[40]\n"
                   "stdlib/crypto/node_hash/leaf[hirose_norm](%data) -> %n\n"
                   "ADD %n[32] %n[32] -> %t\n",
                   &p);
    check("node_hash/leaf: output index 32 => ERR_TYPE",
          r == VOLEITH_SHIPSHAPE_ERR_TYPE);
    voleith_shipshape_parsed_free(&p);

    /* A public-direction path composed from the two node-hash entries: the
     * leaf hash, then one inode per level with the sibling on a fixed side. */
    r = parse_into(
        HDR "WITNESS  -> %data : byte[20]\n"
            "WITNESS  -> %s0   : byte[16]\n"
            "WITNESS  -> %s1   : byte[16]\n"
            "INSTANCE -> %root : byte[16]\n"
            "stdlib/crypto/node_hash/leaf[aes_dm_norm](%data) -> %n0\n"
            "stdlib/crypto/node_hash/inode[aes_dm_norm](%n0, %s0) -> %n1\n"
            "stdlib/crypto/node_hash/inode[aes_dm_norm](%s1, %n1) -> %n2\n"
            "ASSERT_EQUAL %n2[0] %root[0]\n"
            "ASSERT_EQUAL %n2[15] %root[15]\n",
        &p);
    check("composed public-direction path parses", r == 0);
    check("composed public-direction path: three regions",
          r == 0 && p.n_regions == 3);
    voleith_shipshape_parsed_free(&p);
}

/*
 * Group C: bracket and signature errors.
 */
static void
test_errors(void)
{
    int r;

    /* Standalone entry with a bracket: ERR_REGISTRY. */
    r = parse_str(HDR "WITNESS -> %a : byte\n"
                      "stdlib/crypto/aes/sbox[aes_dm_norm](%a) -> %b\n");
    check("error: standalone entry + bracket => ERR_REGISTRY",
          r == VOLEITH_SHIPSHAPE_ERR_REGISTRY);

    /* Hash-parametric entry without a bracket: ERR_REGISTRY. */
    r = parse_str(HDR "WITNESS  -> %leaf : byte[32]\n"
                      "WITNESS  -> %sib  : byte[64]\n"
                      "WITNESS  -> %dirs : byte[2]\n"
                      "stdlib/crypto/merkle/path_secret"
                      "(%leaf, %sib, %dirs) -> %root\n");
    check("error: hash entry without bracket => ERR_REGISTRY",
          r == VOLEITH_SHIPSHAPE_ERR_REGISTRY);
    r = parse_str(HDR "WITNESS -> %l : byte[16]\n"
                      "WITNESS -> %r : byte[16]\n"
                      "stdlib/crypto/node_hash/inode(%l, %r) -> %n\n");
    check("error: node_hash/inode without bracket => ERR_REGISTRY",
          r == VOLEITH_SHIPSHAPE_ERR_REGISTRY);

    /* Unknown type name: ERR_REGISTRY. */
    r = parse_str(HDR "WITNESS  -> %leaf : byte[32]\n"
                      "WITNESS  -> %sib  : byte[64]\n"
                      "WITNESS  -> %dirs : byte[2]\n"
                      "stdlib/crypto/merkle/path_secret[blake3]"
                      "(%leaf, %sib, %dirs) -> %root\n");
    check("error: unknown type name => ERR_REGISTRY",
          r == VOLEITH_SHIPSHAPE_ERR_REGISTRY);

    /* Two-type bracket form: ERR_REGISTRY. */
    r = parse_str(HDR "WITNESS  -> %leaf : byte[32]\n"
                      "WITNESS  -> %sib  : byte[64]\n"
                      "WITNESS  -> %dirs : byte[2]\n"
                      "stdlib/crypto/merkle/path_secret[grostl_256_fixed_norm, "
                      "aes_dm_norm](%leaf, %sib, %dirs) -> %root\n");
    check("error: two-type bracket => ERR_REGISTRY",
          r == VOLEITH_SHIPSHAPE_ERR_REGISTRY);

    /* siblings length != depth*node: ERR_TYPE. */
    r = parse_str(HDR "WITNESS  -> %leaf : byte[32]\n"
                      "WITNESS  -> %sib  : byte[48]\n" /* wrong: should be 64 */
                      "WITNESS  -> %dirs : byte[2]\n"
                      "stdlib/crypto/merkle/path_secret[grostl_256_fixed_norm]"
                      "(%leaf, %sib, %dirs) -> %root\n");
    check("error: siblings wrong length => ERR_TYPE",
          r == VOLEITH_SHIPSHAPE_ERR_TYPE);

    /* node_hash/inode child of the wrong width: ERR_TYPE. */
    r = parse_str(HDR
                  "WITNESS -> %l : byte[16]\n"
                  "WITNESS -> %r : byte[15]\n" /* wrong: node is 16 */
                  "stdlib/crypto/node_hash/inode[aes_dm_d7](%l, %r) -> %n\n");
    check("error: inode child wrong length => ERR_TYPE",
          r == VOLEITH_SHIPSHAPE_ERR_TYPE);

    /* merkle/path_from_leaf leaf_node of the wrong width: ERR_TYPE. */
    r = parse_str(HDR "WITNESS -> %ln   : byte[20]\n" /* wrong: node is 16 */
                      "WITNESS -> %sib  : byte[32]\n"
                      "WITNESS -> %dirs : byte[2]\n"
                      "stdlib/crypto/merkle/path_from_leaf[aes_dm_norm]"
                      "(%ln, %sib, %dirs) -> %root\n");
    check("error: path_from_leaf leaf_node wrong length => ERR_TYPE",
          r == VOLEITH_SHIPSHAPE_ERR_TYPE);

    /*
     * low length != tb: ERR_TYPE.  tb=8 is inferred from %target : byte[8];
     * %low : byte[9] contradicts it.
     */
    r = parse_str(HDR
                  "WITNESS  -> %target : byte[8]\n"
                  "WITNESS  -> %low    : byte[9]\n" /* wrong: tb=8 */
                  "WITNESS  -> %hi     : byte[8]\n"
                  "WITNESS  -> %nidx   : byte[8]\n"
                  "WITNESS  -> %sib    : byte[32]\n"
                  "WITNESS  -> %dirs   : byte[2]\n"
                  "INSTANCE -> %root   : byte[16]\n"
                  "stdlib/crypto/indexed_merkle/nonmember_secret[aes_dm_norm]"
                  "(%target, %low, %hi, %nidx, %sib, %dirs, %root)\n");
    check("error: low length != tb => ERR_TYPE",
          r == VOLEITH_SHIPSHAPE_ERR_TYPE);

    /*
     * Depth above param_max: ERR_LIMIT.  For ring_sig/v1 the depth bound is
     * 1<<16 = 65536; depth binds from %dirs, so %dirs : byte[65537] exceeds
     * it.  The bound is checked before the siblings length, so %sib need
     * not be depth*node bytes.
     */
    r = parse_str(HDR "WITNESS  -> %sk   : byte[16]\n"
                      "WITNESS  -> %dirs : byte[65537]\n" /* > 65536 */
                      "WITNESS  -> %sib  : byte[32]\n"
                      "INSTANCE -> %root : byte[16]\n"
                      "stdlib/crypto/ring_sig/v1[aes_dm_norm]"
                      "(%sk, %dirs, %sib, %root)\n");
    check("error: depth above param_max => ERR_LIMIT",
          r == VOLEITH_SHIPSHAPE_ERR_LIMIT);
}

/* merkle/path_secret[<type>] at depth 2 with an L-byte leaf. */
static int
path_secret_result(const char *type, unsigned int leaf, unsigned int node)
{
    char src[512];

    snprintf(src, sizeof(src),
             HDR "WITNESS  -> %%leaf : byte[%u]\n"
                 "WITNESS  -> %%sib  : byte[%u]\n"
                 "WITNESS  -> %%dirs : byte[2]\n"
                 "stdlib/crypto/merkle/path_secret[%s]"
                 "(%%leaf, %%sib, %%dirs) -> %%root\n",
             leaf, 2 * node, type);
    return parse_str(src);
}

/* node_hash/leaf[<type>] with an L-byte leaf. */
static int
leaf_result(const char *type, unsigned int leaf)
{
    char src[256];

    snprintf(src, sizeof(src),
             HDR "WITNESS -> %%data : byte[%u]\n"
                 "stdlib/crypto/node_hash/leaf[%s](%%data) -> %%n\n",
             leaf, type);
    return parse_str(src);
}

/* ring_sig/v1[<type>] at depth 2 with an sk-byte secret key. */
static int
ring_sig_result(const char *type, unsigned int sk, unsigned int node)
{
    char src[512];

    snprintf(src, sizeof(src),
             HDR "WITNESS  -> %%sk   : byte[%u]\n"
                 "WITNESS  -> %%dirs : byte[2]\n"
                 "WITNESS  -> %%sib  : byte[%u]\n"
                 "INSTANCE -> %%root : byte[%u]\n"
                 "stdlib/crypto/ring_sig/v1[%s](%%sk, %%dirs, %%sib, %%root)\n",
             sk, 2 * node, node, type);
    return parse_str(src);
}

/* indexed_merkle/nonmember_secret[<type>] at depth 2 with tb and ib. */
static int
indexed_result(const char *type, unsigned int tb, unsigned int ib,
               unsigned int node)
{
    char src[768];

    snprintf(src, sizeof(src),
             HDR "WITNESS  -> %%target : byte[%u]\n"
                 "WITNESS  -> %%low    : byte[%u]\n"
                 "WITNESS  -> %%hi     : byte[%u]\n"
                 "WITNESS  -> %%nidx   : byte[%u]\n"
                 "WITNESS  -> %%sib    : byte[%u]\n"
                 "WITNESS  -> %%dirs   : byte[2]\n"
                 "INSTANCE -> %%root   : byte[%u]\n"
                 "stdlib/crypto/indexed_merkle/nonmember_secret[%s]"
                 "(%%target, %%low, %%hi, %%nidx, %%sib, %%dirs, %%root)\n",
             tb, tb, tb, ib, 2 * node, node, type);
    return parse_str(src);
}

/*
 * Group D: the leaf rule (the Shipshape spec 7).
 *
 * Fixed-leaf types used here (fixed leaf width / leaf capacity, bytes):
 *   hirose_fixed_32_norm       32 / 32     node 32
 *   grostl_256_fixed_norm      32 / 64     node 32
 *   grostl_256_fixed_128_d7    32 / 128    node 32
 */
static void
test_leaf_rule(void)
{
    /* Capacity rule, merkle/path_secret: L at most the leaf capacity. */
    check("leaf rule: path_secret[hirose_fixed_32_norm] L=32 ok",
          path_secret_result("hirose_fixed_32_norm", 32, 32) == 0);
    check("leaf rule: path_secret[hirose_fixed_32_norm] L=33 => ERR_TYPE",
          path_secret_result("hirose_fixed_32_norm", 33, 32) ==
              VOLEITH_SHIPSHAPE_ERR_TYPE);
    check("leaf rule: path_secret[grostl_256_fixed_norm] L=64 ok",
          path_secret_result("grostl_256_fixed_norm", 64, 32) == 0);
    check("leaf rule: path_secret[grostl_256_fixed_norm] L=65 => ERR_TYPE",
          path_secret_result("grostl_256_fixed_norm", 65, 32) ==
              VOLEITH_SHIPSHAPE_ERR_TYPE);
    check("leaf rule: path_secret[grostl_256_fixed_128_d7] L=128 ok",
          path_secret_result("grostl_256_fixed_128_d7", 128, 32) == 0);
    check("leaf rule: path_secret[grostl_256_fixed_128_d7] L=129 => ERR_TYPE",
          path_secret_result("grostl_256_fixed_128_d7", 129, 32) ==
              VOLEITH_SHIPSHAPE_ERR_TYPE);

    /* Capacity rule, node_hash/leaf. */
    check("leaf rule: node_hash/leaf[grostl_256_fixed_norm] L=64 ok",
          leaf_result("grostl_256_fixed_norm", 64) == 0);
    check("leaf rule: node_hash/leaf[grostl_256_fixed_norm] L=65 => ERR_TYPE",
          leaf_result("grostl_256_fixed_norm", 65) ==
              VOLEITH_SHIPSHAPE_ERR_TYPE);

    /* Exact rule, ring_sig/v1: sk is the fixed leaf width, no other. */
    check("leaf rule: ring_sig/v1[grostl_256_fixed_norm] sk=32 ok",
          ring_sig_result("grostl_256_fixed_norm", 32, 32) == 0);
    check("leaf rule: ring_sig/v1[grostl_256_fixed_norm] sk=64 => ERR_TYPE",
          ring_sig_result("grostl_256_fixed_norm", 64, 32) ==
              VOLEITH_SHIPSHAPE_ERR_TYPE);
    check("leaf rule: ring_sig/v1[hirose_fixed_32_norm] sk=16 => ERR_TYPE",
          ring_sig_result("hirose_fixed_32_norm", 16, 32) ==
              VOLEITH_SHIPSHAPE_ERR_TYPE);

    /* Indexed-record rule: the record is 2*tb + ib bytes, at most the leaf
     * capacity.  tb=28, ib=8 is 64 bytes; tb=29 is 66. */
    check("leaf rule: indexed[grostl_256_fixed_norm] record 64 ok",
          indexed_result("grostl_256_fixed_norm", 28, 8, 32) == 0);
    check("leaf rule: indexed[grostl_256_fixed_norm] record 66 => ERR_TYPE",
          indexed_result("grostl_256_fixed_norm", 29, 8, 32) ==
              VOLEITH_SHIPSHAPE_ERR_TYPE);
    check("leaf rule: indexed[grostl_256_fixed_128_d7] record 128 ok",
          indexed_result("grostl_256_fixed_128_d7", 60, 8, 32) == 0);
}

int
main(void)
{
    printf("test_shipshape_crypto_v2_parse\n");

    test_smoke_paths();
    test_smoke_node_hash();
    test_errors();
    test_leaf_rule();

    printf("%d/%d tests passed\n", pass_count, test_count);
    return pass_count == test_count ? 0 : 1;
}
