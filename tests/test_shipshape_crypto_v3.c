/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * test_shipshape_crypto_v3.c - conformance for the norm and d7 constructions
 * of format major 2 (the Shipshape spec 7): the standalone entries and the
 * node-hash types, and the absence of the format major 1 names.
 *
 * Checks:
 *   - A file calling a norm node-hash bracket
 *     (merkle/path_secret[aes_dm_norm]) parses and names its region; the
 *     same for the d7 bracket (merkle/path_secret[aes_dm_d7]).
 *   - A file calling a norm standalone entry (aes/encrypt_128_norm) and a
 *     d7 standalone entry (aes/encrypt_128_d7) parses.
 *   - A node-hash type name of format major 1 that has no major 2 type
 *     (aes_dm, grostl_256, aes_cmac_128_norm) is ERR_REGISTRY.
 *   - A standalone entry name of format major 1 that has no major 2 entry
 *     (aes/encrypt_128) is ERR_REGISTRY.
 *   - The stdlib lines crypto-v2, crypto-v3 and crypto-v4 are ERR_HEADER.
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

static int
parse_into(const char *buf, voleith_shipshape_parsed_t *p)
{
    return voleith_shipshape_parse_buffer(p, buf, 0, NULL);
}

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
 * merkle/path_secret[<type>] for the two AES Davies-Meyer types.  Both have
 * node_bytes=16 and a variable leaf.  depth=2, L=16: leaf byte[16],
 * siblings byte[32], dirs byte[2].
 */
static void
smoke_bracket(const char *type)
{
    voleith_shipshape_parsed_t p;
    char src[512], want[128], label[160];
    int r;

    snprintf(src, sizeof(src),
             HDR "WITNESS  -> %%leaf : byte[16]\n"
                 "WITNESS  -> %%sib  : byte[32]\n"
                 "WITNESS  -> %%dirs : byte[2]\n"
                 "stdlib/crypto/merkle/path_secret[%s]"
                 "(%%leaf, %%sib, %%dirs) -> %%root\n",
             type);
    snprintf(want, sizeof(want), "stdlib/crypto/merkle/path_secret[%s]", type);

    r = parse_into(src, &p);
    snprintf(label, sizeof(label), "smoke: path_secret[%s] parses", type);
    check(label, r == 0);
    snprintf(label, sizeof(label), "smoke: path_secret[%s] one region", type);
    check(label, r == 0 && p.n_regions == 1);
    snprintf(label, sizeof(label), "smoke: path_secret[%s] region name", type);
    check(label,
          r == 0 && p.n_regions == 1 && strcmp(p.regions[0].name, want) == 0);
    voleith_shipshape_parsed_free(&p);
}

static void
test_smoke_brackets(void)
{
    smoke_bracket("aes_dm_norm");
    smoke_bracket("aes_dm_d7");
}

/*
 * aes/encrypt_128_norm and aes/encrypt_128_d7 standalone entries.
 * Signature: (key : byte[16], pt : byte[16]) -> (ct : byte[16]).
 */
static void
test_smoke_standalone(void)
{
    int r;

    r = parse_str(HDR "WITNESS  -> %key : byte[16]\n"
                      "WITNESS  -> %pt  : byte[16]\n"
                      "stdlib/crypto/aes/encrypt_128_norm(%key, %pt) -> %ct\n");
    check("smoke: aes/encrypt_128_norm parses", r == 0);

    r = parse_str(HDR "WITNESS  -> %key : byte[16]\n"
                      "WITNESS  -> %pt  : byte[16]\n"
                      "stdlib/crypto/aes/encrypt_128_d7(%key, %pt) -> %ct\n");
    check("smoke: aes/encrypt_128_d7 parses", r == 0);
}

/* A path_secret call under a type name, returning the parse result. */
static int
bracket_result(const char *type, unsigned int leaf, unsigned int sib)
{
    char src[512];

    snprintf(src, sizeof(src),
             HDR "WITNESS  -> %%leaf : byte[%u]\n"
                 "WITNESS  -> %%sib  : byte[%u]\n"
                 "WITNESS  -> %%dirs : byte[2]\n"
                 "stdlib/crypto/merkle/path_secret[%s]"
                 "(%%leaf, %%sib, %%dirs) -> %%root\n",
             leaf, sib, type);
    return parse_str(src);
}

/*
 * The names of format major 1 that have no format major 2 counterpart are
 * unknown names, and the three later stdlib lines are not accepted.
 */
static void
test_removed(void)
{
    static const char *const versions[] = {"crypto-v2", "crypto-v3",
                                           "crypto-v4"};
    int r;

    /* Frozen-form node-hash type names. */
    check("removed: node-hash type aes_dm => ERR_REGISTRY",
          bracket_result("aes_dm", 16, 32) == VOLEITH_SHIPSHAPE_ERR_REGISTRY);
    check("removed: node-hash type hirose => ERR_REGISTRY",
          bracket_result("hirose", 32, 64) == VOLEITH_SHIPSHAPE_ERR_REGISTRY);
    /* The four Merkle-Damgard Grostl types. */
    check("removed: node-hash type grostl_256 => ERR_REGISTRY",
          bracket_result("grostl_256", 32, 64) ==
              VOLEITH_SHIPSHAPE_ERR_REGISTRY);
    check("removed: node-hash type grostl_512_norm => ERR_REGISTRY",
          bracket_result("grostl_512_norm", 64, 128) ==
              VOLEITH_SHIPSHAPE_ERR_REGISTRY);
    /* The CMAC types. */
    check("removed: node-hash type aes_cmac_128 => ERR_REGISTRY",
          bracket_result("aes_cmac_128", 16, 32) ==
              VOLEITH_SHIPSHAPE_ERR_REGISTRY);
    check("removed: node-hash type aes_cmac_128_norm => ERR_REGISTRY",
          bracket_result("aes_cmac_128_norm", 16, 32) ==
              VOLEITH_SHIPSHAPE_ERR_REGISTRY);

    /* The frozen-form standalone entry. */
    r = parse_str(HDR "WITNESS -> %key : byte[16]\n"
                      "WITNESS -> %pt  : byte[16]\n"
                      "stdlib/crypto/aes/encrypt_128(%key, %pt) -> %ct\n");
    check("removed: aes/encrypt_128 => ERR_REGISTRY",
          r == VOLEITH_SHIPSHAPE_ERR_REGISTRY);

    /* The stdlib lines of format major 1 above crypto-v1. */
    for (size_t i = 0; i < sizeof(versions) / sizeof(versions[0]); i++) {
        char src[256], label[96];

        snprintf(src, sizeof(src),
                 ".shipshape 2\n"
                 "field GF(2^8) irreducible 0x11B\n"
                 "stdlib %s\n"
                 "WITNESS -> %%a : byte\n"
                 "stdlib/crypto/aes/sbox(%%a) -> %%b\n",
                 versions[i]);
        snprintf(label, sizeof(label), "removed: stdlib %s => ERR_HEADER",
                 versions[i]);
        check(label, parse_str(src) == VOLEITH_SHIPSHAPE_ERR_HEADER);
    }
}

int
main(void)
{
    printf("test_shipshape_crypto_v3\n");

    test_smoke_brackets();
    test_smoke_standalone();
    test_removed();

    printf("%d/%d tests passed\n", pass_count, test_count);
    return pass_count == test_count ? 0 : 1;
}
