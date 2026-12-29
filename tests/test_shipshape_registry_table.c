/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * test_shipshape_registry_table.c - registry freeze table tests (format
 * major 2, stdlib crypto-v1).
 *
 * Tests:
 *   1: table compiles, links, and has the expected entry counts (23
 *      standalone, of which 4 declare a selector; 6 hash-parametric)
 *   2: every entry is well-formed (FQN, kind, signature, bodies)
 *   3: FQNs are unique
 *   4: frozen table agrees with the live descriptors (FQN, kind,
 *      signature, parameter bounds, grid)
 *   5: re-derivation: each frozen body hash equals a fresh fingerprint
 *      of the standalone body built from the C builders (also flags the
 *      placeholder zeros in an un-frozen table)
 *   6: parametric grids cover the STDLIB §3.4 required points
 */

#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "shipshape_registry.h"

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

/* 3 helper gadgets + 8 norm + 8 d7 + 4 with a selector (the KDF; norm and
 * d7). */
#define EXPECTED_ENTRIES 23
#define EXPECTED_HASH_ENTRIES 6 /* hash-parametric */
#define EXPECTED_MAX_VECTOR_LEN (1u << 20)

/* ================================================================
 * Test 1: count
 * ================================================================ */
static void
test_count_matches(void)
{
    check("registry count == 23",
          voleith_shipshape_registry_count == EXPECTED_ENTRIES);
    check("hash-parametric count == 6",
          voleith_shipshape_reg_hash_count == EXPECTED_HASH_ENTRIES);
    check("hash descriptor count == hash-parametric count",
          voleith_shipshape_reg_hash_descriptor_count() ==
              voleith_shipshape_reg_hash_count);
    check("descriptor count == registry count",
          voleith_shipshape_registry_descriptor_count() ==
              voleith_shipshape_registry_count);
}

/* ================================================================
 * Test 2: every entry well-formed
 * ================================================================ */
static void
test_entries_well_formed(void)
{
    int all_ok = 1;
    for (size_t i = 0; i < voleith_shipshape_registry_count; i++) {
        const voleith_shipshape_reg_entry_t *e = &voleith_shipshape_registry[i];
        if (e->fqn == NULL || strncmp(e->fqn, "stdlib/crypto/", 14) != 0) {
            printf("  entry %zu: bad fqn\n", i);
            all_ok = 0;
        }
        if (e->signature == NULL || e->signature[0] == '\0') {
            printf("  entry %zu: empty signature\n", i);
            all_ok = 0;
        }
        if (e->bodies == NULL || e->n_bodies == 0) {
            printf("  entry %zu: no bodies\n", i);
            all_ok = 0;
        }
        if (e->n_sels > 0) {
            /* An entry with selectors: a declaration with min <= max for
             * each, and a value row per body.  Its grid has a point per
             * selector value, and its length bound is its own. */
            if (e->n_sels > VOLEITH_SHIPSHAPE_REG_MAX_SELS ||
                e->sel_values == NULL || e->param_min > e->param_max) {
                printf("  entry %zu: malformed selector entry\n", i);
                all_ok = 0;
            }
            for (size_t k = 0;
                 k < e->n_sels && k < VOLEITH_SHIPSHAPE_REG_MAX_SELS; k++)
                if (e->sels[k].min > e->sels[k].max) {
                    printf("  entry %zu: selector %zu range\n", i, k);
                    all_ok = 0;
                }
        } else if (e->sel_values != NULL) {
            printf("  entry %zu: selector values without selectors\n", i);
            all_ok = 0;
        } else if (e->kind == VOLEITH_SHIPSHAPE_REG_FIXED) {
            if (e->n_bodies != 1 || e->bodies[0].param != 0 ||
                e->param_min != 0 || e->param_max != 0) {
                printf("  entry %zu: malformed FIXED entry\n", i);
                all_ok = 0;
            }
        } else {
            if (e->param_min != 0 || e->param_max != EXPECTED_MAX_VECTOR_LEN) {
                printf("  entry %zu: bad PARAMETRIC bounds\n", i);
                all_ok = 0;
            }
        }
    }
    check("all entries well-formed", all_ok);
}

/* ================================================================
 * Test 3: FQN uniqueness
 * ================================================================ */
static void
test_fqn_unique(void)
{
    int unique = 1;
    for (size_t i = 0; i < voleith_shipshape_registry_count; i++)
        for (size_t j = i + 1; j < voleith_shipshape_registry_count; j++)
            if (strcmp(voleith_shipshape_registry[i].fqn,
                       voleith_shipshape_registry[j].fqn) == 0) {
                printf("  duplicate FQN: %s\n",
                       voleith_shipshape_registry[i].fqn);
                unique = 0;
            }
    check("FQNs are unique", unique);
}

/* ================================================================
 * Test 4: frozen table agrees with the live descriptors
 * ================================================================ */
static void
test_table_matches_descriptors(void)
{
    int ok = 1;
    for (size_t i = 0; i < voleith_shipshape_registry_count; i++) {
        const char *fqn = NULL, *sig = NULL;
        voleith_shipshape_reg_kind_t kind = VOLEITH_SHIPSHAPE_REG_FIXED;
        uint32_t pmin = 0, pmax = 0;
        if (voleith_shipshape_registry_descriptor(i, &fqn, &kind, &sig, &pmin,
                                                  &pmax) != 0) {
            printf("  entry %zu: no descriptor\n", i);
            ok = 0;
            continue;
        }
        const voleith_shipshape_reg_entry_t *e = &voleith_shipshape_registry[i];
        if (strcmp(fqn, e->fqn) != 0 || kind != e->kind ||
            strcmp(sig, e->signature) != 0 || pmin != e->param_min ||
            pmax != e->param_max ||
            voleith_shipshape_registry_introduced_version(i) !=
                e->introduced_version) {
            printf("  entry %zu: descriptor/table mismatch (%s)\n", i, e->fqn);
            ok = 0;
        }

        /* Selector declarations: frozen row == live descriptor. */
        {
            voleith_ss_sel_decl_t ls[VOLEITH_SHIPSHAPE_REG_MAX_SELS];
            size_t ln = voleith_shipshape_registry_selectors(i, ls);

            if (ln != e->n_sels || ln > VOLEITH_SHIPSHAPE_REG_MAX_SELS) {
                printf("  entry %zu: selector count mismatch\n", i);
                ok = 0;
            } else {
                for (size_t k = 0; k < ln; k++)
                    if (ls[k].kind != e->sels[k].kind ||
                        ls[k].min != e->sels[k].min ||
                        ls[k].max != e->sels[k].max) {
                        printf("  entry %zu: selector %zu mismatch\n", i, k);
                        ok = 0;
                    }
            }
        }

        uint32_t grid[64];
        size_t glen = voleith_shipshape_registry_grid(i, grid, 64);
        if (glen != e->n_bodies) {
            printf("  entry %zu: grid length %zu != n_bodies %zu\n", i, glen,
                   e->n_bodies);
            ok = 0;
        } else {
            for (size_t g = 0; g < glen; g++) {
                const voleith_ss_sel_value_t *lv =
                    voleith_shipshape_registry_grid_sel(i, g);

                if (grid[g] != e->bodies[g].param) {
                    printf("  entry %zu: grid[%zu] param mismatch\n", i, g);
                    ok = 0;
                }
                /* Selector values of the row: frozen == live. */
                if ((lv == NULL) != (e->n_sels == 0) ||
                    (lv != NULL && e->sel_values == NULL)) {
                    printf("  entry %zu: grid[%zu] selector row\n", i, g);
                    ok = 0;
                    continue;
                }
                for (size_t k = 0; lv != NULL && k < e->n_sels; k++) {
                    const voleith_ss_sel_value_t *fv =
                        &e->sel_values[g * e->n_sels + k];

                    if (fv->kind != lv[k].kind || fv->value != lv[k].value ||
                        (fv->kind == VOLEITH_SS_SEL_BYTES && fv->value > 0 &&
                         (fv->bytes == NULL || lv[k].bytes == NULL ||
                          memcmp(fv->bytes, lv[k].bytes, fv->value) != 0))) {
                        printf("  entry %zu: grid[%zu] selector %zu value\n", i,
                               g, k);
                        ok = 0;
                    }
                }
            }
        }
    }
    check("frozen table matches live descriptors", ok);
}

/* ================================================================
 * Test 5: re-derivation (the freeze guarantee)
 * ================================================================ */
static void
test_rederivation(void)
{
    int match = 1;
    int placeholders = 0;
    uint8_t zero[VOLEITH_SHIPSHAPE_REGISTRY_BODY_HASH_BYTES] = {0};

    for (size_t i = 0; i < voleith_shipshape_registry_count; i++) {
        const voleith_shipshape_reg_entry_t *e = &voleith_shipshape_registry[i];
        for (size_t g = 0; g < e->n_bodies; g++) {
            uint8_t got[VOLEITH_SHIPSHAPE_REGISTRY_BODY_HASH_BYTES];
            /* The row's selector values come from the frozen table, so
             * this re-derives the hash at what the row says it holds. */
            const voleith_ss_sel_value_t *sv =
                (e->n_sels > 0 && e->sel_values != NULL)
                    ? &e->sel_values[g * e->n_sels]
                    : NULL;

            if (voleith_shipshape_registry_body_hash(i, e->bodies[g].param, sv,
                                                     got) != 0) {
                printf("  entry %zu param %u: build failed\n", i,
                       e->bodies[g].param);
                match = 0;
                continue;
            }
            if (memcmp(e->bodies[g].hash, zero, sizeof(zero)) == 0)
                placeholders++;
            if (memcmp(got, e->bodies[g].hash, sizeof(got)) != 0)
                match = 0;
        }
    }

    if (placeholders > 0)
        printf("  NOTE: %d placeholder (zero) body hash(es); regenerate "
               "parsers/shipshape_registry_table.c with "
               "shipshape_registry_freeze.\n",
               placeholders);

    check("frozen body hashes match fresh derivation", match);
    check("no placeholder body hashes remain", placeholders == 0);
}

/* ================================================================
 * Test 6: parametric grids cover the STDLIB §3.4 required points
 * ================================================================ */
static const voleith_shipshape_reg_entry_t *
find_entry(const char *fqn)
{
    for (size_t i = 0; i < voleith_shipshape_registry_count; i++)
        if (strcmp(voleith_shipshape_registry[i].fqn, fqn) == 0)
            return &voleith_shipshape_registry[i];
    return NULL;
}

static int
grid_has(const voleith_shipshape_reg_entry_t *e, uint32_t p)
{
    for (size_t i = 0; i < e->n_bodies; i++)
        if (e->bodies[i].param == p)
            return 1;
    return 0;
}

static void
require_points(const char *fqn, const uint32_t *pts, size_t n, int *ok)
{
    const voleith_shipshape_reg_entry_t *e = find_entry(fqn);
    if (e == NULL) {
        printf("  missing entry %s\n", fqn);
        *ok = 0;
        return;
    }
    for (size_t i = 0; i < n; i++)
        if (!grid_has(e, pts[i])) {
            printf("  %s: grid missing required param %u\n", fqn, pts[i]);
            *ok = 0;
        }
}

static void
test_grid_coverage(void)
{
    /* §3.4: smallest (0), each block boundary, published vector sizes.
     * CMAC block boundary is 16 (no pad) / 17 (pad); RFC 4493 sizes are
     * 0, 16, 40, 64.  Grøstl 1->2 boundary: 55/56 (256), 119/120 (512). */
    static const uint32_t cmac_pts[] = {0, 16, 17, 40, 64};
    static const uint32_t g256_pts[] = {0, 55, 56, 119, 120};
    static const uint32_t g512_pts[] = {0, 119, 120, 247, 248};
    int ok = 1;

    require_points("stdlib/crypto/cmac/aes_128_norm", cmac_pts, 5, &ok);
    require_points("stdlib/crypto/cmac/aes_256_norm", cmac_pts, 5, &ok);
    require_points("stdlib/crypto/grostl/hash_256_norm", g256_pts, 5, &ok);
    require_points("stdlib/crypto/grostl/hash_512_norm", g512_pts, 5, &ok);
    /* The d7 entries share the same parametric grids. */
    require_points("stdlib/crypto/cmac/aes_128_d7", cmac_pts, 5, &ok);
    require_points("stdlib/crypto/cmac/aes_256_d7", cmac_pts, 5, &ok);
    require_points("stdlib/crypto/grostl/hash_256_d7", g256_pts, 5, &ok);
    require_points("stdlib/crypto/grostl/hash_512_d7", g512_pts, 5, &ok);

    check("parametric grids cover STDLIB §3.4 required points", ok);
}

/* ================================================================
 * Test 7: the removed names of format major 1 are not in the table, every
 * entry is in crypto-v1, and each frozen leaf rule is the live one
 * ================================================================ */

static void
test_removed_names(void)
{
    static const char *const removed[] = {
        "stdlib/crypto/aes/encrypt_rounds_128",
        "stdlib/crypto/aes/encrypt_128",
        "stdlib/crypto/aes/encrypt_rounds_256",
        "stdlib/crypto/aes/encrypt_256",
        "stdlib/crypto/cmac/aes_128",
        "stdlib/crypto/cmac/aes_256",
        "stdlib/crypto/grostl/hash_256",
        "stdlib/crypto/grostl/hash_512",
        "stdlib/crypto/grostl/hash_256_t27",
        "stdlib/crypto/grostl/hash_512_t59",
        "stdlib/crypto/grostl/hash_256_t27_norm",
        "stdlib/crypto/grostl/hash_512_t59_norm",
    };
    int ok = 1;

    for (size_t i = 0; i < sizeof(removed) / sizeof(removed[0]); i++)
        if (find_entry(removed[i]) != NULL) {
            printf("  removed entry still present: %s\n", removed[i]);
            ok = 0;
        }
    check("the twelve removed entries are absent", ok);

    ok = 1;
    for (size_t i = 0; i < voleith_shipshape_registry_count; i++)
        if (voleith_shipshape_registry[i].introduced_version != 1)
            ok = 0;
    for (size_t i = 0; i < voleith_shipshape_reg_hash_count; i++)
        if (voleith_shipshape_reg_hash[i].introduced_version != 1)
            ok = 0;
    check("every entry is in crypto-v1", ok);

    ok = 1;
    for (size_t i = 0; i < voleith_shipshape_reg_hash_count; i++)
        if (voleith_shipshape_reg_hash[i].leaf_rule !=
            voleith_shipshape_reg_hash_leaf_rule(i))
            ok = 0;
    check("frozen leaf rules match the live descriptors", ok);
}

/* ================================================================
 * main
 * ================================================================ */
int
main(void)
{
    printf("test_shipshape_registry_table: registry freeze table\n");

    test_count_matches();
    test_entries_well_formed();
    test_fqn_unique();
    test_table_matches_descriptors();
    test_rederivation();
    test_grid_coverage();
    test_removed_names();

    printf("  %d / %d passed\n", pass_count, test_count);
    return (pass_count == test_count) ? 0 : 1;
}
