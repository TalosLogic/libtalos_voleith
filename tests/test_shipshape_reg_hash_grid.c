/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * test_shipshape_reg_hash_grid.c - hash-parametric registry equivalence
 * tests.
 *
 * For each hash-parametric entry, every grid point's live body_hash
 * must equal the corresponding frozen table row.  This is the
 * in-process analog of the registry-diff CI gate: if the live builders
 * diverge from the frozen table, at least one of these checks fails.
 *
 * After a change to a hash-parametric body, grid or type table, regenerate
 * the frozen table:
 *
 *   cmake -S . -B build -DVOLEITH_BUILD_REGISTRY_FREEZE=ON
 *   cmake --build build --target shipshape_registry_freeze
 *   ./build/tools/shipshape_registry_freeze/shipshape_registry_freeze \
 *       > parsers/shipshape_registry_table.c
 */

#include "gf8_circuit_fingerprint.h"
#include "shipshape_node_hash_types.h"
#include "shipshape_registry.h"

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

int
main(void)
{
    size_t i, g, b;
    size_t hcount;
    char label[256];

    printf("test_shipshape_reg_hash_grid: starting\n");

    hcount = voleith_shipshape_reg_hash_descriptor_count();

    /*
     * Sanity: live descriptor count matches frozen table count.
     */
    snprintf(label, sizeof(label),
             "descriptor count matches frozen table count");
    check(label, hcount == voleith_shipshape_reg_hash_count);

    for (i = 0; i < hcount; i++) {
        const voleith_shipshape_reg_hash_entry_t *fe =
            &voleith_shipshape_reg_hash[i];
        voleith_shipshape_reg_hash_body_t live_grid[64];
        size_t live_n;
        const char *fqn = NULL;

        voleith_shipshape_reg_hash_descriptor(i, &fqn, NULL, NULL, NULL, NULL,
                                              NULL, NULL, NULL, NULL, NULL,
                                              NULL, NULL);

        live_n = voleith_shipshape_reg_hash_grid(i, live_grid, 64);

        /*
         * Grid size: live count matches frozen n_bodies.
         */
        snprintf(label, sizeof(label), "entry %zu (%s): grid size matches", i,
                 fqn ? fqn : "?");
        check(label, live_n == fe->n_bodies);

        for (g = 0; g < live_n && g < fe->n_bodies; g++) {
            uint8_t live_hash[VOLEITH_SHIPSHAPE_REGISTRY_BODY_HASH_BYTES];
            int rc;

            /*
             * Derive the live body hash for this grid point.
             */
            rc = voleith_shipshape_reg_hash_body_hash(
                i, live_grid[g].type_id, live_grid[g].params, live_hash);

            snprintf(label, sizeof(label),
                     "entry %zu (%s) grid[%zu] type_id=%u: body_hash ok", i,
                     fqn ? fqn : "?", g, live_grid[g].type_id);
            check(label, rc == 0);
            if (rc != 0)
                continue;

            /*
             * Compare live hash against frozen table row.
             */
            snprintf(label, sizeof(label),
                     "entry %zu (%s) grid[%zu] type_id=%u: "
                     "live == frozen hash",
                     i, fqn ? fqn : "?", g, live_grid[g].type_id);
            check(label,
                  memcmp(live_hash, fe->bodies[g].hash,
                         VOLEITH_SHIPSHAPE_REGISTRY_BODY_HASH_BYTES) == 0);

            /*
             * type_id and params must match between live grid and frozen row.
             */
            snprintf(label, sizeof(label),
                     "entry %zu (%s) grid[%zu]: type_id matches", i,
                     fqn ? fqn : "?", g);
            check(label, live_grid[g].type_id == fe->bodies[g].type_id);

            snprintf(label, sizeof(label),
                     "entry %zu (%s) grid[%zu]: params match", i,
                     fqn ? fqn : "?", g);
            {
                int params_ok = 1;
                for (b = 0; b < VOLEITH_SHIPSHAPE_REG_MAX_PARAMS; b++) {
                    if (live_grid[g].params[b] != fe->bodies[g].params[b])
                        params_ok = 0;
                }
                check(label, params_ok);
            }
        }

        /*
         * Leaf rule: the frozen row carries the live rule, and every grid
         * row passes it (voleith_shipshape_reg_hash_leaf_check).  For a
         * fixed-leaf type, a leaf one byte above the capacity is refused
         * by the CAPACITY and INDEXED_RECORD rules, and a width other than
         * the fixed one by the EXACT rule.
         */
        snprintf(label, sizeof(label), "entry %zu (%s): leaf rule matches", i,
                 fqn ? fqn : "?");
        check(label, fe->leaf_rule == voleith_shipshape_reg_hash_leaf_rule(i));
        for (g = 0; g < fe->n_bodies; g++) {
            const voleith_shipshape_node_hash_type_t *te;
            uint32_t over[VOLEITH_SHIPSHAPE_REG_MAX_PARAMS];

            te = voleith_shipshape_node_hash_type_by_id(fe->bodies[g].type_id);
            snprintf(label, sizeof(label),
                     "entry %zu (%s) grid[%zu]: type resolves", i,
                     fqn ? fqn : "?", g);
            check(label, te != NULL && te->vt != NULL);
            if (te == NULL || te->vt == NULL)
                continue;

            snprintf(label, sizeof(label),
                     "entry %zu (%s) grid[%zu] %s: leaf rule accepts the row",
                     i, fqn ? fqn : "?", g, te->name);
            check(label, voleith_shipshape_reg_hash_leaf_check(
                             i, te->vt, fe->bodies[g].params) == 0);

            if (te->vt->fixed_leaf_bytes == 0 ||
                fe->leaf_rule == VOLEITH_SS_LEAF_NONE)
                continue; /* variable leaf, or no leaf data in the entry */

            for (b = 0; b < VOLEITH_SHIPSHAPE_REG_MAX_PARAMS; b++)
                over[b] = fe->bodies[g].params[b];
            if (fe->leaf_rule == VOLEITH_SS_LEAF_EXACT)
                over[fe->leaf_param] = (uint32_t)te->vt->fixed_leaf_bytes + 1u;
            else if (fe->leaf_rule == VOLEITH_SS_LEAF_CAPACITY)
                over[fe->leaf_param] = (uint32_t)te->vt->leaf_block_bytes + 1u;
            else /* INDEXED_RECORD: 2*tb + ib, ib one above the capacity */
                over[fe->leaf_param + 1] =
                    (uint32_t)te->vt->leaf_block_bytes + 1u;
            snprintf(label, sizeof(label),
                     "entry %zu (%s) grid[%zu] %s: leaf above the limit "
                     "is refused",
                     i, fqn ? fqn : "?", g, te->name);
            check(label,
                  voleith_shipshape_reg_hash_leaf_check(i, te->vt, over) != 0);
            snprintf(label, sizeof(label),
                     "entry %zu (%s) grid[%zu] %s: no standalone body above "
                     "the limit",
                     i, fqn ? fqn : "?", g, te->name);
            check(label, voleith_shipshape_reg_hash_build_standalone(
                             i, te->type_id, over) == NULL);
        }
    }

    printf("test_shipshape_reg_hash_grid: %d/%d passed\n", pass_count,
           test_count);
    return (pass_count == test_count) ? 0 : 1;
}
