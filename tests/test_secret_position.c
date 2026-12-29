/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * test_secret_position.c - results of the code that 2.0.0 rewrote so that a
 * secret position does not decide a branch, a loop count or an address.
 *
 * The rewrites must give the results of the code they replace.  Each one is
 * compared here with a plain reference written in this file (a compare that
 * stops at the first difference, a scan that leaves at the record found, a
 * memcpy at the index):
 *
 *   1. The helpers of core/ct_mask.h: comparisons of little-endian
 *      integers, the node of a level at an index, the status select.
 *   2. voleith_merkle_vt_compute_path and its GF(2) twin: every index of
 *      trees of 1 to 16 leaves.
 *   3. voleith_imt_vt_lookup_nonmember: valid record sets over a small
 *      value range, so that members, covered gaps and uncovered gaps all
 *      occur; the result, the index and the path.
 *   4. The opener's two verify functions: OK, ESYNDROME, EIDENTITY, and
 *      ESYNDROME when both checks fail.
 *   5. The three evaluators: 0 for a witness that violates the first, the
 *      last, or every constraint, 1 for one that violates none.
 *   6. voleith_gf128_eq / _gf192_eq / _gf256_eq on operands that differ in
 *      one limb, and voleith_gf8_mul_matrix against voleith_gf8_mul.
 *
 * This file checks results.  That the new code has no branch on the secret
 * is checked by tools/ct_trace (imt_lookup_gap, imt_lookup_byte,
 * merkle_path, merkle_bit_path, opener_verify_argus, opener_verify_shake,
 * eval_fail_bit, eval_fail_gf8, eval_fail_gf16).
 */

#include "circuit.h"
#include "ct_mask.h"
#include "field.h"
#include "field16.h"
#include "gf16_circuit.h"
#include "gf8_circuit.h"
#include "indexed_merkle_vt_gf8_helpers.h"
#include "merkle_bit_vt_helpers.h"
#include "merkle_vt_gf8_helpers.h"
#include "node_hash_bit_vt.h"
#include "node_hash_vt.h"
#include "rs_opener_argus_gf8.h"
#include "rs_opener_shake.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int test_count = 0;
static int pass_count = 0;

static void
check(const char *name, int cond)
{
    test_count++;
    if (cond)
        pass_count++;
    else
        printf("  FAIL: %s\n", name);
}

static uint64_t rng_state = 0x9e3779b97f4a7c15ULL;

static uint32_t
rnd(void)
{
    rng_state ^= rng_state << 13;
    rng_state ^= rng_state >> 7;
    rng_state ^= rng_state << 17;
    return (uint32_t)(rng_state >> 11);
}

static void
fill(uint8_t *dst, size_t n)
{
    for (size_t i = 0; i < n; i++)
        dst[i] = (uint8_t)rnd();
}

/* Reference: little-endian compare that stops at the first difference. */
static int
ref_cmp(const uint8_t *a, const uint8_t *b, size_t n)
{
    for (size_t i = n; i > 0; i--) {
        if (a[i - 1] < b[i - 1])
            return -1;
        if (a[i - 1] > b[i - 1])
            return 1;
    }
    return 0;
}

/* ---- 1: helpers ---- */

static void
test_helpers(void)
{
    static const size_t sv[] = {0,
                                1,
                                2,
                                255,
                                256,
                                (size_t)1 << 31,
                                (size_t)1 << (sizeof(size_t) * 8u - 1u),
                                (size_t)-1,
                                (size_t)-2};
    static const int iv[] = {0, 1, -1, 2, 255, 256, 0x7fffffff, -7, 4096};
    unsigned long wrong = 0;
    uint8_t x[40], y[40];

    for (unsigned int a = 0; a < 65536u; a += 7u) {
        for (unsigned int b = 0; b < 65536u; b += 251u) {
            x[0] = (uint8_t)a;
            x[1] = (uint8_t)(a >> 8);
            y[0] = (uint8_t)b;
            y[1] = (uint8_t)(b >> 8);
            wrong += voleith_ct_lsb_lt(x, y, 2) != (unsigned int)(a < b);
            wrong += voleith_ct_lsb_eq(x, y, 2) != (unsigned int)(a == b);
        }
    }
    check("compare: 2-byte operands", wrong == 0);

    wrong = 0;
    for (int it = 0; it < 200000; it++) {
        size_t n = 1u + rnd() % sizeof(x);
        unsigned int k = rnd() % 4u;
        int c;

        fill(x, n);
        memcpy(y, x, n);
        for (unsigned int j = 0; j < k; j++)
            y[rnd() % n] = (uint8_t)rnd();
        c = ref_cmp(x, y, n);
        wrong += voleith_ct_lsb_lt(x, y, n) != (unsigned int)(c < 0);
        wrong += voleith_ct_lsb_lt(y, x, n) != (unsigned int)(c > 0);
        wrong += voleith_ct_lsb_eq(x, y, n) != (unsigned int)(c == 0);
    }
    check("compare: 1 to 40 bytes, operands equal or close", wrong == 0);
    check("compare: no byte: equal, not less",
          voleith_ct_lsb_eq(x, y, 0) == 1 && voleith_ct_lsb_lt(x, y, 0) == 0);

    wrong = 0;
    for (size_t i = 0; i < sizeof(sv) / sizeof(sv[0]); i++)
        for (size_t j = 0; j < sizeof(sv) / sizeof(sv[0]); j++)
            wrong += voleith_ct_eq_size(sv[i], sv[j]) !=
                     (unsigned int)(sv[i] == sv[j]);
    check("voleith_ct_eq_size", wrong == 0);
    check("voleith_ct_mask_size", voleith_ct_mask_size(1) == (size_t)-1 &&
                                      voleith_ct_mask_size(0) == 0 &&
                                      voleith_ct_mask_size(2) == 0);

    wrong = 0;
    for (size_t i = 0; i < sizeof(iv) / sizeof(iv[0]); i++) {
        wrong += voleith_ct_nonzero_int(iv[i]) != (unsigned int)(iv[i] != 0);
        for (size_t j = 0; j < sizeof(iv) / sizeof(iv[0]); j++) {
            wrong += voleith_ct_select_int(1, iv[i], iv[j]) != iv[i];
            wrong += voleith_ct_select_int(0, iv[i], iv[j]) != iv[j];
        }
    }
    check("voleith_ct_nonzero_int, voleith_ct_select_int", wrong == 0);

    wrong = 0;
    for (size_t n = 1; n <= 64; n *= 2) {
        for (size_t w = 1; w <= 64; w += 7) {
            static uint8_t nodes[64 * 64];
            uint8_t out[64], zero[64] = {0};

            fill(nodes, n * w);
            for (size_t idx = 0; idx < n; idx++) {
                memset(out, 0xa5, sizeof(out));
                voleith_ct_select_node(out, nodes, n, w, idx);
                wrong += memcmp(out, nodes + idx * w, w) != 0;
            }
            voleith_ct_select_node(out, nodes, n, w, n);
            wrong += memcmp(out, zero, w) != 0;
        }
    }
    check("voleith_ct_select_node: every index; none at or above n",
          wrong == 0);
}

/* ---- 2: sibling paths ---- */

#define MAX_LEAVES 16u
#define MAX_W 64u

typedef int (*inode_fn)(const uint8_t *, const uint8_t *, uint8_t *);

/* Reference: hash the tree level by level, copy the sibling at the index. */
static int
ref_path(inode_fn inode, size_t W, const uint8_t *leaves, size_t n, size_t idx,
         uint8_t *sib_out)
{
    static uint8_t cur[MAX_LEAVES * MAX_W], nxt[MAX_LEAVES * MAX_W];
    size_t level = 0;

    memcpy(cur, leaves, n * W);
    while (n > 1) {
        memcpy(sib_out + level * W, cur + (idx ^ 1u) * W, W);
        for (size_t j = 0; j < n / 2u; j++)
            if (inode(cur + 2u * j * W, cur + (2u * j + 1u) * W, nxt + j * W) !=
                0)
                return -1;
        n /= 2u;
        memcpy(cur, nxt, n * W);
        idx >>= 1;
        level++;
    }
    return 0;
}

static void
test_paths(void)
{
    const voleith_node_hash_vt *vt = &voleith_node_hash_aes_dm_norm;
    const voleith_node_hash_bit_vt *bvt = &voleith_node_hash_bit_shake128_256;
    static uint8_t leaves[MAX_LEAVES * MAX_W];
    uint8_t got[4u * MAX_W], want[4u * MAX_W];
    unsigned long wrong = 0, cases = 0;

    check("path: node widths fit",
          vt->node_bytes <= MAX_W && bvt->node_bytes <= MAX_W);
    fill(leaves, sizeof(leaves));
    for (size_t n = 1; n <= MAX_LEAVES; n *= 2) {
        size_t depth = 0;

        while (((size_t)1 << depth) < n)
            depth++;
        for (size_t idx = 0; idx < n; idx++) {
            cases++;
            memset(got, 0x5a, sizeof(got));
            memset(want, 0x5a, sizeof(want));
            wrong +=
                voleith_merkle_vt_compute_path(vt, leaves, n, idx, got) != 0;
            wrong += ref_path(vt->inode_hash, vt->node_bytes, leaves, n, idx,
                              want) != 0;
            wrong += memcmp(got, want, depth * vt->node_bytes) != 0;

            memset(got, 0x5a, sizeof(got));
            memset(want, 0x5a, sizeof(want));
            wrong += voleith_merkle_bit_vt_compute_path(bvt, leaves, n, idx,
                                                        got) != 0;
            wrong += ref_path(bvt->inode_hash, bvt->node_bytes, leaves, n, idx,
                              want) != 0;
            wrong += memcmp(got, want, depth * bvt->node_bytes) != 0;
        }
        check("path: index at n is refused",
              voleith_merkle_vt_compute_path(vt, leaves, n, n, got) == -1 &&
                  voleith_merkle_bit_vt_compute_path(bvt, leaves, n, n, got) ==
                      -1);
    }
    check("path: every index of 1, 2, 4, 8, 16 leaves, both fields",
          cases == 31 && wrong == 0);
}

/* ---- 3: indexed-Merkle lookup ---- */

#define IMT_VB 3u
#define IMT_IB 2u

/* k below 4^vb as vb little-endian bytes, two bits of k in each. */
static void
imt_encode(uint8_t *out, unsigned int k, size_t vb)
{
    for (size_t b = 0; b < IMT_VB; b++)
        out[b] = b < vb ? (uint8_t)((k >> (2u * b)) & 3u) : 0;
}

static void
test_lookup(void)
{
    const voleith_node_hash_vt *vt = &voleith_node_hash_aes_dm_norm;
    static uint8_t val[MAX_LEAVES][IMT_VB], nxt[MAX_LEAVES][IMT_VB];
    static uint8_t nidx[MAX_LEAVES][IMT_IB];
    static uint8_t leaf_data[2u * IMT_VB + IMT_IB];
    static uint8_t leaves[MAX_LEAVES * MAX_W];
    voleith_imt_record_t rec[MAX_LEAVES];
    unsigned long wrong = 0, found = 0, members = 0, uncovered = 0;

    for (int it = 0; it < 6000; it++) {
        size_t n = (size_t)1 << (rnd() % 5u);
        size_t vb = 1u + rnd() % IMT_VB;
        unsigned int space = 1u << (2u * (unsigned int)vb);
        unsigned int v[MAX_LEAVES];
        size_t adj_ref = n, adj = 99;
        uint8_t target[IMT_VB], got[4u * MAX_W], want[4u * MAX_W];
        int member = 0, rc, rc_ref;

        /*
         * A valid set (voleith_imt_vt_validate_records): values ascending,
         * equal ones allowed; next_value between the value and the next
         * record's value, so a gap may be covered in part or not at all.
         */
        for (size_t i = 0; i < n; i++)
            v[i] = rnd() % space;
        for (size_t i = 1; i < n; i++) {
            for (size_t j = i; j > 0 && v[j - 1] > v[j]; j--) {
                unsigned int tmp = v[j];

                v[j] = v[j - 1];
                v[j - 1] = tmp;
            }
        }
        for (size_t i = 0; i < n; i++) {
            unsigned int top = i + 1u < n ? v[i + 1u] : space - 1u;

            imt_encode(val[i], v[i], vb);
            imt_encode(nxt[i], v[i] + rnd() % (top - v[i] + 1u), vb);
            nidx[i][0] = (uint8_t)((i + 1u) % n);
            nidx[i][1] = 0;
            rec[i].value = val[i];
            rec[i].next_value = nxt[i];
            rec[i].next_index = nidx[i];
        }
        imt_encode(target, rnd() % space, vb);

        /* Reference: member test, then the first record that straddles. */
        for (size_t i = 0; i < n; i++)
            member |= ref_cmp(val[i], target, vb) == 0;
        for (size_t i = 0; i < n; i++) {
            if (ref_cmp(val[i], target, vb) < 0 &&
                ref_cmp(target, nxt[i], vb) < 0) {
                adj_ref = i;
                break;
            }
        }
        rc_ref = (member || adj_ref == n) ? -1 : 0;

        memset(got, 0x5a, sizeof(got));
        rc = voleith_imt_vt_lookup_nonmember(vt, rec, n, vb, IMT_IB, target,
                                             &adj, got);
        wrong += rc != rc_ref;
        if (rc != 0 || rc_ref != 0) {
            members += member != 0;
            uncovered += member == 0;
            continue;
        }
        found++;
        wrong += adj != adj_ref;

        /* The path of the record found, over the leaf hashes of the set. */
        for (size_t i = 0; i < n; i++) {
            memcpy(leaf_data, val[i], vb);
            memcpy(leaf_data + vb, nxt[i], vb);
            memcpy(leaf_data + 2u * vb, nidx[i], IMT_IB);
            wrong += vt->leaf_hash(leaf_data, 2u * vb + IMT_IB,
                                   leaves + i * vt->node_bytes) != 0;
        }
        memset(want, 0x5a, sizeof(want));
        wrong += ref_path(vt->inode_hash, vt->node_bytes, leaves, n, adj_ref,
                          want) != 0;
        wrong += memcmp(got, want, sizeof(got)) != 0;
    }
    check("lookup: result, index and path as the reference", wrong == 0);
    /* The cases must reach all three outcomes, or the check above is thin. */
    check("lookup: cases found, refused as members, refused as uncovered",
          found > 300 && members > 300 && uncovered > 300);
    if (found <= 300 || members <= 300 || uncovered <= 300)
        printf("  (found %lu, members %lu, uncovered %lu)\n", found, members,
               uncovered);
}

/* ---- 4: opener verify ---- */

static void
test_opener_status(void)
{
    const voleith_rs_opener_argus_params_t *op =
        voleith_rs_opener_argus_params(VOLEITH_RS_OPENER_ARGUS_SET_128_5);
    uint32_t *sup0, *sup1;
    uint8_t *m, *s;
    uint8_t k[64], pad[16], id[16], bad_id[16], ct_a[16], ct_s[16];
    size_t m_len;
    int ok;

    check("opener: parameter set", op != NULL && op->key_bytes <= sizeof(k));
    if (op == NULL)
        return;
    m_len = (size_t)(op->n0 - 1u) * op->block_bytes;
    sup0 = calloc(op->t, sizeof(uint32_t));
    sup1 = calloc(op->t, sizeof(uint32_t));
    m = malloc(m_len);
    s = malloc(op->block_bytes);
    check("opener: allocations",
          sup0 != NULL && sup1 != NULL && m != NULL && s != NULL);
    if (sup0 == NULL || sup1 == NULL || m == NULL || s == NULL)
        goto out;

    /* Two ascending supports; a public key with the bits above p clear. */
    for (uint32_t i = 0; i < op->t; i++) {
        sup0[i] = 5u + i * (op->n / op->t);
        sup1[i] = 9u + i * (op->n / op->t);
    }
    fill(m, m_len);
    if (op->p % 8u)
        for (uint32_t b = 0; b + 1u < op->n0; b++)
            m[(size_t)(b + 1u) * op->block_bytes - 1u] &=
                (uint8_t)((1u << (op->p % 8u)) - 1u);
    fill(id, sizeof(id));
    memcpy(bad_id, id, sizeof(id));
    bad_id[sizeof(id) - 1u] ^= 0x01;

    ok = voleith_rs_opener_argus_syndrome(op, s, m, sup0) == 0 &&
         voleith_rs_opener_argus_kdf(op, k, op->prim_default, sup0) == 0 &&
         voleith_rs_opener_argus_dem_pad(op, pad, sizeof(pad), k) == 0;
    for (size_t i = 0; i < sizeof(id); i++)
        ct_a[i] = (uint8_t)(id[i] ^ pad[i]);
    ok = ok &&
         voleith_rs_opener_shake_keystream(op, pad, sizeof(pad), sup0) == 0;
    for (size_t i = 0; i < sizeof(id); i++)
        ct_s[i] = (uint8_t)(id[i] ^ pad[i]);
    check("opener: tag made", ok);

    check("Argus verify: right support and id: OK",
          voleith_rs_opener_argus_verify(op, m, s, ct_a, op->prim_default, sup0,
                                         id,
                                         sizeof(id)) == VOLEITH_RS_OPENER_OK);
    check("Argus verify: right support, wrong id: EIDENTITY",
          voleith_rs_opener_argus_verify(op, m, s, ct_a, op->prim_default, sup0,
                                         bad_id, sizeof(id)) ==
              VOLEITH_RS_OPENER_EIDENTITY);
    check("Argus verify: another support: ESYNDROME",
          voleith_rs_opener_argus_verify(op, m, s, ct_a, op->prim_default, sup1,
                                         id, sizeof(id)) ==
              VOLEITH_RS_OPENER_ESYNDROME);
    check("Argus verify: another support and wrong id: ESYNDROME",
          voleith_rs_opener_argus_verify(op, m, s, ct_a, op->prim_default, sup1,
                                         bad_id, sizeof(id)) ==
              VOLEITH_RS_OPENER_ESYNDROME);
    s[0] ^= 0x01;
    check("Argus verify: right support, wrong s: ESYNDROME",
          voleith_rs_opener_argus_verify(op, m, s, ct_a, op->prim_default, sup0,
                                         id, sizeof(id)) ==
              VOLEITH_RS_OPENER_ESYNDROME);
    s[0] ^= 0x01;

    check("SHAKE verify: right support and id: OK",
          voleith_rs_opener_shake_verify(op, m, s, ct_s, sup0, id,
                                         sizeof(id)) == VOLEITH_RS_OPENER_OK);
    check("SHAKE verify: right support, wrong id: EIDENTITY",
          voleith_rs_opener_shake_verify(op, m, s, ct_s, sup0, bad_id,
                                         sizeof(id)) ==
              VOLEITH_RS_OPENER_EIDENTITY);
    check(
        "SHAKE verify: another support: ESYNDROME",
        voleith_rs_opener_shake_verify(op, m, s, ct_s, sup1, id, sizeof(id)) ==
            VOLEITH_RS_OPENER_ESYNDROME);
    check("SHAKE verify: another support and wrong id: ESYNDROME",
          voleith_rs_opener_shake_verify(op, m, s, ct_s, sup1, bad_id,
                                         sizeof(id)) ==
              VOLEITH_RS_OPENER_ESYNDROME);
    sup0[1] = sup0[0];
    check("verify: support not ascending: EARGS",
          voleith_rs_opener_argus_verify(op, m, s, ct_a, op->prim_default, sup0,
                                         id, sizeof(id)) ==
                  VOLEITH_RS_OPENER_EARGS &&
              voleith_rs_opener_shake_verify(op, m, s, ct_s, sup0, id,
                                             sizeof(id)) ==
                  VOLEITH_RS_OPENER_EARGS);

out:
    free(sup0);
    free(sup1);
    free(m);
    free(s);
}

/* ---- 5: evaluators on a violated constraint ---- */

#define EV_N 16u

static void
test_evaluators(void)
{
    voleith_circuit_t *cb = voleith_circuit_new();
    voleith_gf8_circuit_t *c8 = voleith_gf8_circuit_new();
    voleith_gf16_circuit_t *c16 = voleith_gf16_circuit_new();
    uint8_t wb[EV_N / 8u], w8[EV_N], vb[EV_N], v8[EV_N];
    voleith_gf16_t w16[EV_N], v16[EV_N];
    /* Which wires are not zero: none, the first, the last, a middle one
     * followed by constraints that hold, all. */
    static const uint16_t pattern[5] = {0x0000, 0x0001, 0x8000, 0x0010, 0xffff};
    static const int want[5] = {1, 0, 0, 0, 0};
    int ok = 1;

    for (unsigned int i = 0; i < EV_N; i++) {
        voleith_circuit_assert_zero(cb, voleith_circuit_add_witness(cb));
        voleith_gf8_assert_zero(c8, voleith_gf8_add_witness(c8));
        voleith_gf16_assert_zero(c16, voleith_gf16_add_witness(c16));
    }
    check("evaluators: circuits built",
          voleith_circuit_ok(cb) && voleith_gf8_circuit_ok(c8) &&
              voleith_gf16_circuit_ok(c16) &&
              voleith_circuit_wire_count(cb) == EV_N &&
              voleith_gf8_circuit_wire_count(c8) == EV_N &&
              voleith_gf16_circuit_wire_count(c16) == EV_N);
    for (unsigned int p = 0; p < 5; p++) {
        memset(wb, 0, sizeof(wb));
        for (unsigned int i = 0; i < EV_N; i++) {
            unsigned int bit = (pattern[p] >> i) & 1u;

            wb[i / 8u] |= (uint8_t)(bit << (i % 8u));
            w8[i] = bit ? (uint8_t)(0x10u + i) : 0;
            w16[i] = bit ? (voleith_gf16_t)(0x100u + i) : 0;
        }
        ok = ok && voleith_circuit_eval(cb, wb, NULL, vb) == want[p];
        ok = ok && voleith_gf8_circuit_eval(c8, w8, NULL, v8) == want[p];
        ok = ok && voleith_gf16_circuit_eval(c16, w16, NULL, v16) == want[p];
    }
    check("evaluators: 1 with no constraint violated, 0 with the first, the "
          "last, a middle one or all",
          ok);
    voleith_circuit_free(cb);
    voleith_gf8_circuit_free(c8);
    voleith_gf16_circuit_free(c16);
}

/* ---- 6: field equality, multiplication matrix ---- */

static void
test_field_helpers(void)
{
    voleith_gf128_t a128, b128;
    voleith_gf192_t a192, b192;
    voleith_gf256_t a256, b256;
    unsigned long wrong = 0;
    uint8_t m[8];

    for (unsigned int i = 0; i < 4; i++) {
        uint64_t v = ((uint64_t)rnd() << 32) | rnd();

        if (i < 2)
            a128.v[i] = v;
        if (i < 3)
            a192.v[i] = v;
        a256.v[i] = v;
    }
    b128 = a128;
    b192 = a192;
    b256 = a256;
    wrong += voleith_gf128_eq(&a128, &b128) != 1;
    wrong += voleith_gf192_eq(&a192, &b192) != 1;
    wrong += voleith_gf256_eq(&a256, &b256) != 1;
    for (unsigned int limb = 0; limb < 4; limb++) {
        for (unsigned int bit = 0; bit < 64; bit += 21) {
            if (limb < 2) {
                b128 = a128;
                b128.v[limb] ^= (uint64_t)1 << bit;
                wrong += voleith_gf128_eq(&a128, &b128) != 0;
            }
            if (limb < 3) {
                b192 = a192;
                b192.v[limb] ^= (uint64_t)1 << bit;
                wrong += voleith_gf192_eq(&a192, &b192) != 0;
            }
            b256 = a256;
            b256.v[limb] ^= (uint64_t)1 << bit;
            wrong += voleith_gf256_eq(&a256, &b256) != 0;
        }
    }
    check("voleith_gfN_eq: equal operands; a difference in each limb",
          wrong == 0);

    /* out bit i of M * x is the parity of row i AND x; M * x must be c * x. */
    wrong = 0;
    for (unsigned int c = 0; c < 256; c++) {
        voleith_gf8_mul_matrix(m, (uint8_t)c);
        for (unsigned int x = 0; x < 256; x++) {
            unsigned int y = 0;

            for (unsigned int i = 0; i < 8; i++) {
                unsigned int r = m[i] & x;

                r ^= r >> 4;
                r ^= r >> 2;
                r ^= r >> 1;
                y |= (r & 1u) << i;
            }
            wrong += y != voleith_gf8_mul((uint8_t)c, (uint8_t)x);
        }
    }
    check("voleith_gf8_mul_matrix: M * x = c * x for every c and x",
          wrong == 0);
}

int
main(void)
{
    printf("=== results of the code that handles a secret position ===\n");
    test_helpers();
    test_paths();
    test_lookup();
    test_opener_status();
    test_evaluators();
    test_field_helpers();
    printf("%d/%d tests passed\n", pass_count, test_count);
    return pass_count == test_count ? 0 : 1;
}
