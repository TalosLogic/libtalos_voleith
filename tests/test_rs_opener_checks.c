/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * test_rs_opener_checks.c - what the opener's out-of-circuit functions refuse.
 *
 * Two properties, for each of the four parameter sets and for both DEM
 * families (AES-DM / Grostl-256 KDF, SHAKE keystream):
 *
 * 1. The opening check accepts the canonical order of the support only.
 *    The syndrome s = M * e^T does not depend on the order of the support;
 *    the key K = H(support) does.  If the check took the support in any
 *    order, each of the t! orders of one support would pass with another
 *    identity id' = tag_ct XOR K', so the check would not determine the
 *    identity.  For an honest (s, tag_ct) the test builds, for a support with
 *    two indices swapped, in descending order, and with one index repeated
 *    (with the syndrome of that list), the identity that the order yields,
 *    and requires the check to refuse the tuple, which is consistent in
 *    every other respect.  The ascending tuple is accepted.
 *
 * 2. Every function that takes a parameter struct accepts the library's own
 *    row and nothing else: a byte-identical copy and a copy with another
 *    domain-separation IV are refused.  The IV is the value the KDF hash
 *    starts from, and neither it nor the sizes of a set are the caller's to
 *    choose.
 */

#include "rs_opener_argus_gf8.h"
#include "rs_opener_gf8.h"
#include "rs_opener_shake.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int pass_count = 0;
static int test_count = 0;

static void
check(const char *set, const char *name, int cond)
{
    test_count++;
    if (cond)
        pass_count++;
    else
        printf("  FAIL: [%s] %s\n", set, name);
}

static uint64_t prng_state = 0x9E3779B97F4A7C15ull;

static uint8_t
prng(void)
{
    prng_state ^= prng_state << 13;
    prng_state ^= prng_state >> 7;
    prng_state ^= prng_state << 17;
    return (uint8_t)(prng_state >> 24);
}

#define MAX_KEY 32u

typedef struct {
    const char *name;
    const voleith_rs_opener_argus_params_t *op;
    uint8_t *M;
    uint8_t *s;
    uint32_t *sup; /* ascending */
    uint8_t id[MAX_KEY];
    uint8_t ct_a[MAX_KEY]; /* id XOR K(sup), AES-family KDF */
    uint8_t ct_s[MAX_KEY]; /* id XOR keystream(sup), SHAKE */
} tuple_t;

/*
 * The identity that the support `idx` yields for the honest ciphertext, in
 * both families.  Returns 0 when both derivations succeed.
 */
static int
ids_of(const tuple_t *T, const uint32_t *idx, uint8_t *id_a, uint8_t *id_s)
{
    const voleith_rs_opener_argus_params_t *op = T->op;
    uint8_t k[MAX_KEY], ks[MAX_KEY];

    if (voleith_rs_opener_argus_kdf(op, k, op->prim_default, idx) !=
            VOLEITH_RS_OPENER_OK ||
        voleith_rs_opener_shake_keystream(op, ks, op->key_bytes, idx) !=
            VOLEITH_RS_OPENER_OK)
        return -1;
    for (size_t i = 0; i < op->key_bytes; i++) {
        id_a[i] = (uint8_t)(T->ct_a[i] ^ k[i]);
        id_s[i] = (uint8_t)(T->ct_s[i] ^ ks[i]);
    }
    return 0;
}

/* One non-canonical support: the tuple is consistent (syndrome of the list,
 * identity of the order) and both checks must return EARGS. */
static void
refuse_order(const tuple_t *T, const char *what, const uint32_t *idx,
             const uint8_t *s)
{
    const voleith_rs_opener_argus_params_t *op = T->op;
    uint8_t id_a[MAX_KEY], id_s[MAX_KEY];
    char name[128];

    snprintf(name, sizeof(name), "%s: identities derived", what);
    if (ids_of(T, idx, id_a, id_s) != 0) {
        check(T->name, name, 0);
        return;
    }
    check(T->name, name, 1);
    snprintf(name, sizeof(name), "%s: its identity differs from the signer's",
             what);
    check(T->name, name,
          memcmp(id_a, T->id, op->key_bytes) != 0 &&
              memcmp(id_s, T->id, op->key_bytes) != 0);
    snprintf(name, sizeof(name), "%s: argus_verify returns EARGS", what);
    check(T->name, name,
          voleith_rs_opener_argus_verify(op, T->M, s, T->ct_a, op->prim_default,
                                         idx, id_a, op->key_bytes) ==
              VOLEITH_RS_OPENER_EARGS);
    snprintf(name, sizeof(name), "%s: shake_verify returns EARGS", what);
    check(T->name, name,
          voleith_rs_opener_shake_verify(op, T->M, s, T->ct_s, idx, id_s,
                                         op->key_bytes) ==
              VOLEITH_RS_OPENER_EARGS);
}

static void
test_order(const tuple_t *T)
{
    const voleith_rs_opener_argus_params_t *op = T->op;
    const voleith_rs_opener_scheme_t *scheme =
        voleith_rs_opener_scheme(VOLEITH_RS_OPENER_SCHEME_ARGUS);
    voleith_rs_opener_witness_t w;
    uint32_t *bad;
    uint8_t *s2, *tag;
    uint8_t id_a[MAX_KEY], id_s[MAX_KEY];
    size_t tag_len;

    bad = calloc(op->t, sizeof(*bad));
    s2 = calloc(op->block_bytes, 1);
    tag_len = voleith_rs_opener_argus_tag_bytes(op, op->key_bytes);
    tag = calloc(tag_len ? tag_len : 1, 1);
    if (bad == NULL || s2 == NULL || tag == NULL) {
        check(T->name, "scratch allocation", 0);
        goto out;
    }

    check(T->name, "ascending support, signer's id: argus_verify OK",
          voleith_rs_opener_argus_verify(
              op, T->M, T->s, T->ct_a, op->prim_default, T->sup, T->id,
              op->key_bytes) == VOLEITH_RS_OPENER_OK);
    check(T->name, "ascending support, signer's id: shake_verify OK",
          voleith_rs_opener_shake_verify(op, T->M, T->s, T->ct_s, T->sup, T->id,
                                         op->key_bytes) ==
              VOLEITH_RS_OPENER_OK);

    /* two indices swapped: same syndrome */
    memcpy(bad, T->sup, op->t * sizeof(*bad));
    bad[0] = T->sup[1];
    bad[1] = T->sup[0];
    refuse_order(T, "first two indices swapped", bad, T->s);
    memcpy(bad, T->sup, op->t * sizeof(*bad));
    bad[op->t - 2u] = T->sup[op->t - 1u];
    bad[op->t - 1u] = T->sup[op->t - 2u];
    refuse_order(T, "last two indices swapped", bad, T->s);

    /* descending: same syndrome */
    for (uint32_t k = 0; k < op->t; k++)
        bad[k] = T->sup[op->t - 1u - k];
    refuse_order(T, "descending order", bad, T->s);

    /* one index repeated: the syndrome of that list */
    memcpy(bad, T->sup, op->t * sizeof(*bad));
    bad[1] = bad[0];
    check(T->name, "repeated index: syndrome of the list computed",
          voleith_rs_opener_argus_syndrome(op, s2, T->M, bad) ==
              VOLEITH_RS_OPENER_OK);
    refuse_order(T, "one index repeated", bad, s2);

    /* An index of n or more, at the first place, at the last, and at
     * every place: refused wherever it stands.  (All t indexes are tested
     * before the answer; the result does not show that, the call's time
     * did.) */
    memcpy(bad, T->sup, op->t * sizeof(*bad));
    bad[0] = op->n;
    check(T->name, "first index = n: the syndrome is refused",
          voleith_rs_opener_argus_syndrome(op, s2, T->M, bad) ==
              VOLEITH_RS_OPENER_EARGS);
    memcpy(bad, T->sup, op->t * sizeof(*bad));
    bad[op->t - 1u] = UINT32_MAX;
    check(T->name, "last index = 2^32 - 1: the syndrome is refused",
          voleith_rs_opener_argus_syndrome(op, s2, T->M, bad) ==
              VOLEITH_RS_OPENER_EARGS);
    for (uint32_t k = 0; k < op->t; k++)
        bad[k] = op->n + k;
    check(T->name, "every index >= n: the syndrome is refused",
          voleith_rs_opener_argus_syndrome(op, s2, T->M, bad) ==
              VOLEITH_RS_OPENER_EARGS);
    memcpy(bad, T->sup, op->t * sizeof(*bad));
    bad[op->t - 1u] = op->n - 1u;
    check(T->name, "last index = n - 1: the syndrome is computed",
          voleith_rs_opener_argus_syndrome(op, s2, T->M, bad) ==
              VOLEITH_RS_OPENER_OK);

    /* The generic entry point, on the swapped support with its identity. */
    memcpy(bad, T->sup, op->t * sizeof(*bad));
    bad[0] = T->sup[1];
    bad[1] = T->sup[0];
    check(T->name, "generic verify: tag length and scheme available",
          scheme != NULL && tag_len == 1u + op->block_bytes + op->key_bytes &&
              ids_of(T, bad, id_a, id_s) == 0);
    if (scheme != NULL && tag_len != 0) {
        tag[0] = op->prim_default;
        memcpy(tag + 1, T->s, op->block_bytes);
        memcpy(tag + 1 + op->block_bytes, T->ct_a, op->key_bytes);
        voleith_rs_opener_argus_witness(&w, T->sup);
        check(T->name, "generic verify: ascending support accepted",
              voleith_rs_opener_verify(scheme, (uint32_t)op->set, T->M, tag,
                                       tag_len, &w, T->id,
                                       op->key_bytes) == VOLEITH_RS_OPENER_OK);
        voleith_rs_opener_argus_witness(&w, bad);
        check(T->name, "generic verify: swapped support refused",
              voleith_rs_opener_verify(scheme, (uint32_t)op->set, T->M, tag,
                                       tag_len, &w, id_a, op->key_bytes) ==
                  VOLEITH_RS_OPENER_EARGS);
    }
out:
    free(bad);
    free(s2);
    free(tag);
}

/* Every function that takes params, given `p`: must refuse it. */
static void
refuse_params(const tuple_t *T, const char *what,
              const voleith_rs_opener_argus_params_t *p)
{
    const voleith_rs_opener_argus_params_t *op = T->op;
    const uint8_t *s_ptr, *ct_ptr;
    uint8_t k[MAX_KEY], pad[MAX_KEY], iv[VOLEITH_RS_OPENER_ARGUS_DS_IV_BYTES];
    uint8_t iv_ref[VOLEITH_RS_OPENER_ARGUS_DS_IV_BYTES];
    uint8_t *s2, *tag;
    uint8_t hash_id = 0;
    size_t tag_len = 1u + op->block_bytes + op->key_bytes;
    char name[128];

    s2 = calloc(op->block_bytes, 1);
    tag = calloc(tag_len, 1);
    if (s2 == NULL || tag == NULL) {
        check(T->name, "scratch allocation", 0);
        free(s2);
        free(tag);
        return;
    }
    memset(k, 0, sizeof(k));
#define NAME(fn) snprintf(name, sizeof(name), "%s: %s refuses it", what, fn)
    NAME("argus_tag_bytes");
    check(T->name, name,
          voleith_rs_opener_argus_tag_bytes(p, op->key_bytes) == 0);
    NAME("argus_tag_parse");
    check(T->name, name,
          voleith_rs_opener_argus_tag_parse(p, tag, tag_len, op->key_bytes,
                                            &hash_id, &s_ptr, &ct_ptr) ==
              VOLEITH_RS_OPENER_EARGS);
    NAME("argus_syndrome");
    check(T->name, name,
          voleith_rs_opener_argus_syndrome(p, s2, T->M, T->sup) ==
              VOLEITH_RS_OPENER_EARGS);
    NAME("argus_kdf");
    check(T->name, name,
          voleith_rs_opener_argus_kdf(p, k, op->prim_default, T->sup) ==
              VOLEITH_RS_OPENER_EARGS);
    NAME("argus_dem_pad");
    check(T->name, name,
          voleith_rs_opener_argus_dem_pad(p, pad, op->key_bytes, k) ==
              VOLEITH_RS_OPENER_EARGS);
    NAME("argus_verify");
    check(T->name, name,
          voleith_rs_opener_argus_verify(
              p, T->M, T->s, T->ct_a, op->prim_default, T->sup, T->id,
              op->key_bytes) == VOLEITH_RS_OPENER_EARGS);
    NAME("shake_prim_id");
    check(T->name, name, voleith_rs_opener_shake_prim_id(p) == 0u);
    memset(iv, 0xEE, sizeof(iv));
    memset(iv_ref, 0xEE, sizeof(iv_ref));
    voleith_rs_opener_shake_ds_iv(p, iv);
    NAME("shake_ds_iv");
    check(T->name, name, memcmp(iv, iv_ref, sizeof(iv)) == 0);
    NAME("shake_keystream");
    check(T->name, name,
          voleith_rs_opener_shake_keystream(p, pad, op->key_bytes, T->sup) ==
              VOLEITH_RS_OPENER_EARGS);
    NAME("shake_verify");
    check(T->name, name,
          voleith_rs_opener_shake_verify(p, T->M, T->s, T->ct_s, T->sup, T->id,
                                         op->key_bytes) ==
              VOLEITH_RS_OPENER_EARGS);
#undef NAME
    free(s2);
    free(tag);
}

static void
test_params(const tuple_t *T)
{
    const voleith_rs_opener_argus_params_t *op = T->op;
    voleith_rs_opener_argus_params_t copy, other_iv, other_t;
    const uint8_t *s_ptr, *ct_ptr;
    uint8_t k[MAX_KEY], pad[MAX_KEY], iv[VOLEITH_RS_OPENER_ARGUS_DS_IV_BYTES];
    uint8_t hash_id = 0;
    size_t tag_len = 1u + op->block_bytes + op->key_bytes;
    uint8_t *tag = calloc(tag_len, 1);

    if (tag == NULL) {
        check(T->name, "scratch allocation", 0);
        return;
    }
    /* The library's row is accepted by the functions test_order() does not
     * call directly. */
    tag[0] = op->prim_default;
    check(T->name, "table row: argus_tag_parse OK",
          voleith_rs_opener_argus_tag_parse(op, tag, tag_len, op->key_bytes,
                                            &hash_id, &s_ptr,
                                            &ct_ptr) == VOLEITH_RS_OPENER_OK &&
              hash_id == op->prim_default && s_ptr == tag + 1 &&
              ct_ptr == tag + 1 + op->block_bytes);
    /*
     * The first byte of a serialized tag names the KDF primitive, and a set
     * has one.  No proof binds that byte, so the parser refuses every other
     * value; before, it copied the byte out and only the opening check
     * compared it.
     */
    {
        unsigned int refused = 0, v;

        for (v = 0; v < 256u; v++) {
            if (v == op->prim_default)
                continue;
            tag[0] = (uint8_t)v;
            if (voleith_rs_opener_argus_tag_parse(
                    op, tag, tag_len, op->key_bytes, &hash_id, &s_ptr,
                    &ct_ptr) == VOLEITH_RS_OPENER_EUNSUPPORTED)
                refused++;
        }
        tag[0] = op->prim_default;
        check(T->name, "argus_tag_parse refuses the 255 other hash_id values",
              refused == 255u);
    }
    memset(k, 0x33, sizeof(k));
    check(T->name, "table row: argus_dem_pad OK",
          voleith_rs_opener_argus_dem_pad(op, pad, op->key_bytes, k) ==
              VOLEITH_RS_OPENER_OK);
    check(T->name, "table row: shake_prim_id is a SHAKE primitive",
          voleith_rs_opener_shake_prim_id(op) ==
              (op->lambda == 128u ? VOLEITH_RS_OPENER_ARGUS_PRIM_SHAKE128
                                  : VOLEITH_RS_OPENER_ARGUS_PRIM_SHAKE256));
    memset(iv, 0xEE, sizeof(iv));
    voleith_rs_opener_shake_ds_iv(op, iv);
    check(T->name, "table row: shake_ds_iv written",
          iv[VOLEITH_RS_OPENER_ARGUS_DS_IV_PRIM_OFF] ==
                  voleith_rs_opener_shake_prim_id(op) &&
              iv[0] == op->ds_iv[0]);
    free(tag);

    copy = *op;
    refuse_params(T, "byte-identical copy of the row", &copy);
    other_iv = *op;
    memset(other_iv.ds_iv, 0xA5, sizeof(other_iv.ds_iv));
    refuse_params(T, "copy with another ds_iv", &other_iv);
    other_t = *op;
    other_t.t = op->t - 1u;
    refuse_params(T, "copy with another t", &other_t);
}

static void
run_set(voleith_rs_opener_argus_set_t set, const char *name)
{
    tuple_t T;
    const voleith_rs_opener_argus_params_t *op =
        voleith_rs_opener_argus_params(set);
    uint8_t k[MAX_KEY], ks[MAX_KEY];
    size_t m_len;
    uint32_t stride;

    memset(&T, 0, sizeof(T));
    T.name = name;
    T.op = op;
    if (op == NULL || op->key_bytes > MAX_KEY) {
        check(name, "parameter row", 0);
        return;
    }
    m_len = (size_t)(op->n0 - 1u) * op->block_bytes;
    T.M = malloc(m_len);
    T.s = calloc(op->block_bytes, 1);
    T.sup = calloc(op->t, sizeof(*T.sup));
    if (T.M == NULL || T.s == NULL || T.sup == NULL) {
        check(name, "scratch allocation", 0);
        goto out;
    }
    for (size_t i = 0; i < m_len; i++)
        T.M[i] = prng();
    /* ring elements: bits at and above p are zero */
    if (op->p % 8u)
        for (uint32_t b = 0; b + 1u < op->n0; b++)
            T.M[(size_t)(b + 1u) * op->block_bytes - 1u] &=
                (uint8_t)((1u << (op->p % 8u)) - 1u);
    for (size_t i = 0; i < op->key_bytes; i++)
        T.id[i] = prng();
    stride = op->n / op->t; /* >= 2 for every set */
    for (uint32_t j = 0; j < op->t; j++)
        T.sup[j] = j * stride + 1u;

    if (voleith_rs_opener_argus_syndrome(op, T.s, T.M, T.sup) !=
            VOLEITH_RS_OPENER_OK ||
        voleith_rs_opener_argus_kdf(op, k, op->prim_default, T.sup) !=
            VOLEITH_RS_OPENER_OK ||
        voleith_rs_opener_shake_keystream(op, ks, op->key_bytes, T.sup) !=
            VOLEITH_RS_OPENER_OK) {
        check(name, "honest tuple", 0);
        goto out;
    }
    for (size_t i = 0; i < op->key_bytes; i++) {
        T.ct_a[i] = (uint8_t)(T.id[i] ^ k[i]);
        T.ct_s[i] = (uint8_t)(T.id[i] ^ ks[i]);
    }
    test_order(&T);
    test_params(&T);
out:
    free(T.M);
    free(T.s);
    free(T.sup);
}

int
main(void)
{
    printf("=== opener: canonical support order, library parameter rows ===\n");
    run_set(VOLEITH_RS_OPENER_ARGUS_SET_128_2, "128_2");
    run_set(VOLEITH_RS_OPENER_ARGUS_SET_128_5, "128_5");
    run_set(VOLEITH_RS_OPENER_ARGUS_SET_256_2, "256_2");
    run_set(VOLEITH_RS_OPENER_ARGUS_SET_256_5, "256_5");
    printf("%d/%d tests passed\n", pass_count, test_count);
    return pass_count == test_count ? 0 : 1;
}
