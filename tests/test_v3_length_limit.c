/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * test_v3_length_limit.c - the v3 committed-length limit (N4 / SEC-8).
 *
 * A v3 proof is rejected at prove and at verify when the input length of its
 * consistency hash, ell' = committed bits + d_zk - 1, exceeds the limit for
 * the set's w_grind (proof.h, voleith_v3_max_hash_rows; derivation in
 * docs/SECURITY_FINDINGS.md, N4).  This test pins:
 *
 *   1. the three limit values, re-derived here in exact integer arithmetic
 *      from (ell' - 1)^5 < (6 * 2^(3 * w_grind) - 1) * 2^64;
 *   2. the limit each of the six v3 sets reports, and 0 for a v2 set;
 *   3. both sides of the limit in the shared check the commit and reconstruct
 *      paths call, for 1-, 8- and 16-bit elements;
 *   4. both sides of the limit end to end, on all three stacks: the largest
 *      statement proves and verifies, the next one up is refused by the
 *      prover (no proof emitted) and by the verifier;
 *   5. that the limit in force is the set's own: a statement inside the
 *      w_grind = 8 limit but above the w_grind = 6 or 7 limit is refused by
 *      em_256s_v3 or em_128s_v3;
 *   6. that v2 has no such limit.
 *
 * On item 4's verifier half: no valid proof can exist for a statement above
 * the limit, so the verifier is handed the proof of the largest statement.
 * That shows a statement above the limit is never accepted; that the refusal
 * comes from the limit is what item 3 shows.
 */

#include "circuit.h"
#include "crt_params.h"
#include "gf16_circuit.h"
#include "gf16_proof.h"
#include "gf8_circuit.h"
#include "gf8_proof.h"
#include "proof.h"
#include "prover.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures;

#define CHECK(cond, msg)                                                       \
    do {                                                                       \
        if (!(cond)) {                                                         \
            printf("  FAIL: %s (line %d)\n", (msg), __LINE__);                 \
            failures++;                                                        \
        } else {                                                               \
            printf("  ok:   %s\n", (msg));                                     \
        }                                                                      \
    } while (0)

static const uint8_t FS[16] = {0x4e, 0x34, 0x2d, 0x53, 0x45, 0x43, 0x2d, 0x38,
                               0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07};

/* ================================================================
 * 1. The limit values, re-derived
 * ================================================================ */

/* High 64 bits of the 128-bit value (hi:lo) * m.  The caller keeps the
 * product below 2^128. */
static void
mul128(uint64_t *hi, uint64_t *lo, uint64_t m)
{
    uint64_t a0 = *lo & 0xffffffffu, a1 = *lo >> 32;
    uint64_t m0 = m & 0xffffffffu, m1 = m >> 32;
    uint64_t p00 = a0 * m0, p01 = a0 * m1, p10 = a1 * m0, p11 = a1 * m1;
    uint64_t mid = (p00 >> 32) + (p01 & 0xffffffffu) + (p10 & 0xffffffffu);

    *hi = *hi * m + p11 + (p01 >> 32) + (p10 >> 32) + (mid >> 32);
    *lo = (mid << 32) | (p00 & 0xffffffffu);
}

/* floor(x^5 / 2^64), for x < 2^25 (so x^5 < 2^125). */
static uint64_t
pow5_hi(uint64_t x)
{
    uint64_t hi = 0, lo = x;

    for (int i = 0; i < 4; i++)
        mul128(&hi, &lo, x);
    return hi;
}

static void
test_values(void)
{
    static const struct {
        unsigned int w;
        size_t limit;
    } rows[] = {
        {6, VOLEITH_V3_MAX_HASH_ROWS_W6},
        {7, VOLEITH_V3_MAX_HASH_ROWS_W7},
        {8, VOLEITH_V3_MAX_HASH_ROWS_W8},
    };
    char msg[128];

    printf("=== limit values ===\n");
    for (size_t i = 0; i < sizeof(rows) / sizeof(rows[0]); i++) {
        /* K = 6 * 2^(3w) - 1; the limit L is the largest ell' with
         * (L - 1)^5 < K * 2^64, i.e. floor((L - 1)^5 / 2^64) < K, and it is
         * the largest because floor(L^5 / 2^64) >= K. */
        uint64_t K = (6u * ((uint64_t)1 << (3u * rows[i].w))) - 1u;
        uint64_t L = rows[i].limit;

        snprintf(msg, sizeof(msg), "w_grind %u: table returns %zu", rows[i].w,
                 rows[i].limit);
        CHECK(voleith_crt_max_hash_rows(rows[i].w) == rows[i].limit, msg);
        snprintf(msg, sizeof(msg), "w_grind %u: limit satisfies the bound",
                 rows[i].w);
        CHECK(pow5_hi(L - 1u) < K, msg);
        snprintf(msg, sizeof(msg), "w_grind %u: limit + 1 does not", rows[i].w);
        CHECK(pow5_hi(L) >= K, msg);
    }
    CHECK(voleith_crt_max_hash_rows(0) == 0, "w_grind 0 has no limit entry");
    CHECK(voleith_crt_max_hash_rows(5) == 0, "w_grind 5 has no limit entry");
    CHECK(voleith_crt_max_hash_rows(9) == 0, "w_grind 9 has no limit entry");
    CHECK(voleith_crt_max_hash_rows(12) == 0, "w_grind 12 has no limit entry");
}

/* ================================================================
 * 2. Per-set limit
 * ================================================================ */

static void
test_sets(void)
{
    printf("=== per-set limit ===\n");
    CHECK(voleith_v3_max_hash_rows(&voleith_params_em_128s_v3) == 187560u,
          "em_128s_v3 (w_grind 7): 187560");
    CHECK(voleith_v3_max_hash_rows(&voleith_params_em_128f_v3) == 284288u,
          "em_128f_v3 (w_grind 8): 284288");
    CHECK(voleith_v3_max_hash_rows(&voleith_params_em_192s_v3) == 284288u,
          "em_192s_v3 (w_grind 8): 284288");
    CHECK(voleith_v3_max_hash_rows(&voleith_params_em_192f_v3) == 284288u,
          "em_192f_v3 (w_grind 8): 284288");
    CHECK(voleith_v3_max_hash_rows(&voleith_params_em_256s_v3) == 123744u,
          "em_256s_v3 (w_grind 6): 123744");
    CHECK(voleith_v3_max_hash_rows(&voleith_params_em_256f_v3) == 284288u,
          "em_256f_v3 (w_grind 8): 284288");
    CHECK(voleith_v3_max_hash_rows(&voleith_params_em_128f) == 0,
          "a v2 set reports 0");
    CHECK(voleith_v3_max_hash_rows(NULL) == 0, "NULL reports 0");
}

/* ================================================================
 * 3. The shared check
 * ================================================================ */

static void
test_check(void)
{
    static const voleith_param_set_id_t ids[] = {
        VOLEITH_PARAM_EM_128S, VOLEITH_PARAM_EM_128F, VOLEITH_PARAM_EM_192S,
        VOLEITH_PARAM_EM_192F, VOLEITH_PARAM_EM_256S, VOLEITH_PARAM_EM_256F,
    };
    static const unsigned int bits[] = {1u, 8u, 16u};
    static const unsigned int degs[] = {2u, 7u, 16u, 18u};
    int ok_at = 1, ok_over = 1, ok_wrap = 1;

    printf("=== shared check ===\n");
    for (size_t s = 0; s < sizeof(ids) / sizeof(ids[0]); s++) {
        const vcrt_paramvole_t *pv = voleith_paramvole_for_id(ids[s]);
        size_t L = pv ? voleith_crt_max_hash_rows(pv->tables.w_grind) : 0;

        if (pv == NULL || L == 0) {
            ok_at = 0;
            continue;
        }
        for (size_t b = 0; b < sizeof(bits) / sizeof(bits[0]); b++) {
            for (size_t d = 0; d < sizeof(degs) / sizeof(degs[0]); d++) {
                /* Largest element count with ell * bits + d - 1 <= L. */
                size_t at = (L - (degs[d] - 1u)) / bits[b];

                if (voleith_crt_length_check(pv, at, bits[b], degs[d]) != 0)
                    ok_at = 0;
                if (voleith_crt_length_check(pv, at + 1u, bits[b], degs[d]) ==
                    0)
                    ok_over = 0;
                if (voleith_crt_length_check(pv, SIZE_MAX, bits[b], degs[d]) ==
                    0)
                    ok_wrap = 0;
            }
        }
    }
    CHECK(ok_at, "largest length within the limit is accepted (6 sets)");
    CHECK(ok_over, "one element more is refused (6 sets)");
    CHECK(ok_wrap, "SIZE_MAX elements is refused, no wrap");
    {
        const vcrt_paramvole_t *pv =
            voleith_paramvole_for_id(VOLEITH_PARAM_EM_128F);

        CHECK(voleith_crt_length_check(NULL, 1u, 1u, 2u) != 0,
              "NULL tables are refused");
        CHECK(voleith_crt_length_check(pv, 1u, 0u, 2u) != 0,
              "zero element width is refused");
        CHECK(voleith_crt_length_check(pv, 1u, 1u, 0u) != 0,
              "zero degree is refused");
        CHECK(voleith_crt_length_check(pv, 0u, 1u, 2u) == 0,
              "empty statement is within the limit");
    }
}

/* ================================================================
 * 4-6. End to end
 *
 * Each circuit is n witness elements, the first two multiplied and the
 * product asserted zero, so the all-zero witness satisfies it.  Its committed
 * length is n + 1 elements (one gate) and its degree is 2.
 * ================================================================ */

static voleith_circuit_t *
build_bit(size_t n)
{
    voleith_circuit_t *c = voleith_circuit_new();
    voleith_wire_id w0 = 0, w1 = 0;

    if (c == NULL)
        return NULL;
    for (size_t i = 0; i < n; i++) {
        voleith_wire_id w = voleith_circuit_add_witness(c);

        if (i == 0)
            w0 = w;
        else if (i == 1)
            w1 = w;
    }
    voleith_circuit_assert_zero(c, voleith_circuit_add_and(c, w0, w1));
    return c;
}

static voleith_gf8_circuit_t *
build_gf8(size_t n)
{
    voleith_gf8_circuit_t *c = voleith_gf8_circuit_new();
    voleith_gf8_wire_id w0 = 0, w1 = 0;

    if (c == NULL)
        return NULL;
    for (size_t i = 0; i < n; i++) {
        voleith_gf8_wire_id w = voleith_gf8_add_witness(c);

        if (i == 0)
            w0 = w;
        else if (i == 1)
            w1 = w;
    }
    voleith_gf8_assert_zero(c, voleith_gf8_add_mul(c, w0, w1));
    return c;
}

static voleith_gf16_circuit_t *
build_gf16(size_t n)
{
    voleith_gf16_circuit_t *c = voleith_gf16_circuit_new();
    voleith_gf16_wire_id w0 = 0, w1 = 0;

    if (c == NULL)
        return NULL;
    for (size_t i = 0; i < n; i++) {
        voleith_gf16_wire_id w = voleith_gf16_add_witness(c);

        if (i == 0)
            w0 = w;
        else if (i == 1)
            w1 = w;
    }
    voleith_gf16_assert_zero(c, voleith_gf16_add_mul(c, w0, w1));
    return c;
}

/* Hash input length ell' of a v3 proof: prefix + circuit bits + d - 1. */
static size_t
rows_of(const voleith_params_t *p, size_t circuit_ell, unsigned int elem_bits,
        unsigned int dzk)
{
    return (size_t)p->lambda + circuit_ell * elem_bits + (size_t)(dzk - 1u);
}

/* Witness element count putting the test circuit (n + 1 elements, degree 2)
 * at the largest length within the limit L. */
static size_t
n_at_limit(const voleith_params_t *p, size_t L, unsigned int elem_bits)
{
    return (L - 1u - (size_t)p->lambda) / elem_bits - 1u;
}

static void
test_bit(void)
{
    const voleith_params_t *v3 = &voleith_params_em_128f_v3;
    size_t L = voleith_v3_max_hash_rows(v3);
    size_t n = n_at_limit(v3, L, 1u);
    voleith_circuit_t *at = build_bit(n);
    voleith_circuit_t *over = build_bit(n + 1u);
    uint8_t *wit = NULL;
    voleith_proof_t p = {0}, q = {0};
    int pr, vr;

    printf("=== GF(2), em_128f_v3 ===\n");
    if (at == NULL || over == NULL) {
        CHECK(0, "circuits built");
        goto out;
    }
    wit = calloc(voleith_circuit_witness_byte_len(over) + 1u, 1);
    if (wit == NULL) {
        CHECK(0, "witness alloc");
        goto out;
    }
    CHECK(rows_of(v3, voleith_qs_ell(at), 1u, voleith_circuit_qs_degree(at)) ==
              L,
          "largest statement sits exactly at the limit");
    CHECK(rows_of(v3, voleith_qs_ell(over), 1u,
                  voleith_circuit_qs_degree(over)) == L + 1u,
          "next statement is one bit above it");

    pr = voleith_prove(&p, v3, at, wit, voleith_circuit_witness_byte_len(at),
                       NULL, voleith_circuit_instance_byte_len(at), FS,
                       sizeof(FS), NULL, NULL);
    CHECK(pr == 0, "prove accepts the statement at the limit");
    vr = (pr == 0) ? voleith_verify(&p, v3, at, NULL,
                                    voleith_circuit_instance_byte_len(at), FS,
                                    sizeof(FS), NULL)
                   : -1;
    CHECK(vr == 0, "verify accepts the proof at the limit");

    pr = voleith_prove(
        &q, v3, over, wit, voleith_circuit_witness_byte_len(over), NULL,
        voleith_circuit_instance_byte_len(over), FS, sizeof(FS), NULL, NULL);
    CHECK(pr != 0, "prove refuses the statement above the limit");
    CHECK(q.data == NULL && q.len == 0, "no proof emitted above the limit");
    vr = (p.data != NULL)
             ? voleith_verify(&p, v3, over, NULL,
                              voleith_circuit_instance_byte_len(over), FS,
                              sizeof(FS), NULL)
             : 0;
    CHECK(vr != 0, "verify refuses the statement above the limit");

    /* v2 has no such limit: the same statement proves and verifies. */
    voleith_proof_free(&q);
    memset(&q, 0, sizeof(q));
    pr = voleith_prove(&q, &voleith_params_em_128f, over, wit,
                       voleith_circuit_witness_byte_len(over), NULL,
                       voleith_circuit_instance_byte_len(over), FS, sizeof(FS),
                       NULL, NULL);
    CHECK(pr == 0, "v2 prove accepts the statement above the v3 limit");
    vr = (pr == 0) ? voleith_verify(&q, &voleith_params_em_128f, over, NULL,
                                    voleith_circuit_instance_byte_len(over), FS,
                                    sizeof(FS), NULL)
                   : -1;
    CHECK(vr == 0, "v2 verify accepts it");

out:
    voleith_proof_free(&p);
    voleith_proof_free(&q);
    free(wit);
    if (at)
        voleith_circuit_free(at);
    if (over)
        voleith_circuit_free(over);
}

static void
test_gf8(void)
{
    const voleith_params_t *v3 = &voleith_params_em_128f_v3;
    size_t L = voleith_v3_max_hash_rows(v3);
    size_t n = n_at_limit(v3, L, 8u);
    voleith_gf8_circuit_t *at = build_gf8(n);
    voleith_gf8_circuit_t *over = build_gf8(n + 1u);
    uint8_t *wit = NULL;
    voleith_proof_t p = {0}, q = {0};
    size_t r_at, r_over;
    int pr, vr;

    printf("=== GF(2^8), em_128f_v3 ===\n");
    if (at == NULL || over == NULL) {
        CHECK(0, "circuits built");
        goto out;
    }
    wit = calloc(voleith_gf8_circuit_witness_byte_len(over) + 1u, 1);
    if (wit == NULL) {
        CHECK(0, "witness alloc");
        goto out;
    }
    r_at = rows_of(v3, voleith_gf8_qs_ell(at), 8u,
                   voleith_gf8_circuit_qs_degree(at));
    r_over = rows_of(v3, voleith_gf8_qs_ell(over), 8u,
                     voleith_gf8_circuit_qs_degree(over));
    CHECK(r_at <= L && L - r_at < 8u,
          "largest statement is within one element of the limit");
    CHECK(r_over > L, "next statement is above it");

    pr = voleith_gf8_prove(
        &p, v3, at, wit, voleith_gf8_circuit_witness_byte_len(at), NULL,
        voleith_gf8_circuit_instance_byte_len(at), FS, sizeof(FS), NULL, NULL);
    CHECK(pr == 0, "prove accepts the statement at the limit");
    vr = (pr == 0)
             ? voleith_gf8_verify(&p, v3, at, NULL,
                                  voleith_gf8_circuit_instance_byte_len(at), FS,
                                  sizeof(FS), NULL)
             : -1;
    CHECK(vr == 0, "verify accepts the proof at the limit");

    pr = voleith_gf8_prove(&q, v3, over, wit,
                           voleith_gf8_circuit_witness_byte_len(over), NULL,
                           voleith_gf8_circuit_instance_byte_len(over), FS,
                           sizeof(FS), NULL, NULL);
    CHECK(pr != 0, "prove refuses the statement above the limit");
    CHECK(q.data == NULL && q.len == 0, "no proof emitted above the limit");
    vr = (p.data != NULL)
             ? voleith_gf8_verify(&p, v3, over, NULL,
                                  voleith_gf8_circuit_instance_byte_len(over),
                                  FS, sizeof(FS), NULL)
             : 0;
    CHECK(vr != 0, "verify refuses the statement above the limit");

out:
    voleith_proof_free(&p);
    voleith_proof_free(&q);
    free(wit);
    if (at)
        voleith_gf8_circuit_free(at);
    if (over)
        voleith_gf8_circuit_free(over);
}

static void
test_gf16(void)
{
    const voleith_params_t *v3 = &voleith_params_em_128f_v3;
    size_t L = voleith_v3_max_hash_rows(v3);
    size_t n = n_at_limit(v3, L, 16u);
    voleith_gf16_circuit_t *at = build_gf16(n);
    voleith_gf16_circuit_t *over = build_gf16(n + 1u);
    voleith_gf16_t *wit = NULL;
    voleith_proof_t p = {0}, q = {0};
    size_t r_at, r_over;
    int pr, vr;

    printf("=== GF(2^16), em_128f_v3 ===\n");
    if (at == NULL || over == NULL) {
        CHECK(0, "circuits built");
        goto out;
    }
    wit = calloc(voleith_gf16_circuit_witness_len(over) + 1u, sizeof(*wit));
    if (wit == NULL) {
        CHECK(0, "witness alloc");
        goto out;
    }
    r_at = rows_of(v3, voleith_gf16_qs_ell(at), 16u,
                   voleith_gf16_circuit_qs_degree(at));
    r_over = rows_of(v3, voleith_gf16_qs_ell(over), 16u,
                     voleith_gf16_circuit_qs_degree(over));
    CHECK(r_at <= L && L - r_at < 16u,
          "largest statement is within one element of the limit");
    CHECK(r_over > L, "next statement is above it");

    pr = voleith_gf16_prove(
        &p, v3, at, wit, voleith_gf16_circuit_witness_len(at), NULL,
        voleith_gf16_circuit_instance_len(at), FS, sizeof(FS), NULL, NULL);
    CHECK(pr == 0, "prove accepts the statement at the limit");
    vr = (pr == 0) ? voleith_gf16_verify(&p, v3, at, NULL,
                                         voleith_gf16_circuit_instance_len(at),
                                         FS, sizeof(FS), NULL)
                   : -1;
    CHECK(vr == 0, "verify accepts the proof at the limit");

    pr = voleith_gf16_prove(
        &q, v3, over, wit, voleith_gf16_circuit_witness_len(over), NULL,
        voleith_gf16_circuit_instance_len(over), FS, sizeof(FS), NULL, NULL);
    CHECK(pr != 0, "prove refuses the statement above the limit");
    CHECK(q.data == NULL && q.len == 0, "no proof emitted above the limit");
    vr = (p.data != NULL)
             ? voleith_gf16_verify(&p, v3, over, NULL,
                                   voleith_gf16_circuit_instance_len(over), FS,
                                   sizeof(FS), NULL)
             : 0;
    CHECK(vr != 0, "verify refuses the statement above the limit");

out:
    voleith_proof_free(&p);
    voleith_proof_free(&q);
    free(wit);
    if (at)
        voleith_gf16_circuit_free(at);
    if (over)
        voleith_gf16_circuit_free(over);
}

/*
 * 5. The limit in force is the set's own.  A statement one element above the
 * w_grind = 6 (or 7) limit is far inside the w_grind = 8 limit, yet
 * em_256s_v3 (or em_128s_v3) must refuse it.  Refusal happens before any
 * proving work, so this costs nothing.
 */
static void
test_per_set(const char *name, const voleith_params_t *v3)
{
    size_t L = voleith_v3_max_hash_rows(v3);
    size_t n = n_at_limit(v3, L, 8u) + 1u;
    voleith_gf8_circuit_t *over = build_gf8(n);
    uint8_t *wit = NULL;
    voleith_proof_t q = {0};
    char msg[128];
    size_t r;
    int pr;

    printf("=== per-set limit in force, %s ===\n", name);
    if (over == NULL) {
        CHECK(0, "circuit built");
        return;
    }
    wit = calloc(voleith_gf8_circuit_witness_byte_len(over) + 1u, 1);
    if (wit == NULL) {
        CHECK(0, "witness alloc");
        voleith_gf8_circuit_free(over);
        return;
    }
    r = rows_of(v3, voleith_gf8_qs_ell(over), 8u,
                voleith_gf8_circuit_qs_degree(over));
    snprintf(msg, sizeof(msg), "%s: statement is above its limit %zu", name, L);
    CHECK(r > L, msg);
    snprintf(msg, sizeof(msg), "%s: and inside the w_grind 8 limit", name);
    CHECK(r <= VOLEITH_V3_MAX_HASH_ROWS_W8, msg);

    pr = voleith_gf8_prove(&q, v3, over, wit,
                           voleith_gf8_circuit_witness_byte_len(over), NULL,
                           voleith_gf8_circuit_instance_byte_len(over), FS,
                           sizeof(FS), NULL, NULL);
    snprintf(msg, sizeof(msg), "%s: prove refuses it", name);
    CHECK(pr != 0, msg);
    CHECK(q.data == NULL && q.len == 0, "no proof emitted");

    voleith_proof_free(&q);
    free(wit);
    voleith_gf8_circuit_free(over);
}

int
main(void)
{
    test_values();
    test_sets();
    test_check();
    test_bit();
    test_gf8();
    test_gf16();
    test_per_set("em_256s_v3", &voleith_params_em_256s_v3);
    test_per_set("em_128s_v3", &voleith_params_em_128s_v3);

    printf("%s\n", failures == 0 ? "PASS" : "FAIL");
    return failures == 0 ? 0 : 1;
}
