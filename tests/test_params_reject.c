/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * test_params_reject.c - parameter structs the library cannot run (N5 /
 * SEC-9).
 *
 * voleith_params_validate is called at the top of every prove and verify
 * entry point.  It accepts a voleith_params_t only if every field equals
 * that of one of the twelve named sets; custom sets are not supported.  That
 * closes the three defects of finding N5 (docs/SECURITY_FINDINGS.md):
 *
 *   - n_leafcom = 3, FAEST's non-EM leaf commitment.  Not implemented: the
 *     leaf commitments would stay all-zero, so the seeds would not be
 *     committed.
 *   - fs_kind = VOLEITH_FS_GROSTL and bavc_kind = VOLEITH_BAVC_HALF_TREE.
 *     Neither selects anything.
 *   - a v3 struct whose (lambda, tau, w_grind) differ from the precomputed
 *     CRT table the proof would run on.
 *
 * This test pins:
 *
 *   1. the twelve named sets validate (as does a copy of one), and each of
 *      the six v3 sets agrees with its CRT table;
 *   2. voleith_params_validate refuses each defect, and every single-field
 *      change to a named set, on all twelve sets;
 *   3. the vector-commitment initializer refuses n_leafcom = 3 by itself,
 *      accepts the tuple of each named set and refuses any other tuple;
 *   4. each defect and a custom v2 set are refused at prove (no proof
 *      emitted) and at verify, in all three provers.
 *
 * On item 4's verifier half: a refused struct cannot produce a proof, so the
 * verifier is handed a valid proof made under the named set the struct was
 * derived from.  That shows the struct is never accepted at verify; that the
 * refusal comes from the parameter check is what item 2 shows.
 */

#include "circuit.h"
#include "crt_params.h"
#include "gf16_circuit.h"
#include "gf16_proof.h"
#include "gf8_circuit.h"
#include "gf8_proof.h"
#include "proof.h"
#include "prover.h"
#include "vc.h"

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

static const uint8_t FS[16] = {0x4e, 0x35, 0x2d, 0x53, 0x45, 0x43, 0x2d, 0x39,
                               0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07};

/*
 * Witness elements per test circuit.  64 elements is at least 256 bits in
 * every field, so one-shot proving without a seed is allowed on every set
 * (the S7 rule) and a refusal cannot come from there.
 */
#define N_WIT 64u

struct named_set {
    const char *name;
    const voleith_params_t *p;
    voleith_param_set_id_t id;
};

static const struct named_set V2_SETS[] = {
    {"em_128s", &voleith_params_em_128s, VOLEITH_PARAM_EM_128S},
    {"em_128f", &voleith_params_em_128f, VOLEITH_PARAM_EM_128F},
    {"em_192s", &voleith_params_em_192s, VOLEITH_PARAM_EM_192S},
    {"em_192f", &voleith_params_em_192f, VOLEITH_PARAM_EM_192F},
    {"em_256s", &voleith_params_em_256s, VOLEITH_PARAM_EM_256S},
    {"em_256f", &voleith_params_em_256f, VOLEITH_PARAM_EM_256F},
};

static const struct named_set V3_SETS[] = {
    {"em_128s_v3", &voleith_params_em_128s_v3, VOLEITH_PARAM_EM_128S},
    {"em_128f_v3", &voleith_params_em_128f_v3, VOLEITH_PARAM_EM_128F},
    {"em_192s_v3", &voleith_params_em_192s_v3, VOLEITH_PARAM_EM_192S},
    {"em_192f_v3", &voleith_params_em_192f_v3, VOLEITH_PARAM_EM_192F},
    {"em_256s_v3", &voleith_params_em_256s_v3, VOLEITH_PARAM_EM_256S},
    {"em_256f_v3", &voleith_params_em_256f_v3, VOLEITH_PARAM_EM_256F},
};

#define N_SETS (sizeof(V2_SETS) / sizeof(V2_SETS[0]))

/* ================================================================
 * 1. The named sets.
 * ================================================================ */

static void
test_named(void)
{
    const vcrt_paramvole_t *pv;
    voleith_params_t copy;
    char msg[96];
    size_t i;

    printf("=== named sets ===\n");
    CHECK(voleith_params_validate(NULL) != 0, "NULL refused");
    copy = voleith_params_em_192f_v3;
    CHECK(voleith_params_validate(&copy) == 0,
          "a copy of a named set validates");
    for (i = 0; i < N_SETS; i++) {
        snprintf(msg, sizeof(msg), "%s validates", V2_SETS[i].name);
        CHECK(voleith_params_validate(V2_SETS[i].p) == 0, msg);
        snprintf(msg, sizeof(msg), "%s is a v2 set with n_leafcom 2",
                 V2_SETS[i].name);
        CHECK(V2_SETS[i].p->vole_kind == VOLEITH_VOLE_V2 &&
                  V2_SETS[i].p->n_leafcom == 2u,
              msg);
    }
    for (i = 0; i < N_SETS; i++) {
        snprintf(msg, sizeof(msg), "%s validates", V3_SETS[i].name);
        CHECK(voleith_params_validate(V3_SETS[i].p) == 0, msg);

        /* The table the v3 proof runs on describes the same set. */
        pv = voleith_paramvole_for_id(V3_SETS[i].id);
        snprintf(msg, sizeof(msg), "%s agrees with its CRT table",
                 V3_SETS[i].name);
        CHECK(pv != NULL && V3_SETS[i].p->vole_kind == VOLEITH_VOLE_V3_CRT &&
                  pv->tables.lambda == V3_SETS[i].p->lambda &&
                  pv->tables.tau == V3_SETS[i].p->tau &&
                  pv->tables.w_grind == V3_SETS[i].p->w_grind,
              msg);
    }
}

/* ================================================================
 * 2. voleith_params_validate refuses each defect.
 * ================================================================ */

static void
test_validate_one(const struct named_set *s)
{
    voleith_params_t p;
    char msg[96];

    p = *s->p;
    p.n_leafcom = 3u;
    snprintf(msg, sizeof(msg), "%s: n_leafcom = 3 refused", s->name);
    CHECK(voleith_params_validate(&p) != 0, msg);

    p = *s->p;
    p.fs_kind = VOLEITH_FS_GROSTL;
    snprintf(msg, sizeof(msg), "%s: VOLEITH_FS_GROSTL refused", s->name);
    CHECK(voleith_params_validate(&p) != 0, msg);

    p = *s->p;
    p.bavc_kind = VOLEITH_BAVC_HALF_TREE;
    snprintf(msg, sizeof(msg), "%s: VOLEITH_BAVC_HALF_TREE refused", s->name);
    CHECK(voleith_params_validate(&p) != 0, msg);

    p = *s->p;
    p.vole_kind = (voleith_vole_kind_t)2;
    snprintf(msg, sizeof(msg), "%s: out-of-range vole_kind refused", s->name);
    CHECK(voleith_params_validate(&p) != 0, msg);

    /*
     * Single-field changes that stay inside every range the library needs
     * (tau <= VOLEITH_MAX_TAU, w_grind < lambda, k <= VOLEITH_MAX_K): refused
     * because the result is not a named set.
     */
    p = *s->p;
    p.tau += 1u;
    snprintf(msg, sizeof(msg), "%s: tau + 1 refused", s->name);
    CHECK(voleith_params_validate(&p) != 0, msg);

    p = *s->p;
    p.tau -= 1u;
    snprintf(msg, sizeof(msg), "%s: tau - 1 refused", s->name);
    CHECK(voleith_params_validate(&p) != 0, msg);

    p = *s->p;
    p.w_grind += 1u;
    snprintf(msg, sizeof(msg), "%s: w_grind + 1 refused", s->name);
    CHECK(voleith_params_validate(&p) != 0, msg);

    p = *s->p;
    p.w_grind -= 1u;
    snprintf(msg, sizeof(msg), "%s: w_grind - 1 refused", s->name);
    CHECK(voleith_params_validate(&p) != 0, msg);

    p = *s->p;
    p.T_open += 1u;
    snprintf(msg, sizeof(msg), "%s: T_open + 1 refused", s->name);
    CHECK(voleith_params_validate(&p) != 0, msg);

    p = *s->p;
    p.T_open -= 1u;
    snprintf(msg, sizeof(msg), "%s: T_open - 1 refused", s->name);
    CHECK(voleith_params_validate(&p) != 0, msg);

    /* Another lambda with this set's (tau, w_grind, T_open). */
    p = *s->p;
    p.lambda = (s->p->lambda == 256u) ? 128u : 256u;
    snprintf(msg, sizeof(msg), "%s: lambda swapped refused", s->name);
    CHECK(voleith_params_validate(&p) != 0, msg);
}

static void
test_validate(void)
{
    voleith_params_t p;
    size_t i;

    printf("=== voleith_params_validate ===\n");
    for (i = 0; i < N_SETS; i++)
        test_validate_one(&V2_SETS[i]);
    for (i = 0; i < N_SETS; i++)
        test_validate_one(&V3_SETS[i]);

    /*
     * The v3 structs most likely to be built by hand: a v2 set with only the
     * discriminator flipped.  The f sets retune tau for v3 (16 -> 17,
     * 24 -> 25, 32 -> 33), so these are not v3 sets; the same holds the other
     * way round.  (The s sets are identical in both forms apart from the
     * discriminator, so flipping it there gives the other named set.)
     */
    p = voleith_params_em_128f;
    p.vole_kind = VOLEITH_VOLE_V3_CRT;
    CHECK(voleith_params_validate(&p) != 0,
          "em_128f with vole_kind flipped to v3 refused (tau 16, table 17)");
    p = voleith_params_em_256f;
    p.vole_kind = VOLEITH_VOLE_V3_CRT;
    CHECK(voleith_params_validate(&p) != 0,
          "em_256f with vole_kind flipped to v3 refused (tau 32, table 33)");
    p = voleith_params_em_192f_v3;
    p.vole_kind = VOLEITH_VOLE_V2;
    CHECK(voleith_params_validate(&p) != 0,
          "em_192f_v3 with vole_kind flipped to v2 refused");
    p = voleith_params_em_128s;
    p.vole_kind = VOLEITH_VOLE_V3_CRT;
    CHECK(voleith_params_validate(&p) == 0,
          "em_128s with vole_kind flipped to v3 is em_128s_v3");

    /* A set assembled from two named sets' rows. */
    p = voleith_params_em_128f;
    p.T_open = voleith_params_em_128s.T_open;
    CHECK(voleith_params_validate(&p) != 0,
          "em_128f with the em_128s T_open refused");

    /* A zeroed struct (what voleith_params_build returns for a bad id). */
    memset(&p, 0, sizeof(p));
    CHECK(voleith_params_validate(&p) != 0, "all-zero struct refused");
}

/* ================================================================
 * 3. The vector-commitment initializer.
 * ================================================================ */

static void
test_vc_init(void)
{
    voleith_vc_params_t vcp;

    printf("=== voleith_vc_params_init ===\n");
    CHECK(voleith_vc_params_init(&vcp, 128, 16, 8, 2, 112) == 0,
          "n_leafcom = 2 accepted");
    CHECK(voleith_vc_params_init(&vcp, 128, 16, 8, 3, 112) != 0,
          "n_leafcom = 3 refused");
    CHECK(voleith_vc_params_init(&vcp, 256, 32, 8, 3, 234) != 0,
          "n_leafcom = 3 refused at lambda 256");

    /*
     * This layer takes the tuples of the named sets only, as the public
     * parameter check does (D9).  Every named set is accepted here, with
     * the depth its tuple gives; a tuple that is none of them is refused,
     * also when each of its values is in range.  Before 2.0.0 the last
     * five below were accepted.
     */
    {
        static const voleith_params_t *const sets[12] = {
            &voleith_params_em_128s,    &voleith_params_em_128f,
            &voleith_params_em_192s,    &voleith_params_em_192f,
            &voleith_params_em_256s,    &voleith_params_em_256f,
            &voleith_params_em_128s_v3, &voleith_params_em_128f_v3,
            &voleith_params_em_192s_v3, &voleith_params_em_192f_v3,
            &voleith_params_em_256s_v3, &voleith_params_em_256f_v3,
        };
        /* k and L of each set, worked by hand from the set's tuple (FAEST
         * Table 5.1), not with the expression the library uses. */
        static const int k_hand[12] = {12, 8, 12, 8, 12, 8,
                                       12, 8, 12, 8, 12, 8};
        static const size_t l_hand[12] = {22528u, 3072u, 49152u, 5120u,
                                          61440u, 7168u, 22528u, 2304u,
                                          49152u, 4352u, 61440u, 6400u};
        int ok = 1;

        for (int i = 0; i < 12; i++) {
            const voleith_params_t *s = sets[i];

            if (voleith_vc_params_init(&vcp, (int)s->lambda, (int)s->tau,
                                       (int)s->w_grind, (int)s->n_leafcom,
                                       (int)s->T_open) != 0 ||
                vcp.k != k_hand[i] || vcp.L != l_hand[i] ||
                !voleith_vc_params_is_named(&vcp))
                ok = 0;
        }
        CHECK(ok, "the tuple of each of the twelve named sets accepted, with "
                  "its k and L");
    }
    CHECK(voleith_vc_params_init(&vcp, 128, 16, 8, 2, 111) != 0,
          "EM-128f with T_open 111 refused");
    CHECK(voleith_vc_params_init(&vcp, 128, 16, 7, 2, 112) != 0,
          "EM-128f with w_grind 7 refused");
    CHECK(voleith_vc_params_init(&vcp, 128, 15, 8, 2, 112) != 0,
          "EM-128f with tau 15 refused");
    CHECK(voleith_vc_params_init(&vcp, 192, 16, 8, 2, 112) != 0,
          "the EM-128f tuple at lambda 192 refused");
    CHECK(voleith_vc_params_init(&vcp, 128, 16, 120, 2, 24) != 0,
          "small-tree tuple (128, 16, 120, 2, 24) refused");
    CHECK(voleith_vc_params_init(&vcp, 256, 4, 252, 2, 8) != 0,
          "small-tree tuple (256, 4, 252, 2, 8) refused");
    CHECK(voleith_vc_params_init(&vcp, 256, 62, 8, 2, 1) != 0,
          "(256, 62, 8, 2, 1) refused");
    CHECK(voleith_vc_params_init(&vcp, 128, 4, 4, 2, 112) != 0,
          "(128, 4, 4, 2, 112), no named tuple (its k would be VOLEITH_MAX_K), "
          "refused");
    CHECK(voleith_vc_params_init(&vcp, 128, 4, 0, 2, 112) != 0,
          "(128, 4, 0, 2, 112), no named tuple (its k would be "
          "VOLEITH_MAX_K + 1), refused");

    /*
     * The struct is checked again where it is used: the fields are public,
     * and one filled by hand with a tuple the initializer refuses is refused
     * by commit.  (256, 62, 8, 1) with its derived k = 5, tau1 = 0,
     * tau0 = 62, L = 62 * 2^4.
     */
    {
        voleith_vc_params_t hand;
        voleith_bavc_t bavc;
        uint8_t seed[32] = {0}, iv[16] = {0};

        memset(&hand, 0, sizeof(hand));
        hand.lambda = 256;
        hand.tau = 62;
        hand.tau1 = 0;
        hand.tau0 = 62;
        hand.k = 5;
        hand.L = 62u * 16u;
        hand.n_leafcom = 2;
        hand.w_grind = 8;
        hand.T_open = 1;
        CHECK(!voleith_vc_params_is_named(&hand),
              "a hand-filled (256, 62, 8, 1) is not a named struct");
        CHECK(voleith_bavc_commit(&bavc, &hand, seed, iv, NULL) != 0,
              "voleith_bavc_commit refuses a hand-filled struct");
        voleith_bavc_free(&bavc);

        /* A named tuple with one derived field changed. */
        CHECK(voleith_vc_params_init(&hand, 128, 16, 8, 2, 112) == 0,
              "EM-128f initializes");
        CHECK(voleith_vc_params_is_named(&hand),
              "the initialized struct is a named one");
        hand.L /= 2u;
        CHECK(!voleith_vc_params_is_named(&hand),
              "the same struct with L halved is not");
        CHECK(voleith_bavc_commit(&bavc, &hand, seed, iv, NULL) != 0,
              "voleith_bavc_commit refuses it");
        voleith_bavc_free(&bavc);

        /*
         * Open and reconstruct test the struct as commit does.  A
         * commitment of the named EM-128f struct is opened at the all-zero
         * indexes (sixteen neighbouring leaves: 7 nodes), then each call is
         * made with that struct and T_open one less.  Neither call would
         * fail on it for another reason: the opening is far below both
         * limits and reconstruct does not read T_open.
         */
        {
            voleith_vc_params_t named;
            voleith_bavc_opening_t op, op2;
            voleith_bavc_reconstruct_t rec;
            size_t i_delta[16] = {0};
            int named_ok;

            memset(&op, 0, sizeof(op));
            memset(&op2, 0, sizeof(op2));
            memset(&rec, 0, sizeof(rec));
            named_ok =
                voleith_vc_params_init(&named, 128, 16, 8, 2, 112) == 0 &&
                voleith_bavc_commit(&bavc, &named, seed, iv, NULL) == 0 &&
                voleith_bavc_open(&op, &bavc, &named, i_delta) == 0;
            CHECK(named_ok, "control: commit and open with the named struct");
            if (named_ok) {
                CHECK(voleith_bavc_reconstruct_ex(&rec, &op, &named, i_delta,
                                                  iv, NULL) == 0,
                      "control: reconstruct with the named struct");
                voleith_bavc_reconstruct_free(&rec);
                hand = named;
                hand.T_open -= 1;
                CHECK(!voleith_vc_params_is_named(&hand),
                      "the same struct with T_open one less is not a named "
                      "one");
                CHECK(voleith_bavc_open(&op2, &bavc, &hand, i_delta) == -1,
                      "voleith_bavc_open refuses it");
                voleith_bavc_opening_free(&op2);
                CHECK(voleith_bavc_reconstruct_ex(&rec, &op, &hand, i_delta, iv,
                                                  NULL) == -1,
                      "voleith_bavc_reconstruct_ex refuses it");
                voleith_bavc_reconstruct_free(&rec);
            }
            voleith_bavc_opening_free(&op);
            voleith_bavc_free(&bavc);
        }
        CHECK(!voleith_vc_params_is_named(NULL), "NULL is not a named struct");
    }
}

/* ================================================================
 * 4. Prove and verify, all three provers.
 * ================================================================ */

struct bad_case {
    const char *what;
    const voleith_params_t *good;
    voleith_params_t bad;
};

#define N_CASES 7u

static void
make_cases(struct bad_case cases[N_CASES])
{
    cases[0].what = "n_leafcom = 3";
    cases[0].good = &voleith_params_em_128f;
    cases[0].bad = voleith_params_em_128f;
    cases[0].bad.n_leafcom = 3u;

    cases[1].what = "VOLEITH_FS_GROSTL";
    cases[1].good = &voleith_params_em_128f;
    cases[1].bad = voleith_params_em_128f;
    cases[1].bad.fs_kind = VOLEITH_FS_GROSTL;

    cases[2].what = "VOLEITH_BAVC_HALF_TREE";
    cases[2].good = &voleith_params_em_128f;
    cases[2].bad = voleith_params_em_128f;
    cases[2].bad.bavc_kind = VOLEITH_BAVC_HALF_TREE;

    cases[3].what = "v3 with non-table tau";
    cases[3].good = &voleith_params_em_128f_v3;
    cases[3].bad = voleith_params_em_128f_v3;
    cases[3].bad.tau = 16u;

    cases[4].what = "v3 with non-table w_grind";
    cases[4].good = &voleith_params_em_128f_v3;
    cases[4].bad = voleith_params_em_128f_v3;
    cases[4].bad.w_grind = 7u;

    cases[5].what = "custom v2 tau";
    cases[5].good = &voleith_params_em_128f;
    cases[5].bad = voleith_params_em_128f;
    cases[5].bad.tau = 17u;

    cases[6].what = "custom v2 T_open";
    cases[6].good = &voleith_params_em_128f;
    cases[6].bad = voleith_params_em_128f;
    cases[6].bad.T_open = 113u;
}

/*
 * The test circuits: N_WIT witness elements, the first two multiplied and the
 * product asserted zero, so the all-zero witness satisfies them.
 */
static voleith_circuit_t *
build_bit(void)
{
    voleith_circuit_t *c;
    voleith_wire_id w, w0 = 0, w1 = 0;
    size_t i;

    c = voleith_circuit_new();
    if (c == NULL)
        return NULL;
    for (i = 0; i < 4u * N_WIT; i++) {
        w = voleith_circuit_add_witness(c);
        if (i == 0)
            w0 = w;
        else if (i == 1)
            w1 = w;
    }
    voleith_circuit_assert_zero(c, voleith_circuit_add_and(c, w0, w1));
    return c;
}

static voleith_gf8_circuit_t *
build_gf8(void)
{
    voleith_gf8_circuit_t *c;
    voleith_gf8_wire_id w, w0 = 0, w1 = 0;
    size_t i;

    c = voleith_gf8_circuit_new();
    if (c == NULL)
        return NULL;
    for (i = 0; i < N_WIT; i++) {
        w = voleith_gf8_add_witness(c);
        if (i == 0)
            w0 = w;
        else if (i == 1)
            w1 = w;
    }
    voleith_gf8_assert_zero(c, voleith_gf8_add_mul(c, w0, w1));
    return c;
}

static voleith_gf16_circuit_t *
build_gf16(void)
{
    voleith_gf16_circuit_t *c;
    voleith_gf16_wire_id w, w0 = 0, w1 = 0;
    size_t i;

    c = voleith_gf16_circuit_new();
    if (c == NULL)
        return NULL;
    for (i = 0; i < N_WIT; i++) {
        w = voleith_gf16_add_witness(c);
        if (i == 0)
            w0 = w;
        else if (i == 1)
            w1 = w;
    }
    voleith_gf16_assert_zero(c, voleith_gf16_add_mul(c, w0, w1));
    return c;
}

static void
test_bit(const struct bad_case *bc)
{
    voleith_circuit_t *c;
    voleith_proof_t p = {0}, q = {0};
    uint8_t *wit = NULL;
    char msg[128];
    size_t ilen, wlen;
    int pr, vr;

    c = build_bit();
    if (c == NULL) {
        CHECK(0, "GF(2) circuit built");
        return;
    }
    wlen = voleith_circuit_witness_byte_len(c);
    ilen = voleith_circuit_instance_byte_len(c);
    wit = calloc(wlen + 1u, 1);
    if (wit == NULL) {
        CHECK(0, "witness alloc");
        goto out;
    }

    pr = voleith_prove(&p, bc->good, c, wit, wlen, NULL, ilen, FS, sizeof(FS),
                       NULL, NULL);
    vr = (pr == 0)
             ? voleith_verify(&p, bc->good, c, NULL, ilen, FS, sizeof(FS), NULL)
             : -1;
    snprintf(msg, sizeof(msg), "GF(2): named set proves and verifies (%s)",
             bc->what);
    CHECK(pr == 0 && vr == 0, msg);

    pr = voleith_prove(&q, &bc->bad, c, wit, wlen, NULL, ilen, FS, sizeof(FS),
                       NULL, NULL);
    snprintf(msg, sizeof(msg), "GF(2): prove refuses %s, no proof emitted",
             bc->what);
    CHECK(pr != 0 && q.data == NULL && q.len == 0, msg);

    vr = (p.data != NULL)
             ? voleith_verify(&p, &bc->bad, c, NULL, ilen, FS, sizeof(FS), NULL)
             : 0;
    snprintf(msg, sizeof(msg), "GF(2): verify refuses %s", bc->what);
    CHECK(vr != 0, msg);

out:
    voleith_proof_free(&p);
    voleith_proof_free(&q);
    free(wit);
    voleith_circuit_free(c);
}

static void
test_gf8(const struct bad_case *bc)
{
    voleith_gf8_circuit_t *c;
    voleith_proof_t p = {0}, q = {0};
    uint8_t *wit = NULL;
    char msg[128];
    size_t ilen, wlen;
    int pr, vr;

    c = build_gf8();
    if (c == NULL) {
        CHECK(0, "GF(2^8) circuit built");
        return;
    }
    wlen = voleith_gf8_circuit_witness_byte_len(c);
    ilen = voleith_gf8_circuit_instance_byte_len(c);
    wit = calloc(wlen + 1u, 1);
    if (wit == NULL) {
        CHECK(0, "witness alloc");
        goto out;
    }

    pr = voleith_gf8_prove(&p, bc->good, c, wit, wlen, NULL, ilen, FS,
                           sizeof(FS), NULL, NULL);
    vr = (pr == 0) ? voleith_gf8_verify(&p, bc->good, c, NULL, ilen, FS,
                                        sizeof(FS), NULL)
                   : -1;
    snprintf(msg, sizeof(msg), "GF(2^8): named set proves and verifies (%s)",
             bc->what);
    CHECK(pr == 0 && vr == 0, msg);

    pr = voleith_gf8_prove(&q, &bc->bad, c, wit, wlen, NULL, ilen, FS,
                           sizeof(FS), NULL, NULL);
    snprintf(msg, sizeof(msg), "GF(2^8): prove refuses %s, no proof emitted",
             bc->what);
    CHECK(pr != 0 && q.data == NULL && q.len == 0, msg);

    vr = (p.data != NULL) ? voleith_gf8_verify(&p, &bc->bad, c, NULL, ilen, FS,
                                               sizeof(FS), NULL)
                          : 0;
    snprintf(msg, sizeof(msg), "GF(2^8): verify refuses %s", bc->what);
    CHECK(vr != 0, msg);

out:
    voleith_proof_free(&p);
    voleith_proof_free(&q);
    free(wit);
    voleith_gf8_circuit_free(c);
}

static void
test_gf16(const struct bad_case *bc)
{
    voleith_gf16_circuit_t *c;
    voleith_gf16_t *wit = NULL;
    voleith_proof_t p = {0}, q = {0};
    char msg[128];
    size_t ilen, wlen;
    int pr, vr;

    c = build_gf16();
    if (c == NULL) {
        CHECK(0, "GF(2^16) circuit built");
        return;
    }
    wlen = voleith_gf16_circuit_witness_len(c);
    ilen = voleith_gf16_circuit_instance_len(c);
    wit = calloc(wlen + 1u, sizeof(*wit));
    if (wit == NULL) {
        CHECK(0, "witness alloc");
        goto out;
    }

    pr = voleith_gf16_prove(&p, bc->good, c, wit, wlen, NULL, ilen, FS,
                            sizeof(FS), NULL, NULL);
    vr = (pr == 0) ? voleith_gf16_verify(&p, bc->good, c, NULL, ilen, FS,
                                         sizeof(FS), NULL)
                   : -1;
    snprintf(msg, sizeof(msg), "GF(2^16): named set proves and verifies (%s)",
             bc->what);
    CHECK(pr == 0 && vr == 0, msg);

    pr = voleith_gf16_prove(&q, &bc->bad, c, wit, wlen, NULL, ilen, FS,
                            sizeof(FS), NULL, NULL);
    snprintf(msg, sizeof(msg), "GF(2^16): prove refuses %s, no proof emitted",
             bc->what);
    CHECK(pr != 0 && q.data == NULL && q.len == 0, msg);

    vr = (p.data != NULL) ? voleith_gf16_verify(&p, &bc->bad, c, NULL, ilen, FS,
                                                sizeof(FS), NULL)
                          : 0;
    snprintf(msg, sizeof(msg), "GF(2^16): verify refuses %s", bc->what);
    CHECK(vr != 0, msg);

out:
    voleith_proof_free(&p);
    voleith_proof_free(&q);
    free(wit);
    voleith_gf16_circuit_free(c);
}

int
main(void)
{
    struct bad_case cases[N_CASES];
    size_t i;

    test_named();
    test_validate();
    test_vc_init();

    printf("=== prove and verify ===\n");
    make_cases(cases);
    for (i = 0; i < N_CASES; i++) {
        test_bit(&cases[i]);
        test_gf8(&cases[i]);
        test_gf16(&cases[i]);
    }

    if (failures != 0) {
        printf("\n%d check(s) FAILED\n", failures);
        return 1;
    }
    printf("\nall checks passed\n");
    return 0;
}
