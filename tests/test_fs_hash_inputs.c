/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * test_fs_hash_inputs.c - the inputs of H_3 and H_2^1, recomputed outside
 * the library.
 *
 * The prover's two statement-binding hashes are recomputed here with raw
 * SHAKE calls, written from the documented input lists and sharing no code
 * with proof/fiat_shamir.c or the provers:
 *
 *   H_3:    root_seed || iv_pre = SHAKE(header || le64(witness_bits)
 *                 || witness || le64(instance_bytes) || instance
 *                 || le64(fs_seed_bytes) || fs_seed || rho || 0x03)
 *   H_2^1:  chall_1 = SHAKE(fs_seed || instance || commitment blob || 0x09)
 *   mu:     SHAKE(le64(instance_bytes) || instance || le64(fs_seed_bytes)
 *                 || fs_seed || 0x08)  (H_2^0; S9 / SEC-7)
 *   H_4:    iv = SHAKE(iv_pre || mu || 0x04) on v3, SHAKE(iv_pre || 0x04)
 *                 on v2 (S9 / SEC-7)
 *
 * For each stack (GF(2), GF(2^8), GF(2^16)) and VOLE kind this test requires:
 *
 *   1. the iv_pre carried in a one-shot proof equals bytes
 *      [lambda/8, lambda/8 + 16) of the recomputed H_3 output with rho = 0 -
 *      so H_3 absorbs exactly that list, in that order and encoding;
 *   2. changing only fs_seed, or only the instance (same witness), changes
 *      iv_pre and matches the recomputation - the root seed is never reused
 *      across statements;
 *   3. the verifier's response check accepts the recomputed chall_1 and
 *      rejects any other - so H_2^1 absorbs exactly that list;
 *   4. two two-phase commits of identical inputs differ (fresh rho), and a
 *      two-phase proof driven by the recomputed chall_1 verifies;
 *   5. (S7 / SEC-5, GF(2)) a one-shot proof made with a seed absorbs that
 *      seed as rho in H_3: its iv_pre matches the recomputation with rho =
 *      seed and differs from the rho = 0 proof.
 *   6. (S9 / SEC-7) voleith_fs_mu and voleith_fs_iv match raw-SHAKE
 *      recomputations of the mu and H_4 lists above, the v3 iv differs from
 *      the v2 iv, and (GF(2)) a one-shot proof is rejected under a different
 *      instance or fs_seed.
 *
 * A change to any of these hashes' inputs fails this test and must be made
 * here deliberately as well.
 */

#include "circuit.h"
#include "fiat_shamir.h"
#include "field16.h"
#include "gf16_circuit.h"
#include "gf16_proof.h"
#include "gf8_circuit.h"
#include "gf8_proof.h"
#include "hash.h"
#include "proof.h"
#include "proof_header.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define IV_LEN 16u
#define CTR_LEN 4u
#define ENC_MAX 64u

static const uint8_t SEED_A[] = "test_fs_hash_inputs: fs_seed A";
static const uint8_t SEED_B[] = "test_fs_hash_inputs: fs_seed B";
/* Caller randomness for the two-phase commit.  Only lambda / 8 bytes are
 * read, so the two values differ in the first byte. */
static const uint8_t RHO_1[32] = "1: test_fs_hash_inputs rho.....";
static const uint8_t RHO_2[32] = "2: test_fs_hash_inputs rho.....";
#define SEED_A_LEN (sizeof(SEED_A) - 1)
#define SEED_B_LEN (sizeof(SEED_B) - 1)

static int test_count = 0;
static int pass_count = 0;

static void
check(const char *label, const char *what, int cond)
{
    test_count++;
    if (cond) {
        pass_count++;
    } else {
        printf("  FAIL: %s: %s\n", label, what);
    }
}

static void
le64(uint8_t out[8], uint64_t v)
{
    for (int i = 0; i < 8; i++)
        out[i] = (uint8_t)(v >> (8 * i));
}

/* SHAKE128 over the concatenation of n parts, then one domain byte. */
static void
shake128_parts(const uint8_t *const *parts, const size_t *lens, size_t n,
               uint8_t domain, uint8_t *out, size_t out_len)
{
    voleith_hash_ctx_t ctx;

    voleith_shake128_init(&ctx);
    for (size_t i = 0; i < n; i++)
        if (lens[i] > 0)
            (void)voleith_shake128_absorb(&ctx, parts[i], lens[i]);
    (void)voleith_shake128_absorb(&ctx, &domain, 1);
    voleith_shake128_squeeze(&ctx, out, out_len);
}

/* Expected iv_pre from the H_3 input list, with an explicit rho: 16 zero
 * bytes for a one-shot proof without a seed, or the seed (lambda/8 bytes)
 * for a one-shot proof with one (S7 / SEC-5).  lambda = 128 throughout. */
static void
expect_iv_rho(const uint8_t *header, const uint8_t *wit_enc, size_t wit_enc_len,
              uint64_t wit_bits, const uint8_t *inst_enc, size_t inst_len,
              const uint8_t *fs_seed, size_t fs_seed_len, const uint8_t *rho,
              size_t rho_len, uint8_t iv[IV_LEN])
{
    uint8_t wl[8], il[8], fl[8], out[16 + IV_LEN];
    const uint8_t *parts[8] = {header,   wl, wit_enc, il,
                               inst_enc, fl, fs_seed, rho};
    size_t lens[8] = {VOLEITH_PROOF_HEADER_BYTES,
                      8,
                      wit_enc_len,
                      8,
                      inst_len,
                      8,
                      fs_seed_len,
                      rho_len};

    le64(wl, wit_bits);
    le64(il, (uint64_t)inst_len);
    le64(fl, (uint64_t)fs_seed_len);
    shake128_parts(parts, lens, 8, 0x03, out, sizeof(out));
    memcpy(iv, out + 16, IV_LEN);
}

/* S8 (SEC-6): the full H_3 output is root_seed (lambda/8) || iv_pre (16) ||
 * prefix (lambda/8), the last block being the derived v3 witness prefix - a
 * disjoint tail of the same squeeze.  lambda = 128 here, so each block is 16
 * bytes.  Writes the root_seed and the prefix (the iv_pre is bytes [16, 32)). */
static void
expect_h3(const uint8_t *header, const uint8_t *wit_enc, size_t wit_enc_len,
          uint64_t wit_bits, const uint8_t *inst_enc, size_t inst_len,
          const uint8_t *fs_seed, size_t fs_seed_len, const uint8_t *rho,
          size_t rho_len, uint8_t root_seed[16], uint8_t prefix[16])
{
    uint8_t wl[8], il[8], fl[8], out[16 + IV_LEN + 16];
    const uint8_t *parts[8] = {header,   wl, wit_enc, il,
                               inst_enc, fl, fs_seed, rho};
    size_t lens[8] = {VOLEITH_PROOF_HEADER_BYTES,
                      8,
                      wit_enc_len,
                      8,
                      inst_len,
                      8,
                      fs_seed_len,
                      rho_len};

    le64(wl, wit_bits);
    le64(il, (uint64_t)inst_len);
    le64(fl, (uint64_t)fs_seed_len);
    shake128_parts(parts, lens, 8, 0x03, out, sizeof(out));
    memcpy(root_seed, out, 16);
    memcpy(prefix, out + 16 + IV_LEN, 16);
}

/* Expected iv_pre of a one-shot proof without a seed (rho = 0). */
static void
expect_iv(const uint8_t *header, const uint8_t *wit_enc, size_t wit_enc_len,
          uint64_t wit_bits, const uint8_t *inst_enc, size_t inst_len,
          const uint8_t *fs_seed, size_t fs_seed_len, uint8_t iv[IV_LEN])
{
    static const uint8_t rho[16] = {0};
    expect_iv_rho(header, wit_enc, wit_enc_len, wit_bits, inst_enc, inst_len,
                  fs_seed, fs_seed_len, rho, sizeof(rho), iv);
}

/* chall_1, from the H_2^1 input list. */
static void
expect_chall1(const voleith_params_t *params, const uint8_t *inst_enc,
              size_t inst_len, const uint8_t *blob, size_t blob_len,
              uint8_t *chall_1)
{
    const uint8_t *parts[3] = {SEED_A, inst_enc, blob};
    size_t lens[3] = {SEED_A_LEN, inst_len, blob_len};
    size_t n = voleith_chall1_bytes(params);

    shake128_parts(parts, lens, 3, 0x09, chall_1, n);
}

static const uint8_t *
proof_iv(const voleith_proof_t *p)
{
    return p->data + p->len - (IV_LEN + CTR_LEN);
}

/* One stack's results, in byte form, for the shared verdicts. */
typedef struct {
    voleith_proof_t base;     /* instance A, fs_seed A, one-shot */
    voleith_proof_t seed_b;   /* instance A, fs_seed B, one-shot */
    voleith_proof_t inst_b;   /* instance B, fs_seed A, one-shot */
    voleith_proof_t two;      /* instance A, fs_seed A, two-phase */
    uint8_t *blob_1, *blob_2; /* two-phase commits, equal inputs, rho 1 / 2 */
    uint8_t *blob_3;          /* two-phase commit, equal inputs, rho 1 again */
    int null_rho;             /* return value of a commit with rho == NULL */
    uint8_t *blob_v;          /* blob the verifier reconstructs from base */
    size_t blob_len;
    uint8_t wit_enc[ENC_MAX];
    size_t wit_enc_len;
    uint64_t wit_bits;
    uint8_t inst_a[ENC_MAX], inst_b_enc[ENC_MAX];
    size_t inst_len;
    int proved;
    int resp_good; /* verify_respond(base, recomputed chall_1) */
    int resp_bad;  /* verify_respond(base, chall_1 with one bit flipped) */
    int two_ok;    /* one-shot verify of the two-phase proof */
} result_t;

static void
judge(const char *label, result_t *r)
{
    uint8_t iv[IV_LEN];
    const size_t iv_off = r->blob_len - IV_LEN;

    check(label, "all proofs produced", r->proved);
    if (!r->proved)
        return;

    expect_iv(r->base.data, r->wit_enc, r->wit_enc_len, r->wit_bits, r->inst_a,
              r->inst_len, SEED_A, SEED_A_LEN, iv);
    check(label, "H_3: proof iv_pre matches the recomputed input list",
          memcmp(iv, proof_iv(&r->base), IV_LEN) == 0);

    expect_iv(r->seed_b.data, r->wit_enc, r->wit_enc_len, r->wit_bits,
              r->inst_a, r->inst_len, SEED_B, SEED_B_LEN, iv);
    check(label, "H_3: a different fs_seed matches its recomputation",
          memcmp(iv, proof_iv(&r->seed_b), IV_LEN) == 0);
    check(label, "H_3: a different fs_seed gives a different iv_pre",
          memcmp(proof_iv(&r->base), proof_iv(&r->seed_b), IV_LEN) != 0);

    expect_iv(r->inst_b.data, r->wit_enc, r->wit_enc_len, r->wit_bits,
              r->inst_b_enc, r->inst_len, SEED_A, SEED_A_LEN, iv);
    check(label, "H_3: a different instance matches its recomputation",
          memcmp(iv, proof_iv(&r->inst_b), IV_LEN) == 0);
    check(label,
          "H_3: same witness, different instance gives a different iv_pre",
          memcmp(proof_iv(&r->base), proof_iv(&r->inst_b), IV_LEN) != 0);

    check(label, "H_2^1: the blob ends with the proof's iv_pre",
          memcmp(r->blob_v + iv_off, proof_iv(&r->base), IV_LEN) == 0);
    check(label, "H_2^1: verifier accepts the recomputed chall_1",
          r->resp_good == 0);
    check(label, "H_2^1: verifier rejects a different chall_1",
          r->resp_bad != 0);

    check(label, "two-phase: commit without rho is rejected", r->null_rho != 0);
    check(label, "two-phase: the same rho repeats the commitment",
          memcmp(r->blob_1, r->blob_3, r->blob_len) == 0);
    check(label, "two-phase: a different rho gives a different commitment",
          memcmp(r->blob_1 + VOLEITH_PROOF_HEADER_BYTES,
                 r->blob_2 + VOLEITH_PROOF_HEADER_BYTES, 16) != 0);
    check(label, "two-phase: a different rho gives a different iv_pre",
          memcmp(r->blob_1 + iv_off, r->blob_2 + iv_off, IV_LEN) != 0);
    check(label, "two-phase: iv_pre differs from the one-shot iv_pre",
          memcmp(r->blob_1 + iv_off, proof_iv(&r->base), IV_LEN) != 0);
    check(label, "two-phase: proof under the recomputed chall_1 verifies",
          r->two_ok == 0);
}

static void
result_free(result_t *r)
{
    voleith_proof_free(&r->base);
    voleith_proof_free(&r->seed_b);
    voleith_proof_free(&r->inst_b);
    voleith_proof_free(&r->two);
    free(r->blob_1);
    free(r->blob_2);
    free(r->blob_3);
    free(r->blob_v);
}

/* ---------------------------------------------------------------- GF(2) */

#define BIT_PAIRS 128u /* 256 witness bits: the v3 prover needs >= lambda */

/* Statement: (w_2i AND w_2i+1) XOR x_i = y_i for public x, y. */
static void
run_bit(const char *label, const voleith_params_t *params)
{
    voleith_circuit_t *c = voleith_circuit_new();
    voleith_prover_commit_t *ctx = NULL;
    uint8_t wit[2][BIT_PAIRS / 4], inst[2][2][BIT_PAIRS / 4];
    uint8_t chall_1[VOLEITH_CHALL1_BYTES_MAX];
    result_t r;
    size_t wl, il;

    memset(&r, 0, sizeof(r));
    memset(inst, 0, sizeof(inst));
    for (unsigned i = 0; i < BIT_PAIRS; i++) {
        voleith_wire_id a = voleith_circuit_add_witness(c);
        voleith_wire_id b = voleith_circuit_add_witness(c);
        voleith_wire_id g = voleith_circuit_add_and(c, a, b);
        voleith_wire_id x = voleith_circuit_add_instance(c);
        voleith_wire_id y = voleith_circuit_add_instance(c);

        voleith_circuit_assert_equal(c, voleith_circuit_add_xor(c, g, x), y);
    }
    for (unsigned i = 0; i < sizeof(wit[0]); i++) {
        wit[0][i] = (uint8_t)(0xb7u + 0x3du * i);
        wit[1][i] = (uint8_t)(0x5eu + 0x67u * i);
    }
    /* Instance bit 2i = x_i, bit 2i+1 = y_i.  [w][v]: witness w, variant v. */
    for (unsigned w = 0; w < 2; w++)
        for (unsigned v = 0; v < 2; v++)
            for (unsigned i = 0; i < BIT_PAIRS; i++) {
                unsigned a = (wit[w][(2 * i) / 8] >> ((2 * i) % 8)) & 1u;
                unsigned b =
                    (wit[w][(2 * i + 1) / 8] >> ((2 * i + 1) % 8)) & 1u;
                unsigned x = v ? ((i * 7u + 1u) >> 1) & 1u : 0u;
                unsigned y = (a & b) ^ x;

                inst[w][v][(2 * i) / 8] |= (uint8_t)(x << ((2 * i) % 8));
                inst[w][v][(2 * i + 1) / 8] |=
                    (uint8_t)(y << ((2 * i + 1) % 8));
            }
    wl = voleith_circuit_witness_byte_len(c);
    il = voleith_circuit_instance_byte_len(c);

    r.wit_bits = 2u * BIT_PAIRS;
    r.wit_enc_len = wl;
    memcpy(r.wit_enc, wit[0], wl);
    r.inst_len = il;
    memcpy(r.inst_a, inst[0][0], il);
    memcpy(r.inst_b_enc, inst[0][1], il);
    r.blob_len = voleith_commit_blob_size(params, c);
    r.blob_1 = malloc(r.blob_len);
    r.blob_2 = malloc(r.blob_len);
    r.blob_3 = malloc(r.blob_len);
    r.blob_v = malloc(r.blob_len);

    r.proved = r.blob_1 != NULL && r.blob_2 != NULL && r.blob_3 != NULL &&
               r.blob_v != NULL &&
               voleith_prove(&r.base, params, c, wit[0], wl, inst[0][0], il,
                             SEED_A, SEED_A_LEN, NULL, NULL) == 0 &&
               voleith_prove(&r.seed_b, params, c, wit[0], wl, inst[0][0], il,
                             SEED_B, SEED_B_LEN, NULL, NULL) == 0 &&
               voleith_prove(&r.inst_b, params, c, wit[0], wl, inst[0][1], il,
                             SEED_A, SEED_A_LEN, NULL, NULL) == 0;

    /* Two-phase: commits of identical inputs under rho 1, rho 2, rho 1 and
     * no rho; answer the first. */
    if (r.proved &&
        voleith_prove_commit(&ctx, params, c, wit[0], inst[0][0], SEED_A,
                             SEED_A_LEN, r.blob_1, NULL, RHO_1) == 0) {
        expect_chall1(params, inst[0][0], il, r.blob_1, r.blob_len, chall_1);
        r.proved =
            voleith_prove_respond(&r.two, ctx, c, wit[0], inst[0][0], chall_1,
                                  voleith_chall1_bytes(params)) == 0;
    } else {
        r.proved = 0;
    }
    voleith_prover_commit_free(ctx);
    ctx = NULL;
    if (r.proved)
        r.proved =
            voleith_prove_commit(&ctx, params, c, wit[0], inst[0][0], SEED_A,
                                 SEED_A_LEN, r.blob_2, NULL, RHO_2) == 0;
    voleith_prover_commit_free(ctx);
    ctx = NULL;
    if (r.proved)
        r.proved =
            voleith_prove_commit(&ctx, params, c, wit[0], inst[0][0], SEED_A,
                                 SEED_A_LEN, r.blob_3, NULL, RHO_1) == 0;
    voleith_prover_commit_free(ctx);
    ctx = NULL;
    r.null_rho = voleith_prove_commit(&ctx, params, c, wit[0], inst[0][0],
                                      SEED_A, SEED_A_LEN, r.blob_v, NULL, NULL);
    voleith_prover_commit_free(ctx);
    if (r.proved)
        r.two_ok = voleith_verify(&r.two, params, c, inst[0][0], il, SEED_A,
                                  SEED_A_LEN, NULL);

    /* Verifier side of the one-shot proof, under the recomputed chall_1 and
     * under a chall_1 with one bit flipped. */
    r.resp_good = -1;
    r.resp_bad = 0;
    for (int flip = 0; r.proved && flip < 2; flip++) {
        voleith_verifier_reconstruct_t *vctx = NULL;
        int rc = -1;

        if (voleith_verify_reconstruct(&vctx, &r.base, params, c, r.blob_v,
                                       NULL, inst[0][0], il, SEED_A,
                                       SEED_A_LEN) == 0) {
            expect_chall1(params, inst[0][0], il, r.blob_v, r.blob_len,
                          chall_1);
            chall_1[0] ^= (uint8_t)flip;
            rc = voleith_verify_respond(vctx, c, inst[0][0], chall_1,
                                        voleith_chall1_bytes(params));
        }
        voleith_verifier_reconstruct_free(vctx);
        if (flip)
            r.resp_bad = rc;
        else
            r.resp_good = rc;
    }

    /* Two-phase verification with a worker pool: the reconstruct takes the
     * threading options and the context carries the pool into the respond.
     * The blob and the verdict must equal the single-threaded ones. */
    if (r.proved) {
        voleith_threading_opts_t two = {2, NULL};
        voleith_verifier_reconstruct_t *vctx = NULL;
        uint8_t *blob_mt = malloc(r.blob_len);
        int rrc = -1, good = -1, bad = 0;

        if (blob_mt != NULL)
            rrc = voleith_verify_reconstruct(&vctx, &r.base, params, c, blob_mt,
                                             &two, inst[0][0], il, SEED_A,
                                             SEED_A_LEN);
        check(label, "two-phase: reconstruct with two workers succeeds",
              rrc == 0);
        if (rrc == 0) {
            check(label, "two-phase: two workers give the same blob",
                  memcmp(blob_mt, r.blob_v, r.blob_len) == 0);
            expect_chall1(params, inst[0][0], il, blob_mt, r.blob_len, chall_1);
            good = voleith_verify_respond(vctx, c, inst[0][0], chall_1,
                                          voleith_chall1_bytes(params));
        }
        voleith_verifier_reconstruct_free(vctx);
        vctx = NULL;
        if (rrc == 0 && voleith_verify_reconstruct(
                            &vctx, &r.base, params, c, blob_mt, &two,
                            inst[0][0], il, SEED_A, SEED_A_LEN) == 0) {
            chall_1[0] ^= 1u;
            bad = voleith_verify_respond(vctx, c, inst[0][0], chall_1,
                                         voleith_chall1_bytes(params));
        }
        voleith_verifier_reconstruct_free(vctx);
        check(label, "two-phase: two workers accept the recomputed chall_1",
              good == 0);
        check(label, "two-phase: two workers reject a different chall_1",
              bad != 0);
        free(blob_mt);
    }

    /* S7 (SEC-5): a one-shot proof made WITH a seed absorbs it as rho in the
     * H_3 input list.  Its iv_pre must match the recomputation with rho =
     * seed and differ from the NULL-seed (rho = 0) proof above. */
    if (r.proved) {
        voleith_proof_t seeded;
        memset(&seeded, 0, sizeof(seeded));
        int sret = voleith_prove(&seeded, params, c, wit[0], wl, inst[0][0], il,
                                 SEED_A, SEED_A_LEN, NULL, RHO_1);
        check(label, "S7: one-shot prove with a seed succeeds", sret == 0);
        if (sret == 0) {
            uint8_t iv_seeded[IV_LEN];
            expect_iv_rho(seeded.data, r.wit_enc, r.wit_enc_len, r.wit_bits,
                          r.inst_a, r.inst_len, SEED_A, SEED_A_LEN, RHO_1,
                          params->lambda / 8, iv_seeded);
            check(label, "S7: seeded one-shot iv_pre absorbs the seed as rho",
                  memcmp(iv_seeded, proof_iv(&seeded), IV_LEN) == 0);
            check(label, "S7: seeded one-shot iv_pre differs from rho = 0",
                  memcmp(proof_iv(&seeded), proof_iv(&r.base), IV_LEN) != 0);
            voleith_proof_free(&seeded);
        }
    }

    /* S8 (SEC-6): H_3 squeezes a derived prefix after root_seed || iv_pre (the
     * first lambda committed bits of a v3 proof).  The cross-check above proved
     * shake128_parts over this input list reproduces the prover's squeeze, so
     * the prefix is the next lambda bits of the same stream.  It is a disjoint
     * tail (differs from root_seed and iv_pre) and is not a function of the
     * witness alone: it changes with rho and with fs_seed for a fixed witness. */
    if (r.proved) {
        uint8_t rs[16], iv0[IV_LEN], p0[16], p_rho[16], p_fs[16];

        expect_h3(r.base.data, r.wit_enc, r.wit_enc_len, r.wit_bits, r.inst_a,
                  r.inst_len, SEED_A, SEED_A_LEN, RHO_1, 16, rs, p0);
        expect_iv_rho(r.base.data, r.wit_enc, r.wit_enc_len, r.wit_bits,
                      r.inst_a, r.inst_len, SEED_A, SEED_A_LEN, RHO_1, 16, iv0);
        check(label, "S8: prefix differs from the root seed",
              memcmp(p0, rs, 16) != 0);
        check(label, "S8: prefix differs from iv_pre",
              memcmp(p0, iv0, 16) != 0);

        /* Fixed witness/instance/header; vary only rho, then only fs_seed.  rs
         * is reused for the (unused) root_seed output of these recomputations. */
        expect_h3(r.base.data, r.wit_enc, r.wit_enc_len, r.wit_bits, r.inst_a,
                  r.inst_len, SEED_A, SEED_A_LEN, RHO_2, 16, rs, p_rho);
        check(label, "S8: a different rho gives a different prefix",
              memcmp(p0, p_rho, 16) != 0);

        expect_h3(r.base.data, r.wit_enc, r.wit_enc_len, r.wit_bits, r.inst_a,
                  r.inst_len, SEED_B, SEED_B_LEN, RHO_1, 16, rs, p_fs);
        check(label, "S8: a different fs_seed gives a different prefix",
              memcmp(p0, p_fs, 16) != 0);
    }

    /* S9 (SEC-7) end-to-end: the statement (instance, fs_seed) is bound, so the
     * one-shot proof verifies only under the instance and fs_seed it was made
     * for.  On v3 the binding reaches the seed tree via iv = H_4(iv_pre || mu);
     * on v2 it is the chall_1 digest.  Either way a wrong statement is
     * rejected, which confirms the verifier threads both through to the iv. */
    if (r.proved) {
        check(label, "S9: base proof verifies under its instance and fs_seed",
              voleith_verify(&r.base, params, c, inst[0][0], il, SEED_A,
                             SEED_A_LEN, NULL) == 0);
        check(label, "S9: a different instance is rejected",
              voleith_verify(&r.base, params, c, inst[0][1], il, SEED_A,
                             SEED_A_LEN, NULL) != 0);
        check(label, "S9: a different fs_seed is rejected",
              voleith_verify(&r.base, params, c, inst[0][0], il, SEED_B,
                             SEED_B_LEN, NULL) != 0);
    }

    judge(label, &r);
    result_free(&r);
    voleith_circuit_free(c);
}

/* -------------------------------------------------------------- GF(2^8) */

#define GF8_PAIRS 16u

/* GF(2^8) multiply, AES polynomial x^8 + x^4 + x^3 + x + 1. */
static uint8_t
gf8_mul(uint8_t a, uint8_t b)
{
    uint8_t r = 0;

    for (int i = 0; i < 8; i++) {
        r ^= (uint8_t)(a & (uint8_t)(0u - (b & 1u)));
        a = (uint8_t)((a << 1) ^ (0x1bu & (0u - (unsigned)(a >> 7))));
        b >>= 1;
    }
    return r;
}

/* Statement: (a_2i * a_2i+1) + x_i = y_i for public x, y. */
static void
run_gf8(const char *label, const voleith_params_t *params)
{
    voleith_gf8_circuit_t *c = voleith_gf8_circuit_new();
    voleith_gf8_prover_commit_t *ctx = NULL;
    uint8_t wit[2][2 * GF8_PAIRS], inst[2][2][2 * GF8_PAIRS];
    uint8_t chall_1[VOLEITH_CHALL1_BYTES_MAX];
    result_t r;
    size_t wl, il;

    memset(&r, 0, sizeof(r));
    for (unsigned i = 0; i < GF8_PAIRS; i++) {
        voleith_gf8_wire_id a = voleith_gf8_add_witness(c);
        voleith_gf8_wire_id b = voleith_gf8_add_witness(c);
        voleith_gf8_wire_id g = voleith_gf8_add_mul(c, a, b);
        voleith_gf8_wire_id x = voleith_gf8_add_instance(c);
        voleith_gf8_wire_id y = voleith_gf8_add_instance(c);

        voleith_gf8_assert_equal(c, voleith_gf8_add_xor(c, g, x), y);
    }
    for (unsigned i = 0; i < 2 * GF8_PAIRS; i++) {
        wit[0][i] = (uint8_t)(0x57u + 0x3bu * i);
        wit[1][i] = (uint8_t)(0xc4u + 0x6du * i);
    }
    for (unsigned w = 0; w < 2; w++)
        for (unsigned v = 0; v < 2; v++)
            for (unsigned i = 0; i < GF8_PAIRS; i++) {
                uint8_t x = v ? (uint8_t)(0xa5u + i) : 0;

                inst[w][v][2 * i] = x;
                inst[w][v][2 * i + 1] =
                    (uint8_t)(gf8_mul(wit[w][2 * i], wit[w][2 * i + 1]) ^ x);
            }
    wl = voleith_gf8_circuit_witness_byte_len(c);
    il = voleith_gf8_circuit_instance_byte_len(c);

    r.wit_bits = 8u * wl;
    r.wit_enc_len = wl;
    memcpy(r.wit_enc, wit[0], wl);
    r.inst_len = il;
    memcpy(r.inst_a, inst[0][0], il);
    memcpy(r.inst_b_enc, inst[0][1], il);
    r.blob_len = voleith_gf8_commit_blob_size(params, c);
    r.blob_1 = malloc(r.blob_len);
    r.blob_2 = malloc(r.blob_len);
    r.blob_3 = malloc(r.blob_len);
    r.blob_v = malloc(r.blob_len);

    r.proved = r.blob_1 != NULL && r.blob_2 != NULL && r.blob_3 != NULL &&
               r.blob_v != NULL &&
               voleith_gf8_prove(&r.base, params, c, wit[0], wl, inst[0][0], il,
                                 SEED_A, SEED_A_LEN, NULL, NULL) == 0 &&
               voleith_gf8_prove(&r.seed_b, params, c, wit[0], wl, inst[0][0],
                                 il, SEED_B, SEED_B_LEN, NULL, NULL) == 0 &&
               voleith_gf8_prove(&r.inst_b, params, c, wit[0], wl, inst[0][1],
                                 il, SEED_A, SEED_A_LEN, NULL, NULL) == 0;

    /* Two-phase: commits of identical inputs under rho 1, rho 2, rho 1 and
     * no rho; answer the first. */
    if (r.proved &&
        voleith_gf8_prove_commit(&ctx, params, c, wit[0], inst[0][0], SEED_A,
                                 SEED_A_LEN, r.blob_1, NULL, RHO_1) == 0) {
        expect_chall1(params, inst[0][0], il, r.blob_1, r.blob_len, chall_1);
        r.proved = voleith_gf8_prove_respond(&r.two, ctx, c, wit[0], inst[0][0],
                                             chall_1,
                                             voleith_chall1_bytes(params)) == 0;
    } else {
        r.proved = 0;
    }
    voleith_gf8_prover_commit_free(ctx);
    ctx = NULL;
    if (r.proved)
        r.proved = voleith_gf8_prove_commit(&ctx, params, c, wit[0], inst[0][0],
                                            SEED_A, SEED_A_LEN, r.blob_2, NULL,
                                            RHO_2) == 0;
    voleith_gf8_prover_commit_free(ctx);
    ctx = NULL;
    if (r.proved)
        r.proved = voleith_gf8_prove_commit(&ctx, params, c, wit[0], inst[0][0],
                                            SEED_A, SEED_A_LEN, r.blob_3, NULL,
                                            RHO_1) == 0;
    voleith_gf8_prover_commit_free(ctx);
    ctx = NULL;
    r.null_rho =
        voleith_gf8_prove_commit(&ctx, params, c, wit[0], inst[0][0], SEED_A,
                                 SEED_A_LEN, r.blob_v, NULL, NULL);
    voleith_gf8_prover_commit_free(ctx);
    if (r.proved)
        r.two_ok = voleith_gf8_verify(&r.two, params, c, inst[0][0], il, SEED_A,
                                      SEED_A_LEN, NULL);

    /* Verifier side of the one-shot proof, under the recomputed chall_1 and
     * under a chall_1 with one bit flipped. */
    r.resp_good = -1;
    r.resp_bad = 0;
    for (int flip = 0; r.proved && flip < 2; flip++) {
        voleith_gf8_verifier_reconstruct_t *vctx = NULL;
        int rc = -1;

        if (voleith_gf8_verify_reconstruct(&vctx, &r.base, params, c, r.blob_v,
                                           NULL, inst[0][0], il, SEED_A,
                                           SEED_A_LEN) == 0) {
            expect_chall1(params, inst[0][0], il, r.blob_v, r.blob_len,
                          chall_1);
            chall_1[0] ^= (uint8_t)flip;
            rc = voleith_gf8_verify_respond(vctx, c, inst[0][0], chall_1,
                                            voleith_chall1_bytes(params), NULL);
        }
        voleith_gf8_verifier_reconstruct_free(vctx);
        if (flip)
            r.resp_bad = rc;
        else
            r.resp_good = rc;
    }

    judge(label, &r);
    result_free(&r);
    voleith_gf8_circuit_free(c);
}

/* ------------------------------------------------------------- GF(2^16) */

#define GF16_PAIRS 8u

/* Statement: (a_2i * a_2i+1) + x_i = y_i for public x, y. */
static void
run_gf16(const char *label, const voleith_params_t *params)
{
    voleith_gf16_circuit_t *c = voleith_gf16_circuit_new();
    voleith_gf16_prover_commit_t *ctx = NULL;
    voleith_gf16_t wit[2][2 * GF16_PAIRS], inst[2][2][2 * GF16_PAIRS];
    uint8_t inst_le[2 * 2 * GF16_PAIRS];
    uint8_t chall_1[VOLEITH_CHALL1_BYTES_MAX];
    result_t r;
    size_t wl, il;

    memset(&r, 0, sizeof(r));
    for (unsigned i = 0; i < GF16_PAIRS; i++) {
        voleith_gf16_wire_id a = voleith_gf16_add_witness(c);
        voleith_gf16_wire_id b = voleith_gf16_add_witness(c);
        voleith_gf16_wire_id g = voleith_gf16_add_mul(c, a, b);
        voleith_gf16_wire_id x = voleith_gf16_add_instance(c);
        voleith_gf16_wire_id y = voleith_gf16_add_instance(c);

        voleith_gf16_assert_equal(c, voleith_gf16_add_xor(c, g, x), y);
    }
    for (unsigned i = 0; i < 2 * GF16_PAIRS; i++) {
        wit[0][i] = (voleith_gf16_t)(0x1d2bu * (i + 3u) + 0x0101u);
        wit[1][i] = (voleith_gf16_t)(0x4f6du * (i + 5u) + 0x2301u);
    }
    for (unsigned w = 0; w < 2; w++)
        for (unsigned v = 0; v < 2; v++)
            for (unsigned i = 0; i < GF16_PAIRS; i++) {
                voleith_gf16_t x = v ? (voleith_gf16_t)(0xa5c3u + i) : 0;

                inst[w][v][2 * i] = x;
                inst[w][v][2 * i + 1] =
                    (voleith_gf16_t)(voleith_gf16_mul(wit[w][2 * i],
                                                      wit[w][2 * i + 1]) ^
                                     x);
            }
    wl = voleith_gf16_circuit_witness_len(c);
    il = voleith_gf16_circuit_instance_len(c);

    /* Both hashes take field elements as 2 little-endian bytes each. */
    r.wit_bits = 16u * wl;
    r.wit_enc_len = 2u * wl;
    r.inst_len = 2u * il;
    for (size_t i = 0; i < wl; i++)
        voleith_gf16_to_bytes(r.wit_enc + 2 * i, wit[0][i]);
    for (size_t i = 0; i < il; i++) {
        voleith_gf16_to_bytes(r.inst_a + 2 * i, inst[0][0][i]);
        voleith_gf16_to_bytes(r.inst_b_enc + 2 * i, inst[0][1][i]);
        voleith_gf16_to_bytes(inst_le + 2 * i, inst[0][0][i]);
    }
    r.blob_len = voleith_gf16_commit_blob_size(params, c);
    r.blob_1 = malloc(r.blob_len);
    r.blob_2 = malloc(r.blob_len);
    r.blob_3 = malloc(r.blob_len);
    r.blob_v = malloc(r.blob_len);

    r.proved = r.blob_1 != NULL && r.blob_2 != NULL && r.blob_3 != NULL &&
               r.blob_v != NULL &&
               voleith_gf16_prove(&r.base, params, c, wit[0], wl, inst[0][0],
                                  il, SEED_A, SEED_A_LEN, NULL, NULL) == 0 &&
               voleith_gf16_prove(&r.seed_b, params, c, wit[0], wl, inst[0][0],
                                  il, SEED_B, SEED_B_LEN, NULL, NULL) == 0 &&
               voleith_gf16_prove(&r.inst_b, params, c, wit[0], wl, inst[0][1],
                                  il, SEED_A, SEED_A_LEN, NULL, NULL) == 0;

    /* Two-phase: commits of identical inputs under rho 1, rho 2, rho 1 and
     * no rho; answer the first. */
    if (r.proved &&
        voleith_gf16_prove_commit(&ctx, params, c, wit[0], inst[0][0], SEED_A,
                                  SEED_A_LEN, r.blob_1, NULL, RHO_1) == 0) {
        expect_chall1(params, inst_le, r.inst_len, r.blob_1, r.blob_len,
                      chall_1);
        r.proved = voleith_gf16_prove_respond(
                       &r.two, ctx, c, wit[0], inst[0][0], chall_1,
                       voleith_chall1_bytes(params)) == 0;
    } else {
        r.proved = 0;
    }
    voleith_gf16_prover_commit_free(ctx);
    ctx = NULL;
    if (r.proved)
        r.proved = voleith_gf16_prove_commit(&ctx, params, c, wit[0],
                                             inst[0][0], SEED_A, SEED_A_LEN,
                                             r.blob_2, NULL, RHO_2) == 0;
    voleith_gf16_prover_commit_free(ctx);
    ctx = NULL;
    if (r.proved)
        r.proved = voleith_gf16_prove_commit(&ctx, params, c, wit[0],
                                             inst[0][0], SEED_A, SEED_A_LEN,
                                             r.blob_3, NULL, RHO_1) == 0;
    voleith_gf16_prover_commit_free(ctx);
    ctx = NULL;
    r.null_rho =
        voleith_gf16_prove_commit(&ctx, params, c, wit[0], inst[0][0], SEED_A,
                                  SEED_A_LEN, r.blob_v, NULL, NULL);
    voleith_gf16_prover_commit_free(ctx);
    if (r.proved)
        r.two_ok = voleith_gf16_verify(&r.two, params, c, inst[0][0], il,
                                       SEED_A, SEED_A_LEN, NULL);

    /* Verifier side of the one-shot proof, under the recomputed chall_1 and
     * under a chall_1 with one bit flipped. */
    r.resp_good = -1;
    r.resp_bad = 0;
    for (int flip = 0; r.proved && flip < 2; flip++) {
        voleith_gf16_verifier_reconstruct_t *vctx = NULL;
        int rc = -1;

        if (voleith_gf16_verify_reconstruct(&vctx, &r.base, params, c, r.blob_v,
                                            NULL, inst[0][0], il, SEED_A,
                                            SEED_A_LEN) == 0) {
            expect_chall1(params, inst_le, r.inst_len, r.blob_v, r.blob_len,
                          chall_1);
            chall_1[0] ^= (uint8_t)flip;
            rc = voleith_gf16_verify_respond(vctx, c, inst[0][0], chall_1,
                                             voleith_chall1_bytes(params));
        }
        voleith_gf16_verifier_reconstruct_free(vctx);
        if (flip)
            r.resp_bad = rc;
        else
            r.resp_good = rc;
    }

    judge(label, &r);
    result_free(&r);
    voleith_gf16_circuit_free(c);
}

/* ---------------------------------------------------------- S9 / SEC-7 */

/*
 * mu = H_2^0( le64(instance_len) || instance || le64(fs_seed_len) || fs_seed ),
 * and the v3 iv = H_4(iv_pre || mu).  Enforce both input lists with raw SHAKE
 * against the exported helpers; every prover and verifier routes its v3 iv
 * through voleith_fs_mu and voleith_fs_iv, so this covers all v3 sets and the
 * three field engines.  lambda = 128 here: mu is 32 bytes, iv_pre 16 bytes.
 */
static void
run_mu_iv(void)
{
    const char *label = "S9 (SEC-7): mu / iv input lists";
    uint8_t inst[20], iv_pre[IV_LEN], mu[32], mu_want[32], mu2[32];
    uint8_t iv[IV_LEN], iv_want[IV_LEN], iv_v2[IV_LEN], il[8], fl[8];
    const uint8_t *mparts[4], *iparts[2];
    size_t mlens[4], ilens[2];

    for (unsigned i = 0; i < sizeof(inst); i++)
        inst[i] = (uint8_t)(0x11u * i + 3u);
    for (unsigned i = 0; i < sizeof(iv_pre); i++)
        iv_pre[i] = (uint8_t)(0x05u * i + 1u);

    /* mu via raw SHAKE (H_2^0 = 0x08). */
    le64(il, (uint64_t)sizeof(inst));
    le64(fl, (uint64_t)SEED_A_LEN);
    mparts[0] = il;
    mlens[0] = 8;
    mparts[1] = inst;
    mlens[1] = sizeof(inst);
    mparts[2] = fl;
    mlens[2] = 8;
    mparts[3] = SEED_A;
    mlens[3] = SEED_A_LEN;
    shake128_parts(mparts, mlens, 4, 0x08, mu_want, sizeof(mu_want));
    voleith_fs_mu(128, inst, sizeof(inst), SEED_A, SEED_A_LEN, mu);
    check(label, "mu = H_2^0(le64(il) || inst || le64(fl) || fs_seed)",
          memcmp(mu, mu_want, sizeof(mu)) == 0);

    /* iv via raw SHAKE (H_4 = 0x04) over iv_pre || mu. */
    iparts[0] = iv_pre;
    ilens[0] = sizeof(iv_pre);
    iparts[1] = mu_want;
    ilens[1] = sizeof(mu_want);
    shake128_parts(iparts, ilens, 2, 0x04, iv_want, sizeof(iv_want));
    voleith_fs_iv(128, iv_pre, sizeof(iv_pre), mu, sizeof(mu), iv);
    check(label, "iv = H_4(iv_pre || mu)",
          memcmp(iv, iv_want, sizeof(iv)) == 0);

    /* The v3 iv (with mu) differs from the v2 iv = H_4(iv_pre). */
    voleith_fs_iv(128, iv_pre, sizeof(iv_pre), NULL, 0, iv_v2);
    check(label, "v3 iv differs from the v2 iv = H_4(iv_pre)",
          memcmp(iv, iv_v2, sizeof(iv)) != 0);

    /* mu binds both fields: changing the instance, then the fs_seed, changes
     * it. */
    inst[0] ^= 0xffu;
    voleith_fs_mu(128, inst, sizeof(inst), SEED_A, SEED_A_LEN, mu2);
    check(label, "a different instance gives a different mu",
          memcmp(mu, mu2, sizeof(mu)) != 0);
    inst[0] ^= 0xffu;
    voleith_fs_mu(128, inst, sizeof(inst), SEED_B, SEED_B_LEN, mu2);
    check(label, "a different fs_seed gives a different mu",
          memcmp(mu, mu2, sizeof(mu)) != 0);
}

int
main(void)
{
    printf("=== H_3 and H_2^1 inputs, recomputed independently ===\n");
    run_bit("GF(2), em_128f (v2)", &voleith_params_em_128f);
    run_bit("GF(2), em_128f_v3", &voleith_params_em_128f_v3);
    run_gf8("GF(2^8), em_128f (v2)", &voleith_params_em_128f);
    run_gf8("GF(2^8), em_128f_v3", &voleith_params_em_128f_v3);
    run_gf16("GF(2^16), em_128f (v2)", &voleith_params_em_128f);
    run_gf16("GF(2^16), em_128f_v3", &voleith_params_em_128f_v3);
    run_mu_iv();

    printf("%d/%d checks passed\n", pass_count, test_count);
    return pass_count == test_count ? 0 : 1;
}
