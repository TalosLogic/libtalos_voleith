/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * test_root_seed_secrecy.c - the prover's VOLE root seed must depend on the
 * witness.
 *
 * Regression for the 1.0.0 - 1.13.0 defect in which
 *
 *     root_seed || iv = H_3(header || fs_seed)
 *
 * was derived from public data only.  Anyone holding a proof and its public
 * inputs could recompute the root seed, rebuild the VOLE mask u, and unmask
 * the witness from the proof's d = witness XOR u field.  Through the public
 * API alone the same break shows as: prove a second, known witness under the
 * same fs_seed, XOR the two proofs, and the first witness falls out.
 *
 * For every proof stack (GF(2), GF(2^8), GF(2^16); v2 and v3 VOLE) this test
 * makes two proofs of the same circuit under the same fs_seed with different
 * witnesses and requires:
 *
 *   A. no offset at which  proof1 XOR proof2 XOR witness2 == witness1;
 *   B. no long run of nonzero bytes shared at the same offset past the public
 *      header (a witness-independent root seed makes the whole VOLE
 *      correction section c identical);
 *   C. both proofs verify, and proving is still deterministic.
 *
 * It also unit-tests the H_3 helper framing in fiat_shamir.h.
 */

#include "aes_circuit.h"
#include "aes_d7_gf8_circuit.h"
#include "aes_norm_gf8_circuit.h"
#include "circuit.h"
#include "fiat_shamir.h"
#include "field16.h"
#include "gf16_circuit.h"
#include "gf16_proof.h"
#include "gf8_circuit.h"
#include "gf8_proof.h"
#include "proof.h"
#include "proof_header.h"

#include <stdio.h>
#include <stdlib.h>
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

static const uint8_t PT[16] = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
                               0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff};
static const uint8_t K1[16] = {0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
                               0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c};
static const uint8_t K2[16] = {0x8e, 0x73, 0xb0, 0xf7, 0xda, 0x0e, 0x64, 0x52,
                               0xc8, 0x10, 0xf3, 0x2b, 0x80, 0x90, 0x79, 0xe5};
static const uint8_t FS_SEED[] = "test_root_seed_secrecy: public fs_seed";
#define FS_SEED_LEN (sizeof(FS_SEED) - 1)

/* Room for the largest AES-128 GF(2^8) witness used here: norm is 176 bytes
 * (16 key + 160), d7 is 136. */
#define AES_WIT_MAX 216u

/* Shortest witness prefix the XOR search matches on, and the shared-run
 * threshold.  16 bytes: a chance hit has probability ~2^-128 per offset. */
#define WINDOW 16u

/* A: is there an offset where p1 ^ p2 ^ w2 reproduces w1 over WINDOW bytes? */
static int
xor_recovers(const voleith_proof_t *p1, const voleith_proof_t *p2,
             const uint8_t *w1, const uint8_t *w2)
{
    if (p1->len != p2->len)
        return 0;
    for (size_t off = 0; off + WINDOW <= p1->len; off++) {
        size_t i;

        for (i = 0; i < WINDOW; i++) {
            if ((uint8_t)(p1->data[off + i] ^ p2->data[off + i] ^ w2[i]) !=
                w1[i])
                break;
        }
        if (i == WINDOW)
            return 1;
    }
    return 0;
}

/*
 * B: longest run of equal, nonzero bytes at the same offset, past the public
 * header.  Zero bytes end a run: a proof carries witness-independent zero
 * padding (the BAVC opening is padded to its T_open bound), which is not a
 * leak, while a shared VOLE correction section is pseudorandom and so holds
 * long nonzero runs.
 */
static size_t
longest_shared_run(const voleith_proof_t *p1, const voleith_proof_t *p2)
{
    size_t best = 0, run = 0;
    size_t n = p1->len < p2->len ? p1->len : p2->len;

    for (size_t i = VOLEITH_PROOF_HEADER_BYTES; i < n; i++) {
        if (p1->data[i] == p2->data[i] && p1->data[i] != 0) {
            if (++run > best)
                best = run;
        } else {
            run = 0;
        }
    }
    return best;
}

static void
judge(const char *label, const voleith_proof_t *p1, const voleith_proof_t *p2,
      const voleith_proof_t *p1_again, const uint8_t *w1, const uint8_t *w2,
      int verify1, int verify2)
{
    char name[160];
    size_t run = longest_shared_run(p1, p2);

    snprintf(name, sizeof(name), "%s: both proofs verify", label);
    check(name, verify1 == 0 && verify2 == 0);

    snprintf(name, sizeof(name), "%s: XOR of two proofs does not yield witness",
             label);
    check(name, !xor_recovers(p1, p2, w1, w2));

    snprintf(name, sizeof(name),
             "%s: no shared nonzero run past header (longest = %zu bytes)",
             label, run);
    check(name, run < WINDOW);

    snprintf(name, sizeof(name), "%s: proving is deterministic", label);
    check(name, p1->len == p1_again->len &&
                    memcmp(p1->data, p1_again->data, p1->len) == 0);
}

/* ---------------------------------------------------------------- GF(2) */

static void
test_bit(const char *label, const voleith_params_t *params)
{
    voleith_circuit_t *c = voleith_circuit_new();
    voleith_wire_id key[128], pt[128], ct[128];
    uint8_t wtmp[AES_WIT_MAX], ct1[16], ct2[16];
    uint8_t inst1[32], inst2[32];
    voleith_proof_t p1 = {0}, p2 = {0}, p1b = {0};

    for (int i = 0; i < 128; i++)
        key[i] = voleith_circuit_add_witness(c);
    for (int i = 0; i < 128; i++)
        pt[i] = voleith_circuit_add_instance(c);
    voleith_aes128_circuit(c, key, pt, ct);
    for (int i = 0; i < 128; i++) {
        voleith_wire_id inst = voleith_circuit_add_instance(c);
        voleith_circuit_assert_equal(c, ct[i], inst);
    }

    /* Software AES via the GF(2^8) witness builder's reference output. */
    voleith_aes128_norm_gf8_build_witness(K1, PT, wtmp, ct1);
    voleith_aes128_norm_gf8_build_witness(K2, PT, wtmp, ct2);
    memcpy(inst1, PT, 16);
    memcpy(inst1 + 16, ct1, 16);
    memcpy(inst2, PT, 16);
    memcpy(inst2 + 16, ct2, 16);

    size_t wl = voleith_circuit_witness_byte_len(c);
    size_t il = voleith_circuit_instance_byte_len(c);
    int ok = voleith_prove(&p1, params, c, K1, wl, inst1, il, FS_SEED,
                           FS_SEED_LEN, NULL, NULL) == 0 &&
             voleith_prove(&p2, params, c, K2, wl, inst2, il, FS_SEED,
                           FS_SEED_LEN, NULL, NULL) == 0 &&
             voleith_prove(&p1b, params, c, K1, wl, inst1, il, FS_SEED,
                           FS_SEED_LEN, NULL, NULL) == 0;
    check(label, ok);
    if (ok) {
        judge(label, &p1, &p2, &p1b, K1, K2,
              voleith_verify(&p1, params, c, inst1, il, FS_SEED, FS_SEED_LEN,
                             NULL),
              voleith_verify(&p2, params, c, inst2, il, FS_SEED, FS_SEED_LEN,
                             NULL));
    }
    voleith_proof_free(&p1);
    voleith_proof_free(&p2);
    voleith_proof_free(&p1b);
    voleith_circuit_free(c);
}

/* -------------------------------------------------------------- GF(2^8) */

static void
test_gf8(const char *label, const voleith_params_t *params, int d7)
{
    voleith_gf8_circuit_t *c = voleith_gf8_circuit_new();
    voleith_gf8_wire_id key[16], pt[16], ct[16];
    uint8_t w1[AES_WIT_MAX], w2[AES_WIT_MAX];
    uint8_t ct1[16], ct2[16], inst1[32], inst2[32];
    voleith_proof_t p1 = {0}, p2 = {0}, p1b = {0};

    for (int i = 0; i < 16; i++)
        key[i] = voleith_gf8_add_witness(c);
    for (int i = 0; i < 16; i++)
        pt[i] = voleith_gf8_add_instance(c);
    if (d7) {
        voleith_aes128_d7_gf8_circuit(c, key, pt, ct);
        voleith_aes128_d7_gf8_build_witness(K1, PT, w1, ct1);
        voleith_aes128_d7_gf8_build_witness(K2, PT, w2, ct2);
    } else {
        voleith_aes128_norm_gf8_circuit(c, key, pt, ct);
        voleith_aes128_norm_gf8_build_witness(K1, PT, w1, ct1);
        voleith_aes128_norm_gf8_build_witness(K2, PT, w2, ct2);
    }
    for (int i = 0; i < 16; i++) {
        voleith_gf8_wire_id inst = voleith_gf8_add_instance(c);
        voleith_gf8_assert_equal(c, ct[i], inst);
    }
    memcpy(inst1, PT, 16);
    memcpy(inst1 + 16, ct1, 16);
    memcpy(inst2, PT, 16);
    memcpy(inst2 + 16, ct2, 16);

    size_t wl = voleith_gf8_circuit_witness_byte_len(c);
    size_t il = voleith_gf8_circuit_instance_byte_len(c);
    int ok = voleith_gf8_prove(&p1, params, c, w1, wl, inst1, il, FS_SEED,
                               FS_SEED_LEN, NULL, NULL) == 0 &&
             voleith_gf8_prove(&p2, params, c, w2, wl, inst2, il, FS_SEED,
                               FS_SEED_LEN, NULL, NULL) == 0 &&
             voleith_gf8_prove(&p1b, params, c, w1, wl, inst1, il, FS_SEED,
                               FS_SEED_LEN, NULL, NULL) == 0;
    check(label, ok);
    if (ok) {
        judge(label, &p1, &p2, &p1b, w1, w2,
              voleith_gf8_verify(&p1, params, c, inst1, il, FS_SEED,
                                 FS_SEED_LEN, NULL),
              voleith_gf8_verify(&p2, params, c, inst2, il, FS_SEED,
                                 FS_SEED_LEN, NULL));
    }
    voleith_proof_free(&p1);
    voleith_proof_free(&p2);
    voleith_proof_free(&p1b);
    voleith_gf8_circuit_free(c);
}

/* ------------------------------------------------------------- GF(2^16) */

#define GF16_PAIRS 8u

static void
test_gf16(const char *label, const voleith_params_t *params)
{
    voleith_gf16_circuit_t *c = voleith_gf16_circuit_new();
    voleith_gf16_t w1[2 * GF16_PAIRS], w2[2 * GF16_PAIRS];
    voleith_gf16_t inst1[GF16_PAIRS], inst2[GF16_PAIRS];
    uint8_t w1b[4 * GF16_PAIRS], w2b[4 * GF16_PAIRS];
    voleith_gf16_wire_id a[2 * GF16_PAIRS];
    voleith_proof_t p1 = {0}, p2 = {0}, p1b = {0};

    /* Statement: knowledge of pairs (a, b) with a * b == public product. */
    for (unsigned i = 0; i < 2 * GF16_PAIRS; i++)
        a[i] = voleith_gf16_add_witness(c);
    for (unsigned i = 0; i < GF16_PAIRS; i++) {
        voleith_gf16_wire_id prod =
            voleith_gf16_add_mul(c, a[2 * i], a[2 * i + 1]);
        voleith_gf16_wire_id inst = voleith_gf16_add_instance(c);
        voleith_gf16_assert_equal(c, prod, inst);
    }
    for (unsigned i = 0; i < 2 * GF16_PAIRS; i++) {
        w1[i] = (voleith_gf16_t)(0x1d2bu * (i + 3u) + 0x0101u);
        w2[i] = (voleith_gf16_t)(0x6a47u * (i + 5u) + 0x0303u);
        w1b[2 * i] = (uint8_t)(w1[i] & 0xff);
        w1b[2 * i + 1] = (uint8_t)(w1[i] >> 8);
        w2b[2 * i] = (uint8_t)(w2[i] & 0xff);
        w2b[2 * i + 1] = (uint8_t)(w2[i] >> 8);
    }
    for (unsigned i = 0; i < GF16_PAIRS; i++) {
        inst1[i] = voleith_gf16_mul(w1[2 * i], w1[2 * i + 1]);
        inst2[i] = voleith_gf16_mul(w2[2 * i], w2[2 * i + 1]);
    }

    size_t wl = voleith_gf16_circuit_witness_len(c);
    size_t il = voleith_gf16_circuit_instance_len(c);
    int ok = voleith_gf16_prove(&p1, params, c, w1, wl, inst1, il, FS_SEED,
                                FS_SEED_LEN, NULL, NULL) == 0 &&
             voleith_gf16_prove(&p2, params, c, w2, wl, inst2, il, FS_SEED,
                                FS_SEED_LEN, NULL, NULL) == 0 &&
             voleith_gf16_prove(&p1b, params, c, w1, wl, inst1, il, FS_SEED,
                                FS_SEED_LEN, NULL, NULL) == 0;
    check(label, ok);
    if (ok) {
        judge(label, &p1, &p2, &p1b, w1b, w2b,
              voleith_gf16_verify(&p1, params, c, inst1, il, FS_SEED,
                                  FS_SEED_LEN, NULL),
              voleith_gf16_verify(&p2, params, c, inst2, il, FS_SEED,
                                  FS_SEED_LEN, NULL));
    }
    voleith_proof_free(&p1);
    voleith_proof_free(&p2);
    voleith_proof_free(&p1b);
    voleith_gf16_circuit_free(c);
}

/* ------------------------------------------------------- H_3 helper unit */

static void
derive_rho(const uint8_t *hdr, size_t hdr_len, const uint8_t *wit, size_t bits,
           const uint8_t *seed, size_t seed_len, const uint8_t *rho,
           uint8_t out[32])
{
    voleith_transcript_t t;

    voleith_fs_root_seed_begin(&t, 128, hdr, hdr_len, bits);
    voleith_fs_root_seed_absorb_bits(&t, wit, bits);
    voleith_fs_root_seed_finish(&t, seed, seed_len, rho, out, 16, out + 16, 16,
                                NULL, 0);
}

static void
derive(const uint8_t *hdr, size_t hdr_len, const uint8_t *wit, size_t bits,
       const uint8_t *seed, size_t seed_len, uint8_t out[32])
{
    derive_rho(hdr, hdr_len, wit, bits, seed, seed_len, NULL, out);
}

static void
test_helper(void)
{
    static const uint8_t hdr[4] = {1, 2, 3, 4};
    static const uint8_t seed[5] = {9, 8, 7, 6, 5};
    uint8_t wa[3] = {0xaa, 0xbb, 0x05}, wb[3] = {0xaa, 0xbb, 0x04};
    uint8_t wc[3] = {0xaa, 0xbb, 0xf5};
    uint8_t ra[32], rb[32], rc[32], rd[32], legacy[32];

    derive(hdr, 4, wa, 24, seed, 5, ra);
    derive(hdr, 4, wb, 24, seed, 5, rb);
    check("helper: root seed depends on the witness", memcmp(ra, rb, 16) != 0);
    check("helper: iv depends on the witness",
          memcmp(ra + 16, rb + 16, 16) != 0);

    /* 20-bit witness: bits 20..23 are padding and must not matter. */
    derive(hdr, 4, wa, 20, seed, 5, ra);
    derive(hdr, 4, wc, 20, seed, 5, rc);
    check("helper: padding bits of a partial byte are ignored",
          memcmp(ra, rc, 32) == 0);
    derive(hdr, 4, wb, 20, seed, 5, rb);
    check("helper: low bits of a partial byte are absorbed",
          memcmp(ra, rb, 32) != 0);

    /* Length framing: moving a byte between witness and fs_seed changes it. */
    {
        static const uint8_t w3[3] = {0x10, 0x20, 0x30};
        static const uint8_t s2[2] = {0x40, 0x50};
        static const uint8_t w2[2] = {0x10, 0x20};
        static const uint8_t s3[3] = {0x30, 0x40, 0x50};

        derive(hdr, 4, w3, 24, s2, 2, rc);
        derive(hdr, 4, w2, 16, s3, 3, rd);
        check("helper: witness / fs_seed boundary is unambiguous",
              memcmp(rc, rd, 32) != 0);
    }

    /* rho: NULL means zero; any other value changes the output; and a byte
     * string cannot be moved between fs_seed and rho. */
    {
        static const uint8_t zero[16] = {0};
        uint8_t rho[16], seed_rho[5 + 16];

        for (unsigned i = 0; i < 16; i++)
            rho[i] = (uint8_t)(0xc0u + i);
        derive(hdr, 4, wa, 24, seed, 5, ra);
        derive_rho(hdr, 4, wa, 24, seed, 5, zero, rb);
        check("helper: NULL rho is the all-zero rho", memcmp(ra, rb, 32) == 0);
        derive_rho(hdr, 4, wa, 24, seed, 5, rho, rc);
        check("helper: rho changes the root seed", memcmp(ra, rc, 16) != 0);
        check("helper: rho changes iv_pre", memcmp(ra + 16, rc + 16, 16) != 0);

        memcpy(seed_rho, seed, 5);
        memcpy(seed_rho + 5, rho, 16);
        derive_rho(hdr, 4, wa, 24, seed_rho, sizeof(seed_rho), zero, rd);
        check("helper: fs_seed / rho boundary is unambiguous",
              memcmp(rc, rd, 32) != 0);
    }

    /* iv = H_4(iv_pre) = SHAKE128(iv_pre || 0x04). */
    {
        uint8_t iv_pre[16], iv[16], want[16];

        for (unsigned i = 0; i < 16; i++)
            iv_pre[i] = (uint8_t)(0x21u * i + 7u);
        voleith_fs_iv(128, iv_pre, 16, NULL, 0, iv);
        voleith_fs_hash(128, 4, iv_pre, 16, want, 16);
        check("helper: iv is H_4(iv_pre) with no mu (v2)",
              memcmp(iv, want, 16) == 0);
        check("helper: iv differs from iv_pre", memcmp(iv, iv_pre, 16) != 0);
    }

    /* Not the pre-fix derivation H_3(header || fs_seed). */
    {
        uint8_t in[9];

        memcpy(in, hdr, 4);
        memcpy(in + 4, seed, 5);
        voleith_fs_hash(128, VOLEITH_FS_H3, in, sizeof(in), legacy, 32);
        derive(hdr, 4, wa, 24, seed, 5, ra);
        check("helper: differs from H_3(header || fs_seed)",
              memcmp(ra, legacy, 32) != 0);
    }
}

int
main(void)
{
    printf("=== root-seed secrecy ===\n");

    test_helper();

    test_bit("GF(2) AES-128, em_128f (v2)", &voleith_params_em_128f);
    test_bit("GF(2) AES-128, em_128f_v3", &voleith_params_em_128f_v3);
    test_gf8("GF(2^8) AES-128 norm, em_128f (v2)", &voleith_params_em_128f, 0);
    test_gf8("GF(2^8) AES-128 d7, em_128f_v3", &voleith_params_em_128f_v3, 1);
    test_gf16("GF(2^16) products, em_128f (v2)", &voleith_params_em_128f);
    test_gf16("GF(2^16) products, em_128f_v3", &voleith_params_em_128f_v3);

    printf("%d/%d checks passed\n", pass_count, test_count);
    return pass_count == test_count ? 0 : 1;
}
