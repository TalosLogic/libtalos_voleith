/* Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * Workloads for ct_trace: prove on small circuits of the three fields and
 * on AES-128 in its two S-box forms; one segment of the Keccak round-match
 * engine; the GF(2^8) witness builders of AES and Groestl; the
 * ring-signature witness packers, with and without the designated opener;
 * and the functions that draw and pack the opener's support.
 *
 * In each workload the two classes are two witnesses of the same circuit for
 * the same instance, Fiat-Shamir seed, prover seed and parameter set.  The
 * circuits are small so that a traced run stays in the minutes; they reach
 * the upfront evaluator, the transpose and the QuickSilver accumulation of
 * the gate kinds they contain, and the commitment (BAVC, PRG, VOLE): the
 * proves run on one thread with no pool, so its jobs are on the traced
 * thread.  (Before 2.0.0 the proves passed a pool of one worker, and the
 * commitment jobs of the v2 sets, and of the GF(2) prover on the v3 sets,
 * ran on it unrecorded.)  The vole_commit workloads trace voleith_commit on
 * its own, on two root seeds, for four parameter sets.
 *
 * Not here: a whole ring-signature or opener prove.  At microseconds an
 * instruction that is hours for one traced run.  Its parts are: the
 * syndrome and less-than constraints (bit_v3_syn, gf8_v3_syn, *_lt), the
 * hash and cipher constraints (keccak_rm_segment, gf8_*_aes128_*), and the
 * packers that handle the key, the leaf index and the support in the clear
 * (rs_*_pack_witness*).
 */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include <ichor/sample.h>
#include <ichor/util.h>

#include "circuit.h"
#include "circuit_highdeg.h"
#include "circuit_syndrome.h"
#include "aes_d7_gf8_circuit.h"
#include "aes_norm_gf8_circuit.h"
#include "ct_trace.h"
#include "field16.h"
#include "gf16_circuit.h"
#include "gf16_proof.h"
#include "gf8_circuit.h"
#include "gf8_proof.h"
#include "grostl_norm_gf8_circuit.h"
#include "indexed_merkle_vt_gf8_helpers.h"
#include "keccak_circuit.h"
#include "keccak_roundmatch.h"
#include "merkle_bit_vt_helpers.h"
#include "merkle_vt_gf8_helpers.h"
#include "node_hash_bit_vt.h"
#include "node_hash_vt.h"
#include "rlnc_gf16_cert_circuit.h"
#include "proof.h"
#include "rs_bit.h"
#include "rs_bit_circuit.h"
#include "rs_chunk_cert_circuit.h"
#include "rs_gf8.h"
#include "rs_gf8_circuit.h"
#include "rs_membership_bit.h"
#include "rs_membership_bit_circuit.h"
#include "rs_membership_gf8.h"
#include "rs_membership_gf8_circuit.h"
#include "rs_opener_argus_gf8.h"
#include "rs_opener_shake.h"
#include "vc.h"
#include "vole.h"
#include "shipshape.h"
#include "shipshape_witgen_construction.h"
#include "shipshape_witgen_dispatch.h"
#include "shipshape_witness.h"

#define WL_LT_WIDTH 12u

static const uint8_t wl_fs_seed[] = "ct_trace workload";
static const uint8_t wl_seed[32] = "ct_trace prover seed, public...";

static voleith_threading_opts_t wl_opts;
static voleith_proof_t wl_proof;

/*
 * One thread and no pool: the options a caller who passes none gets.  The
 * library then starts no thread, and every job of the commitment (BAVC,
 * PRG, ConvertToVOLE) runs on the calling thread, which is the traced one.
 * Before 2.0.0 the workloads passed a pool of one worker, and the jobs that
 * ran on it were not recorded (see ct_trace.c on threads).
 */
static void
wl_one_thread(void)
{
    wl_opts.nthreads = 1;
    wl_opts.pool = NULL;
}

/* Fixed pseudo-random bytes (xorshift64); the same on every call. */
static void
wl_fill(uint8_t *dst, size_t n, uint64_t x)
{
    for (size_t i = 0; i < n; i++) {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        dst[i] = (uint8_t)(x >> 32);
    }
}

/*
 * Run from setup(), untraced: abort unless the witness gives a proof that
 * verifies.  For the workloads whose witness is long enough to get wrong.
 */
static void
wl_gf8_check(const voleith_params_t *params, const voleith_gf8_circuit_t *c,
             const uint8_t *witness, size_t witness_len,
             const uint8_t *instance, size_t instance_len)
{
    voleith_proof_t proof = {NULL, 0};

    if (voleith_gf8_prove(&proof, params, c, witness, witness_len, instance,
                          instance_len, wl_fs_seed, sizeof(wl_fs_seed), NULL,
                          wl_seed) != 0 ||
        voleith_gf8_verify(&proof, params, c, instance, instance_len,
                           wl_fs_seed, sizeof(wl_fs_seed), NULL) != 0)
        abort();
    voleith_proof_free(&proof);
}

/* ----- GF(2) ------------------------------------------------------------ */

static voleith_circuit_t *bit_and_circuit, *bit_lt_circuit;
static uint8_t bit_witness[4];
static const uint8_t bit_instance[1] = {0};

/* x0 AND x1 AND ... AND x15 = instance (0). */
static void
bit_v2_and_setup(void)
{
    voleith_circuit_t *c = voleith_circuit_new();
    voleith_wire_id x[16], a;

    for (int i = 0; i < 16; i++)
        x[i] = voleith_circuit_add_witness(c);
    a = x[0];
    for (int i = 1; i < 16; i++)
        a = voleith_circuit_add_and(c, a, x[i]);
    voleith_circuit_assert_equal(c, a, voleith_circuit_add_instance(c));
    if (!voleith_circuit_ok(c))
        abort();
    bit_and_circuit = c;
}

/* Class 0: every bit 0.  Class 1: every bit 1 but the last. */
static void
bit_v2_and_prep(int cls)
{
    wl_one_thread();
    bit_witness[0] = cls ? 0xff : 0x00;
    bit_witness[1] = cls ? 0x7f : 0x00;
}

static int
bit_v2_and_run(void)
{
    return voleith_prove(&wl_proof, &voleith_params_em_128f, bit_and_circuit,
                         bit_witness, 2, bit_instance, 1, wl_fs_seed,
                         sizeof(wl_fs_seed), &wl_opts, wl_seed);
}

/* The same on a 192-bit set. */
static int
bit_v2_and_192_run(void)
{
    return voleith_prove(&wl_proof, &voleith_params_em_192f, bit_and_circuit,
                         bit_witness, 2, bit_instance, 1, wl_fs_seed,
                         sizeof(wl_fs_seed), &wl_opts, wl_seed);
}

/* a < b on two 12-bit witness values, and an AND chain equal to 0. */
static void
bit_v3_lt_setup(void)
{
    voleith_circuit_t *c = voleith_circuit_new();
    voleith_wire_id a[WL_LT_WIDTH], b[WL_LT_WIDTH], x;

    for (unsigned int i = 0; i < WL_LT_WIDTH; i++)
        a[i] = voleith_circuit_add_witness(c);
    for (unsigned int i = 0; i < WL_LT_WIDTH; i++)
        b[i] = voleith_circuit_add_witness(c);
    voleith_assert_lt_highdeg_bit(c, a, b, WL_LT_WIDTH);
    x = a[0];
    for (unsigned int i = 1; i < WL_LT_WIDTH; i++)
        x = voleith_circuit_add_and(c, x, b[i]);
    voleith_circuit_assert_equal(c, x, voleith_circuit_add_instance(c));
    if (!voleith_circuit_ok(c))
        abort();
    bit_lt_circuit = c;
}

/* a = 0.  b has its most significant bit set (class 0) or its least
 * significant bit (class 1): the first difference is at either end. */
static void
bit_v3_lt_prep(int cls)
{
    unsigned int pos = WL_LT_WIDTH + (cls ? WL_LT_WIDTH - 1u : 0u);

    wl_one_thread();
    memset(bit_witness, 0, sizeof(bit_witness));
    bit_witness[pos / 8u] |= (uint8_t)(1u << (pos % 8u));
}

static int
bit_v3_lt_run(void)
{
    return voleith_prove(&wl_proof, &voleith_params_em_128f_v3, bit_lt_circuit,
                         bit_witness, 3, bit_instance, 1, wl_fs_seed,
                         sizeof(wl_fs_seed), &wl_opts, wl_seed);
}

/* The same on a 256-bit set. */
static int
bit_v3_lt_256_run(void)
{
    return voleith_prove(&wl_proof, &voleith_params_em_256f_v3, bit_lt_circuit,
                         bit_witness, 3, bit_instance, 1, wl_fs_seed,
                         sizeof(wl_fs_seed), &wl_opts, wl_seed);
}

/*
 * A syndrome constraint (the opener's relation): t = 2 indexes of 4 bits,
 * p = 7, n0 = 2.  The public syndrome is s_0 = s_1 = 1, all other bits 0,
 * and it has two supports: (3, 5), both in the circulant block, and (7, 8),
 * both in the identity block.  The error vectors, and so the products with
 * M, differ between the classes; with the supports (2, 2) and (9, 9) used
 * before, two equal indexes cancelled and both classes had the zero error
 * vector.  The setups check both supports with the evaluator.
 */
#define WL_SYN_T 2u
#define WL_SYN_IDX_BITS 4u
#define WL_SYN_P 7u
#define WL_SYN_N0 2u
static const uint8_t wl_syn_m[1] = {0x5a};

static const unsigned int wl_syn_support[2][WL_SYN_T] = {{3u, 5u}, {7u, 8u}};
/* The syndrome of both supports as packed instance bits: s_0 and s_1. */
#define WL_SYN_S_PACKED 0x03u

/* Index wire i of class cls: index i / idx_bits, most significant bit
 * first. */
static unsigned int
wl_syn_bit(int cls, unsigned int i)
{
    unsigned int g = wl_syn_support[cls ? 1 : 0][i / WL_SYN_IDX_BITS];

    return (g >> (WL_SYN_IDX_BITS - 1u - i % WL_SYN_IDX_BITS)) & 1u;
}

static voleith_circuit_t *bit_syn_circuit;
static const uint8_t bit_syn_instance[1] = {WL_SYN_S_PACKED};

static void
bit_v3_syn_witness(int cls)
{
    memset(bit_witness, 0, sizeof(bit_witness));
    for (unsigned int i = 0; i < WL_SYN_T * WL_SYN_IDX_BITS; i++)
        bit_witness[i / 8u] |= (uint8_t)(wl_syn_bit(cls, i) << (i % 8u));
}

static void
bit_v3_syn_setup(void)
{
    voleith_circuit_t *c = voleith_circuit_new();
    voleith_wire_id idx[WL_SYN_T * WL_SYN_IDX_BITS], s[WL_SYN_P];

    for (unsigned int i = 0; i < WL_SYN_T * WL_SYN_IDX_BITS; i++)
        idx[i] = voleith_circuit_add_witness(c);
    for (unsigned int j = 0; j < WL_SYN_P; j++)
        s[j] = voleith_circuit_add_instance(c);
    voleith_assert_syndrome_bit(c, idx, s, WL_SYN_T, WL_SYN_IDX_BITS, WL_SYN_P,
                                WL_SYN_N0, wl_syn_m);
    if (!voleith_circuit_ok(c))
        abort();
    bit_syn_circuit = c;
    /* Both supports give the public syndrome. */
    for (int cls = 0; cls < 2; cls++) {
        uint8_t vals[8] = {0};

        bit_v3_syn_witness(cls);
        if (voleith_circuit_wire_count(c) > 8u * sizeof(vals) ||
            voleith_circuit_eval(c, bit_witness, bit_syn_instance, vals) != 1)
            abort();
    }
}

static void
bit_v3_syn_prep(int cls)
{
    wl_one_thread();
    bit_v3_syn_witness(cls);
}

static int
bit_v3_syn_run(void)
{
    return voleith_prove(&wl_proof, &voleith_params_em_128f_v3, bit_syn_circuit,
                         bit_witness, 1, bit_syn_instance, 1, wl_fs_seed,
                         sizeof(wl_fs_seed), &wl_opts, wl_seed);
}

/* ----- GF(2^8) ---------------------------------------------------------- */

static voleith_gf8_circuit_t *gf8_mul_circuit, *gf8_lt_circuit;
static uint8_t gf8_witness[2u * WL_LT_WIDTH];
static uint8_t gf8_instance[1];

/* x0 * x1 * x2 * x3 = instance (1). */
static void
gf8_v2_mul_setup(void)
{
    voleith_gf8_circuit_t *c = voleith_gf8_circuit_new();
    voleith_gf8_wire_id x[4], a;

    for (int i = 0; i < 4; i++)
        x[i] = voleith_gf8_add_witness(c);
    a = x[0];
    for (int i = 1; i < 4; i++)
        a = voleith_gf8_add_mul(c, a, x[i]);
    voleith_gf8_assert_equal(c, a, voleith_gf8_add_instance(c));
    if (!voleith_gf8_circuit_ok(c))
        abort();
    gf8_mul_circuit = c;
    gf8_instance[0] = 1;
}

/* Class 0: 1, 1, 1, 1.  Class 1: 2, 2^-1, 3, 3^-1. */
static void
gf8_v2_mul_prep(int cls)
{
    static const uint8_t w0[4] = {1, 1, 1, 1};
    static const uint8_t w1[4] = {0x02, 0x8d, 0x03, 0xf6};

    wl_one_thread();
    memcpy(gf8_witness, cls ? w1 : w0, 4);
}

static int
gf8_v2_mul_run(void)
{
    return voleith_gf8_prove(&wl_proof, &voleith_params_em_128f,
                             gf8_mul_circuit, gf8_witness, 4, gf8_instance, 1,
                             wl_fs_seed, sizeof(wl_fs_seed), &wl_opts, wl_seed);
}

/* The same on a 256-bit set. */
static int
gf8_v2_mul_256_run(void)
{
    return voleith_gf8_prove(&wl_proof, &voleith_params_em_256f,
                             gf8_mul_circuit, gf8_witness, 4, gf8_instance, 1,
                             wl_fs_seed, sizeof(wl_fs_seed), &wl_opts, wl_seed);
}

/*
 * a < b on two 12-bit values held one bit to a wire, and a product = 0.
 * Each operand wire carries w * w = w: the validator refuses a less-than or
 * a syndrome entry over wires that are not bits by construction.
 */
static void
gf8_v3_lt_setup(void)
{
    voleith_gf8_circuit_t *c = voleith_gf8_circuit_new();
    voleith_gf8_wire_id a[WL_LT_WIDTH], b[WL_LT_WIDTH];

    for (unsigned int i = 0; i < WL_LT_WIDTH; i++) {
        a[i] = voleith_gf8_add_witness(c);
        voleith_gf8_assert_product(c, a[i], a[i], a[i]);
    }
    for (unsigned int i = 0; i < WL_LT_WIDTH; i++) {
        b[i] = voleith_gf8_add_witness(c);
        voleith_gf8_assert_product(c, b[i], b[i], b[i]);
    }
    voleith_gf8_assert_lt(c, a, b, WL_LT_WIDTH);
    voleith_gf8_assert_equal(c, voleith_gf8_add_mul(c, a[0], b[0]),
                             voleith_gf8_add_instance(c));
    if (!voleith_gf8_circuit_ok(c))
        abort();
    gf8_lt_circuit = c;
    gf8_instance[0] = 0;
}

/* a = 0; b = 1 at its second bit (class 0) or its last bit (class 1). */
static void
gf8_v3_lt_prep(int cls)
{
    wl_one_thread();
    memset(gf8_witness, 0, sizeof(gf8_witness));
    gf8_witness[WL_LT_WIDTH + (cls ? WL_LT_WIDTH - 1u : 1u)] = 1;
}

static int
gf8_v3_lt_run(void)
{
    return voleith_gf8_prove(&wl_proof, &voleith_params_em_128f_v3,
                             gf8_lt_circuit, gf8_witness, 2u * WL_LT_WIDTH,
                             gf8_instance, 1, wl_fs_seed, sizeof(wl_fs_seed),
                             &wl_opts, wl_seed);
}

/* The same on a 192-bit set. */
static int
gf8_v3_lt_192_run(void)
{
    return voleith_gf8_prove(&wl_proof, &voleith_params_em_192f_v3,
                             gf8_lt_circuit, gf8_witness, 2u * WL_LT_WIDTH,
                             gf8_instance, 1, wl_fs_seed, sizeof(wl_fs_seed),
                             &wl_opts, wl_seed);
}

/* The syndrome constraint above, one index bit to a wire. */
static voleith_gf8_circuit_t *gf8_syn_circuit;
static const uint8_t gf8_syn_instance[WL_SYN_P] = {1, 1};

static void
gf8_v3_syn_setup(void)
{
    voleith_gf8_circuit_t *c = voleith_gf8_circuit_new();
    voleith_gf8_wire_id idx[WL_SYN_T * WL_SYN_IDX_BITS], s[WL_SYN_P];

    for (unsigned int i = 0; i < WL_SYN_T * WL_SYN_IDX_BITS; i++) {
        idx[i] = voleith_gf8_add_witness(c);
        voleith_gf8_assert_product(c, idx[i], idx[i], idx[i]);
    }
    for (unsigned int j = 0; j < WL_SYN_P; j++)
        s[j] = voleith_gf8_add_instance(c);
    voleith_gf8_assert_syndrome(c, idx, s, WL_SYN_T, WL_SYN_IDX_BITS, WL_SYN_P,
                                WL_SYN_N0, wl_syn_m);
    if (!voleith_gf8_circuit_ok(c))
        abort();
    gf8_syn_circuit = c;
    /* Both supports give the public syndrome. */
    for (int cls = 0; cls < 2; cls++) {
        uint8_t w[WL_SYN_T * WL_SYN_IDX_BITS], vals[64];

        for (unsigned int i = 0; i < WL_SYN_T * WL_SYN_IDX_BITS; i++)
            w[i] = (uint8_t)wl_syn_bit(cls, i);
        if (voleith_gf8_circuit_wire_count(c) > sizeof(vals) ||
            voleith_gf8_circuit_eval(c, w, gf8_syn_instance, vals) != 1)
            abort();
    }
}

static void
gf8_v3_syn_prep(int cls)
{
    wl_one_thread();
    for (unsigned int i = 0; i < WL_SYN_T * WL_SYN_IDX_BITS; i++)
        gf8_witness[i] = (uint8_t)wl_syn_bit(cls, i);
}

static int
gf8_v3_syn_run(void)
{
    return voleith_gf8_prove(
        &wl_proof, &voleith_params_em_128f_v3, gf8_syn_circuit, gf8_witness,
        WL_SYN_T * WL_SYN_IDX_BITS, gf8_syn_instance, WL_SYN_P, wl_fs_seed,
        sizeof(wl_fs_seed), &wl_opts, wl_seed);
}

/* ----- GF(2^16) --------------------------------------------------------- */

/* The syndrome constraint above over GF(2^16), one index bit to a wire. */
static voleith_gf16_circuit_t *gf16_syn_circuit;
static voleith_gf16_t gf16_syn_witness[WL_SYN_T * WL_SYN_IDX_BITS];
static const voleith_gf16_t gf16_syn_instance[WL_SYN_P] = {1, 1};

static void
gf16_v3_syn_setup(void)
{
    voleith_gf16_circuit_t *c = voleith_gf16_circuit_new();
    voleith_gf16_wire_id idx[WL_SYN_T * WL_SYN_IDX_BITS], s[WL_SYN_P];

    for (unsigned int i = 0; i < WL_SYN_T * WL_SYN_IDX_BITS; i++) {
        idx[i] = voleith_gf16_add_witness(c);
        voleith_gf16_assert_product(c, idx[i], idx[i], idx[i]);
    }
    for (unsigned int j = 0; j < WL_SYN_P; j++)
        s[j] = voleith_gf16_add_instance(c);
    voleith_gf16_assert_syndrome(c, idx, s, WL_SYN_T, WL_SYN_IDX_BITS, WL_SYN_P,
                                 WL_SYN_N0, wl_syn_m);
    if (!voleith_gf16_circuit_ok(c))
        abort();
    gf16_syn_circuit = c;
    /* Both supports give the public syndrome. */
    for (int cls = 0; cls < 2; cls++) {
        voleith_gf16_t w[WL_SYN_T * WL_SYN_IDX_BITS], vals[64];

        for (unsigned int i = 0; i < WL_SYN_T * WL_SYN_IDX_BITS; i++)
            w[i] = (voleith_gf16_t)wl_syn_bit(cls, i);
        if (voleith_gf16_circuit_wire_count(c) > 64u ||
            voleith_gf16_circuit_eval(c, w, gf16_syn_instance, vals) != 1)
            abort();
    }
}

static void
gf16_v3_syn_prep(int cls)
{
    wl_one_thread();
    for (unsigned int i = 0; i < WL_SYN_T * WL_SYN_IDX_BITS; i++)
        gf16_syn_witness[i] = (voleith_gf16_t)wl_syn_bit(cls, i);
}

static int
gf16_v3_syn_run(void)
{
    return voleith_gf16_prove(
        &wl_proof, &voleith_params_em_128f_v3, gf16_syn_circuit,
        gf16_syn_witness, WL_SYN_T * WL_SYN_IDX_BITS, gf16_syn_instance,
        WL_SYN_P, wl_fs_seed, sizeof(wl_fs_seed), &wl_opts, wl_seed);
}

static voleith_gf16_circuit_t *gf16_mul_circuit;
static voleith_gf16_t gf16_witness[2];
static const voleith_gf16_t gf16_instance[1] = {1};

/* x0 * x1 = instance (1). */
static void
gf16_v2_mul_setup(void)
{
    voleith_gf16_circuit_t *c = voleith_gf16_circuit_new();
    voleith_gf16_wire_id x0, x1;

    x0 = voleith_gf16_add_witness(c);
    x1 = voleith_gf16_add_witness(c);
    voleith_gf16_assert_equal(c, voleith_gf16_add_mul(c, x0, x1),
                              voleith_gf16_add_instance(c));
    if (!voleith_gf16_circuit_ok(c))
        abort();
    gf16_mul_circuit = c;
}

/* Class 0: 1, 1.  Class 1: 0x1234 and its inverse. */
static void
gf16_v2_mul_prep(int cls)
{
    wl_one_thread();
    gf16_witness[0] = 1;
    gf16_witness[1] = 1;
    if (!cls)
        return;
    gf16_witness[0] = 0x1234;
    for (unsigned int v = 1; v < 65536u; v++)
        if (voleith_gf16_mul(0x1234, (voleith_gf16_t)v) == 1) {
            gf16_witness[1] = (voleith_gf16_t)v;
            break;
        }
}

static int
gf16_v2_mul_run(void)
{
    return voleith_gf16_prove(
        &wl_proof, &voleith_params_em_128f, gf16_mul_circuit, gf16_witness, 2,
        gf16_instance, 1, wl_fs_seed, sizeof(wl_fs_seed), &wl_opts, wl_seed);
}

/* ----- witness builders ------------------------------------------------- */

/*
 * A witness builder runs the cipher or the hash in the clear on the secret.
 * The whole call is recorded: there is no published value in it.  Class 0 is
 * an all-zero secret, class 1 a fixed pseudo-random one; the plaintext of
 * the AES builders is public and the same in both.
 */
#define WB_GROSTL_MSG 32u
#define WB_GROSTL_WITNESS (WB_GROSTL_MSG + 960u + 480u)

static uint8_t wb_secret[WB_GROSTL_MSG];
static const uint8_t wb_plaintext[16] = {0x32, 0x43, 0xf6, 0xa8, 0x88, 0x5a,
                                         0x30, 0x8d, 0x31, 0x31, 0x98, 0xa2,
                                         0xe0, 0x37, 0x07, 0x34};
static volatile uint8_t wb_sink;

static void
wb_setup(void)
{
}

static void
wb_prep(int cls)
{
    uint64_t x = 0x9e3779b97f4a7c15ULL;

    memset(wb_secret, 0, sizeof(wb_secret));
    if (!cls)
        return;
    for (size_t i = 0; i < sizeof(wb_secret); i++) {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        wb_secret[i] = (uint8_t)(x >> 32);
    }
}

static int
wb_grostl256_norm_run(void)
{
    static uint8_t witness[WB_GROSTL_WITNESS];

    voleith_grostl256_norm_gf8_build_witness(wb_secret, WB_GROSTL_MSG, witness);
    wb_sink ^= witness[WB_GROSTL_WITNESS - 1u];
    return 0;
}

static int
wb_aes128_norm_run(void)
{
    static uint8_t witness[VOLEITH_AES128_NORM_GF8_WITNESS_BYTES];
    uint8_t ct[16];

    voleith_aes128_norm_gf8_build_witness(wb_secret, wb_plaintext, witness, ct);
    wb_sink ^= ct[0];
    return 0;
}

static int
wb_aes128_d7_run(void)
{
    static uint8_t witness[VOLEITH_AES128_D7_GF8_WITNESS_BYTES];
    uint8_t ct[16];

    voleith_aes128_d7_gf8_build_witness(wb_secret, wb_plaintext, witness, ct);
    wb_sink ^= ct[0];
    return 0;
}

/*
 * The RLNC certificate builder inverts its secret coefficient matrix.
 * Class 0 is the identity, class 1 a fixed pseudo-random matrix (invertible:
 * run returns the builder's result).
 */
#define WB_RLNC_M 8u

static voleith_gf16_t wb_rlnc_c[WB_RLNC_M * WB_RLNC_M];

static void
wb_rlnc_prep(int cls)
{
    uint64_t x = 0x9e3779b97f4a7c15ULL;

    memset(wb_rlnc_c, 0, sizeof(wb_rlnc_c));
    for (size_t i = 0; i < WB_RLNC_M; i++)
        wb_rlnc_c[i * WB_RLNC_M + i] = 1;
    if (!cls)
        return;
    for (size_t i = 0; i < WB_RLNC_M * WB_RLNC_M; i++) {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        wb_rlnc_c[i] = (voleith_gf16_t)(x >> 32);
    }
}

static int
wb_rlnc_cert_run(void)
{
    static voleith_gf16_t witness[2u * WB_RLNC_M * WB_RLNC_M];
    int rc;

    rc = voleith_rlnc_gf16_cert_build_witness(wb_rlnc_c, WB_RLNC_M, witness);
    wb_sink ^= (uint8_t)witness[2u * WB_RLNC_M * WB_RLNC_M - 1u];
    return rc;
}

/* ----- prove on a cipher ------------------------------------------------- */

/*
 * AES-128 under a secret key in the d7 and the norm form (the S-box
 * constraints).  The ciphertext is a witness, 16 further wires set equal to
 * the output wires, so that the two classes have the same instance: the
 * plaintext.  Class 0 is an all-zero key, class 1 a fixed pseudo-random one.
 */
#define WL_AES_D7_WITNESS (VOLEITH_AES128_D7_GF8_WITNESS_BYTES + 16u)
#define WL_AES_NORM_WITNESS (VOLEITH_AES128_NORM_GF8_WITNESS_BYTES + 16u)

static voleith_gf8_circuit_t *gf8_aes_d7_circuit, *gf8_aes_norm_circuit;
static uint8_t gf8_aes_witness[WL_AES_NORM_WITNESS];

static void
gf8_aes_fill(int norm, int cls)
{
    uint8_t key[16], ct[16];

    memset(key, 0, sizeof(key));
    if (cls)
        wl_fill(key, sizeof(key), 0x9e3779b97f4a7c15ULL);
    if (norm) {
        voleith_aes128_norm_gf8_build_witness(key, wb_plaintext,
                                              gf8_aes_witness, ct);
        memcpy(gf8_aes_witness + VOLEITH_AES128_NORM_GF8_WITNESS_BYTES, ct, 16);
    } else {
        voleith_aes128_d7_gf8_build_witness(key, wb_plaintext, gf8_aes_witness,
                                            ct);
        memcpy(gf8_aes_witness + VOLEITH_AES128_D7_GF8_WITNESS_BYTES, ct, 16);
    }
}

static voleith_gf8_circuit_t *
gf8_aes_build(int norm)
{
    voleith_gf8_circuit_t *c = voleith_gf8_circuit_new();
    voleith_gf8_wire_id k[16], p[16], o[16];
    size_t want = norm ? WL_AES_NORM_WITNESS : WL_AES_D7_WITNESS;
    const voleith_params_t *params =
        norm ? &voleith_params_em_128f : &voleith_params_em_128f_v3;

    for (int i = 0; i < 16; i++)
        k[i] = voleith_gf8_add_witness(c);
    for (int i = 0; i < 16; i++)
        p[i] = voleith_gf8_add_instance(c);
    if (norm)
        voleith_aes128_norm_gf8_circuit(c, k, p, o);
    else
        voleith_aes128_d7_gf8_circuit(c, k, p, o);
    for (int i = 0; i < 16; i++)
        voleith_gf8_assert_equal(c, o[i], voleith_gf8_add_witness(c));
    if (!voleith_gf8_circuit_ok(c) ||
        voleith_gf8_circuit_witness_count(c) != want)
        abort();
    for (int cls = 0; cls < 2; cls++) {
        gf8_aes_fill(norm, cls);
        wl_gf8_check(params, c, gf8_aes_witness, want, wb_plaintext, 16);
    }
    return c;
}

static void
gf8_v3_aes128_d7_setup(void)
{
    gf8_aes_d7_circuit = gf8_aes_build(0);
}

static void
gf8_v3_aes128_d7_prep(int cls)
{
    wl_one_thread();
    gf8_aes_fill(0, cls);
}

static int
gf8_v3_aes128_d7_run(void)
{
    return voleith_gf8_prove(&wl_proof, &voleith_params_em_128f_v3,
                             gf8_aes_d7_circuit, gf8_aes_witness,
                             WL_AES_D7_WITNESS, wb_plaintext, 16, wl_fs_seed,
                             sizeof(wl_fs_seed), &wl_opts, wl_seed);
}

static void
gf8_v2_aes128_norm_setup(void)
{
    gf8_aes_norm_circuit = gf8_aes_build(1);
}

static void
gf8_v2_aes128_norm_prep(int cls)
{
    wl_one_thread();
    gf8_aes_fill(1, cls);
}

static int
gf8_v2_aes128_norm_run(void)
{
    return voleith_gf8_prove(&wl_proof, &voleith_params_em_128f,
                             gf8_aes_norm_circuit, gf8_aes_witness,
                             WL_AES_NORM_WITNESS, wb_plaintext, 16, wl_fs_seed,
                             sizeof(wl_fs_seed), &wl_opts, wl_seed);
}

/* ----- Keccak round match ----------------------------------------------- */

/*
 * A prove of one Keccak-f[1600] is several hundred million instructions,
 * most of them in the round-match engine, which the GF(2) prover calls once
 * for each of the four segments of a permutation.  The workload is one such
 * call, whole: voleith_keccak_rm_segment_poly on the committed-bit lines of
 * a state and of the state six rounds later.  A line holds the VOLE tag of
 * the bit and the bit.  Class 0 is the all-zero state, class 1 a fixed
 * pseudo-random one; the tags are pseudo-random and differ too.  setup()
 * checks that each class is a valid segment (top coefficient zero).
 */
typedef uint8_t wl_rm_poly[KECCAK_RM_COEFFS][KECCAK_RM_ROW];

static wl_rm_poly krm_a[VOLEITH_KECCAK_STATE_BITS];
static wl_rm_poly krm_b[VOLEITH_KECCAK_STATE_BITS];
static wl_rm_poly krm_out[VOLEITH_KECCAK_STATE_BITS];

static void
krm_fill(int cls)
{
    uint8_t st[VOLEITH_KECCAK_STATE_BYTES];
    uint8_t com[VOLEITH_KECCAK_PERM_WITNESS_BYTES];
    uint8_t tags[2u * 16u];

    memset(st, 0, sizeof(st));
    if (cls)
        wl_fill(st, sizeof(st), 0x9e3779b97f4a7c15ULL);
    voleith_keccak_f1600_perm_build_witness(st, com); /* com starts with st6 */
    memset(krm_a, 0, sizeof(krm_a));
    memset(krm_b, 0, sizeof(krm_b));
    for (unsigned int p = 0; p < VOLEITH_KECCAK_STATE_BITS; p++) {
        wl_fill(tags, sizeof(tags),
                0x243f6a8885a308d3ULL + 2u * p + (uint64_t)cls);
        memcpy(krm_a[p][0], tags, 16);
        memcpy(krm_b[p][0], tags + 16, 16);
        krm_a[p][1][0] = (uint8_t)((st[p / 8u] >> (p % 8u)) & 1u);
        krm_b[p][1][0] = (uint8_t)((com[p / 8u] >> (p % 8u)) & 1u);
    }
}

static void
krm_setup(void)
{
    for (int cls = 0; cls < 2; cls++) {
        uint8_t top = 0;

        krm_fill(cls);
        if (voleith_keccak_rm_segment_poly(krm_a, krm_b, 0, krm_out, 128) != 0)
            abort();
        for (unsigned int p = 0; p < VOLEITH_KECCAK_STATE_BITS; p++)
            for (unsigned int k = 0; k < KECCAK_RM_ROW; k++)
                top |= krm_out[p][VOLEITH_KECCAK_D16_DEGREE][k];
        if (top != 0)
            abort();
    }
}

static int
krm_run(void)
{
    int rc = voleith_keccak_rm_segment_poly(krm_a, krm_b, 0, krm_out, 128);

    wb_sink ^= krm_out[0][0][0];
    return rc;
}

/* ----- the designated opener's support ---------------------------------- */

/*
 * The opener's secret is the support of a weight-t error: t indexes below n.
 * voleith_rs_opener_seal draws it from the caller's randomness
 * (ichor_sample_fixed_weight, then ichor_sample_sort_ascending) and the
 * packers write it bit-packed (ichor_bitpack_le32).  The classes are two
 * sampler tapes, the two supports drawn from them, and for the whole seal
 * two values of its randomness.  Whole calls: nothing in them is published.
 */
#define OP_TAPE_MAX (ICHOR_SAMPLE_MAXW * 40u)
#define OP_PACKED_MAX 4096u
#define OP_S_MAX 8192u

static const voleith_rs_opener_argus_params_t *op_params;
static uint32_t op_support[2][ICHOR_SAMPLE_MAXW];
static uint32_t op_cur[ICHOR_SAMPLE_MAXW], op_out[ICHOR_SAMPLE_MAXW];
static uint8_t op_tape[2][OP_TAPE_MAX], op_cur_tape[OP_TAPE_MAX];
static uint8_t op_packed[OP_PACKED_MAX];
static size_t op_tape_len;

static void
op_setup(voleith_rs_opener_argus_set_t set)
{
    const voleith_rs_opener_argus_params_t *op =
        voleith_rs_opener_argus_params(set);

    if (op == NULL || op->t > ICHOR_SAMPLE_MAXW ||
        op->msg_bytes > OP_PACKED_MAX || op->block_bytes > OP_S_MAX)
        abort();
    op_params = op;
    op_tape_len = ichor_sample_fixed_weight_tape_bytes((int)op->lambda, op->t);
    if (op_tape_len == 0 || op_tape_len > OP_TAPE_MAX)
        abort();
    for (int cls = 0; cls < 2; cls++) {
        wl_fill(op_tape[cls], op_tape_len,
                0x9e3779b97f4a7c15ULL + (uint64_t)cls);
        if (ichor_sample_fixed_weight(op_support[cls], op->t, op->n,
                                      (int)op->lambda, op_tape[cls],
                                      op_tape_len) != 0 ||
            ichor_sample_sort_ascending(op_support[cls], op->t) != 0)
            abort();
    }
}

static void
op_128_5_setup(void)
{
    op_setup(VOLEITH_RS_OPENER_ARGUS_SET_128_5);
}

static void
op_256_5_setup(void)
{
    op_setup(VOLEITH_RS_OPENER_ARGUS_SET_256_5);
}

/* The ascending support and the tape of the class. */
static void
op_prep(int cls)
{
    memcpy(op_cur, op_support[cls], sizeof(op_cur));
    memcpy(op_cur_tape, op_tape[cls], sizeof(op_cur_tape));
}

/* The support in draw order, as the sort receives it. */
static void
op_sort_prep(int cls)
{
    if (ichor_sample_fixed_weight(op_cur, op_params->t, op_params->n,
                                  (int)op_params->lambda, op_tape[cls],
                                  op_tape_len) != 0)
        abort();
}

static int
op_bitpack_run(void)
{
    int rc = ichor_bitpack_le32(op_packed, op_params->msg_bytes, op_cur,
                                op_params->t, op_params->idx_bits);

    wb_sink ^= op_packed[0];
    return rc;
}

static int
op_sample_run(void)
{
    int rc = ichor_sample_fixed_weight(op_out, op_params->t, op_params->n,
                                       (int)op_params->lambda, op_cur_tape,
                                       op_tape_len);

    wb_sink ^= (uint8_t)op_out[0];
    return rc;
}

static int
op_sort_run(void)
{
    int rc = ichor_sample_sort_ascending(op_cur, op_params->t);

    wb_sink ^= (uint8_t)op_cur[0];
    return rc;
}

/* The public opener key: (n0 - 1) blocks, bits at and above p zero. */
static uint8_t *
op_public_key(const voleith_rs_opener_argus_params_t *op, size_t *len_out)
{
    size_t len = (size_t)(op->n0 - 1u) * op->block_bytes;
    uint8_t *m = malloc(len);

    if (m == NULL)
        abort();
    wl_fill(m, len, 0x243f6a8885a308d3ULL);
    if (op->p % 8u)
        for (uint32_t b = 0; b + 1u < op->n0; b++)
            m[(size_t)(b + 1u) * op->block_bytes - 1u] &=
                (uint8_t)((1u << (op->p % 8u)) - 1u);
    *len_out = len;
    return m;
}

static voleith_rs_config_t op_seal_cfg;
static uint8_t op_seal_rand[2][32], op_seal_cur[32], op_id[32];
static uint8_t op_seal_s[OP_S_MAX], op_seal_ct[32];

static void
op_seal_setup(void)
{
    size_t len;

    op_setup(VOLEITH_RS_OPENER_ARGUS_SET_128_5);
    memset(&op_seal_cfg, 0, sizeof(op_seal_cfg));
    op_seal_cfg.membership.tree_hash = &voleith_node_hash_aes_dm_d7;
    op_seal_cfg.membership.sk_bytes = op_params->key_bytes;
    op_seal_cfg.membership.depth_m = 1;
    op_seal_cfg.enable_opener = 1;
    op_seal_cfg.opener_set = VOLEITH_RS_OPENER_ARGUS_SET_128_5;
    op_seal_cfg.opener_pk = op_public_key(op_params, &len);
    op_seal_cfg.opener_pk_bytes = len;
    wl_fill(op_seal_rand[0], 32, 0x13198a2e03707344ULL);
    wl_fill(op_seal_rand[1], 32, 0xa4093822299f31d0ULL);
    for (size_t i = 0; i < sizeof(op_id); i++)
        op_id[i] = (uint8_t)(0xa0u + i);
}

static void
op_seal_prep(int cls)
{
    memcpy(op_seal_cur, op_seal_rand[cls], sizeof(op_seal_cur));
}

static int
op_seal_run(void)
{
    int rc = voleith_rs_opener_seal(
        &op_seal_cfg, op_seal_cur, (size_t)op_params->lambda / 8u, op_id,
        op_params->key_bytes, op_out, op_seal_s, op_seal_ct);

    wb_sink ^= op_seal_s[0];
    return rc;
}

/* ----- ring-signature witness packers ----------------------------------- */

/*
 * A packer walks the signer's Merkle path: at each level its node goes on
 * the left or on the right of the sibling, by one bit of the leaf index.
 * The index is the signer's position in the ring, the secret of a ring
 * signature; in the revocation tree it is the position of the signer's
 * neighbour.  The two classes differ in the indexes only (0 against 7 in a
 * depth-3 tree, 1 against 2 in a depth-2 revocation tree, so that the
 * direction differs at every level of both); key, siblings and records are
 * the same.  The witness need not satisfy the circuit: the
 * packers do not check it.
 */
#define RSP_DEPTH 3u
#define RSP_DEPTH_R 2u

static uint8_t rsp_sk[16];
static uint8_t rsp_sib[RSP_DEPTH * 64u], rsp_rsib[RSP_DEPTH_R * 64u];
static uint8_t rsp_low[64], rsp_next[64], rsp_next_index[8];
static int rsp_cls;

static void
rsp_fill(void)
{
    uint64_t x = 0x9e3779b97f4a7c15ULL;

    for (size_t i = 0; i < sizeof(rsp_sk); i++)
        rsp_sk[i] = (uint8_t)(i + 1u);
    for (size_t i = 0; i < sizeof(rsp_sib); i++) {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        rsp_sib[i] = (uint8_t)(x >> 32);
    }
    for (size_t i = 0; i < sizeof(rsp_rsib); i++) {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        rsp_rsib[i] = (uint8_t)(x >> 32);
    }
    memset(rsp_low, 0, sizeof(rsp_low));
    memset(rsp_next, 0xff, sizeof(rsp_next));
    memset(rsp_next_index, 0, sizeof(rsp_next_index));
    rsp_next_index[0] = 1;
}

static void
rsp_prep(int cls)
{
    rsp_cls = cls;
}

/* The composable GF(2) ring signature, membership only. */
static voleith_rs_bit_config_t rsp_bit_cfg;
static voleith_rs_bit_layout_t rsp_bit_layout;
static uint8_t *rsp_bit_witness;

static void
rsp_bit_setup(void)
{
    voleith_circuit_t *c = voleith_circuit_new();

    rsp_fill();
    memset(&rsp_bit_cfg, 0, sizeof(rsp_bit_cfg));
    rsp_bit_cfg.membership.tree_hash = &voleith_node_hash_bit_shake128_256;
    rsp_bit_cfg.membership.sk_bytes = sizeof(rsp_sk);
    rsp_bit_cfg.membership.depth_m = RSP_DEPTH;
    if (voleith_rs_bit_build_circuit(c, &rsp_bit_cfg, &rsp_bit_layout) != 0)
        abort();
    rsp_bit_witness = calloc(rsp_bit_layout.witness_bytes, 1);
    if (rsp_bit_witness == NULL)
        abort();
}

static int
rsp_bit_run(void)
{
    voleith_rs_bit_path_t path;
    int rc;

    memset(&path, 0, sizeof(path));
    path.membership.leaf_index = rsp_cls ? 7u : 0u;
    path.membership.siblings = rsp_sib;
    rc = voleith_rs_bit_pack_witness(&rsp_bit_cfg, &rsp_bit_layout, rsp_sk,
                                     NULL, &path, NULL, NULL, rsp_bit_witness);
    wb_sink ^= rsp_bit_witness[0];
    return rc;
}

/* The composable GF(2^8) ring signature, membership only. */
static voleith_rs_config_t rsp_gf8_cfg;
static voleith_rs_layout_t rsp_gf8_layout;
static uint8_t *rsp_gf8_witness;

static void
rsp_gf8_setup(void)
{
    voleith_gf8_circuit_t *c = voleith_gf8_circuit_new();

    rsp_fill();
    memset(&rsp_gf8_cfg, 0, sizeof(rsp_gf8_cfg));
    rsp_gf8_cfg.membership.tree_hash = &voleith_node_hash_aes_dm_norm;
    rsp_gf8_cfg.membership.sk_bytes = sizeof(rsp_sk);
    rsp_gf8_cfg.membership.depth_m = RSP_DEPTH;
    if (voleith_rs_build_circuit(c, &rsp_gf8_cfg, &voleith_params_em_128f,
                                 &rsp_gf8_layout) != 0)
        abort();
    rsp_gf8_witness = calloc(rsp_gf8_layout.witness_bytes, 1);
    if (rsp_gf8_witness == NULL)
        abort();
}

static int
rsp_gf8_run(void)
{
    voleith_rs_path_t path;
    int rc;

    memset(&path, 0, sizeof(path));
    path.membership.leaf_index = rsp_cls ? 7u : 0u;
    path.membership.siblings = rsp_sib;
    rc = voleith_rs_pack_witness(&rsp_gf8_cfg, &rsp_gf8_layout, rsp_sk, NULL,
                                 &path, NULL, NULL, rsp_gf8_witness);
    wb_sink ^= rsp_gf8_witness[0];
    return rc;
}

/* GF(2) membership with a revocation tree. */
static voleith_rs_membership_bit_config_t rsp_mbit_cfg;
static voleith_rs_membership_bit_layout_t rsp_mbit_layout;
static uint8_t *rsp_mbit_witness;

static void
rsp_mbit_setup(void)
{
    voleith_circuit_t *c = voleith_circuit_new();

    rsp_fill();
    memset(&rsp_mbit_cfg, 0, sizeof(rsp_mbit_cfg));
    rsp_mbit_cfg.tree_hash = &voleith_node_hash_bit_shake128_256;
    rsp_mbit_cfg.sk_bytes = sizeof(rsp_sk);
    rsp_mbit_cfg.depth_m = RSP_DEPTH;
    rsp_mbit_cfg.depth_r = RSP_DEPTH_R;
    if (voleith_rs_membership_bit_build_circuit(c, &rsp_mbit_cfg,
                                                &rsp_mbit_layout) != 0)
        abort();
    rsp_mbit_witness = calloc(rsp_mbit_layout.witness_bytes, 1);
    if (rsp_mbit_witness == NULL)
        abort();
}

static int
rsp_mbit_run(void)
{
    voleith_rs_membership_bit_path_t m, r;
    int rc;

    memset(&m, 0, sizeof(m));
    memset(&r, 0, sizeof(r));
    m.leaf_index = rsp_cls ? 7u : 0u;
    m.siblings = rsp_sib;
    r.rev_adj_leaf_index = rsp_cls ? 2u : 1u;
    r.rev_siblings = rsp_rsib;
    r.rev_low_value = rsp_low;
    r.rev_low_next = rsp_next;
    r.rev_next_index = rsp_next_index;
    rc = voleith_rs_membership_bit_pack_witness(
        &rsp_mbit_cfg, &rsp_mbit_layout, rsp_sk, &m, &r, rsp_mbit_witness);
    wb_sink ^= rsp_mbit_witness[0];
    return rc;
}

/* GF(2^8) membership with a revocation tree. */
static voleith_rs_membership_config_t rsp_mgf8_cfg;
static voleith_rs_membership_layout_t rsp_mgf8_layout;
static uint8_t *rsp_mgf8_witness;

static void
rsp_mgf8_setup(void)
{
    voleith_gf8_circuit_t *c = voleith_gf8_circuit_new();

    rsp_fill();
    memset(&rsp_mgf8_cfg, 0, sizeof(rsp_mgf8_cfg));
    rsp_mgf8_cfg.tree_hash = &voleith_node_hash_aes_dm_norm;
    rsp_mgf8_cfg.sk_bytes = sizeof(rsp_sk);
    rsp_mgf8_cfg.depth_m = RSP_DEPTH;
    rsp_mgf8_cfg.depth_r = RSP_DEPTH_R;
    if (voleith_rs_membership_build_circuit(c, &rsp_mgf8_cfg,
                                            &rsp_mgf8_layout) != 0)
        abort();
    rsp_mgf8_witness = calloc(rsp_mgf8_layout.witness_bytes, 1);
    if (rsp_mgf8_witness == NULL)
        abort();
}

static int
rsp_mgf8_run(void)
{
    voleith_rs_membership_path_t m, r;
    int rc;

    memset(&m, 0, sizeof(m));
    memset(&r, 0, sizeof(r));
    m.leaf_index = rsp_cls ? 7u : 0u;
    m.siblings = rsp_sib;
    r.rev_adj_leaf_index = rsp_cls ? 2u : 1u;
    r.rev_siblings = rsp_rsib;
    r.rev_low_value = rsp_low;
    r.rev_low_next = rsp_next;
    r.rev_next_index = rsp_next_index;
    rc = voleith_rs_membership_pack_witness(&rsp_mgf8_cfg, &rsp_mgf8_layout,
                                            rsp_sk, &m, &r, rsp_mgf8_witness);
    wb_sink ^= rsp_mgf8_witness[0];
    return rc;
}

/*
 * The two composable ring signatures with the designated opener (set
 * 128_5).  The classes differ in the opener's support only; the leaf index
 * is 0 in both.  The packer writes the support and builds the witness of
 * the key derivation and of the encryption of the signer's id from it.
 */
static voleith_rs_config_t rsp_gf8_op_cfg;
static voleith_rs_layout_t rsp_gf8_op_layout;
static uint8_t *rsp_gf8_op_witness;

static void
rsp_gf8_op_setup(void)
{
    voleith_gf8_circuit_t *c = voleith_gf8_circuit_new();
    size_t len;

    rsp_fill();
    op_setup(VOLEITH_RS_OPENER_ARGUS_SET_128_5);
    for (size_t i = 0; i < sizeof(op_id); i++)
        op_id[i] = (uint8_t)(0xa0u + i);
    memset(&rsp_gf8_op_cfg, 0, sizeof(rsp_gf8_op_cfg));
    rsp_gf8_op_cfg.membership.tree_hash = &voleith_node_hash_aes_dm_d7;
    rsp_gf8_op_cfg.membership.sk_bytes = sizeof(rsp_sk);
    rsp_gf8_op_cfg.membership.depth_m = RSP_DEPTH;
    rsp_gf8_op_cfg.enable_opener = 1;
    rsp_gf8_op_cfg.opener_set = VOLEITH_RS_OPENER_ARGUS_SET_128_5;
    rsp_gf8_op_cfg.opener_pk = op_public_key(op_params, &len);
    rsp_gf8_op_cfg.opener_pk_bytes = len;
    if (voleith_rs_build_circuit(c, &rsp_gf8_op_cfg, &voleith_params_em_128f_v3,
                                 &rsp_gf8_op_layout) != 0)
        abort();
    rsp_gf8_op_witness = calloc(rsp_gf8_op_layout.witness_bytes, 1);
    if (rsp_gf8_op_witness == NULL)
        abort();
}

static int
rsp_gf8_op_run(void)
{
    voleith_rs_path_t path;
    int rc;

    memset(&path, 0, sizeof(path));
    path.membership.leaf_index = 0;
    path.membership.siblings = rsp_sib;
    path.opener_support = op_support[rsp_cls];
    rc = voleith_rs_pack_witness(&rsp_gf8_op_cfg, &rsp_gf8_op_layout, rsp_sk,
                                 NULL, &path, op_id, NULL, rsp_gf8_op_witness);
    wb_sink ^= rsp_gf8_op_witness[0];
    return rc;
}

static voleith_rs_bit_config_t rsp_bit_op_cfg;
static voleith_rs_bit_layout_t rsp_bit_op_layout;
static uint8_t *rsp_bit_op_witness;

static void
rsp_bit_op_setup(void)
{
    voleith_circuit_t *c = voleith_circuit_new();
    size_t len;

    rsp_fill();
    op_setup(VOLEITH_RS_OPENER_ARGUS_SET_128_5);
    for (size_t i = 0; i < sizeof(op_id); i++)
        op_id[i] = (uint8_t)(0xa0u + i);
    memset(&rsp_bit_op_cfg, 0, sizeof(rsp_bit_op_cfg));
    rsp_bit_op_cfg.membership.tree_hash = &voleith_node_hash_bit_shake128_256;
    rsp_bit_op_cfg.membership.sk_bytes = sizeof(rsp_sk);
    rsp_bit_op_cfg.membership.depth_m = RSP_DEPTH;
    rsp_bit_op_cfg.enable_opener = 1;
    rsp_bit_op_cfg.opener_set = VOLEITH_RS_OPENER_ARGUS_SET_128_5;
    rsp_bit_op_cfg.opener_pk = op_public_key(op_params, &len);
    rsp_bit_op_cfg.opener_pk_bytes = len;
    if (voleith_rs_bit_build_circuit(c, &rsp_bit_op_cfg, &rsp_bit_op_layout) !=
        0)
        abort();
    rsp_bit_op_witness = calloc(rsp_bit_op_layout.witness_bytes, 1);
    if (rsp_bit_op_witness == NULL)
        abort();
}

static int
rsp_bit_op_run(void)
{
    voleith_rs_bit_path_t path;
    int rc;

    memset(&path, 0, sizeof(path));
    path.membership.leaf_index = 0;
    path.membership.siblings = rsp_sib;
    path.opener_support = op_support[rsp_cls];
    rc = voleith_rs_bit_pack_witness(&rsp_bit_op_cfg, &rsp_bit_op_layout,
                                     rsp_sk, NULL, &path, op_id, NULL,
                                     rsp_bit_op_witness);
    wb_sink ^= rsp_bit_op_witness[0];
    return rc;
}

/*
 * The secret-index chunk certificate: the index of the chunk is the witness,
 * and the builder walks its path as the packers above do.  Two chunks, index
 * 0 against 1; key, digest and sibling are the same.
 */
static voleith_rs_chunk_cert_layout_t cc_layout;
static uint8_t cc_fwk[64], cc_digest[64], cc_sibling[64];
static uint8_t *cc_witness;

static void
cc_setup(void)
{
    voleith_gf8_circuit_t *c = voleith_gf8_circuit_new();

    wl_fill(cc_fwk, sizeof(cc_fwk), 0x452821e638d01377ULL);
    wl_fill(cc_digest, sizeof(cc_digest), 0xbe5466cf34e90c6cULL);
    wl_fill(cc_sibling, sizeof(cc_sibling), 0xc0ac29b7c97c50ddULL);
    if (voleith_rs_chunk_cert_build_circuit_secret_dir(
            c, &voleith_params_em_128f, VOLEITH_RS_CR_128, NULL, 2,
            &cc_layout) != 0)
        abort();
    cc_witness = calloc(cc_layout.witness_bytes, 1);
    if (cc_witness == NULL)
        abort();
}

static int
cc_run(void)
{
    int rc = voleith_rs_chunk_cert_build_witness_secret_dir(
        &voleith_params_em_128f, VOLEITH_RS_CR_128, NULL, 2, rsp_cls ? 1u : 0u,
        cc_fwk, cc_digest, cc_sibling, &cc_layout, cc_witness);

    wb_sink ^= cc_witness[0];
    return rc;
}

/* ----- Shipshape witness generation ------------------------------------- */

/*
 * voleith_shipshape_witness_gen with its self-check on a file that compares
 * two secret 12-bit values.  The self-check evaluates the less-than relation
 * on the witness; the classes are the two ends, as in the *_lt proves: a = 0
 * and b with its first or its last bit set.  The whole call is recorded.
 */
static voleith_shipshape_parsed_t ss_parsed;
static uint8_t ss_ext[2u * WL_LT_WIDTH];

static void
ss_lt_setup(void)
{
    static const char text[] = ".shipshape 2\n"
                               "field GF(2^8) irreducible 0x11B\n"
                               "stdlib crypto-v1\n"
                               "WITNESS -> %a : bit[12]\n"
                               "WITNESS -> %b : bit[12]\n"
                               "ASSERT_LT %a %b\n";

    if (voleith_shipshape_parse_buffer(&ss_parsed, text, 0, NULL) != 0 ||
        voleith_shipshape_external_witness_len(&ss_parsed) != sizeof(ss_ext))
        abort();
}

static void
ss_lt_prep(int cls)
{
    memset(ss_ext, 0, sizeof(ss_ext));
    ss_ext[WL_LT_WIDTH + (cls ? WL_LT_WIDTH - 1u : 0u)] = 1;
}

static int
ss_lt_run(void)
{
    uint8_t *out = NULL;
    size_t out_len = 0;
    int rc = voleith_shipshape_witness_gen(
        &ss_parsed, ss_ext, sizeof(ss_ext), NULL, 0,
        VOLEITH_SHIPSHAPE_WITGEN_SELF_CHECK, &out, &out_len);

    if (rc == 0 && out_len != 0)
        wb_sink ^= out[0];
    free(out);
    return rc;
}

/*
 * voleith_shipshape_witness_gen on a Merkle path with secret directions,
 * through the registered construction backend
 * (parsers/shipshape_witgen_construction.c), which walks the path in the
 * clear to fill the node hashes' witness.  The classes are leaf index 0 and
 * 7 of a depth-3 tree (directions 000 and 111) with the same leaf and
 * siblings; the root is not an instance, so both are witnesses.  The
 * self-check then evaluates the direction muxes as well.
 */
static voleith_shipshape_parsed_t ssm_parsed;
static uint8_t ssm_ext[16u + 48u + 3u];

static void
ssm_setup(void)
{
    static const char text[] =
        ".shipshape 2\n"
        "field GF(2^8) irreducible 0x11B\n"
        "stdlib crypto-v1\n"
        "WITNESS  -> %leaf : byte[16]\n"
        "WITNESS  -> %sib  : byte[48]\n"
        "WITNESS  -> %dirs : byte[3]\n"
        "stdlib/crypto/merkle/path_secret[aes_dm_norm](%leaf, %sib, %dirs) "
        "-> %root\n";

    if (voleith_shipshape_parse_buffer(&ssm_parsed, text, 0, NULL) != 0 ||
        voleith_shipshape_external_witness_len(&ssm_parsed) != sizeof(ssm_ext))
        abort();
}

/* The backend table is per process: registered in the child. */
static void
ssm_prep(int cls)
{
    voleith_shipshape_witgen_reset();
    if (voleith_shipshape_witgen_register_constructions() != 0)
        abort();
    wl_fill(ssm_ext, 16u + 48u, 0x3c6ef372fe94f82bULL);
    memset(ssm_ext + 16u + 48u, cls ? 1 : 0, 3);
}

static int
ssm_run(void)
{
    uint8_t *out = NULL;
    size_t out_len = 0;
    int rc = voleith_shipshape_witness_gen(
        &ssm_parsed, ssm_ext, sizeof(ssm_ext), NULL, 0,
        VOLEITH_SHIPSHAPE_WITGEN_SELF_CHECK, &out, &out_len);

    if (rc == 0 && out_len != 0)
        wb_sink ^= out[out_len - 1u];
    free(out);
    return rc;
}

/* ----- the VOLE commitment on its own ----------------------------------- */

/*
 * voleith_commit (BAVC commit, PRG expansion, ConvertToVOLE) with no pool,
 * so that every instruction is on the traced thread.  The secret is the root
 * seed, which a prove derives from the witness and the caller's seed; the
 * classes are two root seeds.  An ellhat of the size a small circuit has.
 * Four sets: em_128f, and the three the prove workloads do not reach with a
 * v2 commitment of their own depth: em_192f, em_256f and em_128s (k = 12,
 * the deepest vectors of any named set).
 */
static voleith_vc_params_t vc_vcp;
static uint8_t vc_root[32];
static const uint8_t vc_iv[16] = "ct_trace vole iv";
static voleith_commitment_t vc_com;
static voleith_prover_t vc_state;

static unsigned int vc_ellhat;

static void
vc_setup_set(const voleith_params_t *p)
{
    if (voleith_vc_params_init(&vc_vcp, (int)p->lambda, (int)p->tau,
                               (int)p->w_grind, (int)p->n_leafcom,
                               (int)p->T_open) != 0)
        abort();
    vc_ellhat = 31u + 3u * p->lambda + 16u;
}

static void
vc_setup(void)
{
    vc_setup_set(&voleith_params_em_128f);
}

static void
vc_192f_setup(void)
{
    vc_setup_set(&voleith_params_em_192f);
}

static void
vc_256f_setup(void)
{
    vc_setup_set(&voleith_params_em_256f);
}

static void
vc_128s_setup(void)
{
    vc_setup_set(&voleith_params_em_128s);
}

static void
vc_prep(int cls)
{
    wl_fill(vc_root, sizeof(vc_root),
            cls ? 0x9e3779b97f4a7c15ULL : 0x243f6a8885a308d3ULL);
}

static int
vc_run(void)
{
    int rc = voleith_commit(&vc_com, &vc_state, &vc_vcp, vc_root, vc_iv,
                            vc_ellhat, NULL);

    if (rc == 0)
        wb_sink ^= vc_com.u[0];
    return rc;
}

/* ----- registry --------------------------------------------------------- */

static const ct_workload_t wl_bit_v2_and = {
    "bit_v2_and",     "GF(2) prove, em_128f, 15 AND gates",
    bit_v2_and_setup, bit_v2_and_prep,
    bit_v2_and_run,   0,
};
static const ct_workload_t wl_bit_v3_lt = {
    "bit_v3_lt",
    "GF(2) prove, em_128f_v3, less-than of width 12, 11 AND gates",
    bit_v3_lt_setup,
    bit_v3_lt_prep,
    bit_v3_lt_run,
    0,
};
static const ct_workload_t wl_bit_v3_syn = {
    "bit_v3_syn",
    "GF(2) prove, em_128f_v3, syndrome constraint (t 2, p 7), two supports "
    "of one non-zero syndrome",
    bit_v3_syn_setup,
    bit_v3_syn_prep,
    bit_v3_syn_run,
    0,
};
static const ct_workload_t wl_gf8_v2_mul = {
    "gf8_v2_mul",     "GF(2^8) prove, em_128f, 3 MUL gates",
    gf8_v2_mul_setup, gf8_v2_mul_prep,
    gf8_v2_mul_run,   0,
};
static const ct_workload_t wl_gf8_v3_lt = {
    "gf8_v3_lt",
    "GF(2^8) prove, em_128f_v3, less-than of width 12, 1 MUL gate",
    gf8_v3_lt_setup,
    gf8_v3_lt_prep,
    gf8_v3_lt_run,
    0,
};
static const ct_workload_t wl_gf8_v3_syn = {
    "gf8_v3_syn",
    "GF(2^8) prove, em_128f_v3, syndrome constraint (t 2, p 7), two "
    "supports of one non-zero syndrome",
    gf8_v3_syn_setup,
    gf8_v3_syn_prep,
    gf8_v3_syn_run,
    0,
};
static const ct_workload_t wl_gf16_v2_mul = {
    "gf16_v2_mul",     "GF(2^16) prove, em_128f, 1 MUL gate",
    gf16_v2_mul_setup, gf16_v2_mul_prep,
    gf16_v2_mul_run,   0,
};

static const ct_workload_t wl_wb_grostl256_norm = {
    "grostl256_norm_witness",
    "voleith_grostl256_norm_gf8_build_witness, 32-byte message",
    wb_setup,
    wb_prep,
    wb_grostl256_norm_run,
    1,
};
static const ct_workload_t wl_wb_aes128_norm = {
    "aes128_norm_witness",
    "voleith_aes128_norm_gf8_build_witness, secret key",
    wb_setup,
    wb_prep,
    wb_aes128_norm_run,
    1,
};
static const ct_workload_t wl_wb_aes128_d7 = {
    "aes128_d7_witness",
    "voleith_aes128_d7_gf8_build_witness, secret key",
    wb_setup,
    wb_prep,
    wb_aes128_d7_run,
    1,
};

static const ct_workload_t wl_wb_rlnc_cert = {
    "rlnc_cert_witness",
    "voleith_rlnc_gf16_cert_build_witness, secret 8 x 8 matrix",
    wb_setup,
    wb_rlnc_prep,
    wb_rlnc_cert_run,
    1,
};

static const ct_workload_t wl_rsp_bit = {
    "rs_bit_pack_witness",
    "voleith_rs_bit_pack_witness, secret leaf index 0 / 7 of 8",
    rsp_bit_setup,
    rsp_prep,
    rsp_bit_run,
    1,
};
static const ct_workload_t wl_rsp_gf8 = {
    "rs_gf8_pack_witness",
    "voleith_rs_pack_witness, secret leaf index 0 / 7 of 8",
    rsp_gf8_setup,
    rsp_prep,
    rsp_gf8_run,
    1,
};
static const ct_workload_t wl_rsp_mbit = {
    "rs_membership_bit_pack_witness",
    "voleith_rs_membership_bit_pack_witness, secret leaf index 0 / 7 and "
    "revocation index 1 / 2",
    rsp_mbit_setup,
    rsp_prep,
    rsp_mbit_run,
    1,
};
static const ct_workload_t wl_rsp_mgf8 = {
    "rs_membership_gf8_pack_witness",
    "voleith_rs_membership_pack_witness, secret leaf index 0 / 7 and "
    "revocation index 1 / 2",
    rsp_mgf8_setup,
    rsp_prep,
    rsp_mgf8_run,
    1,
};

#define WL_PROVE(sym, name, what, setup, prep, run)                            \
    static const ct_workload_t sym = {name, what, setup, prep, run, 0}
#define WL_CALL(sym, name, what, setup, prep, run)                             \
    static const ct_workload_t sym = {name, what, setup, prep, run, 1}

WL_PROVE(wl_bit_v2_and_192, "bit_v2_and_192",
         "GF(2) prove, em_192f, 15 AND gates", bit_v2_and_setup,
         bit_v2_and_prep, bit_v2_and_192_run);
WL_PROVE(wl_bit_v3_lt_256, "bit_v3_lt_256",
         "GF(2) prove, em_256f_v3, less-than of width 12, 11 AND gates",
         bit_v3_lt_setup, bit_v3_lt_prep, bit_v3_lt_256_run);
WL_PROVE(wl_gf8_v2_mul_256, "gf8_v2_mul_256",
         "GF(2^8) prove, em_256f, 3 MUL gates", gf8_v2_mul_setup,
         gf8_v2_mul_prep, gf8_v2_mul_256_run);
WL_PROVE(wl_gf8_v3_lt_192, "gf8_v3_lt_192",
         "GF(2^8) prove, em_192f_v3, less-than of width 12, 1 MUL gate",
         gf8_v3_lt_setup, gf8_v3_lt_prep, gf8_v3_lt_192_run);
WL_PROVE(wl_gf8_v3_aes128_d7, "gf8_v3_aes128_d7",
         "GF(2^8) prove, em_128f_v3, AES-128 d7, secret key",
         gf8_v3_aes128_d7_setup, gf8_v3_aes128_d7_prep, gf8_v3_aes128_d7_run);
WL_PROVE(wl_gf8_v2_aes128_norm, "gf8_v2_aes128_norm",
         "GF(2^8) prove, em_128f, AES-128 norm, secret key",
         gf8_v2_aes128_norm_setup, gf8_v2_aes128_norm_prep,
         gf8_v2_aes128_norm_run);

WL_CALL(wl_krm_segment, "keccak_rm_segment",
        "voleith_keccak_rm_segment_poly, one segment, secret state and tags",
        krm_setup, krm_fill, krm_run);
WL_CALL(wl_op_bitpack_128, "ichor_bitpack_128_5",
        "ichor_bitpack_le32, secret support, opener set 128_5", op_128_5_setup,
        op_prep, op_bitpack_run);
WL_CALL(wl_op_sample_128, "ichor_sample_128_5",
        "ichor_sample_fixed_weight, secret tape, opener set 128_5",
        op_128_5_setup, op_prep, op_sample_run);
WL_CALL(wl_op_sort_128, "ichor_sort_128_5",
        "ichor_sample_sort_ascending, secret indexes, opener set 128_5",
        op_128_5_setup, op_sort_prep, op_sort_run);
WL_CALL(wl_op_bitpack_256, "ichor_bitpack_256_5",
        "ichor_bitpack_le32, secret support, opener set 256_5", op_256_5_setup,
        op_prep, op_bitpack_run);
WL_CALL(wl_op_sample_256, "ichor_sample_256_5",
        "ichor_sample_fixed_weight, secret tape, opener set 256_5",
        op_256_5_setup, op_prep, op_sample_run);
WL_CALL(wl_op_sort_256, "ichor_sort_256_5",
        "ichor_sample_sort_ascending, secret indexes, opener set 256_5",
        op_256_5_setup, op_sort_prep, op_sort_run);
WL_CALL(wl_op_seal, "rs_opener_seal",
        "voleith_rs_opener_seal, secret randomness, opener set 128_5",
        op_seal_setup, op_seal_prep, op_seal_run);
WL_CALL(wl_rsp_gf8_op, "rs_gf8_pack_witness_opener",
        "voleith_rs_pack_witness with the opener, secret support",
        rsp_gf8_op_setup, rsp_prep, rsp_gf8_op_run);
WL_CALL(wl_rsp_bit_op, "rs_bit_pack_witness_opener",
        "voleith_rs_bit_pack_witness with the opener, secret support",
        rsp_bit_op_setup, rsp_prep, rsp_bit_op_run);

WL_CALL(wl_cc_secret, "rs_chunk_cert_witness_secret",
        "voleith_rs_chunk_cert_build_witness_secret_dir, secret chunk index",
        cc_setup, rsp_prep, cc_run);
WL_CALL(wl_ss_lt, "shipshape_witness_lt",
        "voleith_shipshape_witness_gen with the self-check, ASSERT_LT of width "
        "12",
        ss_lt_setup, ss_lt_prep, ss_lt_run);

WL_PROVE(wl_gf16_v3_syn, "gf16_v3_syn",
         "GF(2^16) prove, em_128f_v3, syndrome constraint (t 2, p 7), two "
         "supports of one non-zero syndrome",
         gf16_v3_syn_setup, gf16_v3_syn_prep, gf16_v3_syn_run);
WL_CALL(wl_vole_commit, "vole_commit",
        "voleith_commit, em_128f, no pool, two root seeds", vc_setup, vc_prep,
        vc_run);
WL_CALL(wl_vole_commit_192f, "vole_commit_192f",
        "voleith_commit, em_192f, no pool, two root seeds", vc_192f_setup,
        vc_prep, vc_run);
WL_CALL(wl_vole_commit_256f, "vole_commit_256f",
        "voleith_commit, em_256f, no pool, two root seeds", vc_256f_setup,
        vc_prep, vc_run);
WL_CALL(wl_vole_commit_128s, "vole_commit_128s",
        "voleith_commit, em_128s (k = 12), no pool, two root seeds",
        vc_128s_setup, vc_prep, vc_run);
WL_CALL(wl_ss_merkle, "shipshape_witness_merkle_backend",
        "voleith_shipshape_witness_gen, merkle/path_secret through the "
        "construction backend, secret leaf index 0 / 7",
        ssm_setup, ssm_prep, ssm_run);

/* ----- helpers on a secret position -------------------------------------- */

/*
 * voleith_imt_vt_lookup_nonmember on eight public records and a secret
 * target (for a revocation list, the signer's own leaf).  Record i holds the
 * values with top byte in [0x20 * i, 0x20 * (i + 1)).  Whole calls.
 *
 * imt_lookup_gap:  the targets lie in the gaps of record 0 and of record 6.
 * imt_lookup_byte: both lie in the gap of record 3; one differs from that
 *                  record's value in the most significant byte, the other
 *                  in the least significant byte only.
 */
#define IMT_N 8u
#define IMT_VB 16u
#define IMT_IB 2u

static uint8_t imt_val[IMT_N][IMT_VB], imt_next[IMT_N][IMT_VB];
static uint8_t imt_idx[IMT_N][IMT_IB];
static voleith_imt_record_t imt_rec[IMT_N];
static uint8_t imt_target[IMT_VB];
static uint8_t imt_path[3u * 64u];
static size_t imt_want;

static void
imt_setup(void)
{
    for (unsigned int i = 0; i < IMT_N; i++) {
        memset(imt_val[i], 0, IMT_VB);
        memset(imt_next[i], 0, IMT_VB);
        imt_val[i][IMT_VB - 1u] = (uint8_t)(i * 0x20u);
        if (i + 1u < IMT_N)
            imt_next[i][IMT_VB - 1u] = (uint8_t)((i + 1u) * 0x20u);
        else
            memset(imt_next[i], 0xff, IMT_VB);
        imt_idx[i][0] = (uint8_t)((i + 1u) % IMT_N);
        imt_idx[i][1] = 0;
        imt_rec[i].value = imt_val[i];
        imt_rec[i].next_value = imt_next[i];
        imt_rec[i].next_index = imt_idx[i];
    }
}

static void
imt_gap_prep(int cls)
{
    wl_fill(imt_target, IMT_VB, 0x452821e638d01377ULL);
    imt_target[IMT_VB - 1u] = cls ? 0xd0u : 0x10u;
    imt_want = cls ? 6u : 0u;
}

static void
imt_byte_prep(int cls)
{
    memset(imt_target, 0, IMT_VB);
    if (cls) {
        imt_target[IMT_VB - 1u] = 0x60u;
        imt_target[0] = 0x01u;
    } else {
        imt_target[IMT_VB - 1u] = 0x70u;
    }
    imt_want = 3u;
}

static int
imt_run(void)
{
    size_t adj = IMT_N;
    int rc = voleith_imt_vt_lookup_nonmember(&voleith_node_hash_aes_dm_norm,
                                             imt_rec, IMT_N, IMT_VB, IMT_IB,
                                             imt_target, &adj, imt_path);

    wb_sink ^= imt_path[0];
    return (rc == 0 && adj == imt_want) ? 0 : -1;
}

/*
 * The sibling path of a secret leaf index in a tree of eight leaves: index
 * 0 against 7, so every direction bit differs.  Whole calls.  The record
 * shows branches and loop counts, not the address a sibling is read from:
 * that the sibling is selected under a mask is established by source review
 * (voleith_ct_select_node, core/ct_mask.h).
 */
#define MKP_N 8u

static uint8_t mkp_leaves[MKP_N * 64u], mkp_sib[3u * 64u];
static size_t mkp_index;

static void
mkp_setup(void)
{
    wl_fill(mkp_leaves, sizeof(mkp_leaves), 0xbe5466cf34e90c6cULL);
}

static void
mkp_prep(int cls)
{
    mkp_index = cls ? MKP_N - 1u : 0u;
}

static int
mkp_gf8_run(void)
{
    int rc = voleith_merkle_vt_compute_path(
        &voleith_node_hash_aes_dm_norm, mkp_leaves, MKP_N, mkp_index, mkp_sib);

    wb_sink ^= mkp_sib[0];
    return rc;
}

static int
mkp_bit_run(void)
{
    int rc = voleith_merkle_bit_vt_compute_path(
        &voleith_node_hash_bit_shake128_256, mkp_leaves, MKP_N, mkp_index,
        mkp_sib);

    wb_sink ^= mkp_sib[0];
    return rc;
}

/* ----- the opener's verify on a right and on a wrong support -------------- */

/*
 * voleith_rs_opener_argus_verify and voleith_rs_opener_shake_verify on one
 * public (M, s, tag_ct, id) and two supports: class 0 is the support the tag
 * was made from (the call returns OK), class 1 another valid support (the
 * syndrome does not match: ESYNDROME).  The status is the answer the header
 * says must not become an openability oracle, so the two calls must execute
 * the same instructions.  Whole calls, set 128_5, a 16-byte id.
 */
#define OPV_ID 16u

static uint8_t *opv_m;
static uint8_t opv_s[OP_S_MAX], opv_ct_argus[OPV_ID], opv_ct_shake[OPV_ID];
static uint8_t opv_id[OPV_ID];
static int opv_want;

static void
opv_setup(void)
{
    uint8_t k[32], pad[OPV_ID];
    size_t len;

    op_setup(VOLEITH_RS_OPENER_ARGUS_SET_128_5);
    opv_m = op_public_key(op_params, &len);
    for (size_t i = 0; i < OPV_ID; i++)
        opv_id[i] = (uint8_t)(0xc0u + i);
    if (voleith_rs_opener_argus_syndrome(op_params, opv_s, opv_m,
                                         op_support[0]) != 0 ||
        voleith_rs_opener_argus_kdf(op_params, k, op_params->prim_default,
                                    op_support[0]) != 0 ||
        voleith_rs_opener_argus_dem_pad(op_params, pad, OPV_ID, k) != 0)
        abort();
    for (size_t i = 0; i < OPV_ID; i++)
        opv_ct_argus[i] = (uint8_t)(opv_id[i] ^ pad[i]);
    if (voleith_rs_opener_shake_keystream(op_params, pad, OPV_ID,
                                          op_support[0]) != 0)
        abort();
    for (size_t i = 0; i < OPV_ID; i++)
        opv_ct_shake[i] = (uint8_t)(opv_id[i] ^ pad[i]);
}

static void
opv_prep(int cls)
{
    memcpy(op_cur, op_support[cls], sizeof(op_cur));
    opv_want = cls ? VOLEITH_RS_OPENER_ESYNDROME : VOLEITH_RS_OPENER_OK;
}

static int
opv_argus_run(void)
{
    int rc = voleith_rs_opener_argus_verify(
        op_params, opv_m, opv_s, opv_ct_argus, op_params->prim_default, op_cur,
        opv_id, OPV_ID);

    wb_sink ^= (uint8_t)rc;
    return rc == opv_want ? 0 : -1;
}

static int
opv_shake_run(void)
{
    int rc = voleith_rs_opener_shake_verify(
        op_params, opv_m, opv_s, opv_ct_shake, op_cur, opv_id, OPV_ID);

    wb_sink ^= (uint8_t)rc;
    return rc == opv_want ? 0 : -1;
}

/* ----- the evaluators on a witness that does not satisfy the circuit ------ */

/*
 * Sixteen witness wires, each asserted zero, in the three fields.  Class 0
 * violates the first constraint, class 1 the last one; the evaluator must
 * return 0 for both after the same instructions.  Whole calls of
 * voleith_circuit_eval, voleith_gf8_circuit_eval, voleith_gf16_circuit_eval.
 */
#define EVF_N 16u

static voleith_circuit_t *evf_bit_circuit;
static voleith_gf8_circuit_t *evf_gf8_circuit;
static voleith_gf16_circuit_t *evf_gf16_circuit;
static uint8_t evf_bit_witness[EVF_N / 8u], evf_gf8_witness[EVF_N];
static voleith_gf16_t evf_gf16_witness[EVF_N];

static void
evf_setup(void)
{
    voleith_circuit_t *cb = voleith_circuit_new();
    voleith_gf8_circuit_t *c8 = voleith_gf8_circuit_new();
    voleith_gf16_circuit_t *c16 = voleith_gf16_circuit_new();

    for (unsigned int i = 0; i < EVF_N; i++) {
        voleith_circuit_assert_zero(cb, voleith_circuit_add_witness(cb));
        voleith_gf8_assert_zero(c8, voleith_gf8_add_witness(c8));
        voleith_gf16_assert_zero(c16, voleith_gf16_add_witness(c16));
    }
    if (!voleith_circuit_ok(cb) || !voleith_gf8_circuit_ok(c8) ||
        !voleith_gf16_circuit_ok(c16))
        abort();
    evf_bit_circuit = cb;
    evf_gf8_circuit = c8;
    evf_gf16_circuit = c16;
}

static void
evf_prep(int cls)
{
    unsigned int at = cls ? EVF_N - 1u : 0u;

    memset(evf_bit_witness, 0, sizeof(evf_bit_witness));
    memset(evf_gf8_witness, 0, sizeof(evf_gf8_witness));
    memset(evf_gf16_witness, 0, sizeof(evf_gf16_witness));
    evf_bit_witness[at / 8u] = (uint8_t)(1u << (at % 8u));
    evf_gf8_witness[at] = 0x53;
    evf_gf16_witness[at] = 0x1234;
}

static int
evf_bit_run(void)
{
    static uint8_t vals[(EVF_N + 7u) / 8u];

    return voleith_circuit_eval(evf_bit_circuit, evf_bit_witness, NULL, vals);
}

static int
evf_gf8_run(void)
{
    static uint8_t vals[EVF_N];

    return voleith_gf8_circuit_eval(evf_gf8_circuit, evf_gf8_witness, NULL,
                                    vals);
}

static int
evf_gf16_run(void)
{
    static voleith_gf16_t vals[EVF_N];

    return voleith_gf16_circuit_eval(evf_gf16_circuit, evf_gf16_witness, NULL,
                                     vals);
}

WL_CALL(wl_imt_gap, "imt_lookup_gap",
        "voleith_imt_vt_lookup_nonmember, secret target in the gap of record 0 "
        "/ record 6 of 8",
        imt_setup, imt_gap_prep, imt_run);
WL_CALL(wl_imt_byte, "imt_lookup_byte",
        "voleith_imt_vt_lookup_nonmember, same gap, target differs from the "
        "record in the top / the bottom byte",
        imt_setup, imt_byte_prep, imt_run);
WL_CALL(wl_mkp_gf8, "merkle_path",
        "voleith_merkle_vt_compute_path, aes-dm-norm, 8 leaves, secret index 0 "
        "/ 7",
        mkp_setup, mkp_prep, mkp_gf8_run);
WL_CALL(wl_mkp_bit, "merkle_bit_path",
        "voleith_merkle_bit_vt_compute_path, shake128-256, 8 leaves, secret "
        "index 0 / 7",
        mkp_setup, mkp_prep, mkp_bit_run);
WL_CALL(wl_opv_argus, "opener_verify_argus",
        "voleith_rs_opener_argus_verify, set 128_5, right support (OK) / "
        "another support (ESYNDROME)",
        opv_setup, opv_prep, opv_argus_run);
WL_CALL(wl_opv_shake, "opener_verify_shake",
        "voleith_rs_opener_shake_verify, set 128_5, right support (OK) / "
        "another support (ESYNDROME)",
        opv_setup, opv_prep, opv_shake_run);
WL_CALL(wl_evf_bit, "eval_fail_bit",
        "voleith_circuit_eval, 16 zero constraints, the first / the last one "
        "violated",
        evf_setup, evf_prep, evf_bit_run);
WL_CALL(wl_evf_gf8, "eval_fail_gf8",
        "voleith_gf8_circuit_eval, 16 zero constraints, the first / the last "
        "one violated",
        evf_setup, evf_prep, evf_gf8_run);
WL_CALL(wl_evf_gf16, "eval_fail_gf16",
        "voleith_gf16_circuit_eval, 16 zero constraints, the first / the last "
        "one violated",
        evf_setup, evf_prep, evf_gf16_run);

const ct_workload_t *const ct_workloads[] = {
    &wl_bit_v2_and,
    &wl_bit_v3_lt,
    &wl_bit_v3_syn,
    &wl_gf8_v2_mul,
    &wl_gf8_v3_lt,
    &wl_gf8_v3_syn,
    &wl_gf16_v2_mul,
    &wl_bit_v2_and_192,
    &wl_bit_v3_lt_256,
    &wl_gf8_v2_mul_256,
    &wl_gf8_v3_lt_192,
    &wl_gf8_v3_aes128_d7,
    &wl_gf8_v2_aes128_norm,
    &wl_wb_grostl256_norm,
    &wl_wb_aes128_norm,
    &wl_wb_aes128_d7,
    &wl_wb_rlnc_cert,
    &wl_krm_segment,
    &wl_op_bitpack_128,
    &wl_op_sample_128,
    &wl_op_sort_128,
    &wl_op_bitpack_256,
    &wl_op_sample_256,
    &wl_op_sort_256,
    &wl_op_seal,
    &wl_rsp_bit,
    &wl_rsp_gf8,
    &wl_rsp_mbit,
    &wl_rsp_mgf8,
    &wl_rsp_bit_op,
    &wl_rsp_gf8_op,
    &wl_cc_secret,
    &wl_ss_lt,
    &wl_gf16_v3_syn,
    &wl_vole_commit,
    &wl_vole_commit_192f,
    &wl_vole_commit_256f,
    &wl_vole_commit_128s,
    &wl_ss_merkle,
    &wl_imt_gap,
    &wl_imt_byte,
    &wl_mkp_gf8,
    &wl_mkp_bit,
    &wl_opv_argus,
    &wl_opv_shake,
    &wl_evf_bit,
    &wl_evf_gf8,
    &wl_evf_gf16,
    NULL,
};
