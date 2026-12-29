/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * test_builder_alloc_fail.c - a circuit builder that returns void and does not
 * add its relation must clear the circuit's ok flag, and a builder that
 * returns a layout must not return 0 for a circuit that is not ok.
 *
 * Prove and verify refuse a circuit whose ok flag is cleared.  A builder that
 * stops early and leaves the flag set hands its caller a circuit that reports
 * ok and lacks the relation: a verifier that built it would check less than it
 * believes.  The builders covered here are the ones that return void and can
 * stop for a reason of their own, a failed scratch allocation or an invalid
 * argument.
 *
 * Two kinds of check:
 *
 *   1. Allocation sweep.  For n = 0, 1, 2, ... the n-th heap allocation made
 *      during the build is forced to fail (malloc, calloc and realloc return
 *      NULL once) and the circuit must then report not ok.  The sweep ends at
 *      the first n the build does not reach, where the build ran unharmed and
 *      the circuit must report ok.  This covers every allocation the build
 *      makes, the builder's scratch buffers and the circuit's own tables alike.
 *
 *   2. Invalid arguments.  A NULL array, a zero count, an unknown function,
 *      an oversized input, a length that is not a whole number of bytes or a
 *      message shorter than what it must hold must leave the circuit not ok.
 *      Each such case has a control with valid arguments.
 *
 *   3. Layout builders (GF(2^8) ring signature, membership, chunk
 *      certificate).  These return int and fill a layout whose totals are
 *      read from the circuit's wire counts; the witness packers then write
 *      regions sized by formula.  A build that returns 0 on a circuit a
 *      failed allocation left short gives a layout smaller than what the
 *      packer writes.  The sweep fails one allocation, and then every
 *      allocation from the n-th on, and requires: return 0 implies the
 *      circuit is ok.
 *
 *   4. Witness-side sweeps.  The KDF, node-hash and DEM witness builders and
 *      the two composable ring-signature packers, each with its n-th
 *      allocation failed: the call must return an error.  A packer that
 *      dropped the result of a builder it calls would return 0 here.
 *
 * The allocator is intercepted with the linker's --wrap mechanism (GNU ld; the
 * CMake target is gated to non-Apple hosts, like test_threading_alloc).  Only
 * the library's and this file's own allocation calls are redirected, not the
 * C library's internal ones, and a failure is injected only while a build is
 * running.
 *
 *   4. A witness builder that allocates (the Grostl-256 opener KDF) returns
 *      an error when its allocation fails and writes nothing.
 */

#include "aes_cmac_circuit.h"
#include "aes_cmac_d7_gf8_circuit.h"
#include "aes_cmac_norm_gf8_circuit.h"
#include "circuit.h"
#include "gf16_circuit.h"
#include "gf8_circuit.h"
#include "field16.h"
#include "kdf_ctr_cmac_circuit.h"
#include "kdf_ctr_cmac_d7_gf8_circuit.h"
#include "kdf_ctr_cmac_norm_gf8_circuit.h"
#include "keccak_circuit.h"
#include "keccak_sponge_circuit.h"
#include "node_hash_bit_vt.h"
#include "node_hash_vt.h"
#include "permutation_gf16_circuit.h"
#include "proof.h"
#include "rlnc_confidential_gf16_circuit.h"
#include "rlnc_gf16_cert_circuit.h"
#include "rlnc_gf16_circuit.h"
#include "rs_chunk_cert_circuit.h"
#include "rs_bit.h"
#include "rs_bit_circuit.h"
#include "rs_gf8.h"
#include "rs_gf8_circuit.h"
#include "rs_membership_gf8.h"
#include "rs_membership_gf8_circuit.h"
#include "rs_opener_dem_shake_bit.h"
#include "rs_opener_gf8_circuit.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* The real allocators, provided by the linker under --wrap. */
extern void *__real_malloc(size_t);
extern void *__real_calloc(size_t, size_t);
extern void *__real_realloc(void *, size_t);

/* Allocation to fail, counted from 0 while armed; -1 when not armed.  With
 * g_fail_from set, every allocation from that one on fails. */
static long g_fail_at = -1;
static long g_seen = 0;
static int g_fired = 0;
static int g_fail_from = 0;

static int
inject(void)
{
    if (g_fail_at < 0)
        return 0;
    if (g_fail_from ? g_seen++ < g_fail_at : g_seen++ != g_fail_at)
        return 0;
    g_fired = 1;
    return 1;
}

void *
__wrap_malloc(size_t n)
{
    if (inject())
        return NULL;
    return __real_malloc(n);
}

void *
__wrap_calloc(size_t n, size_t sz)
{
    if (inject())
        return NULL;
    return __real_calloc(n, sz);
}

void *
__wrap_realloc(void *p, size_t n)
{
    if (inject())
        return NULL;
    return __real_realloc(p, n);
}

static void
arm(long n)
{
    g_seen = 0;
    g_fired = 0;
    g_fail_from = 0;
    g_fail_at = n;
}

/* Fail every allocation from the n-th on. */
static void
arm_from(long n)
{
    arm(n);
    g_fail_from = 1;
}

/* Stop injecting; returns 1 if the armed failure was delivered. */
static int
disarm(void)
{
    g_fail_at = -1;
    return g_fired;
}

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

/* Upper bound on the allocations of one build; a sweep that reaches it has
 * not terminated and fails. */
#define SWEEP_MAX 100000L

typedef void (*bit_build_fn)(voleith_circuit_t *);
typedef void (*gf16_build_fn)(voleith_gf16_circuit_t *);

/* ================================================================
 * GF(2) builds.  Scratch arrays are on the stack so that every heap
 * allocation in the armed region is the library's.
 * ================================================================ */

static void
build_keccak_f1600(voleith_circuit_t *c)
{
    voleith_keccak_f1600_circuit(c);
}

static void
build_keccak_perm(voleith_circuit_t *c)
{
    voleith_wire_id in[VOLEITH_KECCAK_STATE_BITS];
    voleith_wire_id out[VOLEITH_KECCAK_STATE_BITS];
    size_t i;

    for (i = 0; i < VOLEITH_KECCAK_STATE_BITS; i++)
        in[i] = voleith_circuit_add_witness(c);
    voleith_keccak_f1600_perm_circuit(c, in, out);
}

#define SPONGE_MSG_BITS 64u
#define SPONGE_OUT_BITS 256u

static void
build_sponge(voleith_circuit_t *c)
{
    voleith_wire_id msg[SPONGE_MSG_BITS];
    voleith_wire_id out[SPONGE_OUT_BITS];
    size_t i;

    for (i = 0; i < SPONGE_MSG_BITS; i++)
        msg[i] = voleith_circuit_add_witness(c);
    voleith_keccak_sponge_circuit(c, VOLEITH_KECCAK_SHAKE128, msg,
                                  SPONGE_MSG_BITS, out, SPONGE_OUT_BITS);
}

#define NH_LEAF_BITS 128u

static void
build_node_hash_leaf(voleith_circuit_t *c)
{
    const voleith_node_hash_bit_vt *vt = &voleith_node_hash_bit_shake128_256;
    voleith_wire_id leaf[NH_LEAF_BITS];
    voleith_wire_id out[VOLEITH_NODE_HASH_BIT_VT_MAX_NODE_BYTES * 8u];
    size_t i;

    for (i = 0; i < NH_LEAF_BITS; i++)
        leaf[i] = voleith_circuit_add_witness(c);
    vt->leaf_circuit(c, leaf, NH_LEAF_BITS, out);
}

static void
build_node_hash_inode(voleith_circuit_t *c)
{
    const voleith_node_hash_bit_vt *vt = &voleith_node_hash_bit_shake128_256;
    voleith_wire_id left[VOLEITH_NODE_HASH_BIT_VT_MAX_NODE_BYTES * 8u];
    voleith_wire_id right[VOLEITH_NODE_HASH_BIT_VT_MAX_NODE_BYTES * 8u];
    voleith_wire_id out[VOLEITH_NODE_HASH_BIT_VT_MAX_NODE_BYTES * 8u];
    size_t i;

    for (i = 0; i < vt->node_bytes * 8u; i++) {
        left[i] = voleith_circuit_add_witness(c);
        right[i] = voleith_circuit_add_witness(c);
    }
    vt->inode_circuit(c, left, right, out);
}

#define DEM_T 2u
#define DEM_IDX_BITS 4u
#define DEM_MSG_BYTES 1u /* ceil(DEM_T * DEM_IDX_BITS / 8) */
#define DEM_ID_LEN 4u

static const uint8_t dem_ds_iv[16] = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05,
                                      0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b,
                                      0x0c, 0x0d, 0x0e, 0x0f};

static void
build_opener_dem(voleith_circuit_t *c)
{
    voleith_wire_id idx[DEM_T * DEM_IDX_BITS];
    voleith_wire_id id[DEM_ID_LEN * 8u];
    voleith_wire_id ct[DEM_ID_LEN * 8u];
    size_t i;

    for (i = 0; i < DEM_T * DEM_IDX_BITS; i++)
        idx[i] = voleith_circuit_add_witness(c);
    for (i = 0; i < DEM_ID_LEN * 8u; i++) {
        id[i] = voleith_circuit_add_witness(c);
        ct[i] = voleith_circuit_add_instance(c);
    }
    voleith_rs_opener_dem_shake_bit(c, VOLEITH_KECCAK_SHAKE128, dem_ds_iv,
                                    sizeof(dem_ds_iv), idx, DEM_T, DEM_IDX_BITS,
                                    DEM_MSG_BYTES, id, ct, DEM_ID_LEN);
}

/* ================================================================
 * GF(2^16) builds.
 * ================================================================ */

#define PERM_N 8u
#define PERM_S 17u /* voleith_perm_gf16_n_switches(8) */

static void
build_perm(voleith_gf16_circuit_t *c)
{
    voleith_gf16_wire_id in[PERM_N], out[PERM_N], ctrl[PERM_S];
    size_t i;

    for (i = 0; i < PERM_N; i++)
        in[i] = voleith_gf16_add_witness(c);
    for (i = 0; i < PERM_S; i++)
        ctrl[i] = voleith_gf16_add_witness(c);
    voleith_perm_gf16_circuit(c, in, ctrl, out, PERM_N);
}

#define CONF_M 2u
#define CONF_L 2u
#define CONF_S 17u /* S(CONF_M * CONF_L * VOLEITH_RLNC_CONFIDENTIAL_GF16_T) */

static const voleith_gf16_t conf_source[CONF_M * CONF_L] = {0x1234, 0x00ff,
                                                            0xbeef, 0x0001};

static void
build_confidential(voleith_gf16_circuit_t *c)
{
    voleith_gf16_wire_id coeff[CONF_M * CONF_M], coeff_inv[CONF_M * CONF_M];
    voleith_gf16_wire_id ctrl[CONF_S], data[CONF_M * CONF_L];
    size_t i;

    for (i = 0; i < CONF_M * CONF_M; i++)
        coeff[i] = voleith_gf16_add_witness(c);
    for (i = 0; i < CONF_M * CONF_M; i++)
        coeff_inv[i] = voleith_gf16_add_witness(c);
    for (i = 0; i < CONF_S; i++)
        ctrl[i] = voleith_gf16_add_witness(c);
    for (i = 0; i < CONF_M * CONF_L; i++)
        data[i] = voleith_gf16_add_instance(c);
    voleith_rlnc_confidential_gf16_circuit(c, conf_source, coeff, coeff_inv,
                                           ctrl, data, CONF_M, CONF_L);
}

/* ================================================================
 * Allocation sweeps
 * ================================================================ */

static void
sweep_bit(const char *name, bit_build_fn build)
{
    char label[160];
    long n, sites = 0, missed = 0;
    int ended = 0;

    for (n = 0; n < SWEEP_MAX && !ended; n++) {
        voleith_circuit_t *c = voleith_circuit_new();
        int fired, ok;

        if (c == NULL)
            break;
        arm(n);
        build(c);
        fired = disarm();
        ok = voleith_circuit_ok(c);
        voleith_circuit_free(c);

        if (fired) {
            sites++;
            if (ok)
                missed++;
        } else {
            snprintf(label, sizeof(label), "%s: a build with no failure is ok",
                     name);
            check(label, ok == 1);
            ended = 1;
        }
    }

    printf("  %s: %ld allocations, %ld left the circuit ok\n", name, sites,
           missed);
    snprintf(label, sizeof(label), "%s: the sweep reached the end", name);
    check(label, ended && sites > 0);
    snprintf(label, sizeof(label),
             "%s: every failed allocation clears the ok flag", name);
    check(label, missed == 0);
}

static void
sweep_gf16(const char *name, gf16_build_fn build)
{
    char label[160];
    long n, sites = 0, missed = 0;
    int ended = 0;

    for (n = 0; n < SWEEP_MAX && !ended; n++) {
        voleith_gf16_circuit_t *c = voleith_gf16_circuit_new();
        int fired, ok;

        if (c == NULL)
            break;
        arm(n);
        build(c);
        fired = disarm();
        ok = voleith_gf16_circuit_ok(c);
        voleith_gf16_circuit_free(c);

        if (fired) {
            sites++;
            if (ok)
                missed++;
        } else {
            snprintf(label, sizeof(label), "%s: a build with no failure is ok",
                     name);
            check(label, ok == 1);
            ended = 1;
        }
    }

    printf("  %s: %ld allocations, %ld left the circuit ok\n", name, sites,
           missed);
    snprintf(label, sizeof(label), "%s: the sweep reached the end", name);
    check(label, ended && sites > 0);
    snprintf(label, sizeof(label),
             "%s: every failed allocation clears the ok flag", name);
    check(label, missed == 0);
}

/* ================================================================
 * GF(2^8) builders that return int and fill a layout.
 * ================================================================ */

typedef int (*gf8_layout_build_fn)(voleith_gf8_circuit_t *);

static int
build_rs(voleith_gf8_circuit_t *c)
{
    voleith_rs_config_t cfg;
    voleith_rs_layout_t layout;

    memset(&cfg, 0, sizeof(cfg));
    cfg.membership.tree_hash = &voleith_node_hash_aes_dm_norm;
    cfg.membership.sk_bytes = 16;
    cfg.membership.depth_m = 1;
    return voleith_rs_build_circuit(c, &cfg, &voleith_params_em_128f, &layout);
}

static int
build_rs_membership(voleith_gf8_circuit_t *c)
{
    voleith_rs_membership_config_t cfg;
    voleith_rs_membership_layout_t layout;

    memset(&cfg, 0, sizeof(cfg));
    cfg.tree_hash = &voleith_node_hash_aes_dm_norm;
    cfg.sk_bytes = 16;
    cfg.depth_m = 1;
    cfg.depth_r = 1;
    return voleith_rs_membership_build_circuit(c, &cfg, &layout);
}

static int
build_chunk_cert(voleith_gf8_circuit_t *c)
{
    voleith_rs_chunk_cert_layout_t layout;

    return voleith_rs_chunk_cert_build_circuit(
        c, &voleith_params_em_128f, VOLEITH_RS_CR_128, NULL, 4, 1, &layout);
}

static int
build_chunk_cert_secret_dir(voleith_gf8_circuit_t *c)
{
    voleith_rs_chunk_cert_layout_t layout;

    return voleith_rs_chunk_cert_build_circuit_secret_dir(
        c, &voleith_params_em_128f, VOLEITH_RS_CR_128, NULL, 4, &layout);
}

/*
 * from = 0: the n-th allocation fails.  from = 1: every allocation from the
 * n-th on fails.  In both, a build that returns 0 must leave the circuit ok.
 */
static void
sweep_gf8_layout(const char *name, gf8_layout_build_fn build, int from)
{
    const char *mode = from ? "all from n on" : "one allocation";
    char label[200];
    long n, sites = 0, missed = 0;
    int ended = 0;

    for (n = 0; n < SWEEP_MAX && !ended; n++) {
        voleith_gf8_circuit_t *c = voleith_gf8_circuit_new();
        int fired, ok, rc;

        if (c == NULL)
            break;
        if (from)
            arm_from(n);
        else
            arm(n);
        rc = build(c);
        fired = disarm();
        ok = voleith_gf8_circuit_ok(c);
        voleith_gf8_circuit_free(c);

        if (fired) {
            sites++;
            if (rc == 0 && !ok)
                missed++;
        } else {
            snprintf(label, sizeof(label),
                     "%s (%s): a build with no failure returns 0 and is ok",
                     name, mode);
            check(label, rc == 0 && ok == 1);
            ended = 1;
        }
    }

    printf("  %s (%s): %ld allocations, %ld returned 0 with the circuit not "
           "ok\n",
           name, mode, sites, missed);
    snprintf(label, sizeof(label), "%s (%s): the sweep reached the end", name,
             mode);
    check(label, ended && sites > 0);
    snprintf(label, sizeof(label),
             "%s (%s): a build that returns 0 leaves the circuit ok", name,
             mode);
    check(label, missed == 0);
}

static void
test_layout_builders(void)
{
    printf("layout builders\n");
    for (int from = 0; from < 2; from++) {
        sweep_gf8_layout("rs_build_circuit", build_rs, from);
        sweep_gf8_layout("rs_membership_build_circuit", build_rs_membership,
                         from);
        sweep_gf8_layout("rs_chunk_cert_build_circuit", build_chunk_cert, from);
        sweep_gf8_layout("rs_chunk_cert_build_circuit_secret_dir",
                         build_chunk_cert_secret_dir, from);
    }
}

static void
test_allocation_sweeps(void)
{
    printf("allocation sweeps\n");
    sweep_bit("keccak_f1600_circuit", build_keccak_f1600);
    sweep_bit("keccak_f1600_perm_circuit", build_keccak_perm);
    sweep_bit("keccak_sponge_circuit", build_sponge);
    sweep_bit("node hash (SHAKE128-256) leaf", build_node_hash_leaf);
    sweep_bit("node hash (SHAKE128-256) inode", build_node_hash_inode);
    sweep_bit("rs_opener_dem_shake_bit", build_opener_dem);
    sweep_gf16("perm_gf16_circuit", build_perm);
    sweep_gf16("rlnc_confidential_gf16_circuit", build_confidential);
}

/* ================================================================
 * Invalid arguments
 * ================================================================ */

static int
all_invalid(const voleith_wire_id *w, size_t n)
{
    size_t i;

    for (i = 0; i < n; i++)
        if (w[i] != VOLEITH_WIRE_ID_INVALID)
            return 0;
    return 1;
}

static void
test_invalid_arguments_bit(void)
{
    voleith_wire_id in[VOLEITH_KECCAK_STATE_BITS];
    voleith_wire_id out[VOLEITH_KECCAK_STATE_BITS];
    voleith_wire_id key[128], kdf_out[128];
    voleith_circuit_t *c;
    size_t i;

    printf("invalid arguments, GF(2)\n");

    /* Keccak-f[1600] permutation: NULL input. */
    c = voleith_circuit_new();
    memset(out, 0, sizeof(out));
    voleith_keccak_f1600_perm_circuit(c, NULL, out);
    check("perm: NULL in clears the ok flag", voleith_circuit_ok(c) == 0);
    check("perm: NULL in gives invalid output ids",
          all_invalid(out, VOLEITH_KECCAK_STATE_BITS));
    voleith_circuit_free(c);

    c = voleith_circuit_new();
    for (i = 0; i < VOLEITH_KECCAK_STATE_BITS; i++)
        in[i] = voleith_circuit_add_witness(c);
    voleith_keccak_f1600_perm_circuit(c, in, NULL);
    check("perm: NULL out clears the ok flag", voleith_circuit_ok(c) == 0);
    voleith_circuit_free(c);

    /* Sponge: NULL message, a bit count that is not a byte multiple, no
     * output, an unknown function. */
    c = voleith_circuit_new();
    memset(out, 0, sizeof(out));
    voleith_keccak_sponge_circuit(c, VOLEITH_KECCAK_SHAKE128, NULL, 64u, out,
                                  256u);
    check("sponge: NULL msg clears the ok flag", voleith_circuit_ok(c) == 0);
    check("sponge: NULL msg gives invalid output ids", all_invalid(out, 256u));
    voleith_circuit_free(c);

    c = voleith_circuit_new();
    for (i = 0; i < 64u; i++)
        in[i] = voleith_circuit_add_witness(c);
    voleith_keccak_sponge_circuit(c, VOLEITH_KECCAK_SHAKE128, in, 63u, out,
                                  256u);
    check("sponge: msg_bits 63 clears the ok flag", voleith_circuit_ok(c) == 0);
    voleith_circuit_free(c);

    c = voleith_circuit_new();
    for (i = 0; i < 64u; i++)
        in[i] = voleith_circuit_add_witness(c);
    voleith_keccak_sponge_circuit(c, VOLEITH_KECCAK_SHAKE128, in, 64u, out, 0u);
    check("sponge: out_bits 0 clears the ok flag", voleith_circuit_ok(c) == 0);
    voleith_circuit_free(c);

    c = voleith_circuit_new();
    for (i = 0; i < 64u; i++)
        in[i] = voleith_circuit_add_witness(c);
    memset(out, 0, sizeof(out));
    voleith_keccak_sponge_circuit(c, (voleith_keccak_fn_t)99, in, 64u, out,
                                  256u);
    check("sponge: unknown fn clears the ok flag", voleith_circuit_ok(c) == 0);
    check("sponge: unknown fn gives invalid output ids",
          all_invalid(out, 256u));
    voleith_circuit_free(c);

    /* Opener DEM: NULL ciphertext wires, t = 0. */
    c = voleith_circuit_new();
    for (i = 0; i < DEM_T * DEM_IDX_BITS + DEM_ID_LEN * 8u; i++)
        in[i] = voleith_circuit_add_witness(c);
    voleith_rs_opener_dem_shake_bit(c, VOLEITH_KECCAK_SHAKE128, dem_ds_iv,
                                    sizeof(dem_ds_iv), in, DEM_T, DEM_IDX_BITS,
                                    DEM_MSG_BYTES, in + DEM_T * DEM_IDX_BITS,
                                    NULL, DEM_ID_LEN);
    check("opener DEM: NULL ct wires clears the ok flag",
          voleith_circuit_ok(c) == 0);
    voleith_circuit_free(c);

    c = voleith_circuit_new();
    for (i = 0; i < DEM_T * DEM_IDX_BITS + 2u * DEM_ID_LEN * 8u; i++)
        in[i] = voleith_circuit_add_witness(c);
    voleith_rs_opener_dem_shake_bit(
        c, VOLEITH_KECCAK_SHAKE128, dem_ds_iv, sizeof(dem_ds_iv), in, 0u,
        DEM_IDX_BITS, DEM_MSG_BYTES, in + DEM_T * DEM_IDX_BITS,
        in + DEM_T * DEM_IDX_BITS + DEM_ID_LEN * 8u, DEM_ID_LEN);
    check("opener DEM: t = 0 clears the ok flag", voleith_circuit_ok(c) == 0);
    voleith_circuit_free(c);

    /* KDF: a fixed input above the builder's message limit.  The builder
     * returns before it reads fixed_input, so a short array is enough. */
    c = voleith_circuit_new();
    for (i = 0; i < 128u; i++)
        key[i] = voleith_circuit_add_witness(c);
    memset(kdf_out, 0, sizeof(kdf_out));
    voleith_kdf_ctr_cmac_circuit(c, key, 128u, in, (size_t)1u << 30, kdf_out,
                                 128u);
    check("KDF: oversized fixed input clears the ok flag",
          voleith_circuit_ok(c) == 0);
    check("KDF: oversized fixed input gives invalid output ids",
          all_invalid(kdf_out, 128u));
    voleith_circuit_free(c);

    /* KDF: a fixed input that is not a whole number of bytes, a key length
     * that is neither 128 nor 256.  Control: 64 bits under a 128-bit key. */
    c = voleith_circuit_new();
    for (i = 0; i < 128u; i++)
        key[i] = voleith_circuit_add_witness(c);
    for (i = 0; i < 64u; i++)
        in[i] = voleith_circuit_add_witness(c);
    memset(kdf_out, 0, sizeof(kdf_out));
    voleith_kdf_ctr_cmac_circuit(c, key, 128u, in, 60u, kdf_out, 128u);
    check("KDF: fixed_input_bits 60 clears the ok flag",
          voleith_circuit_ok(c) == 0);
    check("KDF: fixed_input_bits 60 gives invalid output ids",
          all_invalid(kdf_out, 128u));
    voleith_circuit_free(c);

    c = voleith_circuit_new();
    for (i = 0; i < 256u; i++)
        in[i] = voleith_circuit_add_witness(c);
    memset(kdf_out, 0, sizeof(kdf_out));
    voleith_kdf_ctr_cmac_circuit(c, in, 192u, in + 192, 64u, kdf_out, 128u);
    check("KDF: key_bits 192 clears the ok flag", voleith_circuit_ok(c) == 0);
    check("KDF: key_bits 192 gives invalid output ids",
          all_invalid(kdf_out, 128u));
    voleith_circuit_free(c);

    c = voleith_circuit_new();
    for (i = 0; i < 128u; i++)
        key[i] = voleith_circuit_add_witness(c);
    for (i = 0; i < 64u; i++)
        in[i] = voleith_circuit_add_witness(c);
    voleith_kdf_ctr_cmac_circuit(c, key, 128u, in, 64u, kdf_out, 128u);
    check("KDF: control (64-bit fixed input, 128-bit key) is ok",
          voleith_circuit_ok(c) == 1);
    voleith_circuit_free(c);

    /* AES-CMAC, called directly: the same two arguments. */
    c = voleith_circuit_new();
    for (i = 0; i < 128u; i++)
        key[i] = voleith_circuit_add_witness(c);
    for (i = 0; i < 64u; i++)
        in[i] = voleith_circuit_add_witness(c);
    memset(kdf_out, 0, sizeof(kdf_out));
    voleith_aes_cmac_circuit(c, key, 128u, in, 60u, kdf_out);
    check("CMAC: message_bits 60 clears the ok flag",
          voleith_circuit_ok(c) == 0);
    check("CMAC: message_bits 60 gives invalid tag ids",
          all_invalid(kdf_out, 128u));
    voleith_circuit_free(c);

    c = voleith_circuit_new();
    for (i = 0; i < 256u; i++)
        in[i] = voleith_circuit_add_witness(c);
    memset(kdf_out, 0, sizeof(kdf_out));
    voleith_aes_cmac_circuit(c, in, 192u, in + 192, 64u, kdf_out);
    check("CMAC: key_bits 192 clears the ok flag", voleith_circuit_ok(c) == 0);
    check("CMAC: key_bits 192 gives invalid tag ids",
          all_invalid(kdf_out, 128u));
    voleith_circuit_free(c);

    c = voleith_circuit_new();
    for (i = 0; i < 128u; i++)
        key[i] = voleith_circuit_add_witness(c);
    for (i = 0; i < 64u; i++)
        in[i] = voleith_circuit_add_witness(c);
    voleith_aes_cmac_circuit(c, key, 128u, in, 64u, kdf_out);
    check("CMAC: control (64-bit message, 128-bit key) is ok",
          voleith_circuit_ok(c) == 1);
    voleith_circuit_free(c);

    /* Opener DEM: a message one byte shorter than the packed support, which
     * would leave the support's last bits out of the hash.  The control with
     * DEM_MSG_BYTES is the allocation sweep above. */
    c = voleith_circuit_new();
    for (i = 0; i < DEM_T * DEM_IDX_BITS + 2u * DEM_ID_LEN * 8u; i++)
        in[i] = voleith_circuit_add_witness(c);
    voleith_rs_opener_dem_shake_bit(
        c, VOLEITH_KECCAK_SHAKE128, dem_ds_iv, sizeof(dem_ds_iv), in, DEM_T,
        DEM_IDX_BITS, DEM_MSG_BYTES - 1u, in + DEM_T * DEM_IDX_BITS,
        in + DEM_T * DEM_IDX_BITS + DEM_ID_LEN * 8u, DEM_ID_LEN);
    check("opener DEM: a short msg_bytes clears the ok flag",
          voleith_circuit_ok(c) == 0);
    voleith_circuit_free(c);
}

/*
 * The DEM's witness builder refuses the same short message, and the
 * Grostl-256 opener KDF witness builder reports a failed allocation.
 */
static void
test_witness_builders(void)
{
    static const uint32_t idx[DEM_T] = {3u, 9u};
    static const uint8_t ds_iv[16] = {0x4b, 0x44, 0x46};
    uint8_t msg[20];
    uint8_t states[4096];
    uint8_t *inv;
    size_t inv_bytes, i, touched;
    int rc, fired;

    printf("witness builders\n");

    check("opener DEM states: buffer is large enough",
          voleith_rs_opener_dem_shake_bit_state_bytes(
              VOLEITH_KECCAK_SHAKE128, sizeof(dem_ds_iv), DEM_MSG_BYTES,
              DEM_ID_LEN) <= sizeof(states));
    rc = voleith_rs_opener_dem_shake_bit_build_states(
        VOLEITH_KECCAK_SHAKE128, dem_ds_iv, sizeof(dem_ds_iv), idx, DEM_T,
        DEM_IDX_BITS, DEM_MSG_BYTES - 1u, DEM_ID_LEN, states);
    check("opener DEM states: a short msg_bytes returns -1", rc == -1);
    /* Of the three zero arguments below only t = 0 is refused by the
     * builder's own test alone: the packing function accepts it and returns
     * 0.  idx_bits = 0 is also refused by the packing function
     * (ichor_bitpack_le32 takes no width of 0) and id_len = 0 by the sponge
     * builder (no output bits), so those two checks pass without the
     * builder's test; they pin the result, not which test gives it.  The
     * packing function also refuses a short buffer by itself. */
    rc = voleith_rs_opener_dem_shake_bit_build_states(
        VOLEITH_KECCAK_SHAKE128, dem_ds_iv, sizeof(dem_ds_iv), idx, 0u,
        DEM_IDX_BITS, DEM_MSG_BYTES, DEM_ID_LEN, states);
    check("opener DEM states: t = 0 returns -1", rc == -1);
    rc = voleith_rs_opener_dem_shake_bit_build_states(
        VOLEITH_KECCAK_SHAKE128, dem_ds_iv, sizeof(dem_ds_iv), idx, DEM_T, 0u,
        DEM_MSG_BYTES, DEM_ID_LEN, states);
    check("opener DEM states: idx_bits = 0 returns -1", rc == -1);
    rc = voleith_rs_opener_dem_shake_bit_build_states(
        VOLEITH_KECCAK_SHAKE128, dem_ds_iv, sizeof(dem_ds_iv), idx, DEM_T,
        DEM_IDX_BITS, DEM_MSG_BYTES, 0u, states);
    check("opener DEM states: id_len = 0 returns -1", rc == -1);
    rc = voleith_rs_opener_dem_shake_bit_build_states(
        VOLEITH_KECCAK_SHAKE128, dem_ds_iv, sizeof(dem_ds_iv), idx, DEM_T,
        DEM_IDX_BITS, DEM_MSG_BYTES, DEM_ID_LEN, states);
    check("opener DEM states: control returns 0", rc == 0);

    for (i = 0; i < sizeof(msg); i++)
        msg[i] = (uint8_t)(0x31u + i);
    inv_bytes = voleith_rs_opener_kdf_grostl256_d7_invin_bytes(sizeof(msg));
    inv = __real_malloc(inv_bytes);
    if (inv == NULL) {
        check("opener KDF witness: test buffer", 0);
        return;
    }

    memset(inv, 0xa5, inv_bytes);
    arm(0);
    rc = voleith_rs_opener_kdf_grostl256_d7_build_witness(ds_iv, msg,
                                                          sizeof(msg), inv);
    fired = disarm();
    touched = 0;
    for (i = 0; i < inv_bytes; i++)
        touched += inv[i] != 0xa5;
    check("opener KDF witness: the allocation was reached", fired);
    check("opener KDF witness: a failed allocation returns -1", rc == -1);
    check("opener KDF witness: a failed allocation writes nothing",
          touched == 0);

    rc = voleith_rs_opener_kdf_grostl256_d7_build_witness(ds_iv, msg,
                                                          sizeof(msg), inv);
    touched = 0;
    for (i = 0; i < inv_bytes; i++)
        touched += inv[i] != 0xa5;
    check("opener KDF witness: control returns 0", rc == 0);
    check("opener KDF witness: control writes the witness", touched > 0);

    rc = voleith_rs_opener_kdf_grostl256_d7_build_witness(ds_iv, NULL,
                                                          sizeof(msg), inv);
    check("opener KDF witness: NULL msg returns -1", rc == -1);
    free(inv);
}

/*
 * GF(2^8) AES-CMAC and the KDF over it: a key length that is neither 16 nor
 * 32 bytes was taken as 32.  The CMAC builders return void and clear the ok
 * flag; the KDF builders return -1.
 */
static void
test_invalid_arguments_gf8(void)
{
    static const uint8_t key_bytes[32] = {0x2b, 0x7e, 0x15, 0x16};
    static const uint8_t fixed[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    static uint8_t wit[4096];
    voleith_gf8_wire_id key[32], msg[8], tag[16], out[16];
    voleith_gf8_circuit_t *c;
    size_t i;
    int form, rc, bad;

    printf("invalid arguments, GF(2^8)\n");

    for (form = 0; form < 2; form++) {
        const char *name = form ? "d7" : "norm";
        char label[96];

        /* CMAC, 24-byte key. */
        c = voleith_gf8_circuit_new();
        for (i = 0; i < 32u; i++)
            key[i] = voleith_gf8_add_witness(c);
        for (i = 0; i < 8u; i++)
            msg[i] = voleith_gf8_add_instance(c);
        memset(tag, 0, sizeof(tag));
        if (form)
            voleith_aes_cmac_d7_gf8_circuit(c, key, 24u, msg, 8u, tag);
        else
            voleith_aes_cmac_norm_gf8_circuit(c, key, 24u, msg, 8u, tag);
        bad = 0;
        for (i = 0; i < 16u; i++)
            bad += tag[i] != VOLEITH_GF8_WIRE_ID_INVALID;
        snprintf(label, sizeof(label),
                 "CMAC %s: key_bytes 24 clears the ok flag", name);
        check(label, voleith_gf8_circuit_ok(c) == 0);
        snprintf(label, sizeof(label),
                 "CMAC %s: key_bytes 24 gives invalid tag ids", name);
        check(label, bad == 0);
        voleith_gf8_circuit_free(c);

        /* CMAC, control. */
        c = voleith_gf8_circuit_new();
        for (i = 0; i < 16u; i++)
            key[i] = voleith_gf8_add_witness(c);
        for (i = 0; i < 8u; i++)
            msg[i] = voleith_gf8_add_instance(c);
        if (form)
            voleith_aes_cmac_d7_gf8_circuit(c, key, 16u, msg, 8u, tag);
        else
            voleith_aes_cmac_norm_gf8_circuit(c, key, 16u, msg, 8u, tag);
        snprintf(label, sizeof(label), "CMAC %s: control (16-byte key) is ok",
                 name);
        check(label, voleith_gf8_circuit_ok(c) == 1);
        voleith_gf8_circuit_free(c);

        /* KDF, 24-byte key, then the control. */
        c = voleith_gf8_circuit_new();
        for (i = 0; i < 32u; i++)
            key[i] = voleith_gf8_add_witness(c);
        for (i = 0; i < 8u; i++)
            msg[i] = voleith_gf8_add_instance(c);
        rc = form ? voleith_kdf_ctr_cmac_d7_gf8_circuit(c, key, 24u, msg, 8u,
                                                        out, 16u)
                  : voleith_kdf_ctr_cmac_norm_gf8_circuit(c, key, 24u, msg, 8u,
                                                          out, 16u);
        snprintf(label, sizeof(label), "KDF %s: key_bytes 24 returns -1", name);
        check(label, rc == -1);
        rc = form ? voleith_kdf_ctr_cmac_d7_gf8_circuit(c, key, 16u, msg, 8u,
                                                        out, 16u)
                  : voleith_kdf_ctr_cmac_norm_gf8_circuit(c, key, 16u, msg, 8u,
                                                          out, 16u);
        snprintf(label, sizeof(label),
                 "KDF %s: control (16-byte key) returns 0", name);
        check(label, rc == 0 && voleith_gf8_circuit_ok(c) == 1);
        voleith_gf8_circuit_free(c);

        /* KDF witness builder. */
        rc = form ? voleith_kdf_ctr_cmac_d7_gf8_build_witness(
                        key_bytes, 24u, fixed, sizeof(fixed), 16u, wit, NULL)
                  : voleith_kdf_ctr_cmac_norm_gf8_build_witness(
                        key_bytes, 24u, fixed, sizeof(fixed), 16u, wit, NULL);
        snprintf(label, sizeof(label),
                 "KDF %s witness: key_bytes 24 returns -1", name);
        check(label, rc == -1);
        rc = form ? voleith_kdf_ctr_cmac_d7_gf8_build_witness(
                        key_bytes, 16u, fixed, sizeof(fixed), 16u, wit, NULL)
                  : voleith_kdf_ctr_cmac_norm_gf8_build_witness(
                        key_bytes, 16u, fixed, sizeof(fixed), 16u, wit, NULL);
        snprintf(label, sizeof(label),
                 "KDF %s witness: control (16-byte key) returns 0", name);
        check(label, rc == 0);
    }
    check("KDF witness buffer is large enough",
          voleith_kdf_ctr_cmac_norm_gf8_witness_bytes(
              16u, 16u, sizeof(fixed)) <= sizeof(wit));
}

static void
test_invalid_arguments_gf16(void)
{
    static const voleith_gf16_t pub[4] = {1, 2, 3, 4};
    voleith_gf16_wire_id w[64], out[PERM_N];
    voleith_gf16_circuit_t *c;
    size_t i;

    printf("invalid arguments, GF(2^16)\n");

    /* Permutation network: no control wires for n > 1, n = 0. */
    c = voleith_gf16_circuit_new();
    for (i = 0; i < PERM_N; i++)
        w[i] = voleith_gf16_add_witness(c);
    memset(out, 0, sizeof(out));
    voleith_perm_gf16_circuit(c, w, NULL, out, PERM_N);
    check("perm: NULL ctrl clears the ok flag",
          voleith_gf16_circuit_ok(c) == 0);
    for (i = 0; i < PERM_N; i++)
        if (out[i] != VOLEITH_GF16_WIRE_ID_INVALID)
            break;
    check("perm: NULL ctrl gives invalid output ids", i == PERM_N);
    voleith_gf16_circuit_free(c);

    c = voleith_gf16_circuit_new();
    w[0] = voleith_gf16_add_witness(c);
    voleith_perm_gf16_circuit(c, w, w, out, 0u);
    check("perm: n = 0 clears the ok flag", voleith_gf16_circuit_ok(c) == 0);
    voleith_gf16_circuit_free(c);

    /* Decodability certificate: NULL inverse, m = 0. */
    c = voleith_gf16_circuit_new();
    for (i = 0; i < 8u; i++)
        w[i] = voleith_gf16_add_witness(c);
    voleith_rlnc_gf16_cert_circuit(c, w, NULL, 2u);
    check("cert: NULL Cinv clears the ok flag",
          voleith_gf16_circuit_ok(c) == 0);
    voleith_gf16_circuit_free(c);

    c = voleith_gf16_circuit_new();
    for (i = 0; i < 8u; i++)
        w[i] = voleith_gf16_add_witness(c);
    voleith_rlnc_gf16_cert_circuit(c, w, w + 4, 0u);
    check("cert: m = 0 clears the ok flag", voleith_gf16_circuit_ok(c) == 0);
    voleith_gf16_circuit_free(c);

    /* The three membership builders: NULL coded-symbol wires. */
    c = voleith_gf16_circuit_new();
    for (i = 0; i < 4u; i++)
        w[i] = voleith_gf16_add_witness(c);
    voleith_rlnc_gf16_membership_circuit(c, w, pub, NULL, 2u, 2u);
    check("membership: NULL y clears the ok flag",
          voleith_gf16_circuit_ok(c) == 0);
    voleith_gf16_circuit_free(c);

    c = voleith_gf16_circuit_new();
    for (i = 0; i < 2u; i++)
        w[i] = voleith_gf16_add_witness(c);
    voleith_rlnc_gf16_coded_vector_circuit(c, w, pub, NULL, 2u, 2u);
    check("coded vector: NULL y clears the ok flag",
          voleith_gf16_circuit_ok(c) == 0);
    voleith_gf16_circuit_free(c);

    c = voleith_gf16_circuit_new();
    for (i = 0; i < 6u; i++)
        w[i] = voleith_gf16_add_witness(c);
    voleith_rlnc_gf16_membership_secret_circuit(c, w, w + 4, NULL, 2u, 2u);
    check("membership, both secret: NULL y clears the ok flag",
          voleith_gf16_circuit_ok(c) == 0);
    voleith_gf16_circuit_free(c);

    /* The three membership builders: elems = 0, which would add no
     * constraint.  Control: the same wires with elems = 2. */
    c = voleith_gf16_circuit_new();
    for (i = 0; i < 8u; i++)
        w[i] = voleith_gf16_add_witness(c);
    voleith_rlnc_gf16_membership_circuit(c, w, pub, w + 4, 2u, 0u);
    check("membership: elems = 0 clears the ok flag",
          voleith_gf16_circuit_ok(c) == 0);
    voleith_gf16_circuit_free(c);

    c = voleith_gf16_circuit_new();
    for (i = 0; i < 8u; i++)
        w[i] = voleith_gf16_add_witness(c);
    voleith_rlnc_gf16_coded_vector_circuit(c, w, pub, w + 4, 2u, 0u);
    check("coded vector: elems = 0 clears the ok flag",
          voleith_gf16_circuit_ok(c) == 0);
    voleith_gf16_circuit_free(c);

    c = voleith_gf16_circuit_new();
    for (i = 0; i < 8u; i++)
        w[i] = voleith_gf16_add_witness(c);
    voleith_rlnc_gf16_membership_secret_circuit(c, w, w + 4, w + 6, 2u, 0u);
    check("membership, both secret: elems = 0 clears the ok flag",
          voleith_gf16_circuit_ok(c) == 0);
    voleith_gf16_circuit_free(c);

    c = voleith_gf16_circuit_new();
    for (i = 0; i < 8u; i++)
        w[i] = voleith_gf16_add_witness(c);
    voleith_rlnc_gf16_membership_circuit(c, w, pub, w + 4, 2u, 2u);
    check("membership: control (elems = 2) is ok",
          voleith_gf16_circuit_ok(c) == 1);
    voleith_gf16_circuit_free(c);

    c = voleith_gf16_circuit_new();
    for (i = 0; i < 8u; i++)
        w[i] = voleith_gf16_add_witness(c);
    voleith_rlnc_gf16_coded_vector_circuit(c, w, pub, w + 4, 2u, 2u);
    check("coded vector: control (elems = 2) is ok",
          voleith_gf16_circuit_ok(c) == 1);
    voleith_gf16_circuit_free(c);

    c = voleith_gf16_circuit_new();
    for (i = 0; i < 8u; i++)
        w[i] = voleith_gf16_add_witness(c);
    voleith_rlnc_gf16_membership_secret_circuit(c, w, w + 4, w + 6, 2u, 2u);
    check("membership, both secret: control (elems = 2) is ok",
          voleith_gf16_circuit_ok(c) == 1);
    voleith_gf16_circuit_free(c);

    /* Confidential RLNC: NULL data wires, l = 0. */
    c = voleith_gf16_circuit_new();
    for (i = 0; i < 4u + CONF_S + 4u; i++)
        w[i] = voleith_gf16_add_witness(c);
    voleith_rlnc_confidential_gf16_circuit(c, conf_source, w, NULL, w + 4, NULL,
                                           CONF_M, CONF_L);
    check("confidential: NULL data clears the ok flag",
          voleith_gf16_circuit_ok(c) == 0);
    voleith_gf16_circuit_free(c);

    c = voleith_gf16_circuit_new();
    for (i = 0; i < 4u + CONF_S + 4u; i++)
        w[i] = voleith_gf16_add_witness(c);
    voleith_rlnc_confidential_gf16_circuit(c, conf_source, w, NULL, w + 4,
                                           w + 4 + CONF_S, CONF_M, 0u);
    check("confidential: l = 0 clears the ok flag",
          voleith_gf16_circuit_ok(c) == 0);
    voleith_gf16_circuit_free(c);
}

/* ================================================================
 * Witness-side allocation sweeps
 *
 * A witness builder or packer that calls another builder must report that
 * one's failure: a caller that dropped the result would return 0 with a
 * witness part missing.  Each function below is run with its n-th
 * allocation failed, for every n it reaches, and must then return an error.
 * Measured on this library: 2 allocations in each KDF builder, 1 or 2 in
 * the node-hash functions, 2 in the DEM states builder, 5 in the GF(2^8)
 * packer and 33 in the GF(2) packer (leaf, path, revocation, nullifier,
 * spent set, commitment).  What the sweep cannot see: a caller's check of an
 * inner builder that never allocates has no failure to deliver here.
 * ================================================================ */

typedef int (*witness_fn)(void);

static const uint8_t WS_KEY[16] = {1, 2,  3,  4,  5,  6,  7,  8,
                                   9, 10, 11, 12, 13, 14, 15, 16};
static const uint8_t WS_FIXED[8] = {7, 7, 7};
static const uint8_t WS_DATA[256] = {3, 1, 4, 1, 5, 9, 2, 6};
static uint8_t ws_out[65536];

static int
ws_kdf_norm(void)
{
    uint8_t okm[32];

    return voleith_kdf_ctr_cmac_norm_gf8_build_witness(
        WS_KEY, 16, WS_FIXED, sizeof(WS_FIXED), sizeof(okm), ws_out, okm);
}

static int
ws_kdf_d7(void)
{
    uint8_t okm[32];

    return voleith_kdf_ctr_cmac_d7_gf8_build_witness(
        WS_KEY, 16, WS_FIXED, sizeof(WS_FIXED), sizeof(okm), ws_out, okm);
}

static int
ws_nh_leaf_witness(void)
{
    return voleith_node_hash_bit_shake128_256.leaf_build_witness(WS_DATA, 16,
                                                                 ws_out);
}

static int
ws_nh_inode_witness(void)
{
    return voleith_node_hash_bit_shake128_256.inode_build_witness(
        WS_DATA, WS_DATA + 32, ws_out);
}

static int
ws_nh_leaf_hash(void)
{
    return voleith_node_hash_bit_shake128_256.leaf_hash(WS_DATA, 16, ws_out);
}

static int
ws_nh_inode_hash(void)
{
    return voleith_node_hash_bit_shake128_256.inode_hash(WS_DATA, WS_DATA + 32,
                                                         ws_out);
}

static int
ws_dem_states(void)
{
    static const uint32_t indices[2] = {3, 9};

    return voleith_rs_opener_dem_shake_bit_build_states(
        VOLEITH_KECCAK_SHAKE128, WS_DATA, 16, indices, 2, 4, 1, 16, ws_out);
}

/* The two composable packers on a ring with a revocation tree, a nullifier,
 * a spent set and a commitment: every module that builds a witness part. */
static voleith_rs_config_t ws_gf8_cfg;
static voleith_rs_layout_t ws_gf8_layout;
static voleith_rs_path_t ws_gf8_path;
static voleith_rs_bit_config_t ws_bit_cfg;
static voleith_rs_bit_layout_t ws_bit_layout;
static voleith_rs_bit_path_t ws_bit_path;
static uint8_t ws_sks[64];

static int
ws_pack_gf8(void)
{
    return voleith_rs_pack_witness(&ws_gf8_cfg, &ws_gf8_layout, ws_sks + 16,
                                   NULL, &ws_gf8_path, WS_DATA, WS_DATA + 64,
                                   ws_out);
}

static int
ws_pack_bit(void)
{
    return voleith_rs_bit_pack_witness(&ws_bit_cfg, &ws_bit_layout, ws_sks + 32,
                                       NULL, &ws_bit_path, WS_DATA,
                                       WS_DATA + 64, ws_out);
}

/* Returns 0 when both rings, circuits and paths are ready. */
static int
ws_pack_setup(void)
{
    static uint8_t sib8[4096], sibb[4096];
    static voleith_rs_path_t p8[4];
    static voleith_rs_bit_path_t pb[4];
    voleith_gf8_circuit_t *c8 = voleith_gf8_circuit_new();
    voleith_circuit_t *cb = voleith_circuit_new();
    uint8_t root[64];
    int rc = -1;

    for (int i = 0; i < 64; i++)
        ws_sks[i] = (uint8_t)(i * 5 + 3);
    if (c8 == NULL || cb == NULL)
        goto out;

    memset(&ws_gf8_cfg, 0, sizeof(ws_gf8_cfg));
    ws_gf8_cfg.membership.tree_hash = &voleith_node_hash_aes_dm_d7;
    ws_gf8_cfg.membership.sk_bytes = 16;
    ws_gf8_cfg.membership.depth_m = 2;
    ws_gf8_cfg.membership.depth_r = 2;
    ws_gf8_cfg.scope_bytes = 8;
    ws_gf8_cfg.depth_s = 2;
    ws_gf8_cfg.enable_commitment = 1;
    ws_gf8_cfg.commit_id_bytes = 16;
    ws_gf8_cfg.commit_rand_bytes = 16;
    if (voleith_rs_config_validate(&ws_gf8_cfg) != 0 ||
        voleith_rs_ring_build(&ws_gf8_cfg, ws_sks, NULL, 4, root, p8, sib8) !=
            0 ||
        voleith_rs_build_circuit(c8, &ws_gf8_cfg, &voleith_params_em_128f_v3,
                                 &ws_gf8_layout) != 0 ||
        ws_gf8_layout.witness_bytes > sizeof(ws_out))
        goto out;
    ws_gf8_path = p8[1];
    ws_gf8_path.scope = WS_DATA;
    ws_gf8_path.membership.rev_siblings = WS_DATA;
    ws_gf8_path.membership.rev_low_value = WS_DATA;
    ws_gf8_path.membership.rev_low_next = WS_DATA + 64;
    ws_gf8_path.membership.rev_next_index = WS_DATA + 128;
    ws_gf8_path.membership.rev_adj_leaf_index = 1;
    ws_gf8_path.spent_siblings = WS_DATA;
    ws_gf8_path.spent_low_value = WS_DATA;
    ws_gf8_path.spent_low_next = WS_DATA + 64;
    ws_gf8_path.spent_next_index = WS_DATA + 128;
    ws_gf8_path.spent_adj_leaf_index = 3;

    memset(&ws_bit_cfg, 0, sizeof(ws_bit_cfg));
    ws_bit_cfg.membership.tree_hash = &voleith_node_hash_bit_shake128_256;
    ws_bit_cfg.membership.sk_bytes = 16;
    ws_bit_cfg.membership.depth_m = 2;
    ws_bit_cfg.membership.depth_r = 2;
    ws_bit_cfg.scope_bytes = 8;
    ws_bit_cfg.depth_s = 2;
    ws_bit_cfg.enable_commitment = 1;
    ws_bit_cfg.commit_id_bytes = 16;
    ws_bit_cfg.commit_rand_bytes = 16;
    if (voleith_rs_bit_config_validate(&ws_bit_cfg) != 0 ||
        voleith_rs_bit_ring_build(&ws_bit_cfg, ws_sks, NULL, 4, root, pb,
                                  sibb) != 0 ||
        voleith_rs_bit_build_circuit(cb, &ws_bit_cfg, &ws_bit_layout) != 0 ||
        ws_bit_layout.witness_bytes > sizeof(ws_out))
        goto out;
    ws_bit_path = pb[2];
    ws_bit_path.scope = WS_DATA;
    ws_bit_path.membership.rev_siblings = WS_DATA;
    ws_bit_path.membership.rev_low_value = WS_DATA;
    ws_bit_path.membership.rev_low_next = WS_DATA + 64;
    ws_bit_path.membership.rev_next_index = WS_DATA + 128;
    ws_bit_path.membership.rev_adj_leaf_index = 1;
    ws_bit_path.spent_siblings = WS_DATA;
    ws_bit_path.spent_low_value = WS_DATA;
    ws_bit_path.spent_low_next = WS_DATA + 64;
    ws_bit_path.spent_next_index = WS_DATA + 128;
    ws_bit_path.spent_adj_leaf_index = 3;
    rc = 0;
out:
    voleith_gf8_circuit_free(c8);
    voleith_circuit_free(cb);
    return rc;
}

/* min_allocs: the least number of allocations the call must make, so that a
 * sweep over a function that stopped allocating is noticed.  The values
 * are below the measured counts, which another build may not repeat. */
static void
sweep_witness(const char *name, witness_fn fn, long min_allocs)
{
    char label[160];
    long n, silent = 0;

    snprintf(label, sizeof(label), "%s: returns 0 with no failure", name);
    check(label, fn() == 0);
    for (n = 0; n < SWEEP_MAX; n++) {
        int rc, fired;

        arm(n);
        rc = fn();
        fired = disarm();
        if (!fired)
            break;
        if (rc == 0)
            silent++;
    }
    printf("  %s: %ld allocations, %ld failed ones returned 0\n", name, n,
           silent);
    snprintf(label, sizeof(label),
             "%s: every failed allocation returns an error", name);
    check(label, silent == 0);
    snprintf(label, sizeof(label), "%s: at least %ld allocations swept", name,
             min_allocs);
    check(label, n >= min_allocs && n < SWEEP_MAX);
}

static void
test_witness_sweeps(void)
{
    printf("witness-side allocation sweeps\n");
    sweep_witness("KDF norm witness", ws_kdf_norm, 1);
    sweep_witness("KDF d7 witness", ws_kdf_d7, 1);
    sweep_witness("node hash (SHAKE128-256) leaf witness", ws_nh_leaf_witness,
                  1);
    sweep_witness("node hash (SHAKE128-256) inode witness", ws_nh_inode_witness,
                  1);
    sweep_witness("node hash (SHAKE128-256) leaf hash", ws_nh_leaf_hash, 1);
    sweep_witness("node hash (SHAKE128-256) inode hash", ws_nh_inode_hash, 1);
    sweep_witness("opener DEM states", ws_dem_states, 1);
    if (ws_pack_setup() != 0) {
        check("packers: setup", 0);
        return;
    }
    sweep_witness("rs_pack_witness", ws_pack_gf8, 3);
    sweep_witness("rs_bit_pack_witness", ws_pack_bit, 16);
}

int
main(void)
{
    printf("=== circuit builders report a failed build ===\n");
    test_allocation_sweeps();
    test_layout_builders();
    test_invalid_arguments_bit();
    test_invalid_arguments_gf8();
    test_invalid_arguments_gf16();
    test_witness_builders();
    test_witness_sweeps();
    printf("%d/%d tests passed\n", pass_count, test_count);
    return pass_count == test_count ? 0 : 1;
}
