/* Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * workloads_builders.c - ct_trace workloads for the circuit witness builders
 * and the node-hash vtable members, called directly.
 *
 * Every workload records the whole call (whole_call = 1).  Class 0 is the
 * all-zero secret unless said otherwise (so that the first S-box layer sees
 * zero bytes: the public AES plaintext is all-zero too, and the Groestl
 * class-0 block is IV xor the round-0 constant of P); class 1 is a fixed
 * xorshift stream.  Lengths and every other argument are equal in the two
 * classes.
 */
#include <stdint.h>
#include <string.h>

#include "ct_trace.h"

#include "aes_cmac_d7_gf8_circuit.h"
#include "aes_cmac_norm_gf8_circuit.h"
#include "aes_d7_gf8_circuit.h"
#include "aes_norm_gf8_circuit.h"
#include "grostl_d7_gf8_circuit.h"
#include "grostl_norm_gf8_circuit.h"
#include "kdf_ctr_cmac_d7_gf8_circuit.h"
#include "kdf_ctr_cmac_norm_gf8_circuit.h"
#include "keccak_circuit.h"
#include "keccak_sponge_circuit.h"
#include "node_hash_bit_vt.h"
#include "node_hash_vt.h"

#define SN 2048u
static uint8_t S[SN];         /* the secret of the class */
static uint8_t OUT[1u << 16]; /* witness / output scratch */
static const uint8_t ZPT[16]; /* public all-zero AES plaintext */
static volatile uint8_t sink;

static void
no_setup(void)
{
}

static void
fill_rand(uint8_t *dst, size_t n, uint64_t x)
{
    for (size_t i = 0; i < n; i++) {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        dst[i] = (uint8_t)(x >> 32);
    }
}

/* class 0: zeros; class 1: xorshift */
static void
prep_zr(int cls)
{
    memset(S, 0, sizeof(S));
    if (cls)
        fill_rand(S, sizeof(S), 0x9e3779b97f4a7c15ULL);
}

/* ---------------------------------------------------------------- AES */

static int
run_aes256_norm(void)
{
    uint8_t ct[16];

    voleith_aes256_norm_gf8_build_witness(S, ZPT, OUT, ct);
    sink ^= ct[0];
    return 0;
}

static int
run_aes256_d7(void)
{
    uint8_t ct[16];

    voleith_aes256_d7_gf8_build_witness(S, ZPT, OUT, ct);
    sink ^= ct[0];
    return 0;
}

/* --------------------------------------------------------------- CMAC */

#define CMAC_RUN(fn, variant, kb, mb)                                          \
    static int fn(void)                                                        \
    {                                                                          \
        uint8_t tag[16];                                                       \
        int rc = voleith_aes_cmac_##variant##_gf8_build_witness(               \
            S, (kb), S + 64, (mb), OUT, tag);                                  \
        sink ^= tag[0];                                                        \
        return rc;                                                             \
    }
CMAC_RUN(run_cmac_norm_128_m40, norm, 16, 40)
CMAC_RUN(run_cmac_d7_128_m40, d7, 16, 40)

/* ---------------------------------------------------------------- KDF */

#define KDF_RUN(fn, variant, kb)                                               \
    static int fn(void)                                                        \
    {                                                                          \
        uint8_t okm[24];                                                       \
        int rc = voleith_kdf_ctr_cmac_##variant##_gf8_build_witness(           \
            S, (kb), S + 64, 20, sizeof(okm), OUT, okm);                       \
        sink ^= okm[0];                                                        \
        return rc;                                                             \
    }
KDF_RUN(run_kdf_norm_128, norm, 16)
KDF_RUN(run_kdf_d7_256, d7, 32)

/* ------------------------------------------------------------- Groestl */

/* class 0 block: iv xor AddRoundConstant_P(round 0) (row 0 of column j is
 * j << 4), so the first SubBytes of P sees zero in every byte. */
static void
grostl_zero_target(uint8_t *dst, const uint8_t *iv, unsigned int cols, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        size_t k = i % (8u * cols);
        uint8_t v = iv ? iv[k] : 0;

        if ((k & 7u) == 0)
            v ^= (uint8_t)((k / 8u) << 4);
        dst[i] = v;
    }
}

/* The chaining values the three Groestl workloads start from: the IV of
 * the hash, and the leaf label of the fixed-width node hash. */
static uint8_t IV_H256[64], IV_H512[128], IV_L512[128];

static void
grostl_ivs(void)
{
    IV_H256[62] = 0x01;
    IV_H512[126] = 0x02;
    /* label of circuits/node_hash_grostl_gf8_internal.h, zero padded */
    memcpy(IV_L512, "VOLEiTH-Grostl512-Fixed-Leaf", 28);
}

#define GROSTL_PREP(fn, iv, cols)                                              \
    static void fn(int cls)                                                    \
    {                                                                          \
        grostl_ivs();                                                          \
        if (cls)                                                               \
            fill_rand(S, sizeof(S), 0x243f6a8885a308d3ULL);                    \
        else                                                                   \
            grostl_zero_target(S, (iv), (cols), sizeof(S));                    \
    }
GROSTL_PREP(prep_g_h256, IV_H256, 8)
GROSTL_PREP(prep_g_h512, IV_H512, 16)
GROSTL_PREP(prep_g_l512, IV_L512, 16)

static int
run_g256_d7_m64(void)
{
    voleith_grostl256_d7_gf8_build_witness(S, 64, OUT);
    sink ^= OUT[voleith_grostl256_d7_gf8_witness_bytes(64) - 1u];
    return 0;
}

static int
run_g512_norm_m100(void)
{
    voleith_grostl512_norm_gf8_build_witness(S, 100, OUT);
    sink ^= OUT[voleith_grostl512_norm_gf8_witness_bytes(100) - 1u];
    return 0;
}

/* -------------------------------------------------------------- Keccak */

static int
run_keccak_f1600_bw(void)
{
    uint64_t in[25];

    memcpy(in, S, sizeof(in));
    voleith_keccak_f1600_build_witness(in, OUT);
    sink ^= OUT[VOLEITH_KECCAK_CIRCUIT_WITNESS_BYTES - 1u];
    return 0;
}

#define SPONGE_RUN(fn, kfn, mbytes, obytes)                                    \
    static int fn(void)                                                        \
    {                                                                          \
        size_t wb = voleith_keccak_sponge_witness_bytes((kfn), (mbytes)*8u,    \
                                                        (obytes)*8u);          \
        int rc;                                                                \
        if (wb == 0 || wb > sizeof(OUT))                                       \
            return -2;                                                         \
        rc = voleith_keccak_sponge_build_witness((kfn), S, (mbytes)*8u,        \
                                                 (obytes)*8u, OUT);            \
        sink ^= OUT[wb - 1u];                                                  \
        return rc;                                                             \
    }
SPONGE_RUN(run_sponge_shake128_m400, VOLEITH_KECCAK_SHAKE128, 400u, 64u)

/* ------------------------------------------- GF(2^8) node-hash vtables */

/* leaf_hash and leaf_build_witness of one vtable on LB secret leaf bytes. */
#define VT_LEAF(fn, vt, LB)                                                    \
    static int fn(void)                                                        \
    {                                                                          \
        uint8_t node[VOLEITH_MERKLE_VT_MAX_NODE_BYTES];                        \
        if ((vt).leaf_invin_bytes(LB) > sizeof(OUT))                           \
            return -2;                                                         \
        if ((vt).leaf_hash(S, (LB), node) != 0)                                \
            return -3;                                                         \
        if ((vt).leaf_build_witness(S, (LB), OUT) != 0)                        \
            return -4;                                                         \
        sink ^= node[0] ^ OUT[0];                                              \
        return 0;                                                              \
    }

VT_LEAF(run_vt_hir_var_norm_leaf40, voleith_node_hash_hirose_norm, 40)
VT_LEAF(run_vt_hir_f32_d7_leaf20, voleith_node_hash_hirose_fixed32_d7, 20)
VT_LEAF(run_vt_g512f_d7_leaf100, voleith_node_hash_grostl512_fixed_d7, 100)

/* --------------------------------------------- GF(2) node-hash vtables */

/* The four members of one vtable: leaf (LB secret bytes) and inode (two
 * secret nodes), hash and witness. */
#define BVT_ALL(fn, vt, LB)                                                    \
    static int fn(void)                                                        \
    {                                                                          \
        uint8_t node[VOLEITH_NODE_HASH_BIT_VT_MAX_NODE_BYTES];                 \
        if ((vt).leaf_invin_bytes(LB) > sizeof(OUT) ||                         \
            (vt).inode_invin_bytes() > sizeof(OUT))                            \
            return -2;                                                         \
        if ((vt).leaf_hash(S, (LB), node) != 0)                                \
            return -3;                                                         \
        if ((vt).leaf_build_witness(S, (LB), OUT) != 0)                        \
            return -4;                                                         \
        sink ^= node[0] ^ OUT[0];                                              \
        if ((vt).inode_hash(S, S + (vt).node_bytes, node) != 0)                \
            return -5;                                                         \
        if ((vt).inode_build_witness(S, S + (vt).node_bytes, OUT) != 0)        \
            return -6;                                                         \
        sink ^= node[0] ^ OUT[0];                                              \
        return 0;                                                              \
    }
BVT_ALL(run_bvt_shake128, voleith_node_hash_bit_shake128_256, 200)

/* --------------------------------------------------------------- table */

#define W(sym, name, what, setup, prep, run)                                   \
    static const ct_workload_t sym = {name, what, setup, prep, run, 1}

W(w01, "aes256_norm_witness",
  "voleith_aes256_norm_gf8_build_witness, secret key", no_setup, prep_zr,
  run_aes256_norm);
W(w02, "aes256_d7_witness", "voleith_aes256_d7_gf8_build_witness, secret key",
  no_setup, prep_zr, run_aes256_d7);
W(w10, "cmac_norm_witness",
  "AES-128 CMAC norm builder, secret key, 40-byte message (padded last block, "
  "K2)",
  no_setup, prep_zr, run_cmac_norm_128_m40);
W(w13, "cmac_d7_witness",
  "AES-128 CMAC d7 builder, secret key, 40-byte message", no_setup, prep_zr,
  run_cmac_d7_128_m40);
W(w16, "kdf_norm_witness",
  "KDF-CTR-CMAC norm builder, AES-128, 20-byte fixed input, 24 bytes out",
  no_setup, prep_zr, run_kdf_norm_128);
W(w19, "kdf_d7_witness_256",
  "KDF-CTR-CMAC d7 builder, AES-256, 20-byte fixed input, 24 bytes out",
  no_setup, prep_zr, run_kdf_d7_256);
W(w20, "grostl256_d7_witness",
  "voleith_grostl256_d7_gf8_build_witness, 64-byte message (2 blocks)",
  no_setup, prep_g_h256, run_g256_d7_m64);
W(w22, "grostl512_norm_witness",
  "voleith_grostl512_norm_gf8_build_witness, 100-byte message (1 block)",
  no_setup, prep_g_h512, run_g512_norm_m100);
W(w30, "keccak_f1600_witness",
  "voleith_keccak_f1600_build_witness, secret state", no_setup, prep_zr,
  run_keccak_f1600_bw);
W(w32, "sponge_shake128_witness",
  "sponge builder, SHAKE128, 400-byte message (3 blocks), 64 bytes out",
  no_setup, prep_zr, run_sponge_shake128_m400);
W(w44, "hirose_norm_leaf",
  "hirose-aes-256-norm leaf_hash and leaf_build_witness, 40 bytes", no_setup,
  prep_zr, run_vt_hir_var_norm_leaf40);
W(w47, "hirose_fixed32_d7_leaf",
  "hirose fixed32 d7 leaf_hash and leaf_build_witness, 20 bytes", no_setup,
  prep_zr, run_vt_hir_f32_d7_leaf20);
W(w63, "grostl512_fixed_d7_leaf",
  "grostl-512-fixed-d7 leaf_hash and leaf_build_witness, 100 bytes", no_setup,
  prep_g_l512, run_vt_g512f_d7_leaf100);
W(w80, "shake128_node_hash",
  "shake128-256b leaf_hash, leaf_build_witness (200 bytes), inode_hash, "
  "inode_build_witness",
  no_setup, prep_zr, run_bvt_shake128);

const ct_workload_t *const ct_workloads_builders[] = {
    &w01, &w02, &w10, &w13, &w16, &w19, &w20, &w22,
    &w30, &w32, &w44, &w47, &w63, &w80, NULL,
};
