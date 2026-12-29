/* Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * workloads_erasure.c - ct_trace workloads for the erasure layer (matrix
 * inverse, confidential RLNC, the AS-Waksman router, the chunk certificate)
 * and for Shipshape witness generation through registered backends.
 *
 * Every workload is a whole-call record (no chall_3 in any of them).
 */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "ct_trace.h"

#include "matrix.h"
#include "permutation_gf16_circuit.h"
#include "proof.h"
#include "rlnc_confidential.h"
#include "rlnc_confidential_gf16_circuit.h"
#include "rlnc_gf16_circuit.h"
#include "rs_chunk_cert_circuit.h"
#include "rs_membership.h"
#include "shipshape.h"
#include "shipshape_witgen_aes.h"
#include "shipshape_witgen_construction.h"
#include "shipshape_witgen_dispatch.h"
#include "shipshape_witness.h"

static volatile uint8_t sink;

static void
fill(uint8_t *dst, size_t n, uint64_t x)
{
    for (size_t i = 0; i < n; i++) {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        dst[i] = (uint8_t)(x >> 32);
    }
}

static void
no_setup(void)
{
}

/* ===== 1. voleith_ec_matrix_invert_ct ================================== */
/*
 * Class 0: the anti-diagonal with pseudo-random nonzero entries (in every
 * column the pivot is the LAST candidate row and every elimination factor is
 * zero).  Class 1: a dense pseudo-random matrix.  Both invertible.  Only
 * GF(2^8) is traced: inv_fill and inv_check take the field as a parameter
 * and nothing passes GF(2^16).
 */
#define INV_M 7u
static uint16_t inv_a[INV_M * INV_M];
static voleith_ec_field_t inv_field;

static void
inv_fill(int cls, voleith_ec_field_t field)
{
    uint8_t raw[2u * INV_M * INV_M];
    uint16_t mask = field == VOLEITH_EC_FIELD_GF8 ? 0xffu : 0xffffu;

    fill(raw, sizeof(raw), 0x9e3779b97f4a7c15ULL);
    memset(inv_a, 0, sizeof(inv_a));
    for (size_t i = 0; i < INV_M; i++)
        for (size_t j = 0; j < INV_M; j++) {
            uint16_t v = (uint16_t)(raw[2 * (i * INV_M + j)] |
                                    (raw[2 * (i * INV_M + j) + 1] << 8));
            v &= mask;
            if (cls)
                inv_a[i * INV_M + j] = v;
            else if (j == INV_M - 1 - i)
                inv_a[i * INV_M + j] = v ? v : 1;
        }
    inv_field = field;
}

static void
inv_check(voleith_ec_field_t field)
{
    for (int cls = 0; cls < 2; cls++) {
        voleith_ec_matrix_t a = {inv_a, INV_M, INV_M, field}, inv = {0};

        inv_fill(cls, field);
        if (voleith_ec_matrix_invert(&a, &inv) != 0)
            abort();
        voleith_ec_matrix_free(&inv);
    }
}

static void
inv8_setup(void)
{
    inv_check(VOLEITH_EC_FIELD_GF8);
}

static void
inv8_prep(int cls)
{
    inv_fill(cls, VOLEITH_EC_FIELD_GF8);
}

static int
inv_run(void)
{
    voleith_ec_matrix_t a = {inv_a, INV_M, INV_M, inv_field}, inv = {0};
    int rc = voleith_ec_matrix_invert_ct(&a, &inv);

    if (rc == 0) {
        sink ^= (uint8_t)inv.e[0];
        voleith_ec_matrix_free_secure(&inv);
    }
    return rc;
}

/* ===== 2. confidential RLNC codec ====================================== */
/* GF(2^16), t = 2, m = 4, l = 3: n = 24. */
static voleith_confrlnc_params_t cr_p;
static uint8_t cr_seed[32];
static size_t cr_perm[64];
static uint16_t cr_L[64], cr_P[64], cr_C[64], cr_out[64];

static void
cr_params(voleith_ec_field_t f)
{
    cr_p.coding_field = f;
    cr_p.t = 2;
    cr_p.m = 4;
    cr_p.l = 3;
}

static void
cr_seed_for(int cls)
{
    fill(cr_seed, sizeof(cr_seed),
         cls ? 0x243f6a8885a308d3ULL : 0x13198a2e03707344ULL);
}

static void
cr_check_setup_f(voleith_ec_field_t f)
{
    cr_params(f);
    for (int cls = 0; cls < 2; cls++) {
        /* Whether a seed gives a full-rank L at the first draw cannot be
         * seen from outside: require success here; a redraw in one class
         * only would show as a divergence in the trace. */
        cr_seed_for(cls);
        if (voleith_confrlnc_keygen(&cr_p, cr_seed, 16, 7, cr_perm, cr_L) != 0)
            abort();
    }
}

static void
cr16_setup(void)
{
    cr_check_setup_f(VOLEITH_EC_FIELD_GF16);
}

static void
cr16_seed_prep(int cls)
{
    cr_params(VOLEITH_EC_FIELD_GF16);
    cr_seed_for(cls);
}

static int
cr_keygen_run(void)
{
    int rc = voleith_confrlnc_keygen(&cr_p, cr_seed, 16, 7, cr_perm, cr_L);

    sink ^= (uint8_t)cr_L[0] ^ (uint8_t)cr_perm[0];
    return rc;
}

/* key (L, perm) and plaintext by class; ciphertext for the decrypts */
static void
cr_key_prep_f(int cls, voleith_ec_field_t f)
{
    uint8_t raw[2 * 12];
    uint16_t mask = f == VOLEITH_EC_FIELD_GF8 ? 0xffu : 0xffffu;

    cr_params(f);
    cr_seed_for(cls);
    if (voleith_confrlnc_keygen(&cr_p, cr_seed, 16, 7, cr_perm, cr_L) != 0)
        abort();
    fill(raw, sizeof(raw), cls ? 0xa4093822299f31d0ULL : 0x082efa98ec4e6c89ULL);
    for (size_t i = 0; i < 12; i++)
        cr_P[i] = (uint16_t)((raw[2 * i] | (raw[2 * i + 1] << 8)) & mask);
    if (voleith_confrlnc_encrypt(&cr_p, cr_L, cr_perm, cr_P, cr_C) != 0)
        abort();
}

static void
cr16_key_prep(int cls)
{
    cr_key_prep_f(cls, VOLEITH_EC_FIELD_GF16);
}

static int
cr_encrypt_run(void)
{
    int rc = voleith_confrlnc_encrypt(&cr_p, cr_L, cr_perm, cr_P, cr_out);

    sink ^= (uint8_t)cr_out[0];
    return rc;
}

static int
cr_decrypt_run(void)
{
    int rc = voleith_confrlnc_decrypt(&cr_p, cr_L, cr_perm, cr_C, cr_out);

    sink ^= (uint8_t)cr_out[0];
    return rc;
}

/* ===== 3. AS-Waksman router ============================================ */
static size_t pr_perm[64];
static size_t pr_n;
static uint16_t pr_bits[1024];

static void
pr_make(int cls, size_t n)
{
    uint8_t raw[8 * 64];

    pr_n = n;
    /* class 0: the identity; class 1: a pseudo-random shuffle of it */
    for (size_t i = 0; i < n; i++)
        pr_perm[i] = i;
    if (!cls)
        return;
    fill(raw, sizeof(raw), 0x452821e638d01377ULL);
    for (size_t i = n; i-- > 1;) {
        size_t j =
            ((size_t)raw[2 * i] | ((size_t)raw[2 * i + 1] << 8)) % (i + 1);
        size_t t = pr_perm[i];

        pr_perm[i] = pr_perm[j];
        pr_perm[j] = t;
    }
}

static void
pr13_prep(int cls)
{
    pr_make(cls, 13);
}

static int
pr_run(void)
{
    int rc = voleith_perm_gf16_route(pr_perm, pr_n, pr_bits);

    sink ^= (uint8_t)pr_bits[0];
    return rc;
}

/* voleith_rlnc_confidential_gf16_build_witness, m = 3, l = 2 (n = 12),
 * with the certificate (inverse of L). */
#define CW_M 3u
#define CW_L 2u
static uint16_t cw_L[CW_M * CW_M];
static size_t cw_perm[CW_M * CW_L * 2u];
static uint16_t cw_out[4096];

static void
cw_prep(int cls)
{
    voleith_confrlnc_params_t p = {VOLEITH_EC_FIELD_GF16, 2, CW_M, CW_L};

    cr_seed_for(cls);
    if (voleith_confrlnc_keygen(&p, cr_seed, 16, 9, cw_perm, cw_L) != 0)
        abort();
}

static int
cw_run(void)
{
    int rc = voleith_rlnc_confidential_gf16_build_witness(cw_L, CW_M, CW_L,
                                                          cw_perm, 1, cw_out);

    sink ^= (uint8_t)cw_out[0];
    return rc;
}

/* ===== 4. RLNC witness builders ======================================== */
#define RW_K 3u
#define RW_SB 8u
static uint8_t rw_src[RW_K * RW_SB];
static uint16_t rw_coeffs[RW_K];
static uint16_t rw_out[RW_K * RW_SB / 2u + RW_K];

static void
rw_prep(int cls)
{
    uint8_t raw[2 * RW_K];

    fill(rw_src, sizeof(rw_src),
         cls ? 0xbe5466cf34e90c6cULL : 0xc0ac29b7c97c50ddULL);
    fill(raw, sizeof(raw), cls ? 0x3f84d5b5b5470917ULL : 0x9216d5d98979fb1bULL);
    for (size_t i = 0; i < RW_K; i++)
        rw_coeffs[i] = cls ? (uint16_t)(raw[2 * i] | (raw[2 * i + 1] << 8))
                           : (uint16_t)(i == 0); /* 1, 0, 0 against random */
}

static int
rw_secret_run(void)
{
    int rc = voleith_rlnc_gf16_membership_secret_build_witness(
        rw_src, RW_K, RW_SB, rw_coeffs, rw_out);

    sink ^= (uint8_t)rw_out[0];
    return rc;
}

/* ===== 5. chunk certificate and tree helpers =========================== */
#define CC_N 8u     /* chunks: depth 3 */
#define CC_INDEX 5u /* the public chunk index */
static voleith_rs_chunk_cert_layout_t cc_layout;
static uint8_t cc_fwk[32], cc_digests[CC_N * 64u], cc_sib[3u * 64u];
static uint8_t cc_root[64];
static uint8_t *cc_wit;

static void
cc_setup(void)
{
    voleith_gf8_circuit_t *c = voleith_gf8_circuit_new();

    fill(cc_digests, sizeof(cc_digests), 0xbe5466cf34e90c6cULL);
    fill(cc_sib, sizeof(cc_sib), 0xc0ac29b7c97c50ddULL);
    if (c == NULL || voleith_rs_chunk_cert_build_circuit(
                         c, &voleith_params_em_128f, VOLEITH_RS_CR_128, NULL,
                         CC_N, CC_INDEX, &cc_layout) != 0)
        abort();
    voleith_gf8_circuit_free(c);
    cc_wit = calloc(cc_layout.witness_bytes, 1);
    if (cc_wit == NULL)
        abort();
}

/* The class is the key: all-zero against pseudo-random. */
static void
cc_fwk_prep(int cls)
{
    memset(cc_fwk, 0, sizeof(cc_fwk));
    if (cls)
        fill(cc_fwk, sizeof(cc_fwk), 0x452821e638d01377ULL);
}

static int
cc_pub_run(void)
{
    int rc = voleith_rs_chunk_cert_build_witness(
        &voleith_params_em_128f, VOLEITH_RS_CR_128, NULL, CC_N, CC_INDEX,
        cc_fwk, cc_digests, cc_sib, &cc_layout, cc_wit);

    sink ^= cc_wit[0];
    return rc;
}

static int
cc_root_run(void)
{
    int rc = voleith_rs_tree_root(VOLEITH_RS_CR_128, NULL, cc_fwk, cc_digests,
                                  CC_N - 3u, cc_root, sizeof(cc_root));

    sink ^= cc_root[0];
    return rc;
}

/* ===== 6. Shipshape witness generation ================================= */
#define HDR                                                                    \
    ".shipshape 2\n"                                                           \
    "field GF(2^8) irreducible 0x11B\n"                                        \
    "stdlib crypto-v1\n"

static voleith_shipshape_parsed_t ss_parsed;
static uint8_t ss_ext[4096], ss_inst[256];
static size_t ss_ext_len, ss_inst_len;
static unsigned ss_flags;
static int ss_backends; /* 0 none, 1 aes, 2 constructions */

static void
ss_parse(const char *text, size_t inst_len, unsigned flags, int backends)
{
    if (voleith_shipshape_parse_buffer(&ss_parsed, text, 0, NULL) != 0)
        abort();
    ss_ext_len = voleith_shipshape_external_witness_len(&ss_parsed);
    ss_inst_len = inst_len;
    ss_flags = flags;
    ss_backends = backends;
    if (ss_ext_len > sizeof(ss_ext))
        abort();
    fill(ss_inst, sizeof(ss_inst), 0x6a09e667f3bcc908ULL);
}

/* register in the child, so that no other workload sees the table */
static void
ss_register(void)
{
    voleith_shipshape_witgen_reset();
    if (ss_backends == 1 && voleith_shipshape_witgen_register_aes() != 0)
        abort();
    if (ss_backends == 2 &&
        voleith_shipshape_witgen_register_constructions() != 0)
        abort();
}

/* class 0: all-zero external witness; class 1: pseudo-random bytes */
static void
ss_bytes_prep(int cls)
{
    ss_register();
    memset(ss_ext, 0, sizeof(ss_ext));
    if (cls)
        fill(ss_ext, ss_ext_len, 0xbb67ae8584caa73bULL);
}

static int
ss_run(void)
{
    uint8_t *out = NULL;
    size_t out_len = 0;
    int rc = voleith_shipshape_witness_gen(
        &ss_parsed, ss_ext, ss_ext_len, ss_inst_len ? ss_inst : NULL,
        ss_inst_len, ss_flags, &out, &out_len);

    if (rc == 0 && out_len != 0)
        sink ^= out[out_len - 1];
    free(out);
    return rc;
}

/* The three AES helper entries, through the registered AES backends. */
static const char ss_aes_text[] =
    HDR "WITNESS -> %a : byte\n"
        "WITNESS -> %k1 : byte[16]\n"
        "WITNESS -> %k2 : byte[32]\n"
        "stdlib/crypto/aes/sbox(%a) -> %b\n"
        "stdlib/crypto/aes/keyschedule_128(%k1) -> %rk1\n"
        "stdlib/crypto/aes/keyschedule_256(%k2) -> %rk2\n";
static void
ss_aes_backend_setup(void)
{
    ss_parse(ss_aes_text, 0, VOLEITH_SHIPSHAPE_WITGEN_SELF_CHECK, 1);
}

static const char ss_ring_text[] =
    HDR "WITNESS  -> %sk   : byte[16]\n"
        "WITNESS  -> %dirs : byte[3]\n"
        "WITNESS  -> %sib  : byte[48]\n"
        "INSTANCE -> %root : byte[16]\n"
        "stdlib/crypto/ring_sig/v1[aes_dm_norm](%sk, %dirs, %sib, %root)\n";
static const char ss_indexed_text[] =
    HDR "WITNESS  -> %target : byte[8]\n"
        "WITNESS  -> %low    : byte[8]\n"
        "WITNESS  -> %hi     : byte[8]\n"
        "WITNESS  -> %nidx   : byte[8]\n"
        "WITNESS  -> %sib    : byte[48]\n"
        "WITNESS  -> %dirs   : byte[3]\n"
        "INSTANCE -> %root   : byte[16]\n"
        "stdlib/crypto/indexed_merkle/nonmember_secret[aes_dm_d7]"
        "(%target, %low, %hi, %nidx, %sib, %dirs, %root)\n";

/* Where the secret bytes, the siblings and the three direction bytes are in
 * the external witness.  Class 0: zero secret, directions 000; class 1:
 * pseudo-random secret, directions 111. */
static size_t ss_secret_off, ss_secret_len, ss_sib_off, ss_sib_len, ss_dirs_off;

static void
ss_path_layout(size_t secret_off, size_t secret_len, size_t sib_off,
               size_t sib_len, size_t dirs_off)
{
    ss_secret_off = secret_off;
    ss_secret_len = secret_len;
    ss_sib_off = sib_off;
    ss_sib_len = sib_len;
    ss_dirs_off = dirs_off;
}

static void
ss_path_prep(int cls)
{
    ss_register();
    memset(ss_ext, 0, sizeof(ss_ext));
    fill(ss_ext + ss_sib_off, ss_sib_len, 0x3c6ef372fe94f82bULL);
    if (cls)
        fill(ss_ext + ss_secret_off, ss_secret_len, 0xa54ff53a5f1d36f1ULL);
    memset(ss_ext + ss_dirs_off, cls ? 1 : 0, 3);
}

static void
ss_ring_backend_setup(void)
{
    ss_parse(ss_ring_text, 16, 0, 2);
    ss_path_layout(0, 16, 19, 48, 16);
}

static void
ss_indexed_backend_setup(void)
{
    ss_parse(ss_indexed_text, 16, 0, 2);
    ss_path_layout(0, 32, 32, 48, 80);
}

/* ===== registry ======================================================== */
#define WL(id, name, what, setup, prep, run)                                   \
    static const ct_workload_t id = {name, what, setup, prep, run, 1}

WL(w_inv8, "ec_invert_ct_gf8",
   "voleith_ec_matrix_invert_ct, GF(2^8), 7 x 7: anti-diagonal against dense",
   inv8_setup, inv8_prep, inv_run);
WL(w_kg16, "confrlnc_keygen",
   "voleith_confrlnc_keygen, GF(2^16), t 2, m 4, l 3, two seeds", cr16_setup,
   cr16_seed_prep, cr_keygen_run);
WL(w_enc, "confrlnc_encrypt",
   "voleith_confrlnc_encrypt, GF(2^16), two keys and plaintexts", cr16_setup,
   cr16_key_prep, cr_encrypt_run);
WL(w_dec, "confrlnc_decrypt",
   "voleith_confrlnc_decrypt, GF(2^16), two keys and ciphertexts", cr16_setup,
   cr16_key_prep, cr_decrypt_run);
WL(w_pr13, "perm_gf16_route",
   "voleith_perm_gf16_route, n 13: the identity against a shuffle", no_setup,
   pr13_prep, pr_run);
WL(w_cw, "confrlnc_witness",
   "voleith_rlnc_confidential_gf16_build_witness, m 3, l 2, with the "
   "certificate, two keys",
   no_setup, cw_prep, cw_run);
WL(w_rws, "rlnc_secret_witness",
   "voleith_rlnc_gf16_membership_secret_build_witness, two sources and "
   "coding vectors",
   no_setup, rw_prep, rw_secret_run);
WL(w_ccp, "rs_chunk_cert_witness",
   "voleith_rs_chunk_cert_build_witness, em_128f, 8 chunks, two keys", cc_setup,
   cc_fwk_prep, cc_pub_run);
WL(w_root, "rs_tree_root", "voleith_rs_tree_root, CR_128, 5 chunks, two keys",
   cc_setup, cc_fwk_prep, cc_root_run);
WL(w_ssab, "shipshape_witness_aes_backend",
   "voleith_shipshape_witness_gen with the self-check, AES S-box and key "
   "schedules through the AES backends",
   ss_aes_backend_setup, ss_bytes_prep, ss_run);
WL(w_ssrb, "shipshape_witness_ring_backend",
   "voleith_shipshape_witness_gen, ring_sig/v1[aes_dm_norm] of depth 3 "
   "through the construction backend, key and directions differ",
   ss_ring_backend_setup, ss_path_prep, ss_run);
WL(w_ssib, "shipshape_witness_indexed_backend",
   "voleith_shipshape_witness_gen, indexed_merkle/nonmember_secret"
   "[aes_dm_d7] of depth 3 through the construction backend",
   ss_indexed_backend_setup, ss_path_prep, ss_run);

const ct_workload_t *const ct_workloads_erasure[] = {
    &w_inv8, &w_kg16, &w_enc,  &w_dec,  &w_pr13, &w_cw, &w_rws,
    &w_ccp,  &w_root, &w_ssab, &w_ssrb, &w_ssib, NULL,
};
