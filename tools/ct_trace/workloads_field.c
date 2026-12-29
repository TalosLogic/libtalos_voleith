/* Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * workloads_field.c - ct_trace workloads for the field kernels, the v3 VOLE
 * commitment and the GF(2^16) prover.
 *
 *   - the software GF(2^128/192/256) kernels (field_scalar.c) and the other
 *     core field functions, called directly on two operand classes;
 *   - voleith_vole_commit_crt (v3) on its own, and voleith_vcrt_apply_wcrt;
 *   - GF(2^16) less-than, every GF(2^16) gate kind on a v2 and a v3 set, and
 *     the respond half of the two-phase GF(2^16) prover.
 */
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include <ichor/util.h>

#include "ct_trace.h"
#include "field.h"
#include "field16.h"
#include "field_dispatch.h"
#include "gf16_circuit.h"
#include "gf16_proof.h"
#include "gf16_prover_internal.h"
#include "circuit_syndrome.h"
#include "proof.h"
#include "proof_header.h"
#include "crt_params.h"
#include "vc.h"
#include "vole.h"
#include "vole_crt.h"
#include "convert.h"

static const uint8_t wl_fs_seed[] = "ct_trace workload";
static const uint8_t wl_seed[32] = "ct_trace prover seed, public...";
static voleith_threading_opts_t wl_opts;
static voleith_proof_t wl_proof;
static volatile uint8_t wb_sink;

static void
wl_one_thread(void)
{
    /* One thread and no pool: the library starts no thread and the
     * commitment runs on the traced thread (ct_trace.c, "Threads"). */
    wl_opts.nthreads = 1;
    wl_opts.pool = NULL;
}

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

static void
no_setup(void)
{
}

/* ===== core field arithmetic, called directly ========================== */

/*
 * Operand classes: class 0 = all operands zero, class 1 = random with the
 * top and the bottom bit set, so every mask differs somewhere.
 */
static uint64_t fa[4], fb[4];

static void
f_prep(int cls)
{
    memset(fa, 0, sizeof(fa));
    memset(fb, 0, sizeof(fb));
    if (cls) {
        uint8_t ra[32], rb[32];

        wl_fill(ra, sizeof(ra), 0x0123456789abcdefULL);
        wl_fill(rb, sizeof(rb), 0xfedcba9876543210ULL);
        memcpy(fa, ra, 32);
        memcpy(fb, rb, 32);
        for (int i = 0; i < 4; i++) {
            fa[i] |= 0x8000000000000001ULL;
            fb[i] |= 0x8000000000000001ULL;
        }
    }
    /* Resolve the dispatch table outside the trace. */
    voleith_field_dispatch_init();
}

/* field_scalar.c: the three software kernels through their ops table. */
static int
f_scalar_run(void)
{
    voleith_gf128_t a1, b1, c1;
    voleith_gf192_t a2, b2, c2;
    voleith_gf256_t a3, b3, c3;

    memcpy(a1.v, fa, 16);
    memcpy(b1.v, fb, 16);
    memcpy(a2.v, fa, 24);
    memcpy(b2.v, fb, 24);
    memcpy(a3.v, fa, 32);
    memcpy(b3.v, fb, 32);
    voleith_field_ops_scalar.gf128_mul(&c1, &a1, &b1);
    voleith_field_ops_scalar.gf192_mul(&c2, &a2, &b2);
    voleith_field_ops_scalar.gf256_mul(&c3, &a3, &b3);
    /* squaring: both operands the same object */
    voleith_field_ops_scalar.gf128_mul(&a1, &c1, &c1);
    voleith_field_ops_scalar.gf192_mul(&a2, &c2, &c2);
    voleith_field_ops_scalar.gf256_mul(&a3, &c3, &c3);
    wb_sink ^= (uint8_t)(a1.v[0] ^ a2.v[0] ^ a3.v[0]);
    return 0;
}

/* field_clmul.c, the dispatch forwarders, GF(2^64), GF(2^8), GF(2^16),
 * ByteCombine and GF16Embed. */
static int
f_hw_run(void)
{
    voleith_gf128_t a1, b1, c1;
    voleith_gf192_t a2, b2, c2;
    voleith_gf256_t a3, b3, c3;
    uint8_t out[32], bits[8];
    uint8_t x = (uint8_t)fa[0], y = (uint8_t)fb[0];
    uint8_t xt = (uint8_t)(fa[0] >> 56), yt = (uint8_t)(fb[0] >> 56);
    uint16_t p = (uint16_t)fa[0], q = (uint16_t)fb[0];
    uint16_t pt = (uint16_t)(fa[0] >> 48), qt = (uint16_t)(fb[0] >> 48);
    uint64_t acc = 0;

    memcpy(a1.v, fa, 16);
    memcpy(b1.v, fb, 16);
    memcpy(a2.v, fa, 24);
    memcpy(b2.v, fb, 24);
    memcpy(a3.v, fa, 32);
    memcpy(b3.v, fb, 32);
    voleith_field_ops_clmul.gf128_mul(&c1, &a1, &b1);
    voleith_field_ops_clmul.gf192_mul(&c2, &a2, &b2);
    voleith_field_ops_clmul.gf256_mul(&c3, &a3, &b3);
    acc ^= c1.v[0] ^ c2.v[0] ^ c3.v[0];
    voleith_gf128_mul(&c1, &a1, &b1);
    voleith_gf192_mul(&c2, &a2, &b2);
    voleith_gf256_mul(&c3, &a3, &b3);
    acc ^= c1.v[1] ^ c2.v[2] ^ c3.v[3];
    acc ^= voleith_gf64_mul(fa[0], fb[0]);
    acc ^= voleith_gf64_mul(fa[1], fa[1]);

    acc ^= voleith_gf8_mul(x, y);
    acc ^= voleith_gf8_mul(xt, yt);
    acc ^= voleith_gf8_inv(x);
    acc ^= voleith_gf8_inv(xt);
    acc ^= voleith_gf8_inv(y);
    acc ^= voleith_gf16_mul(p, q);
    acc ^= voleith_gf16_mul(pt, qt);
    acc ^= voleith_gf16_inv(p);
    acc ^= voleith_gf16_inv(pt);
    acc ^= voleith_gf16_inv(q);

    for (int i = 0; i < 8; i++)
        bits[i] = (uint8_t)((fa[0] >> (i * 8)) | (fb[1] >> (i * 8 + 3)));
    for (int lam = 128; lam <= 256; lam += 64) {
        voleith_byte_combine(out, bits, lam);
        acc ^= out[0];
        voleith_gf16_embed(out, p, lam);
        acc ^= out[1];
        voleith_gf16_embed(out, pt, lam);
        acc ^= out[2];
        voleith_gf16_embed(out, q, lam);
        acc ^= out[3];
    }
    wb_sink ^= (uint8_t)acc;
    return 0;
}

/* ===== the VOLE commitment: parameters and root seed =================== */

static const voleith_params_t *vc_p;
static voleith_vc_params_t vc_vcp;
static uint8_t vc_root[32];
static const uint8_t vc_iv[16] = "ct_trace vole iv";
static unsigned int vc_ellhat;

static void
vc_setup_p(const voleith_params_t *p)
{
    vc_p = p;
    if (voleith_vc_params_init(&vc_vcp, (int)p->lambda, (int)p->tau,
                               (int)p->w_grind, (int)p->n_leafcom,
                               (int)p->T_open) != 0)
        abort();
    /* an ellhat that is not a multiple of 128 bits, so the PRG's partial
     * last block is on the path */
    vc_ellhat = 31u + 3u * p->lambda + 16u;
}

/* Two root seeds: all zero against random with every byte non-zero. */
static void
vc_prep(int cls)
{
    memset(vc_root, 0, sizeof(vc_root));
    if (cls) {
        wl_fill(vc_root, sizeof(vc_root), 0x9e3779b97f4a7c15ULL);
        for (size_t i = 0; i < sizeof(vc_root); i++)
            vc_root[i] |= 0x81u;
    }
}

/* ===== the VOLE commitment on its own, v3 (CRT) ======================== */

#define CRT_NMASK 5u /* d_zk = 2: d_zk + 3 masks */

static const vcrt_paramvole_t *crt_pv;
static voleith_bavc_t crt_bavc;
static uint8_t *crt_c, *crt_cmult, *crt_u, *crt_vbuf, *crt_ubar, *crt_vbar;
static uint8_t **crt_V;
static uint8_t crt_com[64];
static size_t crt_ell;

static void
crt_setup_p(const voleith_params_t *p)
{
    unsigned int nb = p->lambda / 8u;
    size_t ell_bytes;

    vc_setup_p(p);
    crt_pv = voleith_paramvole_for_id(voleith_params_set_id(p));
    if (crt_pv == NULL)
        abort();
    crt_ell = (size_t)p->lambda + 40u; /* witness bits, >= lambda */
    ell_bytes = (crt_ell + 7u) / 8u;
    crt_c = calloc(p->tau, ell_bytes);
    crt_cmult = calloc(CRT_NMASK, (crt_pv->assembled.nmult + 7u) / 8u);
    crt_u = calloc(1, ell_bytes);
    crt_vbuf = calloc(crt_ell, nb);
    crt_V = calloc(crt_ell, sizeof(*crt_V));
    crt_ubar = calloc(CRT_NMASK, nb);
    crt_vbar = calloc(CRT_NMASK, nb);
    if (!crt_c || !crt_cmult || !crt_u || !crt_vbuf || !crt_V || !crt_ubar ||
        !crt_vbar)
        abort();
    for (size_t j = 0; j < crt_ell; j++)
        crt_V[j] = crt_vbuf + j * nb;
}

static void
crt128f_setup(void)
{
    crt_setup_p(&voleith_params_em_128f_v3);
}

static int
crt_run(void)
{
    int rc = voleith_vole_commit_crt(
        &vc_vcp, crt_pv, vc_p->lambda, vc_root, vc_iv, crt_ell, CRT_NMASK,
        &crt_bavc, crt_com, crt_c, crt_cmult, crt_u, crt_V, crt_ubar, crt_vbar);

    if (rc == 0)
        wb_sink ^=
            (uint8_t)(crt_u[0] ^ crt_ubar[0] ^ crt_vbar[0] ^ crt_V[0][0]);
    return rc;
}

/* ===== the Wcrt map of the v3 commitment =============================== */

/* Wcrt applied to a secret Delta' (one lifted row), all six v3 sets. */
static uint8_t wc_dp[64];

static void
wc_prep(int cls)
{
    memset(wc_dp, 0, sizeof(wc_dp));
    if (cls) {
        wl_fill(wc_dp, sizeof(wc_dp), 0xbb67ae8584caa73bULL);
        for (size_t i = 0; i < sizeof(wc_dp); i++)
            wc_dp[i] |= 0x81u;
    }
}

static int
wc_run(void)
{
    static const voleith_params_t *const sets[6] = {
        &voleith_params_em_128s_v3, &voleith_params_em_128f_v3,
        &voleith_params_em_192s_v3, &voleith_params_em_192f_v3,
        &voleith_params_em_256s_v3, &voleith_params_em_256f_v3,
    };
    uint8_t out[32];

    for (int i = 0; i < 6; i++) {
        const vcrt_paramvole_t *pv =
            voleith_paramvole_for_id(voleith_params_set_id(sets[i]));

        if (pv == NULL || voleith_vcrt_apply_wcrt(&pv->tables, wc_dp, out,
                                                  sets[i]->lambda / 8u) != 0)
            return -1;
        wb_sink ^= out[0];
    }
    return 0;
}

/* ===== GF(2^16) proves ================================================= */

static const voleith_params_t *g_p;
static voleith_gf16_circuit_t *g_circ;
static voleith_gf16_t g_wit[64];
static size_t g_nwit;
static voleith_gf16_t g_inst[16];
static size_t g_ninst;

static int
g_prove_run(void)
{
    return voleith_gf16_prove(&wl_proof, g_p, g_circ, g_wit, g_nwit,
                              g_ninst ? g_inst : NULL, g_ninst, wl_fs_seed,
                              sizeof(wl_fs_seed), &wl_opts, wl_seed);
}

/* ----- less-than, width 12, one bit to a wire -------------------------- */

#define LT_W 12u

static void
g_lt_setup_p(const voleith_params_t *p)
{
    voleith_gf16_circuit_t *c = voleith_gf16_circuit_new();
    voleith_gf16_wire_id a[LT_W], b[LT_W];

    for (unsigned int i = 0; i < LT_W; i++)
        a[i] = voleith_gf16_add_witness(c);
    for (unsigned int i = 0; i < LT_W; i++)
        b[i] = voleith_gf16_add_witness(c);
    /* Bits by construction (w * w = w): the validator refuses a less-than
     * operand that is not. */
    for (unsigned int i = 0; i < LT_W; i++) {
        voleith_gf16_assert_product(c, a[i], a[i], a[i]);
        voleith_gf16_assert_product(c, b[i], b[i], b[i]);
    }
    voleith_gf16_assert_lt(c, a, b, LT_W);
    if (!voleith_gf16_circuit_ok(c) || voleith_gf16_circuit_validate(c) != 0)
        abort();
    g_circ = c;
    g_p = p;
    g_nwit = 2u * LT_W;
    g_ninst = 0;
}

static void
g_lt_setup(void)
{
    g_lt_setup_p(&voleith_params_em_128f_v3);
}

/*
 * MSB first.  Class 0: A = 0111 1111 1111, B = 1000 0000 0000 (the first
 * difference is the first bit, and every later bit has a > b).  Class 1:
 * A = 1010 1100 1110, B = 1010 1100 1111 (equal up to the last bit).
 */
static void
g_lt_prep(int cls)
{
    static const uint16_t A1 = 0xACE, B1 = 0xACF;

    wl_one_thread();
    for (unsigned int i = 0; i < LT_W; i++) {
        if (cls) {
            g_wit[i] = (voleith_gf16_t)((A1 >> (LT_W - 1u - i)) & 1u);
            g_wit[LT_W + i] = (voleith_gf16_t)((B1 >> (LT_W - 1u - i)) & 1u);
        } else {
            g_wit[i] = (voleith_gf16_t)(i == 0 ? 0 : 1);
            g_wit[LT_W + i] = (voleith_gf16_t)(i == 0 ? 1 : 0);
        }
    }
}

/* ----- every gate and constraint kind of degree 2 ---------------------- */

static void
g_all_setup_p(const voleith_params_t *p)
{
    static const uint16_t M[16] = {
        0x8001, 0x0002, 0x0104, 0x0008, 0x0010, 0x1020, 0x0040, 0x0080,
        0x0100, 0x0201, 0x0400, 0x0800, 0x1000, 0x2004, 0x4000, 0x8000};
    voleith_gf16_circuit_t *c = voleith_gf16_circuit_new();
    voleith_gf16_wire_id x0 = voleith_gf16_add_witness(c);
    voleith_gf16_wire_id x1 = voleith_gf16_add_witness(c);
    voleith_gf16_wire_id x2 = voleith_gf16_add_witness(c);  /* = x0 * x1 */
    voleith_gf16_wire_id sel = voleith_gf16_add_witness(c); /* a bit */
    voleith_gf16_wire_id x4 = voleith_gf16_add_witness(c);
    voleith_gf16_wire_id x5 = voleith_gf16_add_witness(c);
    voleith_gf16_wire_id x6 = voleith_gf16_add_witness(c);
    voleith_gf16_wire_id x7 = voleith_gf16_add_witness(c);
    voleith_gf16_wire_id k = voleith_gf16_add_const(c, 0x1d2c);
    voleith_gf16_wire_id pub = voleith_gf16_add_instance(c);
    voleith_gf16_wire_id m, sq, lm, xc, xr, mux, z;

    m = voleith_gf16_add_mul(c, x0, x1);
    voleith_gf16_assert_equal(c, m, x2);
    voleith_gf16_assert_product(c, x0, x1, x2);
    sq = voleith_gf16_add_square(c, x0);
    lm = voleith_gf16_add_linear_map(c, x1, M);
    xc = voleith_gf16_add_xor_const(c, sq, 0x5a5a);
    xr = voleith_gf16_add_xor(c, lm, xc);
    xr = voleith_gf16_add_xor(c, xr, k);
    mux = voleith_gf16_add_mux(c, xr, x4, sel);
    /* sel is a bit: sel * (sel + 1) = 0 */
    z = voleith_gf16_add_mul(c, sel, voleith_gf16_add_xor_const(c, sel, 1));
    voleith_gf16_assert_zero(c, z);
    /* the public output is masked by a free witness element: x5 = mux + pub */
    voleith_gf16_assert_equal(c, voleith_gf16_add_xor(c, mux, x5), pub);
    /* filler so the witness is above 128 bits on its own */
    voleith_gf16_assert_equal(c, voleith_gf16_add_mul(c, x6, x7),
                              voleith_gf16_add_mul(c, x7, x6));
    if (!voleith_gf16_circuit_ok(c))
        abort();
    g_circ = c;
    g_p = p;
    g_nwit = 8;
    g_ninst = 1;
    g_inst[0] = 0x0b0b;
}

static void
g_all_setup(void)
{
    g_all_setup_p(&voleith_params_em_128f);
}

static void
g_all_v3_setup(void)
{
    g_all_setup_p(&voleith_params_em_128f_v3);
}

static uint16_t
g_all_lin(uint16_t a)
{
    static const uint16_t M[16] = {
        0x8001, 0x0002, 0x0104, 0x0008, 0x0010, 0x1020, 0x0040, 0x0080,
        0x0100, 0x0201, 0x0400, 0x0800, 0x1000, 0x2004, 0x4000, 0x8000};
    uint16_t r = 0;

    for (int i = 0; i < 16; i++)
        r |= (uint16_t)((__builtin_popcount(M[i] & a) & 1) << i);
    return r;
}

/*
 * Class 0: every free element zero, sel = 0.  Class 1: dense elements with
 * the top bit set, sel = 1.  x2 and x5 follow from the others.
 */
static void
g_all_prep(int cls)
{
    uint16_t x0 = cls ? 0xfedc : 0, x1 = cls ? 0x8765 : 0;
    uint16_t sel = cls ? 1 : 0, x4 = cls ? 0xc3a5 : 0;
    uint16_t sq, lm, xr, mux;

    wl_one_thread();
    sq = voleith_gf16_mul(x0, x0);
    lm = g_all_lin(x1);
    xr = (uint16_t)(lm ^ sq ^ 0x5a5a ^ 0x1d2c);
    mux = sel ? x4 : xr;
    g_wit[0] = x0;
    g_wit[1] = x1;
    g_wit[2] = voleith_gf16_mul(x0, x1);
    g_wit[3] = sel;
    g_wit[4] = x4;
    g_wit[5] = (uint16_t)(mux ^ g_inst[0]);
    g_wit[6] = cls ? 0x8001 : 0;
    g_wit[7] = cls ? 0xffff : 0;
}

/* ===== the two-phase GF(2^16) prover =================================== */

static voleith_gf16_prover_commit_t *tp_ctx;
static uint8_t *tp_blob;
static uint8_t tp_rho[32];
static uint8_t tp_chall1[VOLEITH_CHALL1_BYTES_MAX];

/* rho is a secret of the commit: it differs with the class as well. */
static void
tp_prep_common(int cls)
{
    g_all_prep(cls);
    wl_fill(tp_rho, sizeof(tp_rho),
            cls ? 0x0f1e2d3c4b5a6978ULL : 0x1122334455667788ULL);
    wl_fill(tp_chall1, sizeof(tp_chall1), 0x5555aaaa3333ccccULL);
    tp_blob = malloc(voleith_gf16_commit_blob_size(g_p, g_circ));
    if (tp_blob == NULL)
        abort();
}

static void
tp_respond_prep(int cls)
{
    tp_prep_common(cls);
    if (voleith_gf16_prove_commit(&tp_ctx, g_p, g_circ, g_wit, g_inst,
                                  wl_fs_seed, sizeof(wl_fs_seed), tp_blob,
                                  &wl_opts, tp_rho) != 0)
        abort();
}

static int
tp_respond_run(void)
{
    return voleith_gf16_prove_respond(&wl_proof, tp_ctx, g_circ, g_wit, g_inst,
                                      tp_chall1, voleith_chall1_bytes(g_p));
}

/* ===== table ============================================================ */

#define WL_PROVE(sym, name, what, setup, prep, run)                            \
    static const ct_workload_t sym = {name, what, setup, prep, run, 0}
#define WL_CALL(sym, name, what, setup, prep, run)                             \
    static const ct_workload_t sym = {name, what, setup, prep, run, 1}

WL_CALL(wl_fs_dense, "field_scalar",
        "field_scalar gf128/192/256 mul and square, zero against dense",
        no_setup, f_prep, f_scalar_run);
WL_CALL(wl_fh_dense, "field_kernels",
        "clmul kernels, dispatch, gf64, gf8 mul/inv, gf16 mul/inv, "
        "ByteCombine, GF16Embed: zero against dense",
        no_setup, f_prep, f_hw_run);

WL_CALL(wl_crt128f, "vole_commit_crt",
        "voleith_vole_commit_crt, em_128f_v3, 5 masks, zero root seed "
        "against random",
        crt128f_setup, vc_prep, crt_run);

WL_PROVE(wl_g_lt, "gf16_v3_lt",
         "GF(2^16) prove, em_128f_v3, less-than of width 12, first "
         "difference at the first against the last bit",
         g_lt_setup, g_lt_prep, g_prove_run);
WL_PROVE(wl_g_all, "gf16_v2_all",
         "GF(2^16) prove, em_128f, every gate and degree-2 constraint kind",
         g_all_setup, g_all_prep, g_prove_run);
WL_PROVE(wl_g_all_v3, "gf16_v3_all",
         "GF(2^16) prove, em_128f_v3, every gate and degree-2 constraint "
         "kind",
         g_all_v3_setup, g_all_prep, g_prove_run);

WL_PROVE(wl_tp_respond_v3, "gf16_respond_v3",
         "voleith_gf16_prove_respond, em_128f_v3, fixed chall_1",
         g_all_v3_setup, tp_respond_prep, tp_respond_run);

WL_CALL(wl_wc, "vcrt_apply_wcrt",
        "voleith_vcrt_apply_wcrt, six v3 sets, zero Delta' against dense",
        no_setup, wc_prep, wc_run);

const ct_workload_t *const ct_workloads_field[] = {
    &wl_fs_dense, &wl_fh_dense,      &wl_crt128f, &wl_g_lt, &wl_g_all,
    &wl_g_all_v3, &wl_tp_respond_v3, &wl_wc,      NULL,
};
