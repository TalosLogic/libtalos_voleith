/* Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * workloads_gf8.c - ct_trace workloads for the GF(2^8) prover on circuits
 * with every gate and constraint kind.
 *
 * Two small "mixed" circuits, each with a free-gate block in front:
 *   LINEAR_MAP, SQUARE, XOR, XOR_CONST of secret wires, SCALE_INSTANCE and
 *   MUX_INSTANCE (public multiplier / selector), three MUL gates, a CONST
 *   wire, and ZERO / EQUAL / PRODUCT constraints.
 * v2 circuit (degree 2): + PRODUCT3 and one Groestl norm round pair of a
 *   2-column (16-byte) state with its 16 PRODUCT3 norm relations.
 * v3 circuit (degree 7): + one generic d7 S-box entry (4 bytes) and one
 *   Groestl d7 round pair of a 2-column state.
 * The S-box inputs come partly through LINEAR_MAP / XOR_CONST / SCALE_INSTANCE
 * gates, so those are tagged from secret wires.
 *
 * Classes.  "zr": class 0 has every free witness byte 0x00, class 1 fixed
 * pseudo-random bytes.  "cp": class 0 pseudo-random, class 1 its bitwise
 * complement, so every bit of every free byte differs.  The dependent
 * witness bytes (products, S-box outputs, norms, reset states) are solved in
 * prep(), untraced, and the witness is checked with the evaluator there.
 *
 * gf8_qs_v3_aes_lt_syn calls the prover's QuickSilver layer with synthetic
 * VOLE values (u, V, ubar, vbar) that differ between the classes the same
 * way; the whole call is recorded.  The prove workloads go through
 * voleith_gf8_prove; commit / respond through the two-phase entries.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ct_trace.h"
#include "field.h"
#include "aes_d7_gf8_circuit.h"
#include "aes_norm_gf8_circuit.h"
#include "gf8_circuit.h"
#include "gf8_proof.h"
#include "gf8_prover.h"
#include "grostl_d7_gf8_circuit.h"
#include "grostl_norm_gf8_circuit.h"
#include "proof.h"
#include "qs_degree.h"

static const uint8_t wl_fs_seed[] = "ct_trace workload gf8";
static const uint8_t wl_seed[32] = "ct_trace prover seed, public...";

static voleith_threading_opts_t wl_opts;
static voleith_proof_t wl_proof;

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
die(const char *what)
{
    fprintf(stderr, "ct_trace gf8 workload: %s\n", what);
    abort();
}

/* ----- the mixed circuits ---------------------------------------------- */

#define MX_FREE 8u
#define MX_NST 16u
#define MX_COLS 2u
#define MX_D7 4u
#define MX_NINST 3u
#define MX_MAXWIT 64u

static const uint8_t mx_M[8] = {0xa7, 0x3c, 0x5e, 0x91, 0x0b, 0xf4, 0x68, 0xd2};
static const uint8_t mx_shift[8] = {0, 1, 1, 0, 1, 0, 0, 1};
/* The public instance: equal in the two classes. */
static uint8_t mx_instance[MX_NINST] = {0x53, 0x01, 0x00};

typedef struct {
    voleith_gf8_circuit_t *c;
    int v3;
    size_t n_wit;
    /* witness byte offsets */
    size_t o_free, o_pw, o_e, o_p3, o_gs, o_gp, o_gt, o_di, o_do;
    /* wires whose values the dependent bytes are solved from */
    voleith_gf8_wire_id w_m2, w_state[MX_NST], w_din[MX_D7];
} mx_t;

static mx_t mx[2]; /* [0] v2, [1] v3 */
static uint8_t mx_wit[MX_MAXWIT];

static voleith_gf8_wire_id
mx_w(mx_t *m)
{
    m->n_wit++;
    return voleith_gf8_add_witness(m->c);
}

static void
mx_build(mx_t *m, int v3)
{
    voleith_gf8_circuit_t *c = voleith_gf8_circuit_new();
    voleith_gf8_wire_id inst[MX_NINST], f[MX_FREE], gsw[MX_NST];
    voleith_gf8_wire_id st[MX_NST], sti[MX_NST];
    voleith_gf8_wire_id l, sq, xc, x, sc, mxa, mxb, m0, m1, m2, pw, e, k, z;

    if (c == NULL)
        die("circuit_new");
    memset(m, 0, sizeof(*m));
    m->c = c;
    m->v3 = v3;
    for (unsigned int i = 0; i < MX_NINST; i++)
        inst[i] = voleith_gf8_add_instance(c);
    m->o_free = m->n_wit;
    for (unsigned int i = 0; i < MX_FREE; i++)
        f[i] = mx_w(m);

    l = voleith_gf8_add_linear_map(c, f[0], mx_M);
    sq = voleith_gf8_add_square(c, f[1]);
    xc = voleith_gf8_add_xor_const(c, f[2], 0x5a);
    x = voleith_gf8_add_xor(c, l, sq);
    sc = voleith_gf8_add_scale_instance(c, x, inst[0]);
    mxa = voleith_gf8_add_mux_instance(c, f[3], f[4], inst[1]);
    mxb = voleith_gf8_add_mux_instance(c, f[3], f[4], inst[2]);
    m0 = voleith_gf8_add_mul(c, sc, xc);
    m1 = voleith_gf8_add_mul(c, m0, mxa);
    m2 = voleith_gf8_add_mul(c, m1, voleith_gf8_add_xor(c, mxb, f[7]));
    m->w_m2 = m2;

    m->o_pw = m->n_wit;
    pw = mx_w(m);
    voleith_gf8_assert_product(c, f[5], f[6], pw);
    m->o_e = m->n_wit;
    e = mx_w(m);
    voleith_gf8_assert_equal(c, m2, e);
    voleith_gf8_assert_zero(c, voleith_gf8_add_xor(c, e, m2));
    k = voleith_gf8_add_const(c, 0x1d);
    z = voleith_gf8_add_xor(
        c, k,
        voleith_gf8_add_xor_const(c, voleith_gf8_add_xor(c, f[0], f[0]), 0x1d));
    voleith_gf8_assert_zero(c, z);

    if (!v3) {
        voleith_gf8_wire_id p3;

        m->o_p3 = m->n_wit;
        p3 = mx_w(m);
        voleith_gf8_assert_product3(c, f[0], f[1], f[2], p3);
    }

    /* The S-box input state: witness bytes, some through free gates. */
    m->o_gs = m->n_wit;
    for (unsigned int i = 0; i < MX_NST; i++)
        gsw[i] = mx_w(m);
    for (unsigned int i = 0; i < MX_NST; i++) {
        switch (i % 4u) {
        case 0:
            st[i] = voleith_gf8_add_linear_map(c, gsw[i], mx_M);
            break;
        case 1:
            st[i] = voleith_gf8_add_xor_const(c, gsw[i], (uint8_t)(0x10 + i));
            break;
        case 2:
            st[i] = voleith_gf8_add_scale_instance(c, gsw[i], inst[0]);
            break;
        default:
            st[i] = gsw[i];
            break;
        }
        m->w_state[i] = st[i];
    }

    if (!v3) {
        voleith_gf8_wire_id packed[MX_NST / 2u], norm[MX_NST];

        m->o_gp = m->n_wit;
        for (unsigned int i = 0; i < MX_NST / 2u; i++)
            packed[i] = mx_w(m);
        m->o_gt = m->n_wit;
        for (unsigned int i = 0; i < MX_NST; i++)
            sti[i] = mx_w(m);
        for (unsigned int i = 0; i < MX_NST; i++) {
            voleith_gf8_wire_id nib, a2, a16;

            nib = voleith_gf8_add_nibble(c, packed[i / 2u], i % 2u);
            norm[i] = voleith_gf8_add_norm_embed(c, nib);
            a2 = voleith_gf8_add_square(c, st[i]);
            a16 = voleith_gf8_add_square(c, a2);
            a16 = voleith_gf8_add_square(c, a16);
            a16 = voleith_gf8_add_square(c, a16);
            voleith_gf8_assert_product3(c, norm[i], a2, a16, st[i]);
        }
        voleith_gf8_assert_grostl_norm_roundpair(c, st, norm, sti, MX_NST,
                                                 MX_COLS, mx_shift, 1, 3);
    } else {
        voleith_gf8_wire_id di[MX_D7], din[MX_D7], dout[MX_D7];

        m->o_gt = m->n_wit;
        for (unsigned int i = 0; i < MX_NST; i++)
            sti[i] = mx_w(m);
        voleith_gf8_assert_grostl_d7_roundpair(c, st, sti, MX_NST, MX_COLS,
                                               mx_shift, 0, 5);
        m->o_di = m->n_wit;
        for (unsigned int i = 0; i < MX_D7; i++)
            di[i] = mx_w(m);
        m->o_do = m->n_wit;
        for (unsigned int i = 0; i < MX_D7; i++)
            dout[i] = mx_w(m);
        for (unsigned int i = 0; i < MX_D7; i++) {
            din[i] =
                (i & 1u) ? voleith_gf8_add_linear_map(c, di[i], mx_M) : di[i];
            m->w_din[i] = din[i];
        }
        voleith_gf8_assert_d7_sbox(c, din, dout, MX_D7);
    }
    if (!voleith_gf8_circuit_ok(c) || voleith_gf8_circuit_validate(c) != 0 ||
        m->n_wit > MX_MAXWIT ||
        voleith_gf8_circuit_witness_count(c) != m->n_wit)
        die("mixed circuit");
}

static uint8_t
aes_sbox(uint8_t x)
{
    uint8_t y = voleith_gf8_inv(x), r = 0x63;

    for (unsigned int i = 0; i < 8; i++) {
        unsigned int b =
            ((y >> i) ^ (y >> ((i + 4u) % 8u)) ^ (y >> ((i + 5u) % 8u)) ^
             (y >> ((i + 6u) % 8u)) ^ (y >> ((i + 7u) % 8u))) &
            1u;
        r ^= (uint8_t)(b << i);
    }
    return r;
}

/*
 * The witness of class `cls` under `mode` (0 = "zr", 1 = "cp").  Untraced.
 * Free bytes first, then the dependent bytes from the evaluator's wire
 * values; aborts unless the evaluator accepts the result.
 */
static void
mx_fill(const mx_t *m, int mode, int cls)
{
    uint8_t fr[MX_FREE + MX_NST + MX_D7], sv[MX_NST];
    uint8_t *wv;
    size_t nw = voleith_gf8_circuit_wire_count(m->c);

    wl_fill(fr, sizeof(fr), 0x9e3779b97f4a7c15ULL + (uint64_t)m->v3);
    if (mode == 0 && cls == 0)
        memset(fr, 0, sizeof(fr));
    if (mode == 1 && cls == 1)
        for (size_t i = 0; i < sizeof(fr); i++)
            fr[i] = (uint8_t)~fr[i];

    memset(mx_wit, 0, sizeof(mx_wit));
    memcpy(mx_wit + m->o_free, fr, MX_FREE);
    memcpy(mx_wit + m->o_gs, fr + MX_FREE, MX_NST);
    if (m->v3)
        memcpy(mx_wit + m->o_di, fr + MX_FREE + MX_NST, MX_D7);

    wv = calloc(nw, 1);
    if (wv == NULL)
        die("calloc");
    if (voleith_gf8_circuit_eval(m->c, mx_wit, mx_instance, wv) < 0)
        die("eval");
    mx_wit[m->o_pw] = voleith_gf8_mul(fr[5], fr[6]);
    mx_wit[m->o_e] = wv[m->w_m2];
    for (unsigned int i = 0; i < MX_NST; i++)
        sv[i] = wv[m->w_state[i]];
    if (!m->v3) {
        mx_wit[m->o_p3] = voleith_gf8_mul(voleith_gf8_mul(fr[0], fr[1]), fr[2]);
        voleith_grostl_norm_gf8_solve_pair(sv, MX_NST, MX_COLS, mx_shift, 1, 3,
                                           mx_wit + m->o_gp, mx_wit + m->o_gt);
    } else {
        voleith_grostl_d7_gf8_solve_pair(sv, MX_NST, MX_COLS, mx_shift, 0, 5,
                                         mx_wit + m->o_gt);
        for (unsigned int i = 0; i < MX_D7; i++)
            mx_wit[m->o_do + i] = aes_sbox(wv[m->w_din[i]]);
    }
    if (voleith_gf8_circuit_eval(m->c, mx_wit, mx_instance, wv) != 1)
        die("the solved witness does not satisfy the circuit");
    free(wv);
}

/* Untraced check that both classes of both modes prove and verify. */
static void
mx_check(const mx_t *m, const voleith_params_t *params)
{
    for (int mode = 0; mode < 2; mode++)
        for (int cls = 0; cls < 2; cls++) {
            voleith_proof_t proof = {NULL, 0};

            mx_fill(m, mode, cls);
            if (voleith_gf8_prove(&proof, params, m->c, mx_wit, m->n_wit,
                                  mx_instance, MX_NINST, wl_fs_seed,
                                  sizeof(wl_fs_seed), NULL, wl_seed) != 0 ||
                voleith_gf8_verify(&proof, params, m->c, mx_instance, MX_NINST,
                                   wl_fs_seed, sizeof(wl_fs_seed), NULL) != 0)
                die("prove / verify of a workload witness");
            voleith_proof_free(&proof);
        }
}

static int mx_built;

static void
mx_setup(void)
{
    if (mx_built)
        return;
    mx_build(&mx[0], 0);
    mx_build(&mx[1], 1);
    mx_check(&mx[0], &voleith_params_em_128f);
    mx_check(&mx[1], &voleith_params_em_128f_v3);
    mx_built = 1;
}

/* ----- direct QuickSilver calls ----------------------------------------- */

#define DQ_MAXROWS 4096u

static struct {
    voleith_gf8_circuit_t *c;
    const uint8_t *wit, *inst;
    unsigned int lambda, nb, d;
    size_t ell, ell_pfx, row_bytes, n_rows;
    uint8_t *u, *vbuf, *ubar, *vbar, *d_out;
    const uint8_t **V;
    uint8_t chall_2[3 * 32 + 8];
    uint8_t abuf[VOLEITH_QS_COEFFS_MAX][32];
    uint8_t *a_out[VOLEITH_QS_COEFFS_MAX];
    uint8_t prefix[32];
} dq;
static uint8_t *ev_wv;

/* Secret bytes of the VOLE layer for a class: zero / random ("zr"), or
 * random / complement ("cp"). */
static void
dq_secret(uint8_t *dst, size_t n, uint64_t tag, int mode, int cls)
{
    wl_fill(dst, n, tag);
    if (mode == 0 && cls == 0)
        memset(dst, 0, n);
    if (mode == 1 && cls == 1)
        for (size_t i = 0; i < n; i++)
            dst[i] = (uint8_t)~dst[i];
}

static void
dq_alloc(voleith_gf8_circuit_t *c, const uint8_t *wit, const uint8_t *inst,
         int v3, unsigned int lambda, int mode, int cls)
{
    size_t n_mul = voleith_gf8_circuit_mul_count(c);
    size_t ulen;

    dq.c = c;
    dq.wit = wit;
    dq.inst = inst;
    dq.lambda = lambda;
    dq.nb = lambda / 8u;
    dq.d = voleith_gf8_circuit_qs_degree(c);
    dq.ell_pfx = v3 ? dq.nb : 0u;
    dq.ell = dq.ell_pfx + voleith_gf8_circuit_witness_count(c) + n_mul;
    if (v3) {
        dq.n_rows = dq.ell * 8u;
        dq.row_bytes = dq.nb;
        ulen = dq.ell;
    } else {
        dq.n_rows = lambda;
        dq.row_bytes = dq.ell + (size_t)dq.d * dq.nb;
        ulen = dq.row_bytes;
    }
    if (dq.n_rows > DQ_MAXROWS)
        die("rows");
    dq.u = malloc(ulen);
    dq.vbuf = malloc(dq.n_rows * dq.row_bytes);
    dq.V = malloc(dq.n_rows * sizeof(*dq.V));
    dq.ubar = malloc((size_t)(dq.d + 3u) * dq.nb);
    dq.vbar = malloc((size_t)(dq.d + 3u) * dq.nb);
    dq.d_out = malloc(dq.ell);
    if (!dq.u || !dq.vbuf || !dq.V || !dq.ubar || !dq.vbar || !dq.d_out)
        die("malloc");
    dq_secret(dq.u, ulen, 0x1111111111111111ULL, mode, cls);
    dq_secret(dq.vbuf, dq.n_rows * dq.row_bytes, 0x2222222222222222ULL, mode,
              cls);
    dq_secret(dq.ubar, (size_t)(dq.d + 3u) * dq.nb, 0x3333333333333333ULL, mode,
              cls);
    dq_secret(dq.vbar, (size_t)(dq.d + 3u) * dq.nb, 0x4444444444444444ULL, mode,
              cls);
    dq_secret(dq.prefix, sizeof(dq.prefix), 0x5555555555555555ULL, mode, cls);
    for (size_t i = 0; i < dq.n_rows; i++)
        dq.V[i] = dq.vbuf + i * dq.row_bytes;
    wl_fill(dq.chall_2, sizeof(dq.chall_2), 0x7777777777777777ULL); /* public */
    for (unsigned int i = 0; i < VOLEITH_QS_COEFFS_MAX; i++)
        dq.a_out[i] = dq.abuf[i];
    ev_wv = calloc(voleith_gf8_circuit_wire_count(c), 1);
    if (ev_wv == NULL)
        die("calloc");
}

static int
dq_qs_v3_run(void)
{
    return voleith_gf8_qs_prove_crt(dq.c, dq.wit, dq.inst, dq.lambda, dq.u,
                                    dq.V, dq.ubar, dq.vbar, dq.chall_2,
                                    dq.d_out, dq.a_out, dq.ell_pfx);
}

/* ----- AES round pairs, less-than, syndrome (direct calls) ---------------- */

/*
 * The workload of this section is gf8_qs_v3_aes_lt_syn: the v3 circuit with
 * the "zr" classes.  ax_setup also builds the v2 circuit and proves and
 * verifies both circuits in both classes of both modes; that checks the
 * fill functions, and no workload traces the v2 circuit or the "cp"
 * classes.
 *
 * v2 circuit: one AES norm round pair (state through free gates, secret
 * round key, packed norms, reset state) with its 16 PRODUCT3 norm relations.
 * v3 circuit: one AES d7 round pair with a secret round key, a less-than of
 * width 12 and a syndrome constraint (t 2, idx_bits 4, p 7, n0 2).
 *
 * Less-than classes.  "zr": a = 0, b = 1 at its second bit / at its last
 * bit.  "cp": the first difference is at the last bit / at the first bit,
 * with different bits elsewhere.
 * Syndrome classes.  "zr": supports {0, 7} / {8, 10}: different supports
 * with the same non-zero syndrome (bits 1 and 3).  "cp": indexes (5, 10) /
 * (10, 5): every index bit complemented.
 */
#define AX_LTW 12u
#define AX_T 2u
#define AX_IB 4u
#define AX_P 7u
#define AX_N0 2u
#define AX_MAXWIT 96u

static const uint8_t ax_m[1] = {0x0b}; /* circulant row: bits 0, 1, 3 */
/* Instance: the SCALE_INSTANCE byte, then the p syndrome bits of the mode
 * ("zr": bits 1, 3; "cp": bits 1, 3, 5, 6).  Public: equal in both classes. */
static const uint8_t ax_instance_mode[2][1u + AX_P] = {
    {0x53, 0, 1, 0, 1, 0, 0, 0},
    {0x53, 0, 1, 0, 1, 0, 1, 1},
};
static uint8_t ax_instance[1u + AX_P];

typedef struct {
    voleith_gf8_circuit_t *c;
    int v3;
    size_t n_wit, n_inst;
    size_t o_st, o_k, o_gp, o_gt, o_lt, o_syn;
    voleith_gf8_wire_id w_state[16];
} ax_t;

static ax_t ax[2];
static uint8_t ax_wit[AX_MAXWIT];

static voleith_gf8_wire_id
ax_w(ax_t *m)
{
    m->n_wit++;
    return voleith_gf8_add_witness(m->c);
}

static void
ax_build(ax_t *m, int v3)
{
    voleith_gf8_circuit_t *c = voleith_gf8_circuit_new();
    voleith_gf8_wire_id inst0, s[AX_P], stw[16], st[16], k[16], sti[16];

    if (c == NULL)
        die("circuit_new");
    memset(m, 0, sizeof(*m));
    m->c = c;
    m->v3 = v3;
    inst0 = voleith_gf8_add_instance(c);
    m->n_inst = 1;
    if (v3) {
        for (unsigned int j = 0; j < AX_P; j++)
            s[j] = voleith_gf8_add_instance(c);
        m->n_inst += AX_P;
    }
    m->o_st = m->n_wit;
    for (unsigned int i = 0; i < 16; i++)
        stw[i] = ax_w(m);
    m->o_k = m->n_wit;
    for (unsigned int i = 0; i < 16; i++)
        k[i] = ax_w(m);
    for (unsigned int i = 0; i < 16; i++) {
        switch (i % 4u) {
        case 0:
            st[i] = voleith_gf8_add_xor_const(c, stw[i], (uint8_t)(0x20 + i));
            break;
        case 1:
            st[i] = voleith_gf8_add_scale_instance(c, stw[i], inst0);
            break;
        case 2:
            st[i] = voleith_gf8_add_linear_map(c, stw[i], mx_M);
            break;
        default:
            st[i] = stw[i];
            break;
        }
        m->w_state[i] = st[i];
    }
    if (!v3) {
        voleith_gf8_wire_id packed[8], norm[16];

        m->o_gp = m->n_wit;
        for (unsigned int i = 0; i < 8; i++)
            packed[i] = ax_w(m);
        m->o_gt = m->n_wit;
        for (unsigned int i = 0; i < 16; i++)
            sti[i] = ax_w(m);
        for (unsigned int i = 0; i < 16; i++) {
            voleith_gf8_wire_id nib, a2, a16;

            nib = voleith_gf8_add_nibble(c, packed[i / 2u], i % 2u);
            norm[i] = voleith_gf8_add_norm_embed(c, nib);
            a2 = voleith_gf8_add_square(c, st[i]);
            a16 = voleith_gf8_add_square(c, a2);
            a16 = voleith_gf8_add_square(c, a16);
            a16 = voleith_gf8_add_square(c, a16);
            voleith_gf8_assert_product3(c, norm[i], a2, a16, st[i]);
        }
        voleith_gf8_assert_aes_norm_roundpair(c, st, norm, sti, k, 16, 0);
    } else {
        voleith_gf8_wire_id a[AX_LTW], b[AX_LTW], idx[AX_T * AX_IB];

        m->o_gt = m->n_wit;
        for (unsigned int i = 0; i < 16; i++)
            sti[i] = ax_w(m);
        voleith_gf8_assert_aes_d7_roundpair(c, st, sti, k, 16);
        m->o_lt = m->n_wit;
        for (unsigned int i = 0; i < AX_LTW; i++)
            a[i] = ax_w(m);
        for (unsigned int i = 0; i < AX_LTW; i++)
            b[i] = ax_w(m);
        /* Bits by construction (w * w = w): the validator refuses a
         * less-than operand or a syndrome index wire that is not. */
        for (unsigned int i = 0; i < AX_LTW; i++) {
            voleith_gf8_assert_product(c, a[i], a[i], a[i]);
            voleith_gf8_assert_product(c, b[i], b[i], b[i]);
        }
        voleith_gf8_assert_lt(c, a, b, AX_LTW);
        m->o_syn = m->n_wit;
        for (unsigned int i = 0; i < AX_T * AX_IB; i++) {
            idx[i] = ax_w(m);
            voleith_gf8_assert_product(c, idx[i], idx[i], idx[i]);
        }
        voleith_gf8_assert_syndrome(c, idx, s, AX_T, AX_IB, AX_P, AX_N0, ax_m);
    }
    if (!voleith_gf8_circuit_ok(c) || voleith_gf8_circuit_validate(c) != 0 ||
        m->n_wit > AX_MAXWIT ||
        voleith_gf8_circuit_witness_count(c) != m->n_wit)
        die("aes circuit");
}

static void
ax_bits(uint8_t *dst, unsigned int v, unsigned int width)
{
    for (unsigned int i = 0; i < width; i++)
        dst[i] = (uint8_t)((v >> (width - 1u - i)) & 1u); /* MSB first */
}

static void
ax_fill(const ax_t *m, int mode, int cls)
{
    uint8_t fr[32], sv[16];
    uint8_t *wv;
    size_t nw = voleith_gf8_circuit_wire_count(m->c);

    wl_fill(fr, sizeof(fr), 0xd1b54a32d192ed03ULL + (uint64_t)m->v3);
    if (mode == 0 && cls == 0)
        memset(fr, 0, sizeof(fr));
    if (mode == 1 && cls == 1)
        for (size_t i = 0; i < sizeof(fr); i++)
            fr[i] = (uint8_t)~fr[i];
    memcpy(ax_instance, ax_instance_mode[mode], sizeof(ax_instance));
    memset(ax_wit, 0, sizeof(ax_wit));
    memcpy(ax_wit + m->o_st, fr, 16);
    memcpy(ax_wit + m->o_k, fr + 16, 16);
    if (m->v3) {
        static const unsigned int lt_a[2][2] = {{0x000, 0x000}, {0xaaa, 0x554}};
        static const unsigned int lt_b[2][2] = {{0x400, 0x001}, {0xaab, 0xd54}};
        static const unsigned int sy[2][2][AX_T] = {{{0, 7}, {8, 10}},
                                                    {{5, 10}, {10, 5}}};

        ax_bits(ax_wit + m->o_lt, lt_a[mode][cls], AX_LTW);
        ax_bits(ax_wit + m->o_lt + AX_LTW, lt_b[mode][cls], AX_LTW);
        for (unsigned int t = 0; t < AX_T; t++)
            ax_bits(ax_wit + m->o_syn + t * AX_IB, sy[mode][cls][t], AX_IB);
    }
    wv = calloc(nw, 1);
    if (wv == NULL)
        die("calloc");
    if (voleith_gf8_circuit_eval(m->c, ax_wit, ax_instance, wv) < 0)
        die("eval");
    for (unsigned int i = 0; i < 16; i++)
        sv[i] = wv[m->w_state[i]];
    if (!m->v3)
        voleith_aes_norm_gf8_solve_pair(sv, fr + 16, ax_wit + m->o_gp,
                                        ax_wit + m->o_gt);
    else
        voleith_aes_d7_gf8_solve_pair(sv, fr + 16, ax_wit + m->o_gt);
    if (voleith_gf8_circuit_eval(m->c, ax_wit, ax_instance, wv) != 1)
        die("the solved AES witness does not satisfy the circuit");
    free(wv);
}

static int ax_built;

static void
ax_setup(void)
{
    if (ax_built)
        return;
    for (int v3 = 0; v3 < 2; v3++) {
        const voleith_params_t *params =
            v3 ? &voleith_params_em_128f_v3 : &voleith_params_em_128f;

        ax_build(&ax[v3], v3);
        for (int mode = 0; mode < 2; mode++)
            for (int cls = 0; cls < 2; cls++) {
                voleith_proof_t proof = {NULL, 0};

                ax_fill(&ax[v3], mode, cls);
                if (voleith_gf8_prove(&proof, params, ax[v3].c, ax_wit,
                                      ax[v3].n_wit, ax_instance, ax[v3].n_inst,
                                      wl_fs_seed, sizeof(wl_fs_seed), NULL,
                                      wl_seed) != 0 ||
                    voleith_gf8_verify(&proof, params, ax[v3].c, ax_instance,
                                       ax[v3].n_inst, wl_fs_seed,
                                       sizeof(wl_fs_seed), NULL) != 0)
                    die("prove / verify of an AES workload witness");
                voleith_proof_free(&proof);
            }
    }
    ax_built = 1;
}

/* The v3 circuit at lambda 128, mode "zr". */
static void
ax_prep_v3_128_zr(int cls)
{
    ax_fill(&ax[1], 0, cls);
    dq_alloc(ax[1].c, ax_wit, ax_instance, 1, 128, 0, cls);
}

/* ----- one-shot prove ---------------------------------------------------- */

static void
pv_prep_v3_cp(int cls)
{
    wl_one_thread();
    mx_fill(&mx[1], 1, cls);
}

static void
pv_prep_v2_cp(int cls)
{
    wl_one_thread();
    mx_fill(&mx[0], 1, cls);
}

static int
pv_v2_run(void)
{
    return voleith_gf8_prove(&wl_proof, &voleith_params_em_128f, mx[0].c,
                             mx_wit, mx[0].n_wit, mx_instance, MX_NINST,
                             wl_fs_seed, sizeof(wl_fs_seed), &wl_opts, wl_seed);
}

static int
pv_v3_run(void)
{
    return voleith_gf8_prove(&wl_proof, &voleith_params_em_128f_v3, mx[1].c,
                             mx_wit, mx[1].n_wit, mx_instance, MX_NINST,
                             wl_fs_seed, sizeof(wl_fs_seed), &wl_opts, wl_seed);
}

/* ----- two-phase: commit, then respond to a fixed chall_1 ----------------- */

static voleith_gf8_prover_commit_t *tp_ctx;
static uint8_t *tp_blob;
static uint8_t tp_chall_1[VOLEITH_CHALL1_BYTES_MAX];
static const voleith_params_t *tp_params;
static const mx_t *tp_m;

static void
tp_prep(int v3, int mode, int cls, int commit_now)
{
    tp_m = &mx[v3];
    tp_params = v3 ? &voleith_params_em_128f_v3 : &voleith_params_em_128f;
    wl_one_thread();
    mx_fill(tp_m, mode, cls);
    tp_blob = malloc(voleith_gf8_commit_blob_size(tp_params, tp_m->c));
    if (tp_blob == NULL)
        die("malloc");
    wl_fill(tp_chall_1, sizeof(tp_chall_1), 0x8888888888888888ULL); /* public */
    if (commit_now &&
        voleith_gf8_prove_commit(&tp_ctx, tp_params, tp_m->c, mx_wit,
                                 mx_instance, wl_fs_seed, sizeof(wl_fs_seed),
                                 tp_blob, &wl_opts, wl_seed) != 0)
        die("commit");
}

static int
tp_commit_run(void)
{
    return voleith_gf8_prove_commit(&tp_ctx, tp_params, tp_m->c, mx_wit,
                                    mx_instance, wl_fs_seed, sizeof(wl_fs_seed),
                                    tp_blob, &wl_opts, wl_seed);
}

static int
tp_respond_run(void)
{
    return voleith_gf8_prove_respond(&wl_proof, tp_ctx, tp_m->c, mx_wit,
                                     mx_instance, tp_chall_1,
                                     voleith_chall1_bytes(tp_params));
}

static void
tp_prep_commit_v3(int cls)
{
    tp_prep(1, 1, cls, 0);
}

static void
tp_prep_respond_v3(int cls)
{
    tp_prep(1, 1, cls, 1);
}

/* ----- table ------------------------------------------------------------ */

#define WL_PROVE(sym, name, what, setup, prep, run)                            \
    static const ct_workload_t sym = {name, what, setup, prep, run, 0}
#define WL_CALL(sym, name, what, setup, prep, run)                             \
    static const ct_workload_t sym = {name, what, setup, prep, run, 1}

WL_PROVE(w_pv_v2_cp, "gf8_v2_mixed",
         "voleith_gf8_prove, em_128f, v2 mixed circuit, random / complement",
         mx_setup, pv_prep_v2_cp, pv_v2_run);
WL_PROVE(w_pv_v3_cp, "gf8_v3_mixed",
         "voleith_gf8_prove, em_128f_v3, v3 mixed circuit, random / complement",
         mx_setup, pv_prep_v3_cp, pv_v3_run);

WL_CALL(w_tp_commit_v3, "gf8_commit_v3",
        "voleith_gf8_prove_commit, em_128f_v3, v3 mixed circuit", mx_setup,
        tp_prep_commit_v3, tp_commit_run);
WL_PROVE(w_tp_respond_v3, "gf8_respond_v3",
         "voleith_gf8_prove_respond, em_128f_v3, v3 mixed circuit, fixed "
         "chall_1",
         mx_setup, tp_prep_respond_v3, tp_respond_run);

WL_CALL(w_ax_qs_v3z, "gf8_qs_v3_aes_lt_syn",
        "voleith_gf8_qs_prove_crt, lambda 128, AES d7 round pair + less-than "
        "+ syndrome, zero / random, LT early / late, supports {0,7} / {8,10}",
        ax_setup, ax_prep_v3_128_zr, dq_qs_v3_run);

const ct_workload_t *const ct_workloads_gf8[] = {
    &w_pv_v2_cp,      &w_pv_v3_cp,  &w_tp_commit_v3,
    &w_tp_respond_v3, &w_ax_qs_v3z, NULL,
};
