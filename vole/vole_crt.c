/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * vole_crt.c - FAEST v3 CRT-based VOLE commitment and reconstruction
 * (spec Figs 6.2 / 6.3).  See vole_crt.h.
 *
 * Serial reference implementation.  The CRT mask + free-XOR layer uses only
 * F2-linear maps (Wcrt / Wtree / Wgate), per-instance polynomial residues mod
 * M_i, and a multiply by the public Mtree, plus the H5 gate hash; no F2^lambda
 * field multiply appears here (that enters only in the VOLE-correlation
 * identity the round-trip test checks).
 *
 * Constant-time, prover key path (T3.2).  The free-XOR label reuses the secret
 * witness VOLE rows, so the commit path is held to the key-path CT bar: every
 * branch and memory index is a function of public structure (loop bounds, the
 * G/F/Wtree/Wgate/Wcrt table rows, the tree degrees d_i), and each secret bit
 * is consumed only by a data-oblivious op: an unconditional masked write
 * (put_bit), an XOR / parity against a public row, an ichor_ct_mask64 blend, or
 * H5 (SHAKE).  The two polynomial operations on secret operands deliberately do
 * NOT use the offline, non-CT arithmetic of crt/gf2x (whose header forbids
 * secret inputs for it; this file does use its three data-independent
 * routines, zero / load_bytes / store_bytes, on secret rows): the reduction
 * mod M_i is crt_reduce_tree_ct (a fixed-schedule masked
 * reduction on <= 2*d_i bits), and Mtree * ToPoly(u_hi) shifts the PUBLIC Mtree
 * by public indices and blends each copy under a mask of the secret u_hi bit.
 * Per the verify-CT-at-the-asm rule this is confirmed by the dudect targets and
 * the disasm/ctgrind spot-check, not by source inspection alone.
 *
 * Reconstruct is the verifier side; its Q / Delta are not the prover's secret
 * key, so it is not the key-path CT concern, but it shares voleith_crt_residues /
 * voleith_crt_combine / voleith_crt_lift_row and so inherits the same constant-time form.
 */

#include "vole_crt.h"

#include "convert.h"
#include "gf2x.h"
#include "hash.h"
#include "prg.h"
#include "util.h"
#include "stack_scrub.h"

#include <ichor/pool.h>

#include <stdlib.h>
#include <string.h>

/* PRG tweak for the mask top bits: PRG(r, iv, 2^31 - 1; nmask * w_grind). */
#define VOLE_CRT_UHI_TWEAK UINT32_C(0x7fffffff)

/* Bytes to hold an n_delta-bit vector (n_delta <= VCRT_NDELTA_MAX). */
#define VOLE_CRT_NDELTA_BYTES ((VCRT_NDELTA_MAX + 7) / 8)

/*
 * voleith_crt_label and the mask-value helpers (voleith_crt_residues / voleith_crt_combine /
 * voleith_crt_lift_row) are internal statics, but the T3.2 dudect timing harness
 * measures them directly for the constant-time acceptance.  When
 * VOLEITH_CRT_PROBE is defined (the tools/dudect core build only, see
 * tools/dudect/CMakeLists.txt) they gain external linkage so
 * targets_vole_crt_ct.c can call them; the production build keeps them static.
 * Prototypes live in vole/vole_crt_probe.h (harness-only; not a public API).
 */
#ifdef VOLEITH_CRT_PROBE
#define VCRT_PROBE_LINKAGE
#else
#define VCRT_PROBE_LINKAGE static
#endif

/* ================================================================
 * H5 gate-label hash
 * ================================================================ */

void
voleith_crt_h5(unsigned int lambda, const uint8_t iv[16], uint32_t e,
               const uint8_t *label, unsigned int nmask, uint8_t *out)
{
    voleith_hash_ctx_t ctx;
    const uint8_t dsep = 5;
    size_t lambda_bytes = lambda / 8u;
    size_t nmask_bytes = (nmask + 7u) / 8u;

    /*
     * SHAKE(iv || BitDec(e, 32) || L || 0x05, nmask).  _absorb_u32_le writes
     * e as a little-endian 32-bit word, which is BitDec(e, 32) packed LSB
     * first.  SHAKE128 at lambda=128, SHAKE256 otherwise.
     */
    if (lambda == 128) {
        voleith_shake128_init(&ctx);
        voleith_shake128_absorb(&ctx, iv, 16);
        voleith_shake128_absorb_u32_le(&ctx, e);
        voleith_shake128_absorb(&ctx, label, lambda_bytes);
        voleith_shake128_absorb(&ctx, &dsep, 1);
        voleith_shake128_squeeze(&ctx, out, nmask_bytes);
    } else {
        voleith_shake256_init(&ctx);
        voleith_shake256_absorb(&ctx, iv, 16);
        voleith_shake256_absorb_u32_le(&ctx, e);
        voleith_shake256_absorb(&ctx, label, lambda_bytes);
        voleith_shake256_absorb(&ctx, &dsep, 1);
        voleith_shake256_squeeze(&ctx, out, nmask_bytes);
    }
    voleith_hash_ctx_clear(&ctx);

    /* Clear the high bits past nmask in the final byte. */
    if (nmask % 8u != 0u)
        out[nmask_bytes - 1u] &= (uint8_t)((1u << (nmask % 8u)) - 1u);
}

/* ================================================================
 * Small bit / parity helpers
 * ================================================================ */

static inline unsigned int
bit_at(const uint8_t *buf, size_t pos)
{
    return (unsigned int)((buf[pos >> 3] >> (pos & 7u)) & 1u);
}

static inline void
set_bit(uint8_t *buf, size_t pos)
{
    buf[pos >> 3] |= (uint8_t)(1u << (pos & 7u));
}

/* Parity of (a AND b) over `words` 64-bit words. */
static unsigned int
and_parity(const uint64_t *a, const uint64_t *b, unsigned int words)
{
    uint64_t acc = 0;
    unsigned int w;

    for (w = 0; w < words; w++)
        acc ^= a[w] & b[w];
    return (unsigned int)((unsigned long long)__builtin_popcountll(acc) & 1u);
}

/*
 * Write bit value `v` (0/1) at position `pos` of a byte buffer, unconditionally.
 * The address is public (a loop index); only the value is secret, so an OR of
 * the shifted value is constant-time.  This is the constant-time replacement
 * for the `if (bit) set_bit(...)` idiom; the buffer must be pre-zeroed at `pos`.
 */
static inline void
put_bit(uint8_t *buf, size_t pos, unsigned int v)
{
    buf[pos >> 3] |= (uint8_t)((v & 1u) << (pos & 7u));
}

/* put_bit for a 64-bit-word bitmap (gate-share vectors, gf2x word arrays). */
static inline void
put_bit64(uint64_t *w, size_t pos, unsigned int v)
{
    w[pos >> 6] |= (uint64_t)(v & 1u) << (pos & 63u);
}

/*
 * Constant-time reduction of a packed F2 polynomial modulo a tree modulus: the
 * key-path replacement for voleith_gf2x_mod on secret operands (crt/gf2x is offline and
 * non-CT by contract and must not see secrets).  `value` is the polynomial to
 * reduce (degree < 2*degree; tree degrees d_i are <= 12, so it fits a uint32);
 * `modw` is the full degree-`degree` modulus (the low degree+1 bits of M_i, its
 * x^degree term set).  Returns the degree-`degree` remainder in the low
 * `degree` bits.  The iteration count is fixed by the public `degree` and each
 * step is an unconditional masked XOR via ichor_ct_mask64, so there is no
 * secret-dependent branch or index.  (Mirrors faest-ref v3.0.3
 * reduce_tree_product in shape; oracle only, independently written.)
 */
static uint32_t
crt_reduce_tree_ct(uint32_t value, uint32_t modw, unsigned int degree)
{
    unsigned int bit;

    for (bit = 2u * degree; bit > degree; --bit) {
        uint32_t mask = (uint32_t)ichor_ct_mask64((value >> (bit - 1u)) & 1u);
        value ^= (modw << (bit - degree - 1u)) & mask;
    }
    return value;
}

/* ================================================================
 * Shared CRT mask-layer helpers (used by commit and reconstruct)
 * ================================================================ */

/*
 * Per-instance residues r_tilde_{m,i} for mask m (spec Fig 6.2 line 17 / 6.3
 * line 19): for each instance i, build sum_{t<di} x^t * ToPoly(col-bits at row
 * lm+t; di) mod M_i, and pack the di coefficient bits at offset start[i] into
 * the n_delta-bit `rtilde`.  `cols` are the Sigma-di column vectors (each
 * ellhat bits); `lm` = ell + m*d0.
 */
VCRT_PROBE_LINKAGE void
voleith_crt_residues(const vcrt_paramvole_t *pv, uint8_t **cols, size_t lm,
                     gf2x_t *rtilde)
{
    unsigned int i;

    voleith_gf2x_zero(rtilde);
    for (i = 0; i < pv->tables.tau; i++) {
        unsigned int di = pv->tables.di[i];
        unsigned int base = pv->tables.start[i];
        unsigned int t, cc;
        uint32_t acc = 0;
        uint32_t modw;

        /*
         * acc = sum_{t<di} x^t * ToPoly(col bits at row lm+t).  deg(acc) <
         * 2*di and di <= 12, so acc fits a uint32.  Each secret column bit is
         * OR-shifted in unconditionally (it sets a value, never a branch).
         */
        for (t = 0; t < di; t++) {
            uint32_t pt = 0;
            for (cc = 0; cc < di; cc++)
                pt |= (uint32_t)bit_at(cols[base + cc], lm + t) << cc;
            acc ^= pt << t;
        }
        /* M_i is a degree-di irreducible; its low di+1 bits are the modulus. */
        modw = (uint32_t)(pv->tables.Mi[i].w[0] &
                          (((uint64_t)1 << (di + 1u)) - 1u));
        acc = crt_reduce_tree_ct(acc, modw, di);
        for (cc = 0; cc < di; cc++)
            put_bit64(rtilde->w, base + cc, (acc >> cc) & 1u);
    }
}

/*
 * Recombine a mask share (spec Fig 6.2 line 30 / 6.3 line 30):
 *   out = Wtree . rtilde  XOR  Wgate . gatebits   (lambda bits).
 * `rtilde` is the n_delta-bit residue vector; `gatebits` is the nmult-bit gate
 * share vector, VCRT_GATEMASK_WORDS words wide.
 */
VCRT_PROBE_LINKAGE void
voleith_crt_combine(const vcrt_paramvole_t *pv, const gf2x_t *rtilde,
                    const uint64_t *gatebits, unsigned int lambda, uint8_t *out)
{
    size_t lb = lambda / 8u;
    unsigned int r;

    memset(out, 0, lb);
    for (r = 0; r < lambda; r++) {
        unsigned int bit =
            and_parity(pv->assembled.Wtree[r].w, rtilde->w, GF2X_WORDS) ^
            and_parity(pv->assembled.Wgate[r].w, gatebits, VCRT_GATEMASK_WORDS);
        put_bit(out, r, bit);
    }
}

/*
 * Free-XOR label fold (spec Fig 6.2 line 22 / 6.3 line 24): XOR the first
 * lambda bits of the columns selected by row `Grow` of G into `out`.  (a_j =
 * first lambda bits of column j; L = XOR over j with G[e][j] = 1.)
 */
VCRT_PROBE_LINKAGE void
voleith_crt_label(uint8_t **cols, const gf2x_t *Grow, unsigned int n_delta,
                  size_t lambda_bytes, uint8_t *out)
{
    unsigned int j;
    size_t b;

    memset(out, 0, lambda_bytes);
    for (j = 0; j < n_delta; j++)
        if (voleith_gf2x_getbit(Grow, j))
            for (b = 0; b < lambda_bytes; b++)
                out[b] ^= cols[j][b];
}

/*
 * Row-wise CRT lift of one witness row (spec Fig 6.2 line 31 / 6.3 line 31):
 * gather the n_delta bits of `cols` at `row` and map through Wcrt to a
 * lambda-bit field element in `out`.
 */
VCRT_PROBE_LINKAGE void
voleith_crt_lift_row(const vcrt_paramvole_t *pv, uint8_t **cols, size_t row,
                     size_t lambda_bytes, uint8_t *out)
{
    uint8_t dp[VOLE_CRT_NDELTA_BYTES];
    unsigned int n_delta = pv->tables.n_delta;
    unsigned int j;

    memset(dp, 0, (n_delta + 7u) / 8u);
    for (j = 0; j < n_delta; j++)
        put_bit(dp, j, bit_at(cols[j], row));
    voleith_vcrt_apply_wcrt(&pv->tables, dp, out, lambda_bytes);
    /* N7 (SEC-11): on the prover dp is one row of the secret V columns. */
    voleith_secure_zero(dp, sizeof(dp));
}

/* Zero the bits >= nbits in the final byte of a (nbits)-bit buffer. */
static void
mask_tail(uint8_t *buf, size_t nbits)
{
    if (nbits % 8u != 0u)
        buf[nbits / 8u] &= (uint8_t)((1u << (nbits % 8u)) - 1u);
}

/*
 * Threaded ConvertToVOLE over the tau vectors (commit and reconstruct).  The tau
 * vectors write disjoint ui / column slices, so a contiguous [lo, hi) partition
 * of [0, tau) across W workers is bit-identical to the serial loop; each worker
 * uses its own sd (seed gather) and rbuf (butterfly) slot, keyed by block index.
 */
struct vole_crt_commit_conv {
    voleith_bavc_t *bavc;
    const voleith_vc_params_t *vcp;
    const vcrt_paramvole_t *pv;
    const uint8_t *iv;
    size_t ellhat_bytes, lambda_bytes;
    uint8_t *ui;
    uint8_t **vptr;
    uint8_t *sd_base, *rbuf_base;
    size_t sd_slot, rbuf_slot;
    const size_t *koffs;
    int err;
};

VOLEITH_SECRET_BODY static int
vole_crt_commit_conv_job_body(size_t b, void *ud)
{
    struct vole_crt_commit_conv *sh = ud;
    uint8_t *sd = sh->sd_base + b * sh->sd_slot;
    uint8_t *rbuf = sh->rbuf_base + b * sh->rbuf_slot;

    for (size_t i = sh->koffs[b]; i < sh->koffs[b + 1]; i++) {
        size_t Ni = voleith_vc_N(sh->vcp, (int)i);
        for (size_t j = 0; j < Ni; j++)
            memcpy(sd + j * sh->lambda_bytes,
                   voleith_bavc_leaf_seed(sh->bavc, sh->vcp, (int)i, j),
                   sh->lambda_bytes);
        if (voleith_convert_to_vole(sh->iv, sd, false, (int)i, sh->ellhat_bytes,
                                    sh->ui + i * sh->ellhat_bytes,
                                    sh->vptr + sh->pv->tables.start[i], sh->vcp,
                                    rbuf) < 0)
            sh->err = 1;
    }
    return 0;
}

/* The pool job: the body in a frame of its own, then the wipe of the stack
 * it used (core/stack_scrub.h). */
static int
vole_crt_commit_conv_job(size_t b, void *ud)
{
    int rc;

    rc = vole_crt_commit_conv_job_body(b, ud);
    voleith_stack_scrub();
    return rc;
}

struct vole_crt_recon_conv {
    voleith_bavc_reconstruct_t *rec;
    const voleith_vc_params_t *vcp;
    const vcrt_paramvole_t *pv;
    const uint8_t *iv;
    const size_t *i_delta;
    const uint8_t *c;
    size_t ellhat_bytes, ell_bytes, lambda_bytes;
    uint8_t **qptr;
    uint8_t *sd_base, *rbuf_base;
    size_t sd_slot, rbuf_slot;
    const size_t *koffs;
    int err;
};

static int
vole_crt_recon_conv_job(size_t b, void *ud)
{
    struct vole_crt_recon_conv *sh = ud;
    uint8_t *sd = sh->sd_base + b * sh->sd_slot;
    uint8_t *rbuf = sh->rbuf_base + b * sh->rbuf_slot;

    for (size_t i = sh->koffs[b]; i < sh->koffs[b + 1]; i++) {
        size_t Ni = voleith_vc_N(sh->vcp, (int)i);
        size_t delta_i = sh->i_delta[i];
        unsigned int di = sh->pv->tables.di[i];
        unsigned int base = sh->pv->tables.start[i];

        memset(sd, 0, Ni * sh->lambda_bytes);
        for (size_t j = 0; j < Ni; j++) {
            if (j != delta_i) {
                const uint8_t *seed = voleith_bavc_reconstruct_leaf_seed(
                    sh->rec, sh->vcp, (int)i, j, sh->i_delta);
                memcpy(sd + (j ^ delta_i) * sh->lambda_bytes, seed,
                       sh->lambda_bytes);
            }
        }
        if (voleith_convert_to_vole(sh->iv, sd, true, (int)i, sh->ellhat_bytes,
                                    NULL, sh->qptr + base, sh->vcp, rbuf) < 0) {
            sh->err = 1;
            continue;
        }
        /* Witness rows [0..ell) only: Q_i[t] ^= delta_{i,t} * c_i. */
        if (i >= 1) {
            const uint8_t *ci = sh->c + (size_t)(i - 1) * sh->ell_bytes;
            for (unsigned int t = 0; t < di; t++) {
                uint8_t mask = (uint8_t)(-(int)((delta_i >> t) & 1u));
                uint8_t *qcol = sh->qptr[base + t];
                for (size_t bb = 0; bb < sh->ell_bytes; bb++)
                    qcol[bb] ^= (uint8_t)(mask & ci[bb]);
            }
        }
    }
    return 0;
}

/* ================================================================
 * VOLECommit (Fig 6.2)
 * ================================================================ */

int
voleith_vole_commit_crt_ex(const voleith_vc_params_t *vcp,
                           const vcrt_paramvole_t *pv, unsigned int lambda,
                           const uint8_t *root_seed, const uint8_t iv[16],
                           size_t ell, unsigned int nmask, voleith_bavc_t *bavc,
                           uint8_t *com, uint8_t *c, uint8_t *cmult, uint8_t *u,
                           uint8_t **V, uint8_t *ubar, uint8_t *vbar,
                           const voleith_threadctx_t *tctx)
{
    const unsigned int tau = pv->tables.tau;
    const unsigned int d0 = pv->tables.di[0]; /* max_i d_i (Fig 6.1) */
    const unsigned int n_delta = pv->tables.n_delta;
    const unsigned int wgrind = pv->tables.w_grind;
    const unsigned int nmult = pv->assembled.nmult;
    const size_t lambda_bytes = lambda / 8u;
    const size_t ell_bytes = (ell + 7u) / 8u;
    const size_t ellhat = ell + (size_t)nmask * d0;
    const size_t ellhat_bytes = (ellhat + 7u) / 8u;
    const size_t nmult_bytes = (nmult + 7u) / 8u;
    const size_t max_N = (size_t)1 << vcp->k;
    const size_t uhi_bits = (size_t)nmask * wgrind;

    uint8_t *ui = NULL, *vcols = NULL, *sd = NULL, *rbuf = NULL, *uhi = NULL;
    uint8_t **vptr = NULL;
    uint64_t *vtilde = NULL; /* nmask rows x VCRT_GATEMASK_WORDS */
    size_t *koffs = NULL;
    const size_t sd_slot = max_N * lambda_bytes;
    const size_t rbuf_slot = (size_t)2 * max_N * ellhat_bytes;
    unsigned int W;
    int rc = -1;
    unsigned int i, m, e;

    /*
     * The free-XOR label reuses the first lambda witness VOLE rows (step 19:
     * L1e = L0e XOR u[0..lambda), and voleith_crt_label reads the first lambda bits of
     * each column), so the witness must be at least lambda bits.  Reject a
     * shorter ell rather than read past the ell-bit u or the ell_hat-row
     * columns.  Every FAEST / voleith circuit (AES, Keccak, Merkle, the opener)
     * satisfies this.
     */
    if (ell < (size_t)lambda)
        return -1;

    if (voleith_bavc_commit(bavc, vcp, root_seed, iv, tctx) != 0)
        return -1;

    /* Threads the tau ConvertToVOLE calls; W sd/rbuf slots, one per worker. */
    W = (tctx && tctx->pool && tau > 1u) ? ichor_pool_size(tctx->pool) : 1u;
    if ((size_t)W > tau)
        W = tau;

    ui = calloc(tau, ellhat_bytes);
    vcols = calloc(n_delta, ellhat_bytes);
    vptr = calloc(n_delta, sizeof(*vptr));
    sd = calloc((size_t)W * max_N, lambda_bytes);
    rbuf = malloc((size_t)W * rbuf_slot);
    uhi = calloc(1, (uhi_bits + 7u) / 8u + 1u);
    vtilde = calloc(nmask, (size_t)VCRT_GATEMASK_WORDS * sizeof(uint64_t));
    koffs = calloc((size_t)W + 1u, sizeof(*koffs));
    if (!ui || !vcols || !vptr || !sd || !rbuf || !uhi || !vtilde || !koffs)
        goto done;
    for (i = 0; i < n_delta; i++)
        vptr[i] = vcols + (size_t)i * ellhat_bytes;

    /* Steps 2-4: per-instance ConvertToVOLE over ell_hat, threaded over an even
     * split of the tau vectors (disjoint ui / column slices). */
    {
        struct vole_crt_commit_conv cs;

        for (unsigned int b = 0; b <= W; b++)
            koffs[b] = (size_t)tau * b / W;
        cs.bavc = bavc;
        cs.vcp = vcp;
        cs.pv = pv;
        cs.iv = iv;
        cs.ellhat_bytes = ellhat_bytes;
        cs.lambda_bytes = lambda_bytes;
        cs.ui = ui;
        cs.vptr = vptr;
        cs.sd_base = sd;
        cs.rbuf_base = rbuf;
        cs.sd_slot = sd_slot;
        cs.rbuf_slot = rbuf_slot;
        cs.koffs = koffs;
        cs.err = 0;

        if (W <= 1u)
            vole_crt_commit_conv_job(0, &cs);
        else if (ichor_pool_parallel_for(tctx->pool, W,
                                         vole_crt_commit_conv_job, &cs) != 0)
            goto done;
        if (cs.err)
            goto done;
    }

    /* Steps 6-8: u = u0[0..ell); c_i = u XOR u_i[0..ell) (witness rows only). */
    memcpy(u, ui, ell_bytes);
    mask_tail(u, ell);
    for (i = 1; i < tau; i++) {
        uint8_t *ci = c + (size_t)(i - 1) * ell_bytes;
        const uint8_t *uii = ui + (size_t)i * ellhat_bytes;
        size_t b;

        for (b = 0; b < ell_bytes; b++)
            ci[b] = u[b] ^ uii[b];
        mask_tail(ci, ell);
    }

    /* Steps 9-10: u_hi = PRG(r, iv, 2^31 - 1; nmask * w_grind). */
    {
        voleith_prg_ctx_t prg;
        voleith_prg_init(&prg, root_seed, (int)lambda);
        voleith_prg_gen(&prg, uhi, iv, VOLE_CRT_UHI_TWEAK, uhi_bits);
        voleith_prg_clear(&prg);
    }

    /* Steps 11-14: mask values u_bar_m. */
    for (m = 0; m < nmask; m++) {
        size_t lm = ell + (size_t)m * d0;
        uint8_t ulow[VOLE_CRT_NDELTA_BYTES];
        uint8_t ta[32], tb[32];
        gf2x_t prod;
        unsigned int b;

        memset(ulow, 0, (n_delta + 7u) / 8u);
        for (i = 0; i < tau; i++) {
            unsigned int di = pv->tables.di[i];
            unsigned int base = pv->tables.start[i];
            unsigned int cc;

            for (cc = 0; cc < di; cc++)
                put_bit(ulow, base + cc,
                        bit_at(ui + (size_t)i * ellhat_bytes, lm + cc));
        }
        voleith_vcrt_apply_wcrt(&pv->tables, ulow, ta, lambda_bytes);

        /*
         * tb = (Mtree * ToPoly(u_hi)) low lambda bits.  Mtree is public, so
         * shift it by the public bit index b and blend each shifted copy under
         * an ichor_ct_mask64 of the secret u_hi bit: the secret u_hi never
         * enters the offline, non-CT gf2x multiply (voleith_gf2x_shl runs on the public
         * Mtree only).
         */
        voleith_gf2x_zero(&prod);
        for (b = 0; b < wgrind; b++) {
            gf2x_t sh;
            uint64_t mask =
                ichor_ct_mask64(bit_at(uhi, (size_t)m * wgrind + b));
            unsigned int w;

            voleith_gf2x_shl(&sh, &pv->tables.Mtree, b);
            for (w = 0; w < GF2X_WORDS; w++)
                prod.w[w] ^= sh.w[w] & mask;
        }
        voleith_gf2x_store_bytes(&prod, tb, lambda_bytes);

        for (b = 0; b < lambda_bytes; b++)
            ubar[(size_t)m * lambda_bytes + b] = ta[b] ^ tb[b];

        /* N7 (SEC-11): the two halves of the secret mask u_bar_m. */
        voleith_secure_zero(ulow, sizeof(ulow));
        voleith_secure_zero(ta, sizeof(ta));
        voleith_secure_zero(tb, sizeof(tb));
        voleith_secure_zero(&prod, sizeof(prod));
    }

    /* Steps 18-27: free-XOR labels, H5, gate v-shares and cmult. */
    memset(cmult, 0, (size_t)nmask * nmult_bytes);
    for (e = 0; e < nmult; e++) {
        uint8_t l0[32], l1[32], h0[16], h1[16];
        gf2x_t um;
        size_t b;

        voleith_crt_label(vptr, &pv->assembled.G[e], n_delta, lambda_bytes, l0);
        for (b = 0; b < lambda_bytes; b++)
            l1[b] = l0[b] ^ u[b]; /* L1e = L0e XOR u[0..lambda) */
        voleith_crt_h5(lambda, iv, e, l0, nmask, h0);
        voleith_crt_h5(lambda, iv, e, l1, nmask, h1);

        for (m = 0; m < nmask; m++) {
            unsigned int v_me = bit_at(h0, m); /* v~_{m,e} = h0e[m] */
            unsigned int fe;

            voleith_gf2x_load_bytes(&um, ubar + (size_t)m * lambda_bytes,
                                    lambda_bytes);
            fe = and_parity(pv->assembled.F[e].w, um.w, GF2X_WORDS);
            put_bit64(vtilde + (size_t)m * VCRT_GATEMASK_WORDS, e, v_me);
            put_bit(cmult + (size_t)m * nmult_bytes, e,
                    (v_me ^ bit_at(h1, m) ^ fe) & 1u);
        }

        /*
         * N7 (SEC-11): the free-XOR labels (folds of the V columns), their
         * H5 outputs (the gate v-shares) and the mask value u_bar_m.
         */
        voleith_secure_zero(l0, sizeof(l0));
        voleith_secure_zero(l1, sizeof(l1));
        voleith_secure_zero(h0, sizeof(h0));
        voleith_secure_zero(h1, sizeof(h1));
        voleith_secure_zero(&um, sizeof(um));
    }

    /* Steps 29-30: recombine v_bar_m. */
    for (m = 0; m < nmask; m++) {
        gf2x_t rtilde;

        voleith_crt_residues(pv, vptr, ell + (size_t)m * d0, &rtilde);
        voleith_crt_combine(pv, &rtilde,
                            vtilde + (size_t)m * VCRT_GATEMASK_WORDS, lambda,
                            vbar + (size_t)m * lambda_bytes);
        /* N7 (SEC-11): residues of the V columns. */
        voleith_secure_zero(&rtilde, sizeof(rtilde));
    }

    /* Steps 31-32: CRT-lift the witness rows into V. */
    {
        size_t j;
        for (j = 0; j < ell; j++)
            voleith_crt_lift_row(pv, vptr, j, lambda_bytes, V[j]);
    }

    memcpy(com, bavc->com, 2u * lambda_bytes);
    rc = 0;

done:
    if (ui)
        voleith_secure_zero(ui, (size_t)tau * ellhat_bytes);
    if (sd)
        voleith_secure_zero(sd, (size_t)W * sd_slot);
    if (uhi)
        voleith_secure_zero(uhi, (uhi_bits + 7u) / 8u + 1u);
    /*
     * N7 (SEC-11): vcols holds the V columns and vtilde the gate v-shares;
     * with a proof, V determines the witness.  rbuf needs no pass here:
     * voleith_convert_to_vole scrubs the part it used before it returns
     * (V-4 in vole/convert.c), and nothing else writes to it.
     */
    if (vcols)
        voleith_secure_zero(vcols, (size_t)n_delta * ellhat_bytes);
    if (vtilde)
        voleith_secure_zero(vtilde, (size_t)nmask * VCRT_GATEMASK_WORDS *
                                        sizeof(uint64_t));
    free(ui);
    free(vcols);
    free(vptr);
    free(sd);
    free(rbuf);
    free(uhi);
    free(vtilde);
    free(koffs);
    if (rc != 0)
        voleith_bavc_free(bavc);
    return rc;
}

int
voleith_vole_commit_crt(const voleith_vc_params_t *vcp,
                        const vcrt_paramvole_t *pv, unsigned int lambda,
                        const uint8_t *root_seed, const uint8_t iv[16],
                        size_t ell, unsigned int nmask, voleith_bavc_t *bavc,
                        uint8_t *com, uint8_t *c, uint8_t *cmult, uint8_t *u,
                        uint8_t **V, uint8_t *ubar, uint8_t *vbar)
{
    return voleith_vole_commit_crt_ex(vcp, pv, lambda, root_seed, iv, ell,
                                      nmask, bavc, com, c, cmult, u, V, ubar,
                                      vbar, NULL);
}

/* ================================================================
 * VOLEReconstruct (Fig 6.3)
 * ================================================================ */

int
voleith_vole_reconstruct_crt_ex(const voleith_vc_params_t *vcp,
                                const vcrt_paramvole_t *pv, unsigned int lambda,
                                const voleith_bavc_opening_t *opening,
                                const size_t *i_delta, const uint8_t iv[16],
                                size_t ell, unsigned int nmask,
                                const uint8_t *c, const uint8_t *cmult,
                                uint8_t *com, uint8_t **Q, uint8_t *qbar,
                                uint8_t *delta, const voleith_threadctx_t *tctx)
{
    const unsigned int tau = pv->tables.tau;
    const unsigned int d0 = pv->tables.di[0]; /* max_i d_i (Fig 6.1) */
    const unsigned int n_delta = pv->tables.n_delta;
    const unsigned int nmult = pv->assembled.nmult;
    const size_t lambda_bytes = lambda / 8u;
    const size_t ell_bytes = (ell + 7u) / 8u;
    const size_t ellhat = ell + (size_t)nmask * d0;
    const size_t ellhat_bytes = (ellhat + 7u) / 8u;
    const size_t nmult_bytes = (nmult + 7u) / 8u;
    const size_t max_N = (size_t)1 << vcp->k;

    voleith_bavc_reconstruct_t rec;
    uint8_t *qcols = NULL, *sd = NULL, *rbuf = NULL;
    uint8_t **qptr = NULL;
    uint64_t *qtilde = NULL;
    size_t *koffs = NULL;
    const size_t sd_slot = max_N * lambda_bytes;
    const size_t rbuf_slot = (size_t)2 * max_N * ellhat_bytes;
    unsigned int W;
    uint8_t dp[VOLE_CRT_NDELTA_BYTES];
    int rc = -1;
    unsigned int i, m, e;

    /* Mirror the commit-side requirement: the free-XOR label reads the first
     * lambda bits of each q-column, so ell must be at least lambda. */
    if (ell < (size_t)lambda)
        return -1;

    if (voleith_bavc_reconstruct_ex(&rec, opening, vcp, i_delta, iv, tctx) != 0)
        return -1;
    memcpy(com, rec.com, 2u * lambda_bytes);

    W = (tctx && tctx->pool && tau > 1u) ? ichor_pool_size(tctx->pool) : 1u;
    if ((size_t)W > tau)
        W = tau;

    qcols = calloc(n_delta, ellhat_bytes);
    qptr = calloc(n_delta, sizeof(*qptr));
    sd = calloc((size_t)W * max_N, lambda_bytes);
    rbuf = malloc((size_t)W * rbuf_slot);
    qtilde = calloc(nmask, (size_t)VCRT_GATEMASK_WORDS * sizeof(uint64_t));
    koffs = calloc((size_t)W + 1u, sizeof(*koffs));
    if (!qcols || !qptr || !sd || !rbuf || !qtilde || !koffs)
        goto done;
    for (i = 0; i < n_delta; i++)
        qptr[i] = qcols + (size_t)i * ellhat_bytes;

    /* Steps 6-12: per-instance ConvertToVOLE then correct the witness rows,
     * threaded over an even split of the tau vectors (disjoint q-columns). */
    {
        struct vole_crt_recon_conv rs;

        for (unsigned int b = 0; b <= W; b++)
            koffs[b] = (size_t)tau * b / W;
        rs.rec = &rec;
        rs.vcp = vcp;
        rs.pv = pv;
        rs.iv = iv;
        rs.i_delta = i_delta;
        rs.c = c;
        rs.ellhat_bytes = ellhat_bytes;
        rs.ell_bytes = ell_bytes;
        rs.lambda_bytes = lambda_bytes;
        rs.qptr = qptr;
        rs.sd_base = sd;
        rs.rbuf_base = rbuf;
        rs.sd_slot = sd_slot;
        rs.rbuf_slot = rbuf_slot;
        rs.koffs = koffs;
        rs.err = 0;

        if (W <= 1u)
            vole_crt_recon_conv_job(0, &rs);
        else if (ichor_pool_parallel_for(tctx->pool, W, vole_crt_recon_conv_job,
                                         &rs) != 0)
            goto done;
        if (rs.err)
            goto done;
    }

    /* Steps 13-14: Delta' = concat of BitDec(Delta_i, di); Delta = Wcrt.Delta'. */
    memset(dp, 0, (n_delta + 7u) / 8u);
    for (i = 0; i < tau; i++) {
        unsigned int di = pv->tables.di[i];
        unsigned int base = pv->tables.start[i];
        unsigned int t;

        for (t = 0; t < di; t++)
            if ((i_delta[i] >> t) & 1u)
                set_bit(dp, base + t);
    }
    voleith_vcrt_apply_wcrt(&pv->tables, dp, delta, lambda_bytes);

    /* Steps 20-27: free-XOR labels, H5, gate q-shares. */
    for (e = 0; e < nmult; e++) {
        uint8_t le[32], he[16];
        unsigned int gamma;

        voleith_crt_label(qptr, &pv->assembled.G[e], n_delta, lambda_bytes, le);
        /* gamma_e = G[e] . Delta' */
        {
            gf2x_t dpx;
            voleith_gf2x_load_bytes(&dpx, dp, (n_delta + 7u) / 8u);
            gamma = and_parity(pv->assembled.G[e].w, dpx.w, GF2X_WORDS);
        }
        voleith_crt_h5(lambda, iv, e, le, nmask, he);
        for (m = 0; m < nmask; m++) {
            unsigned int q_me = bit_at(he, m);
            if (gamma)
                q_me ^= bit_at(cmult + (size_t)m * nmult_bytes, e);
            if (q_me & 1u)
                qtilde[(size_t)m * VCRT_GATEMASK_WORDS + (e >> 6)] |=
                    (uint64_t)1 << (e & 63u);
        }
    }

    /* Steps 29-30: recombine q_bar_m. */
    for (m = 0; m < nmask; m++) {
        gf2x_t rtilde;

        voleith_crt_residues(pv, qptr, ell + (size_t)m * d0, &rtilde);
        voleith_crt_combine(pv, &rtilde,
                            qtilde + (size_t)m * VCRT_GATEMASK_WORDS, lambda,
                            qbar + (size_t)m * lambda_bytes);
    }

    /* Steps 31-32: CRT-lift the witness rows into Q. */
    {
        size_t j;
        for (j = 0; j < ell; j++)
            voleith_crt_lift_row(pv, qptr, j, lambda_bytes, Q[j]);
    }

    rc = 0;

done:
    free(qcols);
    free(qptr);
    free(sd);
    free(rbuf);
    free(qtilde);
    free(koffs);
    voleith_bavc_reconstruct_free(&rec);
    return rc;
}

int
voleith_vole_reconstruct_crt(const voleith_vc_params_t *vcp,
                             const vcrt_paramvole_t *pv, unsigned int lambda,
                             const voleith_bavc_opening_t *opening,
                             const size_t *i_delta, const uint8_t iv[16],
                             size_t ell, unsigned int nmask, const uint8_t *c,
                             const uint8_t *cmult, uint8_t *com, uint8_t **Q,
                             uint8_t *qbar, uint8_t *delta)
{
    return voleith_vole_reconstruct_crt_ex(vcp, pv, lambda, opening, i_delta,
                                           iv, ell, nmask, c, cmult, com, Q,
                                           qbar, delta, NULL);
}
