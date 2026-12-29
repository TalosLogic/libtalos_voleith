/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * verifier.c - QuickSilver verifier (FAEST spec Section 6)
 *
 * Reconstructs a0_tilde from the verifier's VOLE Q matrix, the VOLE
 * correction d, the challenge delta, and the prover's opened coefficients
 * (FAEST v2.0 Fig. 6.23, v3.0 Fig. 7.19).
 *
 * Every constraint contributes a polynomial in delta of one common degree D,
 * the check degree, whose delta^D coefficient is the value of the constraint.
 * The prover sends the hashed coefficients 1..D-1 and binds itself to
 * coefficient 0 before delta is known; the delta^D coefficient is never
 * sent.  The rebuilt a_0 therefore equals the prover's only if the hashed
 * delta^D coefficient is zero, i.e. the constraints hold.  With d the
 * circuit's degree: D = d on v3 parameter sets, D = d + 1 on v2 parameter
 * sets (FAEST v2's degree 3 at d = 2).  A constraint of lower degree k is
 * raised by delta^(D-k) (FAEST v3.0 Fig. 7.3, DegLift); without that its
 * value would sit among the opened coefficients and would not be checked.
 *
 * Key[w] computation:
 *   For wire w with VOLE slot s:
 *     key[w] = col_s_of_Q + delta * d[s]
 *   For XOR gate (a, b → out):
 *     key[out] = key[a] + key[b]
 *   For NOT gate (a → out):
 *     key[out] = key[a] + delta   (since const-1 has key = delta)
 *   For INSTANCE wire with bit v:
 *     key[w] = delta * v
 *   For CONST wire with bit v:
 *     key[w] = delta * v
 *
 * Per-constraint contribution:
 *   AND gate (a AND b = c):  (key[a]*key[b] + delta*key[c]) * delta^(D-2)
 *   assert_zero(w):          key[w] * delta^(D-1)
 *
 * Final check (verifier reconstructs a0_tilde):
 *   a0_tilde_out = q_tilde + sum_{i=1..D-1} delta^i * a_i_tilde
 */

#include "verifier.h"
#include "circuit.h"
#include "circuit_highdeg.h"
#include "circuit_syndrome.h"
#include "fiat_shamir.h"
#include "keccak_roundmatch.h"
#include "qs_degree.h"
#include "qs_bitness.h"
#include "qs_highdeg.h"
#include "../core/field.h"
#include "../core/util.h"

#include <ichor/pool.h>

#include <stdlib.h>
#include <string.h>

#define UNIVERSAL_HASH_B_BITS 16u

/* =====================================================================
 * Internal helpers (same as prover.c, duplicated for self-containment)
 * ===================================================================== */

/*
 * Transpose the VOLE matrix from row-major (lambda rows × row_bytes each)
 * to a flat column-major bit format: Q_T[col * nb .. col * nb + nb - 1]
 * holds the nb-byte packed representation of column col, where bit j is
 * stored at bit position j of Q_T (i.e., byte j/8, bit j%8).
 *
 * Only the first n_cols columns are transposed (callers pass ell + 2*lambda).
 * Returns a calloc'd buffer of n_cols * nb bytes, or NULL on OOM.
 */
static uint8_t *
transpose_matrix_v(const uint8_t **V, unsigned int lambda, unsigned int nb,
                   size_t n_cols)
{
    uint8_t *Q_T = calloc(n_cols * nb, 1);
    if (!Q_T)
        return NULL;
    size_t row_bytes = (n_cols + 7) / 8;
    for (unsigned int j = 0; j < lambda; j++) {
        for (size_t byte_idx = 0; byte_idx < row_bytes; byte_idx++) {
            uint8_t byte = V[j][byte_idx];
            for (int b = 0; b < 8; b++) {
                size_t col = byte_idx * 8 + (size_t)b;
                if (col >= n_cols)
                    break;
                if ((byte >> b) & 1u)
                    Q_T[col * nb + j / 8] |= (uint8_t)(1u << (j % 8));
            }
        }
    }
    return Q_T;
}

static inline unsigned int
get_bit_v(const uint8_t *buf, size_t pos)
{
    return (buf[pos / 8] >> (pos % 8)) & 1u;
}

static void
gf_mul_alpha_v(uint8_t *out, const uint8_t *in, unsigned int lambda)
{
    unsigned int nb = lambda / 8;
    uint8_t carry = (in[nb - 1] >> 7) & 1u;
    for (unsigned int i = nb - 1; i > 0; i--)
        out[i] = (uint8_t)((in[i] << 1) | (in[i - 1] >> 7));
    out[0] = (uint8_t)(in[0] << 1);
    if (carry) {
        if (lambda == 128 || lambda == 192) {
            out[0] ^= 0x87u;
        } else {
            out[0] ^= 0x25u;
            out[1] ^= 0x04u;
        }
    }
}

static void
sum_poly_cols_v(uint8_t *out, uint8_t *tmp, const uint8_t *Q_T,
                unsigned int lambda, unsigned int nb, size_t start_col,
                unsigned int count)
{
    memcpy(out, Q_T + (start_col + count - 1) * nb, nb);
    for (int i = (int)count - 2; i >= 0; i--) {
        gf_mul_alpha_v(tmp, out, lambda);
        memcpy(out, tmp, nb);
        memcpy(tmp, Q_T + (start_col + (size_t)i) * nb, nb);
        for (unsigned int k = 0; k < nb; k++)
            out[k] ^= tmp[k];
    }
}

static void
gf_mul_v(uint8_t *out, const uint8_t *a, const uint8_t *b, unsigned int lambda)
{
    if (lambda == 128) {
        voleith_gf128_t A, B, C;
        voleith_gf128_from_bytes(&A, a);
        voleith_gf128_from_bytes(&B, b);
        voleith_gf128_mul(&C, &A, &B);
        voleith_gf128_to_bytes(out, &C);
    } else if (lambda == 192) {
        voleith_gf192_t A, B, C;
        voleith_gf192_from_bytes(&A, a);
        voleith_gf192_from_bytes(&B, b);
        voleith_gf192_mul(&C, &A, &B);
        voleith_gf192_to_bytes(out, &C);
    } else {
        voleith_gf256_t A, B, C;
        voleith_gf256_from_bytes(&A, a);
        voleith_gf256_from_bytes(&B, b);
        voleith_gf256_mul(&C, &A, &B);
        voleith_gf256_to_bytes(out, &C);
    }
}

/* =====================================================================
 * zk_hash context (verifier side): single Horner accumulator
 * ===================================================================== */

typedef struct {
    uint8_t h0[32]; /* GF(2^lambda) accumulator */
    uint8_t h1[32]; /* GF(2^lambda) accumulator (using t key) */
    uint8_t s[32];  /* GF(2^lambda) Horner key */
    uint8_t t[32];  /* GF(2^64) key, zero-padded to lambda_bytes */
    /* Weight key of the collapsed syndrome accumulators
     * (voleith_fs_syndrome_weight); independent of r0, r1, s, t. */
    uint8_t sw[32];
    unsigned int lambda;
    size_t n_upd; /* number of update() calls, for the threaded fold */
} zk_hash_ctx;

static void
zk_hash_init(zk_hash_ctx *ctx, const uint8_t *chall_2, unsigned int lambda)
{
    unsigned int nb = lambda / 8;
    ctx->lambda = lambda;
    ctx->n_upd = 0;
    memset(ctx->h0, 0, nb);
    memset(ctx->h1, 0, nb);
    memcpy(ctx->s, chall_2 + 2 * nb, nb);
    voleith_fs_syndrome_weight(lambda, chall_2, ctx->sw);
    memset(ctx->t, 0, nb);
    unsigned int t_bytes = (nb < 8) ? nb : 8;
    memcpy(ctx->t, chall_2 + 3 * nb, t_bytes);
}

static void
zk_hash_update(zk_hash_ctx *ctx, const uint8_t *v, uint8_t *tmp1, uint8_t *tmp2)
{
    unsigned int nb = ctx->lambda / 8;
    ctx->n_upd++;
    /* h0 = h0*s + v */
    gf_mul_v(tmp1, ctx->h0, ctx->s, ctx->lambda);
    for (unsigned int k = 0; k < nb; k++)
        ctx->h0[k] = tmp1[k] ^ v[k];
    /* h1 = h1*t + v */
    gf_mul_v(tmp2, ctx->h1, ctx->t, ctx->lambda);
    for (unsigned int k = 0; k < nb; k++)
        ctx->h1[k] = tmp2[k] ^ v[k];
}

static void
zk_hash_finalize(uint8_t *q_tilde, const zk_hash_ctx *ctx,
                 const uint8_t *q_star, const uint8_t *chall_2, uint8_t *tmp1,
                 uint8_t *tmp2)
{
    unsigned int nb = ctx->lambda / 8;
    const uint8_t *r0 = chall_2;
    const uint8_t *r1 = chall_2 + nb;
    gf_mul_v(tmp1, r0, ctx->h0, ctx->lambda);
    gf_mul_v(tmp2, r1, ctx->h1, ctx->lambda);
    for (unsigned int k = 0; k < nb; k++)
        q_tilde[k] = tmp1[k] ^ tmp2[k] ^ q_star[k];
}

/* out = base^exp in GF(2^lambda) (one = byte[0]=1); square-and-multiply. */
static void
gf_pow_v(uint8_t *out, const uint8_t *base, size_t exp, unsigned int lambda)
{
    unsigned int nb = lambda / 8;
    uint8_t result[32], b[32], tmp[32];

    memset(result, 0, nb);
    result[0] = 1;
    memcpy(b, base, nb);
    while (exp != 0) {
        if (exp & 1u) {
            gf_mul_v(tmp, result, b, lambda);
            memcpy(result, tmp, nb);
        }
        exp >>= 1;
        if (exp != 0) {
            gf_mul_v(tmp, b, b, lambda);
            memcpy(b, tmp, nb);
        }
    }
    memcpy(out, result, nb);
}

/*
 * Fold block accumulator blk (a later contiguous sub-range) into master m:
 * m->h0 = m->h0*s^{blk->n_upd} + blk->h0 (and h1 with t^{blk->n_upd}).  Applied
 * to the blocks in stream order, reconstructs the serial Horner.  n_upd == 0
 * folds in as s^0 = 1 (a no-op).
 */
static void
zk_hash_fold_v(zk_hash_ctx *m, const zk_hash_ctx *blk)
{
    unsigned int nb = m->lambda / 8;
    uint8_t spow[32], tpow[32], tmp[32];

    gf_pow_v(spow, m->s, blk->n_upd, m->lambda);
    gf_pow_v(tpow, m->t, blk->n_upd, m->lambda);
    gf_mul_v(tmp, m->h0, spow, m->lambda);
    for (unsigned int k = 0; k < nb; k++)
        m->h0[k] = tmp[k] ^ blk->h0[k];
    gf_mul_v(tmp, m->h1, tpow, m->lambda);
    for (unsigned int k = 0; k < nb; k++)
        m->h1[k] = tmp[k] ^ blk->h1[k];
    m->n_upd += blk->n_upd;
}

/* =====================================================================
 * QC-MDPC syndrome constraint accumulator (circuit_syndrome.h), verifier side.
 * Base-GF(2) dual of syndrome_accumulate_p (port of gf8v_accumulate_syndrome):
 * evaluate the single folded constraint at delta over the per-wire keys and
 * push one scalar
 *   G = sum_k sum_i R_i * E_i^{(k)}(delta) + delta^(w-1) * sum_j s^j key_{s_j}
 * with R_i = sum_{j:M[j,i]=1} s^j (s = bctx->sw, the weight key sigma) and E_i^{(k)}(delta) = prod_b
 * factor_b, factor_b = bit? key_b : key_b ^ delta.  The public s_j enter via
 * their instance keys (key = emb(s_j)*delta) at the value position delta^w =
 * key_{s_j} * delta^(w-1).  Returns 0, -1 on OOM.
 * ===================================================================== */

/* Demux fold (verifier side): scalar node = prod_b factor_b, folded by R_i. */
static void
syndrome_demux_fold_v(unsigned int depth, unsigned int w, uint32_t prefix,
                      const uint8_t *facbuf, const uint8_t *node,
                      const uint8_t *R, uint32_t n, unsigned int lambda,
                      unsigned int nb, uint8_t *G)
{
    if (depth == w) {
        if (prefix < n) {
            uint8_t tmp[32];
            voleith_qs_gf_mul(tmp, R + (size_t)prefix * nb, node, lambda);
            for (unsigned int m = 0; m < nb; m++)
                G[m] ^= tmp[m];
        }
        return;
    }
    uint8_t child[32];
    for (unsigned int bit = 0; bit < 2; bit++) {
        const uint8_t *fac = facbuf + ((size_t)(depth * 2u + bit)) * 32u;
        voleith_qs_gf_mul(child, node, fac, lambda);
        syndrome_demux_fold_v(depth + 1u, w, (prefix << 1) | bit, facbuf, child,
                              R, n, lambda, nb, G);
    }
}

/* Shared read-only inputs for the threaded syndrome t-index loop (verifier). */
struct syn_fold_shared_v {
    const uint8_t *keys;
    const uint8_t *delta;
    const voleith_wire_id *idx;
    const uint8_t *R;
    unsigned int w, lambda, nb;
    uint32_t n;
    size_t fac_stride;
    uint8_t *facbufs; /* W * fac_stride */
    uint8_t *Gs;      /* W * 32 partial scalar G */
    const size_t *koffs;
};

/* Set up the per-index factor lines for index k into facbuf (verifier form). */
static void
syn_setup_facbuf_v(uint8_t *facbuf, const voleith_wire_id *idx, uint32_t k,
                   unsigned int w, const uint8_t *keys, const uint8_t *delta,
                   unsigned int nb)
{
    for (unsigned int b = 0; b < w; b++) {
        voleith_wire_id wid = idx[(size_t)k * w + b];
        uint8_t *l1 = facbuf + ((size_t)(b * 2u + 1u)) * 32u;
        uint8_t *l0 = facbuf + ((size_t)(b * 2u + 0u)) * 32u;

        memcpy(l1, keys + (size_t)wid * nb, nb);
        for (unsigned int m = 0; m < nb; m++)
            l0[m] = (uint8_t)(l1[m] ^ delta[m]);
    }
}

static int
syn_fold_job_v(size_t b, void *ud)
{
    const struct syn_fold_shared_v *sh = ud;
    unsigned int w = sh->w, nb = sh->nb, lambda = sh->lambda;
    uint8_t *facbuf = sh->facbufs + b * sh->fac_stride;
    uint8_t *G = sh->Gs + b * 32u;
    uint8_t node1[32];

    memset(node1, 0, nb);
    node1[0] = 0x01;
    for (size_t k = sh->koffs[b]; k < sh->koffs[b + 1]; k++) {
        syn_setup_facbuf_v(facbuf, sh->idx, (uint32_t)k, w, sh->keys, sh->delta,
                           nb);
        syndrome_demux_fold_v(0, w, 0, facbuf, node1, sh->R, sh->n, lambda, nb,
                              G);
    }
    return 0;
}

static int
syndrome_accumulate_v(zk_hash_ctx *bctx, const voleith_syndrome_entry_bit_t *sy,
                      const voleith_wire_id *sbits, const uint8_t *keys,
                      const uint8_t *delta, unsigned int lambda,
                      unsigned int nb, unsigned int deg, uint8_t *tmp1,
                      uint8_t *tmp2, struct ichor_pool *pool)
{
    unsigned int w = sy->idx_bits;
    uint32_t p = sy->p;
    uint32_t n = sy->n0 * p;
    size_t block_bytes = ((size_t)p + 7u) / 8u;
    const voleith_wire_id *idx = sbits + sy->idx_off;
    const voleith_wire_id *swires = sbits + sy->s_off;

    /* The relation has degree w; deg is the check degree D. */
    if (w > VOLEITH_QS_D_MAX - 1u || w > deg || w == 0)
        return -1;

    uint8_t dpow_w1[32]; /* delta^(w-1) */
    memset(dpow_w1, 0, nb);
    dpow_w1[0] = 0x01;
    for (unsigned int i = 1; i < w; i++) {
        voleith_qs_gf_mul(tmp1, dpow_w1, delta, lambda);
        memcpy(dpow_w1, tmp1, nb);
    }

    uint8_t *pow_s = calloc((size_t)p, nb);
    uint8_t *R = calloc((size_t)n, nb);
    uint8_t *facbuf = calloc((size_t)w * 2u, 32); /* [b][line][32] */
    if (!pow_s || !R || !facbuf) {
        free(pow_s);
        free(R);
        free(facbuf);
        return -1;
    }

    pow_s[0] = 0x01;
    for (uint32_t u = 1; u < p; u++)
        voleith_qs_gf_mul(pow_s + (size_t)u * nb, pow_s + (size_t)(u - 1) * nb,
                          bctx->sw, lambda);

    {
        uint8_t *Rid = R + (size_t)(sy->n0 - 1u) * p * nb;
        for (uint32_t l = 0; l < p; l++)
            memcpy(Rid + (size_t)l * nb, pow_s + (size_t)l * nb, nb);
        for (uint32_t b = 0; b + 1u < sy->n0; b++) {
            const uint8_t *mb = sy->M + (size_t)b * block_bytes;
            uint8_t *Rb = R + (size_t)b * p * nb;
            for (uint32_t a = 0; a < p; a++) {
                if (!((mb[a >> 3] >> (a & 7u)) & 1u))
                    continue;
                for (uint32_t l = 0; l < p; l++) {
                    uint32_t u = (l + a) % p;
                    uint8_t *rl = Rb + (size_t)l * nb;
                    const uint8_t *pu = pow_s + (size_t)u * nb;
                    for (unsigned int m = 0; m < nb; m++)
                        rl[m] ^= pu[m];
                }
            }
        }
    }

    uint8_t G[32];
    memset(G, 0, nb);

    size_t fac_stride = (size_t)w * 2u * 32u;
    unsigned int W = (pool && sy->t > 1u) ? ichor_pool_size(pool) : 1u;
    if ((uint32_t)W > sy->t)
        W = (unsigned int)sy->t;

    if (W <= 1u) {
        uint8_t node1[32];
        memset(node1, 0, nb);
        node1[0] = 0x01;
        for (uint32_t k = 0; k < sy->t; k++) {
            syn_setup_facbuf_v(facbuf, idx, k, w, keys, delta, nb);
            syndrome_demux_fold_v(0, w, 0, facbuf, node1, R, n, lambda, nb, G);
        }
    } else {
        uint8_t *facbufs = calloc(W, fac_stride);
        uint8_t *Gs = calloc(W, 32u);
        size_t *koffs = calloc((size_t)W + 1u, sizeof(*koffs));
        struct syn_fold_shared_v sh;

        if (!facbufs || !Gs || !koffs) {
            free(facbufs);
            free(Gs);
            free(koffs);
            free(pow_s);
            free(R);
            free(facbuf);
            return -1;
        }
        for (unsigned int b = 0; b <= W; b++)
            koffs[b] = (size_t)sy->t * b / W;
        sh.keys = keys;
        sh.delta = delta;
        sh.idx = idx;
        sh.R = R;
        sh.w = w;
        sh.lambda = lambda;
        sh.nb = nb;
        sh.n = n;
        sh.fac_stride = fac_stride;
        sh.facbufs = facbufs;
        sh.Gs = Gs;
        sh.koffs = koffs;

        if (ichor_pool_parallel_for(pool, W, syn_fold_job_v, &sh) != 0) {
            voleith_secure_zero(facbufs, (size_t)W * fac_stride);
            voleith_secure_zero(Gs, (size_t)W * 32u);
            free(facbufs);
            free(Gs);
            free(koffs);
            free(pow_s);
            free(R);
            free(facbuf);
            return -1;
        }
        for (unsigned int b = 0; b < W; b++)
            for (unsigned int m = 0; m < nb; m++)
                G[m] ^= Gs[(size_t)b * 32u + m];

        voleith_secure_zero(facbufs, (size_t)W * fac_stride);
        voleith_secure_zero(Gs, (size_t)W * 32u);
        free(facbufs);
        free(Gs);
        free(koffs);
    }

    /* Public term: G += delta^(w-1) * sum_j s^j * key_{s_j}. */
    {
        uint8_t Sig[32];
        memset(Sig, 0, nb);
        for (uint32_t j = 0; j < p; j++) {
            voleith_qs_gf_mul(tmp1, pow_s + (size_t)j * nb,
                              keys + (size_t)swires[j] * nb, lambda);
            for (unsigned int m = 0; m < nb; m++)
                Sig[m] ^= tmp1[m];
        }
        voleith_qs_gf_mul(tmp2, dpow_w1, Sig, lambda);
        for (unsigned int m = 0; m < nb; m++)
            G[m] ^= tmp2[m];
    }

    /* Raise the degree-w evaluation to the check degree. */
    for (unsigned int i = w; i < deg; i++) {
        voleith_qs_gf_mul(tmp1, G, delta, lambda);
        memcpy(G, tmp1, nb);
    }

    zk_hash_update(bctx, G, tmp1, tmp2);

    free(pow_s);
    free(R);
    free(facbuf);
    return 0;
}

/*
 * Reference verifier (pre-collapse): evaluate rho_j(delta) over keys per
 * syndrome bit j and push p scalars.  Dual of syndrome_accumulate_p_ref; the
 * collapsed verifier is cross-checked against it (verdict-level).  Returns 0,
 * -1 on OOM.
 */
static int
syndrome_accumulate_v_ref(zk_hash_ctx *bctx,
                          const voleith_syndrome_entry_bit_t *sy,
                          const voleith_wire_id *sbits, const uint8_t *keys,
                          const uint8_t *delta, unsigned int lambda,
                          unsigned int nb, unsigned int deg, uint8_t *tmp1,
                          uint8_t *tmp2)
{
    unsigned int w = sy->idx_bits;
    uint32_t p = sy->p;
    uint32_t n = sy->n0 * p;
    size_t block_bytes = ((size_t)p + 7u) / 8u;
    const voleith_wire_id *idx = sbits + sy->idx_off;
    const voleith_wire_id *swires = sbits + sy->s_off;

    if (w > VOLEITH_QS_D_MAX - 1u || w > deg || w == 0)
        return -1;

    uint8_t dpow_w1[32];
    memset(dpow_w1, 0, nb);
    dpow_w1[0] = 0x01;
    for (unsigned int i = 1; i < w; i++) {
        voleith_qs_gf_mul(tmp1, dpow_w1, delta, lambda);
        memcpy(dpow_w1, tmp1, nb);
    }

    uint8_t *rho = calloc((size_t)p, nb);
    uint8_t *lkeys = calloc((size_t)w, 32);
    if (!rho || !lkeys) {
        free(rho);
        free(lkeys);
        return -1;
    }

    for (uint32_t k = 0; k < sy->t; k++) {
        for (unsigned int b = 0; b < w; b++)
            memcpy(lkeys + (size_t)b * 32,
                   keys + (size_t)idx[(size_t)k * w + b] * nb, nb);

        for (uint32_t i = 0; i < n; i++) {
            uint8_t Ei[32]; /* w >= 1 (guarded), so bit0 below initializes Ei */
            unsigned int bit0 = (i >> (w - 1u)) & 1u;
            if (bit0)
                memcpy(Ei, lkeys + 0, nb);
            else
                for (unsigned int m = 0; m < nb; m++)
                    Ei[m] = (uint8_t)(lkeys[m] ^ delta[m]);
            for (unsigned int b = 1; b < w; b++) {
                unsigned int bitb = (i >> (w - 1u - b)) & 1u;
                const uint8_t *kb = lkeys + (size_t)b * 32;
                uint8_t fac[32];
                if (bitb)
                    memcpy(fac, kb, nb);
                else
                    for (unsigned int m = 0; m < nb; m++)
                        fac[m] = (uint8_t)(kb[m] ^ delta[m]);
                voleith_qs_gf_mul(tmp1, Ei, fac, lambda);
                memcpy(Ei, tmp1, nb);
            }
            uint32_t b_col = i / p;
            uint32_t l = i % p;
            if (b_col == sy->n0 - 1u) {
                uint8_t *rj = rho + (size_t)l * nb;
                for (unsigned int m = 0; m < nb; m++)
                    rj[m] ^= Ei[m];
            } else {
                const uint8_t *mb = sy->M + (size_t)b_col * block_bytes;
                for (uint32_t a = 0; a < p; a++) {
                    if (!((mb[a >> 3] >> (a & 7u)) & 1u))
                        continue;
                    uint32_t j = (l + a) % p;
                    uint8_t *rj = rho + (size_t)j * nb;
                    for (unsigned int m = 0; m < nb; m++)
                        rj[m] ^= Ei[m];
                }
            }
        }
    }

    /* Each rho_j is a degree-w eval; add the public s_j value term at delta^w =
     * key_{s_j} * delta^(w-1), then push p scalars in ascending j (matching the
     * prover's p pushes). */
    for (uint32_t j = 0; j < p; j++) {
        uint8_t Gj[32];
        memcpy(Gj, rho + (size_t)j * nb, nb);
        voleith_qs_gf_mul(tmp1, dpow_w1, keys + (size_t)swires[j] * nb, lambda);
        for (unsigned int m = 0; m < nb; m++)
            Gj[m] ^= tmp1[m];
        /* Raise the degree-w evaluation to the check degree. */
        for (unsigned int i = w; i < deg; i++) {
            voleith_qs_gf_mul(tmp1, Gj, delta, lambda);
            memcpy(Gj, tmp1, nb);
        }
        zk_hash_update(bctx, Gj, tmp1, tmp2);
    }

    free(rho);
    free(lkeys);
    return 0;
}

/*
 * The less-than polynomial of a VOLEITH_HIGHDEG_LT entry at delta, on the
 * q-values: the mirror of lt_poly_p (prover.c), with key[x] in place of the
 * line L_x and delta in place of X.  ws[0..w-1] are the bits of a and
 * ws[w..2w-1] the bits of b, most significant first; dpow[i] = delta^i for
 * i = 0..w-1.
 *
 *   G(delta) = sum_i delta^(w-1-i) * key[a_i] * (key[b_i] + delta) * pre_i
 *              + delta * pre_w,     pre_i = prod_{j<i} (key[a_j] + key[b_j] + delta)
 */
static void
lt_eval_v(uint8_t *out, const voleith_wire_id *ws, unsigned int w,
          const uint8_t *keys, const uint8_t *delta, const uint8_t (*dpow)[32],
          unsigned int lambda, unsigned int nb)
{
    uint8_t pre[32], g[32], nbv[32], eq[32], gt[32], t[32], u[32];

    memset(g, 0, nb);
    memset(pre, 0, nb);
    pre[0] = 0x01; /* pre_0 = 1 */

    for (unsigned int i = 0; i < w; i++) {
        const uint8_t *ka = keys + (size_t)ws[i] * nb;
        const uint8_t *kb = keys + (size_t)ws[w + i] * nb;

        for (unsigned int k = 0; k < nb; k++) {
            nbv[k] = kb[k] ^ delta[k];
            eq[k] = ka[k] ^ kb[k] ^ delta[k];
        }
        /* g += delta^(w-1-i) * key[a_i] * (key[b_i] + delta) * pre_i */
        gf_mul_v(gt, ka, nbv, lambda);
        gf_mul_v(t, gt, pre, lambda);
        gf_mul_v(u, t, dpow[w - 1u - i], lambda);
        for (unsigned int k = 0; k < nb; k++)
            g[k] ^= u[k];
        /* pre_(i+1) = pre_i * (key[a_i] + key[b_i] + delta) */
        gf_mul_v(t, pre, eq, lambda);
        memcpy(pre, t, nb);
    }
    /* g += delta * pre_w */
    gf_mul_v(t, pre, delta, lambda);
    for (unsigned int k = 0; k < nb; k++)
        out[k] = g[k] ^ t[k];
}

/*
 * Read-only view of the verifier accumulate, with the unified-item-index
 * boundaries (dual of the prover's accum_ctx; same five groups and order).
 */
typedef struct {
    const voleith_wire_entry_t *wires;
    const uint8_t *keys;
    const uint8_t *Q_T;
    const uint8_t *d; /* correction bits (proof's d field) */
    const uint8_t *delta;
    const uint8_t (*dpow)[32]; /* dpow[i] = delta^i, i = 0..cdeg */
    unsigned int lambda, nb, deg;
    unsigned int cdeg; /* check degree D: deg on v3, deg + 1 on v2 */
    const voleith_wire_id *and_wires;
    const voleith_wire_id *zero_wa;
    const voleith_highdeg_entry_t *hd;
    const voleith_wire_id *hdw;
    const voleith_syndrome_entry_bit_t *sy;
    const voleith_wire_id *sbits;
    int syn_ref_mode;
    size_t c1, c2, c3, c4, c5;
} accum_ctx_v;

/* Accumulate the unified item range [g0, g1) into b.  Returns 0, or -1 on a
 * Keccak/syndrome allocation failure. */
static int
accum_range_v(zk_hash_ctx *b, const accum_ctx_v *A, size_t g0, size_t g1)
{
    unsigned int nb = A->nb;
    unsigned int deg = A->deg;
    unsigned int cdeg = A->cdeg;
    unsigned int lambda = A->lambda;
    const uint8_t *keys = A->keys;
    const uint8_t *delta = A->delta;
    uint8_t tmp1[32], tmp2[32];
    int rc = -1;

    for (size_t g = g0; g < g1; g++) {
        if (g < A->c1) {
            /* bit-ness at delta: commitment value of committed bit j. */
            uint8_t gw[32], gz[32];
            size_t j = g;
            unsigned int db = (A->d[j >> 3] >> (j & 7u)) & 1u;

            memcpy(gw, A->Q_T + j * nb, nb);
            if (db)
                for (unsigned int k = 0; k < nb; k++)
                    gw[k] ^= delta[k];
            voleith_qs_bitness_verify(gz, gw, delta, deg, lambda);
            zk_hash_update(b, gz, tmp1, tmp2);
        } else if (g < A->c2) {
            /* AND gate: (key[a]*key[b] + delta*key[c]) * delta^(D-2). */
            voleith_wire_id w = A->and_wires[g - A->c1];
            const voleith_wire_entry_t *e = &A->wires[w];
            const uint8_t *ka = keys + (size_t)e->a * nb;
            const uint8_t *kb = keys + (size_t)e->b * nb;
            const uint8_t *kc = keys + (size_t)w * nb;
            uint8_t prod[32], contrib[32], dkc[32];

            gf_mul_v(prod, ka, kb, lambda);
            gf_mul_v(dkc, delta, kc, lambda);
            for (unsigned int k = 0; k < nb; k++)
                contrib[k] = prod[k] ^ dkc[k];
            if (cdeg > 2u) {
                gf_mul_v(prod, contrib, A->dpow[cdeg - 2u], lambda);
                memcpy(contrib, prod, nb);
            }
            zk_hash_update(b, contrib, tmp1, tmp2);
        } else if (g < A->c3) {
            /* assert_zero: key[w] * delta^(D-1). */
            voleith_wire_id wa = A->zero_wa[g - A->c2];
            uint8_t contrib[32];

            gf_mul_v(contrib, keys + (size_t)wa * nb, A->dpow[cdeg - 1u],
                     lambda);
            zk_hash_update(b, contrib, tmp1, tmp2);
        } else if (g < A->c4) {
            /* high-degree constraint on the q-values. */
            const voleith_highdeg_entry_t *en = &A->hd[g - A->c3];
            const voleith_wire_id *ws = A->hdw + en->wires_off;
            uint8_t prod[32], t[32];

            if (en->relation == VOLEITH_HIGHDEG_KECCAK_ROUNDMATCH) {
                size_t half = en->n_wires / 2u;
                /* The round match has degree KECCAK_RM_COEFFS - 1. */
                if (cdeg < KECCAK_RM_COEFFS - 1u)
                    goto done;
                unsigned int rm_lift = cdeg - (KECCAK_RM_COEFFS - 1u);
                uint8_t(*qa)[KECCAK_RM_ROW] = calloc(half, sizeof(*qa));
                uint8_t(*qb)[KECCAK_RM_ROW] = calloc(half, sizeof(*qb));
                uint8_t(*ov)[KECCAK_RM_ROW] = calloc(half, sizeof(*ov));

                if (!qa || !qb || !ov) {
                    free(qa);
                    free(qb);
                    free(ov);
                    goto done;
                }
                for (size_t pp = 0; pp < half; pp++) {
                    memset(qa[pp], 0, KECCAK_RM_ROW);
                    memset(qb[pp], 0, KECCAK_RM_ROW);
                    memcpy(qa[pp], keys + (size_t)ws[pp] * nb, nb);
                    memcpy(qb[pp], keys + (size_t)ws[half + pp] * nb, nb);
                }
                /* The engine allocates; on failure it leaves ov untouched
                 * (all zero here).  Hashing that would drop the segment's
                 * constraints from the check, so fail instead. */
                if (voleith_keccak_rm_segment_field(qa, qb, delta, en->aux, ov,
                                                    lambda) != 0) {
                    free(qa);
                    free(qb);
                    free(ov);
                    goto done;
                }
                for (size_t pp = 0; pp < half; pp++) {
                    if (rm_lift > 0u) {
                        gf_mul_v(t, ov[pp], A->dpow[rm_lift], lambda);
                        memcpy(ov[pp], t, nb);
                    }
                    zk_hash_update(b, ov[pp], tmp1, tmp2);
                }
                free(qa);
                free(qb);
                free(ov);
                continue;
            }

            if (en->relation == VOLEITH_HIGHDEG_LT) {
                unsigned int w = en->n_wires / 2u;

                /* Two w-bit operands; the relation has degree w + 1, which
                 * must be the entry's degree and at most deg.  One item,
                 * raised by D - degree (dpow holds delta^0..delta^D). */
                if (w == 0u || en->n_wires != 2u * w || en->degree != w + 1u ||
                    en->degree > deg)
                    goto done;
                lt_eval_v(prod, ws, w, keys, delta, A->dpow, lambda, nb);
                if (cdeg > en->degree) {
                    gf_mul_v(t, prod, A->dpow[cdeg - en->degree], lambda);
                    memcpy(prod, t, nb);
                }
                zk_hash_update(b, prod, tmp1, tmp2);
                continue;
            }

            /* Monomial: the product of n_wires keys has degree n_wires,
             * which must be the entry's degree and at most deg; raised by
             * D - degree. */
            if (en->n_wires == 0 || en->n_wires != en->degree ||
                en->degree > deg)
                goto done;
            memcpy(prod, keys + (size_t)ws[0] * nb, nb);
            for (uint32_t w = 1; w < en->n_wires; w++) {
                voleith_qs_gf_mul(t, prod, keys + (size_t)ws[w] * nb, lambda);
                memcpy(prod, t, nb);
            }
            if (cdeg > en->degree) {
                voleith_qs_gf_mul(t, prod, A->dpow[cdeg - en->degree], lambda);
                memcpy(prod, t, nb);
            }
            zk_hash_update(b, prod, tmp1, tmp2);
        } else {
            /* QC-MDPC syndrome entry. */
            const voleith_syndrome_entry_bit_t *sy = &A->sy[g - A->c4];
            /* No pool here: serial-path only (qs_verify_impl threads syndrome
             * entries as a separate pooled phase), so the t-loop stays serial. */
            int r =
                A->syn_ref_mode
                    ? syndrome_accumulate_v_ref(b, sy, A->sbits, keys, delta,
                                                lambda, nb, cdeg, tmp1, tmp2)
                    : syndrome_accumulate_v(b, sy, A->sbits, keys, delta,
                                            lambda, nb, cdeg, tmp1, tmp2, NULL);
            if (r != 0)
                goto done;
        }
    }
    rc = 0;
done:
    voleith_secure_zero(tmp1, sizeof(tmp1));
    voleith_secure_zero(tmp2, sizeof(tmp2));
    return rc;
}

static uint64_t
item_weight_v(const accum_ctx_v *A, size_t g)
{
    if (g < A->c3)
        return 1u;
    if (g < A->c4) {
        const voleith_highdeg_entry_t *en = &A->hd[g - A->c3];
        if (en->relation == VOLEITH_HIGHDEG_KECCAK_ROUNDMATCH)
            return (uint64_t)(en->n_wires / 2u) * 32u;
        return (uint64_t)en->n_wires;
    }
    return (uint64_t)A->sy[g - A->c4].p;
}

struct qs_vblock_shared {
    const accum_ctx_v *A;
    zk_hash_ctx *bctxs;
    const size_t *offs;
    int err;
};

static int
qs_vblock_job(size_t b, void *ud)
{
    struct qs_vblock_shared *sh = ud;

    if (accum_range_v(&sh->bctxs[b], sh->A, sh->offs[b], sh->offs[b + 1]) != 0)
        sh->err = 1;
    return 0;
}

/* =====================================================================
 * Main verifier
 * ===================================================================== */

static int
qs_verify_impl(const voleith_circuit_t *circuit, const uint8_t *instance,
               unsigned int lambda, const uint8_t **Q, const uint8_t *d,
               const uint8_t *qbar, const uint8_t *delta,
               const uint8_t *chall_2, const uint8_t *const *a_in,
               uint8_t *a0_tilde_out, struct ichor_pool *pool, size_t ell_pfx)
{
    /* v3 (FAEST CRT): qbar are the nmask CRT mask q-shares from
     * VOLEReconstruct; non-NULL selects the v3 path (bit-ness constraints +
     * q_star sourced from the CRT masks instead of the Q correction columns).
     * v2 passes NULL.
     *
     * a_in is the degree-generic opening vector (a_in[0] unused): a_in[i] = a_i
     * for i = 1..open_deg.  Entries above open_deg are not read. */
    const int v3 = (qbar != NULL);

    if (!circuit || !instance || !Q || !d || !delta || !chall_2 || !a_in ||
        !a0_tilde_out)
        return -1;
    if (lambda != 128 && lambda != 192 && lambda != 256)
        return -1;

    unsigned int nb = lambda / 8;

    /* deg = the circuit's degree d.  cdeg = the check degree D every
     * constraint is raised to: d on v3, d + 1 on v2.  open_deg = D - 1 is the
     * number of opened coefficients a_1..a_{D-1} and of mask pairs; the
     * delta^D coefficient is never sent (FAEST v2.0 Fig. 6.23, v3.0
     * Fig. 7.19).  open_deg drives the q_star mask count, Step-6, and the a_in
     * check. */
    unsigned int deg = voleith_circuit_qs_degree(circuit);
    if (deg < 2u || deg > VOLEITH_QS_D_MAX)
        return -1;
    unsigned int cdeg = v3 ? deg : deg + 1u;
    unsigned int open_deg = cdeg - 1u;
    for (unsigned int i = 1; i <= open_deg; i++)
        if (!a_in[i])
            return -1;
    size_t n_wires = voleith_circuit_wire_count(circuit);
    size_t n_witness = voleith_circuit_witness_count(circuit);
    size_t n_and = voleith_circuit_and_gate_count(circuit);
    /* S8 (SEC-6): ell_pfx derived secret rows (= lambda on the v3 proof path,
     * 0 for a prefix-free committed vector) are committed ahead of the
     * circuit's witness as the free-XOR label offset; the circuit's committed
     * slots shift up by ell_pfx, and bit-ness covers the prefix too (c1 = ell
     * below).  The verifier never needs the prefix value: it reads the prefix
     * rows' Q-tags and published d like any committed row.  The caller sizes Q
     * and d for ell_pfx + the circuit's committed rows. */
    size_t ell = ell_pfx + n_witness + n_and;

    const voleith_wire_entry_t *wires = voleith_circuit_wires(circuit);
    const voleith_constraint_entry_t *constraints =
        voleith_circuit_constraints(circuit);
    size_t n_constraints = voleith_circuit_constraint_count(circuit);

    /* Allocate per-wire keys */
    uint8_t *keys = NULL;
    uint8_t *Q_T = NULL;
    voleith_wire_id *and_wires = NULL;
    voleith_wire_id *zero_wa = NULL;

    keys = calloc(n_wires * nb, 1);
    if (!keys)
        goto oom;

    /* Q_T column c = lambda-bit q-tag of committed bit c.  v2 receives Q as
     * lambda VOLE rows and transposes (ell + d*lambda columns: the committed
     * bits and the d mask blocks).  v3 sources
     * masks from qbar, so Q carries only the ell witness+and bit-columns in the
     * Q_T-column orientation (CRT-lifted q-tags); gather instead of transpose. */
    size_t qt_cols = v3 ? ell : (ell + (size_t)open_deg * lambda);
    if (v3) {
        Q_T = calloc(qt_cols * nb, 1);
        if (!Q_T)
            goto oom;
        for (size_t cc = 0; cc < qt_cols; cc++)
            memcpy(Q_T + cc * nb, Q[cc], nb);
    } else {
        Q_T = transpose_matrix_v(Q, lambda, nb, qt_cols);
        if (!Q_T)
            goto oom;
    }

    /* Working buffers - fixed max size (lambda/8 ≤ 32 bytes for all parameter sets) */
    uint8_t tmp1[32] = {0};
    uint8_t tmp2[32] = {0};

    /* ------------------------------------------------------------------
     * Step 1: Compute key[w] for each wire.
     * Process in topological order.
     * ------------------------------------------------------------------ */
    {
        size_t witness_idx = 0;
        size_t instance_idx = 0;
        size_t and_idx = 0;

        for (size_t w = 0; w < n_wires; w++) {
            uint8_t *key_w = keys + w * nb;
            const voleith_wire_entry_t *e = &wires[w];

            switch (e->kind) {
            case VOLEITH_WIRE_KIND_WITNESS: {
                /* key[w] = col_{ell_pfx+witness_idx}_of_Q + delta * d[...] (S8) */
                size_t slot = ell_pfx + witness_idx;
                memcpy(key_w, Q_T + slot * nb, nb);
                if (get_bit_v(d, slot)) {
                    /* XOR delta into key[w] */
                    for (unsigned int k = 0; k < nb; k++)
                        key_w[k] ^= delta[k];
                }
                witness_idx++;
                break;
            }
            case VOLEITH_WIRE_KIND_INSTANCE: {
                /* key[w] = delta * v  (v is the public instance bit) */
                unsigned int v = get_bit_v(instance, instance_idx++);
                if (v)
                    memcpy(key_w, delta, nb);
                else
                    memset(key_w, 0, nb);
                break;
            }
            case VOLEITH_WIRE_KIND_CONST: {
                /* key[w] = delta * v */
                if (e->const_bit)
                    memcpy(key_w, delta, nb);
                else
                    memset(key_w, 0, nb);
                break;
            }
            case VOLEITH_WIRE_KIND_XOR: {
                /* key[out] = key[a] + key[b] */
                const uint8_t *ka = keys + e->a * nb;
                const uint8_t *kb = keys + e->b * nb;
                for (unsigned int k = 0; k < nb; k++)
                    key_w[k] = ka[k] ^ kb[k];
                break;
            }
            case VOLEITH_WIRE_KIND_AND: {
                /* key[out] = col_{ell_pfx+n_witness+and_idx}_of_Q + d*delta (S8) */
                size_t slot = ell_pfx + n_witness + and_idx;
                memcpy(key_w, Q_T + slot * nb, nb);
                if (get_bit_v(d, slot)) {
                    for (unsigned int k = 0; k < nb; k++)
                        key_w[k] ^= delta[k];
                }
                and_idx++;
                break;
            }
            case VOLEITH_WIRE_KIND_NOT: {
                /* key[out] = key[a] + delta */
                const uint8_t *ka = keys + e->a * nb;
                for (unsigned int k = 0; k < nb; k++)
                    key_w[k] = ka[k] ^ delta[k];
                break;
            }
            }
        }
    }

    /* ------------------------------------------------------------------
     * Step 2: Accumulate the constraints into zk_hash (accum_range_v; the
     * contribution of each constraint kind is in the file header).
     * ------------------------------------------------------------------ */
    /* Precompute the item-index arrays (dual of the prover): AND output wires
     * in wire order, assert_zero constrained wires in constraint order. */
    size_t n_hd = voleith_circuit_highdeg_count(circuit);
    size_t n_sy = voleith_circuit_syndrome_bit_count(circuit);
    size_t n_zero = 0;
    for (size_t ci = 0; ci < n_constraints; ci++)
        if (constraints[ci].kind == VOLEITH_CONSTRAINT_ZERO)
            n_zero++;
    if (n_and) {
        and_wires = calloc(n_and, sizeof(*and_wires));
        if (!and_wires)
            goto oom;
    }
    if (n_zero) {
        zero_wa = calloc(n_zero, sizeof(*zero_wa));
        if (!zero_wa)
            goto oom;
    }
    {
        size_t ai = 0, zi = 0;
        for (size_t w = 0; w < n_wires; w++)
            if (wires[w].kind == VOLEITH_WIRE_KIND_AND)
                and_wires[ai++] = (voleith_wire_id)w;
        for (size_t ci = 0; ci < n_constraints; ci++)
            if (constraints[ci].kind == VOLEITH_CONSTRAINT_ZERO)
                zero_wa[zi++] = constraints[ci].a;
    }

    zk_hash_ctx bctx;
    zk_hash_init(&bctx, chall_2, lambda);

    /* dpow[i] = delta^i for i = 0..cdeg: the raising factors. */
    uint8_t dpow[VOLEITH_QS_COEFFS_MAX + 1u][32];
    memset(dpow[0], 0, sizeof(dpow[0]));
    dpow[0][0] = 0x01;
    for (unsigned int i = 1; i <= cdeg; i++)
        gf_mul_v(dpow[i], dpow[i - 1u], delta, lambda);

    accum_ctx_v A;
    A.wires = wires;
    A.keys = keys;
    A.Q_T = Q_T;
    A.d = d;
    A.delta = delta;
    A.dpow = (const uint8_t(*)[32])dpow;
    A.lambda = lambda;
    A.nb = nb;
    A.deg = deg;
    A.cdeg = cdeg;
    A.and_wires = and_wires;
    A.zero_wa = zero_wa;
    A.hd = voleith_circuit_highdeg_entries(circuit);
    A.hdw = voleith_circuit_highdeg_wires(circuit);
    A.sy = voleith_circuit_syndrome_bit_constraints(circuit);
    A.sbits = voleith_circuit_syndrome_bit_wires(circuit);
    A.syn_ref_mode = voleith_syndrome_bit_ref_mode;
    A.c1 = v3 ? ell : 0;
    A.c2 = A.c1 + n_and;
    A.c3 = A.c2 + n_zero;
    A.c4 = A.c3 + n_hd;
    A.c5 = A.c4 + n_sy;

    /*
     * Accumulate [bit-ness | AND | assert | high-degree | syndrome], mirroring
     * the prover.  With a pool of W > 1 workers, split into W contiguous
     * weighted blocks, accumulate each into its own context concurrently, then
     * fold back in stream order (zk_hash_fold_v) for a verdict byte-identical to
     * the serial Horner.  W <= 1 runs the serial accumulate directly.
     */
    {
        unsigned int W = (pool && A.c5 > 1u) ? ichor_pool_size(pool) : 1u;

        if (W <= 1u) {
            if (accum_range_v(&bctx, &A, 0, A.c5) != 0)
                goto oom;
        } else {
            zk_hash_ctx *bctxs = calloc(W, sizeof(*bctxs));
            size_t *offs = calloc((size_t)W + 1u, sizeof(*offs));
            struct qs_vblock_shared sh;
            uint64_t total = 0, cw = 0;
            unsigned int bb = 1;

            if (!bctxs || !offs) {
                free(bctxs);
                free(offs);
                goto oom;
            }

            /* Partition only the light groups [0, c4); the syndrome group
             * [c4, c5) is a separate pooled phase below (its t-index loop
             * threads internally, so it must not nest inside these workers). */
            offs[0] = 0;
            offs[W] = A.c4;
            for (size_t g = 0; g < A.c4; g++)
                total += item_weight_v(&A, g);
            for (size_t g = 0; g < A.c4 && bb < W; g++) {
                cw += item_weight_v(&A, g);
                while (bb < W && cw * (uint64_t)W >= (uint64_t)bb * total) {
                    offs[bb] = g + 1u;
                    bb++;
                }
            }
            while (bb < W) {
                offs[bb] = A.c4;
                bb++;
            }
            for (unsigned int b = 0; b < W; b++)
                zk_hash_init(&bctxs[b], chall_2, lambda);
            sh.A = &A;
            sh.bctxs = bctxs;
            sh.offs = offs;
            sh.err = 0;
            if (ichor_pool_parallel_for(pool, W, qs_vblock_job, &sh) != 0 ||
                sh.err != 0) {
                voleith_secure_zero(bctxs, (size_t)W * sizeof(*bctxs));
                free(bctxs);
                free(offs);
                goto oom;
            }
            for (unsigned int b = 0; b < W; b++)
                zk_hash_fold_v(&bctx, &bctxs[b]);
            voleith_secure_zero(bctxs, (size_t)W * sizeof(*bctxs));
            free(bctxs);
            free(offs);

            /* Syndrome phase: each entry updates bctx in stream order, its
             * t-index loop threaded across the pool (top-level, not nested). */
            for (size_t e = A.c4; e < A.c5; e++) {
                const voleith_syndrome_entry_bit_t *sy = &A.sy[e - A.c4];
                int r = A.syn_ref_mode
                            ? syndrome_accumulate_v_ref(&bctx, sy, A.sbits,
                                                        A.keys, A.delta, lambda,
                                                        nb, A.cdeg, tmp1, tmp2)
                            : syndrome_accumulate_v(&bctx, sy, A.sbits, A.keys,
                                                    A.delta, lambda, nb, A.cdeg,
                                                    tmp1, tmp2, pool);
                if (r != 0)
                    goto oom;
            }
        }
    }

    /* ------------------------------------------------------------------
     * Step 4: Compute the q_star correction from the D-1 mask pairs (v2: the
     * Q columns beyond ell, one block of lambda columns per pair; v3: qbar):
     *   q_star = sum_{j=0..D-2} delta^j * q_star_j,  q_star_j = sum_poly(block j)
     * v2 at d=2: q_star_0 + delta * q_star_1.
     * ------------------------------------------------------------------ */
    uint8_t q_star[32];
    {
        uint8_t q_star_j[32], delta_pow[32], term[32];

        /* q_star_j: v2 folds the Q correction columns of block j; v3 reads the
         * CRT mask q-share qbar[j] directly.  j = 0 term (delta^0 = 1).  The
         * number of blocks is the opening count D-1 (d for v2, d-1 for v3). */
        if (v3)
            memcpy(q_star, qbar, nb);
        else
            sum_poly_cols_v(q_star, tmp1, Q_T, lambda, nb, ell, lambda);
        if (open_deg > 1)
            memcpy(delta_pow, delta, nb); /* delta^1 */
        for (unsigned int j = 1; j < open_deg; j++) {
            if (v3)
                memcpy(q_star_j, qbar + (size_t)j * nb, nb);
            else
                sum_poly_cols_v(q_star_j, tmp1, Q_T, lambda, nb,
                                ell + (size_t)j * lambda, lambda);
            gf_mul_v(term, delta_pow, q_star_j,
                     lambda); /* delta^j * q_star_j */
            for (unsigned int k = 0; k < nb; k++)
                q_star[k] ^= term[k];
            if (j + 1 < open_deg)
                gf_mul_v(delta_pow, delta_pow, delta, lambda);
        }
    }

    /* ------------------------------------------------------------------
     * Step 5: Finalize zk_hash to get q_tilde.
     * ------------------------------------------------------------------ */
    uint8_t q_tilde[32];
    zk_hash_finalize(q_tilde, &bctx, q_star, chall_2, tmp1, tmp2);
    voleith_secure_zero(&bctx, sizeof(bctx));

    /* ------------------------------------------------------------------
     * Step 6: a0_tilde_out = q_tilde + sum_{i=1..D-1} delta^i * a_i_tilde.
     * v2 at d=2: q_tilde + delta*a1 + delta^2*a2.  No delta^D term: that
     * coefficient is never sent.
     * ------------------------------------------------------------------ */
    {
        uint8_t delta_pow[32], term[32];

        memcpy(a0_tilde_out, q_tilde, nb);
        memcpy(delta_pow, delta, nb); /* delta^1 */
        for (unsigned int i = 1; i <= open_deg; i++) {
            gf_mul_v(term, delta_pow, a_in[i], lambda); /* delta^i * a_i */
            for (unsigned int k = 0; k < nb; k++)
                a0_tilde_out[k] ^= term[k];
            if (i < open_deg)
                gf_mul_v(delta_pow, delta_pow, delta, lambda);
        }
    }

    free(Q_T);
    free(keys);
    free(and_wires);
    free(zero_wa);
    return 0;

oom:
    free(Q_T);
    free(keys);
    free(and_wires);
    free(zero_wa);
    return -1;
}

int
voleith_qs_verify(const voleith_circuit_t *circuit, const uint8_t *instance,
                  unsigned int lambda, const uint8_t **Q, const uint8_t *d,
                  const uint8_t *delta, const uint8_t *chall_2,
                  const uint8_t *a1_tilde, const uint8_t *a2_tilde,
                  uint8_t *a0_tilde_out)
{
    /* Degree-2 entry (v2 check degree 3): the proof carries a_1 and a_2.  A
     * circuit of another degree needs the degree-generic entry. */
    const uint8_t *a_in[3] = {NULL, a1_tilde, a2_tilde};
    if (!circuit || voleith_circuit_qs_degree(circuit) != 2u)
        return -1;
    return qs_verify_impl(circuit, instance, lambda, Q, d, NULL, delta, chall_2,
                          a_in, a0_tilde_out, NULL, 0);
}

int
voleith_qs_verify_ex(const voleith_circuit_t *circuit, const uint8_t *instance,
                     unsigned int lambda, const uint8_t **Q, const uint8_t *d,
                     const uint8_t *delta, const uint8_t *chall_2,
                     const uint8_t *a1_tilde, const uint8_t *a2_tilde,
                     uint8_t *a0_tilde_out, struct ichor_pool *pool)
{
    const uint8_t *a_in[3] = {NULL, a1_tilde, a2_tilde};
    if (!circuit || voleith_circuit_qs_degree(circuit) != 2u)
        return -1;
    return qs_verify_impl(circuit, instance, lambda, Q, d, NULL, delta, chall_2,
                          a_in, a0_tilde_out, pool, 0);
}

/*
 * FAEST v3 (CRT) QuickSilver verify (base GF(2)).  As voleith_qs_verify, but
 * q_star comes from the CRT mask q-shares qbar (the nmask masks from
 * VOLEReconstruct: first d-1 response, last 4 consistency-check)
 * rather than the Q correction columns, and the ell committed-bit bit-ness
 * constraints are prepended (spec Figs 7.18/7.19).  Q carries only the ell
 * witness+and bit-columns (CRT-lifted q-tags).  qbar is nmask*(lambda/8) bytes.
 * a_in is the degree-generic opening vector (a_in[0] unused; a_in[1..d-1]).
 */
int
voleith_qs_verify_crt(const voleith_circuit_t *circuit, const uint8_t *instance,
                      unsigned int lambda, const uint8_t **Q, const uint8_t *d,
                      const uint8_t *qbar, const uint8_t *delta,
                      const uint8_t *chall_2, const uint8_t *const *a_in,
                      uint8_t *a0_tilde_out)
{
    if (!qbar)
        return -1;
    return qs_verify_impl(circuit, instance, lambda, Q, d, qbar, delta, chall_2,
                          a_in, a0_tilde_out, NULL, 0);
}

int
voleith_qs_verify_crt_ex(const voleith_circuit_t *circuit,
                         const uint8_t *instance, unsigned int lambda,
                         const uint8_t **Q, const uint8_t *d,
                         const uint8_t *qbar, const uint8_t *delta,
                         const uint8_t *chall_2, const uint8_t *const *a_in,
                         uint8_t *a0_tilde_out, struct ichor_pool *pool,
                         size_t ell_pfx)
{
    if (!qbar)
        return -1;
    return qs_verify_impl(circuit, instance, lambda, Q, d, qbar, delta, chall_2,
                          a_in, a0_tilde_out, pool, ell_pfx);
}
