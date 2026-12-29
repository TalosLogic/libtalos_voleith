/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * prover.c - QuickSilver prover (FAEST spec Section 6)
 *
 * Bit-level QuickSilver: one VOLE slot per witness wire and per AND gate.
 *   ell = witness_count + and_gate_count
 *   ellhat = ell + 3*lambda + 16
 *
 * The check (FAEST v2.0 Fig. 6.23, v3.0 Fig. 7.19).  Let
 * key[w] = tag[w] + delta*bit[w].  Every constraint is a polynomial in delta
 * of one common degree D, the check degree, whose delta^D coefficient is the
 * value of the constraint, zero when the constraint holds.  The prover hashes
 * the coefficients 0..D-1 across all constraints into a_0..a_{D-1} and sends
 * a_1..a_{D-1}; the delta^D coefficient is never sent, so the verifier's
 * check fails unless it is zero.
 *
 * With d the circuit's degree (voleith_circuit_qs_degree, 2 unless a
 * high-degree constraint raises it):
 *   v3 parameter sets: D = d       (FAEST v3 d_zk; opens a_1..a_{d-1})
 *   v2 parameter sets: D = d + 1   (FAEST v2's degree 3 at d = 2; opens
 *                                   a_1..a_d, the layout of Fig. 6.23)
 *
 * A constraint of lower degree k is raised by delta^(D-k) (FAEST v3.0
 * Fig. 7.3, DegLift): its coefficients go to hash streams D-k and up.  A
 * constraint that is not raised has its value among the sent coefficients
 * and is not checked at all.
 *
 * AND gate (a AND b = c), degree 2:  key[a]*key[b] + delta*key[c]
 *   delta^0: tag[a]*tag[b]
 *   delta^1: tag[a]*bit[b] + tag[b]*bit[a] + tag[c]
 *   delta^2: bit[a]*bit[b] + bit[c]          (the value)
 *
 * assert_zero(w), degree 1:  key[w]
 *   delta^0: tag[w]
 *   delta^1: bit[w]                          (the value)
 *
 * Masks at finalization.  D-1 mask pairs (u*_j, v*_j) hide a_0..a_{D-1}:
 *   x1_j = v*_j + u*_{j-1}   (u*_{-1} = 0, v*_{D-1} = 0)
 * On v2 parameter sets the pairs come from the VOLE columns after ell, one
 * block of lambda columns per pair; on v3 from the CRT masks.
 */

#include "prover.h"
#include "prover_internal.h"
#include "circuit.h"
#include "circuit_highdeg.h"
#include "circuit_syndrome.h"
#include "fiat_shamir.h"
#include "keccak_roundmatch.h"
#include "qs_degree.h"
#include "qs_bitness.h"
#include "qs_highdeg.h"
#include "../core/ct_mask.h"
#include "../core/field.h"
#include "../core/util.h"
#include "../core/stack_scrub.h"

#include <ichor/pool.h>

#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#define UNIVERSAL_HASH_B_BITS 16u

/* =====================================================================
 * Internal GF(2^lambda) helpers
 * ===================================================================== */

/*
 * Transpose the VOLE matrix from row-major (lambda rows × row_bytes each)
 * to a flat column-major bit format: V_T[col * nb .. col * nb + nb - 1]
 * holds the nb-byte packed representation of column col, where bit j is
 * stored at bit position j of V_T (i.e., byte j/8, bit j%8).
 *
 * Only the first n_cols columns are transposed (callers pass ell + 2*lambda).
 * Returns a calloc'd buffer of n_cols * nb bytes, or NULL on OOM.
 *
 * V is secret (with the proof and the challenge it gives the witness), so
 * every bit is written, set or not: no branch on a bit of V.
 */
static uint8_t *
transpose_matrix(const uint8_t **V, unsigned int lambda, unsigned int nb,
                 size_t n_cols)
{
    uint8_t *V_T = calloc(n_cols * nb, 1);
    if (!V_T)
        return NULL;
    size_t row_bytes = (n_cols + 7) / 8;
    for (unsigned int j = 0; j < lambda; j++) {
        for (size_t byte_idx = 0; byte_idx < row_bytes; byte_idx++) {
            uint8_t byte = V[j][byte_idx];
            for (int b = 0; b < 8; b++) {
                size_t col = byte_idx * 8 + (size_t)b;
                if (col >= n_cols)
                    break;
                V_T[col * nb + j / 8] |=
                    (uint8_t)(((byte >> b) & 1u) << (j % 8));
            }
        }
    }
    return V_T;
}

/*
 * Get bit pos from a byte array (LE bit order: bit 0 = LSbit of byte 0).
 */
static inline unsigned int
get_bit(const uint8_t *buf, size_t pos)
{
    return (buf[pos / 8] >> (pos % 8)) & 1u;
}

/*
 * Multiply a GF(2^lambda) element by alpha (the generator).
 * in and out may alias (handled via a temporary).
 * lambda must be 128, 192, or 256.
 *
 * The inputs are secret (VOLE columns and mask bits), so the reduction is
 * applied through a mask of the carry bit and not under a branch on it.
 */
static void
gf_mul_alpha(uint8_t *out, const uint8_t *in, unsigned int lambda)
{
    unsigned int nb = lambda / 8;
    uint8_t cm = voleith_ct_mask8((unsigned int)(in[nb - 1] >> 7));
    /* Shift left by one bit (little-endian byte and bit ordering) */
    for (unsigned int i = nb - 1; i > 0; i--)
        out[i] = (uint8_t)((in[i] << 1) | (in[i - 1] >> 7));
    out[0] = (uint8_t)(in[0] << 1);
    /* Reduce by irreducible polynomial */
    if (lambda == 128 || lambda == 192) {
        out[0] ^= (uint8_t)(0x87u & cm); /* x^7+x^2+x+1 */
    } else {                             /* lambda == 256 */
        out[0] ^= (uint8_t)(0x25u & cm); /* x^5+x^2+x^0 */
        out[1] ^= (uint8_t)(0x04u & cm); /* x^10 */
    }
}

/*
 * Compute sum_poly of `count` GF(2^lambda) column elements from V_T.
 * V_T is the column-major transposed matrix (each column = nb contiguous bytes).
 * Processes columns start_col .. start_col+count-1 using Horner's rule:
 *   result = alpha^{count-1}*col[0] + ... + alpha^0*col[count-1]
 *     (= col[count-1] + alpha*(col[count-2] + alpha*(...)))
 * out and tmp must be nb bytes wide.
 */
static void
sum_poly_cols(uint8_t *out, uint8_t *tmp, const uint8_t *V_T,
              unsigned int lambda, unsigned int nb, size_t start_col,
              unsigned int count)
{
    memcpy(out, V_T + (start_col + count - 1) * nb, nb);
    for (int i = (int)count - 2; i >= 0; i--) {
        gf_mul_alpha(tmp, out, lambda);
        memcpy(out, tmp, nb);
        memcpy(tmp, V_T + (start_col + (size_t)i) * nb, nb);
        for (unsigned int k = 0; k < nb; k++)
            out[k] ^= tmp[k];
    }
}

/*
 * Compute sum_poly_bits: interpret `count` bits of `buf` starting at
 * bit offset `start_bit` as GF(2^lambda) polynomial coefficients, using
 * the same Horner's rule as sum_poly (processes from bit start_bit+count-1
 * down to start_bit):
 *   result = alpha^{count-1}*bit[0] + ... + alpha^0*bit[count-1]
 *
 * count must equal lambda.
 * out and tmp must be lambda_bytes wide.
 */
static void
sum_poly_bits_at(uint8_t *out, uint8_t *tmp, const uint8_t *buf,
                 size_t start_bit, unsigned int lambda)
{
    unsigned int nb = lambda / 8;
    /* Start with the last bit (bit start_bit + lambda - 1) */
    uint8_t b = (uint8_t)get_bit(buf, start_bit + lambda - 1);
    memset(out, 0, nb);
    out[0] = b;
    /* Horner: out = alpha*out + bit[i] for i from lambda-2 down to 0 */
    for (int i = (int)lambda - 2; i >= 0; i--) {
        gf_mul_alpha(tmp, out, lambda);
        memcpy(out, tmp, nb);
        b = (uint8_t)get_bit(buf, start_bit + (size_t)i);
        out[0] ^= b;
    }
}

/* =====================================================================
 * zk_hash context (prover side): d+1 separate Horner accumulators, one per
 * opened coefficient a_0..a_d of a degree-d QuickSilver constraint.  Named
 * "_3" historically (the d=2 AND-gate case has 3 streams); it is now degree-
 * parameterized by ctx->d (QS_DEGREE_D_DESIGN section 11).
 *
 * For each constraint, prover calls update(v[], nv):
 *   h0[i] = h0[i]*s + v_i        (v_i = 0 for i >= nv: a lower-degree
 *   h1[i] = h1[i]*t + v_i         constraint zero-pads its high streams)
 * over ALL i in 0..d, so the Horner s/t powers stay aligned across streams.
 * t is a GF(2^64) element treated as GF(2^lambda).
 *
 * Finalize: h_i = r0*h0[i] + r1*h1[i] + x1_i, for i in 0..d.
 * ===================================================================== */

typedef struct {
    uint8_t h0[VOLEITH_QS_COEFFS_MAX][32]; /* d+1 h0 accumulators */
    uint8_t h1[VOLEITH_QS_COEFFS_MAX][32]; /* d+1 h1 accumulators */
    uint8_t s[32];                         /* GF(2^lambda) Horner key for h0 */
    uint8_t t[32]; /* GF(2^64) key for h1, zero-padded to lambda_bytes */
    /* Weight key of the collapsed syndrome accumulators
     * (voleith_fs_syndrome_weight); independent of r0, r1, s, t. */
    uint8_t sw[32];
    unsigned int lambda;
    unsigned int d; /* constraint degree; streams 0..d are live */
    size_t n_upd;   /* number of update() calls, for the threaded fold */
} zk_hash_3_ctx;

static void
zk_hash_3_init(zk_hash_3_ctx *ctx, const uint8_t *chall_2, unsigned int lambda,
               unsigned int d)
{
    unsigned int nb = lambda / 8;
    ctx->lambda = lambda;
    ctx->d = d;
    ctx->n_upd = 0;
    memset(ctx->h0, 0, sizeof(ctx->h0));
    memset(ctx->h1, 0, sizeof(ctx->h1));
    /* r0 = chall_2[0..nb-1]
     * r1 = chall_2[nb..2*nb-1]
     * s  = chall_2[2*nb..3*nb-1]
     * t  = chall_2[3*nb..3*nb+7] (8 bytes, GF(2^64)) */
    memcpy(ctx->s, chall_2 + 2 * nb, nb);
    voleith_fs_syndrome_weight(lambda, chall_2, ctx->sw);
    memset(ctx->t, 0, nb);
    /* t is only 8 bytes (GF(2^64)), zero-padded to nb bytes */
    unsigned int t_bytes = (nb < 8) ? nb : 8;
    memcpy(ctx->t, chall_2 + 3 * nb, t_bytes);
}

/*
 * Multiply two GF(2^lambda) elements (byte-level dispatch to field.h functions).
 * out = a * b in GF(2^lambda).
 * All pointers are lambda_bytes wide.
 */
static void
gf_mul(uint8_t *out, const uint8_t *a, const uint8_t *b, unsigned int lambda)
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
    } else { /* lambda == 256 */
        voleith_gf256_t A, B, C;
        voleith_gf256_from_bytes(&A, a);
        voleith_gf256_from_bytes(&B, b);
        voleith_gf256_mul(&C, &A, &B);
        voleith_gf256_to_bytes(out, &C);
    }
}

/*
 * out = base^exp in GF(2^lambda), by square-and-multiply.  The field one is the
 * scalar 1 in byte 0 (the representation the whole prover uses for committed
 * bits and constants).  exp == 0 yields that one.  Used by the threaded fold.
 */
static void
gf_pow(uint8_t *out, const uint8_t *base, size_t exp, unsigned int lambda)
{
    unsigned int nb = lambda / 8;
    uint8_t result[32], b[32], tmp[32];

    memset(result, 0, nb);
    result[0] = 1;
    memcpy(b, base, nb);
    while (exp != 0) {
        if (exp & 1u) {
            gf_mul(tmp, result, b, lambda);
            memcpy(result, tmp, nb);
        }
        exp >>= 1;
        if (exp != 0) {
            gf_mul(tmp, b, b, lambda);
            memcpy(b, tmp, nb);
        }
    }
    memcpy(out, result, nb);
}

/*
 * Accumulate one constraint into the zk_hash context.  v[0..nv-1] are the
 * constraint's own coefficients of delta^0..delta^(nv-1).  `shift` raises the
 * constraint to the check degree D: v[i] goes to stream shift + i, so a
 * constraint of degree k is passed with shift = D - k and its value
 * coefficient lands on stream D.  The context has streams 0..d.  On v3
 * (D = d) stream d collects the values and is not sent; on v2 (D = d + 1)
 * the value coefficient lands above the last stream and is dropped here.  A
 * caller may also leave the value coefficient out (nv = k).  Every stream
 * 0..d is folded on every call, with zero where the constraint has no
 * coefficient, so the Horner s/t powers stay aligned across streams.  All
 * coefficient pointers are lambda_bytes wide.
 *
 * h0[j] = h0[j]*s + v_{j-shift}
 * h1[j] = h1[j]*t + v_{j-shift}
 */
static void
zk_hash_3_update(zk_hash_3_ctx *ctx, const uint8_t *const *v, unsigned int nv,
                 unsigned int shift, uint8_t *tmp1, uint8_t *tmp2)
{
    static const uint8_t zero[32] = {0};
    unsigned int nb = ctx->lambda / 8;

    ctx->n_upd++;
    for (unsigned int i = 0; i <= ctx->d; i++) {
        const uint8_t *vi =
            (i >= shift && i - shift < nv) ? v[i - shift] : zero;

        /* h0[i] = h0[i]*s + v_i */
        gf_mul(tmp1, ctx->h0[i], ctx->s, ctx->lambda);
        for (unsigned int k = 0; k < nb; k++)
            ctx->h0[i][k] = tmp1[k] ^ vi[k];

        /* h1[i] = h1[i]*t + v_i */
        gf_mul(tmp2, ctx->h1[i], ctx->t, ctx->lambda);
        for (unsigned int k = 0; k < nb; k++)
            ctx->h1[i][k] = tmp2[k] ^ vi[k];
    }
}

/*
 * Finalize the zk_hash_3 context.
 * h_i = r0*h0[i] + r1*h1[i] + x1_i
 * Outputs a0_tilde (from h_0), a1_tilde (h_1), a2_tilde (h_2).
 */
static void
zk_hash_3_finalize(uint8_t *const *a_tilde, const zk_hash_3_ctx *ctx,
                   const uint8_t *const *x1, const uint8_t *chall_2,
                   uint8_t *tmp1, uint8_t *tmp2)
{
    unsigned int nb = ctx->lambda / 8;
    const uint8_t *r0 = chall_2;
    const uint8_t *r1 = chall_2 + nb;

    for (unsigned int i = 0; i <= ctx->d; i++) {
        /* tmp1 = r0 * h0[i] */
        gf_mul(tmp1, r0, ctx->h0[i], ctx->lambda);
        /* tmp2 = r1 * h1[i] */
        gf_mul(tmp2, r1, ctx->h1[i], ctx->lambda);
        /* a_tilde[i] = tmp1 + tmp2 + x1[i] */
        for (unsigned int k = 0; k < nb; k++)
            a_tilde[i][k] = tmp1[k] ^ tmp2[k] ^ x1[i][k];
    }
}

/*
 * Fold block hasher `blk` (a contiguous later sub-range of the item stream)
 * into master `m`: per stream, m->h0[i] = m->h0[i]*s^{blk->n_upd} + blk->h0[i]
 * (and h1 with t^{blk->n_upd}).  Applied to the blocks in stream order (b = 0,
 * 1, ...), this reconstructs the exact serial Horner value: the earliest block
 * ends up multiplied by s raised to the number of updates in every block after
 * it.  An empty block (n_upd == 0) folds in as s^0 = 1, a no-op.
 */
static void
zk_hash_3_fold(zk_hash_3_ctx *m, const zk_hash_3_ctx *blk)
{
    unsigned int nb = m->lambda / 8;
    uint8_t spow[32], tpow[32], tmp[32];

    gf_pow(spow, m->s, blk->n_upd, m->lambda);
    gf_pow(tpow, m->t, blk->n_upd, m->lambda);
    for (unsigned int i = 0; i <= m->d; i++) {
        gf_mul(tmp, m->h0[i], spow, m->lambda);
        for (unsigned int k = 0; k < nb; k++)
            m->h0[i][k] = tmp[k] ^ blk->h0[i][k];
        gf_mul(tmp, m->h1[i], tpow, m->lambda);
        for (unsigned int k = 0; k < nb; k++)
            m->h1[i][k] = tmp[k] ^ blk->h1[i][k];
    }
    m->n_upd += blk->n_upd;
    /* tmp held a product of the hash state; spow and tpow are powers of the
     * public hash keys. */
    voleith_secure_zero(tmp, sizeof(tmp));
}

/* =====================================================================
 * Main prover
 * ===================================================================== */

size_t
voleith_qs_ell(const voleith_circuit_t *circuit)
{
    return voleith_circuit_witness_count(circuit) +
           voleith_circuit_and_gate_count(circuit);
}

size_t
voleith_qs_ellhat(const voleith_circuit_t *circuit, unsigned int lambda)
{
    /* QS mask region is d*lambda (one block of lambda columns per mask pair;
     * the d pairs hide the d + 1 coefficients a_0..a_d of the check degree
     * d + 1) plus the VOLE-hash mask lambda + B.  d = 2 gives FAEST v2's
     * 3*lambda + B. */
    unsigned int d = voleith_circuit_qs_degree(circuit);
    return voleith_qs_ell(circuit) + (d + 1u) * lambda + UNIVERSAL_HASH_B_BITS;
}

size_t
voleith_qs_ellhat_params(const voleith_circuit_t *circuit,
                         const voleith_params_t *params)
{
    if (params->vole_kind == VOLEITH_VOLE_V3_CRT) {
        /* FAEST v3 (spec Fig 6.1): nmask blocks of d0 rows each.  The check
         * has degree d_zk and its top coefficient a_d is not sent (design
         * doc 3c, Cor 10.27): nmask = d_zk + 3 = (d_zk - 1) response masks
         * + 4 KOS-check masks.  a_d is the hash of the constraint values,
         * zero for a satisfying witness, and has no mask.  The v2 VOLE-hash
         * mask + B are folded into the CRT masks, so no + B. */
        unsigned int nmask = voleith_circuit_qs_degree(circuit) + 3u;
        return voleith_qs_ell(circuit) + (size_t)nmask * voleith_crt_d0(params);
    }
    return voleith_qs_ellhat(circuit, params->lambda);
}

/* ================================================================
 * QC-MDPC syndrome constraint accumulator (circuit_syndrome.h), prover side.
 *
 * Base-GF(2) port of gf8p_accumulate_syndrome: the same degree-idx_bits
 * QuickSilver constraint (QS_DEGREE_D_DESIGN sections 8-10) over the base per-
 * bit line L_w(X) = tag[w] + bit[w]*X, so the gf8 byte_combine of 8 sub-bit tags
 * collapses to a single tag + embedded bit.  The circulant Horner-collapsed
 * form (production) folds the public matrix M into a per-column weight R_i =
 * sum_{j:M[j,i]=1} s^j (s = hasher->sw, the weight key sigma of
 * voleith_fs_syndrome_weight, not a hash key), pushing ONE degree-
 * idx_bits coefficient vector; the reference form pushes p per-syndrome-bit
 * vectors and is kept as the cross-check oracle (voleith_syndrome_bit_ref_mode).
 *
 * The syndrome relation has degree w = idx_bits.  The pushed coefficients
 * 0..w-1 leave out the value coefficient at X^w (zero when the relation
 * holds); the push raises them by X^(D-w) to the check degree D (`cdeg`), and
 * the verifier multiplies its evaluation by delta^(D-w).
 * ================================================================ */

/* Test-only cross-check toggle (declared in circuit_syndrome.h). */
int voleith_syndrome_bit_ref_mode = 0;

/*
 * Demux-tree fold (QS_DEGREE_D_DESIGN section 8, lever 1), prover side.  For a
 * fixed support element the n column polynomials E_i share MSB-first bit-prefix
 * factors; a depth-w product tree computes all leaves in O(2^w * w) coeff-ops.
 * facbuf holds the 2 factor lines per bit b as [b][line][coeff][32]: line 1 =
 * {tag, embed(bit)}, line 0 = {tag, embed(1^bit)}.  At leaf i < n the column
 * weight R_i folds into G (value coeff w kept here, omitted at push time).
 * tmp is the caller's lambda/8-byte scratch for the leaf products; the caller
 * wipes it.
 */
static void
syndrome_demux_fold_p(unsigned int depth, unsigned int w, uint32_t prefix,
                      const uint8_t *facbuf, const uint8_t node[][32],
                      unsigned int nodedeg, const uint8_t *R, uint32_t n,
                      unsigned int lambda, unsigned int nb, uint8_t G[][32],
                      uint8_t *tmp)
{
    if (depth == w) {
        if (prefix < n) {
            const uint8_t *Ri = R + (size_t)prefix * nb;
            for (unsigned int c = 0; c <= w; c++) {
                voleith_qs_gf_mul(tmp, Ri, node[c], lambda);
                for (unsigned int m = 0; m < nb; m++)
                    G[c][m] ^= tmp[m];
            }
        }
        return;
    }
    uint8_t child[VOLEITH_QS_COEFFS_MAX][32];
    for (unsigned int bit = 0; bit < 2; bit++) {
        const uint8_t(*line)[32] = (const uint8_t(*)[32])(
            facbuf + ((size_t)(depth * 2u + bit)) * 2u * 32u);
        voleith_qs_poly_mul(child, node, nodedeg, line, 1, lambda);
        syndrome_demux_fold_p(depth + 1u, w, (prefix << 1) | bit, facbuf, child,
                              nodedeg + 1u, R, n, lambda, nb, G, tmp);
    }
    /* child held products of the index-bit lines (tags and bits). */
    voleith_secure_zero(child, sizeof(child));
}

/*
 * Shared read-only inputs for the threaded syndrome t-index loop: each worker
 * XOR-accumulates its index range into its own Gs[b] with its own facbuf, and
 * the ranges' partial G vectors XOR-combine order-independently.
 */
struct syn_fold_shared_p {
    const uint8_t *tags;
    const uint8_t *bits;
    const voleith_wire_id *idx;
    const uint8_t *R;
    const uint8_t *one;
    unsigned int w, lambda, nb;
    uint32_t n;
    size_t fac_stride;
    uint8_t *facbufs;                         /* W * fac_stride */
    uint8_t (*Gs)[VOLEITH_QS_COEFFS_MAX][32]; /* W partial G vectors */
    const size_t *koffs;                      /* W + 1 index boundaries */
};

/* Set up the per-index factor lines for index k into facbuf (prover form). */
static void
syn_setup_facbuf_p(uint8_t *facbuf, const voleith_wire_id *idx, uint32_t k,
                   unsigned int w, const uint8_t *tags, const uint8_t *bits,
                   const uint8_t *one, unsigned int nb)
{
    for (unsigned int b = 0; b < w; b++) {
        voleith_wire_id wid = idx[(size_t)k * w + b];
        /* The index bit is a witness bit: select with a mask. */
        uint8_t mv = voleith_ct_mask8(get_bit(bits, wid));
        uint8_t *l1 = facbuf + ((size_t)(b * 2u + 1u)) * 2u * 32u;
        uint8_t *l0 = facbuf + ((size_t)(b * 2u + 0u)) * 2u * 32u;

        memcpy(l1, tags + (size_t)wid * nb, nb);
        memcpy(l0, tags + (size_t)wid * nb, nb);
        for (unsigned int m = 0; m < nb; m++) {
            l1[32 + m] = (uint8_t)(one[m] & mv);
            l0[32 + m] = (uint8_t)(one[m] & (uint8_t)~mv);
        }
    }
}

VOLEITH_SECRET_BODY static int
syn_fold_job_p_body(size_t b, void *ud)
{
    const struct syn_fold_shared_p *sh = ud;
    unsigned int w = sh->w, nb = sh->nb, lambda = sh->lambda;
    uint8_t *facbuf = sh->facbufs + b * sh->fac_stride;
    uint8_t(*G)[32] = sh->Gs[b];
    uint8_t node0[VOLEITH_QS_COEFFS_MAX][32];
    uint8_t tmp[32];

    memcpy(node0[0], sh->one, nb);
    for (size_t k = sh->koffs[b]; k < sh->koffs[b + 1]; k++) {
        syn_setup_facbuf_p(facbuf, sh->idx, (uint32_t)k, w, sh->tags, sh->bits,
                           sh->one, nb);
        syndrome_demux_fold_p(0, w, 0, facbuf, node0, 0, sh->R, sh->n, lambda,
                              nb, G, tmp);
    }
    voleith_secure_zero(tmp, sizeof(tmp));
    return 0;
}

/* The pool job: the body in a frame of its own, then the wipe of the stack
 * it used (core/stack_scrub.h). */
static int
syn_fold_job_p(size_t b, void *ud)
{
    int rc;

    rc = syn_fold_job_p_body(b, ud);
    voleith_stack_scrub();
    return rc;
}

/* Collapsed production accumulator: one degree-w vector per entry.  pool != NULL
 * threads the t-index loop; the result is byte-identical to the serial fold. */
static int
syndrome_accumulate_p(zk_hash_3_ctx *hasher,
                      const voleith_syndrome_entry_bit_t *sy,
                      const voleith_wire_id *sbits, const uint8_t *tags,
                      const uint8_t *bits, unsigned int lambda, unsigned int nb,
                      unsigned int cdeg, uint8_t *tmp1, uint8_t *tmp2,
                      struct ichor_pool *pool)
{
    unsigned int w = sy->idx_bits;
    uint32_t p = sy->p;
    uint32_t n = sy->n0 * p;
    size_t block_bytes = ((size_t)p + 7u) / 8u;
    const voleith_wire_id *idx = sbits + sy->idx_off;

    /* Bound w before it sizes/indexes the fixed [VOLEITH_QS_COEFFS_MAX] scratch
     * (survives -DNDEBUG; unreachable on shipped circuits, w = idx_bits <= 17). */
    if (w > VOLEITH_QS_D_MAX - 1u || w > cdeg || w == 0)
        return -1;

    uint8_t one[32];
    memset(one, 0, nb);
    one[0] = 0x01;

    uint8_t *pow_s = calloc((size_t)p, nb);            /* pow_s[u] = s^u   */
    uint8_t *R = calloc((size_t)n, nb);                /* per-column R_i   */
    uint8_t *facbuf = calloc((size_t)w * 2u * 2u, 32); /* [b][line][coeff] */
    if (!pow_s || !R || !facbuf) {
        free(pow_s);
        free(R);
        free(facbuf);
        return -1;
    }

    /* pow_s[0] = 1, pow_s[u] = pow_s[u-1] * s (s = hasher->sw). */
    memcpy(pow_s, one, nb);
    for (uint32_t u = 1; u < p; u++)
        voleith_qs_gf_mul(pow_s + (size_t)u * nb, pow_s + (size_t)(u - 1) * nb,
                          hasher->sw, lambda);

    /* R_i: identity last block R = s^l; non-identity block R = cyclic sum. */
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

    /* G = sum_k sum_i R_i * E_i^{(k)} (one degree-w vector), via demux tree. */
    uint8_t G[VOLEITH_QS_COEFFS_MAX][32];
    for (unsigned int c = 0; c <= w; c++)
        memset(G[c], 0, nb);

    size_t fac_stride = (size_t)w * 2u * 2u * 32u;
    unsigned int W = (pool && sy->t > 1u) ? ichor_pool_size(pool) : 1u;
    if ((uint32_t)W > sy->t)
        W = (unsigned int)sy->t;

    if (W <= 1u) {
        /* Serial: one shared facbuf, accumulate every index into G. */
        uint8_t node0[VOLEITH_QS_COEFFS_MAX][32]; /* constant-1 poly (deg 0) */
        memcpy(node0[0], one, nb);
        for (uint32_t k = 0; k < sy->t; k++) {
            syn_setup_facbuf_p(facbuf, idx, k, w, tags, bits, one, nb);
            syndrome_demux_fold_p(0, w, 0, facbuf, node0, 0, R, n, lambda, nb,
                                  G, tmp1);
        }
    } else {
        /* Threaded: per-worker facbuf + zeroed partial G over an even split of
         * the t indices; XOR-combine the W partials (order-independent). */
        uint8_t *facbufs = calloc(W, fac_stride);
        uint8_t(*Gs)[VOLEITH_QS_COEFFS_MAX][32] = calloc(W, sizeof(*Gs));
        size_t *koffs = calloc((size_t)W + 1u, sizeof(*koffs));
        struct syn_fold_shared_p sh;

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
        sh.tags = tags;
        sh.bits = bits;
        sh.idx = idx;
        sh.R = R;
        sh.one = one;
        sh.w = w;
        sh.lambda = lambda;
        sh.nb = nb;
        sh.n = n;
        sh.fac_stride = fac_stride;
        sh.facbufs = facbufs;
        sh.Gs = Gs;
        sh.koffs = koffs;

        if (ichor_pool_parallel_for(pool, W, syn_fold_job_p, &sh) != 0) {
            voleith_secure_zero(facbufs, (size_t)W * fac_stride);
            voleith_secure_zero(Gs, (size_t)W * sizeof(*Gs));
            free(facbufs);
            free(Gs);
            free(koffs);
            free(pow_s);
            free(R);
            free(facbuf);
            return -1;
        }
        for (unsigned int b = 0; b < W; b++)
            for (unsigned int c = 0; c <= w; c++)
                for (unsigned int m = 0; m < nb; m++)
                    G[c][m] ^= Gs[b][c][m];

        voleith_secure_zero(facbufs, (size_t)W * fac_stride);
        voleith_secure_zero(Gs, (size_t)W * sizeof(*Gs));
        free(facbufs);
        free(Gs);
        free(koffs);
    }

    /* Push coeffs 0..w-1 (nv = w), raised to the check degree; the value
     * coeff w is left out. */
    const uint8_t *vv[VOLEITH_QS_COEFFS_MAX];
    for (unsigned int c = 0; c < w; c++)
        vv[c] = G[c];
    zk_hash_3_update(hasher, vv, w, cdeg - w, tmp1, tmp2);

    voleith_secure_zero(G, sizeof(G));
    voleith_secure_zero(facbuf, fac_stride);
    free(pow_s);
    free(R);
    free(facbuf);
    return 0;
}

/*
 * Reference accumulator (pre-collapse): one degree-w constraint per syndrome
 * bit j, rho_j = sum_{k, i : M[j,i]=1} E_i^{(k)}, pushed p times.  The trusted
 * oracle the collapsed form is cross-checked against; its validity rides the
 * clear-domain check_constraints round-trip.  Returns 0, -1 on OOM.
 */
static int
syndrome_accumulate_p_ref(zk_hash_3_ctx *hasher,
                          const voleith_syndrome_entry_bit_t *sy,
                          const voleith_wire_id *sbits, const uint8_t *tags,
                          const uint8_t *bits, unsigned int lambda,
                          unsigned int nb, unsigned int cdeg, uint8_t *tmp1,
                          uint8_t *tmp2)
{
    unsigned int w = sy->idx_bits;
    uint32_t p = sy->p;
    uint32_t n = sy->n0 * p;
    size_t block_bytes = ((size_t)p + 7u) / 8u;
    const voleith_wire_id *idx = sbits + sy->idx_off;

    if (w > VOLEITH_QS_D_MAX - 1u || w > cdeg || w == 0)
        return -1;

    uint8_t one[32];
    memset(one, 0, nb);
    one[0] = 0x01;

    uint8_t *rho = calloc((size_t)p * (w + 1u), nb);
    uint8_t *ltags = calloc((size_t)w, 32);
    uint8_t *lvals = calloc((size_t)w, 32);
    if (!rho || !ltags || !lvals) {
        free(rho);
        free(ltags);
        free(lvals);
        return -1;
    }

    uint8_t Ecur[VOLEITH_QS_COEFFS_MAX][32];
    uint8_t Enext[VOLEITH_QS_COEFFS_MAX][32];
    uint8_t fac[2][32];

    for (uint32_t k = 0; k < sy->t; k++) {
        for (unsigned int b = 0; b < w; b++) {
            voleith_wire_id wid = idx[(size_t)k * w + b];
            uint8_t mv = voleith_ct_mask8(get_bit(bits, wid));
            memcpy(ltags + (size_t)b * 32, tags + (size_t)wid * nb, nb);
            for (unsigned int m = 0; m < nb; m++)
                lvals[(size_t)b * 32 + m] = (uint8_t)(one[m] & mv);
        }

        for (uint32_t i = 0; i < n; i++) {
            unsigned int bit0 = (i >> (w - 1u)) & 1u;
            memcpy(Ecur[0], ltags + 0, nb);
            for (unsigned int m = 0; m < nb; m++)
                Ecur[1][m] = bit0 ? lvals[m] : (uint8_t)(one[m] ^ lvals[m]);
            unsigned int Edeg = 1;
            for (unsigned int b = 1; b < w; b++) {
                unsigned int bitb = (i >> (w - 1u - b)) & 1u;
                memcpy(fac[0], ltags + (size_t)b * 32, nb);
                const uint8_t *vb = lvals + (size_t)b * 32;
                for (unsigned int m = 0; m < nb; m++)
                    fac[1][m] = bitb ? vb[m] : (uint8_t)(one[m] ^ vb[m]);
                voleith_qs_poly_mul(Enext, Ecur, Edeg, fac, 1, lambda);
                Edeg += 1;
                for (unsigned int c = 0; c <= Edeg; c++)
                    memcpy(Ecur[c], Enext[c], nb);
            }
            uint32_t b_col = i / p;
            uint32_t l = i % p;
            if (b_col == sy->n0 - 1u) {
                uint8_t *rj = rho + (size_t)l * (w + 1u) * nb;
                for (unsigned int c = 0; c <= w; c++)
                    for (unsigned int m = 0; m < nb; m++)
                        rj[(size_t)c * nb + m] ^= Ecur[c][m];
            } else {
                const uint8_t *mb = sy->M + (size_t)b_col * block_bytes;
                for (uint32_t a = 0; a < p; a++) {
                    if (!((mb[a >> 3] >> (a & 7u)) & 1u))
                        continue;
                    uint32_t j = (l + a) % p;
                    uint8_t *rj = rho + (size_t)j * (w + 1u) * nb;
                    for (unsigned int c = 0; c <= w; c++)
                        for (unsigned int m = 0; m < nb; m++)
                            rj[(size_t)c * nb + m] ^= Ecur[c][m];
                }
            }
        }
    }

    const uint8_t *vv[VOLEITH_QS_COEFFS_MAX];
    for (uint32_t j = 0; j < p; j++) {
        const uint8_t *rj = rho + (size_t)j * (w + 1u) * nb;
        for (unsigned int c = 0; c < w; c++)
            vv[c] = rj + (size_t)c * nb;
        zk_hash_3_update(hasher, vv, w, cdeg - w, tmp1, tmp2);
    }

    voleith_secure_zero(rho, (size_t)p * (w + 1u) * nb);
    voleith_secure_zero(ltags, (size_t)w * 32);
    voleith_secure_zero(lvals, (size_t)w * 32);
    voleith_secure_zero(Ecur, sizeof(Ecur));
    voleith_secure_zero(Enext, sizeof(Enext));
    voleith_secure_zero(fac, sizeof(fac));
    free(rho);
    free(ltags);
    free(lvals);
    return 0;
}

/*
 * Coefficients of the less-than polynomial of a VOLEITH_HIGHDEG_LT entry:
 * ws[0..w-1] are the bits of a and ws[w..2w-1] the bits of b, most significant
 * first.  With the line L_x(X) = tag[x] + bit[x]*X of each wire,
 *
 *   gt_i(X)  = L_a_i * (L_b_i + X)         a_i = 1 and b_i = 0
 *   eq_i(X)  = L_a_i + L_b_i + X           a_i = b_i
 *   pre_i(X) = eq_0 * ... * eq_(i-1)       the bits above i are equal
 *   G(X)     = sum_i X^(w-1-i) * gt_i * pre_i  +  X * pre_w
 *
 * Every term has degree w + 1.  The X^(w+1) coefficient of G is
 * [a > b] + [a = b] = [a >= b] on the committed bits, so it is zero exactly
 * when a < b.  G[0..w+1] receives the coefficients.  Same polynomial as
 * gf8p_accumulate_lt (gf8_prover.c), on the per-bit lines of this stack.
 */
static void
lt_poly_p(uint8_t G[][32], const voleith_wire_id *ws, unsigned int w,
          const uint8_t *tags, const uint8_t *bits, unsigned int lambda,
          unsigned int nb)
{
    uint8_t pre[VOLEITH_QS_COEFFS_MAX][32];
    uint8_t nxt[VOLEITH_QS_COEFFS_MAX][32];
    uint8_t term[VOLEITH_QS_COEFFS_MAX][32];
    uint8_t la[2][32], lb[2][32], nbl[2][32], eq[2][32], gt[3][32];

    for (unsigned int k = 0; k <= w + 1u; k++)
        memset(G[k], 0, nb);
    memset(pre, 0, sizeof(pre));
    pre[0][0] = 0x01; /* pre_0 = 1 */

    for (unsigned int i = 0; i < w; i++) {
        voleith_wire_id wa = ws[i], wb = ws[w + i];

        voleith_qs_poly_line(la, tags + (size_t)wa * nb, get_bit(bits, wa),
                             lambda);
        voleith_qs_poly_line(lb, tags + (size_t)wb * nb, get_bit(bits, wb),
                             lambda);
        for (unsigned int k = 0; k < nb; k++) {
            nbl[0][k] = lb[0][k];
            nbl[1][k] = lb[1][k];
            eq[0][k] = la[0][k] ^ lb[0][k];
            eq[1][k] = la[1][k] ^ lb[1][k];
        }
        nbl[1][0] ^= 0x01; /* L_b + X */
        eq[1][0] ^= 0x01;  /* L_a + L_b + X */

        /* G += X^(w-1-i) * gt_i * pre_i; the product has degree i + 2. */
        voleith_qs_poly_mul(gt, la, 1, nbl, 1, lambda);
        voleith_qs_poly_mul(term, gt, 2, pre, i, lambda);
        for (unsigned int j = 0; j <= i + 2u; j++)
            for (unsigned int k = 0; k < nb; k++)
                G[j + (w - 1u - i)][k] ^= term[j][k];

        /* pre_(i+1) = pre_i * eq_i, degree i + 1. */
        voleith_qs_poly_mul(nxt, pre, i, eq, 1, lambda);
        for (unsigned int j = 0; j <= i + 1u; j++)
            memcpy(pre[j], nxt[j], nb);
    }
    /* G += X * pre_w. */
    for (unsigned int j = 0; j <= w; j++)
        for (unsigned int k = 0; k < nb; k++)
            G[j + 1u][k] ^= pre[j][k];

    voleith_secure_zero(pre, sizeof(pre));
    voleith_secure_zero(nxt, sizeof(nxt));
    voleith_secure_zero(term, sizeof(term));
    voleith_secure_zero(la, sizeof(la));
    voleith_secure_zero(lb, sizeof(lb));
    voleith_secure_zero(nbl, sizeof(nbl));
    voleith_secure_zero(eq, sizeof(eq));
    voleith_secure_zero(gt, sizeof(gt));
}

/*
 * Read-only view of everything the QuickSilver accumulate reads, plus the
 * unified-item-index boundaries.  The accumulate is a single deterministic
 * Horner stream over five groups in this fixed order (the verifier mirrors it):
 *   [0, c1)   bit-ness constraints (v3 only; c1 = ell, else 0)
 *   [c1, c2)  AND gates            (and_wires[g-c1] = the gate's output wire)
 *   [c2, c3)  assert_zero          (zero_wa[g-c2]  = the constrained wire)
 *   [c3, c4)  high-degree entries  (hd[g-c3])
 *   [c4, c5)  syndrome entries     (sy[g-c4])
 * accum_range runs a contiguous sub-range into one hasher; a block's items may
 * each emit several zk_hash_3_update calls, but the hasher tracks its own n_upd,
 * so any contiguous partition folds back to the serial result (zk_hash_3_fold).
 */
typedef struct {
    const voleith_wire_entry_t *wires;
    const uint8_t *tags;
    const uint8_t *bits;
    const uint8_t *V_T;
    unsigned int lambda, nb, d;
    unsigned int cdeg; /* check degree D: d on v3, d + 1 on v2 */
    const voleith_wire_id *and_wires;
    const voleith_wire_id *zero_wa;
    const voleith_highdeg_entry_t *hd;
    const voleith_wire_id *hdw;
    const voleith_syndrome_entry_bit_t *sy;
    const voleith_wire_id *sbits;
    int syn_ref_mode;
    size_t c1, c2, c3, c4, c5;
} accum_ctx;

/* Accumulate the unified item range [g0, g1) into h.  Returns 0, or -1 on an
 * allocation failure in the Keccak/syndrome groups. */
static int
accum_range(zk_hash_3_ctx *h, const accum_ctx *A, size_t g0, size_t g1)
{
    unsigned int nb = A->nb;
    unsigned int d = A->d;
    unsigned int cdeg = A->cdeg;
    unsigned int lambda = A->lambda;
    const uint8_t *tags = A->tags;
    const uint8_t *bits = A->bits;
    uint8_t tmp1[32], tmp2[32];
    int rc = -1;

    for (size_t g = g0; g < g1; g++) {
        if (g < A->c1) {
            /* bit-ness <w[j]>*(1-<w[j]>)=0, tag = V_T column j (v3). */
            uint8_t zc[VOLEITH_QS_COEFFS_MAX * 32];
            const uint8_t *zcp[VOLEITH_QS_COEFFS_MAX];
            size_t j = g;

            for (unsigned int i = 0; i <= d; i++)
                zcp[i] = zc + (size_t)i * nb;
            voleith_qs_bitness_prove(zc, A->V_T + j * nb, d, lambda);
            zk_hash_3_update(h, zcp, d + 1u, 0, tmp1, tmp2);
            voleith_secure_zero(zc, sizeof(zc));
        } else if (g < A->c2) {
            /* AND gate (a AND b = c): key[a]*key[b] + delta*key[c], degree
             * 2, raised by D - 2. */
            uint8_t v0[32], v1[32], v2[32], prod[32];
            voleith_wire_id w = A->and_wires[g - A->c1];
            const voleith_wire_entry_t *e = &A->wires[w];
            voleith_wire_id wa = e->a, wb = e->b, wc = w;
            const uint8_t *ta = tags + (size_t)wa * nb;
            const uint8_t *tb = tags + (size_t)wb * nb;
            const uint8_t *tc = tags + (size_t)wc * nb;
            unsigned int ba = get_bit(bits, wa);
            unsigned int bb = get_bit(bits, wb);
            unsigned int bc = get_bit(bits, wc);
            /* ba and bb are witness bits: select with masks. */
            uint8_t ma = voleith_ct_mask8(ba);
            uint8_t mb = voleith_ct_mask8(bb);
            const uint8_t *vv[3] = {v0, v1, v2};

            gf_mul(prod, ta, tb, lambda);
            memset(v2, 0, nb);

            for (unsigned int k = 0; k < nb; k++)
                v0[k] = prod[k];
            /* v1 = b * tag(a) + a * tag(b) + tag(c). */
            for (unsigned int k = 0; k < nb; k++)
                v1[k] = (uint8_t)((ta[k] & mb) ^ (tb[k] & ma) ^ tc[k]);
            /* The value: zero when c = a AND b. */
            v2[0] = (uint8_t)((ba & bb) ^ bc);
            zk_hash_3_update(h, vv, 3, cdeg - 2u, tmp1, tmp2);
            voleith_secure_zero(v0, sizeof(v0));
            voleith_secure_zero(v1, sizeof(v1));
            voleith_secure_zero(v2, sizeof(v2));
            voleith_secure_zero(prod, sizeof(prod));
        } else if (g < A->c3) {
            /* assert_zero(w): key[w], degree 1, raised by D - 1.  The tag is
             * the delta^0 coefficient; the value coefficient (bit[w], zero
             * when the assertion holds) is left out. */
            voleith_wire_id wa = A->zero_wa[g - A->c2];
            const uint8_t *vv[1] = {tags + (size_t)wa * nb};

            zk_hash_3_update(h, vv, 1, cdeg - 1u, tmp1, tmp2);
        } else if (g < A->c4) {
            /* high-degree constraint (circuit_highdeg.h). */
            const voleith_highdeg_entry_t *en = &A->hd[g - A->c3];
            const voleith_wire_id *ws = A->hdw + en->wires_off;
            unsigned int deg = en->degree;
            unsigned int accdeg;
            uint8_t P[VOLEITH_QS_COEFFS_MAX][32];
            uint8_t acc[VOLEITH_QS_COEFFS_MAX][32];
            uint8_t prodp[VOLEITH_QS_COEFFS_MAX][32];
            uint8_t line[2][32];
            const uint8_t *Pp[VOLEITH_QS_COEFFS_MAX];

            for (unsigned int i = 0; i < VOLEITH_QS_COEFFS_MAX; i++)
                Pp[i] = P[i];

            if (en->relation == VOLEITH_HIGHDEG_KECCAK_ROUNDMATCH) {
                size_t half = en->n_wires / 2u;
                /* The round match has degree KECCAK_RM_COEFFS - 1. */
                if (cdeg < KECCAK_RM_COEFFS - 1u)
                    goto done;
                uint8_t(*al)[KECCAK_RM_COEFFS][KECCAK_RM_ROW] =
                    calloc(half, sizeof(*al));
                uint8_t(*bl)[KECCAK_RM_COEFFS][KECCAK_RM_ROW] =
                    calloc(half, sizeof(*bl));
                uint8_t(*cc)[KECCAK_RM_COEFFS][KECCAK_RM_ROW] =
                    calloc(half, sizeof(*cc));

                if (!al || !bl || !cc) {
                    free(al);
                    free(bl);
                    free(cc);
                    goto done;
                }
                for (size_t pp = 0; pp < half; pp++) {
                    voleith_wire_id wa = ws[pp], wb = ws[half + pp];
                    memset(al[pp], 0, sizeof(al[pp]));
                    memset(bl[pp], 0, sizeof(bl[pp]));
                    memcpy(al[pp][0], tags + (size_t)wa * nb, nb);
                    memcpy(bl[pp][0], tags + (size_t)wb * nb, nb);
                    al[pp][1][0] = (uint8_t)get_bit(bits, wa);
                    bl[pp][1][0] = (uint8_t)get_bit(bits, wb);
                }
                /* The engine allocates; on failure it leaves cc untouched
                 * (all zero here), which must not be hashed as if it were the
                 * segment's coefficients. */
                if (voleith_keccak_rm_segment_poly(al, bl, en->aux, cc,
                                                   lambda) != 0) {
                    voleith_secure_zero(al, half * sizeof(*al));
                    voleith_secure_zero(bl, half * sizeof(*bl));
                    voleith_secure_zero(cc, half * sizeof(*cc));
                    free(al);
                    free(bl);
                    free(cc);
                    goto done;
                }
                for (size_t pp = 0; pp < half; pp++) {
                    const uint8_t *cp[KECCAK_RM_COEFFS];
                    for (unsigned int k = 0; k < KECCAK_RM_COEFFS; k++)
                        cp[k] = cc[pp][k];
                    zk_hash_3_update(h, cp, KECCAK_RM_COEFFS,
                                     cdeg - (KECCAK_RM_COEFFS - 1u), tmp1,
                                     tmp2);
                }
                voleith_secure_zero(al, half * sizeof(*al));
                voleith_secure_zero(bl, half * sizeof(*bl));
                voleith_secure_zero(cc, half * sizeof(*cc));
                free(al);
                free(bl);
                free(cc);
                continue;
            }

            if (en->relation == VOLEITH_HIGHDEG_LT) {
                unsigned int w = en->n_wires / 2u;

                /* Two w-bit operands; the relation has degree w + 1, which
                 * must be the entry's degree and at most d.  One item, raised
                 * by D - deg; P[deg] is the value [a >= b]. */
                if (w == 0u || en->n_wires != 2u * w || deg != w + 1u ||
                    deg > d)
                    goto done;
                lt_poly_p(P, ws, w, tags, bits, lambda, nb);
                zk_hash_3_update(h, Pp, deg + 1u, cdeg - deg, tmp1, tmp2);
                voleith_secure_zero(P, sizeof(P));
                continue;
            }

            /* Monomial: the product of n_wires lines has degree n_wires,
             * which must be the entry's degree and at most d. */
            if (en->n_wires == 0 || en->n_wires != deg || deg > d)
                goto done;
            voleith_qs_poly_line(acc, tags + (size_t)ws[0] * nb,
                                 get_bit(bits, ws[0]), lambda);
            accdeg = 1;
            for (uint32_t w = 1; w < en->n_wires; w++) {
                voleith_qs_poly_line(line, tags + (size_t)ws[w] * nb,
                                     get_bit(bits, ws[w]), lambda);
                voleith_qs_poly_mul(prodp, acc, accdeg, line, 1, lambda);
                accdeg += 1;
                for (unsigned int k = 0; k <= accdeg; k++)
                    memcpy(acc[k], prodp[k], nb);
            }
            /* Degree deg, raised by D - deg; P[deg] is the value. */
            for (unsigned int k = 0; k <= accdeg; k++)
                memcpy(P[k], acc[k], nb);
            zk_hash_3_update(h, Pp, accdeg + 1u, cdeg - deg, tmp1, tmp2);
            voleith_secure_zero(P, sizeof(P));
            voleith_secure_zero(acc, sizeof(acc));
            voleith_secure_zero(prodp, sizeof(prodp));
            voleith_secure_zero(line, sizeof(line));
        } else {
            /* QC-MDPC syndrome entry. */
            const voleith_syndrome_entry_bit_t *sy = &A->sy[g - A->c4];
            /* No pool here: accum_range runs inside an item-partition worker
             * (serial path only, since qs_prove_impl handles syndrome entries
             * as a separate pooled phase), so the t-loop stays serial. */
            int r =
                A->syn_ref_mode
                    ? syndrome_accumulate_p_ref(h, sy, A->sbits, tags, bits,
                                                lambda, nb, cdeg, tmp1, tmp2)
                    : syndrome_accumulate_p(h, sy, A->sbits, tags, bits, lambda,
                                            nb, cdeg, tmp1, tmp2, NULL);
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

/*
 * Rough relative cost of item g, for balancing the contiguous partition only
 * (correctness is independent of the weights).  Light uniform items (bit-ness,
 * AND, assert) weigh 1; a high-degree entry scales with its wire count (a Keccak
 * round-match segment is the heavy one); a syndrome entry scales with p.
 */
static uint64_t
item_weight(const accum_ctx *A, size_t g)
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

/* Per-block accumulate job: block b folds its item range into hashers[b]. */
struct qs_block_shared {
    const accum_ctx *A;
    zk_hash_3_ctx *hashers;
    const size_t *offs;
    int err;
};

VOLEITH_SECRET_BODY static int
qs_block_job_body(size_t b, void *ud)
{
    struct qs_block_shared *sh = ud;

    if (accum_range(&sh->hashers[b], sh->A, sh->offs[b], sh->offs[b + 1]) != 0)
        sh->err = 1; /* benign race: every failing worker writes the same 1 */
    return 0;
}

/* The pool job: the body in a frame of its own, then the wipe of the stack
 * it used (core/stack_scrub.h). */
static int
qs_block_job(size_t b, void *ud)
{
    int rc;

    rc = qs_block_job_body(b, ud);
    voleith_stack_scrub();
    return rc;
}

static int
qs_prove_impl(const voleith_circuit_t *circuit, const uint8_t *witness,
              const uint8_t *instance, unsigned int lambda, const uint8_t *u,
              const uint8_t **V, const uint8_t *ubar, const uint8_t *vbar,
              const uint8_t *chall_2, uint8_t *d_out, uint8_t *const *a_out,
              struct ichor_pool *pool, size_t ell_pfx, int reject_invalid)
{
    /* v3 (FAEST CRT): ubar/vbar are the nmask CRT mask field elements from
     * VOLECommit; non-NULL selects the v3 path (bit-ness constraints + the
     * staircase sourced from the CRT masks instead of the VOLE correction
     * columns).  v2 passes NULL.
     *
     * a_out is the degree-generic opening vector: a_out[0..d] receive the
     * coefficients a_0..a_d (d+1 slots).  v2 (check degree d + 1): the proof
     * carries a_1..a_d and a_0 is rebuilt by the verifier.  v3 (check degree
     * d): the proof carries a_1..a_{d-1}; a_out[d] is the hash of the
     * constraint values, zero for a witness that satisfies the circuit, and
     * is never sent. */
    const int v3 = (ubar != NULL);

    if (!circuit || !witness || !instance || !u || !V || !chall_2 || !d_out ||
        !a_out)
        return -1;
    if (lambda != 128 && lambda != 192 && lambda != 256)
        return -1;

    unsigned int nb = lambda / 8;
    size_t n_wires = voleith_circuit_wire_count(circuit);
    size_t n_witness = voleith_circuit_witness_count(circuit);
    size_t n_and = voleith_circuit_and_gate_count(circuit);
    /* S8 (SEC-6): ell_pfx derived secret rows (= lambda on the v3 proof path,
     * 0 otherwise) are committed ahead of the circuit's witness as the free-XOR
     * label offset; the circuit's slots shift up by ell_pfx.  The caller sizes
     * u / V / d for ell_pfx + the circuit's committed rows. */
    size_t ell = ell_pfx + n_witness + n_and;
    size_t ell_bytes = (ell + 7) / 8;

    /* Constraint degree in force.  Sourced from the circuit (2 today: the
     * AND-gate/assert baseline) so the a_out[] opening, the staircase, and the
     * v2 correction region all scale with the degree when a higher-degree sink
     * is added (e.g. Keccak d=16); no behavior change while qs_degree is 2. */
    unsigned int d = voleith_circuit_qs_degree(circuit);
    if (d < 2u || d > VOLEITH_QS_D_MAX)
        return -1;
    for (unsigned int i = 0; i <= d; i++)
        if (!a_out[i])
            return -1;

    const voleith_wire_entry_t *wires = voleith_circuit_wires(circuit);
    const voleith_constraint_entry_t *constraints =
        voleith_circuit_constraints(circuit);
    size_t n_constraints = voleith_circuit_constraint_count(circuit);

    /* Declare all heap pointers before any goto to keep oom: cleanup safe */
    uint8_t *bits_heap = NULL;
    uint8_t *tags = NULL;
    uint8_t *V_T = NULL;
    voleith_wire_id *and_wires =
        NULL; /* n_and AND-gate output wire ids (item index) */
    voleith_wire_id *zero_wa =
        NULL; /* n_zero assert_zero constrained wire ids */

    /* Allocate per-wire bit values (stack for small circuits, heap otherwise) */
    size_t wire_bytes = (n_wires + 7) / 8;
    uint8_t bits_stack[VOLEITH_STACK_BUF_MAX];
    uint8_t *bits;
    if (wire_bytes > sizeof(bits_stack)) {
        bits_heap = calloc(wire_bytes, 1);
        if (!bits_heap)
            goto oom;
        bits = bits_heap;
    } else {
        memset(bits_stack, 0, wire_bytes);
        bits = bits_stack;
    }

    tags = calloc(n_wires * nb, 1); /* tag[w] = lambda_bytes each */
    if (!tags)
        goto oom;

    /* V_T column c = lambda-bit tag of committed bit c.  v2 receives V as
     * lambda VOLE rows and transposes (ell + d*lambda columns: the committed
     * bits and the d mask blocks).  v3 sources masks from ubar/vbar, so V
     * carries only the ell witness+and bit-columns already in the V_T-column
     * orientation (CRT-lifted tags); gather them instead of transposing. */
    size_t vt_cols = v3 ? ell : (ell + (size_t)d * lambda);
    if (v3) {
        V_T = calloc(vt_cols * nb, 1);
        if (!V_T)
            goto oom;
        for (size_t cc = 0; cc < vt_cols; cc++)
            memcpy(V_T + cc * nb, V[cc], nb);
    } else {
        V_T = transpose_matrix(V, lambda, nb, vt_cols);
        if (!V_T)
            goto oom;
    }

    /* Working buffers - fixed max size (lambda/8 ≤ 32 bytes for all parameter sets) */
    uint8_t tmp1[32] = {0};
    uint8_t tmp2[32] = {0};
    uint8_t tmp3[32] = {0};

    /* ------------------------------------------------------------------
     * Step 1: Evaluate the circuit to get bit[w] for all wires.
     * voleith_circuit_eval() handles all wire types and returns:
     *   1  - all constraints satisfied
     *   0  - some constraint violated (invalid witness)
     *   -1 - error (bad circuit / args)
     *
     * X-10 / P-14: reject != 1, matching the GF(2⁸) prover's
     * discipline.  Refusing to publish coefficients for an invalid
     * witness avoids leaking derived data and gives the caller a
     * fail-fast error instead of an unverifiable proof.
     * ------------------------------------------------------------------ */
    {
        size_t nbits = (n_wires + 7) / 8;
        int ev = voleith_circuit_eval(circuit, witness, instance, bits);

        /* The unchecked test seam (reject_invalid == 0, prover_internal.h)
         * goes on with a witness that violates a constraint, so that a test
         * can give the verifier a proof made from it; an error (< 0) still
         * fails. */
        if (ev < 0 || (reject_invalid && ev != 1))
            goto err;
        (void)nbits;
    }

    /* ------------------------------------------------------------------
     * Step 2: Compute tag[w] for each wire.
     *
     * VOLE slot assignment:
     *   Witness wire with witness index wi → VOLE slot wi
     *   AND gate with AND index ai → VOLE slot n_witness + ai
     *   All other wires: tag derived via linear homomorphism.
     *
     * Process in topological order (wires[0..n_wires-1]).
     * Track witness_index and and_index as we scan.
     * ------------------------------------------------------------------ */
    {
        size_t witness_idx = 0;
        size_t and_idx = 0;

        for (size_t w = 0; w < n_wires; w++) {
            uint8_t *tag_w = tags + w * nb;
            const voleith_wire_entry_t *e = &wires[w];

            switch (e->kind) {
            case VOLEITH_WIRE_KIND_WITNESS: {
                /* VOLE slot = ell_pfx + witness_idx (S8 prefix shift) */
                memcpy(tag_w, V_T + (ell_pfx + witness_idx) * nb, nb);
                witness_idx++;
                break;
            }
            case VOLEITH_WIRE_KIND_INSTANCE:
            case VOLEITH_WIRE_KIND_CONST:
                /* Public values: tag = 0 */
                memset(tag_w, 0, nb);
                break;

            case VOLEITH_WIRE_KIND_XOR: {
                /* tag[out] = tag[a] XOR tag[b] */
                const uint8_t *ta = tags + e->a * nb;
                const uint8_t *tb = tags + e->b * nb;
                for (unsigned int k = 0; k < nb; k++)
                    tag_w[k] = ta[k] ^ tb[k];
                break;
            }
            case VOLEITH_WIRE_KIND_AND: {
                /* tag[out] = VOLE slot ell_pfx + n_witness + and_idx (S8) */
                memcpy(tag_w, V_T + (ell_pfx + n_witness + and_idx) * nb, nb);
                and_idx++;
                break;
            }
            case VOLEITH_WIRE_KIND_NOT: {
                /* NOT a = a XOR 1; tag is same as a (XOR with const_1 is free) */
                const uint8_t *ta = tags + e->a * nb;
                memcpy(tag_w, ta, nb);
                break;
            }
            }
        }
    }

    /* ------------------------------------------------------------------
     * Step 3: Compute d[w] = bit[w] XOR bit(u, slot[w])
     * Only for wires with VOLE slots (witness wires and AND gate outputs).
     * ------------------------------------------------------------------ */
    memset(d_out, 0, ell_bytes);
    {
        size_t witness_idx = 0;
        size_t and_idx = 0;

        for (size_t w = 0; w < n_wires; w++) {
            const voleith_wire_entry_t *e = &wires[w];
            size_t slot;
            int is_slotted = 0;

            if (e->kind == VOLEITH_WIRE_KIND_WITNESS) {
                slot = ell_pfx + witness_idx++;
                is_slotted = 1;
            } else if (e->kind == VOLEITH_WIRE_KIND_AND) {
                slot = ell_pfx + n_witness + and_idx++;
                is_slotted = 1;
            }

            if (is_slotted) {
                unsigned int bit_w = get_bit(bits, w);
                unsigned int bit_u = get_bit(u, slot);
                unsigned int diff_bit = bit_w ^ bit_u;
                d_out[slot / 8] |= (uint8_t)(diff_bit << (slot % 8));
            }
        }
    }

    /* ------------------------------------------------------------------
     * Step 4: Accumulate the constraints into zk_hash_3 (accum_range; the
     * coefficients of each constraint kind are in the file header).
     * ------------------------------------------------------------------ */
    /*
     * Precompute the item-index arrays so the accumulate is addressable by a
     * contiguous item range (threaded below): AND items are the AND-gate output
     * wires in wire order; assert_zero items are the VOLEITH_CONSTRAINT_ZERO constrained
     * wires in constraint order - the exact serial order the verifier mirrors.
     */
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

    zk_hash_3_ctx hasher;
    zk_hash_3_init(&hasher, chall_2, lambda, d);

    accum_ctx A;
    A.wires = wires;
    A.tags = tags;
    A.bits = bits;
    A.V_T = V_T;
    A.lambda = lambda;
    A.nb = nb;
    A.d = d;
    A.cdeg = v3 ? d : d + 1u;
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
     * Accumulate the item stream [bit-ness | AND | assert | high-degree |
     * syndrome].  With a pool of W > 1 workers, split it into W contiguous
     * weighted blocks, accumulate each into its own hasher concurrently, then
     * fold them back in stream order (zk_hash_3_fold) for a result byte-
     * identical to the serial Horner.  W <= 1 (no pool / single worker) runs
     * the serial accumulate directly.
     */
    {
        unsigned int W = (pool && A.c5 > 1u) ? ichor_pool_size(pool) : 1u;

        if (W <= 1u) {
            if (accum_range(&hasher, &A, 0, A.c5) != 0)
                goto oom;
        } else {
            zk_hash_3_ctx *hashers = calloc(W, sizeof(*hashers));
            size_t *offs = calloc((size_t)W + 1u, sizeof(*offs));
            struct qs_block_shared sh;
            uint64_t total = 0, cw = 0;
            unsigned int bb = 1;

            if (!hashers || !offs) {
                free(hashers);
                free(offs);
                goto oom;
            }

            /*
             * Partition the light groups [0, c4) = [bit-ness|AND|assert|high-
             * degree] across the blocks; the syndrome group [c4, c5) is handled
             * as a separate pooled phase below (each syndrome item is one huge
             * indivisible update whose t-index loop threads internally, so it
             * must not share the item-partition's workers - that would nest
             * ichor_pool_parallel_for).  Weighted contiguous partition.
             */
            offs[0] = 0;
            offs[W] = A.c4;
            for (size_t g = 0; g < A.c4; g++)
                total += item_weight(&A, g);
            for (size_t g = 0; g < A.c4 && bb < W; g++) {
                cw += item_weight(&A, g);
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
                zk_hash_3_init(&hashers[b], chall_2, lambda, d);

            sh.A = &A;
            sh.hashers = hashers;
            sh.offs = offs;
            sh.err = 0;

            if (ichor_pool_parallel_for(pool, W, qs_block_job, &sh) != 0 ||
                sh.err != 0) {
                voleith_secure_zero(hashers, (size_t)W * sizeof(*hashers));
                free(hashers);
                free(offs);
                goto oom;
            }

            /* Fold blocks in stream order into the (zeroed) master hasher. */
            for (unsigned int b = 0; b < W; b++)
                zk_hash_3_fold(&hasher, &hashers[b]);

            voleith_secure_zero(hashers, (size_t)W * sizeof(*hashers));
            free(hashers);
            free(offs);

            /* Syndrome phase: each entry updates the master hasher in stream
             * order (after the high-degree group), its t-index loop threaded
             * across the pool.  Top-level, so no nested parallel_for. */
            for (size_t e = A.c4; e < A.c5; e++) {
                const voleith_syndrome_entry_bit_t *sy = &A.sy[e - A.c4];
                int r = A.syn_ref_mode
                            ? syndrome_accumulate_p_ref(&hasher, sy, A.sbits,
                                                        A.tags, A.bits, lambda,
                                                        nb, A.cdeg, tmp1, tmp2)
                            : syndrome_accumulate_p(&hasher, sy, A.sbits,
                                                    A.tags, A.bits, lambda, nb,
                                                    A.cdeg, tmp1, tmp2, pool);
                if (r != 0)
                    goto oom;
            }
        }
    }

    /* ------------------------------------------------------------------
     * Step 6: Compute the x1 corrections from the D-1 mask pairs, D the
     * check degree (v2: the VOLE mask blocks beyond ell, d blocks of lambda
     * columns each, cols ell..ell+d*lambda; v3: the first d-1 CRT masks).
     *
     * Staircase (FAEST v2.0 Fig. 6.23, v3.0 Fig. 7.19 lines 15-18):
     * x1_i = v*_i + u*_{i-1}, with
     *   v*_j = sum_poly(V cols of block j),  u*_j = sum_poly_bits(u of block j),
     *   v*_{D-1} = 0, u*_{-1} = 0.  v2 at d=2: x1_0 = v*_0,
     *   x1_1 = u*_0 + v*_1, x1_2 = u*_1.  On v3 x1_d = 0: a_d is not masked
     *   and not sent.
     * ------------------------------------------------------------------ */
    uint8_t x1[VOLEITH_QS_COEFFS_MAX][32];
    {
        unsigned int npairs = A.cdeg - 1u;
        for (unsigned int i = 0; i <= d; i++)
            memset(x1[i], 0, nb);
        for (unsigned int j = 0; j < npairs; j++) {
            if (v3) {
                /* v3: v*_j = vbar[j], u*_j = ubar[j] (first d-1 of nmask). */
                for (unsigned int k = 0; k < nb; k++) {
                    x1[j][k] ^= vbar[(size_t)j * nb + k];
                    x1[j + 1][k] ^= ubar[(size_t)j * nb + k];
                }
                continue;
            }
            size_t off = ell + (size_t)j * lambda;

            /* v*_j -> x1[j] */
            sum_poly_cols(tmp3, tmp1, V_T, lambda, nb, off, lambda);
            for (unsigned int k = 0; k < nb; k++)
                x1[j][k] ^= tmp3[k];

            /* u*_j -> x1[j+1] */
            sum_poly_bits_at(tmp3, tmp1, u, off, lambda);
            for (unsigned int k = 0; k < nb; k++)
                x1[j + 1][k] ^= tmp3[k];
        }
    }

    /* ------------------------------------------------------------------
     * Step 7: Finalize the zk_hash to get a0_tilde..ad_tilde (d+1 outputs).
     * ------------------------------------------------------------------ */
    {
        const uint8_t *x1p[VOLEITH_QS_COEFFS_MAX];

        for (unsigned int i = 0; i <= d; i++)
            x1p[i] = x1[i];
        zk_hash_3_finalize(a_out, &hasher, x1p, chall_2, tmp1, tmp2);
    }

    {
        /*
         * P-2: heap buffers that carried witness-derived material -
         * `bits_heap` (every wire value), `tags` (per-wire VOLE
         * tags), `V_T` (transposed VOLE mask matrix) - are zeroed
         * before free on every exit path.  An attacker recovering
         * any of them learns the witness directly or the tags
         * needed to forge.  `bits_heap` may be NULL when the
         * circuit fit in the stack buffer; NULL-guarded.
         *
         * P-3, P-4: zero function-scoped stack buffers that hold
         * secret-derived material.  bits_stack mirrors bits_heap
         * (used when wire_bytes fits the inline buffer); tmp1/2/3
         * carry intermediate field multiplications; x1_0/1/2 are
         * VOLE corrections folded into the final ZK hash; hasher
         * carries Horner accumulators over witness-derived tags.
         */
        if (V_T)
            voleith_secure_zero(V_T, vt_cols * nb);
        if (tags)
            voleith_secure_zero(tags, n_wires * nb);
        if (bits_heap)
            voleith_secure_zero(bits_heap, wire_bytes);
        voleith_secure_zero(bits_stack, sizeof(bits_stack));
        voleith_secure_zero(tmp1, sizeof(tmp1));
        voleith_secure_zero(tmp2, sizeof(tmp2));
        voleith_secure_zero(tmp3, sizeof(tmp3));
        voleith_secure_zero(x1, sizeof(x1));
        voleith_secure_zero(&hasher, sizeof(hasher));
        free(V_T);
        free(bits_heap);
        free(tags);
        free(and_wires);
        free(zero_wa);
    }
    return 0;

oom:
err:
    /* Same cleanup as the success path.  At each goto site, at
     * least one of V_T/tags/bits_heap has been written to (the OOM
     * from transpose_matrix happens after `tags` is populated; the
     * err: from voleith_circuit_eval has `tags` and `bits_heap` or
     * `bits_stack` populated).  We unconditionally zero every
     * function-scoped buffer that could carry secret material -
     * some are guaranteed-uninitialized on early gotos (tmp1/2/3,
     * x1_*, hasher all live below where the OOM sites fire), but
     * zeroing them is harmless (writes only) and avoids drift if
     * the goto sites later move past their declarations. */
    if (V_T)
        voleith_secure_zero(V_T, vt_cols * nb);
    if (tags)
        voleith_secure_zero(tags, n_wires * nb);
    if (bits_heap)
        voleith_secure_zero(bits_heap, wire_bytes);
    voleith_secure_zero(bits_stack, sizeof(bits_stack));
    voleith_secure_zero(tmp1, sizeof(tmp1));
    voleith_secure_zero(tmp2, sizeof(tmp2));
    voleith_secure_zero(tmp3, sizeof(tmp3));
    voleith_secure_zero(x1, sizeof(x1));
    voleith_secure_zero(&hasher, sizeof(hasher));
    free(V_T);
    free(bits_heap);
    free(tags);
    free(and_wires);
    free(zero_wa);
    return -1;
}

int
voleith_qs_prove(const voleith_circuit_t *circuit, const uint8_t *witness,
                 const uint8_t *instance, unsigned int lambda, const uint8_t *u,
                 const uint8_t **V, const uint8_t *chall_2, uint8_t *d_out,
                 uint8_t *a0_tilde, uint8_t *a1_tilde, uint8_t *a2_tilde)
{
    /* Degree-2 entry (v2 check degree 3): a_out[0..2], of which a_1 and a_2
     * are sent and a_0 is rebuilt by the verifier.  A circuit of another
     * degree needs the degree-generic entry. */
    uint8_t *a_out[3] = {a0_tilde, a1_tilde, a2_tilde};
    if (!circuit || voleith_circuit_qs_degree(circuit) != 2u)
        return -1;
    return qs_prove_impl(circuit, witness, instance, lambda, u, V, NULL, NULL,
                         chall_2, d_out, a_out, NULL, 0, 1);
}

int
voleith_qs_prove_ex(const voleith_circuit_t *circuit, const uint8_t *witness,
                    const uint8_t *instance, unsigned int lambda,
                    const uint8_t *u, const uint8_t **V, const uint8_t *chall_2,
                    uint8_t *d_out, uint8_t *a0_tilde, uint8_t *a1_tilde,
                    uint8_t *a2_tilde, struct ichor_pool *pool)
{
    uint8_t *a_out[3] = {a0_tilde, a1_tilde, a2_tilde};
    if (!circuit || voleith_circuit_qs_degree(circuit) != 2u)
        return -1;
    return qs_prove_impl(circuit, witness, instance, lambda, u, V, NULL, NULL,
                         chall_2, d_out, a_out, pool, 0, 1);
}

/*
 * FAEST v3 (CRT) QuickSilver prove (base GF(2)).  As voleith_qs_prove, but the
 * response masks come from the CRT mask field elements ubar/vbar (the nmask
 * masks from VOLECommit; the first d-1 are the response masks, the
 * last 4 are the consistency-check masks) rather than the VOLE correction
 * columns, and the ell committed-bit bit-ness constraints are prepended (spec
 * Figs 7.18/7.19).  V carries only the ell witness+and bit-columns (CRT-lifted
 * tags).  ubar/vbar are nmask*(lambda/8) bytes.  a_out is the degree-generic
 * opening vector (a_out[0..d]); a_out[d] is the hash of the constraint values
 * (zero for a satisfying witness) and is not sent.  Every constraint is raised
 * to degree d.
 */
int
voleith_qs_prove_crt(const voleith_circuit_t *circuit, const uint8_t *witness,
                     const uint8_t *instance, unsigned int lambda,
                     const uint8_t *u, const uint8_t **V, const uint8_t *ubar,
                     const uint8_t *vbar, const uint8_t *chall_2,
                     uint8_t *d_out, uint8_t *const *a_out)
{
    if (!ubar || !vbar)
        return -1;
    return qs_prove_impl(circuit, witness, instance, lambda, u, V, ubar, vbar,
                         chall_2, d_out, a_out, NULL, 0, 1);
}

int
voleith_qs_prove_crt_unchecked(const voleith_circuit_t *circuit,
                               const uint8_t *witness, const uint8_t *instance,
                               unsigned int lambda, const uint8_t *u,
                               const uint8_t **V, const uint8_t *ubar,
                               const uint8_t *vbar, const uint8_t *chall_2,
                               uint8_t *d_out, uint8_t *const *a_out)
{
    if (!ubar || !vbar)
        return -1;
    return qs_prove_impl(circuit, witness, instance, lambda, u, V, ubar, vbar,
                         chall_2, d_out, a_out, NULL, 0, 0);
}

int
voleith_qs_prove_crt_ex(const voleith_circuit_t *circuit,
                        const uint8_t *witness, const uint8_t *instance,
                        unsigned int lambda, const uint8_t *u,
                        const uint8_t **V, const uint8_t *ubar,
                        const uint8_t *vbar, const uint8_t *chall_2,
                        uint8_t *d_out, uint8_t *const *a_out,
                        struct ichor_pool *pool, size_t ell_pfx)
{
    if (!ubar || !vbar)
        return -1;
    return qs_prove_impl(circuit, witness, instance, lambda, u, V, ubar, vbar,
                         chall_2, d_out, a_out, pool, ell_pfx, 1);
}

int
voleith_qs_compute_d(const voleith_circuit_t *circuit, const uint8_t *witness,
                     const uint8_t *instance, const uint8_t *u, uint8_t *d_out,
                     size_t ell_pfx, const uint8_t *prefix)
{
    if (!circuit || !witness || !instance || !u || !d_out)
        return -1;
    /* S8 (SEC-6): v3 prepends ell_pfx (= lambda) derived secret bits as the
     * first committed rows; the circuit's slots shift up by ell_pfx.  v2 passes
     * ell_pfx = 0 and is unchanged. */
    if (ell_pfx > 0 && !prefix)
        return -1;

    size_t n_wires = voleith_circuit_wire_count(circuit);
    size_t n_witness = voleith_circuit_witness_count(circuit);
    size_t n_and = voleith_circuit_and_gate_count(circuit);
    size_t ell = ell_pfx + n_witness + n_and;
    size_t ell_bytes = (ell + 7) / 8;

    const voleith_wire_entry_t *wires = voleith_circuit_wires(circuit);

    size_t wire_bytes = (n_wires + 7) / 8;
    uint8_t bits_stack[VOLEITH_STACK_BUF_MAX];
    uint8_t *bits_heap = NULL;
    uint8_t *bits;
    if (wire_bytes > sizeof(bits_stack)) {
        bits_heap = calloc(wire_bytes, 1);
        if (!bits_heap)
            return -1;
        bits = bits_heap;
    } else {
        memset(bits_stack, 0, wire_bytes);
        bits = bits_stack;
    }

    /* X-10 / P-14: reject != 1, treating a constraint violation
     * (return value 0) the same as an error.  Matches the GF(2⁸)
     * variant and the qs_prove discipline. */
    if (voleith_circuit_eval(circuit, witness, instance, bits) != 1) {
        /* P-2: bits_heap may already hold partial wire values from
         * voleith_circuit_eval before it returned an error. */
        if (bits_heap)
            voleith_secure_zero(bits_heap, wire_bytes);
        voleith_secure_zero(bits_stack, sizeof(bits_stack));
        free(bits_heap);
        return -1;
    }

    memset(d_out, 0, ell_bytes);
    /* Prefix rows [0, ell_pfx): d[p] = prefix[p] XOR u[p] (v3 only). */
    for (size_t p = 0; p < ell_pfx; p++) {
        unsigned int bit_w = (prefix[p / 8] >> (p % 8)) & 1u;
        unsigned int bit_u = (u[p / 8] >> (p % 8)) & 1u;
        d_out[p / 8] |= (uint8_t)((bit_w ^ bit_u) << (p % 8));
    }
    {
        size_t witness_idx = 0;
        size_t and_idx = 0;

        for (size_t w = 0; w < n_wires; w++) {
            const voleith_wire_entry_t *e = &wires[w];
            size_t slot = 0;
            int is_slotted = 0;

            if (e->kind == VOLEITH_WIRE_KIND_WITNESS) {
                slot = ell_pfx + witness_idx++;
                is_slotted = 1;
            } else if (e->kind == VOLEITH_WIRE_KIND_AND) {
                slot = ell_pfx + n_witness + and_idx++;
                is_slotted = 1;
            }

            if (is_slotted) {
                unsigned int bit_w = (bits[w / 8] >> (w % 8)) & 1u;
                unsigned int bit_u = (u[slot / 8] >> (slot % 8)) & 1u;
                d_out[slot / 8] |= (uint8_t)((bit_w ^ bit_u) << (slot % 8));
            }
        }
    }

    /* P-2: bits holds every wire value (a direct function of the
     * witness), on the heap or, for a small circuit, on the stack.  Zero
     * both before returning. */
    if (bits_heap)
        voleith_secure_zero(bits_heap, wire_bytes);
    voleith_secure_zero(bits_stack, sizeof(bits_stack));
    free(bits_heap);
    return 0;
}

#ifdef VOLEITH_PROVER_PROBE
/*
 * Harness-only entry points to the static loops above: defined in the
 * tools/dudect core build only (see prover_ct_probe.h).
 */
#include "prover_ct_probe.h"

uint8_t *
voleith_probe_transpose_bit(const uint8_t **V, unsigned int lambda,
                            unsigned int nb, size_t n_cols)
{
    return transpose_matrix(V, lambda, nb, n_cols);
}

void
voleith_probe_sum_poly_cols_bit(uint8_t *out, uint8_t *tmp, const uint8_t *V_T,
                                unsigned int lambda, unsigned int nb,
                                size_t start_col, unsigned int count)
{
    sum_poly_cols(out, tmp, V_T, lambda, nb, start_col, count);
}

void
voleith_probe_syn_setup_facbuf_bit(uint8_t *facbuf, const voleith_wire_id *idx,
                                   uint32_t k, unsigned int w,
                                   const uint8_t *tags, const uint8_t *bits,
                                   const uint8_t *one, unsigned int nb)
{
    syn_setup_facbuf_p(facbuf, idx, k, w, tags, bits, one, nb);
}
#endif /* VOLEITH_PROVER_PROBE */
