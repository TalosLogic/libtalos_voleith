/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * keccak_roundmatch.c - degree-16 Keccak round-match symbolic engine.
 * See keccak_roundmatch.h for the construction.
 *
 * The meet-in-the-middle relation for segment g (forward rounds 6g..6g+5):
 *   Round^4(st_g) == Round^{-2}(st_{g+1})      [both equal st at round 6g+4]
 * Forward Round^4 (from st_g, rounds 6g..6g+3) has degree 2^4 = 16; backward
 * Round^{-2} (undo rounds 6g+5, 6g+4) has degree 3^2 = 9 (chi^{-1} is degree 3).
 * The backward polynomial is lifted by X^(16-9) so its clear value aligns to the
 * degree-16 coefficient; the segment constraint is forward ^ lifted-backward,
 * whose top (degree-16) coefficient is the clear meet-point mismatch (0 when the
 * committed states are a valid Keccak execution).  The prover accumulates the
 * 17 coefficients per output bit; the verifier evaluates the same expression on
 * q-values (one field element per output bit).
 */

#include "keccak_roundmatch.h"
#include "qs_highdeg.h"

#include <stdlib.h>
#include <string.h>

typedef uint8_t rm_poly[KECCAK_RM_COEFFS][KECCAK_RM_ROW];

#define KBIT voleith_keccak_bit
#define NP KECCAK_STATE_BITS /* 1600 */
#define NPAR (5u * 64u)      /* 320 column-parity bits */

/* ================================================================
 * theta^{-1} parity-recovery matrix (built once).
 *
 * theta changes the column parities by P'[x] = P[x] ^ P[x-1] ^ rot(P[x+1],1).
 * Recovering P from P' is a fixed GF(2) linear map on the 320 parity bits;
 * compute its inverse once by Gaussian elimination (exact, no hand-derived
 * closed form).  theta_minv[o] is the set of P' bits that XOR to P bit o.
 * ================================================================ */
static uint64_t theta_minv[NPAR][5];
static int theta_minv_ready = 0;

static inline void
par_setbit(uint64_t row[5], unsigned int bit)
{
    row[bit >> 6] |= (uint64_t)1u << (bit & 63u);
}

static inline unsigned int
par_getbit(const uint64_t row[5], unsigned int bit)
{
    return (unsigned int)((row[bit >> 6] >> (bit & 63u)) & 1u);
}

/* Parity bit index for column x, z-slice z. */
static inline unsigned int
par_idx(unsigned int x, unsigned int z)
{
    return x * 64u + z;
}

static void
build_theta_minv(void)
{
    static uint64_t m[NPAR][5];

    memset(m, 0, sizeof(m));
    memset(theta_minv, 0, sizeof(theta_minv));
    for (unsigned int i = 0; i < NPAR; i++)
        par_setbit(theta_minv[i], i); /* augment with the identity */

    /* M: P'[x][z] = P[x][z] ^ P[x-1][z] ^ P[x+1][z-1]. */
    for (unsigned int x = 0; x < 5; x++)
        for (unsigned int z = 0; z < 64; z++) {
            unsigned int o = par_idx(x, z);
            par_setbit(m[o], par_idx(x, z));
            par_setbit(m[o], par_idx((x + 4u) % 5u, z));
            par_setbit(m[o], par_idx((x + 1u) % 5u, (z + 63u) % 64u));
        }

    /* Gauss-Jordan: reduce m to the identity, carrying the ops into theta_minv. */
    for (unsigned int col = 0; col < NPAR; col++) {
        unsigned int piv = col;
        while (piv < NPAR && !par_getbit(m[piv], col))
            piv++;
        if (piv != col) {
            for (unsigned int k = 0; k < 5; k++) {
                uint64_t t = m[col][k];
                m[col][k] = m[piv][k];
                m[piv][k] = t;
                t = theta_minv[col][k];
                theta_minv[col][k] = theta_minv[piv][k];
                theta_minv[piv][k] = t;
            }
        }
        for (unsigned int r = 0; r < NPAR; r++) {
            if (r == col || !par_getbit(m[r], col))
                continue;
            for (unsigned int k = 0; k < 5; k++) {
                m[r][k] ^= m[col][k];
                theta_minv[r][k] ^= theta_minv[col][k];
            }
        }
    }
    theta_minv_ready = 1;
}

/*
 * Build the theta^{-1} table up front on the serial thread.  Pooled provers and
 * verifiers call this before dispatching workers so the lazy build inside the
 * segment helpers never runs concurrently (see keccak_roundmatch.h).  Safe to
 * call repeatedly; a no-op once the table is ready.  Not itself thread-safe, so
 * it must be called from a single thread.
 */
void
voleith_keccak_rm_init(void)
{
    if (!theta_minv_ready)
        build_theta_minv();
}

/* ================================================================
 * Polynomial cell helpers (one rm_poly per state bit)
 * ================================================================ */

static void
padd(rm_poly dst, const rm_poly src, unsigned int ncoeff, unsigned int nb)
{
    for (unsigned int k = 0; k < ncoeff; k++)
        for (unsigned int b = 0; b < nb; b++)
            dst[k][b] ^= src[k][b];
}

static void
pcopy(rm_poly dst, const rm_poly src, unsigned int ncoeff, unsigned int nb)
{
    for (unsigned int k = 0; k < ncoeff; k++)
        memcpy(dst[k], src[k], nb);
}

static void
pzero(rm_poly dst, unsigned int ncoeff, unsigned int nb)
{
    for (unsigned int k = 0; k < ncoeff; k++)
        memset(dst[k], 0, nb);
}

/* theta over polynomials (degree-preserving). */
static void
theta_poly(rm_poly *in, rm_poly *out, rm_poly *c, unsigned int ncoeff,
           unsigned int nb)
{
    for (unsigned int x = 0; x < 5; x++)
        for (unsigned int z = 0; z < 64; z++) {
            rm_poly *cc = &c[x * 64u + z];
            pcopy(*cc, in[KBIT(x, 0, z)], ncoeff, nb);
            for (unsigned int y = 1; y < 5; y++)
                padd(*cc, in[KBIT(x, y, z)], ncoeff, nb);
        }
    for (unsigned int x = 0; x < 5; x++)
        for (unsigned int y = 0; y < 5; y++)
            for (unsigned int z = 0; z < 64; z++) {
                unsigned int i = KBIT(x, y, z);
                pcopy(out[i], in[i], ncoeff, nb);
                padd(out[i], c[((x + 4u) % 5u) * 64u + z], ncoeff, nb);
                padd(out[i], c[((x + 1u) % 5u) * 64u + ((z + 63u) % 64u)],
                     ncoeff, nb);
            }
}

/* theta^{-1} over polynomials: parity recovery (via theta_minv) then undo. */
static void
theta_inv_poly(rm_poly *in, rm_poly *out, rm_poly *pp, rm_poly *p,
               unsigned int ncoeff, unsigned int nb)
{
    /* pp[x][z] = column parities of `in` (= A'). */
    for (unsigned int x = 0; x < 5; x++)
        for (unsigned int z = 0; z < 64; z++) {
            rm_poly *q = &pp[par_idx(x, z)];
            pcopy(*q, in[KBIT(x, 0, z)], ncoeff, nb);
            for (unsigned int y = 1; y < 5; y++)
                padd(*q, in[KBIT(x, y, z)], ncoeff, nb);
        }
    /* p[o] = XOR of pp over theta_minv[o] (= original parities P). */
    for (unsigned int o = 0; o < NPAR; o++) {
        pzero(p[o], ncoeff, nb);
        for (unsigned int j = 0; j < NPAR; j++)
            if (par_getbit(theta_minv[o], j))
                padd(p[o], pp[j], ncoeff, nb);
    }
    /* D[x][z] = P[x-1][z] ^ P[x+1][z-1]; A[x][y][z] = A'[x][y][z] ^ D. */
    for (unsigned int x = 0; x < 5; x++)
        for (unsigned int y = 0; y < 5; y++)
            for (unsigned int z = 0; z < 64; z++) {
                unsigned int i = KBIT(x, y, z);
                pcopy(out[i], in[i], ncoeff, nb);
                padd(out[i], p[par_idx((x + 4u) % 5u, z)], ncoeff, nb);
                padd(out[i], p[par_idx((x + 1u) % 5u, (z + 63u) % 64u)], ncoeff,
                     nb);
            }
}

/* rho+pi over polynomials (forward permute). */
static void
rho_pi_poly(rm_poly *in, rm_poly *out, unsigned int ncoeff, unsigned int nb)
{
    for (unsigned int y = 0; y < 5; y++)
        for (unsigned int x = 0; x < 5; x++) {
            unsigned int l = x + 5u * y;
            unsigned int lp = y + 5u * ((2u * x + 3u * y) % 5u);
            unsigned int r = voleith_keccak_rho[l];
            for (unsigned int z = 0; z < 64; z++)
                pcopy(out[64u * lp + z], in[64u * l + ((z + 64u - r) % 64u)],
                      ncoeff, nb);
        }
}

/* Inverse of rho+pi over polynomials. */
static void
rho_pi_inv_poly(rm_poly *in, rm_poly *out, unsigned int ncoeff, unsigned int nb)
{
    for (unsigned int y = 0; y < 5; y++)
        for (unsigned int x = 0; x < 5; x++) {
            unsigned int l = x + 5u * y;
            unsigned int lp = y + 5u * ((2u * x + 3u * y) % 5u);
            unsigned int r = voleith_keccak_rho[l];
            for (unsigned int z = 0; z < 64; z++)
                pcopy(out[64u * l + z], in[64u * lp + ((z + r) % 64u)], ncoeff,
                      nb);
        }
}

/* Lift poly `a` (degree da) by X^s into `dst` (degree da+s): clear value moves
 * up s coefficients. */
static void
plift(rm_poly dst, const rm_poly a, unsigned int da, unsigned int s,
      unsigned int nb)
{
    pzero(dst, da + s + 1u, nb);
    for (unsigned int k = 0; k <= da; k++)
        memcpy(dst[k + s], a[k], nb);
}

/* chi over polynomials: delta -> 2*delta.  a'_i = a_i*X^d ^ (a_{i+1}^1*X^d)*a_{i+2}. */
static void
chi_poly(rm_poly *in, rm_poly *out, unsigned int delta, unsigned int lambda,
         unsigned int nb)
{
    rm_poly tmp_not, term1, term2;

    for (unsigned int y = 0; y < 5; y++)
        for (unsigned int z = 0; z < 64; z++)
            for (unsigned int x = 0; x < 5; x++) {
                unsigned int i0 = KBIT(x, y, z);
                unsigned int i1 = KBIT((x + 1u) % 5u, y, z);
                unsigned int i2 = KBIT((x + 2u) % 5u, y, z);

                pcopy(tmp_not, in[i1], delta + 1u, nb);
                tmp_not[delta][0] ^= 1u;
                voleith_qs_poly_mul(term2, tmp_not, delta, in[i2], delta,
                                    lambda);
                plift(term1, in[i0], delta, delta, nb);
                for (unsigned int k = 0; k <= 2u * delta; k++)
                    for (unsigned int b = 0; b < nb; b++)
                        out[i0][k][b] = term1[k][b] ^ term2[k][b];
            }
}

/* chi^{-1} over polynomials: delta -> 3*delta.
 *   a_i = b_i ^ (b_{i+1}^1)(b_{i+2} ^ (b_{i+3}^1)b_{i+4}). */
static void
chi_inv_poly(rm_poly *in, rm_poly *out, unsigned int delta, unsigned int lambda,
             unsigned int nb)
{
    rm_poly f3, inner, mid, f1, outer, lift;

    for (unsigned int y = 0; y < 5; y++)
        for (unsigned int z = 0; z < 64; z++)
            for (unsigned int x = 0; x < 5; x++) {
                unsigned int i0 = KBIT(x, y, z);
                unsigned int i1 = KBIT((x + 1u) % 5u, y, z);
                unsigned int i2 = KBIT((x + 2u) % 5u, y, z);
                unsigned int i3 = KBIT((x + 3u) % 5u, y, z);
                unsigned int i4 = KBIT((x + 4u) % 5u, y, z);

                /* inner = (b_{i+3} ^ 1) * b_{i+4}  (degree 2*delta) */
                pcopy(f3, in[i3], delta + 1u, nb);
                f3[delta][0] ^= 1u;
                voleith_qs_poly_mul(inner, f3, delta, in[i4], delta, lambda);
                /* mid = b_{i+2}*X^delta ^ inner  (degree 2*delta) */
                plift(mid, in[i2], delta, delta, nb);
                padd(mid, inner, 2u * delta + 1u, nb);
                /* outer = (b_{i+1} ^ 1) * mid  (degree 3*delta) */
                pcopy(f1, in[i1], delta + 1u, nb);
                f1[delta][0] ^= 1u;
                voleith_qs_poly_mul(outer, f1, delta, mid, 2u * delta, lambda);
                /* a_i = b_i*X^(2*delta) ^ outer  (degree 3*delta) */
                plift(lift, in[i0], delta, 2u * delta, nb);
                pcopy(out[i0], lift, 3u * delta + 1u, nb);
                padd(out[i0], outer, 3u * delta + 1u, nb);
            }
}

/* iota over polynomials at degree `deg` (top coefficient). */
static void
iota_poly(rm_poly *state, unsigned int round, unsigned int deg)
{
    for (unsigned int z = 0; z < 64; z++)
        state[KBIT(0, 0, z)][deg][0] ^=
            (uint8_t)((voleith_keccak_rc[round] >> z) & 1u);
}

/* ================================================================
 * Forward Round^4 and backward Round^{-2} over polynomials
 * ================================================================ */

static int
forward_poly(uint8_t in_lines[NP][KECCAK_RM_COEFFS][KECCAK_RM_ROW],
             uint8_t out[NP][KECCAK_RM_COEFFS][KECCAK_RM_ROW],
             unsigned int base_round, unsigned int lambda)
{
    unsigned int nb = lambda / 8u;
    rm_poly *a = malloc((size_t)NP * sizeof(rm_poly));
    rm_poly *b = malloc((size_t)NP * sizeof(rm_poly));
    rm_poly *c = malloc((size_t)NPAR * sizeof(rm_poly));
    rm_poly *pin, *pout;
    unsigned int delta = 1u;

    if (!a || !b || !c) {
        free(a);
        free(b);
        free(c);
        return -1;
    }
    for (unsigned int p = 0; p < NP; p++) {
        pzero(a[p], KECCAK_RM_COEFFS, nb);
        memcpy(a[p][0], in_lines[p][0], nb);
        memcpy(a[p][1], in_lines[p][1], nb);
    }
    pin = a;
    pout = b;
    for (unsigned int r = 0; r < KECCAK_D16_FWD; r++) {
        unsigned int ncoeff = delta + 1u;
        theta_poly(pin, pout, c, ncoeff, nb);
        rho_pi_poly(pout, pin, ncoeff, nb);
        chi_poly(pin, pout, delta, lambda, nb);
        iota_poly(pout, base_round + r, 2u * delta);
        {
            rm_poly *t = pin;
            pin = pout;
            pout = t;
        }
        delta *= 2u;
    }
    for (unsigned int p = 0; p < NP; p++)
        pcopy(out[p], pin[p], KECCAK_RM_COEFFS, nb);
    free(a);
    free(b);
    free(c);
    return 0;
}

/* Backward Round^{-2}: undo round `hi` then round `lo`.  Degree 1 -> 3 -> 9. */
static int
backward_poly(uint8_t in_lines[NP][KECCAK_RM_COEFFS][KECCAK_RM_ROW],
              uint8_t out[NP][KECCAK_RM_COEFFS][KECCAK_RM_ROW],
              unsigned int round_hi, unsigned int round_lo, unsigned int lambda)
{
    unsigned int nb = lambda / 8u;
    rm_poly *a = malloc((size_t)NP * sizeof(rm_poly));
    rm_poly *b = malloc((size_t)NP * sizeof(rm_poly));
    rm_poly *pp = malloc((size_t)NPAR * sizeof(rm_poly));
    rm_poly *pq = malloc((size_t)NPAR * sizeof(rm_poly));
    rm_poly *pin, *pout;
    unsigned int rounds[2];
    unsigned int delta = 1u;

    if (!a || !b || !pp || !pq) {
        free(a);
        free(b);
        free(pp);
        free(pq);
        return -1;
    }
    if (!theta_minv_ready)
        build_theta_minv();
    rounds[0] = round_hi;
    rounds[1] = round_lo;
    for (unsigned int p = 0; p < NP; p++) {
        pzero(a[p], KECCAK_RM_COEFFS, nb);
        memcpy(a[p][0], in_lines[p][0], nb);
        memcpy(a[p][1], in_lines[p][1], nb);
    }
    pin = a;
    pout = b;
    for (unsigned int r = 0; r < KECCAK_D16_BACK; r++) {
        unsigned int ncoeff = delta + 1u;
        iota_poly(pin, rounds[r], delta); /* undo iota (degree delta) */
        chi_inv_poly(pin, pout, delta, lambda, nb); /* delta -> 3*delta */
        delta *= 3u;
        ncoeff = delta + 1u;
        rho_pi_inv_poly(pout, pin, ncoeff, nb);
        theta_inv_poly(pin, pout, pp, pq, ncoeff, nb);
        {
            rm_poly *t = pin;
            pin = pout;
            pout = t;
        }
    }
    for (unsigned int p = 0; p < NP; p++)
        pcopy(out[p], pin[p], KECCAK_RM_COEFFS, nb);
    free(a);
    free(b);
    free(pp);
    free(pq);
    return 0;
}

int
voleith_keccak_rm_forward_poly(
    uint8_t in_lines[KECCAK_STATE_BITS][KECCAK_RM_COEFFS][KECCAK_RM_ROW],
    uint8_t out[KECCAK_STATE_BITS][KECCAK_RM_COEFFS][KECCAK_RM_ROW],
    unsigned int lambda)
{
    return forward_poly(in_lines, out, 0u, lambda);
}

int
voleith_keccak_rm_segment_poly(
    uint8_t a_lines[KECCAK_STATE_BITS][KECCAK_RM_COEFFS][KECCAK_RM_ROW],
    uint8_t b_lines[KECCAK_STATE_BITS][KECCAK_RM_COEFFS][KECCAK_RM_ROW],
    unsigned int base_round,
    uint8_t out[KECCAK_STATE_BITS][KECCAK_RM_COEFFS][KECCAK_RM_ROW],
    unsigned int lambda)
{
    unsigned int nb = lambda / 8u;
    unsigned int lift = KECCAK_D16_DEGREE - 9u; /* 16 - 9 = 7 */
    rm_poly *f = malloc((size_t)NP * sizeof(rm_poly));
    rm_poly *b = malloc((size_t)NP * sizeof(rm_poly));

    if (!f || !b) {
        free(f);
        free(b);
        return -1;
    }
    if (forward_poly(a_lines, f, base_round, lambda) != 0 ||
        backward_poly(b_lines, b, base_round + 5u, base_round + 4u, lambda) !=
            0) {
        free(f);
        free(b);
        return -1;
    }
    /* out = forward ^ (backward lifted by X^7).  forward is degree 16; backward
     * is degree 9, its clear value at X^9 moving to X^16 under the lift. */
    for (unsigned int p = 0; p < NP; p++) {
        pzero(out[p], KECCAK_RM_COEFFS, nb);
        for (unsigned int k = 0; k <= KECCAK_D16_DEGREE; k++)
            memcpy(out[p][k], f[p][k], nb);
        for (unsigned int k = 0; k <= 9u; k++)
            for (unsigned int bb = 0; bb < nb; bb++)
                out[p][k + lift][bb] ^= b[p][k][bb];
    }
    free(f);
    free(b);
    return 0;
}

/* ================================================================
 * Field-element engine (verifier): the same wiring on q-values, with Delta^d
 * for each X^d lift.  Each "cell" is one lambda/8-byte field element.
 * ================================================================ */

typedef uint8_t fld[KECCAK_RM_ROW];

static void
fadd(fld dst, const fld src, unsigned int nb)
{
    for (unsigned int b = 0; b < nb; b++)
        dst[b] ^= src[b];
}

/* dst = a * b  (field). */
static void
fmul(fld dst, const fld a, const fld b, unsigned int lambda)
{
    voleith_qs_gf_mul(dst, a, b, lambda);
}

static void
field_theta(fld *in, fld *out, fld *c, unsigned int nb)
{
    for (unsigned int x = 0; x < 5; x++)
        for (unsigned int z = 0; z < 64; z++) {
            fld *cc = &c[x * 64u + z];
            memcpy(*cc, in[KBIT(x, 0, z)], nb);
            for (unsigned int y = 1; y < 5; y++)
                fadd(*cc, in[KBIT(x, y, z)], nb);
        }
    for (unsigned int x = 0; x < 5; x++)
        for (unsigned int y = 0; y < 5; y++)
            for (unsigned int z = 0; z < 64; z++) {
                unsigned int i = KBIT(x, y, z);
                memcpy(out[i], in[i], nb);
                fadd(out[i], c[((x + 4u) % 5u) * 64u + z], nb);
                fadd(out[i], c[((x + 1u) % 5u) * 64u + ((z + 63u) % 64u)], nb);
            }
}

static void
field_theta_inv(fld *in, fld *out, fld *pp, fld *p, unsigned int nb)
{
    for (unsigned int x = 0; x < 5; x++)
        for (unsigned int z = 0; z < 64; z++) {
            fld *q = &pp[par_idx(x, z)];
            memcpy(*q, in[KBIT(x, 0, z)], nb);
            for (unsigned int y = 1; y < 5; y++)
                fadd(*q, in[KBIT(x, y, z)], nb);
        }
    for (unsigned int o = 0; o < NPAR; o++) {
        memset(p[o], 0, nb);
        for (unsigned int j = 0; j < NPAR; j++)
            if (par_getbit(theta_minv[o], j))
                fadd(p[o], pp[j], nb);
    }
    for (unsigned int x = 0; x < 5; x++)
        for (unsigned int y = 0; y < 5; y++)
            for (unsigned int z = 0; z < 64; z++) {
                unsigned int i = KBIT(x, y, z);
                memcpy(out[i], in[i], nb);
                fadd(out[i], p[par_idx((x + 4u) % 5u, z)], nb);
                fadd(out[i], p[par_idx((x + 1u) % 5u, (z + 63u) % 64u)], nb);
            }
}

static void
field_rho_pi(fld *in, fld *out, unsigned int nb)
{
    for (unsigned int y = 0; y < 5; y++)
        for (unsigned int x = 0; x < 5; x++) {
            unsigned int l = x + 5u * y, lp = y + 5u * ((2u * x + 3u * y) % 5u);
            unsigned int r = voleith_keccak_rho[l];
            for (unsigned int z = 0; z < 64; z++)
                memcpy(out[64u * lp + z], in[64u * l + ((z + 64u - r) % 64u)],
                       nb);
        }
}

static void
field_rho_pi_inv(fld *in, fld *out, unsigned int nb)
{
    for (unsigned int y = 0; y < 5; y++)
        for (unsigned int x = 0; x < 5; x++) {
            unsigned int l = x + 5u * y, lp = y + 5u * ((2u * x + 3u * y) % 5u);
            unsigned int r = voleith_keccak_rho[l];
            for (unsigned int z = 0; z < 64; z++)
                memcpy(out[64u * l + z], in[64u * lp + ((z + r) % 64u)], nb);
        }
}

/* chi (field): a'_i = a_i*dpd ^ (a_{i+1} ^ dpd)*a_{i+2}, dpd = Delta^delta. */
static void
field_chi(fld *in, fld *out, const fld dpd, unsigned int lambda,
          unsigned int nb)
{
    fld tnot, t1, t2;

    for (unsigned int y = 0; y < 5; y++)
        for (unsigned int z = 0; z < 64; z++)
            for (unsigned int x = 0; x < 5; x++) {
                unsigned int i0 = KBIT(x, y, z);
                unsigned int i1 = KBIT((x + 1u) % 5u, y, z);
                unsigned int i2 = KBIT((x + 2u) % 5u, y, z);
                memcpy(tnot, in[i1], nb);
                fadd(tnot, dpd, nb);
                fmul(t2, tnot, in[i2], lambda);
                fmul(t1, in[i0], dpd, lambda);
                memcpy(out[i0], t1, nb);
                fadd(out[i0], t2, nb);
            }
}

/* chi^{-1} (field): dpd = Delta^delta, dp2 = Delta^(2*delta).
 *   a_i = b_i*dp2 ^ (b_{i+1} ^ dpd)*(b_{i+2}*dpd ^ (b_{i+3} ^ dpd)*b_{i+4}). */
static void
field_chi_inv(fld *in, fld *out, const fld dpd, const fld dp2,
              unsigned int lambda, unsigned int nb)
{
    fld f3, inner, mid, f1, outer, t;

    for (unsigned int y = 0; y < 5; y++)
        for (unsigned int z = 0; z < 64; z++)
            for (unsigned int x = 0; x < 5; x++) {
                unsigned int i0 = KBIT(x, y, z);
                unsigned int i1 = KBIT((x + 1u) % 5u, y, z);
                unsigned int i2 = KBIT((x + 2u) % 5u, y, z);
                unsigned int i3 = KBIT((x + 3u) % 5u, y, z);
                unsigned int i4 = KBIT((x + 4u) % 5u, y, z);
                memcpy(f3, in[i3], nb);
                fadd(f3, dpd, nb);
                fmul(inner, f3, in[i4], lambda);
                fmul(mid, in[i2], dpd, lambda);
                fadd(mid, inner, nb);
                memcpy(f1, in[i1], nb);
                fadd(f1, dpd, nb);
                fmul(outer, f1, mid, lambda);
                fmul(t, in[i0], dp2, lambda);
                memcpy(out[i0], t, nb);
                fadd(out[i0], outer, nb);
            }
}

/* out[lane0][z] ^= RC_bit * Delta^deg (only when the round-constant bit is set). */
static void
field_iota(fld *state, unsigned int round, const fld dpdeg)
{
    for (unsigned int z = 0; z < 64; z++)
        if ((voleith_keccak_rc[round] >> z) & 1u)
            for (unsigned int b = 0; b < KECCAK_RM_ROW; b++)
                state[KBIT(0, 0, z)][b] ^= dpdeg[b];
}

int
voleith_keccak_rm_segment_field(uint8_t qa[KECCAK_STATE_BITS][KECCAK_RM_ROW],
                                uint8_t qb[KECCAK_STATE_BITS][KECCAK_RM_ROW],
                                const uint8_t *delta, unsigned int base_round,
                                uint8_t out[KECCAK_STATE_BITS][KECCAK_RM_ROW],
                                unsigned int lambda)
{
    unsigned int nb = lambda / 8u;
    fld dpow[KECCAK_RM_COEFFS]; /* Delta^0 .. Delta^16 */
    fld *fa = malloc((size_t)NP * sizeof(fld));
    fld *fb = malloc((size_t)NP * sizeof(fld));
    fld *c = malloc((size_t)NPAR * sizeof(fld));
    fld *pp = malloc((size_t)NPAR * sizeof(fld));
    fld *pq = malloc((size_t)NPAR * sizeof(fld));
    fld *pin, *pout;
    unsigned int delta_lvl;

    if (!fa || !fb || !c || !pp || !pq) {
        free(fa);
        free(fb);
        free(c);
        free(pp);
        free(pq);
        return -1;
    }
    if (!theta_minv_ready)
        build_theta_minv();

    memset(dpow[0], 0, KECCAK_RM_ROW);
    dpow[0][0] = 1u;
    for (unsigned int k = 1; k < KECCAK_RM_COEFFS; k++) {
        memset(dpow[k], 0, KECCAK_RM_ROW);
        fmul(dpow[k], dpow[k - 1u], delta, lambda);
    }

    /* Forward Round^4 on qa. */
    for (unsigned int p = 0; p < NP; p++) {
        memcpy(fa[p], qa[p], nb);
        memset(fa[p] + nb, 0, KECCAK_RM_ROW - nb);
    }
    pin = fa;
    pout = fb;
    delta_lvl = 1u;
    for (unsigned int r = 0; r < KECCAK_D16_FWD; r++) {
        field_theta(pin, pout, c, nb);
        field_rho_pi(pout, pin, nb);
        field_chi(pin, pout, dpow[delta_lvl], lambda, nb);
        field_iota(pout, base_round + r, dpow[2u * delta_lvl]);
        {
            fld *t = pin;
            pin = pout;
            pout = t;
        }
        delta_lvl *= 2u;
    }
    /* pin now holds forward (degree 16); stash into out. */
    for (unsigned int p = 0; p < NP; p++)
        memcpy(out[p], pin[p], nb);

    /* Backward Round^{-2} on qb (fresh buffers via fa/fb reuse). */
    for (unsigned int p = 0; p < NP; p++) {
        memcpy(fa[p], qb[p], nb);
        memset(fa[p] + nb, 0, KECCAK_RM_ROW - nb);
    }
    pin = fa;
    pout = fb;
    delta_lvl = 1u;
    {
        unsigned int rounds[2] = {base_round + 5u, base_round + 4u};
        for (unsigned int r = 0; r < KECCAK_D16_BACK; r++) {
            field_iota(pin, rounds[r], dpow[delta_lvl]);
            field_chi_inv(pin, pout, dpow[delta_lvl], dpow[2u * delta_lvl],
                          lambda, nb);
            delta_lvl *= 3u;
            field_rho_pi_inv(pout, pin, nb);
            field_theta_inv(pin, pout, pp, pq, nb);
            {
                fld *t = pin;
                pin = pout;
                pout = t;
            }
        }
    }
    /* out ^= Delta^7 * backward (lift degree 9 -> 16). */
    {
        fld d7;
        memcpy(d7, dpow[KECCAK_D16_DEGREE - 9u], KECCAK_RM_ROW);
        for (unsigned int p = 0; p < NP; p++) {
            fld t;
            fmul(t, pin[p], d7, lambda);
            fadd(out[p], t, nb);
        }
    }
    free(fa);
    free(fb);
    free(c);
    free(pp);
    free(pq);
    return 0;
}
