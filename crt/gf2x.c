/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * gf2x.c - general polynomial arithmetic over F2[x].  See gf2x.h for
 * the contract, the representation, and the (deliberate) absence of a
 * constant-time guarantee.  Offline, public-input table construction
 * only.
 */

#include "gf2x.h"

#include <ichor/clmul.h>
#include <string.h>

/* ================================================================
 * Basic accessors
 * ================================================================ */

void
voleith_gf2x_zero(gf2x_t *r)
{
    memset(r->w, 0, sizeof(r->w));
}

void
voleith_gf2x_copy(gf2x_t *r, const gf2x_t *a)
{
    memcpy(r->w, a->w, sizeof(r->w));
}

int
voleith_gf2x_is_zero(const gf2x_t *a)
{
    uint64_t acc = 0;
    for (size_t i = 0; i < GF2X_WORDS; i++)
        acc |= a->w[i];
    return acc == 0;
}

int
voleith_gf2x_equal(const gf2x_t *a, const gf2x_t *b)
{
    uint64_t acc = 0;
    for (size_t i = 0; i < GF2X_WORDS; i++)
        acc |= a->w[i] ^ b->w[i];
    return acc == 0;
}

int
voleith_gf2x_degree(const gf2x_t *a)
{
    for (size_t i = GF2X_WORDS; i-- > 0;) {
        if (a->w[i] != 0) {
            /* 63 - clz on the top nonzero word. */
            unsigned int bit = 63;
            uint64_t word = a->w[i];
            while ((word & (UINT64_C(1) << 63)) == 0) {
                word <<= 1;
                bit--;
            }
            return (int)(i * 64 + bit);
        }
    }
    return -1;
}

void
voleith_gf2x_setbit(gf2x_t *r, unsigned int i)
{
    r->w[i / 64] |= (UINT64_C(1) << (i % 64));
}

unsigned int
voleith_gf2x_getbit(const gf2x_t *a, unsigned int i)
{
    return (unsigned int)((a->w[i / 64] >> (i % 64)) & 1u);
}

void
voleith_gf2x_load_bytes(gf2x_t *r, const uint8_t *in, size_t nbytes)
{
    voleith_gf2x_zero(r);
    for (size_t b = 0; b < nbytes; b++)
        r->w[b / 8] |= (uint64_t)in[b] << ((b % 8) * 8);
}

void
voleith_gf2x_store_bytes(const gf2x_t *a, uint8_t *out, size_t nbytes)
{
    for (size_t b = 0; b < nbytes; b++)
        out[b] = (uint8_t)(a->w[b / 8] >> ((b % 8) * 8));
}

/* ================================================================
 * Add and shift
 * ================================================================ */

void
voleith_gf2x_add(gf2x_t *r, const gf2x_t *a, const gf2x_t *b)
{
    for (size_t i = 0; i < GF2X_WORDS; i++)
        r->w[i] = a->w[i] ^ b->w[i];
}

void
voleith_gf2x_shl(gf2x_t *r, const gf2x_t *a, unsigned int n)
{
    gf2x_t t;
    unsigned int word_sh = n / 64;
    unsigned int bit_sh = n % 64;

    voleith_gf2x_zero(&t);
    for (size_t i = GF2X_WORDS; i-- > 0;) {
        size_t dst = i + word_sh;
        if (dst >= GF2X_WORDS)
            continue;
        if (bit_sh == 0) {
            t.w[dst] ^= a->w[i];
        } else {
            t.w[dst] ^= a->w[i] << bit_sh;
            if (dst + 1 < GF2X_WORDS)
                t.w[dst + 1] ^= a->w[i] >> (64 - bit_sh);
        }
    }
    voleith_gf2x_copy(r, &t);
}

/* ================================================================
 * Multiply (carry-less, via ichor's dispatched 64x64 primitive)
 * ================================================================ */

void
voleith_gf2x_mul(gf2x_t *r, const gf2x_t *a, const gf2x_t *b)
{
    ichor_clmul64_fn cl = ichor_clmul64_resolve();
    int da = voleith_gf2x_degree(a);
    int db = voleith_gf2x_degree(b);
    size_t wa, wb;

    voleith_gf2x_zero(r);
    if (da < 0 || db < 0)
        return;
    wa = (size_t)da / 64 + 1;
    wb = (size_t)db / 64 + 1;

    for (size_t i = 0; i < wa; i++) {
        if (a->w[i] == 0)
            continue;
        for (size_t j = 0; j < wb; j++) {
            uint64_t lo, hi;
            size_t k = i + j;
            if (b->w[j] == 0)
                continue;
            cl(a->w[i], b->w[j], &lo, &hi);
            if (k < GF2X_WORDS)
                r->w[k] ^= lo;
            if (k + 1 < GF2X_WORDS)
                r->w[k + 1] ^= hi;
        }
    }
}

/* ================================================================
 * Division, reduction, modular multiply
 * ================================================================ */

void
voleith_gf2x_divmod(gf2x_t *q, gf2x_t *rem, const gf2x_t *a, const gf2x_t *b)
{
    gf2x_t r, shifted;
    int da = voleith_gf2x_degree(a);
    int db = voleith_gf2x_degree(b);
    int shift;

    if (q != NULL)
        voleith_gf2x_zero(q);
    voleith_gf2x_copy(&r, a);

    /* deg(a) < deg(b): quotient 0, remainder a. */
    for (shift = da - db; shift >= 0; shift--) {
        if (voleith_gf2x_getbit(&r, (unsigned int)(shift + db))) {
            if (q != NULL)
                voleith_gf2x_setbit(q, (unsigned int)shift);
            voleith_gf2x_shl(&shifted, b, (unsigned int)shift);
            voleith_gf2x_add(&r, &r, &shifted);
        }
    }
    if (rem != NULL)
        voleith_gf2x_copy(rem, &r);
}

void
voleith_gf2x_mod(gf2x_t *rem, const gf2x_t *a, const gf2x_t *b)
{
    voleith_gf2x_divmod(NULL, rem, a, b);
}

void
voleith_gf2x_mulmod(gf2x_t *r, const gf2x_t *a, const gf2x_t *b,
                    const gf2x_t *m)
{
    gf2x_t prod;

    voleith_gf2x_mul(&prod, a, b);
    voleith_gf2x_mod(r, &prod, m);
}

/* ================================================================
 * GCD and modular inverse (extended Euclid)
 * ================================================================ */

/* out := gcd(a, b).  Monic over F2, so a nonzero constant gcd is 1. */
static void
gf2x_gcd(gf2x_t *out, const gf2x_t *a, const gf2x_t *b)
{
    gf2x_t r0, r1, tmp;

    voleith_gf2x_copy(&r0, a);
    voleith_gf2x_copy(&r1, b);
    while (!voleith_gf2x_is_zero(&r1)) {
        voleith_gf2x_mod(&tmp, &r0, &r1);
        voleith_gf2x_copy(&r0, &r1);
        voleith_gf2x_copy(&r1, &tmp);
    }
    voleith_gf2x_copy(out, &r0);
}

int
voleith_gf2x_invmod(gf2x_t *r, const gf2x_t *a, const gf2x_t *m)
{
    gf2x_t r0, r1, t0, t1, quo, rem, prod, sum;

    voleith_gf2x_copy(&r0, m);
    voleith_gf2x_mod(&r1, a, m);
    voleith_gf2x_zero(&t0); /* t0 = 0 */
    voleith_gf2x_zero(&t1);
    voleith_gf2x_setbit(&t1, 0); /* t1 = 1 */

    while (!voleith_gf2x_is_zero(&r1)) {
        voleith_gf2x_divmod(&quo, &rem, &r0, &r1);
        voleith_gf2x_copy(&r0, &r1);
        voleith_gf2x_copy(&r1, &rem);

        /* (t0, t1) := (t1, t0 + quo * t1), reduced mod m. */
        voleith_gf2x_mul(&prod, &quo, &t1);
        voleith_gf2x_add(&sum, &t0, &prod);
        voleith_gf2x_mod(&sum, &sum, m);
        voleith_gf2x_copy(&t0, &t1);
        voleith_gf2x_copy(&t1, &sum);
    }

    /* r0 is gcd(a, m); invertible iff it is a nonzero constant (== 1). */
    if (voleith_gf2x_degree(&r0) != 0)
        return -1;
    voleith_gf2x_mod(r, &t0, m);
    return 0;
}

/* ================================================================
 * Irreducibility (Rabin) and enumeration
 * ================================================================ */

/* g := x^{2^k} mod f  (square x, k times, modulo f). */
static void
xpow_2k_mod(gf2x_t *g, unsigned int k, const gf2x_t *f)
{
    voleith_gf2x_zero(g);
    voleith_gf2x_setbit(g, 1); /* g = x (deg f > 1, so x mod f = x) */
    for (unsigned int i = 0; i < k; i++)
        voleith_gf2x_mulmod(g, g, g, f);
}

int
voleith_gf2x_is_irreducible(const gf2x_t *f, unsigned int degree)
{
    gf2x_t x, h, g;
    unsigned int d = degree;

    if (d == 0)
        return 0;
    if (d == 1)
        return 1;

    voleith_gf2x_zero(&x);
    voleith_gf2x_setbit(&x, 1);

    /* For each distinct prime p | d: gcd(x^{2^{d/p}} - x, f) must be 1. */
    for (unsigned int p = 2; p <= d; p++) {
        if (d % p != 0)
            continue;
        /* p is the smallest remaining factor, hence a prime divisor of
         * the original degree; the exponent is degree/p, not d/p (d has
         * already had smaller prime factors stripped). */
        xpow_2k_mod(&h, degree / p, f);
        voleith_gf2x_add(&h, &h,
                         &x); /* h = x^{2^{d/p}} + x  (subtraction = XOR) */
        gf2x_gcd(&g, &h, f);
        if (voleith_gf2x_degree(&g) != 0)
            return 0;
        /* strip all powers of p so the next p we accept is prime */
        while (d % p == 0)
            d /= p;
    }

    /* x^{2^degree} must be congruent to x modulo f. */
    xpow_2k_mod(&h, degree, f);
    return voleith_gf2x_equal(&h, &x);
}

/* <0 if u precedes v under `order` (both monic of the given degree). */
static int
irred_cmp(uint64_t u, uint64_t v, unsigned int degree, gf2x_irred_order_t order)
{
    if (order == GF2X_ORDER_LEX) {
        /* Coefficient-vector lex: compare c0, then c1, ... */
        for (unsigned int i = 0; i <= degree; i++) {
            unsigned int bu = (unsigned int)((u >> i) & 1u);
            unsigned int bv = (unsigned int)((v >> i) & 1u);
            if (bu != bv)
                return (int)bu - (int)bv;
        }
        return 0;
    }
    /* GF2X_ORDER_INT: ascending integer value. */
    if (u < v)
        return -1;
    return u > v ? 1 : 0;
}

size_t
voleith_gf2x_irreducibles(unsigned int degree, gf2x_t *out, size_t max,
                          gf2x_irred_order_t order)
{
    /*
     * degree is small (<= 12 for every parameter set), so a monic
     * polynomial with constant term 1 fits in a single 64-bit word and
     * there are at most 2^(degree-1) candidates.  Collect the
     * irreducible ones, order them, and emit the first `max`.
     */
    uint64_t found[1u << 12];
    size_t nfound = 0;
    size_t emit;

    if (degree == 0 || degree > 12 || max == 0)
        return 0;

    for (uint64_t mid = 0; mid < (UINT64_C(1) << (degree - 1)); mid++) {
        uint64_t val = (UINT64_C(1) << degree) | (mid << 1) | UINT64_C(1);
        gf2x_t f;
        voleith_gf2x_zero(&f);
        f.w[0] = val;
        if (voleith_gf2x_is_irreducible(&f, degree))
            found[nfound++] = val;
    }

    /* Insertion sort under the chosen ordering (counts are tiny). */
    for (size_t i = 1; i < nfound; i++) {
        uint64_t key = found[i];
        size_t j = i;
        while (j > 0 && irred_cmp(found[j - 1], key, degree, order) > 0) {
            found[j] = found[j - 1];
            j--;
        }
        found[j] = key;
    }

    emit = nfound < max ? nfound : max;
    for (size_t i = 0; i < emit; i++) {
        voleith_gf2x_zero(&out[i]);
        out[i].w[0] = found[i];
    }
    return emit;
}
