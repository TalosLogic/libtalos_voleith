/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * syndrome_eval.c - clear-domain check of a syndrome constraint.
 *
 * See syndrome_eval.h.  e is held as a bit vector over the columns that an
 * index can reach, in the global-bit form of the constraint: column g is
 * block g / p, position g mod p.  Block b < n0 - 1 contributes the product
 * e_b(x) * m_b(x) in GF(2)[x] / (x^p - 1), which is the XOR of e_b rotated by
 * a for every set bit a of the row m_b; the last block contributes e_b
 * itself.
 */

#include "syndrome_eval.h"

#include "../core/util.h"

#include <stdlib.h>
#include <string.h>

#if !(defined(__GNUC__) || defined(__clang__))
#error "voleith_syndrome_eval requires gcc or clang (optimizer barrier)."
#endif

/* All ones when a == b, zero otherwise; a and b below 2^63. */
static inline uint64_t
syn_eq_mask(uint64_t a, uint64_t b)
{
    uint64_t m = 0u - (((a ^ b) - 1u) >> 63);

    __asm__ volatile("" : "+r"(m));
    return m;
}

/* dst = the len bits of src (nsrc words) that start at bit off, zero
 * extended past the end of src.  dst has (len + 63) / 64 words. */
static void
syn_get_bits(uint64_t *dst, const uint64_t *src, size_t nsrc, uint64_t off,
             uint32_t len)
{
    size_t nw = ((size_t)len + 63u) / 64u;
    unsigned int sh = (unsigned int)(off & 63u);
    size_t w0 = (size_t)(off >> 6);

    for (size_t i = 0; i < nw; i++) {
        uint64_t lo = w0 + i < nsrc ? src[w0 + i] : 0;
        uint64_t hi = w0 + i + 1u < nsrc ? src[w0 + i + 1u] : 0;

        dst[i] = sh ? (lo >> sh) | (hi << (64u - sh)) : lo;
    }
    if (len & 63u)
        dst[nw - 1u] &= ((uint64_t)1 << (len & 63u)) - 1u;
}

/* dst ^= src << sh over nw words; bits shifted past the top are dropped. */
static void
syn_xor_shl(uint64_t *dst, const uint64_t *src, size_t nw, uint32_t sh)
{
    size_t ws = sh >> 6;
    unsigned int bs = sh & 63u;

    for (size_t i = ws; i < nw; i++) {
        uint64_t v = src[i - ws] << bs;

        if (bs && i > ws)
            v |= src[i - ws - 1u] >> (64u - bs);
        dst[i] ^= v;
    }
}

/* dst ^= src >> sh over nw words. */
static void
syn_xor_shr(uint64_t *dst, const uint64_t *src, size_t nw, uint32_t sh)
{
    size_t ws = sh >> 6;
    unsigned int bs = sh & 63u;

    for (size_t i = 0; i + ws < nw; i++) {
        uint64_t v = src[i + ws] >> bs;

        if (bs && i + ws + 1u < nw)
            v |= src[i + ws + 1u] << (64u - bs);
        dst[i] ^= v;
    }
}

int
voleith_syndrome_eval(const uint32_t *idx, uint32_t t, uint32_t idx_bits,
                      uint32_t p, uint32_t n0, const uint8_t *M,
                      const uint8_t *s)
{
    uint64_t n = (uint64_t)n0 * p;
    /* Columns an index can reach: below n, and below 2^idx_bits. */
    uint64_t lim = idx_bits < 32u && ((uint64_t)1 << idx_bits) < n
                       ? (uint64_t)1 << idx_bits
                       : n;
    size_t ew = (size_t)((lim + 63u) / 64u);
    size_t pw = ((size_t)p + 63u) / 64u;
    size_t block_bytes = ((size_t)p + 7u) / 8u;
    uint64_t *e, *eb, *syn;
    uint8_t diff = 0;
    int rc = -1;

    e = calloc(ew, sizeof(uint64_t));
    eb = calloc(pw, sizeof(uint64_t));
    syn = calloc(pw, sizeof(uint64_t));
    if (e == NULL || eb == NULL || syn == NULL)
        goto out;

    /* e: one scan of the vector for each index, the bit added under a mask
     * of "this is the word".  An index whose word is not in the vector adds
     * nothing; one that lands above lim in the last word is cleared below. */
    for (uint32_t k = 0; k < t; k++) {
        uint64_t g = idx[k];
        uint64_t word = g >> 6;
        /* A shift by the low six bits of a secret index: one register
         * shift, data-independent in time on the CPUs this library is
         * tested on; it would matter on one whose shift time follows the
         * count. */
        uint64_t bit = (uint64_t)1 << (g & 63u);

        for (size_t i = 0; i < ew; i++)
            e[i] ^= bit & syn_eq_mask((uint64_t)i, word);
    }
    if (lim & 63u)
        e[ew - 1u] &= ((uint64_t)1 << (lim & 63u)) - 1u;

    /* The blocks that hold a reachable column.  Which blocks those are, the
     * bits of M and every shift amount are public. */
    for (uint32_t b = 0; b < n0 && (uint64_t)b * p < lim; b++) {
        syn_get_bits(eb, e, ew, (uint64_t)b * p, p);
        if (b == n0 - 1u) {
            for (size_t i = 0; i < pw; i++)
                syn[i] ^= eb[i];
        } else {
            const uint8_t *mb = M + (size_t)b * block_bytes;

            for (uint32_t a = 0; a < p; a++) {
                if (!((mb[a >> 3] >> (a & 7u)) & 1u))
                    continue;
                /* syn ^= e_b rotated up by a, over p bits. */
                syn_xor_shl(syn, eb, pw, a);
                if (a != 0)
                    syn_xor_shr(syn, eb, pw, p - a);
            }
        }
    }
    /* The left shifts leave bits above p in the last word. */
    if (p & 63u)
        syn[pw - 1u] &= ((uint64_t)1 << (p & 63u)) - 1u;

    for (size_t j = 0; j < block_bytes; j++) {
        uint8_t have = (uint8_t)(syn[j >> 3] >> (8u * (j & 7u)));
        uint8_t want = s[j];

        if (j == block_bytes - 1u && (p & 7u))
            want &= (uint8_t)((1u << (p & 7u)) - 1u);
        diff |= (uint8_t)(have ^ want);
    }
    rc = diff == 0;

out:
    if (e != NULL)
        voleith_secure_zero(e, ew * sizeof(uint64_t));
    if (eb != NULL)
        voleith_secure_zero(eb, pw * sizeof(uint64_t));
    if (syn != NULL)
        voleith_secure_zero(syn, pw * sizeof(uint64_t));
    free(e);
    free(eb);
    free(syn);
    return rc;
}
