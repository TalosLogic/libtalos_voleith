/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * ct_mask.h - masks from a secret bit, the ordered pair of a Merkle node
 * hash under a secret direction bit, the node of a level at a secret index,
 * and comparisons of secret little-endian integers.
 *
 * Internal header.  Prover code that adds a value only when a secret bit is
 * set writes `value & voleith_ct_mask8(bit)` in place of `if (bit)`, so that
 * no branch depends on the bit.
 */

#ifndef VOLEITH_CT_MASK_H
#define VOLEITH_CT_MASK_H

#include <stddef.h>
#include <stdint.h>

#if !(defined(__GNUC__) || defined(__clang__))
#error "voleith_ct_mask8 requires gcc or clang (inline-asm optimizer barrier)."
#endif

/*
 * 0xff when the low bit of `bit` is set, 0x00 otherwise.
 *
 * The empty asm statement makes the mask opaque to the optimizer.  Without
 * it the compiler may turn the mask back into a branch: gcc -O3 moves a
 * loop-invariant condition out of its loop and emits one loop body for each
 * outcome.  The statement compiles to zero instructions.  Same idiom as
 * ct_barrier_u64 in field.c.
 */
static inline uint8_t
voleith_ct_mask8(unsigned int bit)
{
    uint32_t m = 0u - (uint32_t)(bit & 1u);

    __asm__ volatile("" : "+r"(m));
    return (uint8_t)m;
}

/*
 * The two inputs of a Merkle node hash, in the order a secret direction bit
 * gives: lr = cur || sib when the low bit of `dir` is clear, sib || cur when
 * it is set.  Each of cur and sib is w bytes; lr is 2 * w bytes and overlaps
 * neither.
 *
 * A prover that walks its own path to the root hashes its node on the left
 * or on the right of the sibling, one bit of its leaf index per level, and
 * the index is the secret of a ring signature.  `dir ? sib : cur` leaves
 * the compiler free to branch on that bit, and where it does not, the hash
 * still reads its two halves from addresses the bit chose.  Here both
 * inputs are read in full, in the same order, and the bit only selects
 * under a mask; the hash then reads lr and lr + w whatever the bit is.  The
 * caller wipes lr.
 */
static inline void
voleith_ct_order_pair(uint8_t *lr, const uint8_t *cur, const uint8_t *sib,
                      size_t w, unsigned int dir)
{
    uint8_t m = voleith_ct_mask8(dir);

    for (size_t i = 0; i < w; i++) {
        uint8_t d = (uint8_t)((cur[i] ^ sib[i]) & m);

        lr[i] = (uint8_t)(cur[i] ^ d);
        lr[w + i] = (uint8_t)(sib[i] ^ d);
    }
}

/*
 * All-ones when the low bit of `bit` is set, zero otherwise, as a size_t.
 * Same barrier as voleith_ct_mask8.
 */
static inline size_t
voleith_ct_mask_size(unsigned int bit)
{
    size_t m = (size_t)0 - (size_t)(bit & 1u);

    __asm__ volatile("" : "+r"(m));
    return m;
}

/* 1 when a == b, 0 otherwise, with no branch on either. */
static inline unsigned int
voleith_ct_eq_size(size_t a, size_t b)
{
    size_t d = a ^ b;

    /* The top bit of d | -d is set exactly when d is not zero. */
    return (unsigned int)((d | ((size_t)0 - d)) >> (sizeof(size_t) * 8u - 1u)) ^
           1u;
}

/*
 * out = the node at `index` among the n nodes of w bytes at `nodes`.
 *
 * A sibling path is one node of every level, at the position the leaf index
 * gives, and that index is the secret of a ring signature and of a
 * secret-index chunk certificate.  `memcpy(out, nodes + index * w, w)`
 * reads from an address the index chose.  Here every node of the level is
 * read, in order, and the index only selects under a mask.  An index at or
 * above n selects nothing and leaves out all-zero.
 */
static inline void
voleith_ct_select_node(uint8_t *out, const uint8_t *nodes, size_t n, size_t w,
                       size_t index)
{
    for (size_t i = 0; i < w; i++)
        out[i] = 0;
    for (size_t j = 0; j < n; j++) {
        uint8_t m = voleith_ct_mask8(voleith_ct_eq_size(j, index));

        for (size_t i = 0; i < w; i++)
            out[i] |= (uint8_t)(nodes[j * w + i] & m);
    }
}

/*
 * Two unsigned integers of n bytes, least significant byte first.
 * voleith_ct_lsb_lt returns 1 when a < b, voleith_ct_lsb_eq returns 1 when
 * a == b, 0 otherwise.  Both read all n bytes of both operands: the borrow
 * of a - b runs through every byte, and the differences are ORed.
 */
static inline unsigned int
voleith_ct_lsb_lt(const uint8_t *a, const uint8_t *b, size_t n)
{
    uint32_t borrow = 0;

    for (size_t i = 0; i < n; i++) {
        uint32_t d = (uint32_t)a[i] - (uint32_t)b[i] - borrow;

        borrow = d >> 31;
    }
    return (unsigned int)borrow;
}

static inline unsigned int
voleith_ct_lsb_eq(const uint8_t *a, const uint8_t *b, size_t n)
{
    uint32_t d = 0;

    for (size_t i = 0; i < n; i++)
        d |= (uint32_t)(a[i] ^ b[i]);
    /* d is below 256: d - 1 has its top bit set exactly when d is zero. */
    return (unsigned int)((d - 1u) >> 31);
}

/* 1 when v is not zero, 0 when it is, with no branch on v. */
static inline unsigned int
voleith_ct_nonzero_int(int v)
{
    uint32_t u = (uint32_t)v;

    return (unsigned int)((u | ((uint32_t)0 - u)) >> 31);
}

/*
 * a when the low bit of `bit` is set, b otherwise.  For a status that
 * depends on the outcome of a comparison of secrets: `bit ? a : b` leaves
 * the compiler free to branch.
 */
static inline int
voleith_ct_select_int(unsigned int bit, int a, int b)
{
    uint32_t m = (uint32_t)0 - (uint32_t)(bit & 1u);

    __asm__ volatile("" : "+r"(m));
    return (int)(((uint32_t)a & m) | ((uint32_t)b & ~m));
}

#endif /* VOLEITH_CT_MASK_H */
