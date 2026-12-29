/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * vole_hash.c - VOLEHash universal hash
 *
 * Clean-room implementation from the FAEST v2.0 specification, Section
 * 4.3.3 ("VOLE Universal Hash"), Figure 4.4.  Field byte conventions
 * (little-endian bit ordering, irreducible polynomials) follow
 * core/field.h.
 *
 * VOLEHash(sd, (x0, x1)) with x0 in {0,1}^(ell + 2*lambda) and x1 in
 * {0,1}^(lambda + B):
 *
 *   Parse sd = (r0 || r1 || r2 || r3 || s || t), with r0..r3, s in
 *     F(2^lambda) and t in F(2^64).
 *   l'  = lambda * ceil((ell + 2*lambda) / lambda)   (pad x0 to a
 *         whole number of lambda-bit chunks)
 *   h0  = sum_{i=0}^{l'/lambda - 1} s^(l'/lambda - 1 - i) * x0_chunk[i]
 *         in F(2^lambda)
 *   h1  = sum_{i=0}^{l'/64 - 1}     t^(l'/64 - 1 - i)     * x0_word[i]
 *         in F(2^64)
 *   h1' = h1 zero-extended to lambda bits
 *   h2  = r0 * h0 + r1 * h1'
 *   h3  = r2 * h0 + r3 * h1'
 *   h   = (ToBits(h2) || ToBits(h3)[0..B)) XOR x1
 *
 * In the little-endian layout, chunk 0 (bytes [0..lambda/8)) is the
 * least-significant chunk and so carries the highest power of s; the
 * final (most-significant) chunk carries s^0.  The two Horner
 * accumulators below therefore feed chunks / words in ascending
 * significance, leaving the most-significant unit multiplied by the
 * zeroth power.  Independent known-answer vectors for this algorithm
 * are produced by tools/gen_vole_hash_kats.py.
 */

#include "vole_hash.h"
#include "../core/field.h"
#include "../core/util.h"

#include <stdlib.h>
#include <string.h>
#include <stdint.h>

/* =====================================================================
 * Internal GF(2^lambda) multiply dispatch
 * ===================================================================== */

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
    } else {
        voleith_gf256_t A, B, C;
        voleith_gf256_from_bytes(&A, a);
        voleith_gf256_from_bytes(&B, b);
        voleith_gf256_mul(&C, &A, &B);
        voleith_gf256_to_bytes(out, &C);
    }
}

/* =====================================================================
 * VOLEHash
 * ===================================================================== */

void
voleith_vole_hash(uint8_t *h_out, const uint8_t *sd, const uint8_t *x,
                  size_t x0_bits, unsigned int lambda)
{
    unsigned int nb = lambda / 8;

    /* Parse sd into the five lambda-bit fields and one 64-bit field. */
    const uint8_t *r0 = sd + 0 * nb;
    const uint8_t *r1 = sd + 1 * nb;
    const uint8_t *r2 = sd + 2 * nb;
    const uint8_t *r3 = sd + 3 * nb;
    const uint8_t *s = sd + 4 * nb;
    const uint8_t *t = sd + 5 * nb; /* 8 bytes, GF(2^64) */

    /*
     * x splits at bit x0_bits into the hashed data x0 and the masking tail
     * x1 (lambda/8 + B bytes).  x0_bits need not be a multiple of 8: the last
     * data chunk is zero-padded to lambda bits and x1 is read from the bit
     * offset x0_bits.  GF(2) ell is any value; the GF(2^8) / GF(2^16) data
     * regions are byte-aligned, so x1_shift is 0 there.
     */
    size_t x0_bytes = x0_bits / 8u;
    unsigned int x1_shift = (unsigned int)(x0_bits % 8u);

    unsigned int n_chunks = (unsigned int)((x0_bits + lambda - 1u) / lambda);
    unsigned int partial_bits = (unsigned int)(x0_bits % lambda);
    unsigned int last_whole = (partial_bits == 0u) ? nb : partial_bits / 8u;
    unsigned int last_rem = (partial_bits == 0u) ? 0u : partial_bits % 8u;

    /*
     * Single pass over the n_chunks lambda-bit chunks, accumulating both
     * Horner sums in ascending significance:
     *   h0 = h0 * s + chunk          (in GF(2^lambda))
     *   h1 = h1 * t + word           (in GF(2^64), per 64-bit word)
     */
    uint8_t chunk[32];
    uint8_t h0[32], tmp[32];
    voleith_gf64_t h1 = 0;
    voleith_gf64_t t_key;

    memset(h0, 0, nb);
    /* t and the data words are little-endian 64-bit values by the
     * specification, whatever the host (N7 / SEC-11). */
    t_key = voleith_load64_le(t);

    for (unsigned int ci = 0; ci < n_chunks; ci++) {
        unsigned int whole = (ci + 1u < n_chunks) ? nb : last_whole;
        unsigned int rem = (ci + 1u < n_chunks) ? 0u : last_rem;

        memset(chunk, 0, nb);
        memcpy(chunk, x + (size_t)ci * nb, whole);
        /* The last chunk may end mid-byte: keep only its `rem` low bits, so
         * the x1 bits that share that byte do not enter the data hash. */
        if (rem != 0u)
            chunk[whole] =
                (uint8_t)(x[(size_t)ci * nb + whole] & ((1u << rem) - 1u));

        /* h0 = h0 * s + chunk */
        gf_mul(tmp, h0, s, lambda);
        for (unsigned int k = 0; k < nb; k++)
            h0[k] = tmp[k] ^ chunk[k];

        /* h1 = h1 * t + word, for each 64-bit word low to high */
        for (unsigned int off = 0; off < nb; off += 8) {
            voleith_gf64_t word;

            word = voleith_load64_le(chunk + off);
            h1 = voleith_gf64_add(voleith_gf64_mul(h1, t_key), word);
        }
    }

    /* h1 zero-extended to lambda bits is the low 8 bytes, rest zero. */
    uint8_t h1_ext[32];
    memset(h1_ext, 0, nb);
    voleith_store64_le(h1_ext, h1);

    /*
     * h2 = r0 * h0 + r1 * h1'
     * h3 = r2 * h0 + r3 * h1'
     */
    uint8_t h2[32], h3[32], term0[32], term1[32];

    gf_mul(term0, r0, h0, lambda);
    gf_mul(term1, r1, h1_ext, lambda);
    for (unsigned int k = 0; k < nb; k++)
        h2[k] = term0[k] ^ term1[k];

    gf_mul(term0, r2, h0, lambda);
    gf_mul(term1, r3, h1_ext, lambda);
    for (unsigned int k = 0; k < nb; k++)
        h3[k] = term0[k] ^ term1[k];

    /*
     * Gather the lambda/8 + B-byte masking tail x1 from bit offset x0_bits.
     * Byte-aligned (x1_shift == 0) is a plain copy; otherwise each output
     * byte is assembled from two source bytes.  The final source byte is the
     * last byte of the ellhat-bit vector; its bits above the vector are
     * shifted out.
     */
    uint8_t x1[32 + VOLEITH_VOLE_HASH_B];
    if (x1_shift == 0u) {
        memcpy(x1, x + x0_bytes, (size_t)nb + VOLEITH_VOLE_HASH_B);
    } else {
        const uint8_t *src = x + x0_bytes;
        for (unsigned int k = 0; k < nb + VOLEITH_VOLE_HASH_B; k++)
            x1[k] = (uint8_t)((src[k] >> x1_shift) |
                              (src[k + 1u] << (8u - x1_shift)));
    }

    /* Output = (h2 || h3[0..B)) XOR x1. */
    for (unsigned int k = 0; k < nb; k++)
        h_out[k] = h2[k] ^ x1[k];
    for (unsigned int k = 0; k < VOLEITH_VOLE_HASH_B; k++)
        h_out[nb + k] = h3[k] ^ x1[nb + k];

    /*
     * P-13: every local below carried an intermediate value of a hash
     * over secret data (x is the prover's u or a V-matrix row).  chunk
     * holds plaintext chunks of x; h0 / h1 are the Horner accumulators;
     * tmp / term0 / term1 are field-mul intermediates; t_key is the
     * GF(2^64) Horner key; h1_ext / h2 / h3 are the final accumulators;
     * x1 is the gathered masking tail.
     */
    voleith_secure_zero(x1, sizeof(x1));
    voleith_secure_zero(chunk, sizeof(chunk));
    voleith_secure_zero(h0, sizeof(h0));
    voleith_secure_zero(tmp, sizeof(tmp));
    voleith_secure_zero(h1_ext, sizeof(h1_ext));
    voleith_secure_zero(h2, sizeof(h2));
    voleith_secure_zero(h3, sizeof(h3));
    voleith_secure_zero(term0, sizeof(term0));
    voleith_secure_zero(term1, sizeof(term1));
    voleith_secure_zero(&h1, sizeof(h1));
    voleith_secure_zero(&t_key, sizeof(t_key));
}

/* =====================================================================
 * VOLEHash-CRT (FAEST v3, four-output)
 * ===================================================================== */

void
voleith_vole_hash_crt(uint8_t *out, const uint8_t *sd, const uint8_t *x0,
                      size_t n0, const uint8_t *x1, unsigned int lambda)
{
    unsigned int nb = lambda / 8u;
    const uint8_t *key[5]; /* s0..s3, then s4 = t (64-bit, zero-extended) */
    const uint8_t *r[4];
    uint8_t s4ext[32];
    uint8_t y[5][32]; /* Horner accumulators y0..y4, all in F2^lambda */
    uint8_t tmp[32], hi[32];
    unsigned int j, k;
    size_t i;

    /*
     * All five hashes are F2^lambda polynomial evaluations; s4 is a 64-bit-
     * valued field element (its high lambda-64 bits are zero), NOT a GF(2^64)
     * word hash.  Keeping every y_j in F2^lambda is what makes VOLEHash
     * F2^lambda-linear, so e~Q = e~V + Delta * e~u holds.
     */
    /*
     * FAEST v3 Fig 4.4 line 3: sd = r0 | r1 | r2 | r3 | s0 | s1 | s2 | s3 | t,
     * the r_i and s_i lambda bits each, t 64 bits (N7 / SEC-10).
     */
    for (j = 0; j < 4u; j++) {
        r[j] = sd + (size_t)j * nb;
        key[j] = sd + (size_t)(4u + j) * nb;
    }
    memset(s4ext, 0, nb);
    memcpy(s4ext, sd + (size_t)8u * nb, 8);
    key[4] = s4ext;

    for (j = 0; j < 5u; j++)
        memset(y[j], 0, nb);

    /* y_j = y_j * key_j + chunk; chunk 0 carries the top power (as in the v2
     * hash above). */
    for (i = 0; i < n0; i++) {
        const uint8_t *chunk = x0 + i * nb;

        for (j = 0; j < 5u; j++) {
            gf_mul(tmp, y[j], key[j], lambda);
            for (k = 0; k < nb; k++)
                y[j][k] = tmp[k] ^ chunk[k];
        }
    }

    /* out_i = r_i * y0 + y_{i+1} + x1[i]. */
    for (j = 0; j < 4u; j++) {
        gf_mul(hi, r[j], y[0], lambda);
        for (k = 0; k < nb; k++)
            out[(size_t)j * nb + k] =
                hi[k] ^ y[j + 1][k] ^ x1[(size_t)j * nb + k];
    }

    /* P-13: y / tmp / hi are Horner accumulators over secret x0 (the prover's
     * witness bits, field masks, or V rows). */
    voleith_secure_zero(y, sizeof(y));
    voleith_secure_zero(s4ext, sizeof(s4ext));
    voleith_secure_zero(tmp, sizeof(tmp));
    voleith_secure_zero(hi, sizeof(hi));
}

/* =====================================================================
 * v3 KOS consistency-check assembly
 * ===================================================================== */

/*
 * Build the four-output hash input x0 and evaluate.  x0 is the ell witness rows
 * followed by the first `nap` CRT masks (spec Cor 10.27 / Fig 8.2 lines 8-13:
 * x0 = (rows, mask_0..mask_{dzk-2}), nap = dzk-1 = nmask-4).  Exactly one of
 * `rows` / `ubits` is non-NULL for the row part: `rows` are lambda-bit tags
 * copied directly; `ubits` are packed witness bits, each lifted to the
 * F2^lambda element 0 or 1 (byte 0 only).  `app` points at the nap appended
 * masks (contiguous, lambda/8 bytes each); x1 is the four hiding blinders.
 */
static int
check_hash(uint8_t *out, const uint8_t *sd, const uint8_t *const *rows,
           const uint8_t *ubits, size_t ell, const uint8_t *app,
           unsigned int nap, const uint8_t *x1, unsigned int lambda)
{
    unsigned int nb = lambda / 8u;
    size_t n0 = ell + (size_t)nap;
    size_t n = (n0 != 0u) ? n0 : 1u;
    uint8_t *x0 = calloc(n, nb);
    size_t j;

    if (x0 == NULL)
        return -1;

    if (ubits != NULL) {
        for (j = 0; j < ell; j++)
            x0[j * nb] = (uint8_t)((ubits[j >> 3] >> (j & 7u)) & 1u);
    } else {
        for (j = 0; j < ell; j++)
            memcpy(x0 + j * nb, rows[j], nb);
    }
    if (nap != 0u)
        memcpy(x0 + ell * nb, app, (size_t)nap * nb);

    voleith_vole_hash_crt(out, sd, x0, n0, x1, lambda);

    /* P-13: x0 carried the prover's secret witness / V / Q rows and masks. */
    voleith_secure_zero(x0, n * nb);
    free(x0);
    return 0;
}

int
voleith_vole_check_prove_crt(uint8_t *eu, uint8_t *eV, const uint8_t *sd,
                             const uint8_t *u, const uint8_t *const *V,
                             size_t ell, const uint8_t *ubar,
                             const uint8_t *vbar, unsigned int nmask,
                             unsigned int lambda)
{
    unsigned int nb = lambda / 8u;
    unsigned int nap;
    const uint8_t *u_x1, *v_x1;

    if (nmask < 4u)
        return -1;

    /* x0 appends the first nmask-4 masks (the dzk-1 QS-response masks); the
     * four hiding blinders x1 are the last four masks (spec Cor 10.27). */
    nap = nmask - 4u;
    u_x1 = ubar + (size_t)nap * nb;
    v_x1 = vbar + (size_t)nap * nb;

    if (check_hash(eu, sd, NULL, u, ell, ubar, nap, u_x1, lambda) != 0)
        return -1;
    if (check_hash(eV, sd, V, NULL, ell, vbar, nap, v_x1, lambda) != 0)
        return -1;
    return 0;
}

int
voleith_vole_check_verify_crt(uint8_t *D, const uint8_t *sd,
                              const uint8_t *const *Q, size_t ell,
                              const uint8_t *qbar, unsigned int nmask,
                              const uint8_t *delta, const uint8_t *eu,
                              unsigned int lambda)
{
    unsigned int nb = lambda / 8u;
    unsigned int nap;
    const uint8_t *q_x1;
    uint8_t eQ[4 * 32];
    uint8_t prod[32];
    unsigned int j, k;

    if (nmask < 4u)
        return -1;

    nap = nmask - 4u;
    q_x1 = qbar + (size_t)nap * nb;
    if (check_hash(eQ, sd, Q, NULL, ell, qbar, nap, q_x1, lambda) != 0)
        return -1;

    /* D = e~Q + Delta * e~u, elementwise in F2^lambda. */
    for (j = 0; j < 4u; j++) {
        gf_mul(prod, delta, eu + (size_t)j * nb, lambda);
        for (k = 0; k < nb; k++)
            D[(size_t)j * nb + k] = eQ[(size_t)j * nb + k] ^ prod[k];
    }

    voleith_secure_zero(eQ, sizeof(eQ));
    voleith_secure_zero(prod, sizeof(prod));
    return 0;
}
