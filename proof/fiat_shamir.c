/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * fiat_shamir.c - Fiat-Shamir transcript implementation
 *
 * See fiat_shamir.h for the full API and protocol description.
 */

#include "fiat_shamir.h"
#include "util.h"
#include <assert.h>
#include <string.h>

/* ================================================================
 * Internal helpers - dispatch to SHAKE128 or SHAKE256
 * ================================================================ */

static void
shake_init(voleith_transcript_t *t)
{
    if (t->lambda == 128)
        voleith_shake128_init(&t->ctx);
    else
        voleith_shake256_init(&t->ctx);
}

/*
 * Returns 0 on success, VOLEITH_HASH_ERR_FINALIZED if the transcript has
 * already been squeezed (absorb-after-finalize).  The public transcript
 * wrappers are void, so they assert this internally; see the note there.
 */
static int
shake_absorb(voleith_transcript_t *t, const uint8_t *data, size_t len)
{
    if (t->lambda == 128)
        return voleith_shake128_absorb(&t->ctx, data, len);
    return voleith_shake256_absorb(&t->ctx, data, len);
}

static void
shake_squeeze(voleith_transcript_t *t, uint8_t *out, size_t len)
{
    if (t->lambda == 128)
        voleith_shake128_squeeze(&t->ctx, out, len);
    else
        voleith_shake256_squeeze(&t->ctx, out, len);
}

/* ================================================================
 * Public API
 * ================================================================ */

void
voleith_transcript_init(voleith_transcript_t *t, unsigned int lambda,
                        uint8_t domain_sep)
{
    t->lambda = lambda;
    t->domain_sep = domain_sep;
    t->squeezed = 0;
    shake_init(t);
}

void
voleith_transcript_absorb(voleith_transcript_t *t, const uint8_t *data,
                          size_t len)
{
    /*
     * A nonzero return means absorb-after-squeeze, a caller sequencing bug
     * (this transcript has already produced a challenge).  This function is
     * public and void, so the error cannot be propagated without a signature
     * change; it is asserted here to catch the misuse in debug builds.
     * Planned for v1.11.0: change this to return int (an additive,
     * source-compatible change, hence a minor bump).
     */
    int rc = shake_absorb(t, data, len);
    assert(rc == 0 && "voleith_transcript_absorb after squeeze");
    (void)rc;
}

void
voleith_transcript_squeeze(voleith_transcript_t *t, uint8_t *out, size_t len)
{
    if (!t->squeezed) {
        /* Append the domain separator byte before finalizing (FAEST spec 3.3).
         * Guarded by !squeezed, so this absorb precedes any squeeze and cannot
         * return the finalized error; asserted for consistency. */
        int rc = shake_absorb(t, &t->domain_sep, 1);
        assert(rc == 0);
        (void)rc;
        t->squeezed = 1;
    }
    shake_squeeze(t, out, len);
}

void
voleith_transcript_clear(voleith_transcript_t *t)
{
    voleith_hash_ctx_clear(&t->ctx);
    t->lambda = 0;
    t->domain_sep = 0;
    t->squeezed = 0;
}

void
voleith_fs_hash(unsigned int lambda, uint8_t domain_sep, const uint8_t *data,
                size_t len, uint8_t *out, size_t out_len)
{
    voleith_transcript_t t;
    voleith_transcript_init(&t, lambda, domain_sep);
    if (len > 0)
        voleith_transcript_absorb(&t, data, len);
    voleith_transcript_squeeze(&t, out, out_len);
    voleith_transcript_clear(&t);
}

void
voleith_fs_syndrome_weight(unsigned int lambda, const uint8_t *chall_2,
                           uint8_t *out)
{
    size_t nb = lambda / 8u;

    voleith_fs_hash(lambda, VOLEITH_FS_SYNW, chall_2, 3u * nb + 8u, out, nb);
}

void
voleith_fs_root_seed_begin(voleith_transcript_t *t, unsigned int lambda,
                           const uint8_t *header, size_t header_len,
                           uint64_t witness_bits)
{
    uint8_t len_le[8];

    for (int i = 0; i < 8; i++)
        len_le[i] = (uint8_t)(witness_bits >> (8 * i));

    voleith_transcript_init(t, lambda, VOLEITH_FS_H3);
    if (header_len > 0)
        voleith_transcript_absorb(t, header, header_len);
    voleith_transcript_absorb(t, len_le, sizeof(len_le));
}

void
voleith_fs_root_seed_absorb_bits(voleith_transcript_t *t,
                                 const uint8_t *witness, size_t bits)
{
    size_t full = bits / 8;
    unsigned int rem = (unsigned int)(bits % 8);

    if (full > 0)
        voleith_transcript_absorb(t, witness, full);
    if (rem != 0) {
        /* The witness is secret: mask the partial byte without branching on
         * its value, and wipe the copy. */
        uint8_t last = (uint8_t)(witness[full] & ((1u << rem) - 1u));

        voleith_transcript_absorb(t, &last, 1);
        voleith_secure_zero(&last, sizeof(last));
    }
}

void
voleith_fs_root_seed_instance(voleith_transcript_t *t, uint64_t instance_bytes)
{
    uint8_t len_le[8];

    for (int i = 0; i < 8; i++)
        len_le[i] = (uint8_t)(instance_bytes >> (8 * i));
    voleith_transcript_absorb(t, len_le, sizeof(len_le));
}

void
voleith_fs_root_seed_finish(voleith_transcript_t *t, const uint8_t *fs_seed,
                            size_t fs_seed_len, const uint8_t *rho,
                            uint8_t *root_seed_out, size_t root_seed_len,
                            uint8_t *iv_pre_out, size_t iv_len,
                            uint8_t *prefix_out, size_t prefix_len)
{
    static const uint8_t zero_rho[32] = {0};
    uint8_t buf[96];
    uint8_t len_le[8];

    assert(root_seed_len <= sizeof(zero_rho));
    assert(root_seed_len + iv_len + prefix_len <= sizeof(buf));
    for (int i = 0; i < 8; i++)
        len_le[i] = (uint8_t)((uint64_t)fs_seed_len >> (8 * i));
    voleith_transcript_absorb(t, len_le, sizeof(len_le));
    if (fs_seed_len > 0)
        voleith_transcript_absorb(t, fs_seed, fs_seed_len);
    voleith_transcript_absorb(t, rho != NULL ? rho : zero_rho, root_seed_len);
    /*
     * S8 (SEC-6): v3 asks for prefix_len extra bytes, a disjoint tail of the
     * same squeeze that yields root_seed || iv_pre.  They become the v3 proof's
     * derived witness prefix (the free-XOR label offset), position-separated
     * from root_seed and iv_pre and exactly as unpredictable as root_seed.  v2
     * passes prefix_len = 0 and is byte-identical to before.
     */
    voleith_transcript_squeeze(t, buf, root_seed_len + iv_len + prefix_len);
    voleith_transcript_clear(t);
    memcpy(root_seed_out, buf, root_seed_len);
    memcpy(iv_pre_out, buf + root_seed_len, iv_len);
    if (prefix_out != NULL && prefix_len > 0)
        memcpy(prefix_out, buf + root_seed_len + iv_len, prefix_len);
    voleith_secure_zero(buf, sizeof(buf));
}

void
voleith_fs_mu(unsigned int lambda, const uint8_t *instance, size_t instance_len,
              const uint8_t *fs_seed, size_t fs_seed_len, uint8_t *mu_out)
{
    voleith_transcript_t t;
    uint8_t len_le[8];

    /*
     * mu = H_2^0( le64(instance_len) || instance || le64(fs_seed_len) ||
     * fs_seed ), 2*lambda bits.  The statement digest voleith binds into the
     * v3 iv (SEC-7 / S9); FAEST v3's mu = H_2^0(pk || msg).  instance is the
     * canonical instance bytes H_3 absorbs (bit-packed on GF(2), one byte per
     * GF(2^8) element, two little-endian bytes per GF(2^16) element),
     * instance_len their byte count.  The lengths are framed so a byte moved
     * between the two fields changes mu.
     */
    voleith_transcript_init(&t, lambda, VOLEITH_FS_H2_0);
    for (int i = 0; i < 8; i++)
        len_le[i] = (uint8_t)((uint64_t)instance_len >> (8 * i));
    voleith_transcript_absorb(&t, len_le, sizeof(len_le));
    if (instance != NULL && instance_len > 0)
        voleith_transcript_absorb(&t, instance, instance_len);
    for (int i = 0; i < 8; i++)
        len_le[i] = (uint8_t)((uint64_t)fs_seed_len >> (8 * i));
    voleith_transcript_absorb(&t, len_le, sizeof(len_le));
    if (fs_seed != NULL && fs_seed_len > 0)
        voleith_transcript_absorb(&t, fs_seed, fs_seed_len);
    voleith_transcript_squeeze(&t, mu_out, 2u * (lambda / 8u));
    voleith_transcript_clear(&t);
}

void
voleith_fs_iv(unsigned int lambda, const uint8_t *iv_pre, size_t iv_len,
              const uint8_t *mu, size_t mu_len, uint8_t *iv_out)
{
    uint8_t buf[96];

    if (mu == NULL || mu_len == 0) {
        /* v2, and FAEST v2: iv = H_4(iv_pre). */
        voleith_fs_hash(lambda, VOLEITH_FS_H4, iv_pre, iv_len, iv_out, iv_len);
        return;
    }
    /*
     * v3 (SEC-7 / S9): iv = H_4(iv_pre || mu), binding the statement digest
     * into the GGM tree leaf commitments, as FAEST v3.  iv_len + mu_len =
     * lambda/8 + 2*lambda/8 <= 96 for every defined set.  iv_pre and mu are
     * public, so buf needs no wipe.
     */
    assert(iv_len + mu_len <= sizeof(buf));
    memcpy(buf, iv_pre, iv_len);
    memcpy(buf + iv_len, mu, mu_len);
    voleith_fs_hash(lambda, VOLEITH_FS_H4, buf, iv_len + mu_len, iv_out,
                    iv_len);
}

int
voleith_fs_iv_is_public_seed(unsigned int lambda, const uint8_t *header,
                             size_t header_len, const uint8_t *fs_seed,
                             size_t fs_seed_len, const uint8_t *iv,
                             size_t iv_len)
{
    uint8_t buf[64];
    size_t nb = lambda / 8;
    voleith_transcript_t t;
    int match;

    if (iv == NULL || iv_len == 0 || nb + iv_len > sizeof(buf))
        return 0;

    voleith_transcript_init(&t, lambda, VOLEITH_FS_H3);
    if (header != NULL && header_len > 0)
        voleith_transcript_absorb(&t, header, header_len);
    if (fs_seed != NULL && fs_seed_len > 0)
        voleith_transcript_absorb(&t, fs_seed, fs_seed_len);
    voleith_transcript_squeeze(&t, buf, nb + iv_len);
    voleith_transcript_clear(&t);

    match = (voleith_const_memcmp(buf + nb, iv, iv_len) == 0);
    /* buf[0..nb) is the root seed of the proof under test when it matches. */
    voleith_secure_zero(buf, sizeof(buf));
    return match;
}
