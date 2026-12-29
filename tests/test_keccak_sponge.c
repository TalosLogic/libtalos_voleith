/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * test_keccak_sponge.c - FIPS 202 sponge (SHAKE / SHA-3) circuit.
 *
 * Two layers of validation:
 *  1. Clear-domain KATs: build the sponge circuit + witness, evaluate it, and
 *     compare the digest wires to the expected output.  The six "abc" vectors
 *     are the published NIST FIPS 202 digests; the multi-block and multi-squeeze
 *     cases use ichor's SHAKE as the live oracle.
 *  2. Degree-16 proof round trip: prove / verify the full sponge (every
 *     permutation carries its own degree-16 round-match) and confirm qs_degree
 *     is 16, a valid witness recovers the same a_0, and a tampered committed
 *     state is rejected.  The QS harness mirrors test_keccak_proof.c.
 */

#include "keccak_sponge_circuit.h"
#include "circuit.h"
#include "qs_degree.h" /* VOLEITH_QS_COEFFS_MAX */
#include "prover.h"
#include "verifier.h"
#include "gf2x.h"

#include <ichor/hash.h>

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int test_count = 0;
static int pass_count = 0;

static void
check(const char *name, int cond)
{
    test_count++;
    if (cond)
        pass_count++;
    else
        printf("  FAIL: %s\n", name);
}

/* ---- published NIST FIPS 202 digests of the message "abc" ---- */
static const uint8_t ABC[3] = {'a', 'b', 'c'};

static const uint8_t SHA3_224_ABC[28] = {
    0xe6, 0x42, 0x82, 0x4c, 0x3f, 0x8c, 0xf2, 0x4a, 0xd0, 0x92,
    0x34, 0xee, 0x7d, 0x3c, 0x76, 0x6f, 0xc9, 0xa3, 0xa5, 0x16,
    0x8d, 0x0c, 0x94, 0xad, 0x73, 0xb4, 0x6f, 0xdf};
static const uint8_t SHA3_256_ABC[32] = {
    0x3a, 0x98, 0x5d, 0xa7, 0x4f, 0xe2, 0x25, 0xb2, 0x04, 0x5c, 0x17,
    0x2d, 0x6b, 0xd3, 0x90, 0xbd, 0x85, 0x5f, 0x08, 0x6e, 0x3e, 0x9d,
    0x52, 0x5b, 0x46, 0xbf, 0xe2, 0x45, 0x11, 0x43, 0x15, 0x32};
static const uint8_t SHA3_384_ABC[48] = {
    0xec, 0x01, 0x49, 0x82, 0x88, 0x51, 0x6f, 0xc9, 0x26, 0x45, 0x9f, 0x58,
    0xe2, 0xc6, 0xad, 0x8d, 0xf9, 0xb4, 0x73, 0xcb, 0x0f, 0xc0, 0x8c, 0x25,
    0x96, 0xda, 0x7c, 0xf0, 0xe4, 0x9b, 0xe4, 0xb2, 0x98, 0xd8, 0x8c, 0xea,
    0x92, 0x7a, 0xc7, 0xf5, 0x39, 0xf1, 0xed, 0xf2, 0x28, 0x37, 0x6d, 0x25};
static const uint8_t SHA3_512_ABC[64] = {
    0xb7, 0x51, 0x85, 0x0b, 0x1a, 0x57, 0x16, 0x8a, 0x56, 0x93, 0xcd,
    0x92, 0x4b, 0x6b, 0x09, 0x6e, 0x08, 0xf6, 0x21, 0x82, 0x74, 0x44,
    0xf7, 0x0d, 0x88, 0x4f, 0x5d, 0x02, 0x40, 0xd2, 0x71, 0x2e, 0x10,
    0xe1, 0x16, 0xe9, 0x19, 0x2a, 0xf3, 0xc9, 0x1a, 0x7e, 0xc5, 0x76,
    0x47, 0xe3, 0x93, 0x40, 0x57, 0x34, 0x0b, 0x4c, 0xf4, 0x08, 0xd5,
    0xa5, 0x65, 0x92, 0xf8, 0x27, 0x4e, 0xec, 0x53, 0xf0};
static const uint8_t SHAKE128_ABC32[32] = {
    0x58, 0x81, 0x09, 0x2d, 0xd8, 0x18, 0xbf, 0x5c, 0xf8, 0xa3, 0xdd,
    0xb7, 0x93, 0xfb, 0xcb, 0xa7, 0x40, 0x97, 0xd5, 0xc5, 0x26, 0xa6,
    0xd3, 0x5f, 0x97, 0xb8, 0x33, 0x51, 0x94, 0x0f, 0x2c, 0xc8};
static const uint8_t SHAKE256_ABC64[64] = {
    0x48, 0x33, 0x66, 0x60, 0x13, 0x60, 0xa8, 0x77, 0x1c, 0x68, 0x63,
    0x08, 0x0c, 0xc4, 0x11, 0x4d, 0x8d, 0xb4, 0x45, 0x30, 0xf8, 0xf1,
    0xe1, 0xee, 0x4f, 0x94, 0xea, 0x37, 0xe7, 0x8b, 0x57, 0x39, 0xd5,
    0xa1, 0x5b, 0xef, 0x18, 0x6a, 0x53, 0x86, 0xc7, 0x57, 0x44, 0xc0,
    0x52, 0x7e, 0x1f, 0xaa, 0x9f, 0x87, 0x26, 0xe4, 0x62, 0xa1, 0x2a,
    0x4f, 0xeb, 0x06, 0xbd, 0x88, 0x01, 0xe7, 0x51, 0xe4};

/*
 * Build the sponge circuit + witness for (fn, msg, out_len), evaluate it in the
 * clear, and confirm the digest wires equal `expected`.
 */
static void
kat_clear(const char *name, voleith_keccak_fn_t fn, const uint8_t *msg,
          size_t msg_len, const uint8_t *expected, size_t out_len)
{
    voleith_circuit_t *c = voleith_circuit_new();
    size_t msg_bits = msg_len * 8u;
    size_t out_bits = out_len * 8u;
    voleith_wire_id *msg_w =
        (msg_bits ? malloc(msg_bits * sizeof(voleith_wire_id)) : NULL);
    voleith_wire_id *out_w = malloc(out_bits * sizeof(voleith_wire_id));
    size_t wbytes = voleith_keccak_sponge_witness_bytes(fn, msg_bits, out_bits);
    uint8_t *witness = calloc(wbytes ? wbytes : 1u, 1);
    uint8_t *digest = calloc(out_len, 1);
    uint8_t *wire_vals = NULL;
    size_t wc;
    int ok;

    if (!c || (msg_bits && !msg_w) || !out_w || !witness || !digest) {
        check(name, 0);
        goto out;
    }
    for (size_t i = 0; i < msg_bits; i++)
        msg_w[i] = voleith_circuit_add_witness(c);
    voleith_keccak_sponge_circuit(c, fn, msg_w, msg_bits, out_w, out_bits);
    if (!voleith_circuit_ok(c)) {
        check(name, 0);
        goto out;
    }

    voleith_keccak_sponge_build_witness(fn, msg, msg_bits, out_bits, witness);

    wc = voleith_circuit_wire_count(c);
    wire_vals = calloc((wc + 7u) / 8u, 1);
    {
        uint8_t instance[1] = {0};
        ok = (wire_vals &&
              voleith_circuit_eval(c, witness, instance, wire_vals) == 1);
    }
    if (!ok) {
        check(name, 0);
        goto out;
    }
    for (size_t b = 0; b < out_bits; b++) {
        voleith_wire_id w = out_w[b];
        unsigned int bit = (wire_vals[w >> 3] >> (w & 7u)) & 1u;
        digest[b >> 3] |= (uint8_t)(bit << (b & 7u));
    }
    ok = (memcmp(digest, expected, out_len) == 0);
    check(name, ok);

out:
    voleith_circuit_free(c);
    free(msg_w);
    free(out_w);
    free(witness);
    free(digest);
    free(wire_vals);
}

/* Clear-domain check with ichor SHAKE as the live oracle. */
static void
kat_clear_shake_oracle(const char *name, voleith_keccak_fn_t fn,
                       const uint8_t *msg, size_t msg_len, size_t out_len)
{
    uint8_t *expected = malloc(out_len);
    ichor_hash_ctx_t ctx;

    if (!expected) {
        check(name, 0);
        return;
    }
    if (fn == VOLEITH_KECCAK_SHAKE128) {
        ichor_shake128_init(&ctx);
        ichor_shake128_absorb(&ctx, msg, msg_len);
        ichor_shake128_squeeze(&ctx, expected, out_len);
    } else {
        ichor_shake256_init(&ctx);
        ichor_shake256_absorb(&ctx, msg, msg_len);
        ichor_shake256_squeeze(&ctx, expected, out_len);
    }
    kat_clear(name, fn, msg, msg_len, expected, out_len);
    free(expected);
}

static uint64_t rng_state = 0x2545f4914f6cdd1dULL;

static void
fill(uint8_t *b, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        rng_state = rng_state * 6364136223846793005ULL + 1442695040888963407ULL;
        b[i] = (uint8_t)(rng_state >> 56);
    }
}

static void
field_mul(unsigned int lambda, const uint8_t *a, const uint8_t *b, uint8_t *r)
{
    size_t lb = lambda / 8u;
    uint64_t red = (lambda == 256) ? 0x425u : 0x87u;
    gf2x_t ga, gb, gm, gr;

    voleith_gf2x_load_bytes(&ga, a, lb);
    voleith_gf2x_load_bytes(&gb, b, lb);
    voleith_gf2x_zero(&gm);
    voleith_gf2x_setbit(&gm, lambda);
    for (unsigned int k = 0; k < 12u; k++)
        if ((red >> k) & 1u)
            voleith_gf2x_setbit(&gm, k);
    voleith_gf2x_mulmod(&gr, &ga, &gb, &gm);
    voleith_gf2x_store_bytes(&gr, r, lb);
}

/*
 * Full degree-16 proof round trip for one sponge instance.  Mirrors
 * test_keccak_proof.c: synthesize the VOLE directly, prove / verify, and check
 * qs_degree, a_0 agreement, and tampered-state rejection.
 */
static void
proof_roundtrip(const char *tag, voleith_keccak_fn_t fn, const uint8_t *msg,
                size_t msg_len, size_t out_len, unsigned int lambda)
{
    unsigned int nb = lambda / 8u;
    char name[96];
    voleith_circuit_t *c = voleith_circuit_new();
    size_t msg_bits = msg_len * 8u;
    size_t out_bits = out_len * 8u;
    voleith_wire_id *msg_w =
        (msg_bits ? malloc(msg_bits * sizeof(voleith_wire_id)) : NULL);
    voleith_wire_id *out_w = malloc(out_bits * sizeof(voleith_wire_id));
    size_t ell, ell_bytes, n_cbits;
    unsigned int d, nmask;
    uint8_t *witness, *u, *delta, *chall_2, *Vd, *Qd, *ubar, *vbar, *qbar,
        *d_out;
    const uint8_t **Vc, **Qc;
    uint8_t a_buf[VOLEITH_QS_COEFFS_MAX][32];
    uint8_t a0_v[32];
    uint8_t *a_out[VOLEITH_QS_COEFFS_MAX];
    const uint8_t *a_in[VOLEITH_QS_COEFFS_MAX];
    size_t first_committed;
    uint8_t instance[1] = {0};
    int pr, vr;

    if (!c || (msg_bits && !msg_w) || !out_w)
        goto fail;
    for (size_t i = 0; i < msg_bits; i++)
        msg_w[i] = voleith_circuit_add_witness(c);
    voleith_keccak_sponge_circuit(c, fn, msg_w, msg_bits, out_w, out_bits);
    if (!voleith_circuit_ok(c))
        goto fail;

    d = voleith_circuit_qs_degree(c);
    ell = voleith_qs_ell(c);
    n_cbits = ell;
    ell_bytes = (ell + 7u) / 8u;
    nmask = d + 3u;

    snprintf(name, sizeof(name), "%s lambda=%u: qs_degree==16", tag, lambda);
    check(name, d == 16u);

    witness = calloc(ell_bytes, 1);
    u = calloc(ell_bytes, 1);
    delta = calloc(1, nb);
    chall_2 = calloc(1, 3u * nb + 8u);
    Vd = calloc(n_cbits, nb);
    Qd = calloc(n_cbits, nb);
    Vc = calloc(n_cbits, sizeof(*Vc));
    Qc = calloc(n_cbits, sizeof(*Qc));
    ubar = calloc(nmask, nb);
    vbar = calloc(nmask, nb);
    qbar = calloc(nmask, nb);
    d_out = calloc(ell_bytes, 1);
    if (!witness || !u || !delta || !chall_2 || !Vd || !Qd || !Vc || !Qc ||
        !ubar || !vbar || !qbar || !d_out)
        goto fail;

    for (unsigned int i = 0; i <= d; i++) {
        a_out[i] = a_buf[i];
        a_in[i] = (i == 0) ? NULL : a_buf[i];
    }

    voleith_keccak_sponge_build_witness(fn, msg, msg_bits, out_bits, witness);

    fill(u, ell_bytes);
    fill(delta, nb);
    fill(chall_2, 3u * nb + 8u);
    fill(Vd, n_cbits * nb);
    fill(ubar, (size_t)nmask * nb);
    fill(vbar, (size_t)nmask * nb);

    for (size_t j = 0; j < n_cbits; j++) {
        unsigned int ub = (u[j >> 3] >> (j & 7u)) & 1u;
        Vc[j] = Vd + j * nb;
        Qc[j] = Qd + j * nb;
        for (unsigned int k = 0; k < nb; k++)
            Qd[j * nb + k] = Vd[j * nb + k] ^ (uint8_t)(ub ? delta[k] : 0u);
    }
    for (size_t m = 0; m < nmask; m++) {
        uint8_t prod[32];
        field_mul(lambda, ubar + m * nb, delta, prod);
        for (unsigned int k = 0; k < nb; k++)
            qbar[m * nb + k] = vbar[m * nb + k] ^ prod[k];
    }

    pr = voleith_qs_prove_crt(c, witness, instance, lambda, u, Vc, ubar, vbar,
                              chall_2, d_out, a_out);
    vr = voleith_qs_verify_crt(c, instance, lambda, Qc, d_out, qbar, delta,
                               chall_2, a_in, a0_v);
    snprintf(name, sizeof(name), "%s lambda=%u: prove/verify ok", tag, lambda);
    check(name, pr == 0 && vr == 0);
    snprintf(name, sizeof(name), "%s lambda=%u: a0 matches", tag, lambda);
    check(name, pr == 0 && vr == 0 && memcmp(a_buf[0], a0_v, nb) == 0);

    /* Tamper the first committed state bit (just past the message bytes, an
     * invalid Keccak execution): the round-match breaks, so a_0 diverges. */
    first_committed = msg_bits / 8u;
    witness[first_committed] ^= 0x01u;
    pr = voleith_qs_prove_crt(c, witness, instance, lambda, u, Vc, ubar, vbar,
                              chall_2, d_out, a_out);
    vr = voleith_qs_verify_crt(c, instance, lambda, Qc, d_out, qbar, delta,
                               chall_2, a_in, a0_v);
    snprintf(name, sizeof(name), "%s lambda=%u: tampered state rejected", tag,
             lambda);
    check(name, pr != 0 || vr != 0 || memcmp(a_buf[0], a0_v, nb) != 0);
    witness[first_committed] ^= 0x01u;

    free(witness);
    free(u);
    free(delta);
    free(chall_2);
    free(Vd);
    free(Qd);
    free(Vc);
    free(Qc);
    free(ubar);
    free(vbar);
    free(qbar);
    free(d_out);
    voleith_circuit_free(c);
    free(msg_w);
    free(out_w);
    return;

fail:
    check("proof_roundtrip setup", 0);
    voleith_circuit_free(c);
    free(msg_w);
    free(out_w);
}

int
main(void)
{
    uint8_t big[200];

    printf("test_keccak_sponge: FIPS 202 SHAKE / SHA-3 circuit\n");

    /* Clear-domain KATs: the six FIPS 202 functions on "abc". */
    kat_clear("SHA3-224(abc)", VOLEITH_KECCAK_SHA3_224, ABC, 3, SHA3_224_ABC,
              28);
    kat_clear("SHA3-256(abc)", VOLEITH_KECCAK_SHA3_256, ABC, 3, SHA3_256_ABC,
              32);
    kat_clear("SHA3-384(abc)", VOLEITH_KECCAK_SHA3_384, ABC, 3, SHA3_384_ABC,
              48);
    kat_clear("SHA3-512(abc)", VOLEITH_KECCAK_SHA3_512, ABC, 3, SHA3_512_ABC,
              64);
    kat_clear("SHAKE128(abc,32)", VOLEITH_KECCAK_SHAKE128, ABC, 3,
              SHAKE128_ABC32, 32);
    kat_clear("SHAKE256(abc,64)", VOLEITH_KECCAK_SHAKE256, ABC, 3,
              SHAKE256_ABC64, 64);

    /* Multi-block absorb (200-byte message > rate 136) via ichor oracle. */
    for (unsigned int i = 0; i < 200; i++)
        big[i] = (uint8_t)i;
    kat_clear_shake_oracle("SHAKE256(200B,64) multi-block",
                           VOLEITH_KECCAK_SHAKE256, big, 200, 64);

    /* Multi-squeeze (400-byte output > rate 168) via ichor oracle. */
    kat_clear_shake_oracle("SHAKE128(abc,400) multi-squeeze",
                           VOLEITH_KECCAK_SHAKE128, ABC, 3, 400);

    /* Degree-16 proof round trips. */
    proof_roundtrip("SHA3-256(abc)", VOLEITH_KECCAK_SHA3_256, ABC, 3, 32, 128);
    proof_roundtrip("SHA3-256(abc)", VOLEITH_KECCAK_SHA3_256, ABC, 3, 32, 256);
    proof_roundtrip("SHAKE256(abc,64)", VOLEITH_KECCAK_SHAKE256, ABC, 3, 64,
                    128);

    printf("  %d / %d passed\n", pass_count, test_count);
    return (pass_count == test_count) ? 0 : 1;
}
