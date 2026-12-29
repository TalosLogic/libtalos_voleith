/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * test_aes_witness_sbox.c - the GF(2^8) AES witness builders after the
 * removal of their secret-dependent paths.
 *
 * The norm-form builder inverted the S-box input with a loop that returned
 * at once for a zero byte (254 multiplications otherwise) and found the
 * norm nibble with a search that stopped at the match; the degree-7 builder
 * looked the S-box up in a 256-byte table indexed by the state; the CMAC
 * subkey doubling selected its constant with a conditional on a key-derived
 * bit.  The state depends on the key, so the builders' time (norm) or
 * memory accesses (degree 7) depended on the secret.  They now use the
 * fixed inversion chain voleith_gf8_inv, a bit extraction for the nibble, a
 * computed S-box and a mask.
 *
 * None of that may change a witness byte.  For AES-128 and AES-256 in both
 * forms, on keys that put every byte value 0..255 at a first-round S-box
 * input and on pseudo-random keys and plaintexts, the test requires:
 *   1. the ciphertext equals the AES primitive's (ichor);
 *   2. the witness satisfies the circuit (which checks every S-box output
 *      and, in the norm form, every norm nibble of the witness);
 *   3. a digest of all witness and ciphertext bytes equals the value
 *      recorded from the builders before the change.
 * For CMAC in both forms: the RFC 4493 tags (both subkeys, so both values
 * of the doubling bit), and the recorded digest over more keys and lengths.
 * For voleith_aes_d7_gf8_solve_pair: the recorded digest.
 *
 * Timing is not tested here; the dudect targets
 * voleith_aes128_norm_gf8_build_witness and
 * voleith_aes128_d7_gf8_build_witness do that (tools/dudect).
 *
 * The recorded digests can be printed again by building this file with
 * -DVOLEITH_TEST_PRINT_KAT.
 */

#include "aes.h"
#include "aes_cmac_d7_gf8_circuit.h"
#include "aes_cmac_norm_gf8_circuit.h"
#include "aes_d7_gf8_circuit.h"
#include "aes_norm_gf8_circuit.h"
#include "gf8_circuit.h"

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
        printf("FAIL: %s\n", name);
}

/* FNV-1a, 64 bits: a digest of the bytes, not a security function. */
static uint64_t
fnv(uint64_t h, const uint8_t *p, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        h ^= p[i];
        h *= 0x100000001b3ull;
    }
    return h;
}

#define FNV_INIT 0xcbf29ce484222325ull

static uint64_t g_rng;

static uint8_t
rnd(void)
{
    g_rng ^= g_rng << 13;
    g_rng ^= g_rng >> 7;
    g_rng ^= g_rng << 17;
    return (uint8_t)(g_rng >> 24);
}

/* Digests recorded from the builders at 4f51723, before the change. */
#define KAT_NORM_128 0x71af589d0f2b8b54ull
#define KAT_NORM_256 0x5451bd5fcc4c7913ull
#define KAT_D7_128 0x6e17c50f65bf4770ull
#define KAT_D7_256 0x176e9035b706140full
#define KAT_CMAC_NORM 0xef0e2a90ce006542ull
#define KAT_CMAC_D7 0x30c02940d705bbffull
#define KAT_SOLVE_PAIR 0xdb22270b81be9c80ull

static void
kat(const char *name, uint64_t got, uint64_t want)
{
#ifdef VOLEITH_TEST_PRINT_KAT
    (void)want;
    printf("KAT %s 0x%016llxull\n", name, (unsigned long long)got);
    check(name, 1);
#else
    check(name, got == want);
#endif
}

#define N_CASES 64 /* 16 covering every byte value, 48 pseudo-random */

/*
 * Case j of a builder: key and plaintext.  For j < 16 the first-round
 * S-box inputs, plaintext ^ key[0..15], are the bytes 16j .. 16j + 15, so
 * the sixteen cases put every byte value, zero included, through the
 * S-box and the nibble code.
 */
static void
make_case(int j, unsigned int key_bytes, uint8_t key[32], uint8_t pt[16])
{
    for (unsigned int i = 0; i < key_bytes; i++)
        key[i] = rnd();
    for (int i = 0; i < 16; i++)
        pt[i] = (j < 16) ? (uint8_t)(key[i] ^ (uint8_t)(16 * j + i)) : rnd();
}

/* form 0: norm, 1: degree 7. */
static void
test_block(int form, unsigned int key_bytes, uint64_t want)
{
    uint8_t key[32], pt[16], ct[16], ref[16], inst[32];
    uint8_t wit[512];
    voleith_gf8_wire_id kw[32], pw[16], ow[16];
    voleith_gf8_circuit_t *c = voleith_gf8_circuit_new();
    uint8_t *vals = NULL;
    uint64_t h = FNV_INIT;
    int ct_ok = 1, sat_ok = 1;
    size_t wbytes;
    char name[128], tag[32];

    snprintf(tag, sizeof(tag), "AES-%u %s", key_bytes * 8u,
             form ? "degree 7" : "norm");
    if (c == NULL) {
        check("circuit allocation", 0);
        return;
    }
    for (unsigned int i = 0; i < key_bytes; i++)
        kw[i] = voleith_gf8_add_witness(c);
    for (int i = 0; i < 16; i++)
        pw[i] = voleith_gf8_add_instance(c);
    if (form == 0 && key_bytes == 16) {
        voleith_aes128_norm_gf8_circuit(c, kw, pw, ow);
        wbytes = VOLEITH_AES128_NORM_GF8_WITNESS_BYTES;
    } else if (form == 0) {
        voleith_aes256_norm_gf8_circuit(c, kw, pw, ow);
        wbytes = VOLEITH_AES256_NORM_GF8_WITNESS_BYTES;
    } else if (key_bytes == 16) {
        voleith_aes128_d7_gf8_circuit(c, kw, pw, ow);
        wbytes = VOLEITH_AES128_D7_GF8_WITNESS_BYTES;
    } else {
        voleith_aes256_d7_gf8_circuit(c, kw, pw, ow);
        wbytes = VOLEITH_AES256_D7_GF8_WITNESS_BYTES;
    }
    for (int i = 0; i < 16; i++)
        voleith_gf8_assert_equal(c, ow[i], voleith_gf8_add_instance(c));
    snprintf(name, sizeof(name), "%s: circuit has the builder's witness size",
             tag);
    check(name, voleith_gf8_circuit_witness_count(c) == wbytes &&
                    wbytes <= sizeof(wit));
    vals = malloc(voleith_gf8_circuit_wire_count(c));
    if (vals == NULL || wbytes > sizeof(wit)) {
        check("allocation", 0);
        goto done;
    }

    g_rng = 0x9E3779B97F4A7C15ull + 1000u * key_bytes + (unsigned int)form;
    for (int j = 0; j < N_CASES; j++) {
        voleith_aes_ctx_t actx;

        make_case(j, key_bytes, key, pt);
        memset(wit, 0, sizeof(wit));
        memset(ct, 0, sizeof(ct));
        if (form == 0 && key_bytes == 16)
            voleith_aes128_norm_gf8_build_witness(key, pt, wit, ct);
        else if (form == 0)
            voleith_aes256_norm_gf8_build_witness(key, pt, wit, ct);
        else if (key_bytes == 16)
            voleith_aes128_d7_gf8_build_witness(key, pt, wit, ct);
        else
            voleith_aes256_d7_gf8_build_witness(key, pt, wit, ct);

        if (voleith_aes_key_expand(&actx, key, (int)key_bytes * 8) != 0)
            ct_ok = 0;
        voleith_aes_encrypt(&actx, ref, pt);
        voleith_aes_ctx_clear(&actx);
        if (memcmp(ref, ct, 16) != 0)
            ct_ok = 0;

        memcpy(inst, pt, 16);
        memcpy(inst + 16, ct, 16);
        if (voleith_gf8_circuit_eval(c, wit, inst, vals) != 1)
            sat_ok = 0;

        h = fnv(h, wit, wbytes);
        h = fnv(h, ct, 16);
    }
    snprintf(name, sizeof(name), "%s: %d ciphertexts equal the AES primitive",
             tag, N_CASES);
    check(name, ct_ok);
    snprintf(name, sizeof(name), "%s: %d witnesses satisfy the circuit", tag,
             N_CASES);
    check(name, sat_ok);
    snprintf(name, sizeof(name), "%s: witness bytes unchanged (digest)", tag);
    kat(name, h, want);

    /* A witness with one byte changed is refused: the circuit check above
     * is not vacuous. */
    wit[wbytes - 1u] ^= 0x01;
    snprintf(name, sizeof(name), "%s: a changed witness is refused", tag);
    check(name, voleith_gf8_circuit_eval(c, wit, inst, vals) == 0);

done:
    free(vals);
    voleith_gf8_circuit_free(c);
}

/* RFC 4493, section 4: AES-128 key, the message and four tags. */
static const uint8_t rfc_key[16] = {0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae,
                                    0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88,
                                    0x09, 0xcf, 0x4f, 0x3c};
static const uint8_t rfc_msg[64] = {
    0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e,
    0x11, 0x73, 0x93, 0x17, 0x2a, 0xae, 0x2d, 0x8a, 0x57, 0x1e, 0x03,
    0xac, 0x9c, 0x9e, 0xb7, 0x6f, 0xac, 0x45, 0xaf, 0x8e, 0x51, 0x30,
    0xc8, 0x1c, 0x46, 0xa3, 0x5c, 0xe4, 0x11, 0xe5, 0xfb, 0xc1, 0x19,
    0x1a, 0x0a, 0x52, 0xef, 0xf6, 0x9f, 0x24, 0x45, 0xdf, 0x4f, 0x9b,
    0x17, 0xad, 0x2b, 0x41, 0x7b, 0xe6, 0x6c, 0x37, 0x10};
static const size_t rfc_len[4] = {0, 16, 40, 64};
static const uint8_t rfc_tag[4][16] = {
    {0xbb, 0x1d, 0x69, 0x29, 0xe9, 0x59, 0x37, 0x28, 0x7f, 0xa3, 0x7d, 0x12,
     0x9b, 0x75, 0x67, 0x46},
    {0x07, 0x0a, 0x16, 0xb4, 0x6b, 0x4d, 0x41, 0x44, 0xf7, 0x9b, 0xdd, 0x9d,
     0xd0, 0x4a, 0x28, 0x7c},
    {0xdf, 0xa6, 0x67, 0x47, 0xde, 0x9a, 0xe6, 0x30, 0x30, 0xca, 0x32, 0x61,
     0x14, 0x97, 0xc8, 0x27},
    {0x51, 0xf0, 0xbe, 0xbf, 0x7e, 0x3b, 0x9d, 0x92, 0xfc, 0x49, 0x74, 0x17,
     0x79, 0x36, 0x3c, 0xfe}};

static void
cmac_build(int form, const uint8_t *key, size_t key_bytes, const uint8_t *msg,
           size_t len, uint8_t *wit, uint8_t tag[16])
{
    if (form == 0)
        voleith_aes_cmac_norm_gf8_build_witness(key, key_bytes, msg, len, wit,
                                                tag);
    else
        voleith_aes_cmac_d7_gf8_build_witness(key, key_bytes, msg, len, wit,
                                              tag);
}

static size_t
cmac_wbytes(int form, size_t key_bytes, size_t len)
{
    return form == 0 ? voleith_aes_cmac_norm_gf8_witness_bytes(key_bytes, len)
                     : voleith_aes_cmac_d7_gf8_witness_bytes(key_bytes, len);
}

static void
test_cmac(int form, uint64_t want)
{
    static const size_t lens[8] = {0, 1, 15, 16, 17, 32, 40, 64};
    static uint8_t wit[8192];
    uint8_t key[32], msg[64], tag[16];
    uint64_t h = FNV_INIT;
    int rfc_ok = 1, size_ok = 1;
    char name[128];
    const char *fn = form ? "CMAC degree 7" : "CMAC norm";

    for (int v = 0; v < 4; v++) {
        memset(tag, 0, sizeof(tag));
        if (cmac_wbytes(form, 16, rfc_len[v]) > sizeof(wit)) {
            size_ok = 0;
            continue;
        }
        cmac_build(form, rfc_key, 16, rfc_msg, rfc_len[v], wit, tag);
        if (memcmp(tag, rfc_tag[v], 16) != 0)
            rfc_ok = 0;
    }
    snprintf(name, sizeof(name), "%s: the four RFC 4493 tags", fn);
    check(name, rfc_ok && size_ok);

    g_rng = 0xD1B54A32D192ED03ull + (unsigned int)form;
    for (size_t kb = 16; kb <= 32; kb += 16)
        for (int li = 0; li < 8; li++)
            for (int rep = 0; rep < 4; rep++) {
                size_t wb = cmac_wbytes(form, kb, lens[li]);

                for (size_t i = 0; i < kb; i++)
                    key[i] = rnd();
                for (size_t i = 0; i < lens[li]; i++)
                    msg[i] = rnd();
                if (wb > sizeof(wit)) {
                    size_ok = 0;
                    continue;
                }
                memset(wit, 0, wb);
                cmac_build(form, key, kb, msg, lens[li], wit, tag);
                h = fnv(h, wit, wb);
                h = fnv(h, tag, 16);
            }
    snprintf(name, sizeof(name), "%s: witness sizes fit", fn);
    check(name, size_ok);
    snprintf(name, sizeof(name), "%s: witness bytes unchanged (digest)", fn);
    kat(name, h, want);
}

static void
test_solve_pair(void)
{
    uint8_t in[16], k[16], out[16];
    uint64_t h = FNV_INIT;

    g_rng = 0xA24BAED4963EE407ull;
    for (int j = 0; j < 64; j++) {
        for (int i = 0; i < 16; i++) {
            in[i] = (j < 16) ? (uint8_t)(16 * j + i) : rnd();
            k[i] = rnd();
        }
        voleith_aes_d7_gf8_solve_pair(in, k, out);
        h = fnv(h, out, 16);
    }
    kat("voleith_aes_d7_gf8_solve_pair: output unchanged (digest)", h,
        KAT_SOLVE_PAIR);
}

int
main(void)
{
    printf("=== GF(2^8) AES witness builders: computed S-box ===\n");

    test_block(0, 16, KAT_NORM_128);
    test_block(0, 32, KAT_NORM_256);
    test_block(1, 16, KAT_D7_128);
    test_block(1, 32, KAT_D7_256);
    test_cmac(0, KAT_CMAC_NORM);
    test_cmac(1, KAT_CMAC_D7);
    test_solve_pair();

    printf("%d/%d tests passed\n", pass_count, test_count);
    return pass_count == test_count ? 0 : 1;
}
