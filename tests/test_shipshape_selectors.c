/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * test_shipshape_selectors.c - the selector list of a registry call (the
 * Shipshape spec 6.5) and the entries that declare a selector: the KDF,
 * whose selector is an integer, the output length.
 *
 * Groups:
 *   A: the byte-string token.  It is a selector form only, and no entry
 *      declares one; where one byte is required it is ERR_LITERAL, as a
 *      four-digit literal was before.
 *   B: the KDF entries parse, lower to the circuit the C builder makes
 *      (same fingerprint), record the selector on the region, and give an
 *      output of the selected length.
 *   C: every way a bracket can be wrong, with its error code.
 *   D: witness generation, prove and verify for the KDF in norm (v2 set)
 *      and d7 (v3 set), with the derived bytes as the public instance.
 */

#include "gf8_circuit_fingerprint.h"
#include "gf8_proof.h"
#include "kdf_ctr_cmac_d7_gf8_circuit.h"
#include "kdf_ctr_cmac_norm_gf8_circuit.h"
#include "shipshape.h"
#include "shipshape_witness.h"
#include "util.h"

#include <stddef.h>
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
    if (cond) {
        pass_count++;
    } else {
        printf("  FAIL: %s\n", name);
    }
}

#define HDR                                                                    \
    ".shipshape 2\n"                                                           \
    "field GF(2^8) irreducible 0x11B\n"                                        \
    "stdlib crypto-v1\n"

#define KDF "stdlib/crypto/kdf/ctr_cmac_aes_"

#define SRC_CAP 2048u
#define FP_BYTES VOLEITH_GF8_CIRCUIT_FINGERPRINT_BYTES

static const uint8_t FS_SEED[16] = {0x21, 0x22, 0x23, 0x24, 0x25, 0x26,
                                    0x27, 0x28, 0x29, 0x2A, 0x2B, 0x2C,
                                    0x2D, 0x2E, 0x2F, 0x30};
static const uint8_t PROVER_SEED[32] = "test_shipshape_selectors.......";

/* Parse `src` and return the parser's code (the result is freed). */
static int
parse_rc(const char *src)
{
    voleith_shipshape_parsed_t p;
    int r = voleith_shipshape_parse_buffer(&p, src, 0, NULL);

    voleith_shipshape_parsed_free(&p);
    return r;
}

static void
fill_pattern(uint8_t *buf, size_t len, uint8_t seed)
{
    size_t i;

    for (i = 0; i < len; i++)
        buf[i] = (uint8_t)((i * 11u + seed * 17u + 0x3Cu) & 0xff);
}

/* ================================================================
 * Group A: the byte-string token.
 * ================================================================ */

static void
test_bytes_token(void)
{
    check("A: CONST with a two-byte literal => LITERAL",
          parse_rc(HDR "CONST 0x1234 -> %c\n") ==
              VOLEITH_SHIPSHAPE_ERR_LITERAL);
    check("A: ADD_CONST with a two-byte literal => LITERAL",
          parse_rc(HDR "WITNESS -> %a : byte\n"
                       "ADD_CONST %a 0x1234 -> %b\n") ==
              VOLEITH_SHIPSHAPE_ERR_LITERAL);
    check("A: a literal with an odd number of digits => LITERAL",
          parse_rc(HDR "CONST 0x123 -> %c\n") == VOLEITH_SHIPSHAPE_ERR_LITERAL);
    check("A: an odd byte string as a selector => LITERAL",
          parse_rc(HDR "WITNESS -> %key   : byte[16]\n"
                       "WITNESS -> %fixed : byte[4]\n" KDF
                       "128_norm[0x00112](%key, %fixed) -> %o\n") ==
              VOLEITH_SHIPSHAPE_ERR_LITERAL);
    check("A: a byte string glued to a letter => LITERAL",
          parse_rc(HDR "WITNESS -> %key   : byte[16]\n"
                       "WITNESS -> %fixed : byte[4]\n" KDF
                       "128_norm[0x0011zz](%key, %fixed) -> %o\n") ==
              VOLEITH_SHIPSHAPE_ERR_LITERAL);
    check("A: a well-formed byte string is a selector no entry declares "
          "=> REGISTRY",
          parse_rc(HDR "WITNESS -> %key   : byte[16]\n"
                       "WITNESS -> %fixed : byte[4]\n" KDF
                       "128_norm[0x00112233](%key, %fixed) -> %o\n") ==
              VOLEITH_SHIPSHAPE_ERR_REGISTRY);
    check("A: CONST with a one-byte literal still parses",
          parse_rc(HDR "CONST 0x12 -> %c\n") == 0);
}

/* ================================================================
 * Group B: the KDF entries.
 * ================================================================ */

struct kdf_case {
    const char *name; /* after the KDF prefix */
    unsigned int key_bytes;
    int d7;
};

static const struct kdf_case KDFS[] = {
    {"128_norm", 16, 0},
    {"256_norm", 32, 0},
    {"128_d7", 16, 1},
    {"256_d7", 32, 1},
};

#define N_KDFS (sizeof(KDFS) / sizeof(KDFS[0]))

/* The reference circuit: key and fixed input as witnesses, then the body. */
static voleith_gf8_circuit_t *
kdf_reference(const struct kdf_case *k, unsigned int n, unsigned int len)
{
    voleith_gf8_circuit_t *c = voleith_gf8_circuit_new();
    voleith_gf8_wire_id in[32 + 64], out[64];
    unsigned int i;
    int rc;

    if (c == NULL || n > 64 || len > 64)
        return NULL;
    for (i = 0; i < k->key_bytes + n; i++)
        in[i] = voleith_gf8_add_witness(c);
    if (k->d7)
        rc = voleith_kdf_ctr_cmac_d7_gf8_circuit(
            c, in, k->key_bytes, n > 0 ? in + k->key_bytes : NULL, n, out, len);
    else
        rc = voleith_kdf_ctr_cmac_norm_gf8_circuit(
            c, in, k->key_bytes, n > 0 ? in + k->key_bytes : NULL, n, out, len);
    if (rc != 0) {
        voleith_gf8_circuit_free(c);
        return NULL;
    }
    return c;
}

static void
kdf_parse_case(const struct kdf_case *k, unsigned int n, unsigned int len)
{
    voleith_shipshape_parsed_t p;
    voleith_gf8_circuit_t *ref;
    uint8_t fp_ship[FP_BYTES], fp_ref[FP_BYTES];
    char src[SRC_CAP], want_name[160], label[200];
    int r;

    snprintf(src, sizeof(src),
             HDR "WITNESS -> %%key   : byte[%u]\n"
                 "WITNESS -> %%fixed : byte[%u]\n" KDF
                 "%s[%u](%%key, %%fixed) -> %%okm\n",
             k->key_bytes, n, k->name, len);
    snprintf(want_name, sizeof(want_name), KDF "%s[%u]", k->name, len);

    r = voleith_shipshape_parse_buffer(&p, src, 0, NULL);
    snprintf(label, sizeof(label), "B: kdf %s n=%u len=%u parses", k->name, n,
             len);
    check(label, r == 0 && p.circuit != NULL);
    if (r != 0 || p.circuit == NULL) {
        voleith_shipshape_parsed_free(&p);
        return;
    }

    ref = kdf_reference(k, n, len);
    snprintf(label, sizeof(label),
             "B: kdf %s n=%u len=%u fingerprint == C builder", k->name, n, len);
    check(label, ref != NULL &&
                     voleith_gf8_circuit_fingerprint(p.circuit, fp_ship) == 0 &&
                     voleith_gf8_circuit_fingerprint(ref, fp_ref) == 0 &&
                     memcmp(fp_ship, fp_ref, FP_BYTES) == 0);
    voleith_gf8_circuit_free(ref);

    snprintf(label, sizeof(label), "B: kdf %s len=%u region", k->name, len);
    check(label, p.n_regions == 1 &&
                     strcmp(p.regions[0].name, want_name) == 0 &&
                     p.regions[0].n_sels == 1 &&
                     p.regions[0].sels[0].kind == VOLEITH_SS_SEL_INT &&
                     p.regions[0].sels[0].value == len &&
                     p.regions[0].sels[0].bytes == NULL &&
                     p.regions[0].hash_valid == 0 &&
                     p.regions[0].n_inputs == (size_t)k->key_bytes + n);

    voleith_shipshape_parsed_free(&p);
}

static void
test_kdf_parse(void)
{
    size_t i;

    for (i = 0; i < N_KDFS; i++) {
        /* The freeze-grid points and one off the grid. */
        kdf_parse_case(&KDFS[i], 0, 16);
        kdf_parse_case(&KDFS[i], 12, 17);
        kdf_parse_case(&KDFS[i], 13, 16);
        kdf_parse_case(&KDFS[i], 5, 1);
    }

    /* The output has the selected length: byte[17] adds to it, byte[16]
     * does not (ADD of two vectors needs equal lengths). */
    check("B: the output is byte[len]",
          parse_rc(HDR "WITNESS -> %key   : byte[16]\n"
                       "WITNESS -> %fixed : byte[4]\n"
                       "WITNESS -> %pad   : byte[17]\n" KDF
                       "128_norm[17](%key, %fixed) -> %okm\n"
                       "ADD %okm %pad -> %s\n") == 0);
    check("B: the output is not byte[len - 1]",
          parse_rc(HDR "WITNESS -> %key   : byte[16]\n"
                       "WITNESS -> %fixed : byte[4]\n"
                       "WITNESS -> %pad   : byte[16]\n" KDF
                       "128_norm[17](%key, %fixed) -> %okm\n"
                       "ADD %okm %pad -> %s\n") == VOLEITH_SHIPSHAPE_ERR_TYPE);

    /* Two calls with different selectors are two regions with two names. */
    {
        voleith_shipshape_parsed_t p;
        int r = voleith_shipshape_parse_buffer(
            &p,
            HDR "WITNESS -> %key   : byte[16]\n"
                "WITNESS -> %fixed : byte[4]\n" KDF
                "128_norm[16](%key, %fixed) -> %a\n" KDF
                "128_norm[32](%key, %fixed) -> %b\n",
            0, NULL);

        check("B: two calls, two selector values",
              r == 0 && p.n_regions == 2 &&
                  strcmp(p.regions[0].name, KDF "128_norm[16]") == 0 &&
                  strcmp(p.regions[1].name, KDF "128_norm[32]") == 0 &&
                  p.regions[0].sels[0].value == 16 &&
                  p.regions[1].sels[0].value == 32);
        voleith_shipshape_parsed_free(&p);
    }

    /* The call inside a user subcircuit. */
    check("B: a selector call inside a subcircuit body",
          parse_rc(HDR "subcircuit user/derive(%k : byte[16], %f : byte[4])"
                       " -> (%o : byte[20]) {\n" KDF
                       "128_d7[20](%k, %f) -> %o\n"
                       "}\n"
                       "WITNESS -> %key   : byte[16]\n"
                       "WITNESS -> %fixed : byte[4]\n"
                       "user/derive(%key, %fixed) -> %okm\n") == 0);
}

/* ================================================================
 * Group C: a wrong bracket.
 * ================================================================ */

#define KDF_DECLS                                                              \
    HDR "WITNESS -> %key   : byte[16]\n"                                       \
        "WITNESS -> %fixed : byte[4]\n"
#define KDF_ARGS "(%key, %fixed) -> %okm\n"

static void
test_bracket_errors(void)
{
    char src[SRC_CAP];

    check("C: selector entry without a bracket => REGISTRY",
          parse_rc(KDF_DECLS KDF "128_norm" KDF_ARGS) ==
              VOLEITH_SHIPSHAPE_ERR_REGISTRY);
    check("C: integer below the range => LIMIT",
          parse_rc(KDF_DECLS KDF "128_norm[0]" KDF_ARGS) ==
              VOLEITH_SHIPSHAPE_ERR_LIMIT);
    check("C: integer above the range => LIMIT",
          parse_rc(KDF_DECLS KDF "128_norm[1048577]" KDF_ARGS) ==
              VOLEITH_SHIPSHAPE_ERR_LIMIT);
    check("C: two selectors where one is declared => REGISTRY",
          parse_rc(KDF_DECLS KDF "128_norm[16, 16]" KDF_ARGS) ==
              VOLEITH_SHIPSHAPE_ERR_REGISTRY);
    check("C: three selectors => REGISTRY",
          parse_rc(KDF_DECLS KDF "128_norm[1, 2, 3]" KDF_ARGS) ==
              VOLEITH_SHIPSHAPE_ERR_REGISTRY);
    check("C: a byte where an integer is declared => REGISTRY",
          parse_rc(KDF_DECLS KDF "128_norm[0x10]" KDF_ARGS) ==
              VOLEITH_SHIPSHAPE_ERR_REGISTRY);
    check("C: a byte string where an integer is declared => REGISTRY",
          parse_rc(KDF_DECLS KDF "128_norm[0x0010]" KDF_ARGS) ==
              VOLEITH_SHIPSHAPE_ERR_REGISTRY);
    check("C: an identifier where an integer is declared => REGISTRY",
          parse_rc(KDF_DECLS KDF "128_norm[sixteen]" KDF_ARGS) ==
              VOLEITH_SHIPSHAPE_ERR_REGISTRY);
    check("C: an empty bracket => GATE",
          parse_rc(KDF_DECLS KDF "128_norm[]" KDF_ARGS) ==
              VOLEITH_SHIPSHAPE_ERR_GATE);
    check("C: a trailing comma => GATE",
          parse_rc(KDF_DECLS KDF "128_norm[16,]" KDF_ARGS) ==
              VOLEITH_SHIPSHAPE_ERR_GATE);
    check("C: a missing closing bracket => GATE",
          parse_rc(KDF_DECLS KDF "128_norm[16" KDF_ARGS) ==
              VOLEITH_SHIPSHAPE_ERR_GATE);
    check("C: a wire as a selector => GATE",
          parse_rc(KDF_DECLS KDF "128_norm[%key]" KDF_ARGS) ==
              VOLEITH_SHIPSHAPE_ERR_GATE);
    check("C: an integer with a leading zero => LITERAL",
          parse_rc(KDF_DECLS KDF "128_norm[016]" KDF_ARGS) ==
              VOLEITH_SHIPSHAPE_ERR_LITERAL);

    /* Arguments are checked as for any entry. */
    check("C: a key of the wrong length => TYPE",
          parse_rc(HDR "WITNESS -> %key   : byte[15]\n"
                       "WITNESS -> %fixed : byte[4]\n" KDF
                       "128_norm[16](%key, %fixed) -> %okm\n") ==
              VOLEITH_SHIPSHAPE_ERR_TYPE);
    check("C: one argument => SUBCIRCUIT",
          parse_rc(KDF_DECLS KDF "128_norm[16](%key) -> %okm\n") ==
              VOLEITH_SHIPSHAPE_ERR_SUBCIRCUIT);
    snprintf(src, sizeof(src),
             HDR "WITNESS -> %%key   : byte[16]\n"
                 "WITNESS -> %%fixed : byte[%u]\n" KDF
                 "128_norm[16](%%key, %%fixed) -> %%okm\n",
             1020u);
    check("C: the longest fixed input parses", parse_rc(src) == 0);
    snprintf(src, sizeof(src),
             HDR "WITNESS -> %%key   : byte[16]\n"
                 "WITNESS -> %%fixed : byte[%u]\n" KDF
                 "128_norm[16](%%key, %%fixed) -> %%okm\n",
             1021u);
    check("C: a fixed input one byte longer => LIMIT",
          parse_rc(src) == VOLEITH_SHIPSHAPE_ERR_LIMIT);

    /* Entries that declare no selector, and the hash-parametric entries,
     * are as before. */
    check("C: an entry without selectors given a bracket => REGISTRY",
          parse_rc(HDR "WITNESS -> %x : byte\n"
                       "stdlib/crypto/aes/sbox[16](%x) -> %y\n") ==
              VOLEITH_SHIPSHAPE_ERR_REGISTRY);
    check("C: a hash-parametric entry given a second selector => REGISTRY",
          parse_rc(HDR "WITNESS -> %l : byte[16]\n"
                       "WITNESS -> %r : byte[16]\n"
                       "stdlib/crypto/node_hash/inode[aes_dm_norm, 16]"
                       "(%l, %r) -> %n\n") == VOLEITH_SHIPSHAPE_ERR_REGISTRY);
    check("C: a hash-parametric entry with its one type still parses",
          parse_rc(HDR "WITNESS -> %l : byte[16]\n"
                       "WITNESS -> %r : byte[16]\n"
                       "stdlib/crypto/node_hash/inode[aes_dm_norm]"
                       "(%l, %r) -> %n\n") == 0);
    check("C: a user subcircuit given a bracket => GATE",
          parse_rc(HDR "subcircuit user/id(%a : byte) -> (%b : byte) {\n"
                       "ADD_CONST %a 0x00 -> %b\n"
                       "}\n"
                       "WITNESS -> %x : byte\n"
                       "user/id[1](%x) -> %y\n") == VOLEITH_SHIPSHAPE_ERR_GATE);
}

/* ================================================================
 * Group D: witness generation, prove, verify.
 * ================================================================ */

/*
 * Parse `src`, generate the witness from `ext`, compare it with `ref_wit`,
 * prove and verify on the set of the form, and check the two rejections: a
 * flipped proof byte and, when there is an instance, a flipped instance
 * byte.
 */
static void
prove_case(const char *name, const char *src, const uint8_t *ext,
           size_t ext_len, uint8_t *inst, size_t inst_len,
           const uint8_t *ref_wit, size_t ref_len, int d7)
{
    const voleith_params_t *params;
    voleith_shipshape_parsed_t p;
    voleith_proof_t proof;
    uint8_t *wit = NULL;
    size_t wit_len = 0;
    char label[200];
    int r;

    params = d7 ? &voleith_params_em_128f_v3 : &voleith_params_em_128f;

    r = voleith_shipshape_parse_buffer(&p, src, 0, NULL);
    snprintf(label, sizeof(label), "D: %s parses", name);
    check(label, r == 0 && p.circuit != NULL);
    if (r != 0 || p.circuit == NULL) {
        voleith_shipshape_parsed_free(&p);
        return;
    }

    r = voleith_shipshape_witness_gen(&p, ext, ext_len, inst, inst_len,
                                      VOLEITH_SHIPSHAPE_WITGEN_SELF_CHECK, &wit,
                                      &wit_len);
    snprintf(label, sizeof(label), "D: %s witness gen", name);
    check(label, r == 0 && wit != NULL);
    if (r != 0 || wit == NULL) {
        voleith_shipshape_parsed_free(&p);
        return;
    }

    snprintf(label, sizeof(label), "D: %s witness == C builder's", name);
    check(label, wit_len == ref_len && memcmp(wit, ref_wit, ref_len) == 0);

    r = voleith_gf8_prove(&proof, params, p.circuit, wit, wit_len, inst,
                          inst_len, FS_SEED, sizeof(FS_SEED), NULL,
                          PROVER_SEED);
    snprintf(label, sizeof(label), "D: %s prove", name);
    check(label, r == 0);
    if (r == 0) {
        r = voleith_gf8_verify(&proof, params, p.circuit, inst, inst_len,
                               FS_SEED, sizeof(FS_SEED), NULL);
        snprintf(label, sizeof(label), "D: %s verify accepts", name);
        check(label, r == 0);

        if (inst_len > 0) {
            inst[inst_len - 1] ^= 0x01;
            r = voleith_gf8_verify(&proof, params, p.circuit, inst, inst_len,
                                   FS_SEED, sizeof(FS_SEED), NULL);
            snprintf(label, sizeof(label), "D: %s wrong instance rejected",
                     name);
            check(label, r != 0);
            inst[inst_len - 1] ^= 0x01;
        }

        proof.data[0] ^= 0xFF;
        r = voleith_gf8_verify(&proof, params, p.circuit, inst, inst_len,
                               FS_SEED, sizeof(FS_SEED), NULL);
        snprintf(label, sizeof(label), "D: %s tampered proof rejected", name);
        check(label, r != 0);
        voleith_proof_free(&proof);
    }

    if (wit_len > 0)
        voleith_secure_zero(wit, wit_len);
    free(wit);
    voleith_shipshape_parsed_free(&p);
}

/*
 * The KDF with its derived bytes public:
 *   okm = KDF[len](key, fixed);  ASSERT_EQUAL okm expect
 * where `expect` is the instance.  The expected bytes and the reference
 * witness come from the C witness builder, whose layout is
 * key | per-call bytes; the file's layout is key | fixed | per-call bytes.
 */
static void
kdf_prove_case(const struct kdf_case *k, unsigned int n, unsigned int len)
{
    uint8_t ext[32 + 64], okm[64];
    uint8_t *cw, *ref;
    size_t cw_len;
    char src[SRC_CAP], name[96];
    int rc;

    if (n > 64 || len > 64)
        return;
    fill_pattern(ext, k->key_bytes + n, (uint8_t)(k->key_bytes + n + len));

    cw_len =
        k->d7
            ? voleith_kdf_ctr_cmac_d7_gf8_witness_bytes(k->key_bytes, len, n)
            : voleith_kdf_ctr_cmac_norm_gf8_witness_bytes(k->key_bytes, len, n);
    cw = malloc(cw_len);
    ref = malloc(cw_len + n);
    snprintf(name, sizeof(name), "kdf %s n=%u len=%u", k->name, n, len);
    if (cw == NULL || ref == NULL) {
        check(name, 0);
        free(cw);
        free(ref);
        return;
    }
    if (k->d7)
        rc = voleith_kdf_ctr_cmac_d7_gf8_build_witness(
            ext, k->key_bytes, ext + k->key_bytes, n, len, cw, okm);
    else
        rc = voleith_kdf_ctr_cmac_norm_gf8_build_witness(
            ext, k->key_bytes, ext + k->key_bytes, n, len, cw, okm);
    if (rc != 0) {
        check(name, 0);
        free(cw);
        free(ref);
        return;
    }
    memcpy(ref, ext, k->key_bytes + n);
    memcpy(ref + k->key_bytes + n, cw + k->key_bytes, cw_len - k->key_bytes);

    snprintf(src, sizeof(src),
             HDR "WITNESS  -> %%key    : byte[%u]\n"
                 "WITNESS  -> %%fixed  : byte[%u]\n"
                 "INSTANCE -> %%expect : byte[%u]\n" KDF
                 "%s[%u](%%key, %%fixed) -> %%okm\n"
                 "ASSERT_EQUAL %%okm %%expect\n",
             k->key_bytes, n, len, k->name, len);
    prove_case(name, src, ext, k->key_bytes + n, okm, len, ref, cw_len + n,
               k->d7);

    voleith_secure_zero(cw, cw_len);
    voleith_secure_zero(ref, cw_len + n);
    voleith_secure_zero(ext, sizeof(ext));
    free(cw);
    free(ref);
}

static void
test_proofs(void)
{
    size_t i;

    /* 12 fixed bytes fill one CMAC block with the counter; 17 output bytes
     * are two KDF iterations, the second truncated. */
    for (i = 0; i < N_KDFS; i++)
        kdf_prove_case(&KDFS[i], 12, 17);
    /* No fixed input; a message that spills into a second CMAC block. */
    kdf_prove_case(&KDFS[0], 0, 16);
    kdf_prove_case(&KDFS[2], 13, 32);
}

int
main(void)
{
    printf("test_shipshape_selectors: starting\n");
    test_bytes_token();
    test_kdf_parse();
    test_bracket_errors();
    test_proofs();
    printf("test_shipshape_selectors: %d/%d passed\n", pass_count, test_count);
    return (pass_count == test_count) ? 0 : 1;
}
