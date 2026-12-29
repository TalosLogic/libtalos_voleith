/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * test_gf8_norm_v3_reject.c - the v3 CRT prover/verifier must REJECT circuits
 * that use the value-form "norm" S-box constraint family.
 *
 * The norm family (gf8_norm_entry / gf8_grostl_norm_entry, emitted by
 * voleith_gf8_assert_{aes,grostl}_norm_roundpair) was never converted to the
 * v3 zero-form opening the way MUL / PRODUCT / the high-degree sinks / bit-ness
 * were (T2.4).  Under v3 the verifier drops and reconstructs the top opening
 * coefficient as a zero-error, which the value-form norm layout does not
 * satisfy, so a norm circuit under v3 would verify-FAIL (and a mis-derived fix
 * could be silently unsound).  Rather than ship a footgun, the public API
 * rejects the combination (proof/gf8_proof.c gf8_v3_rejects_norm_family).  The
 * norm S-box is a v2-era construction; the v3 recommended path is the smaller,
 * zero-form-correct degree-7 (_d7) S-box.
 *
 * This test pins that contract:
 *   - a norm circuit proves + verifies under v2 (unchanged, still supported);
 *   - the same circuit is rejected (nonzero return, no proof emitted) by the v3
 *     prover AND by the v3 verifier;
 *   - the same three checks for a circuit whose only norm-family member is
 *     one three-factor product (voleith_gf8_assert_product3) with no
 *     round-pair entry, the form a Shipshape ASSERT_PRODUCT3 lowers to.
 * If v3-norm support is ever added (norm family converted to zero-form), this
 * test should be updated to assert acceptance + a tamper round trip instead.
 */

#include "aes_norm_gf8_circuit.h"
#include "field.h"
#include "gf8_circuit.h"
#include "gf8_proof.h"
#include "proof.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int failures;

#define CHECK(cond, msg)                                                       \
    do {                                                                       \
        if (!(cond)) {                                                         \
            printf("  FAIL: %s\n", (msg));                                     \
            failures++;                                                        \
        } else {                                                               \
            printf("  ok:   %s\n", (msg));                                     \
        }                                                                      \
    } while (0)

static const uint8_t KEY[16] = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
                                0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f};
static const uint8_t PT[16] = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
                               0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff};

/* Build an AES-128 norm-S-box circuit proving AES(KEY, PT) = CT, with CT bound
 * as a public instance.  Returns the circuit; fills witness (176 B) + the
 * 32-byte instance (PT || CT). */
static voleith_gf8_circuit_t *
build_norm_circuit(uint8_t witness[VOLEITH_AES128_NORM_GF8_WITNESS_BYTES],
                   uint8_t instance[32])
{
    voleith_gf8_circuit_t *c = voleith_gf8_circuit_new();
    voleith_gf8_wire_id key[16], pt[16], out[16];
    uint8_t ct[16];

    if (c == NULL)
        return NULL;
    for (int i = 0; i < 16; i++)
        key[i] = voleith_gf8_add_witness(c);
    for (int i = 0; i < 16; i++)
        pt[i] = voleith_gf8_add_instance(c);
    voleith_aes128_norm_gf8_circuit(c, key, pt, out);
    for (int i = 0; i < 16; i++) {
        voleith_gf8_wire_id iv = voleith_gf8_add_instance(c);
        voleith_gf8_assert_equal(c, out[i], iv);
    }

    voleith_aes128_norm_gf8_build_witness(KEY, PT, witness, ct);
    memcpy(instance, PT, 16);
    memcpy(instance + 16, ct, 16);
    return c;
}

/* a * b * c == d over four witness wires, and nothing else: one PRODUCT3
 * constraint, no norm round-pair entry.  Fills the 4-byte witness. */
static voleith_gf8_circuit_t *
build_product3_circuit(uint8_t witness[4])
{
    voleith_gf8_circuit_t *c = voleith_gf8_circuit_new();
    voleith_gf8_wire_id w[4];

    if (c == NULL)
        return NULL;
    for (int i = 0; i < 4; i++)
        w[i] = voleith_gf8_add_witness(c);
    voleith_gf8_assert_product3(c, w[0], w[1], w[2], w[3]);

    witness[0] = 0x53;
    witness[1] = 0x9c;
    witness[2] = 0x07;
    witness[3] = voleith_gf8_mul(voleith_gf8_mul(0x53, 0x9c), 0x07);
    return c;
}

/* The three checks of main() for the lone three-factor product.  The witness
 * is 4 bytes, far below lambda bits, so the proofs are seeded (SEC-5). */
static void
test_product3_alone(const uint8_t *fs, size_t fs_len)
{
    uint8_t witness[4];
    uint8_t rho[32];

    memset(rho, 0x3d, sizeof(rho));

    printf("=== lone three-factor product x v3 rejection ===\n");

    {
        voleith_gf8_circuit_t *c = build_product3_circuit(witness);
        CHECK(c != NULL, "product3 circuit built");
        CHECK(c && voleith_gf8_circuit_norm_count(c) == 0 &&
                  voleith_gf8_circuit_grostl_norm_count(c) == 0 &&
                  voleith_gf8_circuit_constraint_count(c) == 1,
              "circuit carries one PRODUCT3 and no round-pair entry");
        if (c)
            voleith_gf8_circuit_free(c);
    }

    /* v2: proves and verifies. */
    {
        voleith_gf8_circuit_t *c = build_product3_circuit(witness);
        voleith_proof_t p = {0};
        int pr = c ? voleith_gf8_prove(&p, &voleith_params_em_128f, c, witness,
                                       sizeof(witness), NULL, 0, fs, fs_len,
                                       NULL, rho)
                   : -1;
        CHECK(pr == 0, "v2 prove accepts a lone PRODUCT3");
        int vr = (pr == 0) ? voleith_gf8_verify(&p, &voleith_params_em_128f, c,
                                                NULL, 0, fs, fs_len, NULL)
                           : -1;
        CHECK(vr == 0, "v2 verify accepts the PRODUCT3 proof");

        /* v3 verify: rejected at the guard, whatever the proof bytes. */
        vr = (pr == 0) ? voleith_gf8_verify(&p, &voleith_params_em_128f_v3, c,
                                            NULL, 0, fs, fs_len, NULL)
                       : 0;
        CHECK(vr != 0, "v3 verify rejects a lone PRODUCT3");
        voleith_proof_free(&p);
        if (c)
            voleith_gf8_circuit_free(c);
    }

    /* v3 prove: rejected, no proof emitted. */
    {
        voleith_gf8_circuit_t *c = build_product3_circuit(witness);
        voleith_proof_t p = {0};
        int pr = c ? voleith_gf8_prove(&p, &voleith_params_em_128f_v3, c,
                                       witness, sizeof(witness), NULL, 0, fs,
                                       fs_len, NULL, rho)
                   : 0;
        CHECK(pr != 0, "v3 prove rejects a lone PRODUCT3");
        CHECK(p.data == NULL && p.len == 0, "v3 prove emitted no proof");
        voleith_proof_free(&p);
        if (c)
            voleith_gf8_circuit_free(c);
    }
}

int
main(void)
{
    uint8_t witness[VOLEITH_AES128_NORM_GF8_WITNESS_BYTES];
    uint8_t instance[32];
    uint8_t fs[16];
    memset(fs, 0x5c, sizeof(fs));

    printf("=== norm S-box x v3 rejection ===\n");

    /* Sanity: the norm family IS present on this circuit. */
    {
        voleith_gf8_circuit_t *c = build_norm_circuit(witness, instance);
        CHECK(c != NULL, "circuit built");
        CHECK(c && voleith_gf8_circuit_norm_count(c) > 0,
              "circuit carries the norm constraint family");
        if (c)
            voleith_gf8_circuit_free(c);
    }

    /* v2: norm proves and verifies (unchanged, still supported). */
    {
        voleith_gf8_circuit_t *c = build_norm_circuit(witness, instance);
        voleith_proof_t p = {0};
        int pr = c ? voleith_gf8_prove(&p, &voleith_params_em_128f, c, witness,
                                       voleith_gf8_circuit_witness_byte_len(c),
                                       instance,
                                       voleith_gf8_circuit_instance_byte_len(c),
                                       fs, sizeof(fs), NULL, NULL)
                   : -1;
        CHECK(pr == 0, "v2 prove accepts norm circuit");
        int vr =
            (pr == 0)
                ? voleith_gf8_verify(&p, &voleith_params_em_128f, c, instance,
                                     voleith_gf8_circuit_instance_byte_len(c),
                                     fs, sizeof(fs), NULL)
                : -1;
        CHECK(vr == 0, "v2 verify accepts norm proof");
        voleith_proof_free(&p);
        if (c)
            voleith_gf8_circuit_free(c);
    }

    /* v3: norm is rejected at prove (nonzero, no proof emitted). */
    {
        voleith_gf8_circuit_t *c = build_norm_circuit(witness, instance);
        voleith_proof_t p = {0};
        int pr = c ? voleith_gf8_prove(
                         &p, &voleith_params_em_128f_v3, c, witness,
                         voleith_gf8_circuit_witness_byte_len(c), instance,
                         voleith_gf8_circuit_instance_byte_len(c), fs,
                         sizeof(fs), NULL, NULL)
                   : 0;
        CHECK(pr != 0, "v3 prove rejects norm circuit");
        CHECK(p.data == NULL && p.len == 0, "v3 prove emitted no proof");
        voleith_proof_free(&p);
        if (c)
            voleith_gf8_circuit_free(c);
    }

    /* v3: norm is rejected at verify too.  Build a valid v2 proof, then feed it
     * to the v3 verifier on the same (norm) circuit: the v3 guard must reject
     * before any verification, so a norm circuit can never be accepted via v3
     * regardless of the proof bytes. */
    {
        voleith_gf8_circuit_t *c = build_norm_circuit(witness, instance);
        voleith_proof_t p = {0};
        int pr = c ? voleith_gf8_prove(&p, &voleith_params_em_128f, c, witness,
                                       voleith_gf8_circuit_witness_byte_len(c),
                                       instance,
                                       voleith_gf8_circuit_instance_byte_len(c),
                                       fs, sizeof(fs), NULL, NULL)
                   : -1;
        CHECK(pr == 0, "v2 prove ok (for the v3-verify-reject check)");
        int vr = (pr == 0) ? voleith_gf8_verify(
                                 &p, &voleith_params_em_128f_v3, c, instance,
                                 voleith_gf8_circuit_instance_byte_len(c), fs,
                                 sizeof(fs), NULL)
                           : 0;
        CHECK(vr != 0, "v3 verify rejects a norm circuit");
        voleith_proof_free(&p);
        if (c)
            voleith_gf8_circuit_free(c);
    }

    test_product3_alone(fs, sizeof(fs));

    printf("%s\n", failures == 0 ? "PASS" : "FAIL");
    return failures == 0 ? 0 : 1;
}
