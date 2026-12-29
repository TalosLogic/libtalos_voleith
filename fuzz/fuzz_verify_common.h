/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * fuzz_verify_common.h - the fixed statements shared by the raw-verifier
 * fuzz harness (fuzz_verify.c) and its seed generator
 * (fuzz_verify_seedgen.c).
 *
 * Six cases: the three fields (GF(2), GF(2^8), GF(2^16)), each under a v2
 * set (em_128f) and a v3 set (em_128f_v3).  Case k is field k / 2 and set
 * k % 2.  Every case proves knowledge of an all-ones witness of a short
 * chain of multiplications (AND gates in GF(2)) whose last wire equals the
 * one public element, 1.  The statements are small so that one verification
 * costs a few milliseconds; the verifier code they reach does not depend on
 * the size of the circuit.
 *
 * Both programs must build the same circuits and use the same public
 * inputs, or a generated seed would not verify in the harness.
 */

#ifndef VOLEITH_FUZZ_VERIFY_COMMON_H
#define VOLEITH_FUZZ_VERIFY_COMMON_H

#include "circuit.h"
#include "gf16_circuit.h"
#include "gf16_proof.h"
#include "gf8_circuit.h"
#include "gf8_proof.h"
#include "proof.h"

#include <stddef.h>
#include <stdint.h>

#define FUZZ_VERIFY_N_CASES 6u
#define FUZZ_VERIFY_FS_SEED "voleith-fuzz-verify"
#define FUZZ_VERIFY_FS_SEED_LEN (sizeof(FUZZ_VERIFY_FS_SEED) - 1u)

static const uint8_t fuzz_verify_bit_wit[2] = {0xff, 0xff};
static const uint8_t fuzz_verify_bit_inst[1] = {0x01};
static const uint8_t fuzz_verify_gf8_wit[4] = {0x01, 0x01, 0x01, 0x01};
static const uint8_t fuzz_verify_gf8_inst[1] = {0x01};
static const voleith_gf16_t fuzz_verify_gf16_wit[2] = {0x0001, 0x0001};
static const voleith_gf16_t fuzz_verify_gf16_inst[1] = {0x0001};

/* The three circuits; any may be NULL after a failed build. */
typedef struct {
    voleith_circuit_t *bit;
    voleith_gf8_circuit_t *gf8;
    voleith_gf16_circuit_t *gf16;
} fuzz_verify_circuits_t;

static inline const voleith_params_t *
fuzz_verify_params(unsigned int k)
{
    return (k % 2u) ? &voleith_params_em_128f_v3 : &voleith_params_em_128f;
}

/* GF(2): 16 witness bits, 15 AND gates. */
static inline voleith_circuit_t *
fuzz_verify_mk_bit(void)
{
    voleith_circuit_t *c = voleith_circuit_new();
    voleith_wire_id x[16], a;

    if (c == NULL)
        return NULL;
    for (int i = 0; i < 16; i++)
        x[i] = voleith_circuit_add_witness(c);
    a = x[0];
    for (int i = 1; i < 16; i++)
        a = voleith_circuit_add_and(c, a, x[i]);
    voleith_circuit_assert_equal(c, a, voleith_circuit_add_instance(c));
    return c;
}

/* GF(2^8): 4 witness bytes, 3 multiplications. */
static inline voleith_gf8_circuit_t *
fuzz_verify_mk_gf8(void)
{
    voleith_gf8_circuit_t *c = voleith_gf8_circuit_new();
    voleith_gf8_wire_id x[4], a;

    if (c == NULL)
        return NULL;
    for (int i = 0; i < 4; i++)
        x[i] = voleith_gf8_add_witness(c);
    a = x[0];
    for (int i = 1; i < 4; i++)
        a = voleith_gf8_add_mul(c, a, x[i]);
    voleith_gf8_assert_equal(c, a, voleith_gf8_add_instance(c));
    return c;
}

/* GF(2^16): 2 witness elements, 1 multiplication. */
static inline voleith_gf16_circuit_t *
fuzz_verify_mk_gf16(void)
{
    voleith_gf16_circuit_t *c = voleith_gf16_circuit_new();
    voleith_gf16_wire_id x0, x1;

    if (c == NULL)
        return NULL;
    x0 = voleith_gf16_add_witness(c);
    x1 = voleith_gf16_add_witness(c);
    voleith_gf16_assert_equal(c, voleith_gf16_add_mul(c, x0, x1),
                              voleith_gf16_add_instance(c));
    return c;
}

static inline void
fuzz_verify_mk(fuzz_verify_circuits_t *cs)
{
    cs->bit = fuzz_verify_mk_bit();
    cs->gf8 = fuzz_verify_mk_gf8();
    cs->gf16 = fuzz_verify_mk_gf16();
}

/* Verify `proof` as case k.  Returns the verifier's result, or -1 if the
 * case's circuit was not built. */
static inline int
fuzz_verify_case(const fuzz_verify_circuits_t *cs, unsigned int k,
                 const voleith_proof_t *proof)
{
    const voleith_params_t *p = fuzz_verify_params(k);
    const uint8_t *fs = (const uint8_t *)FUZZ_VERIFY_FS_SEED;

    switch (k / 2u) {
    case 0:
        if (cs->bit == NULL)
            return -1;
        return voleith_verify(proof, p, cs->bit, fuzz_verify_bit_inst,
                              sizeof(fuzz_verify_bit_inst), fs,
                              FUZZ_VERIFY_FS_SEED_LEN, NULL);
    case 1:
        if (cs->gf8 == NULL)
            return -1;
        return voleith_gf8_verify(proof, p, cs->gf8, fuzz_verify_gf8_inst,
                                  sizeof(fuzz_verify_gf8_inst), fs,
                                  FUZZ_VERIFY_FS_SEED_LEN, NULL);
    default:
        if (cs->gf16 == NULL)
            return -1;
        return voleith_gf16_verify(proof, p, cs->gf16, fuzz_verify_gf16_inst, 1,
                                   fs, FUZZ_VERIFY_FS_SEED_LEN, NULL);
    }
}

#endif /* VOLEITH_FUZZ_VERIFY_COMMON_H */
