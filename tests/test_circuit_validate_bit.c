/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * test_circuit_validate_bit.c - voleith_circuit_validate refuses a malformed
 * high-degree or syndrome entry.
 *
 * The GF(2) prover and verifier index their tag and key tables by the wire
 * ids an entry holds and take the entry's shape from its relation: the
 * Keccak round-match engine reads 1,600 lines of each of two states and six
 * round constants from the entry's base round, and the syndrome code reads
 * t * idx_bits + p wires from a shared pool.  They do not check any of that;
 * the validator, which every prove and verify entry runs first, has to.  It
 * used to check the wire ids of the high-degree pool and the shape of a
 * less-than entry only, so an entry made with other arguments passed it and
 * the prover read out of bounds.
 *
 * No public function makes such an entry, and the library's circuits make
 * valid ones.  The entries here are made with the internal sinks
 * (circuit_highdeg.h, circuit_syndrome.h), called with arguments no library
 * circuit uses.
 *
 * Each malformed entry must be refused by voleith_circuit_validate and by
 * voleith_prove.  The proof attempt is made only when the validator has
 * refused the circuit, so that a regression shows as a failed check and not
 * as a crash.  The shapes the library does use must still validate, and a
 * SHA3-256 statement must still prove and verify.
 */

#include "circuit.h"
#include "circuit_highdeg.h"
#include "circuit_syndrome.h"
#include "keccak_sponge_circuit.h"
#include "keccak_wiring.h"
#include "proof.h"
#include "qs_degree.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int pass_count = 0;
static int test_count = 0;

static void
check(const char *name, const char *what, int cond)
{
    test_count++;
    if (cond)
        pass_count++;
    else
        printf("  FAIL: [%s] %s\n", name, what);
}

static const uint8_t FS[] = "test_circuit_validate_bit";
static const uint8_t SEED[32] = "test_circuit_validate_bit seed.";

#define N_WIT (2u * VOLEITH_KECCAK_STATE_BITS)

/* A circuit of N_WIT witness bits and nothing else; ids in w[]. */
static voleith_circuit_t *
base_circuit(voleith_wire_id *w)
{
    voleith_circuit_t *c = voleith_circuit_new();

    if (c == NULL)
        return NULL;
    for (unsigned int i = 0; i < N_WIT; i++)
        w[i] = voleith_circuit_add_witness(c);
    return c;
}

/*
 * The circuit was built without an allocation failure and must be refused:
 * by the validator, and then by the prover, which is not run otherwise.
 */
static void
expect_refused(const char *name, voleith_circuit_t *c)
{
    static uint8_t wit[N_WIT / 8u];
    static uint8_t inst[64];
    voleith_proof_t p = {NULL, 0};
    size_t inst_len = (voleith_circuit_instance_count(c) + 7u) / 8u;
    int v;

    check(name, "built (the sink does not judge the shape)",
          voleith_circuit_ok(c));
    v = voleith_circuit_validate(c);
    check(name, "validator refuses", v != 0);
    if (v != 0 && inst_len <= sizeof(inst)) {
        /* The instance has the circuit's length: a missing instance would
         * be refused whatever the validator said (expect_valid_proves shows
         * that these arguments prove a circuit the validator accepts). */
        check(name, "prover refuses",
              voleith_prove(&p, &voleith_params_em_128f_v3, c, wit,
                            voleith_circuit_witness_byte_len(c), inst, inst_len,
                            FS, sizeof(FS), NULL, SEED) != 0);
        voleith_proof_free(&p);
    } else {
        check(name, "prover not run: the validator accepted the circuit", 0);
    }
    voleith_circuit_free(c);
}

static void
expect_valid(const char *name, voleith_circuit_t *c)
{
    check(name, "built", voleith_circuit_ok(c));
    check(name, "validator accepts", voleith_circuit_validate(c) == 0);
    voleith_circuit_free(c);
}

/*
 * A circuit the validator accepts, proved and verified with the arguments
 * expect_refused passes: the all-zero witness and an all-zero instance of
 * the circuit's length.  Only for circuits those satisfy.
 */
static void
expect_valid_proves(const char *name, voleith_circuit_t *c)
{
    static uint8_t wit[N_WIT / 8u];
    static uint8_t inst[64];
    voleith_proof_t p = {NULL, 0};
    size_t inst_len = (voleith_circuit_instance_count(c) + 7u) / 8u;
    int rc;

    check(name, "built", voleith_circuit_ok(c));
    check(name, "validator accepts", voleith_circuit_validate(c) == 0);
    rc = inst_len <= sizeof(inst)
             ? voleith_prove(&p, &voleith_params_em_128f_v3, c, wit,
                             voleith_circuit_witness_byte_len(c), inst,
                             inst_len, FS, sizeof(FS), NULL, SEED)
             : -1;
    check(name, "prover accepts", rc == 0);
    if (rc == 0)
        check(name, "the proof verifies",
              voleith_verify(&p, &voleith_params_em_128f_v3, c, inst, inst_len,
                             FS, sizeof(FS), NULL) == 0);
    voleith_proof_free(&p);
    voleith_circuit_free(c);
}

/* One high-degree entry over the first n_wires witness bits. */
static voleith_circuit_t *
highdeg_circuit(uint32_t relation, uint32_t n_wires, uint32_t degree,
                uint32_t aux)
{
    static voleith_wire_id w[N_WIT];
    voleith_circuit_t *c = base_circuit(w);

    if (c != NULL)
        voleith_circuit_add_highdeg(c, relation, w, n_wires, degree, aux);
    return c;
}

static void
test_highdeg(void)
{
    static voleith_wire_id w[N_WIT];
    voleith_circuit_t *c;
    char name[96];

    printf("=== high-degree entries ===\n");

    /* The shapes the library uses. */
    for (unsigned int g = 0; g < VOLEITH_KECCAK_D16_NSEG; g++) {
        snprintf(name, sizeof(name), "round match, base round %u",
                 g * VOLEITH_KECCAK_D16_SEGMENT);
        expect_valid(name, highdeg_circuit(VOLEITH_HIGHDEG_KECCAK_ROUNDMATCH,
                                           N_WIT, VOLEITH_KECCAK_D16_DEGREE,
                                           g * VOLEITH_KECCAK_D16_SEGMENT));
    }
    expect_valid("monomial, 3 wires, degree 3",
                 highdeg_circuit(VOLEITH_HIGHDEG_TEST_MONOMIAL, 3u, 3u, 0u));
    expect_valid("monomial, 32 wires, degree 32",
                 highdeg_circuit(VOLEITH_HIGHDEG_TEST_MONOMIAL,
                                 VOLEITH_QS_D_MAX, VOLEITH_QS_D_MAX, 0u));
    c = base_circuit(w);
    if (c != NULL)
        voleith_assert_lt_highdeg_bit(c, w, w + 8, 8u);
    expect_valid("less-than, width 8", c);

    /* Round match: the engine reads 3,200 lines and rounds aux .. aux + 5. */
    expect_refused("round match with 10 wires",
                   highdeg_circuit(VOLEITH_HIGHDEG_KECCAK_ROUNDMATCH, 10u,
                                   VOLEITH_KECCAK_D16_DEGREE, 0u));
    expect_refused("round match with 3,198 wires",
                   highdeg_circuit(VOLEITH_HIGHDEG_KECCAK_ROUNDMATCH,
                                   N_WIT - 2u, VOLEITH_KECCAK_D16_DEGREE, 0u));
    expect_refused("round match of degree 15",
                   highdeg_circuit(VOLEITH_HIGHDEG_KECCAK_ROUNDMATCH, N_WIT,
                                   VOLEITH_KECCAK_D16_DEGREE - 1u, 0u));
    expect_refused("round match, base round 1",
                   highdeg_circuit(VOLEITH_HIGHDEG_KECCAK_ROUNDMATCH, N_WIT,
                                   VOLEITH_KECCAK_D16_DEGREE, 1u));
    expect_refused("round match, base round 24",
                   highdeg_circuit(VOLEITH_HIGHDEG_KECCAK_ROUNDMATCH, N_WIT,
                                   VOLEITH_KECCAK_D16_DEGREE, 24u));
    expect_refused("round match, base round 100,000",
                   highdeg_circuit(VOLEITH_HIGHDEG_KECCAK_ROUNDMATCH, N_WIT,
                                   VOLEITH_KECCAK_D16_DEGREE, 100000u));

    /* Monomial: degree is the wire count. */
    expect_refused("monomial, 3 wires, degree 4",
                   highdeg_circuit(VOLEITH_HIGHDEG_TEST_MONOMIAL, 3u, 4u, 0u));
    expect_refused("monomial, 33 wires, degree 33",
                   highdeg_circuit(VOLEITH_HIGHDEG_TEST_MONOMIAL,
                                   VOLEITH_QS_D_MAX + 1u, VOLEITH_QS_D_MAX + 1u,
                                   0u));

    /* A relation the library does not define is not read as another one. */
    expect_refused("relation 0", highdeg_circuit(0u, 3u, 3u, 0u));
    expect_refused("relation 99", highdeg_circuit(99u, 3u, 3u, 0u));

    /* A wire id outside the circuit (checked before this change too). */
    c = base_circuit(w);
    if (c != NULL) {
        voleith_wire_id bad[3] = {w[0], N_WIT + 5u, w[2]};

        voleith_circuit_add_highdeg(c, VOLEITH_HIGHDEG_TEST_MONOMIAL, bad, 3u,
                                    3u, 0u);
    }
    expect_refused("monomial with a wire id outside the circuit", c);
}

/* Instance bits after the witness bits of a syndrome circuit; the first id
 * outside such a circuit when nothing else is added. */
#define SYN_INST 32u
#define SYN_OUT (N_WIT + SYN_INST)

/*
 * One syndrome entry: t indexes of idx_bits bits on the first witness bits,
 * p syndrome bits on instance bits (ids N_WIT ..), n0 = 2 with a one-block
 * matrix.  `bad_at` replaces one pooled wire id (index bits first, then
 * syndrome bits) by `bad_id`; pass bad_at >= t * idx_bits + p for none.
 */
static voleith_circuit_t *
syndrome_circuit(uint32_t t, uint32_t idx_bits, uint32_t p, size_t bad_at,
                 voleith_wire_id bad_id)
{
    static voleith_wire_id w[N_WIT];
    static const uint8_t m[8] = {0x0b};
    voleith_wire_id idx[64], s[32], inst[SYN_INST];
    voleith_circuit_t *c = base_circuit(w);
    size_t n_idx = (size_t)t * idx_bits;

    if (c == NULL || n_idx > 64u || p > 32u) {
        voleith_circuit_free(c);
        return NULL;
    }
    for (unsigned int i = 0; i < SYN_INST; i++)
        inst[i] = voleith_circuit_add_instance(c);
    for (size_t i = 0; i < n_idx; i++)
        idx[i] = i == bad_at ? bad_id : w[i];
    for (uint32_t j = 0; j < p; j++)
        s[j] = n_idx + j == bad_at ? bad_id : inst[j];
    voleith_assert_syndrome_bit(c, idx, s, t, idx_bits, p, 2u, m);
    return c;
}

/*
 * The syndrome wires must be public: the prover and the verifier take them
 * as known values.  One entry (t 2, idx_bits 3, p 4) whose first syndrome
 * wire is the wire `kind` names; the other three are instance bits.
 */
enum {
    SYN_S_XOR_INST,    /* XOR of two instance bits */
    SYN_S_NOT_INST,    /* NOT of an instance bit */
    SYN_S_CONST,       /* a constant */
    SYN_S_WITNESS,     /* a witness bit */
    SYN_S_XOR_WITNESS, /* XOR of an instance bit and a witness bit */
    SYN_S_AND_INST     /* AND of two instance bits: a committed wire */
};

static voleith_circuit_t *
syndrome_circuit_s(int kind)
{
    static voleith_wire_id w[N_WIT];
    static const uint8_t m[8] = {0x0b};
    voleith_wire_id idx[6], s[4], inst[SYN_INST];
    voleith_circuit_t *c = base_circuit(w);

    if (c == NULL)
        return NULL;
    for (unsigned int i = 0; i < SYN_INST; i++)
        inst[i] = voleith_circuit_add_instance(c);
    for (unsigned int i = 0; i < 6u; i++)
        idx[i] = w[i];
    for (unsigned int j = 0; j < 4u; j++)
        s[j] = inst[j];
    switch (kind) {
    case SYN_S_XOR_INST:
        s[0] = voleith_circuit_add_xor(c, inst[8], inst[9]);
        break;
    case SYN_S_NOT_INST:
        s[0] = voleith_circuit_add_not(c, inst[8]);
        break;
    case SYN_S_CONST:
        s[0] = voleith_circuit_add_const(c, 1);
        break;
    case SYN_S_WITNESS:
        s[0] = w[40];
        break;
    case SYN_S_XOR_WITNESS:
        s[0] = voleith_circuit_add_xor(c, inst[8], w[40]);
        break;
    default:
        s[0] = voleith_circuit_add_and(c, inst[8], inst[9]);
        break;
    }
    voleith_assert_syndrome_bit(c, idx, s, 2u, 3u, 4u, 2u, m);
    return c;
}

static void
test_syndrome(void)
{
    printf("=== syndrome entries ===\n");

    expect_valid("t 2, idx_bits 3, p 4",
                 syndrome_circuit(2u, 3u, 4u, SIZE_MAX, 0u));
    /* Two equal indexes cancel, so the zero witness has the zero syndrome. */
    expect_valid_proves("t 2, idx_bits 3, p 4, zero witness and instance",
                        syndrome_circuit(2u, 3u, 4u, SIZE_MAX, 0u));
    expect_valid("t 2, idx_bits 31 (the largest the prover takes), p 4",
                 syndrome_circuit(2u, VOLEITH_QS_D_MAX - 1u, 4u, SIZE_MAX, 0u));

    expect_refused("first index wire id outside the circuit",
                   syndrome_circuit(2u, 3u, 4u, 0u, SYN_OUT));
    expect_refused("last index wire id outside the circuit",
                   syndrome_circuit(2u, 3u, 4u, 5u, SYN_OUT + 5u));
    expect_refused("first syndrome wire id outside the circuit",
                   syndrome_circuit(2u, 3u, 4u, 6u, 0x7fffffffu));
    expect_refused("last syndrome wire id outside the circuit",
                   syndrome_circuit(2u, 3u, 4u, 9u, SYN_OUT));
    expect_refused("idx_bits 32",
                   syndrome_circuit(2u, VOLEITH_QS_D_MAX, 4u, SIZE_MAX, 0u));

    /* An entry after a valid one is checked too. */
    {
        voleith_circuit_t *c = syndrome_circuit(2u, 3u, 4u, SIZE_MAX, 0u);
        static const uint8_t m[1] = {0x05};

        if (c != NULL) {
            voleith_wire_id idx[3] = {0u, 1u, 2u};
            voleith_wire_id s[3] = {N_WIT, SYN_OUT + 1u, N_WIT + 2u};

            voleith_assert_syndrome_bit(c, idx, s, 1u, 3u, 3u, 2u, m);
        }
        expect_refused("second entry with a wire id outside the circuit", c);
    }

    /* Syndrome wires: public ones are accepted, committed ones refused. */
    expect_valid("syndrome wire = XOR of two instance bits",
                 syndrome_circuit_s(SYN_S_XOR_INST));
    expect_valid("syndrome wire = NOT of an instance bit",
                 syndrome_circuit_s(SYN_S_NOT_INST));
    expect_valid("syndrome wire = a constant", syndrome_circuit_s(SYN_S_CONST));
    expect_refused("syndrome wire = a witness bit",
                   syndrome_circuit_s(SYN_S_WITNESS));
    expect_refused("syndrome wire = XOR of an instance and a witness bit",
                   syndrome_circuit_s(SYN_S_XOR_WITNESS));
    expect_refused("syndrome wire = AND of two instance bits",
                   syndrome_circuit_s(SYN_S_AND_INST));
    expect_refused("first syndrome wire id = a witness bit of the circuit",
                   syndrome_circuit(2u, 3u, 4u, 6u, 40u));
}

/* The shipped shape end to end: SHA3-256 of 32 bytes, digest public. */
static void
test_sha3_still_proves(void)
{
    static uint8_t wit[4096];
    uint8_t msg[32], inst[32];
    voleith_wire_id m[256], o[256];
    voleith_circuit_t *c = voleith_circuit_new();
    voleith_proof_t p = {NULL, 0};
    size_t wl;
    int r;

    printf("=== SHA3-256 statement ===\n");
    if (c == NULL) {
        check("sha3-256", "circuit", 0);
        return;
    }
    for (int i = 0; i < 256; i++)
        m[i] = voleith_circuit_add_witness(c);
    voleith_keccak_sponge_circuit(c, VOLEITH_KECCAK_SHA3_256, m, 256, o, 256);
    for (int i = 0; i < 256; i++)
        voleith_circuit_assert_equal(c, o[i], voleith_circuit_add_instance(c));
    wl = voleith_circuit_witness_byte_len(c);
    check("sha3-256", "built and valid",
          voleith_circuit_ok(c) && voleith_circuit_validate(c) == 0 &&
              wl <= sizeof(wit));
    if (wl <= sizeof(wit)) {
        memset(msg, 0x5a, sizeof(msg));
        voleith_keccak_sponge_build_witness(VOLEITH_KECCAK_SHA3_256, msg, 256,
                                            256, wit);
        /* The last committed state begins with the digest. */
        memcpy(inst, wit + wl - VOLEITH_KECCAK_STATE_BITS / 8u, sizeof(inst));
        r = voleith_prove(&p, &voleith_params_em_128f_v3, c, wit, wl, inst,
                          sizeof(inst), FS, sizeof(FS), NULL, SEED);
        check("sha3-256", "proves", r == 0);
        if (r == 0)
            check("sha3-256", "verifies",
                  voleith_verify(&p, &voleith_params_em_128f_v3, c, inst,
                                 sizeof(inst), FS, sizeof(FS), NULL) == 0);
        voleith_proof_free(&p);
    }
    voleith_circuit_free(c);
}

int
main(void)
{
    test_highdeg();
    test_syndrome();
    test_sha3_still_proves();
    printf("%d/%d tests passed\n", pass_count, test_count);
    return pass_count == test_count ? 0 : 1;
}
