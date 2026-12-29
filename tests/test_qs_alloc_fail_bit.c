/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * test_qs_alloc_fail_bit.c - a failed allocation never changes what the GF(2)
 * QuickSilver prover or verifier computes without an error.
 *
 * The verifier's value a0 is a function of the proof, the instance and the
 * challenges.  If an allocation inside verify fails, verify must return an
 * error; returning 0 with another value would mean that part of the check was
 * left out.  That was the case for the Keccak round match: its engine
 * allocates scratch, returned -1 without writing its output when that failed,
 * and the caller hashed the zero-filled output buffer, so the 1,600
 * constraints of that 6-round segment were absent from the check and a proof
 * made without them was accepted.  The prover had the same pattern, where the
 * effect is a proof that does not verify returned as success.
 *
 * The circuit has every item kind the GF(2) accumulate walks except the
 * syndrome: one Keccak-f[1600] with its four round-match segments and its
 * output bound to the instance, six AND gates with assert_zero, one zero-slot
 * less-than entry, and the v3 bit-ness items.  For it the test fails each heap
 * allocation of one call in turn and requires:
 *   1. prove returns an error, or produces the proof of the unfailed call;
 *   2. verify of the honest proof returns an error, or the unfailed a0;
 *   3. a witness that is not a Keccak execution (another input with the
 *      committed states of the first) is refused by prove, with and without
 *      a failed allocation: the evaluator checks the round match, and the
 *      prover evaluates before it commits;
 *   4. property 2 for a proof the unfailed verifier rejects: the proof the
 *      unchecked prover (prover_internal.h) makes from the witness of
 *      property 3.  With property 2 that means no failed allocation turns
 *      the rejection into an accept.
 *
 * Before 2.0.0 the evaluator did not evaluate the round match and the
 * public prover made the proof of property 4 from the witness of property
 * 3.  It refuses that witness now, so the proof comes from the test-only
 * unchecked prover.  (A bit changed in the d of the honest proof is no
 * substitute: that proof is rejected whatever the circuit is.)
 *
 * What catches the defect is property 2: a verifier that leaves a segment
 * out returns 0 with a value other than the unfailed one.  The acceptance
 * itself is not reproduced here.  It needed a proof made without the same
 * segment's coefficients, which came from a prover with the same failed
 * allocation; that prover now returns an error, and the proof of property 4
 * carries the segment's coefficients, so a verifier that left the segment
 * out would reject it as well.
 *
 * The allocator is intercepted with the linker's --wrap mechanism (GNU ld; the
 * CMake target is gated to non-Apple hosts, like test_builder_alloc_fail).
 * Serial calls only: the injection counter is not thread-safe.
 */

#include "circuit.h"
#include "circuit_highdeg.h"
#include "field.h"
#include "keccak_circuit.h"
#include "prover.h"
#include "prover_internal.h" /* voleith_qs_prove_crt_unchecked */
#include "verifier.h"

#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* The real allocators, provided by the linker under --wrap. */
extern void *__real_malloc(size_t);
extern void *__real_calloc(size_t, size_t);
extern void *__real_realloc(void *, size_t);

/* Allocation to fail, counted from 0 while armed; -1 when not armed. */
static long g_fail_at = -1;
static long g_seen = 0;
static int g_fired = 0;

static int
inject(void)
{
    if (g_fail_at < 0)
        return 0;
    if (g_seen++ != g_fail_at)
        return 0;
    g_fired = 1;
    return 1;
}

void *
__wrap_malloc(size_t n)
{
    if (inject())
        return NULL;
    return __real_malloc(n);
}

void *
__wrap_calloc(size_t n, size_t sz)
{
    if (inject())
        return NULL;
    return __real_calloc(n, sz);
}

void *
__wrap_realloc(void *p, size_t n)
{
    if (inject())
        return NULL;
    return __real_realloc(p, n);
}

static int pass_count = 0;
static int test_count = 0;

static void
check(const char *name, int cond)
{
    test_count++;
    if (cond)
        pass_count++;
    else
        printf("  FAIL: %s\n", name);
}

#define LAM 128u
#define NB 16u
#define NST 1600u /* Keccak state bits */
#define LTW 6u    /* less-than operand width */
#define NX (2u * LTW)
#define WIT_BITS (NST + NX + 8u * VOLEITH_KECCAK_PERM_WITNESS_BYTES)
#define WIT_BYTES ((WIT_BITS + 7u) / 8u)
#define MAX_COEFFS 33u

static uint64_t prng_state = 0x51ED270B0F3A2C19ull;

static uint8_t
prng(void)
{
    prng_state ^= prng_state << 13;
    prng_state ^= prng_state >> 7;
    prng_state ^= prng_state << 17;
    return (uint8_t)(prng_state >> 24);
}

static unsigned int
bit_at(const uint8_t *b, size_t pos)
{
    return (b[pos / 8u] >> (pos % 8u)) & 1u;
}

static void
bit_or(uint8_t *b, size_t pos, unsigned int v)
{
    if (v)
        b[pos / 8u] |= (uint8_t)(1u << (pos % 8u));
}

static void
mul128(uint8_t *o, const uint8_t *x, const uint8_t *y)
{
    voleith_gf128_t X, Y, Z;

    voleith_gf128_from_bytes(&X, x);
    voleith_gf128_from_bytes(&Y, y);
    voleith_gf128_mul(&Z, &X, &Y);
    voleith_gf128_to_bytes(o, &Z);
}

/* One v3 QuickSilver session over a circuit: the VOLE correlation, the
 * masks and the challenges, made here, and the prover's outputs. */
typedef struct {
    voleith_circuit_t *c;
    const uint8_t *wit;
    const uint8_t *inst;
    size_t ell;
    unsigned int deg;
    uint8_t *u, *vd, *qd, *d;
    const uint8_t **vc, **qc;
    uint8_t delta[NB], chall_2[3u * NB + 8u];
    uint8_t ubar[MAX_COEFFS + 3u][NB], vbar[MAX_COEFFS + 3u][NB];
    uint8_t qbar[(MAX_COEFFS + 3u) * NB];
    uint8_t a[MAX_COEFFS][32];
    uint8_t *a_out[MAX_COEFFS];
    const uint8_t *a_in[MAX_COEFFS];
    uint8_t a0v[32];
} session_t;

static int
session_init(session_t *s, voleith_circuit_t *c, const uint8_t *wit,
             const uint8_t *inst)
{
    uint8_t t[NB];
    size_t dbytes;

    memset(s, 0, sizeof(*s));
    s->c = c;
    s->wit = wit;
    s->inst = inst;
    s->ell = voleith_qs_ell(c);
    s->deg = voleith_circuit_qs_degree(c);
    if (s->deg + 1u > MAX_COEFFS)
        return -1;
    dbytes = s->ell / 8u + 1u;
    s->u = malloc(dbytes);
    s->vd = malloc(s->ell * NB);
    s->qd = malloc(s->ell * NB);
    s->d = calloc(dbytes, 1);
    s->vc = malloc(s->ell * sizeof(*s->vc));
    s->qc = malloc(s->ell * sizeof(*s->qc));
    if (!s->u || !s->vd || !s->qd || !s->d || !s->vc || !s->qc)
        return -1;
    for (size_t i = 0; i < dbytes; i++)
        s->u[i] = prng();
    for (size_t i = 0; i < s->ell * NB; i++)
        s->vd[i] = prng();
    for (unsigned int k = 0; k < NB; k++)
        s->delta[k] = prng();
    for (size_t i = 0; i < sizeof(s->chall_2); i++)
        s->chall_2[i] = prng();
    for (size_t j = 0; j < s->ell; j++) {
        s->vc[j] = s->vd + j * NB;
        s->qc[j] = s->qd + j * NB;
        for (unsigned int k = 0; k < NB; k++)
            s->qd[j * NB + k] = (uint8_t)(s->vd[j * NB + k] ^
                                          (bit_at(s->u, j) ? s->delta[k] : 0u));
    }
    /* The d + 3 mask pairs: qbar = vbar + ubar * delta. */
    for (unsigned int m = 0; m < s->deg + 3u; m++) {
        for (unsigned int k = 0; k < NB; k++) {
            s->ubar[m][k] = prng();
            s->vbar[m][k] = prng();
        }
        mul128(t, s->ubar[m], s->delta);
        for (unsigned int k = 0; k < NB; k++)
            s->qbar[m * NB + k] = (uint8_t)(s->vbar[m][k] ^ t[k]);
    }
    for (unsigned int i = 0; i <= s->deg; i++) {
        s->a_out[i] = s->a[i];
        s->a_in[i] = s->a[i];
    }
    s->a_in[0] = NULL;
    return 0;
}

static void
session_free(session_t *s)
{
    free(s->u);
    free(s->vd);
    free(s->qd);
    free(s->d);
    free(s->vc);
    free(s->qc);
}

static int
do_prove(session_t *s)
{
    memset(s->a, 0, sizeof(s->a));
    memset(s->d, 0, s->ell / 8u + 1u);
    return voleith_qs_prove_crt(s->c, s->wit, s->inst, LAM, s->u, s->vc,
                                &s->ubar[0][0], &s->vbar[0][0], s->chall_2,
                                s->d, s->a_out);
}

/* The unchecked prover (prover_internal.h): it proves a witness the
 * evaluator refuses, so that the verifier can be given that proof. */
static int
do_prove_unchecked(session_t *s)
{
    memset(s->a, 0, sizeof(s->a));
    memset(s->d, 0, s->ell / 8u + 1u);
    return voleith_qs_prove_crt_unchecked(s->c, s->wit, s->inst, LAM, s->u,
                                          s->vc, &s->ubar[0][0], &s->vbar[0][0],
                                          s->chall_2, s->d, s->a_out);
}

static int
do_verify(session_t *s)
{
    memset(s->a0v, 0, sizeof(s->a0v));
    return voleith_qs_verify_crt(s->c, s->inst, LAM, s->qc, s->d, s->qbar,
                                 s->delta, s->chall_2, s->a_in, s->a0v);
}

/* Number of heap allocations one call makes. */
static long
count_allocs(int (*fn)(session_t *), session_t *s, int *rc_out)
{
    long n;

    g_seen = 0;
    g_fired = 0;
    g_fail_at = LONG_MAX;
    *rc_out = fn(s);
    g_fail_at = -1;
    n = g_seen;
    return n;
}

/* Run fn with allocation k failing.  Returns its result; *fired says
 * whether the failure was delivered. */
static int
run_failing(int (*fn)(session_t *), session_t *s, long k, int *fired)
{
    int rc;

    g_seen = 0;
    g_fired = 0;
    g_fail_at = k;
    rc = fn(s);
    g_fail_at = -1;
    *fired = g_fired;
    return rc;
}

/*
 * The prover's property for one session.  `label` names the witness.  On
 * return the session holds the unfailed proof.
 */
static void
sweep_prover(const char *label, session_t *s)
{
    uint8_t ref_a[MAX_COEFFS][32];
    uint8_t *ref_d;
    size_t dbytes = s->ell / 8u + 1u;
    long n_p, silent, errors;
    int rc, fired;
    char name[160];

    ref_d = malloc(dbytes);
    if (ref_d == NULL) {
        check("scratch allocation", 0);
        return;
    }

    /* Prover. */
    n_p = count_allocs(do_prove, s, &rc);
    snprintf(name, sizeof(name), "%s: prove returns 0", label);
    check(name, rc == 0);
    memcpy(ref_a, s->a, sizeof(ref_a));
    memcpy(ref_d, s->d, dbytes);
    silent = 0;
    errors = 0;
    for (long k = 0; k < n_p; k++) {
        rc = run_failing(do_prove, s, k, &fired);
        if (!fired)
            continue;
        if (rc != 0)
            errors++;
        else if (memcmp(s->a, ref_a, sizeof(ref_a)) != 0 ||
                 memcmp(s->d, ref_d, dbytes) != 0)
            silent++;
    }
    printf("  %s: prover, %ld allocations: %ld report an error, %ld return 0 "
           "with another proof\n",
           label, n_p, errors, silent);
    snprintf(name, sizeof(name),
             "%s: no failed allocation makes prove return 0 with another proof",
             label);
    check(name, silent == 0);
    snprintf(name, sizeof(name), "%s: the prover allocates", label);
    check(name, n_p > 0 && errors > 0);

    /* Restore the unfailed proof for the verifier. */
    rc = do_prove(s);
    snprintf(name, sizeof(name), "%s: prove again returns the same proof",
             label);
    check(name, rc == 0 && memcmp(s->a, ref_a, sizeof(ref_a)) == 0 &&
                    memcmp(s->d, ref_d, dbytes) == 0);
    free(ref_d);
}

/*
 * The verifier's property for the proof the session holds.  expect_accept
 * is what the unfailed verifier must say.
 */
static void
sweep_verifier(const char *label, session_t *s, int expect_accept)
{
    uint8_t ref_a0v[32];
    long n_v, silent, errors;
    int rc, fired;
    char name[160];

    n_v = count_allocs(do_verify, s, &rc);
    memcpy(ref_a0v, s->a0v, sizeof(ref_a0v));
    snprintf(name, sizeof(name), "%s: verify returns 0", label);
    check(name, rc == 0);
    snprintf(name, sizeof(name), "%s: the unfailed verifier %s", label,
             expect_accept ? "accepts" : "rejects");
    check(name, (memcmp(ref_a0v, s->a[0], NB) == 0) == expect_accept);
    silent = 0;
    errors = 0;
    for (long k = 0; k < n_v; k++) {
        rc = run_failing(do_verify, s, k, &fired);
        if (!fired)
            continue;
        if (rc != 0) {
            errors++;
            continue;
        }
        if (memcmp(s->a0v, ref_a0v, sizeof(ref_a0v)) != 0)
            silent++;
    }
    printf("  %s: verifier, %ld allocations: %ld report an error, %ld return "
           "0 with another value\n",
           label, n_v, errors, silent);
    snprintf(name, sizeof(name),
             "%s: no failed allocation makes verify return 0 with another "
             "value",
             label);
    check(name, silent == 0);
    snprintf(name, sizeof(name), "%s: the verifier allocates", label);
    check(name, n_v > 0 && errors > 0);
    /* With silent == 0 every run that returned 0 gave the unfailed value,
     * so for a proof the unfailed verifier rejects none of them accepted. */
}

/*
 * A witness the prover must refuse: with no failed allocation, and with
 * each one failed in turn, prove returns an error.
 */
static void
sweep_refused(const char *label, session_t *s)
{
    long n_p, accepted = 0;
    int rc, fired;
    char name[160];

    n_p = count_allocs(do_prove, s, &rc);
    snprintf(name, sizeof(name), "%s: prove returns an error", label);
    check(name, rc != 0);
    for (long k = 0; k < n_p; k++) {
        rc = run_failing(do_prove, s, k, &fired);
        if (fired && rc == 0)
            accepted++;
    }
    printf("  %s: prover, %ld allocations before it refuses: %ld return 0\n",
           label, n_p, accepted);
    snprintf(name, sizeof(name),
             "%s: no failed allocation makes prove return 0", label);
    check(name, accepted == 0);
}

int
main(void)
{
    static voleith_wire_id in[NST], out[NST];
    static uint8_t wit[WIT_BYTES], forged[WIT_BYTES], inst[NST / 8u];
    static uint8_t x_in[NST / 8u], states[VOLEITH_KECCAK_PERM_WITNESS_BYTES];
    voleith_wire_id x[NX];
    voleith_circuit_t *c;
    uint8_t *vals;
    session_t s;
    const unsigned int a_val = 3u, b_val = 40u; /* a < b, LTW bits */

    printf("=== GF(2) QuickSilver: allocation failures ===\n");

    /* Circuit: witness bits = input state | x (two LTW-bit operands) | the
     * four committed Keccak states. */
    c = voleith_circuit_new();
    if (c == NULL) {
        check("circuit_new", 0);
        return 1;
    }
    for (unsigned int i = 0; i < NST; i++)
        in[i] = voleith_circuit_add_witness(c);
    for (unsigned int i = 0; i < NX; i++)
        x[i] = voleith_circuit_add_witness(c);
    voleith_keccak_f1600_perm_circuit(c, in, out);
    for (unsigned int i = 0; i < NST; i++)
        voleith_circuit_assert_equal(c, out[i],
                                     voleith_circuit_add_instance(c));
    for (unsigned int i = 0; i < LTW; i++)
        voleith_circuit_assert_zero(
            c,
            voleith_circuit_add_and(c, x[i], voleith_circuit_add_not(c, x[i])));
    voleith_assert_lt_highdeg_bit(c, x, x + LTW, LTW);
    check("circuit ok", voleith_circuit_ok(c));
    check("witness length as laid out here",
          voleith_circuit_witness_count(c) == WIT_BITS);
    check("four round-match segments and one less-than entry",
          voleith_circuit_highdeg_count(c) == VOLEITH_KECCAK_D16_NSEG + 1u);

    /* Witness. */
    for (size_t i = 0; i < sizeof(x_in); i++)
        x_in[i] = prng();
    voleith_keccak_f1600_perm_build_witness(x_in, states);
    memset(wit, 0, sizeof(wit));
    memcpy(wit, x_in, sizeof(x_in));
    for (unsigned int i = 0; i < LTW; i++) { /* most significant bit first */
        bit_or(wit, NST + i, (a_val >> (LTW - 1u - i)) & 1u);
        bit_or(wit, NST + LTW + i, (b_val >> (LTW - 1u - i)) & 1u);
    }
    for (size_t i = 0; i < 8u * sizeof(states); i++)
        bit_or(wit, NST + NX + i, bit_at(states, i));
    /* The output state st24 is the last committed state. */
    memcpy(inst, states + sizeof(states) - sizeof(inst), sizeof(inst));

    vals = calloc(voleith_circuit_wire_count(c) / 8u + 8u, 1);
    if (vals == NULL) {
        check("scratch allocation", 0);
        return 1;
    }
    check("evaluator accepts the witness",
          voleith_circuit_eval(c, wit, inst, vals) == 1);

    if (session_init(&s, c, wit, inst) != 0) {
        check("session init", 0);
        return 1;
    }
    sweep_prover("honest witness", &s);
    sweep_verifier("honest witness", &s, 1);
    session_free(&s);

    /* A witness that is not a Keccak execution in segment 0: another input
     * with the committed states of the first.  The evaluator evaluates the
     * round match, and the prover refuses the witness before it commits. */
    memcpy(forged, wit, sizeof(wit));
    forged[0] ^= 1u;
    check("evaluator refuses the witness with an input bit changed",
          voleith_circuit_eval(c, forged, inst, vals) == 0);
    if (session_init(&s, c, forged, inst) != 0) {
        check("session init", 0);
        return 1;
    }
    sweep_refused("input bit changed", &s);

    /* The proof of that witness, which only the unchecked prover makes.
     * The unfailed verifier must reject it for the round match (a bit
     * changed in the d of the honest proof would be rejected whatever the
     * circuit is), and a failed allocation must give an error or that same
     * value. */
    check("the unchecked prover proves the witness with an input bit changed",
          do_prove_unchecked(&s) == 0);
    sweep_verifier("proof of an input bit changed", &s, 0);
    session_free(&s);

    free(vals);
    voleith_circuit_free(c);
    printf("%d/%d tests passed\n", pass_count, test_count);
    return pass_count == test_count ? 0 : 1;
}
