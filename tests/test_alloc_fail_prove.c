/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * test_alloc_fail_prove.c - a failed allocation never makes a prover publish
 * another proof than the run without the failure.
 *
 * A proof opens the vector commitment at the indices decoded from chall_3,
 * and the prover moves to the next counter when that opening needs more than
 * T_open nodes.  voleith_bavc_open reported that case and a failed allocation
 * with one return value, and the six grinding loops (three fields, v2 and
 * v3) moved to the next counter on both.  One failed allocation in the
 * opening therefore gave a valid proof with another counter: a second
 * opening of the commitment a run without the failure opens elsewhere.  With
 * a fixed or derived prover seed the two runs share the commitment, and the
 * two openings together give every seed of each tree whose index differs,
 * hence the VOLE secret u and the witness (d + u).
 *
 * For each field on a v2 and a v3 set, and for GF(2) on em_128s where
 * several counters are refused before one opens, the test fails each heap
 * allocation of one prove call in turn and requires:
 *   1. prove returns an error, or the byte-identical proof of the unfailed
 *      call;
 *   2. verify of a changed proof and of the proof under another instance
 *      never returns 0, whatever allocation fails.
 * It also checks the return values of voleith_bavc_open directly: more than
 * T_open nodes is VOLEITH_BAVC_OPEN_RETRY, a failed allocation is -1, on
 * index sets of both kinds.
 *
 * The allocator is intercepted with the linker's --wrap mechanism (GNU ld; the
 * CMake target is gated to non-Apple hosts, like test_qs_alloc_fail_bit).
 * Serial calls only: the injection counter is not thread-safe.
 */

#include "circuit.h"
#include "gf16_circuit.h"
#include "gf16_proof.h"
#include "gf8_circuit.h"
#include "gf8_proof.h"
#include "proof.h"
#include "vc.h"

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
    if (g_seen++ != g_fail_at || g_fail_at < 0)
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
__wrap_calloc(size_t a, size_t b)
{
    if (inject())
        return NULL;
    return __real_calloc(a, b);
}

void *
__wrap_realloc(void *p, size_t n)
{
    if (inject())
        return NULL;
    return __real_realloc(p, n);
}

/* Arm the injector: allocation k of the next call fails (-1: none). */
static void
arm(long k)
{
    g_seen = 0;
    g_fired = 0;
    g_fail_at = k;
}

/* Stop injecting; g_fired and g_seen keep what the call left. */
static void
disarm(void)
{
    g_fail_at = -1;
}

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

static const uint8_t FS_SEED[] = "test_alloc_fail_prove";
static const uint8_t PROVER_SEED[32] = "test_alloc_fail_prove seed";

enum field { F_BIT, F_GF8, F_GF16 };

/* One statement: a field, a set, a circuit, a witness and an instance. */
typedef struct {
    enum field field;
    const voleith_params_t *params;
    void *circuit;
} stmt_t;

static const uint8_t bit_wit[2] = {0xff, 0xff};
static const uint8_t gf8_wit[4] = {0x01, 0x01, 0x01, 0x01};
static const voleith_gf16_t gf16_wit[2] = {0x0001, 0x0001};

static int
stmt_init(stmt_t *s, enum field field, const voleith_params_t *params)
{
    s->field = field;
    s->params = params;
    s->circuit = NULL;
    if (field == F_BIT) {
        voleith_circuit_t *c = voleith_circuit_new();
        voleith_wire_id x[16], a;

        if (c == NULL)
            return -1;
        for (int i = 0; i < 16; i++)
            x[i] = voleith_circuit_add_witness(c);
        a = x[0];
        for (int i = 1; i < 16; i++)
            a = voleith_circuit_add_and(c, a, x[i]);
        voleith_circuit_assert_equal(c, a, voleith_circuit_add_instance(c));
        s->circuit = c;
    } else if (field == F_GF8) {
        voleith_gf8_circuit_t *c = voleith_gf8_circuit_new();
        voleith_gf8_wire_id x[4], a;

        if (c == NULL)
            return -1;
        for (int i = 0; i < 4; i++)
            x[i] = voleith_gf8_add_witness(c);
        a = x[0];
        for (int i = 1; i < 4; i++)
            a = voleith_gf8_add_mul(c, a, x[i]);
        voleith_gf8_assert_equal(c, a, voleith_gf8_add_instance(c));
        s->circuit = c;
    } else {
        voleith_gf16_circuit_t *c = voleith_gf16_circuit_new();
        voleith_gf16_wire_id x0, x1;

        if (c == NULL)
            return -1;
        x0 = voleith_gf16_add_witness(c);
        x1 = voleith_gf16_add_witness(c);
        voleith_gf16_assert_equal(c, voleith_gf16_add_mul(c, x0, x1),
                                  voleith_gf16_add_instance(c));
        s->circuit = c;
    }
    return 0;
}

static void
stmt_free(stmt_t *s)
{
    if (s->field == F_BIT)
        voleith_circuit_free(s->circuit);
    else if (s->field == F_GF8)
        voleith_gf8_circuit_free(s->circuit);
    else
        voleith_gf16_circuit_free(s->circuit);
}

static int
stmt_prove(const stmt_t *s, voleith_proof_t *out)
{
    static const uint8_t bit_inst[1] = {0x01};
    static const uint8_t gf8_inst[1] = {0x01};
    static const voleith_gf16_t gf16_inst[1] = {0x0001};

    if (s->field == F_BIT)
        return voleith_prove(out, s->params, s->circuit, bit_wit,
                             sizeof(bit_wit), bit_inst, 1, FS_SEED,
                             sizeof(FS_SEED), NULL, PROVER_SEED);
    if (s->field == F_GF8)
        return voleith_gf8_prove(out, s->params, s->circuit, gf8_wit,
                                 sizeof(gf8_wit), gf8_inst, 1, FS_SEED,
                                 sizeof(FS_SEED), NULL, PROVER_SEED);
    return voleith_gf16_prove(out, s->params, s->circuit, gf16_wit, 2,
                              gf16_inst, 1, FS_SEED, sizeof(FS_SEED), NULL,
                              PROVER_SEED);
}

/* Verify against the instance 1, or against 0 when other_inst is set. */
static int
stmt_verify(const stmt_t *s, const voleith_proof_t *proof, int other_inst)
{
    uint8_t inst8[1];
    voleith_gf16_t inst16[1];

    inst8[0] = other_inst ? 0x00 : 0x01;
    inst16[0] = other_inst ? 0x0000 : 0x0001;
    if (s->field == F_BIT)
        return voleith_verify(proof, s->params, s->circuit, inst8, 1, FS_SEED,
                              sizeof(FS_SEED), NULL);
    if (s->field == F_GF8)
        return voleith_gf8_verify(proof, s->params, s->circuit, inst8, 1,
                                  FS_SEED, sizeof(FS_SEED), NULL);
    return voleith_gf16_verify(proof, s->params, s->circuit, inst16, 1, FS_SEED,
                               sizeof(FS_SEED), NULL);
}

/* Fail each allocation of verify in turn; return how many runs accepted. */
static long
sweep_verify(const stmt_t *s, const voleith_proof_t *proof, int other_inst,
             long *injected)
{
    long n, accepted = 0;

    arm(-1);
    (void)stmt_verify(s, proof, other_inst);
    n = g_seen;
    for (long k = 0; k < n; k++) {
        int rc;

        arm(k);
        rc = stmt_verify(s, proof, other_inst);
        disarm();
        if (!g_fired)
            continue;
        (*injected)++;
        if (rc == 0)
            accepted++;
    }
    return accepted;
}

static void
sweep_stmt(const char *label, enum field field, const voleith_params_t *params)
{
    voleith_proof_t ref = {NULL, 0};
    voleith_proof_t bad = {NULL, 0};
    long n, injected = 0, errors = 0, same = 0, other = 0;
    long vinj = 0, vacc = 0;
    char name[160];
    stmt_t s;

    if (stmt_init(&s, field, params) != 0) {
        snprintf(name, sizeof(name), "%s: circuit", label);
        check(name, 0);
        return;
    }

    arm(-1);
    snprintf(name, sizeof(name), "%s: unfailed prove", label);
    if (stmt_prove(&s, &ref) != 0) {
        check(name, 0);
        stmt_free(&s);
        return;
    }
    n = g_seen;
    check(name, 1);
    snprintf(name, sizeof(name), "%s: unfailed proof verifies", label);
    check(name, stmt_verify(&s, &ref, 0) == 0);

    for (long k = 0; k < n; k++) {
        voleith_proof_t p = {NULL, 0};
        int rc;

        arm(k);
        rc = stmt_prove(&s, &p);
        disarm();
        if (g_fired) {
            injected++;
            if (rc != 0)
                errors++;
            else if (p.len == ref.len && memcmp(p.data, ref.data, ref.len) == 0)
                same++;
            else
                other++;
        }
        if (rc == 0)
            voleith_proof_free(&p);
    }
    printf("  %-22s prove: %ld allocations failed in turn: %ld error, "
           "%ld same proof, %ld another proof\n",
           label, injected, errors, same, other);
    snprintf(name, sizeof(name), "%s: allocations were failed", label);
    check(name, injected > 0 && errors > 0);
    snprintf(name, sizeof(name), "%s: no failed allocation gives another proof",
             label);
    check(name, other == 0);

    /* A changed proof, and the proof under another instance: the unfailed
     * verifier rejects both, and so must every run with a failure. */
    bad.len = ref.len;
    bad.data = __real_malloc(ref.len);
    if (bad.data == NULL) {
        check("scratch allocation", 0);
        voleith_proof_free(&ref);
        stmt_free(&s);
        return;
    }
    memcpy(bad.data, ref.data, ref.len);
    bad.data[ref.len / 2] ^= 0x04;
    snprintf(name, sizeof(name), "%s: changed proof rejected", label);
    check(name, stmt_verify(&s, &bad, 0) != 0);
    snprintf(name, sizeof(name), "%s: other instance rejected", label);
    check(name, stmt_verify(&s, &ref, 1) != 0);
    vacc += sweep_verify(&s, &bad, 0, &vinj);
    vacc += sweep_verify(&s, &ref, 1, &vinj);
    snprintf(name, sizeof(name), "%s: no failed allocation makes verify accept",
             label);
    check(name, vinj > 0 && vacc == 0);
    /* The honest proof under a failure: must return, either way. */
    (void)sweep_verify(&s, &ref, 0, &vinj);

    free(bad.data);
    voleith_proof_free(&ref);
    stmt_free(&s);
}

/* xorshift64: index sets for the opening checks. */
static uint64_t g_rng = 0x9E3779B97F4A7C15ull;

static uint64_t
rng(void)
{
    g_rng ^= g_rng << 13;
    g_rng ^= g_rng >> 7;
    g_rng ^= g_rng << 17;
    return g_rng;
}

/*
 * voleith_bavc_open on one commitment: an index set that opens and one that
 * needs more than T_open nodes, each with no failure and with each of its
 * allocations failing.
 */
static void
check_open(const char *label, const voleith_params_t *params)
{
    static const uint8_t iv[16] = {7};
    uint8_t root[32];
    size_t idx_ok[VOLEITH_MAX_TAU], idx_retry[VOLEITH_MAX_TAU];
    size_t idx[VOLEITH_MAX_TAU];
    voleith_bavc_opening_t op;
    voleith_vc_params_t vcp;
    voleith_bavc_t bavc;
    int have_ok = 0, have_retry = 0, rc;
    long n_ok, n_retry;
    char name[160];

    memset(root, 0x42, sizeof(root));
    if (voleith_vc_params_init(&vcp, (int)params->lambda, (int)params->tau,
                               (int)params->w_grind, (int)params->n_leafcom,
                               (int)params->T_open) != 0 ||
        voleith_bavc_commit(&bavc, &vcp, root, iv, NULL) != 0) {
        snprintf(name, sizeof(name), "%s: commit", label);
        check(name, 0);
        return;
    }

    for (int t = 0; t < 100000 && !(have_ok && have_retry); t++) {
        for (int i = 0; i < vcp.tau; i++)
            idx[i] = (size_t)(rng() % voleith_vc_N(&vcp, i));
        arm(-1);
        rc = voleith_bavc_open(&op, &bavc, &vcp, idx);
        if (rc == 0) {
            voleith_bavc_opening_free(&op);
            if (!have_ok)
                memcpy(idx_ok, idx, sizeof(idx));
            have_ok = 1;
        } else if (rc == VOLEITH_BAVC_OPEN_RETRY) {
            if (!have_retry)
                memcpy(idx_retry, idx, sizeof(idx));
            have_retry = 1;
        }
    }
    snprintf(name, sizeof(name), "%s: found an index set that opens", label);
    check(name, have_ok);
    snprintf(name, sizeof(name), "%s: found an index set above T_open (RETRY)",
             label);
    check(name, have_retry);
    if (!have_ok || !have_retry) {
        voleith_bavc_free(&bavc);
        return;
    }

    /* The opening index set: every allocation failure is -1. */
    arm(-1);
    rc = voleith_bavc_open(&op, &bavc, &vcp, idx_ok);
    n_ok = g_seen;
    if (rc == 0)
        voleith_bavc_opening_free(&op);
    snprintf(name, sizeof(name), "%s: open allocates", label);
    check(name, rc == 0 && n_ok > 0);
    for (long k = 0; k < n_ok; k++) {
        arm(k);
        rc = voleith_bavc_open(&op, &bavc, &vcp, idx_ok);
        disarm();
        snprintf(name, sizeof(name),
                 "%s: opening set, allocation %ld fails: -1, no data", label,
                 k);
        check(name, g_fired && rc == -1 && op.data == NULL);
        if (rc == 0)
            voleith_bavc_opening_free(&op);
    }

    /* The RETRY index set: RETRY without a failure and nothing allocated;
     * -1, not RETRY, when its allocation fails. */
    arm(-1);
    rc = voleith_bavc_open(&op, &bavc, &vcp, idx_retry);
    n_retry = g_seen;
    snprintf(name, sizeof(name), "%s: RETRY set returns RETRY, no data", label);
    check(name, rc == VOLEITH_BAVC_OPEN_RETRY && op.data == NULL);
    for (long k = 0; k < n_retry; k++) {
        arm(k);
        rc = voleith_bavc_open(&op, &bavc, &vcp, idx_retry);
        disarm();
        snprintf(name, sizeof(name),
                 "%s: RETRY set, allocation %ld fails: -1, not RETRY", label,
                 k);
        check(name, g_fired && rc == -1 && op.data == NULL);
    }

    /* An index out of range is an error, not a retry. */
    memcpy(idx, idx_ok, sizeof(idx));
    idx[0] = voleith_vc_N(&vcp, 0);
    rc = voleith_bavc_open(&op, &bavc, &vcp, idx);
    snprintf(name, sizeof(name), "%s: index out of range is -1", label);
    check(name, rc == -1);

    voleith_bavc_free(&bavc);
}

int
main(void)
{
    printf("=== allocation failure in prove: no other proof ===\n");

    sweep_stmt("GF(2) em_128f", F_BIT, &voleith_params_em_128f);
    sweep_stmt("GF(2) em_128f_v3", F_BIT, &voleith_params_em_128f_v3);
    sweep_stmt("GF(2) em_128s", F_BIT, &voleith_params_em_128s);
    sweep_stmt("GF(2) em_128s_v3", F_BIT, &voleith_params_em_128s_v3);
    sweep_stmt("GF(2^8) em_128f", F_GF8, &voleith_params_em_128f);
    sweep_stmt("GF(2^8) em_128f_v3", F_GF8, &voleith_params_em_128f_v3);
    sweep_stmt("GF(2^16) em_128f", F_GF16, &voleith_params_em_128f);
    sweep_stmt("GF(2^16) em_128f_v3", F_GF16, &voleith_params_em_128f_v3);

    check_open("em_128f", &voleith_params_em_128f);
    check_open("em_128f_v3", &voleith_params_em_128f_v3);
    check_open("em_256f", &voleith_params_em_256f);

    printf("%d/%d tests passed\n", pass_count, test_count);
    return pass_count == test_count ? 0 : 1;
}
