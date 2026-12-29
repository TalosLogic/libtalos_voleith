/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * test_two_phase_misuse.c - the two-phase respond functions refuse a
 * chall_1 of the wrong length and a circuit other than the context's.
 *
 * The two-phase entries (prove_commit / prove_respond, verify_reconstruct /
 * verify_respond) let a caller derive chall_1 from a transcript of its own.
 * Two things about the respond step were left to the caller and were
 * out-of-bounds reads when the caller got them wrong:
 *
 *   - The length of chall_1.  It depends on the parameter set (v2:
 *     5 * lambda / 8 + 8 bytes; v3: 8 * lambda / 8 + 8), the functions read
 *     it without a length, and the headers gave the v2 length for every
 *     set.  voleith_chall1_bytes now takes the parameter set, and the
 *     respond functions take the length and refuse any other.
 *   - The circuit.  The context sizes every table the respond step uses, so
 *     the circuit must be the one committed or reconstructed.  The respond
 *     functions now compare its fingerprint with the context's.
 *
 * For each field (GF(2), GF(2^8), GF(2^16)) and a v2 and a v3 set at lambda
 * 128 and 256, this checks: a short, a long and the other family's length
 * are refused; another circuit, and the committed circuit after a gate was
 * added to it, are refused; a refused call does not use up the context; the
 * right call then succeeds and verifies; and a prover context answers once.
 *
 * "Another circuit" with more multiplications fails verification whether or
 * not the respond step compares fingerprints, so on the verifier's side that
 * case alone does not show the comparison is made.  The case that does is a
 * circuit with the same relation and one unused constant gate added: it adds
 * no committed value and no hashed item, so a respond step that did not
 * compare would compute the same values as for the reconstructed circuit
 * (after writing one entry past a table sized for it).  It must be refused.
 *
 * The first check of each case (a short chall_1 is refused) guards the rest:
 * a library without the checks would read out of bounds in the calls that
 * follow, so they are not made and are counted as failed.
 */

#include "circuit.h"
#include "gf16_circuit.h"
#include "gf16_proof.h"
#include "gf8_circuit.h"
#include "gf8_proof.h"
#include "proof.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int pass_count = 0;
static int test_count = 0;

static void
check(const char *field, const char *set, const char *what, int cond)
{
    test_count++;
    if (cond)
        pass_count++;
    else
        printf("  FAIL: [%s %s] %s\n", field, set, what);
}

static const uint8_t FS[] = "test_two_phase_misuse";
static const uint8_t RHO[32] = "test_two_phase_misuse rho rho r";

/* ---------------------------------------------------------------- fields */

/*
 * One field's two-phase entries behind void pointers.  mk(extra) builds a
 * chain of multiplications (AND gates in GF(2)) over an all-ones witness,
 * its last wire equal to the one instance element (1), with `extra` more
 * gates; grow adds a gate to a built circuit; pad adds a constant gate that
 * nothing uses.
 */
typedef struct {
    const char *name;
    void *(*mk)(unsigned int extra);
    void (*grow)(void *c);
    void (*pad)(void *c);
    void (*cfree)(void *c);
    size_t (*blob)(const voleith_params_t *p, const void *c);
    int (*commit)(void **ctx, const voleith_params_t *p, const void *c,
                  uint8_t *blob);
    int (*prespond)(voleith_proof_t *out, void *ctx, const void *c,
                    const uint8_t *ch, size_t len);
    void (*pfree)(void *ctx);
    int (*recon)(void **ctx, const voleith_proof_t *pr,
                 const voleith_params_t *p, const void *c, uint8_t *blob);
    int (*vrespond)(void *ctx, const void *c, const uint8_t *ch, size_t len);
    void (*vfree)(void *ctx);
} field_ops_t;

/* GF(2): 16 witness bits, 15 + extra AND gates. */
static const uint8_t BIT_WIT[2] = {0xff, 0xff};
static const uint8_t BIT_INST[1] = {0x01};

static void *
bit_mk(unsigned int extra)
{
    voleith_circuit_t *c = voleith_circuit_new();
    voleith_wire_id x[16], a;

    if (c == NULL)
        return NULL;
    for (int i = 0; i < 16; i++)
        x[i] = voleith_circuit_add_witness(c);
    a = x[0];
    for (unsigned int i = 0; i < 15u + extra; i++)
        a = voleith_circuit_add_and(c, a, x[(i + 1u) % 16u]);
    voleith_circuit_assert_equal(c, a, voleith_circuit_add_instance(c));
    return c;
}

static void
bit_grow(void *c)
{
    (void)voleith_circuit_add_and(c, 0, 1);
}

static void
bit_pad(void *c)
{
    (void)voleith_circuit_add_const(c, 0);
}

static void
bit_cfree(void *c)
{
    voleith_circuit_free(c);
}

static size_t
bit_blob(const voleith_params_t *p, const void *c)
{
    return voleith_commit_blob_size(p, c);
}

static int
bit_commit(void **ctx, const voleith_params_t *p, const void *c, uint8_t *blob)
{
    voleith_prover_commit_t *pc = NULL;
    int r = voleith_prove_commit(&pc, p, c, BIT_WIT, BIT_INST, FS, sizeof(FS),
                                 blob, NULL, RHO);

    *ctx = pc;
    return r;
}

static int
bit_prespond(voleith_proof_t *out, void *ctx, const void *c, const uint8_t *ch,
             size_t len)
{
    return voleith_prove_respond(out, ctx, c, BIT_WIT, BIT_INST, ch, len);
}

static void
bit_pfree(void *ctx)
{
    voleith_prover_commit_free(ctx);
}

static int
bit_recon(void **ctx, const voleith_proof_t *pr, const voleith_params_t *p,
          const void *c, uint8_t *blob)
{
    voleith_verifier_reconstruct_t *vc = NULL;
    int r = voleith_verify_reconstruct(&vc, pr, p, c, blob, NULL, BIT_INST,
                                       sizeof(BIT_INST), FS, sizeof(FS));

    *ctx = vc;
    return r;
}

static int
bit_vrespond(void *ctx, const void *c, const uint8_t *ch, size_t len)
{
    return voleith_verify_respond(ctx, c, BIT_INST, ch, len);
}

static void
bit_vfree(void *ctx)
{
    voleith_verifier_reconstruct_free(ctx);
}

/* GF(2^8): 4 witness bytes, 3 + extra multiplications. */
static const uint8_t GF8_WIT[4] = {0x01, 0x01, 0x01, 0x01};
static const uint8_t GF8_INST[1] = {0x01};

static void *
gf8_mk(unsigned int extra)
{
    voleith_gf8_circuit_t *c = voleith_gf8_circuit_new();
    voleith_gf8_wire_id x[4], a;

    if (c == NULL)
        return NULL;
    for (int i = 0; i < 4; i++)
        x[i] = voleith_gf8_add_witness(c);
    a = x[0];
    for (unsigned int i = 0; i < 3u + extra; i++)
        a = voleith_gf8_add_mul(c, a, x[(i + 1u) % 4u]);
    voleith_gf8_assert_equal(c, a, voleith_gf8_add_instance(c));
    return c;
}

static void
gf8_grow(void *c)
{
    (void)voleith_gf8_add_mul(c, 0, 1);
}

static void
gf8_pad(void *c)
{
    (void)voleith_gf8_add_const(c, 0x00);
}

static void
gf8_cfree(void *c)
{
    voleith_gf8_circuit_free(c);
}

static size_t
gf8_blob(const voleith_params_t *p, const void *c)
{
    return voleith_gf8_commit_blob_size(p, c);
}

static int
gf8_commit(void **ctx, const voleith_params_t *p, const void *c, uint8_t *blob)
{
    voleith_gf8_prover_commit_t *pc = NULL;
    int r = voleith_gf8_prove_commit(&pc, p, c, GF8_WIT, GF8_INST, FS,
                                     sizeof(FS), blob, NULL, RHO);

    *ctx = pc;
    return r;
}

static int
gf8_prespond(voleith_proof_t *out, void *ctx, const void *c, const uint8_t *ch,
             size_t len)
{
    return voleith_gf8_prove_respond(out, ctx, c, GF8_WIT, GF8_INST, ch, len);
}

static void
gf8_pfree(void *ctx)
{
    voleith_gf8_prover_commit_free(ctx);
}

static int
gf8_recon(void **ctx, const voleith_proof_t *pr, const voleith_params_t *p,
          const void *c, uint8_t *blob)
{
    voleith_gf8_verifier_reconstruct_t *vc = NULL;
    int r = voleith_gf8_verify_reconstruct(&vc, pr, p, c, blob, NULL, GF8_INST,
                                           sizeof(GF8_INST), FS, sizeof(FS));

    *ctx = vc;
    return r;
}

static int
gf8_vrespond(void *ctx, const void *c, const uint8_t *ch, size_t len)
{
    return voleith_gf8_verify_respond(ctx, c, GF8_INST, ch, len, NULL);
}

static void
gf8_vfree(void *ctx)
{
    voleith_gf8_verifier_reconstruct_free(ctx);
}

/* GF(2^16): 2 witness elements, 1 + extra multiplications. */
static const voleith_gf16_t GF16_WIT[2] = {0x0001, 0x0001};
static const voleith_gf16_t GF16_INST[1] = {0x0001};

static void *
gf16_mk(unsigned int extra)
{
    voleith_gf16_circuit_t *c = voleith_gf16_circuit_new();
    voleith_gf16_wire_id x[2], a;

    if (c == NULL)
        return NULL;
    x[0] = voleith_gf16_add_witness(c);
    x[1] = voleith_gf16_add_witness(c);
    a = x[0];
    for (unsigned int i = 0; i < 1u + extra; i++)
        a = voleith_gf16_add_mul(c, a, x[(i + 1u) % 2u]);
    voleith_gf16_assert_equal(c, a, voleith_gf16_add_instance(c));
    return c;
}

static void
gf16_grow(void *c)
{
    (void)voleith_gf16_add_mul(c, 0, 1);
}

static void
gf16_pad(void *c)
{
    (void)voleith_gf16_add_const(c, 0x0000);
}

static void
gf16_cfree(void *c)
{
    voleith_gf16_circuit_free(c);
}

static size_t
gf16_blob(const voleith_params_t *p, const void *c)
{
    return voleith_gf16_commit_blob_size(p, c);
}

static int
gf16_commit(void **ctx, const voleith_params_t *p, const void *c, uint8_t *blob)
{
    voleith_gf16_prover_commit_t *pc = NULL;
    int r = voleith_gf16_prove_commit(&pc, p, c, GF16_WIT, GF16_INST, FS,
                                      sizeof(FS), blob, NULL, RHO);

    *ctx = pc;
    return r;
}

static int
gf16_prespond(voleith_proof_t *out, void *ctx, const void *c, const uint8_t *ch,
              size_t len)
{
    return voleith_gf16_prove_respond(out, ctx, c, GF16_WIT, GF16_INST, ch,
                                      len);
}

static void
gf16_pfree(void *ctx)
{
    voleith_gf16_prover_commit_free(ctx);
}

static int
gf16_recon(void **ctx, const voleith_proof_t *pr, const voleith_params_t *p,
           const void *c, uint8_t *blob)
{
    voleith_gf16_verifier_reconstruct_t *vc = NULL;
    int r = voleith_gf16_verify_reconstruct(&vc, pr, p, c, blob, NULL,
                                            GF16_INST, 1, FS, sizeof(FS));

    *ctx = vc;
    return r;
}

static int
gf16_vrespond(void *ctx, const void *c, const uint8_t *ch, size_t len)
{
    return voleith_gf16_verify_respond(ctx, c, GF16_INST, ch, len);
}

static void
gf16_vfree(void *ctx)
{
    voleith_gf16_verifier_reconstruct_free(ctx);
}

static const field_ops_t FIELDS[3] = {
    {"GF(2)", bit_mk, bit_grow, bit_pad, bit_cfree, bit_blob, bit_commit,
     bit_prespond, bit_pfree, bit_recon, bit_vrespond, bit_vfree},
    {"GF(2^8)", gf8_mk, gf8_grow, gf8_pad, gf8_cfree, gf8_blob, gf8_commit,
     gf8_prespond, gf8_pfree, gf8_recon, gf8_vrespond, gf8_vfree},
    {"GF(2^16)", gf16_mk, gf16_grow, gf16_pad, gf16_cfree, gf16_blob,
     gf16_commit, gf16_prespond, gf16_pfree, gf16_recon, gf16_vrespond,
     gf16_vfree},
};

/* ------------------------------------------------------------------ run */

static void
run(const field_ops_t *f, const char *set, const voleith_params_t *p)
{
    uint8_t ch[VOLEITH_CHALL1_BYTES_MAX + 16];
    size_t nb = p->lambda / 8u;
    size_t len = voleith_chall1_bytes(p);
    /* The length of the other family at this lambda. */
    size_t other_len =
        (p->vole_kind == VOLEITH_VOLE_V3_CRT ? 5u : 8u) * nb + 8u;
    void *c = f->mk(0), *other = f->mk(1), *padded = f->mk(0);
    void *pc = NULL, *pc2 = NULL, *vc = NULL, *vcp = NULL;
    voleith_proof_t pr = {NULL, 0}, junk = {NULL, 0};
    uint8_t *blob = NULL;
    size_t bl;

    for (size_t i = 0; i < sizeof(ch); i++)
        ch[i] = (uint8_t)(0x5cu + 7u * i);
    if (c == NULL || other == NULL || padded == NULL)
        goto setup_failed;
    f->pad(padded);
    bl = f->blob(p, c) > f->blob(p, other) ? f->blob(p, c) : f->blob(p, other);
    blob = malloc(bl);
    if (blob == NULL || f->commit(&pc, p, c, blob) != 0)
        goto setup_failed;

    /* The guard: without the length check nothing below is safe to call. */
    if (f->prespond(&junk, pc, c, ch, len - 1u) == 0) {
        check(f->name, set, "prover: a short chall_1 is refused", 0);
        check(f->name, set, "remaining checks not run", 0);
        voleith_proof_free(&junk);
        goto out;
    }
    check(f->name, set, "prover: a short chall_1 is refused", 1);
    check(f->name, set, "prover: a long chall_1 is refused",
          f->prespond(&junk, pc, c, ch, len + 1u) != 0);
    check(f->name, set, "prover: the other family's length is refused",
          f->prespond(&junk, pc, c, ch, other_len) != 0);
    check(f->name, set, "prover: another circuit is refused",
          f->prespond(&junk, pc, other, ch, len) != 0);
    check(f->name, set, "prover: the circuit plus one unused gate is refused",
          f->prespond(&junk, pc, padded, ch, len) != 0);
    check(f->name, set, "prover: the context still answers after refusals",
          f->prespond(&pr, pc, c, ch, len) == 0);
    check(f->name, set, "prover: a context answers once",
          f->prespond(&junk, pc, c, ch, len) != 0);
    if (pr.data == NULL)
        goto out;

    if (f->recon(&vc, &pr, p, c, blob) != 0) {
        check(f->name, set, "verifier: reconstruct", 0);
        goto out;
    }
    check(f->name, set, "verifier: a short chall_1 is refused",
          f->vrespond(vc, c, ch, len - 1u) != 0);
    check(f->name, set, "verifier: a long chall_1 is refused",
          f->vrespond(vc, c, ch, len + 1u) != 0);
    check(f->name, set, "verifier: the other family's length is refused",
          f->vrespond(vc, c, ch, other_len) != 0);
    check(f->name, set, "verifier: another circuit is refused",
          f->vrespond(vc, other, ch, len) != 0);
    check(f->name, set, "verifier: the circuit plus one unused gate is refused",
          f->vrespond(vc, padded, ch, len) != 0);
    /* The proof names its circuit: reconstruct refuses the padded one, so
     * the respond step's comparison is the only check on this path. */
    check(f->name, set, "verifier: reconstruct refuses the padded circuit",
          f->recon(&vcp, &pr, p, padded, blob) != 0);
    check(f->name, set, "verifier: the proof verifies",
          f->vrespond(vc, c, ch, len) == 0);
    ch[len - 1u] ^= 0x01;
    check(f->name, set, "verifier: another chall_1 of the right length fails",
          f->vrespond(vc, c, ch, len) != 0);
    ch[len - 1u] ^= 0x01;

    /* The committed circuit object, with a gate added after the commit. */
    if (f->commit(&pc2, p, c, blob) != 0) {
        check(f->name, set, "second commit", 0);
        goto out;
    }
    f->grow(c);
    check(f->name, set, "prover: the circuit grown after commit is refused",
          f->prespond(&junk, pc2, c, ch, len) != 0);
    check(f->name, set,
          "verifier: the circuit grown after reconstruct is refused",
          f->vrespond(vc, c, ch, len) != 0);
    goto out;

setup_failed:
    check(f->name, set, "setup", 0);
out:
    voleith_proof_free(&pr);
    f->pfree(pc);
    f->pfree(pc2);
    f->vfree(vc);
    f->vfree(vcp);
    f->cfree(c);
    f->cfree(other);
    f->cfree(padded);
    free(blob);
}

/*
 * A NULL parameter set, with threading options that ask for a pool of the
 * library's own.  The GF(2^8) and GF(2^16) reconstruct functions sized that
 * pool from the parameter set before any argument was checked.
 */
static void
test_reconstruct_null_params(void)
{
    static const voleith_threading_opts_t opts = {2, NULL};
    uint8_t data[64], blob[64];
    voleith_proof_t pr = {data, sizeof(data)};
    void *c;

    memset(data, 0, sizeof(data));

    c = bit_mk(0);
    if (c != NULL) {
        voleith_verifier_reconstruct_t *vc = NULL;
        int r =
            voleith_verify_reconstruct(&vc, &pr, NULL, c, blob, &opts, BIT_INST,
                                       sizeof(BIT_INST), FS, sizeof(FS));

        check("GF(2)", "no set", "reconstruct refuses a NULL parameter set",
              r == -1 && vc == NULL);
        bit_cfree(c);
    }
    c = gf8_mk(0);
    if (c != NULL) {
        voleith_gf8_verifier_reconstruct_t *vc = NULL;
        int r = voleith_gf8_verify_reconstruct(&vc, &pr, NULL, c, blob, &opts,
                                               GF8_INST, sizeof(GF8_INST), FS,
                                               sizeof(FS));

        check("GF(2^8)", "no set", "reconstruct refuses a NULL parameter set",
              r == -1 && vc == NULL);
        gf8_cfree(c);
    }
    c = gf16_mk(0);
    if (c != NULL) {
        voleith_gf16_verifier_reconstruct_t *vc = NULL;
        int r = voleith_gf16_verify_reconstruct(&vc, &pr, NULL, c, blob, &opts,
                                                GF16_INST, 1, FS, sizeof(FS));

        check("GF(2^16)", "no set", "reconstruct refuses a NULL parameter set",
              r == -1 && vc == NULL);
        gf16_cfree(c);
    }
}

int
main(void)
{
    static const struct {
        const char *name;
        const voleith_params_t *p;
        size_t chall1;
    } all[] = {
        {"em_128s", &voleith_params_em_128s, 88},
        {"em_128f", &voleith_params_em_128f, 88},
        {"em_192s", &voleith_params_em_192s, 128},
        {"em_192f", &voleith_params_em_192f, 128},
        {"em_256s", &voleith_params_em_256s, 168},
        {"em_256f", &voleith_params_em_256f, 168},
        {"em_128s_v3", &voleith_params_em_128s_v3, 136},
        {"em_128f_v3", &voleith_params_em_128f_v3, 136},
        {"em_192s_v3", &voleith_params_em_192s_v3, 200},
        {"em_192f_v3", &voleith_params_em_192f_v3, 200},
        {"em_256s_v3", &voleith_params_em_256s_v3, 264},
        {"em_256f_v3", &voleith_params_em_256f_v3, 264},
    };
    static const size_t run_sets[4] = {1, 5, 7, 11}; /* the four f sets */

    printf("=== chall_1 length of the twelve parameter sets ===\n");
    for (size_t i = 0; i < sizeof(all) / sizeof(all[0]); i++)
        check("length", all[i].name, "voleith_chall1_bytes",
              voleith_chall1_bytes(all[i].p) == all[i].chall1 &&
                  all[i].chall1 <= VOLEITH_CHALL1_BYTES_MAX);

    printf("=== two-phase respond: length and circuit ===\n");
    for (size_t k = 0; k < 3; k++)
        for (size_t s = 0; s < 4; s++)
            run(&FIELDS[k], all[run_sets[s]].name, all[run_sets[s]].p);

    printf("=== reconstruct: NULL parameter set ===\n");
    test_reconstruct_null_params();

    printf("%d/%d tests passed\n", pass_count, test_count);
    return pass_count == test_count ? 0 : 1;
}
