/* Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * Constant-time timing targets for the FAEST v3 CRT mask + free-XOR layer
 * (T3.2).  The free-XOR trick reuses the first lambda secret, key-derived
 * witness VOLE rows as wire labels, and the mask-value layer folds those
 * secret rows through per-instance residues and linear maps.  These targets
 * hold that path to the key-path constant-time bar: for each function, class A
 * and class B differ ONLY in the secret input bytes (all-zero vs all-ones),
 * while every public input (the G/F/Wtree/Wgate/Wcrt rows, the tree degrees,
 * the challenge index e, iv, nmask) is identical across classes.  A CT function
 * then shows no class-separable timing; a secret-dependent branch or index
 * would surface as a large |t|.
 *
 * Measured here:
 *   - voleith_crt_h5 (lambda 128 / 256): H5 on the secret label (SHAKE128 /
 *     SHAKE256 branch on the PUBLIC lambda);
 *   - voleith_crt_label: the free-XOR label fold (branches on the public G row, XORs
 *     the secret columns);
 *   - voleith_crt_residues: per-instance residues mod M_i via the CT masked reduction;
 *   - voleith_crt_combine: Wtree . rtilde XOR Wgate . gatebits;
 *   - voleith_crt_lift_row: the row-wise CRT lift through Wcrt.
 *
 * voleith_crt_label and the mask-value helpers are internal statics; this build
 * compiles vole_crt.c with -DVOLEITH_CRT_PROBE to give them external linkage
 * (see tools/dudect/CMakeLists.txt and vole/vole_crt_probe.h).
 *
 * Per the verify-CT-at-the-asm rule, a green result here is corroborated by the
 * disasm / ctgrind spot-check of the same functions; the two are complementary.
 */
#include "dudect_target.h"

#include "crt_paramvole.h" /* vcrt_paramvole_get, VCRT_* sizes */
#include "vole_crt.h"      /* voleith_crt_h5 (public) */
#include "vole_crt_probe.h" /* voleith_crt_label / voleith_crt_residues / voleith_crt_combine / lift */

#include <stdint.h>
#include <string.h>

/* Bytes per mock VOLE column: covers lm + d_i (residues), one row (lift), and
 * lambda_bytes (label) for every shipped set. */
#define CRT_CT_COLBYTES 32u

/* Representative shipped set for the mask-value targets (lambda = 128). */
#define CRT_CT_SET VCRT_SET_EM_128F

static volatile uint64_t crt_ct_sink;

/* Fill a buffer with the per-class secret pattern: class 0 all-zero, class 1
 * all-ones.  The two classes bracket the Hamming-weight and bit-position
 * extremes a value-dependent path could key on. */
static void
fill_secret(void *buf, size_t len, int cls)
{
    memset(buf, cls ? 0xff : 0x00, len);
}

/* ----- voleith_crt_h5 ------------------------------------------------- */

typedef struct {
    unsigned int lambda;
    unsigned int nmask;
    uint8_t iv[16];
    uint8_t label[32]; /* secret (lambda_bytes used) */
    uint8_t out[32];
} h5_state_t;

static void
h5_setup(int cls, void *state, unsigned int lambda)
{
    h5_state_t *s = (h5_state_t *)state;
    s->lambda = lambda;
    s->nmask = 128u; /* public; 16-byte output, no partial byte */
    memset(s->iv, 0x5a, sizeof(s->iv));
    fill_secret(s->label, lambda / 8u, cls);
}

static void
h5_setup_128(int cls, void *state)
{
    h5_setup(cls, state, 128u);
}

static void
h5_setup_256(int cls, void *state)
{
    h5_setup(cls, state, 256u);
}

static void
h5_run(const void *state)
{
    const h5_state_t *s = (const h5_state_t *)state;
    uint8_t out[32];
    voleith_crt_h5(s->lambda, s->iv, 0u, s->label, s->nmask, out);
    crt_ct_sink ^= out[0];
}

const dudect_target_t target_voleith_crt_h5_128 = {
    .name = "voleith_crt_h5_128",
    .setup_class = h5_setup_128,
    .run = h5_run,
    .state_size = sizeof(h5_state_t),
    .reps_per_trial = 200,
};

const dudect_target_t target_voleith_crt_h5_256 = {
    .name = "voleith_crt_h5_256",
    .setup_class = h5_setup_256,
    .run = h5_run,
    .state_size = sizeof(h5_state_t),
    .reps_per_trial = 200,
};

/* ----- voleith_crt_label ------------------------------------------------------ */

typedef struct {
    gf2x_t grow; /* public G row, identical across classes */
    uint8_t colbuf[VCRT_NDELTA_MAX][CRT_CT_COLBYTES]; /* secret columns */
    uint8_t *cols[VCRT_NDELTA_MAX];
    unsigned int n_delta;
    size_t lambda_bytes;
    uint8_t out[32];
} label_state_t;

static void
label_setup(int cls, void *state)
{
    label_state_t *s = (label_state_t *)state;
    const vcrt_paramvole_t *pv = vcrt_paramvole_get(CRT_CT_SET);
    unsigned int j;

    s->n_delta = pv->tables.n_delta;
    s->lambda_bytes = pv->tables.lambda / 8u;
    /* Public G row: every column selected (worst case, same for both classes). */
    memset(&s->grow, 0xff, sizeof(s->grow));
    for (j = 0; j < s->n_delta; j++) {
        fill_secret(s->colbuf[j], s->lambda_bytes, cls);
        s->cols[j] = s->colbuf[j];
    }
}

static void
label_run(const void *state)
{
    const label_state_t *s = (const label_state_t *)state;
    uint8_t out[32];
    voleith_crt_label((uint8_t **)s->cols, &s->grow, s->n_delta,
                      s->lambda_bytes, out);
    crt_ct_sink ^= out[0];
}

const dudect_target_t target_voleith_crt_label = {
    .name = "voleith_crt_label",
    .setup_class = label_setup,
    .run = label_run,
    .state_size = sizeof(label_state_t),
    .reps_per_trial = 500,
};

/* ----- voleith_crt_residues / voleith_crt_lift_row (shared column state) -------------- */

typedef struct {
    const vcrt_paramvole_t *pv;
    unsigned int n_delta;
    size_t lambda_bytes;
    uint8_t colbuf[VCRT_NDELTA_MAX][CRT_CT_COLBYTES]; /* secret columns */
    uint8_t *cols[VCRT_NDELTA_MAX];
    gf2x_t rtilde;   /* residues output */
    uint8_t out[32]; /* lift output */
} cols_state_t;

static void
cols_setup(int cls, void *state)
{
    cols_state_t *s = (cols_state_t *)state;
    unsigned int j;

    s->pv = vcrt_paramvole_get(CRT_CT_SET);
    s->n_delta = s->pv->tables.n_delta;
    s->lambda_bytes = s->pv->tables.lambda / 8u;
    for (j = 0; j < s->n_delta; j++) {
        fill_secret(s->colbuf[j], CRT_CT_COLBYTES, cls);
        s->cols[j] = s->colbuf[j];
    }
}

static void
residues_run(const void *state)
{
    const cols_state_t *s = (const cols_state_t *)state;
    gf2x_t rtilde;
    voleith_crt_residues(s->pv, (uint8_t **)s->cols, 0u, &rtilde);
    crt_ct_sink ^= rtilde.w[0];
}

static void
lift_run(const void *state)
{
    const cols_state_t *s = (const cols_state_t *)state;
    uint8_t out[32];
    voleith_crt_lift_row(s->pv, (uint8_t **)s->cols, 0u, s->lambda_bytes, out);
    crt_ct_sink ^= out[0];
}

const dudect_target_t target_voleith_crt_residues = {
    .name = "voleith_crt_residues",
    .setup_class = cols_setup,
    .run = residues_run,
    .state_size = sizeof(cols_state_t),
    .reps_per_trial = 500,
};

const dudect_target_t target_voleith_crt_lift_row = {
    .name = "voleith_crt_lift_row",
    .setup_class = cols_setup,
    .run = lift_run,
    .state_size = sizeof(cols_state_t),
    .reps_per_trial = 500,
};

/* ----- voleith_crt_combine ---------------------------------------------------- */

typedef struct {
    const vcrt_paramvole_t *pv;
    unsigned int lambda;
    gf2x_t rtilde;                          /* secret */
    uint64_t gatebits[VCRT_GATEMASK_WORDS]; /* secret */
    uint8_t out[32];
} combine_state_t;

static void
combine_setup(int cls, void *state)
{
    combine_state_t *s = (combine_state_t *)state;
    s->pv = vcrt_paramvole_get(CRT_CT_SET);
    s->lambda = s->pv->tables.lambda;
    fill_secret(&s->rtilde, sizeof(s->rtilde), cls);
    fill_secret(s->gatebits, sizeof(s->gatebits), cls);
}

static void
combine_run(const void *state)
{
    const combine_state_t *s = (const combine_state_t *)state;
    uint8_t out[32];
    voleith_crt_combine(s->pv, &s->rtilde, s->gatebits, s->lambda, out);
    crt_ct_sink ^= out[0];
}

const dudect_target_t target_voleith_crt_combine = {
    .name = "voleith_crt_combine",
    .setup_class = combine_setup,
    .run = combine_run,
    .state_size = sizeof(combine_state_t),
    .reps_per_trial = 500,
};
