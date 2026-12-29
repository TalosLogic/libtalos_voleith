/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * gf8_proof.c - Full VOLEitH non-interactive proof system (element-level)
 *
 * Direct port of proof.c for the GF(2⁸) element-level QuickSilver variant.
 * All VOLEitH commitment machinery is unchanged.  Substitutions vs proof.c:
 *
 *   voleith_circuit_t      → voleith_gf8_circuit_t
 *   voleith_qs_ell()       → voleith_gf8_qs_ell()
 *   ellhat_bytes           = voleith_gf8_qs_ellhat() [already in bytes]
 *   ell_bytes              = ell  [d is ell bytes, not ceil(ell/8)]
 *   instance_bytes         = n_instance [one byte per wire, not bit-packed]
 *   voleith_qs_compute_d() → voleith_gf8_qs_compute_d()
 *   voleith_qs_prove()     → voleith_gf8_qs_prove()
 *   voleith_qs_verify()    → voleith_gf8_qs_verify()
 */

#include "gf8_proof.h"
#include "crt_params.h" /* v3: voleith_paramvole_for_id */
#include "fiat_shamir.h"
#include "gf8_circuit_fingerprint.h"
#include "gf8_prover.h"
#include "qs_degree.h"
#include "gf8_verifier.h"
#include "params_fingerprint.h"
#include "proof_header.h"
#include "vole_hash.h"
#include "../vole/vole.h"
#include "../vole/convert.h"
#include "../vole/vc.h"
#include "../vole/vole_crt.h" /* v3: VOLECommit/Reconstruct CRT */
#include "../core/backend_notice.h"
#include "circuit.h" /* VOLEITH_STACK_BUF_MAX */

#include "../core/util.h"
#include "../core/stack_scrub.h"
#include <ichor/pool.h> /* ichor_pool_t lifecycle (T0.1 threading) */
#include <ichor/cpu.h>  /* ichor_cpu_physical_cores (worker cap at tau) */
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

/* ================================================================
 * Two-phase API: opaque context structs
 * ================================================================ */

struct voleith_gf8_prover_commit_t {
    voleith_params_t params;
    voleith_vc_params_t vcp;
    voleith_commitment_t com;
    voleith_prover_t state;
    size_t ell;
    size_t ellhat_bytes;
    size_t ell_bytes; /* = ell (d is ell bytes for element-level) */
    size_t n_instance;
    size_t utilde_bytes;
    size_t decom_size;
    size_t proof_size;
    unsigned int qs_degree; /* QS constraint degree d (d=2 baseline) */
    uint8_t *pbuf;
    voleith_threadctx_t
        tctx; /* pool + ownership, plumbed to voleith_commit_ex */

    /* v3 CRT path (params.vole_kind == VOLEITH_VOLE_V3_CRT); see proof.c.  ell
     * below is the GF(2^8) element count; the committed-bit VOLE length is
     * 8 * ell (one bit-row per bit of each element). */
    const vcrt_paramvole_t *pv;
    voleith_bavc_t bavc;
    int have_bavc;
    uint8_t **V;        /* 8*ell row pointers (CRT-lifted bit tags) */
    uint8_t *V_buf;     /* backing store: 8*ell * (lambda/8) */
    uint8_t *u_crt;     /* witness u, ell bytes (= 8*ell bits) */
    uint8_t *ubar;      /* nmask * (lambda/8) */
    uint8_t *vbar;      /* nmask * (lambda/8) */
    unsigned int nmask; /* dzk + 3 */
    unsigned int nmult; /* CRT gate count */

    /* S8 (SEC-6): nb-element (= lambda-bit) derived secret prefix committed as
     * the first nb elements of a v3 proof (the free-XOR label offset).
     * ctx->ell already counts it.  Zeroed on free. */
    uint8_t prefix[32];
};

struct voleith_gf8_verifier_reconstruct_t {
    voleith_params_t params;
    voleith_proof_header_t hdr; /* the proof's header, checked at reconstruct */
    voleith_vc_params_t vcp;
    uint8_t **Q;
    uint8_t *u_tilde_copy;
    uint8_t *d_copy;
    uint8_t *a_tilde_copy[VOLEITH_QS_D_MAX]; /* a_1..a_d, qs_degree live */
    uint8_t chall_3[32];
    uint32_t ctr_val;
    size_t ell;
    size_t ellhat_bytes;
    size_t ell_bytes;
    size_t n_instance;
    size_t utilde_bytes;
    unsigned int qs_degree; /* QS constraint degree d (d=2 baseline) */

    /* v3 CRT path; NULL/zero on the v2 path. */
    const vcrt_paramvole_t *pv;
    uint8_t **Q_crt;    /* 8*ell row pointers (CRT-lifted q-tags) */
    uint8_t *Q_crt_buf; /* backing: 8*ell * (lambda/8) */
    uint8_t *qbar;      /* nmask * (lambda/8) */
    uint8_t *eu_copy;   /* transmitted e~u, 4 * (lambda/8) */
    uint8_t delta[32];  /* reconstructed Delta, lambda/8 bytes */
    unsigned int nmask;
    unsigned int nmult;
};

/* ================================================================
 * Internal helpers
 * ================================================================ */

#define IV_SIZE 16

/*
 * The grinding counter is 32 bits.  A prover that has tried every value fails
 * instead of wrapping round to counters it has already tried (FAEST v3 Fig 8.2
 * lines 22-23).  The v2 figure states no bound; the same one is applied.
 */
#define GRIND_TRIES_MAX ((uint64_t)UINT32_MAX + 1u)

/* The grinding counter is hashed and serialized little-endian
 * (FAEST BitDec(ctr, 32)), independent of host byte order. */
static inline void
ctr_store_le(uint8_t out[4], uint32_t v)
{
    out[0] = (uint8_t)v;
    out[1] = (uint8_t)(v >> 8);
    out[2] = (uint8_t)(v >> 16);
    out[3] = (uint8_t)(v >> 24);
}

static inline uint32_t
ctr_load_le(const uint8_t in[4])
{
    return (uint32_t)in[0] | ((uint32_t)in[1] << 8) | ((uint32_t)in[2] << 16) |
           ((uint32_t)in[3] << 24);
}

static inline unsigned int
get_bit(const uint8_t *buf, size_t pos)
{
    return (buf[pos / 8] >> (pos % 8)) & 1u;
}

static int
check_grinding(const uint8_t *chall_3, unsigned int lambda,
               unsigned int w_grind)
{
    for (unsigned int i = lambda - w_grind; i < lambda; i++) {
        if (get_bit(chall_3, i))
            return 0;
    }
    return 1;
}

static int
make_vc_params(voleith_vc_params_t *vcp, const voleith_params_t *p)
{
    return voleith_vc_params_init(vcp, (int)p->lambda, (int)p->tau,
                                  (int)p->w_grind, (int)p->n_leafcom,
                                  (int)p->T_open);
}

/*
 * Compute proof layout offsets from a base pointer.
 * ell_bytes = ell for element-level (d is one byte per slot).
 */
static void
proof_layout(const uint8_t *base, const voleith_params_t *params,
             unsigned int d, size_t ellhat_bytes, size_t ell_bytes,
             size_t decom_size, const uint8_t **c_out,
             const uint8_t **u_tilde_out, const uint8_t **d_out,
             const uint8_t **a_tilde_out, const uint8_t **decom_i_out,
             const uint8_t **chall_3_out, const uint8_t **iv_out,
             const uint8_t **ctr_out)
{
    unsigned int nb = params->lambda / 8;
    size_t utilde_bytes = nb + VOLEITH_VOLE_HASH_B;
    const uint8_t *p = base;

    if (c_out)
        *c_out = p;
    p += (params->tau - 1) * ellhat_bytes;
    if (u_tilde_out)
        *u_tilde_out = p;
    p += utilde_bytes;
    if (d_out)
        *d_out = p;
    p += ell_bytes;
    /* d opened coefficients a_1..a_d (a_0 recomputed by verifier). */
    for (unsigned int i = 0; i < d; i++) {
        if (a_tilde_out)
            a_tilde_out[i] = p;
        p += nb;
    }
    if (decom_i_out)
        *decom_i_out = p;
    p += decom_size;
    if (chall_3_out)
        *chall_3_out = p;
    p += nb;
    if (iv_out)
        *iv_out = p;
    p += IV_SIZE;
    if (ctr_out)
        *ctr_out = p;
}

static void
proof_layout_w(uint8_t *base, const voleith_params_t *params, unsigned int d,
               size_t ellhat_bytes, size_t ell_bytes, size_t decom_size,
               uint8_t **c_out, uint8_t **u_tilde_out, uint8_t **d_out,
               uint8_t **a_tilde_out, uint8_t **decom_i_out,
               uint8_t **chall_3_out, uint8_t **iv_out, uint8_t **ctr_out)
{
    proof_layout((const uint8_t *)base, params, d, ellhat_bytes, ell_bytes,
                 decom_size, (const uint8_t **)c_out,
                 (const uint8_t **)u_tilde_out, (const uint8_t **)d_out,
                 (const uint8_t **)a_tilde_out, (const uint8_t **)decom_i_out,
                 (const uint8_t **)chall_3_out, (const uint8_t **)iv_out,
                 (const uint8_t **)ctr_out);
}

/* ================================================================
 * Proof size and header construction
 * ================================================================ */

/*
 * Body-only size: GF(2^8) proof layout from c through ctr.  The public
 * voleith_gf8_proof_byte_size wraps this and adds the 48-byte
 * metadata header.  Body size is used internally everywhere offsets
 * matter (allocation, body-only verify size check).
 */
static size_t
gf8_proof_body_byte_size(const voleith_params_t *params, unsigned int d,
                         size_t ell)
{
    unsigned int nb = params->lambda / 8;
    /* ellhat_bytes = ell + ceil(((d+1)*lambda + 16) / 8) */
    size_t ellhat_bytes = ell + ((d + 1u) * params->lambda + 16u + 7u) / 8u;
    size_t ell_bytes = ell; /* d is ell bytes, not ceil(ell/8) bytes */
    size_t utilde_bytes = nb + VOLEITH_VOLE_HASH_B;
    size_t decom_size =
        ((size_t)params->n_leafcom * params->tau + (size_t)params->T_open) * nb;

    return (params->tau - 1u) * ellhat_bytes + utilde_bytes + ell_bytes +
           (size_t)d * nb    /* a_1..a_d */
           + decom_size + nb /* chall_3 */
           + IV_SIZE + 4u;   /* ctr */
}

static size_t gf8_proof_body_byte_size_crt(const voleith_params_t *,
                                           const voleith_gf8_circuit_t *);

size_t
voleith_gf8_proof_byte_size(const voleith_params_t *params,
                            const voleith_gf8_circuit_t *circuit)
{
    size_t body;

    if (params == NULL || circuit == NULL)
        return 0;
    if (params->vole_kind == VOLEITH_VOLE_V3_CRT) {
        body = gf8_proof_body_byte_size_crt(params, circuit);
        return body == 0 ? 0 : VOLEITH_PROOF_HEADER_BYTES + body;
    }
    /* A v2 set does not prove a circuit above the baseline degree (D5). */
    if (voleith_gf8_circuit_qs_degree(circuit) > VOLEITH_QS_D_V2)
        return 0;
    /* Nor a statement above the v2 committed-length limit. */
    if (voleith_gf8_qs_ellhat_params(circuit, params) >
        VOLEITH_V2_MAX_VOLE_BITS / 8u)
        return 0;
    return VOLEITH_PROOF_HEADER_BYTES +
           gf8_proof_body_byte_size(params, VOLEITH_QS_D_V2,
                                    voleith_gf8_qs_ell(circuit));
}

/*
 * Build the 48-byte proof header for the GF(2^8) variant.  Differs
 * from the bit-level builder only in the circuit_fp source.
 */
static int
gf8_build_header_bytes(uint8_t out[VOLEITH_PROOF_HEADER_BYTES],
                       const voleith_gf8_circuit_t *circuit,
                       const voleith_params_t *params)
{
    voleith_proof_header_t h;
    size_t len = VOLEITH_PROOF_HEADER_BYTES;

    voleith_proof_header_init(&h, params);
    if (voleith_gf8_circuit_fingerprint(circuit, h.circuit_fp) != 0)
        return -1;
    if (voleith_params_fingerprint(params, h.params_fp) != 0)
        return -1;

    return voleith_proof_header_serialize(out, &len, &h);
}

/* ================================================================
 * v3 CRT (vole_kind == VOLEITH_VOLE_V3_CRT) size / layout
 * ================================================================ */

/*
 * v3 per-proof CRT dimensions.  Mirrors proof.c::crt_dims but keyed on the
 * GF(2^8) param-set id.  Returns 0, or -1 if the set has no CRT tables.
 */
static int
gf8_crt_dims(const voleith_params_t *params,
             const voleith_gf8_circuit_t *circuit,
             const vcrt_paramvole_t **pv_out, unsigned int *nmask_out,
             unsigned int *nmult_out, size_t *cmult_bytes_out)
{
    const vcrt_paramvole_t *pv =
        voleith_paramvole_for_id(voleith_params_set_id(params));
    if (pv == NULL)
        return -1;
    unsigned int nmask = voleith_gf8_circuit_qs_degree(circuit) + 3u;
    unsigned int nmult = pv->assembled.nmult;

    if (pv_out)
        *pv_out = pv;
    if (nmask_out)
        *nmask_out = nmask;
    if (nmult_out)
        *nmult_out = nmult;
    if (cmult_bytes_out)
        *cmult_bytes_out = (size_t)nmask * ((nmult + 7u) / 8u);
    return 0;
}

/*
 * S8 (SEC-6): committed element count of a v3 GF(2^8) proof.  Every v3 proof
 * commits lambda/8 (= nb) derived secret elements as its first committed
 * elements (the free-XOR label offset, = lambda committed bits), so the count
 * is nb + qs_ell.  v3-only; v2 commits qs_ell.
 */
static size_t
gf8_crt_committed_ell(const voleith_params_t *params,
                      const voleith_gf8_circuit_t *circuit)
{
    return (size_t)(params->lambda / 8u) + voleith_gf8_qs_ell(circuit);
}

/*
 * v3 proof-body size (Fig 8.2 phase 4).  ell is the GF(2^8) element count; d
 * and each c_i are ell bytes (= one byte per element, = the 8*ell committed
 * bits packed).
 */
static size_t
gf8_proof_body_byte_size_crt(const voleith_params_t *params,
                             const voleith_gf8_circuit_t *circuit)
{
    unsigned int nb = params->lambda / 8;
    unsigned int dzk = voleith_gf8_circuit_qs_degree(circuit);
    size_t ell_bytes = gf8_crt_committed_ell(params, circuit); /* per element */
    size_t cmult_bytes;
    voleith_vc_params_t vcp;

    if (gf8_crt_dims(params, circuit, NULL, NULL, NULL, &cmult_bytes) != 0)
        return 0;
    if (make_vc_params(&vcp, params) != 0)
        return 0;
    size_t decom_size = voleith_bavc_opening_size(&vcp);

    return (size_t)(params->tau - 1u) * ell_bytes /* c */
           + cmult_bytes                          /* cmult */
           + 4u * nb                              /* e~u */
           + ell_bytes                            /* d */
           + (size_t)(dzk - 1u) * nb              /* a_1..a_{dzk-1} */
           + decom_size                           /* decom_i */
           + nb                                   /* chall_3 */
           + IV_SIZE                              /* ivpre */
           + 4u;                                  /* ctr */
}

/* v3 proof-body layout (Fig 8.2 order).  a_out[i] = a_{i+1} (dzk-1 opened). */
static void
gf8_proof_layout_crt(const uint8_t *base, const voleith_params_t *params,
                     unsigned int dzk, size_t ell_bytes, size_t cmult_bytes,
                     size_t decom_size, const uint8_t **c_out,
                     const uint8_t **cmult_out, const uint8_t **eu_out,
                     const uint8_t **d_out, const uint8_t **a_out,
                     const uint8_t **decom_i_out, const uint8_t **chall_3_out,
                     const uint8_t **iv_out, const uint8_t **ctr_out)
{
    unsigned int nb = params->lambda / 8;
    const uint8_t *p = base;

    if (c_out)
        *c_out = p;
    p += (size_t)(params->tau - 1u) * ell_bytes;
    if (cmult_out)
        *cmult_out = p;
    p += cmult_bytes;
    if (eu_out)
        *eu_out = p;
    p += 4u * nb;
    if (d_out)
        *d_out = p;
    p += ell_bytes;
    for (unsigned int i = 0; i + 1u < dzk; i++) {
        if (a_out)
            a_out[i] = p;
        p += nb;
    }
    if (decom_i_out)
        *decom_i_out = p;
    p += decom_size;
    if (chall_3_out)
        *chall_3_out = p;
    p += nb;
    if (iv_out)
        *iv_out = p;
    p += IV_SIZE;
    if (ctr_out)
        *ctr_out = p;
}

static void
gf8_proof_layout_crt_w(uint8_t *base, const voleith_params_t *params,
                       unsigned int dzk, size_t ell_bytes, size_t cmult_bytes,
                       size_t decom_size, uint8_t **c_out, uint8_t **cmult_out,
                       uint8_t **eu_out, uint8_t **d_out, uint8_t **a_out,
                       uint8_t **decom_i_out, uint8_t **chall_3_out,
                       uint8_t **iv_out, uint8_t **ctr_out)
{
    gf8_proof_layout_crt((const uint8_t *)base, params, dzk, ell_bytes,
                         cmult_bytes, decom_size, (const uint8_t **)c_out,
                         (const uint8_t **)cmult_out, (const uint8_t **)eu_out,
                         (const uint8_t **)d_out, (const uint8_t **)a_out,
                         (const uint8_t **)decom_i_out,
                         (const uint8_t **)chall_3_out,
                         (const uint8_t **)iv_out, (const uint8_t **)ctr_out);
}

/* ================================================================
 * Two-phase API: implementation
 * ================================================================ */

size_t
voleith_gf8_commit_blob_size(const voleith_params_t *params,
                             const voleith_gf8_circuit_t *circuit)
{
    unsigned int nb;

    if (params == NULL || circuit == NULL)
        return 0;
    nb = params->lambda / 8;
    if (params->vole_kind == VOLEITH_VOLE_V3_CRT) {
        /* v3 blob: header || com || c ((tau-1)*ell_bytes) || cmult || iv. */
        size_t ell_bytes = gf8_crt_committed_ell(params, circuit); /* S8 */
        size_t cmult_bytes;
        if (gf8_crt_dims(params, circuit, NULL, NULL, NULL, &cmult_bytes) != 0)
            return 0;
        return VOLEITH_PROOF_HEADER_BYTES + 2u * nb +
               (size_t)(params->tau - 1u) * ell_bytes + cmult_bytes + IV_SIZE;
    }
    /* voleith_gf8_qs_ellhat already returns bytes */
    size_t ellhat_bytes = voleith_gf8_qs_ellhat_params(circuit, params);
    /*
     * Blob layout for the metadata header design:
     *   header (48 bytes) || hcom (2*nb) || c ((tau-1)*ellhat_bytes) || iv
     *
     * Putting the header inside the blob means a caller-driven
     * derive_chall_1(... blob ...) absorbs the header transitively;
     * shared-transcript users (two-phase API) need no header-specific
     * knowledge.
     */
    return VOLEITH_PROOF_HEADER_BYTES + 2u * nb +
           (params->tau - 1u) * ellhat_bytes + IV_SIZE;
}

/*
 * v3 CRT commit phase (GF(2^8)).  Mirrors proof.c::prove_commit_crt_ex; the
 * committed-bit VOLE length is 8 * ell (ell = GF(2^8) element count), so the
 * secret V has 8*ell rows and u / d are ell bytes.  v3 is serial.
 */
static int
gf8_prove_commit_crt_ex(voleith_gf8_prover_commit_t **ctx_out,
                        const voleith_params_t *params,
                        const voleith_gf8_circuit_t *circuit,
                        const uint8_t *witness, const uint8_t *instance,
                        const uint8_t *fs_seed, size_t fs_seed_len,
                        uint8_t *commitment_out,
                        const voleith_threading_opts_t *opts,
                        const uint8_t *rho)
{
    (void)opts;

    unsigned int lambda = params->lambda;
    unsigned int nb = lambda / 8;
    unsigned int tau = params->tau;
    /*
     * S8 (SEC-6): the committed vector is [ prefix : nb elements | circuit
     * witness + mul ].  ell_pfx = nb = lambda/8 GF(2^8) elements (= lambda
     * committed bits) are committed ahead of the circuit as the free-XOR label
     * offset, so u[0..lambda) is the prefix mask rather than the circuit's
     * first lambda committed bits.  ell grows by nb; 8*ell >= lambda then holds
     * by construction and the old free-XOR length guard is gone.  See
     * docs/SECURITY_FINDINGS.md (S8) and docs/FS_HASH_INPUTS.md.
     */
    size_t ell_pfx = nb;
    size_t ell = ell_pfx + voleith_gf8_qs_ell(circuit); /* GF(2^8) elements */
    size_t ell_bytes = ell;     /* d / c_i: one byte per element */
    size_t ell_bits = ell * 8u; /* committed-bit VOLE length */
    unsigned int dzk = voleith_gf8_circuit_qs_degree(circuit);

    /*
     * S7 (SEC-5): one-shot proving is deterministic when rho is NULL, so a
     * sub-lambda circuit witness is confirmable by recomputation.  The S8
     * prefix hides the free-XOR offset but adds no caller entropy, so the floor
     * is the circuit's own witness (8 bits per element), as on v2; a seed lifts
     * it.  Two-phase always supplies rho.
     * The floor is on the declared witness, not on the committed length: the
     * output of a multiplication gate is a function of the witness and
     * adds nothing an observer would have to guess.
     */
    if (rho == NULL &&
        voleith_gf8_circuit_witness_count(circuit) * 8u < (size_t)lambda)
        return -1;

    const vcrt_paramvole_t *pv;
    unsigned int nmask, nmult;
    size_t cmult_bytes;
    if (gf8_crt_dims(params, circuit, &pv, &nmask, &nmult, &cmult_bytes) != 0)
        return -1;

    /* N4 (SEC-8): reject a statement above the v3 committed-length limit. */
    if (voleith_crt_length_check(pv, ell, 8u, dzk) != 0)
        return -1;

    voleith_gf8_prover_commit_t *ctx = calloc(1, sizeof(*ctx));
    if (!ctx)
        return -1;

    ctx->params = *params;
    ctx->ell = ell;
    ctx->ell_bytes = ell_bytes;
    ctx->n_instance = voleith_gf8_circuit_instance_count(circuit);
    ctx->qs_degree = dzk;
    ctx->pv = pv;
    ctx->nmask = nmask;
    ctx->nmult = nmult;

    if (make_vc_params(&ctx->vcp, params) != 0)
        goto fail;

    ctx->decom_size = voleith_bavc_opening_size(&ctx->vcp);
    ctx->proof_size = VOLEITH_PROOF_HEADER_BYTES +
                      gf8_proof_body_byte_size_crt(params, circuit);

    ctx->pbuf = calloc(ctx->proof_size, 1);
    if (!ctx->pbuf)
        goto fail;

    ctx->u_crt = calloc(ell_bytes ? ell_bytes : 1u, 1);
    ctx->V_buf = calloc(ell_bits ? ell_bits : 1u, nb);
    ctx->V = calloc(ell_bits ? ell_bits : 1u, sizeof(*ctx->V));
    ctx->ubar = calloc(nmask, nb);
    ctx->vbar = calloc(nmask, nb);
    if (!ctx->u_crt || !ctx->V_buf || !ctx->V || !ctx->ubar || !ctx->vbar)
        goto fail;
    for (size_t j = 0; j < ell_bits; j++)
        ctx->V[j] = ctx->V_buf + j * nb;

    if (gf8_build_header_bytes(ctx->pbuf, circuit, params) != 0)
        goto fail;
    const uint8_t *header_bytes = ctx->pbuf;
    uint8_t *body_base = ctx->pbuf + VOLEITH_PROOF_HEADER_BYTES;

    uint8_t *c_ptr, *cmult_ptr, *eu_ptr, *d_ptr, *decom_ptr, *chall3_ptr;
    uint8_t *iv_ptr, *ctr_ptr;
    uint8_t *a_ptr[VOLEITH_QS_COEFFS_MAX];
    gf8_proof_layout_crt_w(body_base, params, dzk, ell_bytes, cmult_bytes,
                           ctx->decom_size, &c_ptr, &cmult_ptr, &eu_ptr, &d_ptr,
                           a_ptr, &decom_ptr, &chall3_ptr, &iv_ptr, &ctr_ptr);
    (void)eu_ptr;
    (void)d_ptr;
    (void)a_ptr;
    (void)decom_ptr;
    (void)chall3_ptr;
    (void)ctr_ptr;

    uint8_t root_seed[32];
    {
        /* H_3 absorbs the witness (header, instance and fs_seed are
         * public, so without it root_seed and through it the witness are
         * recoverable by anyone holding the proof) and the instance (so one
         * root seed never meets two challenges).  See fiat_shamir.h. */
        size_t wit_bits = 8 * voleith_gf8_circuit_witness_count(circuit);
        size_t inst_bytes =
            instance ? voleith_gf8_circuit_instance_count(circuit) : 0;
        voleith_transcript_t t;
        voleith_fs_root_seed_begin(&t, lambda, header_bytes,
                                   VOLEITH_PROOF_HEADER_BYTES, wit_bits);
        voleith_fs_root_seed_absorb_bits(&t, witness, wit_bits);
        voleith_fs_root_seed_instance(&t, inst_bytes);
        if (inst_bytes > 0)
            voleith_transcript_absorb(&t, instance, inst_bytes);
        voleith_fs_root_seed_finish(&t, fs_seed, fs_seed_len, rho, root_seed,
                                    nb, iv_ptr, IV_SIZE, ctx->prefix, nb);
    }
    /*
     * The proof and the commitment blob carry iv_pre (at iv_ptr).  v3 runs the
     * VOLE commitment under iv = H_4(iv_pre || mu): mu is the statement digest
     * (SEC-7 / S9) over the same canonical instance bytes H_3 absorbed (one
     * byte per GF(2^8) element), plus fs_seed.  The verifier recomputes it.
     */
    uint8_t mu[64]; /* 2*lambda/8 <= 64 */
    size_t mu_inst_bytes =
        instance ? voleith_gf8_circuit_instance_count(circuit) : 0u;
    voleith_fs_mu(lambda, instance, mu_inst_bytes, fs_seed, fs_seed_len, mu);
    uint8_t iv[IV_SIZE];
    voleith_fs_iv(lambda, iv_ptr, IV_SIZE, mu, 2u * nb, iv);

    uint8_t com[64];
    int rc = voleith_vole_commit_crt(
        &ctx->vcp, pv, lambda, root_seed, iv, ell_bits, nmask, &ctx->bavc, com,
        c_ptr, cmult_ptr, ctx->u_crt, ctx->V, ctx->ubar, ctx->vbar);
    voleith_secure_zero(root_seed, sizeof(root_seed));
    if (rc != 0)
        goto fail;
    ctx->have_bavc = 1;

    size_t off = 0;
    memcpy(commitment_out + off, header_bytes, VOLEITH_PROOF_HEADER_BYTES);
    off += VOLEITH_PROOF_HEADER_BYTES;
    memcpy(commitment_out + off, com, 2u * nb);
    off += 2u * nb;
    memcpy(commitment_out + off, c_ptr, (size_t)(tau - 1u) * ell_bytes);
    off += (size_t)(tau - 1u) * ell_bytes;
    memcpy(commitment_out + off, cmult_ptr, cmult_bytes);
    off += cmult_bytes;
    memcpy(commitment_out + off, iv_ptr, IV_SIZE);

    *ctx_out = ctx;
    return 0;

fail:
    voleith_gf8_prover_commit_free(ctx);
    return -1;
}

/*
 * The "norm" S-box constraint family (gf8_norm_entry / gf8_grostl_norm_entry,
 * emitted by voleith_gf8_assert_{aes,grostl}_norm_roundpair) is refused on a
 * v3 parameter set.
 *
 * A norm constraint is a polynomial in Delta of degree 3 whose Delta^3
 * coefficient is its value (FAEST v2.0's S-box constraint).  It does not
 * raise the circuit's degree, which stays 2.  The QuickSilver check sends
 * every hashed coefficient below the check degree and checks only the
 * coefficient at the check degree (gf8_verifier.c header):
 *   v2 set: check degree = circuit degree + 1 = 3.  The norm value sits
 *           there and is checked.
 *   v3 set: check degree = circuit degree = 2.  A degree-3 constraint is
 *           above it and cannot be folded in; the prover's and verifier's
 *           hash update refuse it.
 * The guard below returns the error at the API boundary instead.  The v3 path
 * uses the degree-7 (_d7) S-box.
 *
 * The three-factor product (PRODUCT3, voleith_gf8_assert_product3) is the
 * third member of the family: the isolated norm relation, degree 3.  A
 * circuit can hold it without a round-pair entry (a caller of the builder, or
 * a Shipshape file through ASSERT_PRODUCT3).  So the guard covers any
 * PRODUCT3 constraint, not only the two round-pair tables.
 */
static int
gf8_circuit_has_product3(const voleith_gf8_circuit_t *circuit)
{
    const voleith_gf8_constraint_entry_t *cs =
        voleith_gf8_circuit_constraints(circuit);
    size_t n = voleith_gf8_circuit_constraint_count(circuit);

    for (size_t i = 0; i < n; i++)
        if (cs[i].kind == VOLEITH_GF8_CONSTRAINT_PRODUCT3)
            return 1;
    return 0;
}

static int
gf8_v3_rejects_norm_family(const voleith_params_t *params,
                           const voleith_gf8_circuit_t *circuit)
{
    return params != NULL && circuit != NULL &&
           params->vole_kind == VOLEITH_VOLE_V3_CRT &&
           (voleith_gf8_circuit_norm_count(circuit) > 0 ||
            voleith_gf8_circuit_grostl_norm_count(circuit) > 0 ||
            gf8_circuit_has_product3(circuit));
}

/*
 * Commit with an explicit rho (lambda/8 bytes, or NULL for zero): the body
 * shared by one-shot proving (rho = the caller's optional seed; NULL is
 * deterministic) and the two-phase commit (rho supplied by the caller,
 * required).  The library has no random source.  See fiat_shamir.h.
 */
VOLEITH_SECRET_BODY static int
gf8_prove_commit_rho(voleith_gf8_prover_commit_t **ctx_out,
                     const voleith_params_t *params,
                     const voleith_gf8_circuit_t *circuit,
                     const uint8_t *witness, const uint8_t *instance,
                     const uint8_t *fs_seed, size_t fs_seed_len,
                     uint8_t *commitment_out,
                     const voleith_threading_opts_t *opts, const uint8_t *rho)
{
    if (!ctx_out || !params || !circuit || !witness || !fs_seed ||
        !commitment_out)
        return -1;
    /* One-shot lean-build fallback notice for the ichor-owned AES / Grøstl
     * backends (field notice stays lazy in core/field.c). */
    voleith_backend_notice();
    /* X-7: full parameter validation at the public API boundary. */
    if (voleith_params_validate(params) != 0)
        return -1;
    /* H-N2: reject circuits whose construction silently dropped
     * wires or constraints under OOM. */
    if (!voleith_gf8_circuit_ok(circuit))
        return -1;
    /* L-N2: validate every wire-id reference at the public boundary so
     * a malformed circuit fails fast instead of OOB-reading wire / tag
     * buffers in the QS hot loop. */
    if (voleith_gf8_circuit_validate(circuit) != 0)
        return -1;
    /* A v3 set refuses the degree-3 norm S-box family and PRODUCT3 (see
     * gf8_v3_rejects_norm_family above); reject rather than emit an
     * unverifiable proof. */
    if (gf8_v3_rejects_norm_family(params, circuit))
        return -1;

    /* v3 CRT path: separate commit (keeps the v2 path below byte-identical). */
    if (params->vole_kind == VOLEITH_VOLE_V3_CRT)
        return gf8_prove_commit_crt_ex(ctx_out, params, circuit, witness,
                                       instance, fs_seed, fs_seed_len,
                                       commitment_out, opts, rho);

    /*
     * D5: a v2 set proves only the baseline QuickSilver degree.  A circuit
     * above it (d7 S-box, less-than or syndrome constraints) must use a v3
     * set.
     */
    if (voleith_gf8_circuit_qs_degree(circuit) > VOLEITH_QS_D_V2)
        return -1;

    unsigned int lambda = params->lambda;
    unsigned int nb = lambda / 8;
    unsigned int tau = params->tau;

    size_t ell = voleith_gf8_qs_ell(circuit);
    size_t ellhat_bytes =
        voleith_gf8_qs_ellhat_params(circuit, params); /* already bytes */
    /* The VOLE layer takes the committed length as 32-bit; a longer statement
     * is refused here, not truncated there (proof.h, "v2 committed-length
     * limit"). */
    if (ellhat_bytes > VOLEITH_V2_MAX_VOLE_BITS / 8u)
        return -1;
    size_t ell_bytes = ell; /* d is one byte per element slot */
    size_t utilde_bytes = nb + VOLEITH_VOLE_HASH_B;
    size_t n_instance = voleith_gf8_circuit_instance_count(circuit);

    /*
     * S7 (SEC-5): one-shot proving is deterministic when rho is NULL, so a
     * proof of a witness with fewer than lambda bits can be confirmed by
     * recomputing it and is therefore not hidden.  Require a seed (absorbed
     * as rho) below that floor; a witness of lambda bits or more may be
     * proved deterministically.  Two-phase proving always supplies rho, so
     * only the one-shot path reaches this with rho == NULL.  The library has
     * no random source and can check length only.  Each GF(2^8) witness
     * element is 8 bits.
     * The floor is on the declared witness, not on the committed length: the
     * output of a multiplication gate is a function of the witness and
     * adds nothing an observer would have to guess.
     */
    if (rho == NULL &&
        voleith_gf8_circuit_witness_count(circuit) * 8u < (size_t)lambda)
        return -1;

    voleith_gf8_prover_commit_t *ctx = calloc(1, sizeof(*ctx));
    if (!ctx)
        return -1;

    ctx->params = *params;
    ctx->ell = ell;
    ctx->ellhat_bytes = ellhat_bytes;
    ctx->ell_bytes = ell_bytes;
    ctx->n_instance = n_instance;
    ctx->utilde_bytes = utilde_bytes;

    if (make_vc_params(&ctx->vcp, params) != 0) {
        free(ctx);
        return -1;
    }

    ctx->qs_degree = voleith_gf8_circuit_qs_degree(circuit);
    ctx->decom_size = voleith_bavc_opening_size(&ctx->vcp);
    ctx->proof_size = VOLEITH_PROOF_HEADER_BYTES +
                      gf8_proof_body_byte_size(params, ctx->qs_degree, ell);

    ctx->pbuf = calloc(ctx->proof_size, 1);
    if (!ctx->pbuf) {
        free(ctx);
        return -1;
    }

    /*
     * Create or borrow the commit context's worker pool.  A caller-supplied
     * pool (opts->pool) is borrowed and must NOT be destroyed here; otherwise
     * an internal pool is created, sized by opts->nthreads (0 = physical
     * cores).  opts == NULL requests the physical-core default.  On a
     * non-threaded ichor build the pool runs every job inline regardless.
     * The pool is torn down (when owned) in voleith_gf8_prover_commit_free.
     */
    if (opts && opts->pool) {
        ctx->tctx.pool = opts->pool;
        ctx->tctx.owns_pool = 0;
    } else {
        unsigned int nthreads = opts ? opts->nthreads : 0;

        /*
         * One thread and no pool given: no pool.  A pool of one worker would
         * run the commitment jobs on that worker, each with a stack wipe of
         * its own; without a pool every job runs on this thread, below the
         * public prove function, and that function's one wipe covers them
         * (core/stack_scrub.h).  The same when the default thread count of
         * the machine is one.
         */
        ctx->tctx.pool = NULL;
        ctx->tctx.owns_pool = 0;
        if (nthreads != 1u) {
            if (ichor_pool_create(&ctx->tctx.pool, nthreads) != 0) {
                voleith_gf8_prover_commit_free(ctx);
                return -1;
            }
            ctx->tctx.owns_pool = 1;
            if (ichor_pool_size(ctx->tctx.pool) <= 1u) {
                ichor_pool_destroy(ctx->tctx.pool);
                ctx->tctx.pool = NULL;
                ctx->tctx.owns_pool = 0;
            }
        }
    }

    /* Preallocate the commit chain's per-proof scratch on the context (T1.5),
     * sized to vcp and ellhat_bytes, so prove_commit does no per-proof
     * allocation in voleith_commit. */
    if (voleith_threadctx_scratch_init(&ctx->tctx, &ctx->vcp, ellhat_bytes) !=
        0) {
        voleith_gf8_prover_commit_free(ctx);
        return -1;
    }

    /* Step 0: build and write the metadata header into pbuf[0..47].
     * The body follows at pbuf + VOLEITH_PROOF_HEADER_BYTES.  Header
     * bytes are also mixed into the Fiat-Shamir transcript (root_seed
     * derivation below and chall_1 derivation in voleith_gf8_prove). */
    if (gf8_build_header_bytes(ctx->pbuf, circuit, params) != 0) {
        voleith_gf8_prover_commit_free(ctx);
        return -1;
    }
    const uint8_t *header_bytes = ctx->pbuf;
    uint8_t *body_base = ctx->pbuf + VOLEITH_PROOF_HEADER_BYTES;

    uint8_t *c_ptr, *u_tilde_ptr, *d_ptr;
    uint8_t *a_ptr[VOLEITH_QS_D_MAX];
    uint8_t *decom_ptr, *chall3_ptr, *iv_ptr, *ctr_ptr;
    proof_layout_w(body_base, params, ctx->qs_degree, ellhat_bytes, ell_bytes,
                   ctx->decom_size, &c_ptr, &u_tilde_ptr, &d_ptr, a_ptr,
                   &decom_ptr, &chall3_ptr, &iv_ptr, &ctr_ptr);

    /* Step 1: Derive root_seed || iv via
     * H_3(header || witness || instance || fs_seed), length-framed as in
     * fiat_shamir.h.
     *
     * G-2 (same as P-1 for the GF(2⁸) prover): root_seed is the master
     * secret; zero it on every exit.  Header
     * bytes mixed in first matches the bit-level proof.c convention so
     * v1 prover and v1 verifier derive the same fs_seed'. */
    uint8_t root_seed[32];
    {
        /* H_3 absorbs the witness (header, instance and fs_seed are
         * public, so without it root_seed and through it the witness are
         * recoverable by anyone holding the proof) and the instance (so one
         * root seed never meets two challenges).  See fiat_shamir.h. */
        size_t wit_bits = 8 * voleith_gf8_circuit_witness_count(circuit);
        size_t inst_bytes =
            instance ? voleith_gf8_circuit_instance_count(circuit) : 0;
        voleith_transcript_t t;
        voleith_fs_root_seed_begin(&t, lambda, header_bytes,
                                   VOLEITH_PROOF_HEADER_BYTES, wit_bits);
        voleith_fs_root_seed_absorb_bits(&t, witness, wit_bits);
        voleith_fs_root_seed_instance(&t, inst_bytes);
        if (inst_bytes > 0)
            voleith_transcript_absorb(&t, instance, inst_bytes);
        voleith_fs_root_seed_finish(&t, fs_seed, fs_seed_len, rho, root_seed,
                                    nb, iv_ptr, IV_SIZE, NULL, 0);
    }
    /* The proof and the commitment blob carry iv_pre (at iv_ptr).  v2 runs the
     * VOLE commitment under iv = H_4(iv_pre), as FAEST v2 (no mu; S9). */
    uint8_t iv[IV_SIZE];
    voleith_fs_iv(lambda, iv_ptr, IV_SIZE, NULL, 0, iv);

    /* Step 2: VOLEitH commit
     * The ellhat passed to voleith_commit is the bit count: ellhat_bytes * 8. */
    unsigned int ellhat_bits = (unsigned int)(ellhat_bytes * 8);
    int commit_rc = voleith_commit(&ctx->com, &ctx->state, &ctx->vcp, root_seed,
                                   iv, ellhat_bits, &ctx->tctx);
    voleith_secure_zero(root_seed, sizeof(root_seed));
    if (commit_rc != 0) {
        voleith_gf8_prover_commit_free(ctx);
        return -1;
    }

    /* Copy c[0..tau-2] into proof buffer */
    memcpy(c_ptr, ctx->com.c, (tau - 1) * ellhat_bytes);

    /*
     * Fill commitment blob: header (48 bytes) || hcom || c || iv.
     * Header bytes come straight from pbuf[0..47] (written above by
     * gf8_build_header_bytes), so absorbing the blob in
     * derive_chall_1 binds the proof to the variant choice and
     * circuit / params identity.
     */
    memcpy(commitment_out, header_bytes, VOLEITH_PROOF_HEADER_BYTES);
    memcpy(commitment_out + VOLEITH_PROOF_HEADER_BYTES, ctx->com.hcom, 2 * nb);
    memcpy(commitment_out + VOLEITH_PROOF_HEADER_BYTES + 2 * nb, c_ptr,
           (tau - 1) * ellhat_bytes);
    memcpy(commitment_out + VOLEITH_PROOF_HEADER_BYTES + 2 * nb +
               (tau - 1) * ellhat_bytes,
           iv_ptr, IV_SIZE);

    *ctx_out = ctx;
    return 0;
}

int
voleith_gf8_prove_commit(voleith_gf8_prover_commit_t **ctx_out,
                         const voleith_params_t *params,
                         const voleith_gf8_circuit_t *circuit,
                         const uint8_t *witness, const uint8_t *instance,
                         const uint8_t *fs_seed, size_t fs_seed_len,
                         uint8_t *commitment_out,
                         const voleith_threading_opts_t *opts,
                         const uint8_t *rho)
{
    /* The caller chooses chall_1 after this returns, so the root seed must
     * be fresh on every call: two answers for one commitment disclose the
     * witness.  rho is the caller's randomness (lambda / 8 bytes); it is
     * mixed with the witness, never used alone. */
    if (rho == NULL)
        return -1;

    /* opts == NULL means single-threaded; see voleith_gf8_prove. */
    voleith_threading_opts_t single = {.nthreads = 1, .pool = NULL};
    if (opts == NULL)
        opts = &single;

    voleith_prover_enter();
    int rc =
        gf8_prove_commit_rho(ctx_out, params, circuit, witness, instance,
                             fs_seed, fs_seed_len, commitment_out, opts, rho);

    /* The frames below are dead: the outermost prover function on this
     * thread wipes what they left (core/stack_scrub.h). */
    voleith_prover_leave();
    return rc;
}

/*
 * v3 CRT respond phase (GF(2^8)): consistency hash, chall_2, serial
 * QuickSilver-CRT prove (bit-ness folded in), grinding + BAVC open.  Mirrors
 * proof.c::prove_respond_crt with ell = 8 * element-count committed bits.
 */
static int
gf8_prove_respond_crt(voleith_proof_t *proof_out,
                      voleith_gf8_prover_commit_t *ctx,
                      const voleith_gf8_circuit_t *circuit,
                      const uint8_t *witness, const uint8_t *instance,
                      const uint8_t *chall_1)
{
    const voleith_params_t *params = &ctx->params;
    unsigned int lambda = params->lambda;
    unsigned int nb = lambda / 8;
    size_t ell_bytes = ctx->ell_bytes;
    size_t ell_bits = ctx->ell * 8u;
    unsigned int dzk = ctx->qs_degree;
    unsigned int nmask = ctx->nmask;
    const uint8_t *inst = instance ? instance : (const uint8_t *)"";
    size_t cmult_bytes = (size_t)nmask * ((ctx->nmult + 7u) / 8u);

    uint8_t *c, *cmult, *eu, *d, *decom_i, *chall_3, *iv, *ctr;
    uint8_t *a_tilde[VOLEITH_QS_COEFFS_MAX]; /* a_1..a_{dzk-1} */
    gf8_proof_layout_crt_w(ctx->pbuf + VOLEITH_PROOF_HEADER_BYTES, params, dzk,
                           ell_bytes, cmult_bytes, ctx->decom_size, &c, &cmult,
                           &eu, &d, a_tilde, &decom_i, &chall_3, &iv, &ctr);
    (void)c;
    (void)cmult;
    (void)iv;

    uint8_t eV[4 * 32];
    if (voleith_vole_check_prove_crt(eu, eV, chall_1, ctx->u_crt,
                                     (const uint8_t *const *)ctx->V, ell_bits,
                                     ctx->ubar, ctx->vbar, nmask, lambda) != 0)
        return -1;

    if (voleith_gf8_qs_compute_d_crt(circuit, witness, inst, ctx->u_crt, d, nb,
                                     ctx->prefix) != 0)
        return -1;

    uint8_t chall_2[3 * 32 + 8];
    {
        voleith_transcript_t t;
        voleith_transcript_init(&t, lambda, VOLEITH_FS_H2_2);
        voleith_transcript_absorb(&t, chall_1, voleith_chall1_bytes(params));
        voleith_transcript_absorb(&t, eu, 4u * nb);
        voleith_transcript_absorb(&t, eV, 4u * nb);
        voleith_transcript_absorb(&t, d, ell_bytes);
        voleith_transcript_squeeze(&t, chall_2, 3 * nb + 8);
        voleith_transcript_clear(&t);
    }

    uint8_t a0_tilde[32];
    uint8_t a_top[32];
    uint8_t *a_out[VOLEITH_QS_COEFFS_MAX];
    a_out[0] = a0_tilde;
    for (unsigned int i = 1; i < dzk; i++)
        a_out[i] = a_tilde[i - 1];
    a_out[dzk] = a_top;
    {
        uint8_t d_tmp_stack[VOLEITH_STACK_BUF_MAX];
        uint8_t *d_tmp_heap = NULL;
        uint8_t *d_dyn;
        if (ell_bytes > sizeof(d_tmp_stack)) {
            d_tmp_heap = calloc(ell_bytes, 1);
            if (!d_tmp_heap)
                return -1;
            d_dyn = d_tmp_heap;
        } else
            d_dyn = d_tmp_stack;

        int ret = voleith_gf8_qs_prove_crt(
            circuit, witness, inst, lambda, ctx->u_crt,
            (const uint8_t **)ctx->V, ctx->ubar, ctx->vbar, chall_2, d_dyn,
            a_out, nb); /* ell_pfx = nb elements (S8 prefix) */
        if (d_tmp_heap) {
            voleith_secure_zero(d_tmp_heap, ell_bytes);
            free(d_tmp_heap);
        } else
            voleith_secure_zero(d_tmp_stack, ell_bytes);
        if (ret != 0)
            return -1;
    }

    uint32_t ctr_val = 0;
    uint64_t tries;
    for (tries = 0; tries < GRIND_TRIES_MAX; tries++) {
        ctr_val = (uint32_t)tries;

        voleith_transcript_t t;
        voleith_transcript_init(&t, lambda, VOLEITH_FS_H2_3);
        voleith_transcript_absorb(&t, chall_2, 3 * nb + 8);
        for (unsigned int i = 0; i < dzk; i++)
            voleith_transcript_absorb(&t, a_out[i], nb);
        uint8_t ctr_bytes[4];
        ctr_store_le(ctr_bytes, ctr_val);
        voleith_transcript_absorb(&t, ctr_bytes, 4);
        voleith_transcript_squeeze(&t, chall_3, nb);
        voleith_transcript_clear(&t);

        if (!check_grinding(chall_3, lambda, params->w_grind))
            continue;

        size_t i_delta[VOLEITH_MAX_TAU];
        voleith_decode_challenge(chall_3, &ctx->vcp, i_delta);

        voleith_bavc_opening_t opening;
        memset(&opening, 0, sizeof(opening));
        int open_rc =
            voleith_bavc_open(&opening, &ctx->bavc, &ctx->vcp, i_delta);
        /* Only "more than T_open nodes" moves to the next counter.  Any
         * other failure ends the proof: going on after a failed allocation
         * would open this commitment at another challenge than the run
         * without the failure does (vc.h, voleith_bavc_open). */
        if (open_rc == VOLEITH_BAVC_OPEN_RETRY)
            continue;
        if (open_rc != 0)
            return -1;

        memcpy(decom_i, opening.data, opening.data_len);
        voleith_bavc_opening_free(&opening);
        break;
    }
    if (tries == GRIND_TRIES_MAX)
        return -1;

    ctr_store_le(ctr, ctr_val);

    proof_out->data = ctx->pbuf;
    proof_out->len = ctx->proof_size;
    ctx->pbuf = NULL;
    return 0;
}

static int gf8_prove_respond_impl(voleith_proof_t *,
                                  voleith_gf8_prover_commit_t *,
                                  const voleith_gf8_circuit_t *,
                                  const uint8_t *, const uint8_t *,
                                  const uint8_t *);

/*
 * The public entry.  The context sizes every table the respond step reads
 * and writes, so the circuit must be the one committed: its fingerprint is
 * compared with the one voleith_gf8_prove_commit wrote into the proof header.
 * chall_1 is read to the length of the parameter set, so that length is
 * required.  The one-shot voleith_gf8_prove calls gf8_prove_respond_impl
 * directly: it has just committed this circuit and squeezed chall_1 itself.
 */
int
voleith_gf8_prove_respond(voleith_proof_t *proof_out,
                          voleith_gf8_prover_commit_t *ctx,
                          const voleith_gf8_circuit_t *circuit,
                          const uint8_t *witness, const uint8_t *instance,
                          const uint8_t *chall_1, size_t chall_1_len)
{
    voleith_proof_header_t h;

    if (!proof_out || !ctx || !ctx->pbuf || !circuit || !witness || !chall_1)
        return -1;
    if (chall_1_len != voleith_chall1_bytes(&ctx->params))
        return -1;
    if (voleith_proof_header_parse(&h, ctx->pbuf, VOLEITH_PROOF_HEADER_BYTES) !=
            0 ||
        voleith_proof_header_check_identity_gf8(&h, circuit, &ctx->params) != 0)
        return -1;
    voleith_prover_enter();
    int rc = gf8_prove_respond_impl(proof_out, ctx, circuit, witness, instance,
                                    chall_1);

    /* The frames below are dead: the outermost prover function on this
     * thread wipes what they left (core/stack_scrub.h). */
    voleith_prover_leave();
    return rc;
}

VOLEITH_SECRET_BODY static int
gf8_prove_respond_impl(voleith_proof_t *proof_out,
                       voleith_gf8_prover_commit_t *ctx,
                       const voleith_gf8_circuit_t *circuit,
                       const uint8_t *witness, const uint8_t *instance,
                       const uint8_t *chall_1)
{
    if (!proof_out || !ctx || !ctx->pbuf || !circuit || !witness || !chall_1)
        return -1;

    if (ctx->params.vole_kind == VOLEITH_VOLE_V3_CRT)
        return gf8_prove_respond_crt(proof_out, ctx, circuit, witness, instance,
                                     chall_1);

    const voleith_params_t *params = &ctx->params;
    unsigned int lambda = params->lambda;
    unsigned int nb = lambda / 8;
    size_t ell = ctx->ell;
    size_t ell_bytes = ctx->ell_bytes;
    size_t ellhat_bytes = ctx->ellhat_bytes;
    size_t utilde_bytes = ctx->utilde_bytes;
    const uint8_t *inst = instance ? instance : (const uint8_t *)"";

    /* Body starts after the 48-byte header written by
     * voleith_gf8_prove_commit. */
    uint8_t *c, *u_tilde, *d, *decom_i, *chall_3, *iv, *ctr;
    uint8_t *a_tilde[VOLEITH_QS_D_MAX]; /* a_1..a_d, ctx->qs_degree live */
    proof_layout_w(ctx->pbuf + VOLEITH_PROOF_HEADER_BYTES, params,
                   ctx->qs_degree, ellhat_bytes, ell_bytes, ctx->decom_size, &c,
                   &u_tilde, &d, a_tilde, &decom_i, &chall_3, &iv, &ctr);

    /* Step 4: u_tilde = VOLEHash(chall_1, u, 8*ell + d*lambda bits) */
    voleith_vole_hash(u_tilde, chall_1, ctx->com.u,
                      8u * ell + (size_t)ctx->qs_degree * lambda, lambda);

    /* Step 5: d = wire_vals XOR u_slots */
    if (voleith_gf8_qs_compute_d(circuit, witness, inst, ctx->com.u, d) != 0)
        return -1;

    /* Step 6: chall_2 = H_2^2(chall_1 || u_tilde || V_tilde[0..λ-1] || d) */
    uint8_t chall_2[3 * 32 + 8];
    {
        voleith_transcript_t t;
        voleith_transcript_init(&t, lambda, VOLEITH_FS_H2_2);
        voleith_transcript_absorb(&t, chall_1, voleith_chall1_bytes(params));
        voleith_transcript_absorb(&t, u_tilde, utilde_bytes);

        uint8_t v_tilde[32 + VOLEITH_VOLE_HASH_B];
        for (unsigned int i = 0; i < lambda; i++) {
            voleith_vole_hash(v_tilde, chall_1, ctx->state.v[i],
                              8u * ell + (size_t)ctx->qs_degree * lambda,
                              lambda);
            voleith_transcript_absorb(&t, v_tilde, utilde_bytes);
        }

        voleith_transcript_absorb(&t, d, ell_bytes);
        voleith_transcript_squeeze(&t, chall_2, 3 * nb + 8);
        voleith_transcript_clear(&t);
    }

    /* Step 7: QuickSilver prove
     * Use heap for d_tmp since ell_bytes = ell can be large (e.g. 6600 for KVAC). */
    uint8_t a0_tilde[32];
    {
        uint8_t d_tmp_stack[VOLEITH_STACK_BUF_MAX];
        uint8_t *d_tmp_heap = NULL;
        uint8_t *d_dyn;
        if (ell_bytes > sizeof(d_tmp_stack)) {
            d_tmp_heap = calloc(ell_bytes, 1);
            if (!d_tmp_heap)
                return -1;
            d_dyn = d_tmp_heap;
        } else
            d_dyn = d_tmp_stack;

        /* a_out[0] = a_0 (local), a_out[i] = a_i -> serialized a_tilde[i-1]. */
        uint8_t *a_out[VOLEITH_QS_COEFFS_MAX];
        a_out[0] = a0_tilde;
        for (unsigned int i = 1; i <= ctx->qs_degree; i++)
            a_out[i] = a_tilde[i - 1];
        int ret =
            voleith_gf8_qs_prove_ex(circuit, witness, inst, lambda, ctx->com.u,
                                    (const uint8_t **)ctx->state.v, chall_2,
                                    d_dyn, a_out, ctx->tctx.pool);
        /* X-9: d_dyn carries `witness ⊕ u_slots` (gf8_qs_prove writes
         * d here).  Same defense-in-depth concern as the bit-level
         * variant: zero before free / before the stack buffer goes
         * out of scope. */
        if (d_tmp_heap) {
            voleith_secure_zero(d_tmp_heap, ell_bytes);
            free(d_tmp_heap);
        } else {
            voleith_secure_zero(d_tmp_stack, ell_bytes);
        }
        if (ret != 0)
            return -1;
    }

    /* Steps 8-9: chall_3 grinding loop + BAVC open */
    uint32_t ctr_val = 0;
    uint64_t tries;
    for (tries = 0; tries < GRIND_TRIES_MAX; tries++) {
        ctr_val = (uint32_t)tries;

        voleith_transcript_t t;
        voleith_transcript_init(&t, lambda, VOLEITH_FS_H2_3);
        voleith_transcript_absorb(&t, chall_2, 3 * nb + 8);
        voleith_transcript_absorb(&t, a0_tilde, nb);
        for (unsigned int i = 0; i < ctx->qs_degree; i++)
            voleith_transcript_absorb(&t, a_tilde[i], nb);
        uint8_t ctr_bytes[4];
        ctr_store_le(ctr_bytes, ctr_val);
        voleith_transcript_absorb(&t, ctr_bytes, 4);
        voleith_transcript_squeeze(&t, chall_3, nb);
        voleith_transcript_clear(&t);

        if (!check_grinding(chall_3, lambda, params->w_grind))
            continue;

        size_t i_delta[VOLEITH_MAX_TAU];
        voleith_decode_challenge(chall_3, &ctx->vcp, i_delta);

        voleith_bavc_opening_t opening;
        memset(&opening, 0, sizeof(opening));
        int open_rc = voleith_open(&opening, &ctx->state, &ctx->vcp, i_delta);
        /* Only "more than T_open nodes" moves to the next counter.  Any
         * other failure ends the proof: going on after a failed allocation
         * would open this commitment at another challenge than the run
         * without the failure does (vc.h, voleith_bavc_open). */
        if (open_rc == VOLEITH_BAVC_OPEN_RETRY)
            continue;
        if (open_rc != 0)
            return -1;

        memcpy(decom_i, opening.data, opening.data_len);
        voleith_bavc_opening_free(&opening);
        break;
    }
    if (tries == GRIND_TRIES_MAX)
        return -1;

    ctr_store_le(ctr, ctr_val);

    proof_out->data = ctx->pbuf;
    proof_out->len = ctx->proof_size;
    ctx->pbuf = NULL;
    return 0;
}

void
voleith_gf8_prover_commit_free(voleith_gf8_prover_commit_t *ctx)
{
    if (!ctx)
        return;
    voleith_threadctx_scratch_free(&ctx->tctx);
    if (ctx->tctx.owns_pool)
        ichor_pool_destroy(ctx->tctx.pool);
    voleith_commitment_free(&ctx->com);
    voleith_prover_free(&ctx->state);
    /* v3 CRT state (NULL/zero on the v2 path). */
    if (ctx->have_bavc)
        voleith_bavc_free(&ctx->bavc);
    if (ctx->V_buf) {
        voleith_secure_zero(ctx->V_buf,
                            ctx->ell * 8u * (ctx->params.lambda / 8));
        free(ctx->V_buf);
    }
    free(ctx->V);
    if (ctx->u_crt) {
        voleith_secure_zero(ctx->u_crt, ctx->ell_bytes);
        free(ctx->u_crt);
    }
    if (ctx->ubar) {
        voleith_secure_zero(ctx->ubar,
                            (size_t)ctx->nmask * (ctx->params.lambda / 8));
        free(ctx->ubar);
    }
    if (ctx->vbar) {
        voleith_secure_zero(ctx->vbar,
                            (size_t)ctx->nmask * (ctx->params.lambda / 8));
        free(ctx->vbar);
    }
    if (ctx->pbuf) {
        voleith_secure_zero(ctx->pbuf, ctx->proof_size);
        free(ctx->pbuf);
    }
    /* S8 (SEC-6): the derived prefix is secret (the free-XOR label offset). */
    voleith_secure_zero(ctx->prefix, sizeof(ctx->prefix));
    free(ctx);
}

/*
 * v3 CRT body reconstruction (GF(2^8)).  Mirrors proof.c::
 * verify_reconstruct_body_crt with ell = 8 * element-count committed bits.
 */
static int
gf8_verify_reconstruct_body_crt(voleith_gf8_verifier_reconstruct_t **ctx_out,
                                const voleith_proof_t *body_proof,
                                const voleith_params_t *params,
                                const voleith_gf8_circuit_t *circuit,
                                uint8_t *body_blob_out, const uint8_t *instance,
                                const uint8_t *fs_seed, size_t fs_seed_len)
{
    unsigned int lambda = params->lambda;
    unsigned int nb = lambda / 8;
    unsigned int tau = params->tau;
    /* S8 (SEC-6): committed vector is [ prefix : nb elements | circuit ],
     * matching gf8_prove_commit_crt_ex.  The verifier reconstructs Q (8*ell
     * bit-rows) and reads d over all nb + qs_ell committed elements; it never
     * needs the prefix value.  8*ell >= lambda by construction, so the old
     * free-XOR length guard is gone. */
    size_t ell = gf8_crt_committed_ell(params, circuit);
    size_t ell_bytes = ell;
    size_t ell_bits = ell * 8u;
    unsigned int dzk = voleith_gf8_circuit_qs_degree(circuit);

    const vcrt_paramvole_t *pv;
    unsigned int nmask, nmult;
    size_t cmult_bytes;
    if (gf8_crt_dims(params, circuit, &pv, &nmask, &nmult, &cmult_bytes) != 0)
        return -1;

    /* N4 (SEC-8): reject a statement above the v3 committed-length limit. */
    if (voleith_crt_length_check(pv, ell, 8u, dzk) != 0)
        return -1;

    voleith_vc_params_t vcp;
    if (make_vc_params(&vcp, params) != 0)
        return -1;
    size_t decom_size = voleith_bavc_opening_size(&vcp);
    if (body_proof->len != gf8_proof_body_byte_size_crt(params, circuit))
        return -1;

    const uint8_t *c, *cmult, *eu, *d, *decom_i_ptr, *chall_3_ptr, *iv_pre,
        *ctr_ptr;
    const uint8_t *a_tilde[VOLEITH_QS_COEFFS_MAX];
    gf8_proof_layout_crt(body_proof->data, params, dzk, ell_bytes, cmult_bytes,
                         decom_size, &c, &cmult, &eu, &d, a_tilde, &decom_i_ptr,
                         &chall_3_ptr, &iv_pre, &ctr_ptr);
    /*
     * The proof carries iv_pre; v3 ran the commitment under H_4(iv_pre || mu)
     * (SEC-7 / S9).  Recompute mu from the same canonical instance bytes and
     * fs_seed the prover used; a different instance or fs_seed diverges at the
     * seed tree, not only at chall_1.
     */
    uint8_t mu[64]; /* 2*lambda/8 <= 64 */
    size_t mu_inst_bytes =
        instance ? voleith_gf8_circuit_instance_count(circuit) : 0u;
    voleith_fs_mu(params->lambda, instance, mu_inst_bytes, fs_seed, fs_seed_len,
                  mu);
    uint8_t iv[IV_SIZE];
    voleith_fs_iv(params->lambda, iv_pre, IV_SIZE, mu, 2u * nb, iv);

    if (!check_grinding(chall_3_ptr, lambda, params->w_grind))
        return -1;

    size_t i_delta[VOLEITH_MAX_TAU];
    voleith_decode_challenge(chall_3_ptr, &vcp, i_delta);

    voleith_gf8_verifier_reconstruct_t *ctx = calloc(1, sizeof(*ctx));
    if (!ctx)
        return -1;

    ctx->params = *params;
    ctx->vcp = vcp;
    ctx->ell = ell;
    ctx->ell_bytes = ell_bytes;
    ctx->n_instance = voleith_gf8_circuit_instance_count(circuit);
    ctx->qs_degree = dzk;
    ctx->pv = pv;
    ctx->nmask = nmask;
    ctx->nmult = nmult;
    memcpy(ctx->chall_3, chall_3_ptr, nb);
    ctx->ctr_val = ctr_load_le(ctr_ptr);

    ctx->d_copy = malloc(ell_bytes ? ell_bytes : 1u);
    ctx->eu_copy = calloc(4u, nb);
    if (!ctx->d_copy || !ctx->eu_copy)
        goto fail;
    memcpy(ctx->d_copy, d, ell_bytes);
    memcpy(ctx->eu_copy, eu, 4u * nb);
    for (unsigned int i = 0; i + 1u < dzk; i++) {
        ctx->a_tilde_copy[i] = malloc(nb);
        if (!ctx->a_tilde_copy[i])
            goto fail;
        memcpy(ctx->a_tilde_copy[i], a_tilde[i], nb);
    }

    ctx->Q_crt_buf = calloc(ell_bits ? ell_bits : 1u, nb);
    ctx->Q_crt = calloc(ell_bits ? ell_bits : 1u, sizeof(*ctx->Q_crt));
    ctx->qbar = calloc(nmask, nb);
    if (!ctx->Q_crt_buf || !ctx->Q_crt || !ctx->qbar)
        goto fail;
    for (size_t j = 0; j < ell_bits; j++)
        ctx->Q_crt[j] = ctx->Q_crt_buf + j * nb;

    voleith_bavc_opening_t opening;
    opening.data = (uint8_t *)decom_i_ptr;
    opening.data_len = decom_size;
    opening.n_revealed = 0;

    uint8_t com_rec[64];
    if (voleith_vole_reconstruct_crt(&vcp, pv, lambda, &opening, i_delta, iv,
                                     ell_bits, nmask, c, cmult, com_rec,
                                     ctx->Q_crt, ctx->qbar, ctx->delta) != 0)
        goto fail;

    size_t off = 0;
    memcpy(body_blob_out + off, com_rec, 2u * nb);
    off += 2u * nb;
    memcpy(body_blob_out + off, c, (size_t)(tau - 1u) * ell_bytes);
    off += (size_t)(tau - 1u) * ell_bytes;
    memcpy(body_blob_out + off, cmult, cmult_bytes);
    off += cmult_bytes;
    memcpy(body_blob_out + off, iv_pre, IV_SIZE);

    *ctx_out = ctx;
    return 0;

fail:
    voleith_gf8_verifier_reconstruct_free(ctx);
    return -1;
}

/*
 * Body-only reconstruction core.  Takes a body-view proof (no header
 * at the front), processes it, and writes hcom_rec || c || iv (no
 * header) to body_blob_out.  The worker for
 * voleith_gf8_verify_reconstruct, which checks and strips the header itself
 * and routes the body view here.
 *
 * body_blob_out is sized to 2*nb + (tau-1)*ellhat_bytes + IV_SIZE; the
 * caller of voleith_gf8_verify_reconstruct provides a larger blob with
 * the header already written to the first 48 bytes, so we write to the
 * tail starting at + VOLEITH_PROOF_HEADER_BYTES.
 */
static int
gf8_verify_reconstruct_body(voleith_gf8_verifier_reconstruct_t **ctx_out,
                            const voleith_proof_t *body_proof,
                            const voleith_params_t *params,
                            const voleith_gf8_circuit_t *circuit,
                            uint8_t *body_blob_out,
                            const voleith_threadctx_t *tctx,
                            const uint8_t *instance, const uint8_t *fs_seed,
                            size_t fs_seed_len)
{
    if (!ctx_out || !body_proof || !body_proof->data || !params || !circuit ||
        !body_blob_out)
        return -1;
    /* X-7: full parameter validation at the public API boundary. */
    if (voleith_params_validate(params) != 0)
        return -1;
    /* H-N2: reject circuits whose construction silently dropped
     * wires or constraints under OOM. */
    if (!voleith_gf8_circuit_ok(circuit))
        return -1;
    /* L-N2: validate every wire-id reference at the public boundary so
     * a malformed circuit fails fast instead of OOB-reading wire / tag
     * buffers in the QS hot loop. */
    if (voleith_gf8_circuit_validate(circuit) != 0)
        return -1;

    /* v3 CRT path: separate reconstruction (serial; tctx unused).  iv bound to
     * the statement via mu (SEC-7 / S9); the v2 path below stays H_4(iv_pre). */
    if (params->vole_kind == VOLEITH_VOLE_V3_CRT) {
        (void)tctx;
        return gf8_verify_reconstruct_body_crt(ctx_out, body_proof, params,
                                               circuit, body_blob_out, instance,
                                               fs_seed, fs_seed_len);
    }

    /*
     * D5: a v2 set proves only the baseline QuickSilver degree.  A circuit
     * above it (d7 S-box, less-than or syndrome constraints) must use a v3
     * set.
     */
    if (voleith_gf8_circuit_qs_degree(circuit) > VOLEITH_QS_D_V2)
        return -1;

    unsigned int lambda = params->lambda;
    unsigned int nb = lambda / 8;
    unsigned int tau = params->tau;

    size_t ell = voleith_gf8_qs_ell(circuit);
    size_t ellhat_bytes = voleith_gf8_qs_ellhat_params(circuit, params);
    /* The VOLE layer takes the committed length as 32-bit; a longer statement
     * is refused here, not truncated there (proof.h, "v2 committed-length
     * limit"). */
    if (ellhat_bytes > VOLEITH_V2_MAX_VOLE_BITS / 8u)
        return -1;
    size_t ell_bytes = ell;
    size_t utilde_bytes = nb + VOLEITH_VOLE_HASH_B;
    size_t n_instance = voleith_gf8_circuit_instance_count(circuit);

    voleith_vc_params_t vcp;
    if (make_vc_params(&vcp, params) != 0)
        return -1;

    unsigned int qs_degree = voleith_gf8_circuit_qs_degree(circuit);
    size_t decom_size = voleith_bavc_opening_size(&vcp);
    /* Body-only size; the body view from the caller must match this. */
    size_t expected_body_size =
        gf8_proof_body_byte_size(params, qs_degree, ell);

    if (body_proof->len != expected_body_size)
        return -1;

    /* Rebind to the parameter name used by the original function body
     * (proof / commitment_out) so the rest of the function reads
     * naturally without further edits below. */
    const voleith_proof_t *proof = body_proof;
    uint8_t *commitment_out = body_blob_out;

    const uint8_t *c, *u_tilde, *d, *decom_i_ptr, *chall_3_ptr, *iv_pre,
        *ctr_ptr;
    const uint8_t *a_tilde[VOLEITH_QS_D_MAX]; /* a_1..a_d, qs_degree live */
    proof_layout(proof->data, params, qs_degree, ellhat_bytes, ell_bytes,
                 decom_size, &c, &u_tilde, &d, a_tilde, &decom_i_ptr,
                 &chall_3_ptr, &iv_pre, &ctr_ptr);
    /* v2: the proof carries iv_pre; the commitment ran under H_4(iv_pre), as
     * FAEST v2 (no mu; S9).  instance / fs_seed are unused on this path. */
    (void)instance;
    (void)fs_seed;
    (void)fs_seed_len;
    uint8_t iv[IV_SIZE];
    voleith_fs_iv(params->lambda, iv_pre, IV_SIZE, NULL, 0, iv);

    if (!check_grinding(chall_3_ptr, lambda, params->w_grind))
        return -1;

    size_t i_delta[VOLEITH_MAX_TAU];
    voleith_decode_challenge(chall_3_ptr, &vcp, i_delta);

    voleith_gf8_verifier_reconstruct_t *ctx = calloc(1, sizeof(*ctx));
    if (!ctx)
        return -1;

    ctx->params = *params;
    ctx->vcp = vcp;
    ctx->ell = ell;
    ctx->ellhat_bytes = ellhat_bytes;
    ctx->ell_bytes = ell_bytes;
    ctx->n_instance = n_instance;
    ctx->utilde_bytes = utilde_bytes;
    ctx->qs_degree = qs_degree;
    memcpy(ctx->chall_3, chall_3_ptr, nb);
    ctx->ctr_val = ctr_load_le(ctr_ptr);

    ctx->u_tilde_copy = malloc(utilde_bytes);
    ctx->d_copy = malloc(ell_bytes);
    if (!ctx->u_tilde_copy || !ctx->d_copy) {
        voleith_gf8_verifier_reconstruct_free(ctx);
        return -1;
    }
    for (unsigned int i = 0; i < qs_degree; i++) {
        ctx->a_tilde_copy[i] = malloc(nb);
        if (!ctx->a_tilde_copy[i]) {
            voleith_gf8_verifier_reconstruct_free(ctx);
            return -1;
        }
    }
    memcpy(ctx->u_tilde_copy, u_tilde, utilde_bytes);
    memcpy(ctx->d_copy, d, ell_bytes);
    for (unsigned int i = 0; i < qs_degree; i++)
        memcpy(ctx->a_tilde_copy[i], a_tilde[i], nb);

    ctx->Q = calloc(lambda, sizeof(uint8_t *));
    if (!ctx->Q) {
        voleith_gf8_verifier_reconstruct_free(ctx);
        return -1;
    }
    ctx->Q[0] = calloc(lambda, ellhat_bytes);
    if (!ctx->Q[0]) {
        voleith_gf8_verifier_reconstruct_free(ctx);
        return -1;
    }
    for (unsigned int i = 1; i < lambda; i++)
        ctx->Q[i] = ctx->Q[0] + (size_t)i * ellhat_bytes;

    voleith_bavc_opening_t opening;
    opening.data = (uint8_t *)decom_i_ptr;
    opening.data_len = decom_size;
    opening.n_revealed = 0;

    uint8_t hcom_rec[64];
    if (voleith_vole_reconstruct_ex(&ctx->vcp, &opening, i_delta, iv,
                                    (unsigned int)(ellhat_bytes * 8), c,
                                    hcom_rec, ctx->Q, tctx) != 0) {
        voleith_gf8_verifier_reconstruct_free(ctx);
        return -1;
    }

    memcpy(commitment_out, hcom_rec, 2 * nb);
    memcpy(commitment_out + 2 * nb, c, (tau - 1) * ellhat_bytes);
    memcpy(commitment_out + 2 * nb + (tau - 1) * ellhat_bytes, iv_pre, IV_SIZE);

    *ctx_out = ctx;
    return 0;
}

/*
 * Header check plus reconstruction, shared by one-shot and two-phase
 * verification.  Parses + validates the header, copies the header bytes
 * verbatim into the first 48 bytes of commitment_out, then defers to the
 * body helper for the actual reconstruction work.  Returns -1 on any header
 * malformation (which includes a proof with no header), identity mismatch,
 * or downstream reconstruction failure.
 *
 * tctx == NULL runs the serial reconstruct; a tctx with a pool threads the
 * tau-rep loop (T3.4a).
 */
static int
gf8_verify_reconstruct_hdr(
    voleith_gf8_verifier_reconstruct_t **ctx_out, const voleith_proof_t *proof,
    const voleith_params_t *params, const voleith_gf8_circuit_t *circuit,
    uint8_t *commitment_out, const voleith_threadctx_t *tctx,
    const uint8_t *instance, const uint8_t *fs_seed, size_t fs_seed_len)
{
    voleith_proof_header_t h;
    voleith_proof_t body_view;

    if (!ctx_out || !proof || !proof->data || !params || !circuit ||
        !commitment_out)
        return -1;

    /* One-shot lean-build fallback notice (see voleith_gf8_prove_commit). */
    voleith_backend_notice();

    if (voleith_proof_header_parse(&h, proof->data, proof->len) != 0)
        return -1;
    if (voleith_proof_header_check_identity_gf8(&h, circuit, params) != 0)
        return -1;

    memcpy(commitment_out, proof->data, VOLEITH_PROOF_HEADER_BYTES);

    body_view.data = proof->data + VOLEITH_PROOF_HEADER_BYTES;
    body_view.len = proof->len - VOLEITH_PROOF_HEADER_BYTES;

    if (gf8_verify_reconstruct_body(ctx_out, &body_view, params, circuit,
                                    commitment_out + VOLEITH_PROOF_HEADER_BYTES,
                                    tctx, instance, fs_seed, fs_seed_len) != 0)
        return -1;
    /* For voleith_gf8_verify_respond: its circuit must be this one. */
    (*ctx_out)->hdr = h;
    return 0;
}

int
voleith_gf8_verify_reconstruct(voleith_gf8_verifier_reconstruct_t **ctx_out,
                               const voleith_proof_t *proof,
                               const voleith_params_t *params,
                               const voleith_gf8_circuit_t *circuit,
                               uint8_t *commitment_out,
                               const voleith_threading_opts_t *opts,
                               const uint8_t *instance, size_t instance_len,
                               const uint8_t *fs_seed, size_t fs_seed_len)
{
    /* instance / fs_seed bind the statement into the v3 iv (SEC-7 / S9);
     * instance_len is advisory, the byte count comes from the circuit. */
    (void)instance_len;

    voleith_threadctx_t tctx = {0};
    int created = 0;
    int rc;

    /* params is read below to size the pool, before the argument checks of
     * gf8_verify_reconstruct_hdr. */
    if (!params)
        return -1;

    /* A v3 set refuses the degree-3 norm S-box family and PRODUCT3 (see
     * gf8_v3_rejects_norm_family); reject at the two-phase verify boundary. */
    if (gf8_v3_rejects_norm_family(params, circuit))
        return -1;

    if (opts && opts->pool) {
        tctx.pool = opts->pool; /* borrowed (caller sized it) */
    } else if (opts && opts->nthreads != 1) {
        /* There are only tau independent reconstruct jobs, so a pool wider
         * than tau just idles threads and over-allocates the per-worker
         * scratch.  Cap the owned pool at tau; nthreads == 0 means the
         * physical-core default, also capped. */
        unsigned int nt = opts->nthreads;
        unsigned int cap = (unsigned int)params->tau;
        if (nt == 0)
            nt = ichor_cpu_physical_cores();
        if (nt > cap)
            nt = cap;
        if (nt < 1)
            nt = 1;
        if (ichor_pool_create(&tctx.pool, nt) != 0)
            return -1;
        created = 1;
    }
    /* opts == NULL or nthreads == 1 with no pool: tctx.pool stays NULL
     * (serial), matching voleith_gf8_verify_reconstruct. */

    rc = gf8_verify_reconstruct_hdr(ctx_out, proof, params, circuit,
                                    commitment_out, &tctx, instance, fs_seed,
                                    fs_seed_len);

    if (created)
        ichor_pool_destroy(tctx.pool);
    return rc;
}

/*
 * v3 CRT respond/verify (GF(2^8)): reconstruct D (= e~V), rebuild chall_2, run
 * serial QuickSilver-CRT verify, recompute and compare chall_3.
 */
static int
gf8_verify_respond_crt(voleith_gf8_verifier_reconstruct_t *ctx,
                       const voleith_gf8_circuit_t *circuit,
                       const uint8_t *instance, const uint8_t *chall_1)
{
    const voleith_params_t *params = &ctx->params;
    unsigned int lambda = params->lambda;
    unsigned int nb = lambda / 8;
    size_t ell_bytes = ctx->ell_bytes;
    size_t ell_bits = ctx->ell * 8u;
    unsigned int dzk = ctx->qs_degree;
    unsigned int nmask = ctx->nmask;
    const uint8_t *inst = instance ? instance : (const uint8_t *)"";

    uint8_t D[4 * 32];
    if (voleith_vole_check_verify_crt(
            D, chall_1, (const uint8_t *const *)ctx->Q_crt, ell_bits, ctx->qbar,
            nmask, ctx->delta, ctx->eu_copy, lambda) != 0)
        return -1;

    uint8_t chall_2[3 * 32 + 8];
    {
        voleith_transcript_t t;
        voleith_transcript_init(&t, lambda, VOLEITH_FS_H2_2);
        voleith_transcript_absorb(&t, chall_1, voleith_chall1_bytes(params));
        voleith_transcript_absorb(&t, ctx->eu_copy, 4u * nb);
        voleith_transcript_absorb(&t, D, 4u * nb);
        voleith_transcript_absorb(&t, ctx->d_copy, ell_bytes);
        voleith_transcript_squeeze(&t, chall_2, 3 * nb + 8);
        voleith_transcript_clear(&t);
    }

    uint8_t a0_out[32];
    const uint8_t *a_in[VOLEITH_QS_COEFFS_MAX] = {0};
    for (unsigned int i = 1; i < dzk; i++)
        a_in[i] = ctx->a_tilde_copy[i - 1];
    if (voleith_gf8_qs_verify_crt(circuit, inst, lambda,
                                  (const uint8_t **)ctx->Q_crt, ctx->d_copy,
                                  ctx->qbar, ctx->delta, chall_2, a_in, a0_out,
                                  nb) != 0) /* ell_pfx = nb (S8 prefix) */
        return -1;

    uint8_t chall_3_check[32];
    {
        voleith_transcript_t t;
        voleith_transcript_init(&t, lambda, VOLEITH_FS_H2_3);
        voleith_transcript_absorb(&t, chall_2, 3 * nb + 8);
        voleith_transcript_absorb(&t, a0_out, nb);
        for (unsigned int i = 0; i + 1u < dzk; i++)
            voleith_transcript_absorb(&t, ctx->a_tilde_copy[i], nb);
        uint8_t ctr_bytes[4];
        ctr_store_le(ctr_bytes, ctx->ctr_val);
        voleith_transcript_absorb(&t, ctr_bytes, 4);
        voleith_transcript_squeeze(&t, chall_3_check, nb);
        voleith_transcript_clear(&t);
    }

    return voleith_const_memcmp(chall_3_check, ctx->chall_3, nb) ? -1 : 0;
}

static int gf8_verify_respond_impl(voleith_gf8_verifier_reconstruct_t *,
                                   const voleith_gf8_circuit_t *,
                                   const uint8_t *, const uint8_t *,
                                   struct ichor_pool *);

/*
 * The public entry: as voleith_gf8_prove_respond, the circuit must be the one
 * the context was reconstructed for (the header checked there is kept in the
 * context) and chall_1 must have the length of the parameter set.
 */
int
voleith_gf8_verify_respond(voleith_gf8_verifier_reconstruct_t *ctx,
                           const voleith_gf8_circuit_t *circuit,
                           const uint8_t *instance, const uint8_t *chall_1,
                           size_t chall_1_len, struct ichor_pool *pool)
{
    if (!ctx || !circuit || !chall_1)
        return -1;
    if (chall_1_len != voleith_chall1_bytes(&ctx->params))
        return -1;
    if (voleith_proof_header_check_identity_gf8(&ctx->hdr, circuit,
                                                &ctx->params) != 0)
        return -1;
    return gf8_verify_respond_impl(ctx, circuit, instance, chall_1, pool);
}

static int
gf8_verify_respond_impl(voleith_gf8_verifier_reconstruct_t *ctx,
                        const voleith_gf8_circuit_t *circuit,
                        const uint8_t *instance, const uint8_t *chall_1,
                        struct ichor_pool *pool)
{
    if (!ctx || !circuit || !chall_1)
        return -1;

    if (ctx->params.vole_kind == VOLEITH_VOLE_V3_CRT) {
        (void)pool; /* v3 QuickSilver-CRT verify is serial */
        return gf8_verify_respond_crt(ctx, circuit, instance, chall_1);
    }

    const voleith_params_t *params = &ctx->params;
    unsigned int lambda = params->lambda;
    unsigned int nb = lambda / 8;
    size_t ell = ctx->ell;
    size_t ell_bytes = ctx->ell_bytes;
    size_t utilde_bytes = ctx->utilde_bytes;
    const uint8_t *inst = instance ? instance : (const uint8_t *)"";

    /* Steps 5-6: chall_2 */
    uint8_t chall_2[3 * 32 + 8];
    {
        voleith_transcript_t t;
        voleith_transcript_init(&t, lambda, VOLEITH_FS_H2_2);
        voleith_transcript_absorb(&t, chall_1, voleith_chall1_bytes(params));
        voleith_transcript_absorb(&t, ctx->u_tilde_copy, utilde_bytes);

        uint8_t q_tilde[32 + VOLEITH_VOLE_HASH_B];
        for (unsigned int i = 0; i < lambda; i++) {
            voleith_vole_hash(q_tilde, chall_1, ctx->Q[i],
                              8u * ell + (size_t)ctx->qs_degree * lambda,
                              lambda);
            if (get_bit(ctx->chall_3, i)) {
                for (unsigned int k = 0; k < utilde_bytes; k++)
                    q_tilde[k] ^= ctx->u_tilde_copy[k];
            }
            voleith_transcript_absorb(&t, q_tilde, utilde_bytes);
        }

        voleith_transcript_absorb(&t, ctx->d_copy, ell_bytes);
        voleith_transcript_squeeze(&t, chall_2, 3 * nb + 8);
        voleith_transcript_clear(&t);
    }

    /* Step 7: QuickSilver verify */
    uint8_t a0_tilde_out[32];
    /* a_in[i] = a_i for i = 1..qs_degree <- serialized a_tilde_copy[i-1]. */
    const uint8_t *a_in[VOLEITH_QS_COEFFS_MAX] = {0};
    for (unsigned int i = 1; i <= ctx->qs_degree; i++)
        a_in[i] = ctx->a_tilde_copy[i - 1];
    if (voleith_gf8_qs_verify_ex(
            circuit, inst, lambda, (const uint8_t **)ctx->Q, ctx->d_copy,
            ctx->chall_3, chall_2, a_in, a0_tilde_out, pool) != 0)
        return -1;

    /* Step 8: Recompute chall_3' and compare */
    uint8_t chall_3_check[32];
    {
        voleith_transcript_t t;
        voleith_transcript_init(&t, lambda, VOLEITH_FS_H2_3);
        voleith_transcript_absorb(&t, chall_2, 3 * nb + 8);
        voleith_transcript_absorb(&t, a0_tilde_out, nb);
        for (unsigned int i = 0; i < ctx->qs_degree; i++)
            voleith_transcript_absorb(&t, ctx->a_tilde_copy[i], nb);
        uint8_t ctr_bytes[4];
        ctr_store_le(ctr_bytes, ctx->ctr_val);
        voleith_transcript_absorb(&t, ctr_bytes, 4);
        voleith_transcript_squeeze(&t, chall_3_check, nb);
        voleith_transcript_clear(&t);
    }

    return voleith_const_memcmp(chall_3_check, ctx->chall_3, nb) ? -1 : 0;
}

void
voleith_gf8_verifier_reconstruct_free(voleith_gf8_verifier_reconstruct_t *ctx)
{
    if (!ctx)
        return;
    if (ctx->Q) {
        if (ctx->Q[0]) {
            voleith_secure_zero(ctx->Q[0],
                                (size_t)ctx->params.lambda * ctx->ellhat_bytes);
            free(ctx->Q[0]);
        }
        free(ctx->Q);
    }
    if (ctx->u_tilde_copy) {
        voleith_secure_zero(ctx->u_tilde_copy, ctx->utilde_bytes);
        free(ctx->u_tilde_copy);
    }
    if (ctx->d_copy) {
        voleith_secure_zero(ctx->d_copy, ctx->ell_bytes);
        free(ctx->d_copy);
    }
    for (unsigned int i = 0; i < VOLEITH_QS_D_MAX; i++) {
        if (ctx->a_tilde_copy[i]) {
            voleith_secure_zero(ctx->a_tilde_copy[i], ctx->params.lambda / 8);
            free(ctx->a_tilde_copy[i]);
        }
    }
    /* v3 CRT state (NULL on the v2 path). */
    if (ctx->Q_crt_buf) {
        voleith_secure_zero(ctx->Q_crt_buf,
                            ctx->ell * 8u * (ctx->params.lambda / 8));
        free(ctx->Q_crt_buf);
    }
    free(ctx->Q_crt);
    if (ctx->qbar) {
        voleith_secure_zero(ctx->qbar,
                            (size_t)ctx->nmask * (ctx->params.lambda / 8));
        free(ctx->qbar);
    }
    if (ctx->eu_copy) {
        voleith_secure_zero(ctx->eu_copy, 4u * (ctx->params.lambda / 8));
        free(ctx->eu_copy);
    }
    free(ctx);
}

/* ================================================================
 * Prove
 * ================================================================ */

/* The one-shot prover.  Its public entry, voleith_gf8_prove below, wipes the
 * stack it used. */
VOLEITH_SECRET_BODY static int
gf8_prove_one_shot(voleith_proof_t *proof, const voleith_params_t *params,
                   const voleith_gf8_circuit_t *circuit, const uint8_t *witness,
                   size_t witness_len, const uint8_t *instance,
                   size_t instance_len, const uint8_t *fs_seed,
                   size_t fs_seed_len, const voleith_threading_opts_t *opts,
                   const uint8_t *seed)
{
    if (!proof || !params || !circuit || !witness || !fs_seed)
        return -1;

    /* Validate lengths at the public boundary before any reads. */
    if (witness_len != voleith_gf8_circuit_witness_byte_len(circuit))
        return -1;
    if (instance_len != voleith_gf8_circuit_instance_byte_len(circuit))
        return -1;

    /* opts == NULL means single-threaded; pass all physical cores with
     * { .nthreads = 0 }. */
    voleith_threading_opts_t single = {.nthreads = 1, .pool = NULL};
    if (opts == NULL)
        opts = &single;

    unsigned int lambda = params->lambda;
    unsigned int nb = lambda / 8;
    size_t n_instance = voleith_gf8_circuit_instance_count(circuit);
    const uint8_t *inst = instance ? instance : (const uint8_t *)"";

    size_t blob_size = voleith_gf8_commit_blob_size(params, circuit);
    uint8_t *blob = malloc(blob_size);
    if (!blob)
        return -1;

    voleith_gf8_prover_commit_t *ctx = NULL;
    if (gf8_prove_commit_rho(&ctx, params, circuit, witness, instance, fs_seed,
                             fs_seed_len, blob, opts, seed) != 0) {
        free(blob);
        return -1;
    }

    /*
     * chall_1 = H_2^1(fs_seed ‖ instance ‖ blob).
     *
     * blob = header ‖ hcom ‖ c ‖ iv (the v1 blob layout written by
     * voleith_gf8_prove_commit).  The header bytes ride along inside
     * the blob, so absorbing the blob binds the proof to the variant
     * choice and circuit / params identity carried in the header
     * without needing a separate absorb call here.  This is the same
     * format used by two-phase shared-transcript callers.
     */
    uint8_t chall_1[VOLEITH_CHALL1_BYTES_MAX];
    size_t chall1_len = voleith_chall1_bytes(params);
    {
        voleith_transcript_t t;
        voleith_transcript_init(&t, lambda, VOLEITH_FS_H2_1);
        voleith_transcript_absorb(&t, fs_seed, fs_seed_len);
        if (n_instance > 0)
            voleith_transcript_absorb(&t, inst, n_instance);
        voleith_transcript_absorb(&t, blob, blob_size);
        voleith_transcript_squeeze(&t, chall_1, chall1_len);
        voleith_transcript_clear(&t);
    }
    free(blob);

    int ret =
        gf8_prove_respond_impl(proof, ctx, circuit, witness, instance, chall_1);
    voleith_gf8_prover_commit_free(ctx);
    return ret;
}

int
voleith_gf8_prove(voleith_proof_t *proof, const voleith_params_t *params,
                  const voleith_gf8_circuit_t *circuit, const uint8_t *witness,
                  size_t witness_len, const uint8_t *instance,
                  size_t instance_len, const uint8_t *fs_seed,
                  size_t fs_seed_len, const voleith_threading_opts_t *opts,
                  const uint8_t *seed)
{
    int rc;

    voleith_prover_enter();
    rc = gf8_prove_one_shot(proof, params, circuit, witness, witness_len,
                            instance, instance_len, fs_seed, fs_seed_len, opts,
                            seed);

    /* The frames below are dead: the outermost prover function on this
     * thread wipes what they left (core/stack_scrub.h). */
    voleith_prover_leave();
    return rc;
}

/* ================================================================
 * Verify
 * ================================================================ */

static int
gf8_verify_impl(const voleith_proof_t *proof, const voleith_params_t *params,
                const voleith_gf8_circuit_t *circuit, const uint8_t *instance,
                const uint8_t *fs_seed, size_t fs_seed_len,
                const voleith_threading_opts_t *opts)
{
    if (!proof || !proof->data || !params || !circuit || !fs_seed)
        return -1;
    /* A v3 set refuses the degree-3 norm S-box family and PRODUCT3 (see
     * gf8_v3_rejects_norm_family); reject here, at the boundary, and not in
     * the verifier's hash update. */
    if (gf8_v3_rejects_norm_family(params, circuit))
        return -1;

    /* A format-version-1 header (releases 1.3.0 - 1.13.0) is rejected on its
     * version byte. */
    if (voleith_proof_header_is_1x(proof->data, proof->len))
        return -1;

    /* Reject proofs made by a pre-2.0.0 prover: their root seed is public,
     * so the witness they claim knowledge of is disclosed (see
     * voleith_proof_seed_is_public in proof.h).  Such a proof would also
     * fail below, on its header or because it was committed under iv rather
     * than H_4(iv_pre); this check makes the reason explicit and independent
     * of that. */
    if (voleith_proof_seed_is_public(proof, params, fs_seed, fs_seed_len) != 0)
        return -1;

    unsigned int lambda = params->lambda;
    size_t n_instance = voleith_gf8_circuit_instance_count(circuit);
    const uint8_t *inst = instance ? instance : (const uint8_t *)"";

    /*
     * Every proof starts with the 48-byte header.
     * voleith_gf8_verify_reconstruct parses it, checks it against the
     * circuit and params, and writes it verbatim to the front of the blob.
     * A proof without a well-formed header is malformed and is rejected
     * there.
     */
    size_t blob_size = voleith_gf8_commit_blob_size(params, circuit);
    uint8_t *blob = malloc(blob_size);
    voleith_gf8_verifier_reconstruct_t *ctx = NULL;

    if (!blob)
        return -1;
    if (voleith_gf8_verify_reconstruct(&ctx, proof, params, circuit, blob, opts,
                                       instance, n_instance, fs_seed,
                                       fs_seed_len) != 0) {
        free(blob);
        return -1;
    }

    /* chall_1 = H_2^1(fs_seed || instance || blob); the blob starts with the
     * header, as on the proving side. */
    uint8_t chall_1[VOLEITH_CHALL1_BYTES_MAX];
    size_t chall1_len = voleith_chall1_bytes(params);
    {
        voleith_transcript_t t;
        voleith_transcript_init(&t, lambda, VOLEITH_FS_H2_1);
        voleith_transcript_absorb(&t, fs_seed, fs_seed_len);
        if (n_instance > 0)
            voleith_transcript_absorb(&t, inst, n_instance);
        voleith_transcript_absorb(&t, blob, blob_size);
        voleith_transcript_squeeze(&t, chall_1, chall1_len);
        voleith_transcript_clear(&t);
    }
    free(blob);

    int ret = gf8_verify_respond_impl(ctx, circuit, instance, chall_1,
                                      opts ? opts->pool : NULL);
    voleith_gf8_verifier_reconstruct_free(ctx);
    return ret;
}

size_t
voleith_gf8_circuit_witness_byte_len(const voleith_gf8_circuit_t *circuit)
{
    if (circuit == NULL)
        return 0;
    /* GF(2⁸) layout: one byte per witness wire, no bit-packing. */
    return voleith_gf8_circuit_witness_count(circuit);
}

size_t
voleith_gf8_circuit_instance_byte_len(const voleith_gf8_circuit_t *circuit)
{
    if (circuit == NULL)
        return 0;
    return voleith_gf8_circuit_instance_count(circuit);
}

int
voleith_gf8_verify(const voleith_proof_t *proof, const voleith_params_t *params,
                   const voleith_gf8_circuit_t *circuit,
                   const uint8_t *instance, size_t instance_len,
                   const uint8_t *fs_seed, size_t fs_seed_len,
                   const voleith_threading_opts_t *opts)
{
    if (circuit == NULL)
        return -1;
    if (instance_len != voleith_gf8_circuit_instance_byte_len(circuit))
        return -1;

    /* opts == NULL means single-threaded; see voleith_gf8_prove. */
    voleith_threading_opts_t single = {.nthreads = 1, .pool = NULL};
    if (opts == NULL)
        opts = &single;

    return gf8_verify_impl(proof, params, circuit, instance, fs_seed,
                           fs_seed_len, opts);
}
