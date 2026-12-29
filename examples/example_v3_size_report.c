/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * example_v3_size_report.c - committed length of the predefined circuits
 * against the v3 committed-length limit (N4 / SEC-8).
 *
 * Builds each circuit (no witness, no proof), reads its committed element
 * count, QuickSilver degree and constraint count from the circuit, and
 * compares
 *
 *     ell' = lambda + elem_bits * elements + d_zk - 1
 *
 * with voleith_v3_max_hash_rows() for each of the six v3 parameter sets.
 * Nothing here is derived: every size is the value the prover itself would
 * use (voleith_qs_ell / voleith_gf8_qs_ell and the circuit degree).
 *
 * Five families, each swept over the parameter that makes it grow:
 *
 *   A. GF(2^8) Merkle membership, d7 node hashes        (tree depth)
 *   B. GF(2^8) ring signature, Argus opener on and off  (tree depth)
 *   C. GF(2)   FIPS 202 sponge preimage                 (message bytes)
 *   D. GF(2)   Merkle membership, FIPS 202 node hashes  (tree depth)
 *   E. GF(2)   ring signature, SHAKE opener on and off  (tree depth)
 *
 * For each configuration it prints the size at a few sample points and the
 * largest sweep value that still fits each v3 set.  That search is a
 * bisection, so it relies on the circuit growing with the swept parameter (a
 * deeper tree or a longer message never commits less).
 *
 * The "constraints" column is the circuit's own count.  On GF(2) the v3
 * prover adds one bit-ness constraint per committed bit on top of it.
 *
 * The opener public key M is a fixed byte pattern, as in the opener examples.
 */
#include "voleith.h"
#include "voleith_gf8.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ================================================================
 * The six v3 sets
 * ================================================================ */

#define N_SETS 6u

static const struct {
    const char *name;
    const voleith_params_t *params;
} SETS[N_SETS] = {
    {"128s", &voleith_params_em_128s_v3}, {"128f", &voleith_params_em_128f_v3},
    {"192s", &voleith_params_em_192s_v3}, {"192f", &voleith_params_em_192f_v3},
    {"256s", &voleith_params_em_256s_v3}, {"256f", &voleith_params_em_256f_v3},
};

/* ================================================================
 * Measurement and sweep
 * ================================================================ */

typedef struct {
    size_t elements;        /* committed elements: witness + mul/and gates */
    size_t constraints;     /* the circuit's constraint count */
    size_t aux;             /* family-specific (Keccak permutations), or 0 */
    unsigned int elem_bits; /* 1 or 8 */
    unsigned int dzk;       /* QuickSilver degree */
} size_rec_t;

/* Build the circuit for sweep value n and record its size.  0 on success. */
typedef int (*measure_fn)(const void *cfg, size_t n, size_rec_t *out);

/* One configuration swept over [0, hi], with every measurement cached. */
typedef struct {
    measure_fn fn;
    const void *cfg;
    size_rec_t *cache;
    uint8_t *state; /* 0 not measured, 1 measured, 2 build failed */
    size_t hi;
} sweep_t;

#define FIT_NONE ((size_t)-1)  /* not even the smallest value fits */
#define FIT_ERROR ((size_t)-2) /* a circuit build failed */

static int
sweep_init(sweep_t *s, measure_fn fn, const void *cfg, size_t hi)
{
    s->fn = fn;
    s->cfg = cfg;
    s->hi = hi;
    s->cache = calloc(hi + 1u, sizeof(*s->cache));
    s->state = calloc(hi + 1u, 1);
    if (s->cache == NULL || s->state == NULL) {
        free(s->cache);
        free(s->state);
        return -1;
    }
    return 0;
}

static void
sweep_free(sweep_t *s)
{
    free(s->cache);
    free(s->state);
}

static const size_rec_t *
sweep_get(sweep_t *s, size_t n)
{
    if (n > s->hi)
        return NULL;
    if (s->state[n] == 0)
        s->state[n] = (s->fn(s->cfg, n, &s->cache[n]) == 0) ? 1 : 2;
    return (s->state[n] == 1) ? &s->cache[n] : NULL;
}

/* ell' of a v3 proof of this circuit under set p. */
static size_t
rows_of(const size_rec_t *r, const voleith_params_t *p)
{
    return (size_t)p->lambda + r->elements * r->elem_bits +
           (size_t)(r->dzk - 1u);
}

static int
fits(const size_rec_t *r, const voleith_params_t *p)
{
    return rows_of(r, p) <= voleith_v3_max_hash_rows(p);
}

/* Largest n in [lo, hi] whose circuit fits set p.  *capped is set when even
 * hi fits, so the true maximum lies beyond the sweep. */
static size_t
max_fit(sweep_t *s, size_t lo, const voleith_params_t *p, int *capped)
{
    const size_rec_t *r;
    size_t a = lo, b = s->hi, m;

    *capped = 0;
    r = sweep_get(s, a);
    if (r == NULL)
        return FIT_ERROR;
    if (!fits(r, p))
        return FIT_NONE;
    r = sweep_get(s, b);
    if (r == NULL)
        return FIT_ERROR;
    if (fits(r, p)) {
        *capped = 1;
        return b;
    }
    while (b - a > 1u) {
        m = a + (b - a) / 2u;
        r = sweep_get(s, m);
        if (r == NULL)
            return FIT_ERROR;
        if (fits(r, p))
            a = m;
        else
            b = m;
    }
    return a;
}

/*
 * Print one configuration: its size at each sample point with a fits / OVER
 * verdict per v3 set, then the largest sweep value that fits each set.
 * `aux` names the family-specific column, or is NULL to omit it.
 */
static void
report(const char *label, const char *unit, const char *aux, measure_fn fn,
       const void *cfg, size_t lo, size_t hi, const size_t *samples,
       size_t n_samples)
{
    sweep_t s;

    printf("\n  %s\n", label);
    if (sweep_init(&s, fn, cfg, hi) != 0) {
        printf("    (allocation failed)\n");
        return;
    }

    printf("    %8s", unit);
    if (aux != NULL)
        printf(" %6s", aux);
    printf(" %10s %10s %3s %11s  ", "elements", "bits", "d", "constraints");
    for (unsigned int k = 0; k < N_SETS; k++)
        printf(" %-5s", SETS[k].name);
    printf("\n");

    for (size_t i = 0; i < n_samples; i++) {
        const size_rec_t *r = sweep_get(&s, samples[i]);

        printf("    %8zu", samples[i]);
        if (r == NULL) {
            printf("  (circuit build failed)\n");
            continue;
        }
        if (aux != NULL)
            printf(" %6zu", r->aux);
        printf(" %10zu %10zu %3u %11zu  ", r->elements,
               r->elements * r->elem_bits, r->dzk, r->constraints);
        for (unsigned int k = 0; k < N_SETS; k++)
            printf(" %-5s", fits(r, SETS[k].params) ? "ok" : "OVER");
        printf("\n");
    }

    printf("    largest %s that fits (sweep %zu..%zu):\n    %8s", unit, lo, hi,
           "");
    if (aux != NULL)
        printf(" %6s", "");
    printf(" %10s %10s %3s %11s  ", "", "", "", "");
    for (unsigned int k = 0; k < N_SETS; k++) {
        int capped;
        size_t n = max_fit(&s, lo, SETS[k].params, &capped);

        if (n == FIT_ERROR)
            printf(" %-5s", "err");
        else if (n == FIT_NONE)
            printf(" %-5s", "none");
        else if (capped)
            printf(" >=%-3zu", n);
        else
            printf(" %-5zu", n);
    }
    printf("\n");

    sweep_free(&s);
}

/* ================================================================
 * A. GF(2^8) Merkle membership (hidden leaf), swept over depth
 * ================================================================ */

typedef struct {
    const voleith_node_hash_vt *tree;
    const voleith_node_hash_vt *owf; /* NULL: leaf uses the tree hash */
    size_t sk_bytes;
} memb_gf8_cfg_t;

static int
measure_memb_gf8(const void *vcfg, size_t depth, size_rec_t *out)
{
    const memb_gf8_cfg_t *m = vcfg;
    voleith_rs_membership_config_t cfg;
    voleith_rs_membership_layout_t layout;
    voleith_gf8_circuit_t *c;
    int rc = -1;

    memset(&cfg, 0, sizeof(cfg));
    cfg.tree_hash = m->tree;
    cfg.owf_hash = m->owf;
    cfg.sk_bytes = m->sk_bytes;
    cfg.depth_m = depth;
    cfg.depth_r = 0;
    if (voleith_rs_membership_validate(&cfg) != 0)
        return -1;

    c = voleith_gf8_circuit_new();
    if (c == NULL)
        return -1;
    if (voleith_rs_membership_build_circuit(c, &cfg, &layout) == 0 &&
        voleith_gf8_circuit_ok(c)) {
        out->elements = voleith_gf8_qs_ell(c);
        out->constraints = voleith_gf8_circuit_constraint_count(c);
        out->aux = 0;
        out->elem_bits = 8u;
        out->dzk = voleith_gf8_circuit_qs_degree(c);
        rc = 0;
    }
    voleith_gf8_circuit_free(c);
    return rc;
}

/* ================================================================
 * B. GF(2^8) ring signature, Argus opener on / off, swept over depth
 * ================================================================ */

typedef struct {
    voleith_rs_opener_argus_set_t set;
    const voleith_node_hash_vt *tree;
    int enable_opener;
} rs_gf8_cfg_t;

/* Fixed public bytes standing in for the opener key M. */
static uint8_t *
make_opener_pk(const voleith_rs_opener_argus_params_t *op, size_t *len_out)
{
    size_t len = (size_t)(op->n0 - 1u) * op->block_bytes;
    uint8_t *M = malloc(len ? len : 1u);

    if (M == NULL)
        return NULL;
    for (size_t i = 0; i < len; i++)
        M[i] = (uint8_t)(0x9eu * (unsigned int)i + 0x37u);
    *len_out = len;
    return M;
}

static int
measure_rs_gf8(const void *vcfg, size_t depth, size_rec_t *out)
{
    const rs_gf8_cfg_t *m = vcfg;
    const voleith_rs_opener_argus_params_t *op =
        voleith_rs_opener_argus_params(m->set);
    voleith_rs_config_t cfg;
    voleith_rs_layout_t layout;
    voleith_gf8_circuit_t *c = NULL;
    uint8_t *M = NULL;
    size_t Mlen = 0;
    int rc = -1;

    if (op == NULL)
        return -1;
    M = make_opener_pk(op, &Mlen);
    if (M == NULL)
        return -1;

    memset(&cfg, 0, sizeof(cfg));
    cfg.membership.tree_hash = m->tree;
    cfg.membership.sk_bytes = op->key_bytes;
    cfg.membership.depth_m = depth;
    if (m->enable_opener) {
        cfg.enable_opener = 1;
        cfg.opener_set = m->set;
        cfg.opener_pk = M;
        cfg.opener_pk_bytes = Mlen;
    }

    c = voleith_gf8_circuit_new();
    if (c != NULL &&
        voleith_rs_build_circuit(c, &cfg, &voleith_params_em_128f_v3,
                                 &layout) == 0 &&
        voleith_gf8_circuit_ok(c)) {
        out->elements = voleith_gf8_qs_ell(c);
        out->constraints = voleith_gf8_circuit_constraint_count(c);
        out->aux = 0;
        out->elem_bits = 8u;
        out->dzk = voleith_gf8_circuit_qs_degree(c);
        rc = 0;
    }
    if (c != NULL)
        voleith_gf8_circuit_free(c);
    free(M);
    return rc;
}

/* ================================================================
 * C. GF(2) FIPS 202 sponge preimage, swept over message bytes
 * ================================================================ */

typedef struct {
    voleith_keccak_fn_t fn;
    size_t out_bytes;
} sponge_cfg_t;

static int
measure_sponge(const void *vcfg, size_t msg_bytes, size_rec_t *out)
{
    const sponge_cfg_t *m = vcfg;
    size_t msg_bits = msg_bytes * 8u;
    size_t out_bits = m->out_bytes * 8u;
    voleith_circuit_t *c = voleith_circuit_new();
    voleith_wire_id *msg_w =
        malloc((msg_bits ? msg_bits : 1u) * sizeof(*msg_w));
    voleith_wire_id *out_w =
        malloc((out_bits ? out_bits : 1u) * sizeof(*out_w));
    int rc = -1;

    if (c == NULL || msg_w == NULL || out_w == NULL)
        goto done;

    /* Message = private witness; digest = public instance, as in
     * example_keccak_sponge. */
    for (size_t i = 0; i < msg_bits; i++)
        msg_w[i] = voleith_circuit_add_witness(c);
    voleith_keccak_sponge_circuit(c, m->fn, msg_w, msg_bits, out_w, out_bits);
    for (size_t i = 0; i < out_bits; i++) {
        voleith_wire_id d_inst = voleith_circuit_add_instance(c);

        voleith_circuit_assert_equal(c, out_w[i], d_inst);
    }
    if (!voleith_circuit_ok(c))
        goto done;

    out->elements = voleith_qs_ell(c);
    out->constraints = voleith_circuit_constraint_count(c);
    out->aux = voleith_keccak_sponge_perms(m->fn, msg_bits, out_bits);
    out->elem_bits = 1u;
    out->dzk = voleith_circuit_qs_degree(c);
    rc = 0;

done:
    if (c != NULL)
        voleith_circuit_free(c);
    free(msg_w);
    free(out_w);
    return rc;
}

/* ================================================================
 * D. GF(2) Merkle membership, FIPS 202 node hashes, swept over depth
 * ================================================================ */

typedef struct {
    const voleith_node_hash_bit_vt *tree;
    const voleith_node_hash_bit_vt *owf; /* NULL: leaf uses the tree hash */
    size_t sk_bytes;
} memb_bit_cfg_t;

static int
measure_memb_bit(const void *vcfg, size_t depth, size_rec_t *out)
{
    const memb_bit_cfg_t *m = vcfg;
    voleith_rs_membership_bit_config_t cfg;
    voleith_rs_membership_bit_layout_t layout;
    voleith_circuit_t *c;
    int rc = -1;

    memset(&cfg, 0, sizeof(cfg));
    cfg.tree_hash = m->tree;
    cfg.owf_hash = m->owf;
    cfg.sk_bytes = m->sk_bytes;
    cfg.depth_m = depth;
    cfg.depth_r = 0;

    c = voleith_circuit_new();
    if (c == NULL)
        return -1;
    if (voleith_rs_membership_bit_build_circuit(c, &cfg, &layout) == 0 &&
        voleith_circuit_ok(c)) {
        out->elements = voleith_qs_ell(c);
        out->constraints = voleith_circuit_constraint_count(c);
        out->aux = 0;
        out->elem_bits = 1u;
        out->dzk = voleith_circuit_qs_degree(c);
        rc = 0;
    }
    voleith_circuit_free(c);
    return rc;
}

/* ================================================================
 * E. GF(2) ring signature, SHAKE opener on / off, swept over depth
 * ================================================================ */

typedef struct {
    voleith_rs_opener_argus_set_t set;
    const voleith_node_hash_bit_vt *tree;
    int enable_opener;
} rs_bit_cfg_t;

static int
measure_rs_bit(const void *vcfg, size_t depth, size_rec_t *out)
{
    const rs_bit_cfg_t *m = vcfg;
    const voleith_rs_opener_argus_params_t *op =
        voleith_rs_opener_argus_params(m->set);
    voleith_rs_bit_config_t cfg;
    voleith_rs_bit_layout_t layout;
    voleith_circuit_t *c = NULL;
    uint8_t *M = NULL;
    size_t Mlen = 0;
    int rc = -1;

    if (op == NULL)
        return -1;
    M = make_opener_pk(op, &Mlen);
    if (M == NULL)
        return -1;

    memset(&cfg, 0, sizeof(cfg));
    cfg.membership.tree_hash = m->tree;
    cfg.membership.sk_bytes = op->key_bytes;
    cfg.membership.depth_m = depth;
    if (m->enable_opener) {
        cfg.enable_opener = 1;
        cfg.opener_set = m->set;
        cfg.opener_pk = M;
        cfg.opener_pk_bytes = Mlen;
    }

    c = voleith_circuit_new();
    if (c != NULL && voleith_rs_bit_build_circuit(c, &cfg, &layout) == 0 &&
        voleith_circuit_ok(c)) {
        out->elements = voleith_qs_ell(c);
        out->constraints = voleith_circuit_constraint_count(c);
        out->aux = 0;
        out->elem_bits = 1u;
        out->dzk = voleith_circuit_qs_degree(c);
        rc = 0;
    }
    if (c != NULL)
        voleith_circuit_free(c);
    free(M);
    return rc;
}

/* ================================================================
 * Main
 * ================================================================ */

#define COUNT(a) (sizeof(a) / sizeof((a)[0]))

int
main(void)
{
    static const size_t depths[] = {4, 8, 10, 12, 16, 20, 24, 32, 48, 64};
    static const size_t msgs[] = {32, 64, 136, 256, 1024, 4096, 16384};
    const size_t max_depth_gf8 = VOLEITH_RS_MEMBERSHIP_MAX_DEPTH;
    const size_t max_depth_bit = VOLEITH_RS_MEMBERSHIP_BIT_MAX_DEPTH;
    const size_t max_msg = 16384;

    printf("=== v3 committed-length report (N4 / SEC-8) ===\n\n");
    printf("ell' = lambda + bits + d - 1, against the limit of each v3 set:\n");
    for (unsigned int k = 0; k < N_SETS; k++)
        printf("  em_%s_v3  lambda %3u  w_grind %u  limit %zu\n", SETS[k].name,
               SETS[k].params->lambda, SETS[k].params->w_grind,
               voleith_v3_max_hash_rows(SETS[k].params));
    printf("\nColumns: elements = committed elements (witness + gates), "
           "bits = elements * element width,\nd = QuickSilver degree.  "
           "ok / OVER is per v3 set.\n");

    printf("\nA. GF(2^8) Merkle membership (hidden leaf), d7 node hashes\n");
    {
        static const struct {
            const char *label;
            memb_gf8_cfg_t cfg;
        } cases[] = {
            {"AES-DM d7 (leaf + node), sk 16 B",
             {&voleith_node_hash_aes_dm_d7, NULL, 16}},
            {"Hirose d7 (leaf + node), sk 32 B",
             {&voleith_node_hash_hirose_d7, NULL, 32}},
            {"Grostl-256 d7 leaf + Hirose d7 node, sk 32 B",
             {&voleith_node_hash_hirose_d7,
              &voleith_node_hash_grostl256_fixed_d7, 32}},
            {"Grostl-256 d7 (leaf + node), sk 32 B",
             {&voleith_node_hash_grostl256_fixed_d7, NULL, 32}},
            {"Grostl-512 d7 (leaf + node), sk 64 B",
             {&voleith_node_hash_grostl512_fixed_d7, NULL, 64}},
        };

        for (size_t i = 0; i < COUNT(cases); i++)
            report(cases[i].label, "depth", NULL, measure_memb_gf8,
                   &cases[i].cfg, 1, max_depth_gf8, depths, COUNT(depths));
    }

    printf("\nB. GF(2^8) ring signature, Argus opener (d7 OTP) on / off\n");
    {
        static const struct {
            const char *label;
            rs_gf8_cfg_t cfg;
        } cases[] = {
            {"set 128_2, Hirose d7 tree, opener OFF",
             {VOLEITH_RS_OPENER_ARGUS_SET_128_2, &voleith_node_hash_hirose_d7,
              0}},
            {"set 128_2, Hirose d7 tree, opener ON",
             {VOLEITH_RS_OPENER_ARGUS_SET_128_2, &voleith_node_hash_hirose_d7,
              1}},
            {"set 128_5, Hirose d7 tree, opener ON",
             {VOLEITH_RS_OPENER_ARGUS_SET_128_5, &voleith_node_hash_hirose_d7,
              1}},
            {"set 256_2, Grostl-512 d7 tree, opener OFF",
             {VOLEITH_RS_OPENER_ARGUS_SET_256_2,
              &voleith_node_hash_grostl512_fixed_d7, 0}},
            {"set 256_2, Grostl-512 d7 tree, opener ON",
             {VOLEITH_RS_OPENER_ARGUS_SET_256_2,
              &voleith_node_hash_grostl512_fixed_d7, 1}},
            {"set 256_5, Grostl-512 d7 tree, opener ON",
             {VOLEITH_RS_OPENER_ARGUS_SET_256_5,
              &voleith_node_hash_grostl512_fixed_d7, 1}},
        };

        for (size_t i = 0; i < COUNT(cases); i++)
            report(cases[i].label, "depth", NULL, measure_rs_gf8, &cases[i].cfg,
                   1, max_depth_gf8, depths, COUNT(depths));
    }

    printf("\nC. GF(2) FIPS 202 sponge preimage (secret message)\n");
    {
        static const struct {
            const char *label;
            sponge_cfg_t cfg;
        } cases[] = {
            {"SHAKE128, 32 B output", {VOLEITH_KECCAK_SHAKE128, 32}},
            {"SHAKE256, 64 B output", {VOLEITH_KECCAK_SHAKE256, 64}},
            {"SHA3-256", {VOLEITH_KECCAK_SHA3_256, 32}},
            {"SHA3-512", {VOLEITH_KECCAK_SHA3_512, 64}},
        };

        for (size_t i = 0; i < COUNT(cases); i++)
            report(cases[i].label, "msg B", "perms", measure_sponge,
                   &cases[i].cfg, 1, max_msg, msgs, COUNT(msgs));
    }

    printf("\nD. GF(2) Merkle membership (hidden leaf), FIPS 202 node hashes, "
           "sk 32 B\n");
    {
        static const struct {
            const char *label;
            memb_bit_cfg_t cfg;
        } cases[] = {
            {"SHAKE128-256b (leaf + node)",
             {&voleith_node_hash_bit_shake128_256, NULL, 32}},
            {"SHA3-256 (leaf + node)",
             {&voleith_node_hash_bit_sha3_256, NULL, 32}},
            {"SHAKE256-512b (leaf + node)",
             {&voleith_node_hash_bit_shake256_512, NULL, 32}},
            {"SHA3-512 (leaf + node)",
             {&voleith_node_hash_bit_sha3_512, NULL, 32}},
        };

        for (size_t i = 0; i < COUNT(cases); i++)
            report(cases[i].label, "depth", NULL, measure_memb_bit,
                   &cases[i].cfg, 1, max_depth_bit, depths, COUNT(depths));
    }

    printf("\nE. GF(2) ring signature, SHAKE opener on / off\n");
    {
        static const struct {
            const char *label;
            rs_bit_cfg_t cfg;
        } cases[] = {
            {"set 128_2, SHAKE128-256b tree, opener OFF",
             {VOLEITH_RS_OPENER_ARGUS_SET_128_2,
              &voleith_node_hash_bit_shake128_256, 0}},
            {"set 128_2, SHAKE128-256b tree, opener ON",
             {VOLEITH_RS_OPENER_ARGUS_SET_128_2,
              &voleith_node_hash_bit_shake128_256, 1}},
            {"set 128_5, SHAKE128-256b tree, opener ON",
             {VOLEITH_RS_OPENER_ARGUS_SET_128_5,
              &voleith_node_hash_bit_shake128_256, 1}},
            {"set 256_2, SHAKE256-512b tree, opener OFF",
             {VOLEITH_RS_OPENER_ARGUS_SET_256_2,
              &voleith_node_hash_bit_shake256_512, 0}},
            {"set 256_2, SHAKE256-512b tree, opener ON",
             {VOLEITH_RS_OPENER_ARGUS_SET_256_2,
              &voleith_node_hash_bit_shake256_512, 1}},
            {"set 256_5, SHAKE256-512b tree, opener ON",
             {VOLEITH_RS_OPENER_ARGUS_SET_256_5,
              &voleith_node_hash_bit_shake256_512, 1}},
        };

        for (size_t i = 0; i < COUNT(cases); i++)
            report(cases[i].label, "depth", NULL, measure_rs_bit, &cases[i].cfg,
                   1, max_depth_bit, depths, COUNT(depths));
    }

    printf("\nA \"(circuit build failed)\" row or an \"err\" cell means the "
           "library rejected that\nconfiguration; it is not a size.\n");
    return 0;
}
