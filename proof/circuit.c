/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * circuit.c - Boolean circuit definition, builder, and evaluation
 */

#include "circuit.h"
#include "circuit_highdeg.h"
#include "circuit_syndrome.h"
#include <stdlib.h>
#include <string.h>

/* Initial capacity for dynamic arrays */
#define INITIAL_WIRE_CAP 64
#define INITIAL_CONSTRAINT_CAP 16

struct voleith_circuit {
    wire_entry_t *wires;
    size_t n_wires;
    size_t cap_wires;

    constraint_entry_t *constraints;
    size_t n_constraints;
    size_t cap_constraints;

    size_t n_witness;
    size_t n_instance;
    size_t n_and;
    int alloc_ok; /* 0 if any append failed */

    /* Tracked maximum QuickSilver opening degree.  0 if none; qs_degree floors
     * at 2, so degree-2-only circuits stay byte-identical.  Raised only via
     * voleith_circuit_set_max_qs_degree (e.g. a custom high-degree GF(2)
     * assert).  Fixed-width per the stdint preference; bounded by
     * VOLEITH_QS_D_MAX. */
    uint32_t max_qs_degree;

    /* High-degree constraint sink (circuit_highdeg.h).  Separate table so the
     * degree-2 AND/assert path above stays byte-identical; highdeg_wires is the
     * shared pool each entry indexes into (n_wires ids per entry).  Empty unless
     * a high-degree circuit registers a constraint. */
    voleith_highdeg_entry_t *highdeg;
    size_t n_highdeg;
    size_t cap_highdeg;
    wire_id *highdeg_wires;
    size_t n_highdeg_wires;
    size_t cap_highdeg_wires;

    /* QC-MDPC syndrome constraint sink (circuit_syndrome.h).  Separate table,
     * like the gf8 stack's, so the degree-2 AND/assert path stays byte-
     * identical; syndrome_bits is the shared bit pool each entry indexes into.
     * Empty unless a designated-opener circuit registers a constraint. */
    voleith_syndrome_entry_bit_t *syndrome;
    size_t n_syndrome;
    size_t cap_syndrome;
    wire_id *syndrome_bits;
    size_t n_syndrome_bits;
    size_t cap_syndrome_bits;
};

/* ================================================================
 * Helpers
 * ================================================================ */

/* Append a wire entry; returns the new wire_id or WIRE_ID_INVALID */
static wire_id
append_wire(voleith_circuit_t *c, wire_entry_t entry)
{
    if (c->n_wires == c->cap_wires) {
        size_t new_cap = c->cap_wires * 2;
        wire_entry_t *p = realloc(c->wires, new_cap * sizeof(wire_entry_t));
        if (!p) {
            c->alloc_ok = 0;
            return WIRE_ID_INVALID;
        }
        c->wires = p;
        c->cap_wires = new_cap;
    }
    wire_id id = (wire_id)c->n_wires;
    c->wires[c->n_wires++] = entry;
    return id;
}

/* Append a constraint; returns 0 on success, -1 on allocation failure */
static int
append_constraint(voleith_circuit_t *c, constraint_entry_t entry)
{
    if (c->n_constraints == c->cap_constraints) {
        size_t new_cap = c->cap_constraints * 2;
        constraint_entry_t *p =
            realloc(c->constraints, new_cap * sizeof(constraint_entry_t));
        if (!p) {
            c->alloc_ok = 0;
            return -1;
        }
        c->constraints = p;
        c->cap_constraints = new_cap;
    }
    c->constraints[c->n_constraints++] = entry;
    return 0;
}

/* Read a packed bit from a byte array */
static inline uint8_t
read_bit(const uint8_t *arr, size_t idx)
{
    return (arr[idx / 8] >> (idx % 8)) & 1;
}

/* Write a bit into a packed byte array */
static inline void
write_bit(uint8_t *arr, size_t idx, uint8_t val)
{
    if (val & 1)
        arr[idx / 8] |= (uint8_t)(1u << (idx % 8));
    else
        arr[idx / 8] &= (uint8_t) ~(1u << (idx % 8));
}

/* ================================================================
 * Lifecycle
 * ================================================================ */

voleith_circuit_t *
voleith_circuit_new(void)
{
    voleith_circuit_t *c = calloc(1, sizeof(voleith_circuit_t));
    if (!c)
        return NULL;

    c->wires = calloc(INITIAL_WIRE_CAP, sizeof(wire_entry_t));
    if (!c->wires) {
        free(c);
        return NULL;
    }
    c->cap_wires = INITIAL_WIRE_CAP;

    c->constraints = calloc(INITIAL_CONSTRAINT_CAP, sizeof(constraint_entry_t));
    if (!c->constraints) {
        free(c->wires);
        free(c);
        return NULL;
    }
    c->cap_constraints = INITIAL_CONSTRAINT_CAP;
    c->alloc_ok = 1;

    return c;
}

void
voleith_circuit_free(voleith_circuit_t *c)
{
    if (!c)
        return;
    free(c->wires);
    free(c->constraints);
    free(c->highdeg);
    free(c->highdeg_wires);
    for (size_t i = 0; i < c->n_syndrome; i++)
        free((void *)c->syndrome[i].M);
    free(c->syndrome);
    free(c->syndrome_bits);
    free(c);
}

/* ================================================================
 * Builder API
 * ================================================================ */

wire_id
voleith_circuit_add_witness(voleith_circuit_t *c)
{
    wire_entry_t e = {
        .kind = WIRE_KIND_WITNESS,
        .a = WIRE_ID_INVALID,
        .b = WIRE_ID_INVALID,
        .const_bit = 0,
    };
    wire_id id = append_wire(c, e);
    if (id != WIRE_ID_INVALID)
        c->n_witness++;
    return id;
}

wire_id
voleith_circuit_add_instance(voleith_circuit_t *c)
{
    wire_entry_t e = {
        .kind = WIRE_KIND_INSTANCE,
        .a = WIRE_ID_INVALID,
        .b = WIRE_ID_INVALID,
        .const_bit = 0,
    };
    wire_id id = append_wire(c, e);
    if (id != WIRE_ID_INVALID)
        c->n_instance++;
    return id;
}

wire_id
voleith_circuit_add_const(voleith_circuit_t *c, uint8_t bit)
{
    wire_entry_t e = {
        .kind = WIRE_KIND_CONST,
        .a = WIRE_ID_INVALID,
        .b = WIRE_ID_INVALID,
        .const_bit = bit & 1,
    };
    return append_wire(c, e);
}

wire_id
voleith_circuit_add_xor(voleith_circuit_t *c, wire_id a, wire_id b)
{
    wire_entry_t e = {
        .kind = WIRE_KIND_XOR,
        .a = a,
        .b = b,
        .const_bit = 0,
    };
    return append_wire(c, e);
}

wire_id
voleith_circuit_add_and(voleith_circuit_t *c, wire_id a, wire_id b)
{
    wire_entry_t e = {
        .kind = WIRE_KIND_AND,
        .a = a,
        .b = b,
        .const_bit = 0,
    };
    wire_id id = append_wire(c, e);
    if (id != WIRE_ID_INVALID)
        c->n_and++;
    return id;
}

wire_id
voleith_circuit_add_not(voleith_circuit_t *c, wire_id a)
{
    wire_entry_t e = {
        .kind = WIRE_KIND_NOT,
        .a = a,
        .b = WIRE_ID_INVALID,
        .const_bit = 0,
    };
    return append_wire(c, e);
}

void
voleith_circuit_assert_zero(voleith_circuit_t *c, wire_id w)
{
    constraint_entry_t e = {
        .kind = CONSTRAINT_ZERO,
        .a = w,
        .b = WIRE_ID_INVALID,
    };
    append_constraint(c, e);
}

void
voleith_circuit_assert_equal(voleith_circuit_t *c, wire_id a, wire_id b)
{
    /* Expand to assert_zero(a XOR b) so the prover/verifier see only
     * CONSTRAINT_ZERO entries - the QuickSilver layer only handles ZERO. */
    wire_id xw = voleith_circuit_add_xor(c, a, b);
    voleith_circuit_assert_zero(c, xw);
}

/* ================================================================
 * Introspection
 * ================================================================ */

size_t
voleith_circuit_wire_count(const voleith_circuit_t *c)
{
    return c->n_wires;
}

size_t
voleith_circuit_witness_count(const voleith_circuit_t *c)
{
    return c->n_witness;
}

size_t
voleith_circuit_instance_count(const voleith_circuit_t *c)
{
    return c->n_instance;
}

size_t
voleith_circuit_and_gate_count(const voleith_circuit_t *c)
{
    return c->n_and;
}

void
voleith_circuit_set_max_qs_degree(voleith_circuit_t *c, uint32_t d)
{
    /* Register a high-degree assert's QuickSilver opening degree.  Monotonic
     * max: only ever raises the tracked maximum, never lowers it.  No cap below
     * VOLEITH_QS_D_MAX; the prover and verifier reject d > VOLEITH_QS_D_MAX. */
    if (!c)
        return;
    if (d > c->max_qs_degree)
        c->max_qs_degree = d;
}

unsigned int
voleith_circuit_qs_degree(const voleith_circuit_t *c)
{
    /* Baseline degree-2 (AND gate / assert).  A high-degree assert folds its
     * degree into the tracked maximum c->max_qs_degree via
     * voleith_circuit_set_max_qs_degree; d is derived, not transmitted, and
     * degree-2-only circuits stay at 2 (byte-identical). */
    unsigned int d = 2u;
    if (c->max_qs_degree > d)
        d = c->max_qs_degree;
    return d;
}

size_t
voleith_circuit_constraint_count(const voleith_circuit_t *c)
{
    return c->n_constraints;
}

int
voleith_circuit_ok(const voleith_circuit_t *c)
{
    return c->alloc_ok;
}

int
voleith_circuit_validate(const voleith_circuit_t *c)
{
    if (!c)
        return -1;
    size_t n = c->n_wires;
    for (size_t i = 0; i < n; i++) {
        const wire_entry_t *w = &c->wires[i];
        switch (w->kind) {
        case WIRE_KIND_WITNESS:
        case WIRE_KIND_INSTANCE:
        case WIRE_KIND_CONST:
            break;
        case WIRE_KIND_XOR:
        case WIRE_KIND_AND:
            if (w->a >= i || w->b >= i)
                return -1;
            break;
        case WIRE_KIND_NOT:
            if (w->a >= i)
                return -1;
            break;
        }
    }
    for (size_t i = 0; i < c->n_constraints; i++) {
        const constraint_entry_t *con = &c->constraints[i];
        switch (con->kind) {
        case CONSTRAINT_ZERO:
            if (con->a >= n)
                return -1;
            break;
        case CONSTRAINT_EQUAL:
            if (con->a >= n || con->b >= n)
                return -1;
            break;
        }
    }
    return 0;
}

const wire_entry_t *
voleith_circuit_wires(const voleith_circuit_t *c)
{
    return c->wires;
}

const constraint_entry_t *
voleith_circuit_constraints(const voleith_circuit_t *c)
{
    return c->constraints;
}

/* ================================================================
 * High-degree constraint sink (circuit_highdeg.h)
 * ================================================================ */

void
voleith_circuit_add_highdeg(voleith_circuit_t *c, uint32_t relation,
                            const wire_id *wires, uint32_t n_wires,
                            uint32_t degree, uint32_t aux)
{
    if (!c)
        return;
    if (!wires || n_wires == 0u) {
        c->alloc_ok = 0;
        return;
    }

    /* Grow the entry table. */
    if (c->n_highdeg == c->cap_highdeg) {
        size_t new_cap = c->cap_highdeg ? c->cap_highdeg * 2 : 4;
        voleith_highdeg_entry_t *p = realloc(c->highdeg, new_cap * sizeof(*p));
        if (!p) {
            c->alloc_ok = 0;
            return;
        }
        c->highdeg = p;
        c->cap_highdeg = new_cap;
    }

    /* Grow the shared wire pool by n_wires ids. */
    size_t need = c->n_highdeg_wires + n_wires;
    if (need > c->cap_highdeg_wires) {
        size_t new_cap = c->cap_highdeg_wires ? c->cap_highdeg_wires : 64;
        while (new_cap < need)
            new_cap *= 2;
        wire_id *p = realloc(c->highdeg_wires, new_cap * sizeof(wire_id));
        if (!p) {
            c->alloc_ok = 0;
            return;
        }
        c->highdeg_wires = p;
        c->cap_highdeg_wires = new_cap;
    }

    size_t off = c->n_highdeg_wires;
    for (uint32_t i = 0; i < n_wires; i++)
        c->highdeg_wires[off + i] = wires[i];
    c->n_highdeg_wires += n_wires;

    c->highdeg[c->n_highdeg].relation = relation;
    c->highdeg[c->n_highdeg].wires_off = off;
    c->highdeg[c->n_highdeg].n_wires = n_wires;
    c->highdeg[c->n_highdeg].degree = degree;
    c->highdeg[c->n_highdeg].aux = aux;
    c->n_highdeg++;

    voleith_circuit_set_max_qs_degree(c, degree);
}

size_t
voleith_circuit_highdeg_count(const voleith_circuit_t *c)
{
    return c->n_highdeg;
}

const voleith_highdeg_entry_t *
voleith_circuit_highdeg_entries(const voleith_circuit_t *c)
{
    return c->highdeg;
}

const wire_id *
voleith_circuit_highdeg_wires(const voleith_circuit_t *c)
{
    return c->highdeg_wires;
}

/* ================================================================
 * QC-MDPC syndrome constraint sink (circuit_syndrome.h)
 * ================================================================ */

void
voleith_assert_syndrome_bit(voleith_circuit_t *c, const wire_id *idx_bit_wires,
                            const wire_id *s_bit_wires, uint32_t t,
                            uint32_t idx_bits, uint32_t p, uint32_t n0,
                            const uint8_t *M)
{
    if (!c)
        return;
    if (!idx_bit_wires || !s_bit_wires || t == 0u || idx_bits == 0u ||
        p == 0u || n0 == 0u || (n0 > 1u && !M)) {
        c->alloc_ok = 0;
        return;
    }

    size_t block_bytes = ((size_t)p + 7u) / 8u;
    size_t m_bytes = (size_t)(n0 - 1u) * block_bytes;
    size_t n_index_bits = (size_t)t * idx_bits;
    size_t need = c->n_syndrome_bits + n_index_bits + (size_t)p;

    /* Grow the shared syndrome bit pool. */
    if (need > c->cap_syndrome_bits) {
        size_t new_cap = c->cap_syndrome_bits ? c->cap_syndrome_bits : 64;
        while (new_cap < need)
            new_cap *= 2;
        wire_id *np = realloc(c->syndrome_bits, new_cap * sizeof(wire_id));
        if (!np) {
            c->alloc_ok = 0;
            return;
        }
        c->syndrome_bits = np;
        c->cap_syndrome_bits = new_cap;
    }

    /* Grow the syndrome entry table. */
    if (c->n_syndrome == c->cap_syndrome) {
        size_t new_cap = c->cap_syndrome ? c->cap_syndrome * 2 : 4;
        voleith_syndrome_entry_bit_t *np =
            realloc(c->syndrome, new_cap * sizeof(*np));
        if (!np) {
            c->alloc_ok = 0;
            return;
        }
        c->syndrome = np;
        c->cap_syndrome = new_cap;
    }

    /* Own a copy of the public matrix (bound later by the cfg-fingerprint). */
    uint8_t *m_copy = NULL;
    if (m_bytes > 0) {
        m_copy = calloc(m_bytes, 1);
        if (!m_copy) {
            c->alloc_ok = 0;
            return;
        }
        memcpy(m_copy, M, m_bytes);
    }

    size_t idx_off = c->n_syndrome_bits;
    for (size_t i = 0; i < n_index_bits; i++)
        c->syndrome_bits[idx_off + i] = idx_bit_wires[i];
    size_t s_off = idx_off + n_index_bits;
    for (uint32_t j = 0; j < p; j++)
        c->syndrome_bits[s_off + j] = s_bit_wires[j];
    c->n_syndrome_bits = need;

    voleith_syndrome_entry_bit_t *e = &c->syndrome[c->n_syndrome];
    e->idx_off = idx_off;
    e->s_off = s_off;
    e->t = t;
    e->idx_bits = idx_bits;
    e->p = p;
    e->n0 = n0;
    e->M = m_copy;
    e->m_bytes = m_bytes;
    c->n_syndrome++;

    voleith_circuit_set_max_qs_degree(c, idx_bits);
}

size_t
voleith_circuit_syndrome_bit_count(const voleith_circuit_t *c)
{
    return c->n_syndrome;
}

const voleith_syndrome_entry_bit_t *
voleith_circuit_syndrome_bit_constraints(const voleith_circuit_t *c)
{
    return c->syndrome;
}

const wire_id *
voleith_circuit_syndrome_bit_wires(const voleith_circuit_t *c)
{
    return c->syndrome_bits;
}

/* ================================================================
 * Evaluation
 * ================================================================ */

int
voleith_circuit_eval(const voleith_circuit_t *c, const uint8_t *witness,
                     const uint8_t *instance, uint8_t *wire_vals)
{
    if (!c || !wire_vals)
        return -1;

    /* Track per-kind bit indices for primary inputs */
    size_t witness_idx = 0;
    size_t instance_idx = 0;

    /* Zero output buffer */
    size_t val_bytes = (c->n_wires + 7) / 8;
    memset(wire_vals, 0, val_bytes);

    for (size_t i = 0; i < c->n_wires; i++) {
        const wire_entry_t *w = &c->wires[i];
        uint8_t val = 0;

        switch (w->kind) {
        case WIRE_KIND_WITNESS:
            val = witness ? read_bit(witness, witness_idx++) : 0;
            break;
        case WIRE_KIND_INSTANCE:
            val = instance ? read_bit(instance, instance_idx++) : 0;
            break;
        case WIRE_KIND_CONST:
            val = w->const_bit & 1;
            break;
        case WIRE_KIND_XOR:
            val = read_bit(wire_vals, w->a) ^ read_bit(wire_vals, w->b);
            break;
        case WIRE_KIND_AND:
            val = read_bit(wire_vals, w->a) & read_bit(wire_vals, w->b);
            break;
        case WIRE_KIND_NOT:
            val = read_bit(wire_vals, w->a) ^ 1;
            break;
        }

        write_bit(wire_vals, i, val);
    }

    return voleith_circuit_check_constraints(c, wire_vals);
}

int
voleith_circuit_check_constraints(const voleith_circuit_t *c,
                                  const uint8_t *wire_vals)
{
    for (size_t i = 0; i < c->n_constraints; i++) {
        const constraint_entry_t *con = &c->constraints[i];
        switch (con->kind) {
        case CONSTRAINT_ZERO:
            if (read_bit(wire_vals, con->a) != 0)
                return 0;
            break;
        case CONSTRAINT_EQUAL:
            if (read_bit(wire_vals, con->a) != read_bit(wire_vals, con->b))
                return 0;
            break;
        }
    }
    /*
     * Syndrome: s_j = XOR_k M[j, g_k], global-bit form (clear-domain oracle;
     * the degree-idx_bits prover/verifier accumulators are validated against
     * this).  g_k is reconstructed MSB-first from its index bits; block b_k =
     * g_k / p, local_k = g_k mod p.  A non-identity block b contributes the
     * circulant coefficient m_b[(j - local_k) mod p] to s_j (matching
     * ichor_gf2x_mul in voleith_rs_opener_argus_syndrome); the identity last
     * block contributes [local_k == j].  Mirror of gf8's clear-domain check.
     */
    for (size_t i = 0; i < c->n_syndrome; i++) {
        const voleith_syndrome_entry_bit_t *sy = &c->syndrome[i];
        const wire_id *idx = c->syndrome_bits + sy->idx_off;
        const wire_id *s_wires = c->syndrome_bits + sy->s_off;
        size_t block_bytes = ((size_t)sy->p + 7u) / 8u;
        uint32_t p = sy->p;

        for (uint32_t j = 0; j < p; j++) {
            uint8_t acc = 0;
            for (uint32_t k = 0; k < sy->t; k++) {
                const wire_id *kb = idx + (size_t)k * sy->idx_bits;
                uint32_t g = 0;
                for (uint32_t b = 0; b < sy->idx_bits; b++)
                    g = (g << 1) | (read_bit(wire_vals, kb[b]) & 1u);
                uint32_t blk = g / p;
                uint32_t local = g % p;
                if (blk == sy->n0 - 1u) {
                    acc ^= (uint8_t)(local == j);
                } else {
                    uint32_t a = (j + p - local) % p; /* (j - local) mod p */
                    const uint8_t *mb = sy->M + (size_t)blk * block_bytes;
                    acc ^= (uint8_t)((mb[a >> 3] >> (a & 7u)) & 1u);
                }
            }
            if ((read_bit(wire_vals, s_wires[j]) & 1u) != acc)
                return 0;
        }
    }
    return 1;
}
