/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * circuit.c - Boolean circuit definition, builder, and evaluation
 */

#include "circuit.h"
#include "../core/keccak_wiring.h"
#include "circuit_fail.h"
#include "circuit_highdeg.h"
#include "circuit_public.h"
#include "circuit_syndrome.h"
#include "qs_degree.h"
#include "syndrome_eval.h"
#include "../core/stack_scrub.h"
#include "../core/util.h"
#include <stdlib.h>
#include <string.h>

/* Initial capacity for dynamic arrays */
#define INITIAL_WIRE_CAP 64
#define INITIAL_CONSTRAINT_CAP 16

struct voleith_circuit {
    voleith_wire_entry_t *wires;
    size_t n_wires;
    size_t cap_wires;

    voleith_constraint_entry_t *constraints;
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
    voleith_wire_id *highdeg_wires;
    size_t n_highdeg_wires;
    size_t cap_highdeg_wires;

    /* QC-MDPC syndrome constraint sink (circuit_syndrome.h).  Separate table,
     * like the gf8 stack's, so the degree-2 AND/assert path stays byte-
     * identical; syndrome_bits is the shared bit pool each entry indexes into.
     * Empty unless a designated-opener circuit registers a constraint. */
    voleith_syndrome_entry_bit_t *syndrome;
    size_t n_syndrome;
    size_t cap_syndrome;
    voleith_wire_id *syndrome_bits;
    size_t n_syndrome_bits;
    size_t cap_syndrome_bits;
};

/* ================================================================
 * Helpers
 * ================================================================ */

/* Append a wire entry; returns the new voleith_wire_id or VOLEITH_WIRE_ID_INVALID */
static voleith_wire_id
append_wire(voleith_circuit_t *c, voleith_wire_entry_t entry)
{
    if (c->n_wires == c->cap_wires) {
        size_t new_cap = c->cap_wires * 2;
        voleith_wire_entry_t *p =
            realloc(c->wires, new_cap * sizeof(voleith_wire_entry_t));
        if (!p) {
            c->alloc_ok = 0;
            return VOLEITH_WIRE_ID_INVALID;
        }
        c->wires = p;
        c->cap_wires = new_cap;
    }
    voleith_wire_id id = (voleith_wire_id)c->n_wires;
    c->wires[c->n_wires++] = entry;
    return id;
}

/* Append a constraint; returns 0 on success, -1 on allocation failure */
static int
append_constraint(voleith_circuit_t *c, voleith_constraint_entry_t entry)
{
    if (c->n_constraints == c->cap_constraints) {
        size_t new_cap = c->cap_constraints * 2;
        voleith_constraint_entry_t *p = realloc(
            c->constraints, new_cap * sizeof(voleith_constraint_entry_t));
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

/*
 * Write a bit into a packed byte array.  The evaluator writes witness-derived
 * wire values with this, so the bit is merged in and not branched on.
 */
static inline void
write_bit(uint8_t *arr, size_t idx, uint8_t val)
{
    unsigned int sh = (unsigned int)(idx % 8);

    arr[idx / 8] = (uint8_t)((arr[idx / 8] & ~(1u << sh)) |
                             ((unsigned int)(val & 1u) << sh));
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

    c->wires = calloc(INITIAL_WIRE_CAP, sizeof(voleith_wire_entry_t));
    if (!c->wires) {
        free(c);
        return NULL;
    }
    c->cap_wires = INITIAL_WIRE_CAP;

    c->constraints =
        calloc(INITIAL_CONSTRAINT_CAP, sizeof(voleith_constraint_entry_t));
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

voleith_wire_id
voleith_circuit_add_witness(voleith_circuit_t *c)
{
    voleith_wire_entry_t e = {
        .kind = VOLEITH_WIRE_KIND_WITNESS,
        .a = VOLEITH_WIRE_ID_INVALID,
        .b = VOLEITH_WIRE_ID_INVALID,
        .const_bit = 0,
    };
    voleith_wire_id id = append_wire(c, e);
    if (id != VOLEITH_WIRE_ID_INVALID)
        c->n_witness++;
    return id;
}

voleith_wire_id
voleith_circuit_add_instance(voleith_circuit_t *c)
{
    voleith_wire_entry_t e = {
        .kind = VOLEITH_WIRE_KIND_INSTANCE,
        .a = VOLEITH_WIRE_ID_INVALID,
        .b = VOLEITH_WIRE_ID_INVALID,
        .const_bit = 0,
    };
    voleith_wire_id id = append_wire(c, e);
    if (id != VOLEITH_WIRE_ID_INVALID)
        c->n_instance++;
    return id;
}

voleith_wire_id
voleith_circuit_add_const(voleith_circuit_t *c, uint8_t bit)
{
    voleith_wire_entry_t e = {
        .kind = VOLEITH_WIRE_KIND_CONST,
        .a = VOLEITH_WIRE_ID_INVALID,
        .b = VOLEITH_WIRE_ID_INVALID,
        .const_bit = bit & 1,
    };
    return append_wire(c, e);
}

voleith_wire_id
voleith_circuit_add_xor(voleith_circuit_t *c, voleith_wire_id a,
                        voleith_wire_id b)
{
    voleith_wire_entry_t e = {
        .kind = VOLEITH_WIRE_KIND_XOR,
        .a = a,
        .b = b,
        .const_bit = 0,
    };
    return append_wire(c, e);
}

voleith_wire_id
voleith_circuit_add_and(voleith_circuit_t *c, voleith_wire_id a,
                        voleith_wire_id b)
{
    voleith_wire_entry_t e = {
        .kind = VOLEITH_WIRE_KIND_AND,
        .a = a,
        .b = b,
        .const_bit = 0,
    };
    voleith_wire_id id = append_wire(c, e);
    if (id != VOLEITH_WIRE_ID_INVALID)
        c->n_and++;
    return id;
}

voleith_wire_id
voleith_circuit_add_not(voleith_circuit_t *c, voleith_wire_id a)
{
    voleith_wire_entry_t e = {
        .kind = VOLEITH_WIRE_KIND_NOT,
        .a = a,
        .b = VOLEITH_WIRE_ID_INVALID,
        .const_bit = 0,
    };
    return append_wire(c, e);
}

void
voleith_circuit_assert_zero(voleith_circuit_t *c, voleith_wire_id w)
{
    voleith_constraint_entry_t e = {
        .kind = VOLEITH_CONSTRAINT_ZERO,
        .a = w,
        .b = VOLEITH_WIRE_ID_INVALID,
    };
    append_constraint(c, e);
}

void
voleith_circuit_assert_equal(voleith_circuit_t *c, voleith_wire_id a,
                             voleith_wire_id b)
{
    /* Expand to assert_zero(a XOR b) so the prover/verifier see only
     * VOLEITH_CONSTRAINT_ZERO entries - the QuickSilver layer only handles ZERO. */
    voleith_wire_id xw = voleith_circuit_add_xor(c, a, b);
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

void
voleith_circuit_fail(voleith_circuit_t *c)
{
    if (c)
        c->alloc_ok = 0;
}

/* See circuit_public.h. */
void
voleith_circuit_mark_public(const voleith_circuit_t *c, uint8_t *bits,
                            size_t from, size_t to)
{
    for (size_t i = from; i < to; i++) {
        const voleith_wire_entry_t *w = &c->wires[i];
        unsigned int pub = 0;

        switch (w->kind) {
        case VOLEITH_WIRE_KIND_INSTANCE:
        case VOLEITH_WIRE_KIND_CONST:
            pub = 1;
            break;
        case VOLEITH_WIRE_KIND_XOR:
            if (w->a < i && w->b < i)
                pub = (bits[w->a >> 3] >> (w->a & 7u)) &
                      (bits[w->b >> 3] >> (w->b & 7u)) & 1u;
            break;
        case VOLEITH_WIRE_KIND_NOT:
            if (w->a < i)
                pub = (bits[w->a >> 3] >> (w->a & 7u)) & 1u;
            break;
        default: /* witness, multiplication: committed */
            break;
        }
        bits[i >> 3] =
            (uint8_t)((bits[i >> 3] & ~(1u << (i & 7u))) | (pub << (i & 7u)));
    }
}

/*
 * The s wires of every syndrome entry must be public (circuit_public.h).
 * Runs after the wire table and the syndrome entries have been checked.
 * Returns 0, or -1 for a committed s wire or a failed allocation.
 */
static int
circuit_syndrome_s_public(const voleith_circuit_t *c)
{
    uint8_t *bits = calloc((c->n_wires + 7u) / 8u + 1u, 1);
    int rc = 0;

    if (bits == NULL)
        return -1;
    voleith_circuit_mark_public(c, bits, 0, c->n_wires);
    for (size_t i = 0; i < c->n_syndrome && rc == 0; i++) {
        const voleith_syndrome_entry_bit_t *sy = &c->syndrome[i];

        for (size_t j = 0; j < sy->p; j++) {
            size_t w = c->syndrome_bits[sy->s_off + j];

            if (!((bits[w >> 3] >> (w & 7u)) & 1u)) {
                rc = -1;
                break;
            }
        }
    }
    free(bits);
    return rc;
}

int
voleith_circuit_validate(const voleith_circuit_t *c)
{
    if (!c)
        return -1;
    size_t n = c->n_wires;
    for (size_t i = 0; i < n; i++) {
        const voleith_wire_entry_t *w = &c->wires[i];
        switch (w->kind) {
        case VOLEITH_WIRE_KIND_WITNESS:
        case VOLEITH_WIRE_KIND_INSTANCE:
        case VOLEITH_WIRE_KIND_CONST:
            break;
        case VOLEITH_WIRE_KIND_XOR:
        case VOLEITH_WIRE_KIND_AND:
            if (w->a >= i || w->b >= i)
                return -1;
            break;
        case VOLEITH_WIRE_KIND_NOT:
            if (w->a >= i)
                return -1;
            break;
        }
    }
    for (size_t i = 0; i < c->n_constraints; i++) {
        const voleith_constraint_entry_t *con = &c->constraints[i];
        switch (con->kind) {
        case VOLEITH_CONSTRAINT_ZERO:
            if (con->a >= n)
                return -1;
            break;
        case VOLEITH_CONSTRAINT_EQUAL:
            if (con->a >= n || con->b >= n)
                return -1;
            break;
        }
    }
    /*
     * High-degree entries: the prover and the verifier index their tag and
     * key tables by the pooled wire ids, and take the shape of an entry from
     * its relation.  Every relation has one shape and anything else is
     * refused, an unknown relation included (it must not be read as one of
     * the known ones).
     */
    for (size_t i = 0; i < c->n_highdeg; i++) {
        const voleith_highdeg_entry_t *en = &c->highdeg[i];

        if (en->n_wires == 0u || en->wires_off > c->n_highdeg_wires ||
            en->n_wires > c->n_highdeg_wires - en->wires_off)
            return -1;
        for (uint32_t j = 0; j < en->n_wires; j++)
            if (c->highdeg_wires[en->wires_off + j] >= n)
                return -1;
        switch (en->relation) {
        case VOLEITH_HIGHDEG_LT:
            /* Two operands of n_wires / 2 bits; degree n_wires / 2 + 1. */
            if (en->n_wires % 2u != 0u || en->degree != en->n_wires / 2u + 1u ||
                en->degree > VOLEITH_QS_D_MAX)
                return -1;
            break;
        case VOLEITH_HIGHDEG_KECCAK_ROUNDMATCH:
            /*
             * Two committed states.  The engine reads 1,600 lines of each
             * whatever the entry says, and takes its round constants from
             * rounds aux .. aux + 5, so aux is the first round of one of the
             * four segments of the permutation.
             */
            if (en->n_wires != 2u * VOLEITH_KECCAK_STATE_BITS ||
                en->degree != VOLEITH_KECCAK_D16_DEGREE ||
                en->aux % VOLEITH_KECCAK_D16_SEGMENT != 0u ||
                en->aux / VOLEITH_KECCAK_D16_SEGMENT >= VOLEITH_KECCAK_D16_NSEG)
                return -1;
            break;
        case VOLEITH_HIGHDEG_TEST_MONOMIAL:
            /* The product of n_wires wires has degree n_wires. */
            if (en->degree != en->n_wires || en->degree > VOLEITH_QS_D_MAX)
                return -1;
            break;
        default:
            return -1;
        }
    }
    /*
     * Syndrome entries, as voleith_gf8_circuit_validate checks its own: the
     * prover and the verifier read t * idx_bits index wires and p syndrome
     * wires from the pool at the entry's offsets and index their tables by
     * those ids; they read (n0 - 1) * ceil(p / 8) bytes of M; they compute
     * the column count n0 * p in 32 bits and size a per-column table by it;
     * and the relation has degree idx_bits, which they refuse above
     * VOLEITH_QS_D_MAX - 1.
     */
    for (size_t i = 0; i < c->n_syndrome; i++) {
        const voleith_syndrome_entry_bit_t *sy = &c->syndrome[i];
        size_t block_bytes = ((size_t)sy->p + 7u) / 8u;
        uint64_t n_idx = (uint64_t)sy->t * sy->idx_bits;
        uint64_t cnt = n_idx + sy->p;

        if (sy->t == 0u || sy->idx_bits == 0u || sy->p == 0u || sy->n0 == 0u)
            return -1;
        if (sy->idx_bits > VOLEITH_QS_D_MAX - 1u)
            return -1;
        if ((uint64_t)sy->n0 * sy->p > UINT32_MAX)
            return -1;
        if (sy->m_bytes != (size_t)(sy->n0 - 1u) * block_bytes ||
            (sy->m_bytes != 0u && sy->M == NULL))
            return -1;
        if (sy->idx_off > c->n_syndrome_bits ||
            cnt > c->n_syndrome_bits - sy->idx_off ||
            sy->s_off != sy->idx_off + n_idx)
            return -1;
        for (size_t j = 0; j < (size_t)cnt; j++)
            if (c->syndrome_bits[sy->idx_off + j] >= n)
                return -1;
    }
    if (c->n_syndrome > 0 && circuit_syndrome_s_public(c) != 0)
        return -1;
    return 0;
}

const voleith_wire_entry_t *
voleith_circuit_wires(const voleith_circuit_t *c)
{
    return c->wires;
}

const voleith_constraint_entry_t *
voleith_circuit_constraints(const voleith_circuit_t *c)
{
    return c->constraints;
}

/* ================================================================
 * High-degree constraint sink (circuit_highdeg.h)
 * ================================================================ */

void
voleith_circuit_add_highdeg(voleith_circuit_t *c, uint32_t relation,
                            const voleith_wire_id *wires, uint32_t n_wires,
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
        voleith_wire_id *p =
            realloc(c->highdeg_wires, new_cap * sizeof(voleith_wire_id));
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

void
voleith_assert_lt_highdeg_bit(voleith_circuit_t *c,
                              const voleith_wire_id *a_bits,
                              const voleith_wire_id *b_bits, uint32_t width)
{
    voleith_wire_id ws[2u * VOLEITH_QS_D_MAX];

    if (!c)
        return;
    if (!a_bits || !b_bits || width == 0u || width + 1u > VOLEITH_QS_D_MAX) {
        c->alloc_ok = 0;
        return;
    }
    for (uint32_t i = 0; i < width; i++) {
        ws[i] = a_bits[i];
        ws[width + i] = b_bits[i];
    }
    voleith_circuit_add_highdeg(c, VOLEITH_HIGHDEG_LT, ws, 2u * width,
                                width + 1u, 0u);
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

const voleith_wire_id *
voleith_circuit_highdeg_wires(const voleith_circuit_t *c)
{
    return c->highdeg_wires;
}

/* ================================================================
 * QC-MDPC syndrome constraint sink (circuit_syndrome.h)
 * ================================================================ */

void
voleith_assert_syndrome_bit(voleith_circuit_t *c,
                            const voleith_wire_id *idx_bit_wires,
                            const voleith_wire_id *s_bit_wires, uint32_t t,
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
        voleith_wire_id *np =
            realloc(c->syndrome_bits, new_cap * sizeof(voleith_wire_id));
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

    /* Own a copy of the public matrix (the circuit fingerprint absorbs it). */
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

const voleith_wire_id *
voleith_circuit_syndrome_bit_wires(const voleith_circuit_t *c)
{
    return c->syndrome_bits;
}

/* ================================================================
 * Evaluation
 * ================================================================ */

VOLEITH_SECRET_BODY static int
voleith_circuit_eval_body(const voleith_circuit_t *c, const uint8_t *witness,
                          const uint8_t *instance, uint8_t *wire_vals)
{
    voleith_builder_enter();
    if (!c || !wire_vals)
        return -1;

    /* Track per-kind bit indices for primary inputs */
    size_t witness_idx = 0;
    size_t instance_idx = 0;

    /* Zero output buffer */
    size_t val_bytes = (c->n_wires + 7) / 8;
    memset(wire_vals, 0, val_bytes);

    for (size_t i = 0; i < c->n_wires; i++) {
        const voleith_wire_entry_t *w = &c->wires[i];
        uint8_t val = 0;

        switch (w->kind) {
        case VOLEITH_WIRE_KIND_WITNESS:
            val = witness ? read_bit(witness, witness_idx++) : 0;
            break;
        case VOLEITH_WIRE_KIND_INSTANCE:
            val = instance ? read_bit(instance, instance_idx++) : 0;
            break;
        case VOLEITH_WIRE_KIND_CONST:
            val = w->const_bit & 1;
            break;
        case VOLEITH_WIRE_KIND_XOR:
            val = read_bit(wire_vals, w->a) ^ read_bit(wire_vals, w->b);
            break;
        case VOLEITH_WIRE_KIND_AND:
            val = read_bit(wire_vals, w->a) & read_bit(wire_vals, w->b);
            break;
        case VOLEITH_WIRE_KIND_NOT:
            val = read_bit(wire_vals, w->a) ^ 1;
            break;
        }

        write_bit(wire_vals, i, val);
    }

    return voleith_circuit_check_constraints(c, wire_vals);
}

/* Public entry of the body above; the stack it used is wiped on the way
 * out (core/stack_scrub.h). */
int
voleith_circuit_eval(const voleith_circuit_t *c, const uint8_t *witness,
                     const uint8_t *instance, uint8_t *wire_vals)
{
    int rc;

    rc = voleith_circuit_eval_body(c, witness, instance, wire_vals);
    voleith_builder_leave();
    return rc;
}

/*
 * One syndrome entry on the wire values: decode the t indexes (most
 * significant bit first) and the p syndrome bits, then check s = M * e^T
 * (syndrome_eval.h).  The indexes are the secret error positions; the
 * decoding reads wires in a public order and the check does not branch on
 * them.  Returns 1 if the entry holds, 0 if it does not, -1 if an allocation
 * failed.
 */
static int
bit_syndrome_entry_eval(const voleith_syndrome_entry_bit_t *sy,
                        const voleith_wire_id *idx,
                        const voleith_wire_id *s_wires,
                        const uint8_t *wire_vals)
{
    size_t block_bytes = ((size_t)sy->p + 7u) / 8u;
    uint32_t *g = calloc(sy->t, sizeof(uint32_t));
    uint8_t *s = calloc(block_bytes, 1);
    int rc = -1;

    if (g == NULL || s == NULL)
        goto out;
    for (uint32_t k = 0; k < sy->t; k++) {
        const voleith_wire_id *kb = idx + (size_t)k * sy->idx_bits;
        uint32_t v = 0;

        for (uint32_t b = 0; b < sy->idx_bits; b++)
            v = (v << 1) | (read_bit(wire_vals, kb[b]) & 1u);
        g[k] = v;
    }
    for (uint32_t j = 0; j < sy->p; j++)
        s[j >> 3] |=
            (uint8_t)((read_bit(wire_vals, s_wires[j]) & 1u) << (j & 7u));
    rc = voleith_syndrome_eval(g, sy->t, sy->idx_bits, sy->p, sy->n0, sy->M, s);

out:
    if (g != NULL)
        voleith_secure_zero(g, (size_t)sy->t * sizeof(uint32_t));
    free(g);
    free(s);
    return rc;
}

/*
 * One Keccak-f[1600] round on a state in the clear (FIPS 202, Algorithms 1
 * to 6), with the wiring of core/keccak_wiring.h: the same round the
 * round-match engine evaluates on polynomials.  No branch and no table
 * index depends on the state.
 */
static void
highdeg_keccak_round(uint64_t a[25], unsigned int round)
{
    uint64_t col[5], b[25];

    for (unsigned int x = 0; x < 5; x++)
        col[x] = a[x] ^ a[x + 5u] ^ a[x + 10u] ^ a[x + 15u] ^ a[x + 20u];
    for (unsigned int x = 0; x < 5; x++) {
        uint64_t r = col[(x + 1u) % 5u];
        uint64_t d = col[(x + 4u) % 5u] ^ ((r << 1) | (r >> 63));

        for (unsigned int y = 0; y < 5; y++)
            a[x + 5u * y] ^= d;
    }
    for (unsigned int x = 0; x < 5; x++) {
        for (unsigned int y = 0; y < 5; y++) {
            unsigned int s = voleith_keccak_rho[x + 5u * y] % 64u;
            uint64_t v = a[x + 5u * y];

            /* s is a public offset; a shift by 64 is not defined. */
            b[y + 5u * ((2u * x + 3u * y) % 5u)] =
                s == 0u ? v : (v << s) | (v >> (64u - s));
        }
    }
    for (unsigned int y = 0; y < 5; y++)
        for (unsigned int x = 0; x < 5; x++)
            a[x + 5u * y] = b[x + 5u * y] ^ (~b[(x + 1u) % 5u + 5u * y] &
                                             b[(x + 2u) % 5u + 5u * y]);
    a[0] ^= voleith_keccak_rc[round];
    voleith_secure_zero(col, sizeof(col));
    voleith_secure_zero(b, sizeof(b));
}

/*
 * A round-match entry on the wire values: the second committed state must
 * be the first after the six rounds aux .. aux + 5 (the relation the prover
 * and the verifier check as Round^4 of the first against Round^-2 of the
 * second).  Wire p of each state is state bit p, lane p / 64, bit p mod 64.
 * Returns 1 when the entry does not hold, 0 when it does.
 */
static unsigned int
highdeg_keccak_roundmatch_bad(const voleith_highdeg_entry_t *en,
                              const voleith_wire_id *ws,
                              const uint8_t *wire_vals)
{
    uint64_t st[25] = {0}, want[25] = {0}, diff = 0;

    for (unsigned int p = 0; p < VOLEITH_KECCAK_STATE_BITS; p++) {
        st[p / 64u] |= (uint64_t)(read_bit(wire_vals, ws[p]) & 1u) << (p % 64u);
        want[p / 64u] |=
            (uint64_t)(read_bit(wire_vals, ws[VOLEITH_KECCAK_STATE_BITS + p]) &
                       1u)
            << (p % 64u);
    }
    for (unsigned int r = 0; r < VOLEITH_KECCAK_D16_SEGMENT; r++)
        highdeg_keccak_round(st, en->aux + r);
    for (unsigned int l = 0; l < 25; l++)
        diff |= st[l] ^ want[l];
    voleith_secure_zero(st, sizeof(st));
    voleith_secure_zero(want, sizeof(want));
    /* The top bit of diff | -diff is set exactly when diff is not zero. */
    return (unsigned int)((diff | ((uint64_t)0 - diff)) >> 63);
}

VOLEITH_SECRET_BODY static int
voleith_circuit_check_constraints_body(const voleith_circuit_t *c,
                                       const uint8_t *wire_vals)
{
    voleith_builder_enter();
    /*
     * Every constraint is checked and the failures are ORed into `bad`: the
     * place of the first constraint a witness violates is a property of the
     * witness, so the function does not return there.
     */
    unsigned int bad = 0;

    for (size_t i = 0; i < c->n_constraints; i++) {
        const voleith_constraint_entry_t *con = &c->constraints[i];
        switch (con->kind) {
        case VOLEITH_CONSTRAINT_ZERO:
            bad |= read_bit(wire_vals, con->a) & 1u;
            break;
        case VOLEITH_CONSTRAINT_EQUAL:
            bad |= (read_bit(wire_vals, con->a) ^ read_bit(wire_vals, con->b)) &
                   1u;
            break;
        }
    }
    /*
     * High-degree entries.
     *
     * Less-than (VOLEITH_HIGHDEG_LT): a < b on the wire values, most
     * significant bit first.  Every bit pair is read: the position of the
     * first difference is a property of the witness, so the loop does not
     * stop there.
     *
     * Round match (VOLEITH_HIGHDEG_KECCAK_ROUNDMATCH): the second state is
     * the first after six Keccak rounds.
     *
     * Monomial (VOLEITH_HIGHDEG_TEST_MONOMIAL): the product of the wires is
     * zero.
     *
     * The validator admits no other relation; the prover and the verifier
     * check all three, so a witness that violates one must not evaluate to
     * 1 here.
     */
    for (size_t i = 0; i < c->n_highdeg; i++) {
        const voleith_highdeg_entry_t *en = &c->highdeg[i];
        const voleith_wire_id *ws = c->highdeg_wires + en->wires_off;

        /* Each relation is evaluated for the shape the validator takes
         * and no other: the tests below are the validator's, on the circuit
         * alone. */
        if (en->relation == VOLEITH_HIGHDEG_LT) {
            uint32_t w = en->n_wires / 2u;
            unsigned int lt = 0, seen = 0;

            if (en->n_wires % 2u != 0u || en->degree != w + 1u ||
                en->degree > VOLEITH_QS_D_MAX)
                return 0;
            for (uint32_t j = 0; j < w; j++) {
                unsigned int ab = read_bit(wire_vals, ws[j]);
                unsigned int bb = read_bit(wire_vals, ws[w + j]);
                unsigned int diff = ab ^ bb;

                /* a < b iff b holds the 1 at the first difference. */
                lt |= (seen ^ 1u) & diff & bb;
                seen |= diff;
            }
            bad |= lt ^ 1u;
        } else if (en->relation == VOLEITH_HIGHDEG_KECCAK_ROUNDMATCH) {
            /* Two states and a segment's first round. */
            if (en->n_wires != 2u * VOLEITH_KECCAK_STATE_BITS ||
                en->degree != VOLEITH_KECCAK_D16_DEGREE ||
                en->aux % VOLEITH_KECCAK_D16_SEGMENT != 0u ||
                en->aux / VOLEITH_KECCAK_D16_SEGMENT >= VOLEITH_KECCAK_D16_NSEG)
                return 0;
            bad |= highdeg_keccak_roundmatch_bad(en, ws, wire_vals);
        } else if (en->relation == VOLEITH_HIGHDEG_TEST_MONOMIAL) {
            unsigned int prod = 1;

            if (en->degree != en->n_wires || en->degree > VOLEITH_QS_D_MAX)
                return 0;
            for (uint32_t j = 0; j < en->n_wires; j++)
                prod &= read_bit(wire_vals, ws[j]);
            bad |= prod & 1u;
        } else {
            return 0; /* a relation the prover and the verifier refuse */
        }
    }
    /*
     * Syndrome: s = M * e^T on the wire values (clear-domain oracle; the
     * degree-idx_bits prover/verifier accumulators are validated against
     * this).  Column g is block g / p, position g mod p; a block b below the
     * last contributes the circulant product with the row m_b (matching
     * ichor_gf2x_mul in voleith_rs_opener_argus_syndrome), the identity last
     * block contributes the bit itself, and an index at or above n0 * p
     * selects no column, as in the prover and the verifier.
     */
    for (size_t i = 0; i < c->n_syndrome; i++) {
        const voleith_syndrome_entry_bit_t *sy = &c->syndrome[i];
        int r =
            bit_syndrome_entry_eval(sy, c->syndrome_bits + sy->idx_off,
                                    c->syndrome_bits + sy->s_off, wire_vals);

        /* An allocation failure is no property of the witness. */
        if (r < 0)
            return -1;
        bad |= (unsigned int)r ^ 1u;
    }
    return bad == 0u;
}

/* Public entry of the body above; the stack it used is wiped on the way
 * out (core/stack_scrub.h). */
int
voleith_circuit_check_constraints(const voleith_circuit_t *c,
                                  const uint8_t *wire_vals)
{
    int rc;

    rc = voleith_circuit_check_constraints_body(c, wire_vals);
    voleith_builder_leave();
    return rc;
}
