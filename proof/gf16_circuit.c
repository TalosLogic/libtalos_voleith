/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * gf16_circuit.c - GF(2^16) element-level circuit definition, builder, and
 * evaluation.  The GF(2^16) counterpart to gf8_circuit.c.
 */

#include "gf16_circuit.h"
#include "circuit_fail.h"
#include "circuit_public.h"
#include "qs_degree.h"
#include "syndrome_eval.h"
#include "../core/field16.h"
#include "../core/stack_scrub.h"
#include "../core/util.h"

#include <stdlib.h>
#include <string.h>

#define INITIAL_WIRE_CAP 64
#define INITIAL_CONSTRAINT_CAP 16

struct voleith_gf16_circuit {
    voleith_gf16_wire_entry_t *wires;
    size_t n_wires;
    size_t cap_wires;

    voleith_gf16_constraint_entry_t *constraints;
    size_t n_constraints;
    size_t cap_constraints;

    /* Less-than constraints (Option 3: separate table). lt_bits is the shared
     * pool of bit-wire ids each entry indexes (2*width ids per entry). */
    voleith_gf16_lt_entry_t *lt_constraints;
    size_t n_lt;
    size_t cap_lt;
    voleith_gf16_wire_id *lt_bits;
    size_t n_lt_bits;
    size_t cap_lt_bits;

    /* Syndrome constraints (Option 3: separate table).  syndrome_bits is the
     * shared pool (t*idx_bits index bits then p s bits per entry). */
    voleith_gf16_syndrome_entry_t *syndrome_constraints;
    size_t n_syndrome;
    size_t cap_syndrome;
    voleith_gf16_wire_id *syndrome_bits;
    size_t n_syndrome_bits;
    size_t cap_syndrome_bits;

    /* Tracked maximum QuickSilver opening degree over all constraint families
     * (LT width+1, syndrome idx_bits, and any high-degree assert registered via
     * voleith_gf16_circuit_set_max_qs_degree).  0 if none; qs_degree floors at 2,
     * so degree-2-only circuits stay byte-identical.  Fixed-width per the stdint
     * preference; bounded by VOLEITH_QS_D_MAX. */
    uint32_t max_qs_degree;

    size_t n_witness;
    size_t n_instance;
    size_t n_const;
    size_t n_mul;
    size_t n_assert_product;
    int alloc_ok;

    size_t wire_cap;
    size_t gate_cap;
};

/* ================================================================
 * Helpers
 * ================================================================ */

static voleith_gf16_wire_id
append_wire(voleith_gf16_circuit_t *c, voleith_gf16_wire_entry_t entry)
{
    if (c->wire_cap != 0 && c->n_wires >= c->wire_cap) {
        c->alloc_ok = 0;
        return VOLEITH_GF16_WIRE_ID_INVALID;
    }
    if (c->gate_cap != 0 && entry.kind != VOLEITH_GF16_WIRE_WITNESS &&
        entry.kind != VOLEITH_GF16_WIRE_INSTANCE &&
        entry.kind != VOLEITH_GF16_WIRE_CONST &&
        c->n_wires - c->n_witness - c->n_instance - c->n_const >= c->gate_cap) {
        c->alloc_ok = 0;
        return VOLEITH_GF16_WIRE_ID_INVALID;
    }

    if (c->n_wires == c->cap_wires) {
        size_t new_cap = c->cap_wires * 2;
        voleith_gf16_wire_entry_t *p =
            realloc(c->wires, new_cap * sizeof(voleith_gf16_wire_entry_t));
        if (!p) {
            c->alloc_ok = 0;
            return VOLEITH_GF16_WIRE_ID_INVALID;
        }
        c->wires = p;
        c->cap_wires = new_cap;
    }
    voleith_gf16_wire_id id = (voleith_gf16_wire_id)c->n_wires;
    c->wires[c->n_wires++] = entry;
    return id;
}

static void
append_constraint(voleith_gf16_circuit_t *c,
                  voleith_gf16_constraint_entry_t entry)
{
    if (c->n_constraints == c->cap_constraints) {
        size_t new_cap = c->cap_constraints * 2;
        voleith_gf16_constraint_entry_t *p = realloc(
            c->constraints, new_cap * sizeof(voleith_gf16_constraint_entry_t));
        if (!p) {
            c->alloc_ok = 0;
            return;
        }
        c->constraints = p;
        c->cap_constraints = new_cap;
    }
    c->constraints[c->n_constraints++] = entry;
}

/*
 * Apply a 16x16 GF(2) matrix to a GF(2^16) element.
 * M[i] is row i; output bit i = parity(M[i] & a).
 */
static uint16_t
apply_linear_map(const uint16_t M[16], uint16_t a)
{
    uint16_t result = 0;
    for (int i = 0; i < 16; i++) {
        uint16_t masked = M[i] & a;
        masked ^= masked >> 8;
        masked ^= masked >> 4;
        masked ^= masked >> 2;
        masked ^= masked >> 1;
        result |= (uint16_t)((masked & 1u) << i);
    }
    return result;
}

void
voleith_gf16_square_matrix(uint16_t M[16])
{
    /*
     * Column j of the squaring map is (x^j)^2 = square(1<<j) reduced mod
     * m16; row i collects, for each j, bit i of that column.  square is a
     * GF(2)-linear map, so this reconstructs a^2 = M . a_bits.
     */
    memset(M, 0, 16 * sizeof(uint16_t));
    for (int j = 0; j < 16; j++) {
        uint16_t ej = (uint16_t)(1u << j);
        uint16_t sq = voleith_gf16_mul(ej, ej);
        for (int i = 0; i < 16; i++)
            if ((sq >> i) & 1u)
                M[i] |= (uint16_t)(1u << j);
    }
}

/* ================================================================
 * Lifecycle
 * ================================================================ */

voleith_gf16_circuit_t *
voleith_gf16_circuit_new(void)
{
    voleith_gf16_circuit_t *c = calloc(1, sizeof(voleith_gf16_circuit_t));
    if (!c)
        return NULL;

    c->wires = calloc(INITIAL_WIRE_CAP, sizeof(voleith_gf16_wire_entry_t));
    if (!c->wires) {
        free(c);
        return NULL;
    }
    c->cap_wires = INITIAL_WIRE_CAP;

    c->constraints =
        calloc(INITIAL_CONSTRAINT_CAP, sizeof(voleith_gf16_constraint_entry_t));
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
voleith_gf16_circuit_free(voleith_gf16_circuit_t *c)
{
    if (!c)
        return;
    free(c->wires);
    free(c->constraints);
    free(c->lt_constraints);
    free(c->lt_bits);
    for (size_t i = 0; i < c->n_syndrome; i++)
        free((void *)c->syndrome_constraints[i].M);
    free(c->syndrome_constraints);
    free(c->syndrome_bits);
    free(c);
}

void
voleith_gf16_circuit_set_limits(voleith_gf16_circuit_t *c, size_t max_wires,
                                size_t max_gates)
{
    if (!c)
        return;
    c->wire_cap = max_wires;
    c->gate_cap = max_gates;
}

/* ================================================================
 * Builder API
 * ================================================================ */

voleith_gf16_wire_id
voleith_gf16_add_witness(voleith_gf16_circuit_t *c)
{
    voleith_gf16_wire_entry_t e = {
        .kind = VOLEITH_GF16_WIRE_WITNESS,
        .a = VOLEITH_GF16_WIRE_ID_INVALID,
        .b = VOLEITH_GF16_WIRE_ID_INVALID,
        .const_val = 0,
        .matrix = {0},
    };
    voleith_gf16_wire_id id = append_wire(c, e);
    if (id != VOLEITH_GF16_WIRE_ID_INVALID)
        c->n_witness++;
    return id;
}

voleith_gf16_wire_id
voleith_gf16_add_instance(voleith_gf16_circuit_t *c)
{
    voleith_gf16_wire_entry_t e = {
        .kind = VOLEITH_GF16_WIRE_INSTANCE,
        .a = VOLEITH_GF16_WIRE_ID_INVALID,
        .b = VOLEITH_GF16_WIRE_ID_INVALID,
        .const_val = 0,
        .matrix = {0},
    };
    voleith_gf16_wire_id id = append_wire(c, e);
    if (id != VOLEITH_GF16_WIRE_ID_INVALID)
        c->n_instance++;
    return id;
}

voleith_gf16_wire_id
voleith_gf16_add_const(voleith_gf16_circuit_t *c, uint16_t val)
{
    voleith_gf16_wire_entry_t e = {
        .kind = VOLEITH_GF16_WIRE_CONST,
        .a = VOLEITH_GF16_WIRE_ID_INVALID,
        .b = VOLEITH_GF16_WIRE_ID_INVALID,
        .const_val = val,
        .matrix = {0},
    };
    voleith_gf16_wire_id id = append_wire(c, e);
    if (id != VOLEITH_GF16_WIRE_ID_INVALID)
        c->n_const++;
    return id;
}

voleith_gf16_wire_id
voleith_gf16_add_xor(voleith_gf16_circuit_t *c, voleith_gf16_wire_id a,
                     voleith_gf16_wire_id b)
{
    voleith_gf16_wire_entry_t e = {
        .kind = VOLEITH_GF16_WIRE_XOR,
        .a = a,
        .b = b,
        .const_val = 0,
        .matrix = {0},
    };
    return append_wire(c, e);
}

voleith_gf16_wire_id
voleith_gf16_add_xor_const(voleith_gf16_circuit_t *c, voleith_gf16_wire_id a,
                           uint16_t k)
{
    voleith_gf16_wire_entry_t e = {
        .kind = VOLEITH_GF16_WIRE_XOR_CONST,
        .a = a,
        .b = VOLEITH_GF16_WIRE_ID_INVALID,
        .const_val = k,
        .matrix = {0},
    };
    return append_wire(c, e);
}

voleith_gf16_wire_id
voleith_gf16_add_linear_map(voleith_gf16_circuit_t *c, voleith_gf16_wire_id a,
                            const uint16_t M[16])
{
    voleith_gf16_wire_entry_t e = {
        .kind = VOLEITH_GF16_WIRE_LINEAR_MAP,
        .a = a,
        .b = VOLEITH_GF16_WIRE_ID_INVALID,
        .const_val = 0,
    };
    memcpy(e.matrix, M, 16 * sizeof(uint16_t));
    return append_wire(c, e);
}

voleith_gf16_wire_id
voleith_gf16_add_square(voleith_gf16_circuit_t *c, voleith_gf16_wire_id a)
{
    voleith_gf16_wire_entry_t e = {
        .kind = VOLEITH_GF16_WIRE_SQUARE,
        .a = a,
        .b = VOLEITH_GF16_WIRE_ID_INVALID,
        .const_val = 0,
        .matrix = {0},
    };
    return append_wire(c, e);
}

voleith_gf16_wire_id
voleith_gf16_add_mul(voleith_gf16_circuit_t *c, voleith_gf16_wire_id a,
                     voleith_gf16_wire_id b)
{
    voleith_gf16_wire_entry_t e = {
        .kind = VOLEITH_GF16_WIRE_MUL,
        .a = a,
        .b = b,
        .const_val = 0,
        .matrix = {0},
    };
    voleith_gf16_wire_id id = append_wire(c, e);
    if (id != VOLEITH_GF16_WIRE_ID_INVALID)
        c->n_mul++;
    return id;
}

voleith_gf16_wire_id
voleith_gf16_add_mux(voleith_gf16_circuit_t *c, voleith_gf16_wire_id a,
                     voleith_gf16_wire_id b, voleith_gf16_wire_id sel)
{
    voleith_gf16_wire_id diff = voleith_gf16_add_xor(c, b, a);
    if (diff == VOLEITH_GF16_WIRE_ID_INVALID)
        return VOLEITH_GF16_WIRE_ID_INVALID;

    voleith_gf16_wire_id prod = voleith_gf16_add_mul(c, sel, diff);
    if (prod == VOLEITH_GF16_WIRE_ID_INVALID)
        return VOLEITH_GF16_WIRE_ID_INVALID;

    return voleith_gf16_add_xor(c, a, prod);
}

void
voleith_gf16_assert_zero(voleith_gf16_circuit_t *c, voleith_gf16_wire_id w)
{
    voleith_gf16_constraint_entry_t e = {
        .kind = VOLEITH_GF16_CONSTRAINT_ZERO,
        .a = w,
        .b = VOLEITH_GF16_WIRE_ID_INVALID,
        .c = VOLEITH_GF16_WIRE_ID_INVALID,
    };
    append_constraint(c, e);
}

void
voleith_gf16_assert_equal(voleith_gf16_circuit_t *c, voleith_gf16_wire_id a,
                          voleith_gf16_wire_id b)
{
    voleith_gf16_constraint_entry_t e = {
        .kind = VOLEITH_GF16_CONSTRAINT_EQUAL,
        .a = a,
        .b = b,
        .c = VOLEITH_GF16_WIRE_ID_INVALID,
    };
    append_constraint(c, e);
}

void
voleith_gf16_assert_product(voleith_gf16_circuit_t *c, voleith_gf16_wire_id a,
                            voleith_gf16_wire_id b,
                            voleith_gf16_wire_id c_expected)
{
    voleith_gf16_constraint_entry_t e = {
        .kind = VOLEITH_GF16_CONSTRAINT_PRODUCT,
        .a = a,
        .b = b,
        .c = c_expected,
    };
    append_constraint(c, e);
    if (c->alloc_ok)
        c->n_assert_product++;
}

void
voleith_gf16_assert_lt(voleith_gf16_circuit_t *c,
                       const voleith_gf16_wire_id *a_bits,
                       const voleith_gf16_wire_id *b_bits, unsigned int width)
{
    if (!c || !a_bits || !b_bits || width == 0) {
        if (c)
            c->alloc_ok = 0;
        return;
    }

    size_t need = c->n_lt_bits + (size_t)2 * width;
    if (need > c->cap_lt_bits) {
        size_t new_cap = c->cap_lt_bits ? c->cap_lt_bits : 32;
        while (new_cap < need)
            new_cap *= 2;
        voleith_gf16_wire_id *p =
            realloc(c->lt_bits, new_cap * sizeof(voleith_gf16_wire_id));
        if (!p) {
            c->alloc_ok = 0;
            return;
        }
        c->lt_bits = p;
        c->cap_lt_bits = new_cap;
    }

    if (c->n_lt == c->cap_lt) {
        size_t new_cap = c->cap_lt ? c->cap_lt * 2 : 8;
        voleith_gf16_lt_entry_t *p = realloc(
            c->lt_constraints, new_cap * sizeof(voleith_gf16_lt_entry_t));
        if (!p) {
            c->alloc_ok = 0;
            return;
        }
        c->lt_constraints = p;
        c->cap_lt = new_cap;
    }

    size_t off = c->n_lt_bits;
    for (unsigned int i = 0; i < width; i++)
        c->lt_bits[off + i] = a_bits[i];
    for (unsigned int i = 0; i < width; i++)
        c->lt_bits[off + width + i] = b_bits[i];
    c->n_lt_bits += (size_t)2 * width;

    c->lt_constraints[c->n_lt].bits_off = off;
    c->lt_constraints[c->n_lt].width = width;
    c->n_lt++;

    if (width + 1u > c->max_qs_degree)
        c->max_qs_degree = width + 1u;
}

size_t
voleith_gf16_circuit_lt_count(const voleith_gf16_circuit_t *c)
{
    return c->n_lt;
}

const voleith_gf16_lt_entry_t *
voleith_gf16_circuit_lt_constraints(const voleith_gf16_circuit_t *c)
{
    return c->lt_constraints;
}

const voleith_gf16_wire_id *
voleith_gf16_circuit_lt_bits(const voleith_gf16_circuit_t *c)
{
    return c->lt_bits;
}

void
voleith_gf16_assert_syndrome(voleith_gf16_circuit_t *c,
                             const voleith_gf16_wire_id *idx_bit_wires,
                             const voleith_gf16_wire_id *s_bit_wires,
                             uint32_t t, uint32_t idx_bits, uint32_t p,
                             uint32_t n0, const uint8_t *M)
{
    if (!c || !idx_bit_wires || !s_bit_wires || t == 0 || idx_bits == 0 ||
        p == 0 || n0 == 0 || (n0 > 1u && !M)) {
        if (c)
            c->alloc_ok = 0;
        return;
    }

    size_t block_bytes = ((size_t)p + 7u) / 8u;
    size_t m_bytes = (size_t)(n0 - 1u) * block_bytes;
    size_t n_index_bits = (size_t)t * idx_bits;
    size_t need = c->n_syndrome_bits + n_index_bits + (size_t)p;

    if (need > c->cap_syndrome_bits) {
        size_t new_cap = c->cap_syndrome_bits ? c->cap_syndrome_bits : 64;
        while (new_cap < need)
            new_cap *= 2;
        voleith_gf16_wire_id *np =
            realloc(c->syndrome_bits, new_cap * sizeof(voleith_gf16_wire_id));
        if (!np) {
            c->alloc_ok = 0;
            return;
        }
        c->syndrome_bits = np;
        c->cap_syndrome_bits = new_cap;
    }

    if (c->n_syndrome == c->cap_syndrome) {
        size_t new_cap = c->cap_syndrome ? c->cap_syndrome * 2 : 4;
        voleith_gf16_syndrome_entry_t *np =
            realloc(c->syndrome_constraints,
                    new_cap * sizeof(voleith_gf16_syndrome_entry_t));
        if (!np) {
            c->alloc_ok = 0;
            return;
        }
        c->syndrome_constraints = np;
        c->cap_syndrome = new_cap;
    }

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

    voleith_gf16_syndrome_entry_t *e = &c->syndrome_constraints[c->n_syndrome];
    e->idx_off = idx_off;
    e->s_off = s_off;
    e->t = t;
    e->idx_bits = idx_bits;
    e->p = p;
    e->n0 = n0;
    e->M = m_copy;
    e->m_bytes = m_bytes;
    c->n_syndrome++;

    if (idx_bits > c->max_qs_degree)
        c->max_qs_degree = idx_bits;
}

size_t
voleith_gf16_circuit_syndrome_count(const voleith_gf16_circuit_t *c)
{
    return c->n_syndrome;
}

const voleith_gf16_syndrome_entry_t *
voleith_gf16_circuit_syndrome_constraints(const voleith_gf16_circuit_t *c)
{
    return c->syndrome_constraints;
}

const voleith_gf16_wire_id *
voleith_gf16_circuit_syndrome_bits(const voleith_gf16_circuit_t *c)
{
    return c->syndrome_bits;
}

/* ================================================================
 * Introspection
 * ================================================================ */

size_t
voleith_gf16_circuit_wire_count(const voleith_gf16_circuit_t *c)
{
    return c->n_wires;
}

size_t
voleith_gf16_circuit_witness_count(const voleith_gf16_circuit_t *c)
{
    return c->n_witness;
}

size_t
voleith_gf16_circuit_instance_count(const voleith_gf16_circuit_t *c)
{
    return c->n_instance;
}

size_t
voleith_gf16_circuit_gate_count(const voleith_gf16_circuit_t *c)
{
    return c->n_wires - c->n_witness - c->n_instance - c->n_const;
}

size_t
voleith_gf16_circuit_mul_count(const voleith_gf16_circuit_t *c)
{
    return c->n_mul;
}

void
voleith_gf16_circuit_set_max_qs_degree(voleith_gf16_circuit_t *c, uint32_t d)
{
    /* Register a high-degree assert's QuickSilver opening degree (e.g. the
     * degree-7 S-box relation or a degree-16 Keccak round-match).  Monotonic
     * max: only ever raises the tracked maximum, never lowers it.  No cap below
     * VOLEITH_QS_D_MAX; the prover and verifier reject d > VOLEITH_QS_D_MAX. */
    if (!c)
        return;
    if (d > c->max_qs_degree)
        c->max_qs_degree = d;
}

unsigned int
voleith_gf16_circuit_qs_degree(const voleith_gf16_circuit_t *c)
{
    /* Baseline degree-2 (MUL gate / assert_product).  Every elevated-degree
     * constraint family folds its degree into the single tracked maximum
     * c->max_qs_degree at registration: an LT constraint of width w contributes
     * w+1, a syndrome constraint contributes idx_bits, and a high-degree assert
     * contributes its declared degree via voleith_gf16_circuit_set_max_qs_degree.
     * d is derived, not transmitted; degree-2-only circuits stay at 2
     * (byte-identical). */
    unsigned int d = 2u;
    if (c->max_qs_degree > d)
        d = c->max_qs_degree;
    return d;
}

size_t
voleith_gf16_circuit_assert_product_count(const voleith_gf16_circuit_t *c)
{
    return c->n_assert_product;
}

size_t
voleith_gf16_circuit_constraint_count(const voleith_gf16_circuit_t *c)
{
    return c->n_constraints;
}

size_t
voleith_gf16_qs_ell(const voleith_gf16_circuit_t *c)
{
    return c->n_witness + c->n_mul;
}

int
voleith_gf16_circuit_ok(const voleith_gf16_circuit_t *c)
{
    return c->alloc_ok;
}

void
voleith_gf16_circuit_fail(voleith_gf16_circuit_t *c)
{
    if (c)
        c->alloc_ok = 0;
}

/* See circuit_public.h. */
void
voleith_gf16_circuit_mark_public(const voleith_gf16_circuit_t *c, uint8_t *bits,
                                 size_t from, size_t to)
{
    for (size_t i = from; i < to; i++) {
        const voleith_gf16_wire_entry_t *w = &c->wires[i];
        unsigned int pub = 0;

        switch (w->kind) {
        case VOLEITH_GF16_WIRE_INSTANCE:
        case VOLEITH_GF16_WIRE_CONST:
            pub = 1;
            break;
        case VOLEITH_GF16_WIRE_XOR:
            if (w->a < i && w->b < i)
                pub = (bits[w->a >> 3] >> (w->a & 7u)) &
                      (bits[w->b >> 3] >> (w->b & 7u)) & 1u;
            break;
        case VOLEITH_GF16_WIRE_XOR_CONST:
        case VOLEITH_GF16_WIRE_LINEAR_MAP:
        case VOLEITH_GF16_WIRE_SQUARE:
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
gf16_circuit_syndrome_s_public(const voleith_gf16_circuit_t *c)
{
    uint8_t *bits = calloc((c->n_wires + 7u) / 8u + 1u, 1);
    int rc = 0;

    if (bits == NULL)
        return -1;
    voleith_gf16_circuit_mark_public(c, bits, 0, c->n_wires);
    for (size_t i = 0; i < c->n_syndrome && rc == 0; i++) {
        const voleith_gf16_syndrome_entry_t *sy = &c->syndrome_constraints[i];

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

/*
 * The operand wires of every less-than entry and the index wires of every
 * syndrome entry must be bits by construction (the rule is stated at
 * voleith_gf16_circuit_validate in gf16_circuit.h): the prover
 * and the verifier use the whole value of such a wire in a relation that is
 * the less-than or the syndrome relation only over 0 and 1.  A wire is a bit
 * by construction when it is
 *   - a constant 0 or 1,
 *   - a linear map whose rows other than row 0 are zero (one output bit),
 *   - a wire w with the constraint w * w = w (voleith_gf16_assert_product(c,
 *     w, w, w)), whatever its kind,
 *   - the XOR, the product or the square of such wires, or the XOR of one
 *     with a constant 0 or 1.
 * A witness or an instance wire is one only with the product constraint.
 * Runs after the wire table, the constraints and the entries have been
 * checked.  Returns 0, or -1 for an operand that is not such a wire or a
 * failed allocation.
 */
static int
gf16_circuit_operands_are_bits(const voleith_gf16_circuit_t *c)
{
    size_t n = c->n_wires;
    uint8_t *bits = calloc((n + 7u) / 8u + 1u, 1);
    int rc = 0;

    if (bits == NULL)
        return -1;
    for (size_t i = 0; i < c->n_constraints; i++) {
        const voleith_gf16_constraint_entry_t *con = &c->constraints[i];

        if (con->kind == VOLEITH_GF16_CONSTRAINT_PRODUCT && con->a == con->b &&
            con->b == con->c)
            bits[con->a >> 3] |= (uint8_t)(1u << (con->a & 7u));
    }
    for (size_t i = 0; i < n; i++) {
        const voleith_gf16_wire_entry_t *w = &c->wires[i];
        unsigned int bit = 0, rest = 0;

        switch (w->kind) {
        case VOLEITH_GF16_WIRE_CONST:
            bit = w->const_val <= 1u;
            break;
        case VOLEITH_GF16_WIRE_LINEAR_MAP:
            for (unsigned int r = 1; r < 16u; r++)
                rest |= w->matrix[r];
            bit = rest == 0u;
            break;
        case VOLEITH_GF16_WIRE_XOR:
        case VOLEITH_GF16_WIRE_MUL:
            bit = (bits[w->a >> 3] >> (w->a & 7u)) &
                  (bits[w->b >> 3] >> (w->b & 7u)) & 1u;
            break;
        case VOLEITH_GF16_WIRE_XOR_CONST:
            bit = (bits[w->a >> 3] >> (w->a & 7u)) & (w->const_val <= 1u) & 1u;
            break;
        case VOLEITH_GF16_WIRE_SQUARE:
            bit = (bits[w->a >> 3] >> (w->a & 7u)) & 1u;
            break;
        default: /* witness, instance: only with the product */
            break;
        }
        bits[i >> 3] |= (uint8_t)(bit << (i & 7u));
    }
    for (size_t i = 0; i < c->n_lt && rc == 0; i++) {
        const voleith_gf16_lt_entry_t *lt = &c->lt_constraints[i];

        for (size_t j = 0; j < (size_t)2 * lt->width; j++) {
            size_t w = c->lt_bits[lt->bits_off + j];

            if (!((bits[w >> 3] >> (w & 7u)) & 1u)) {
                rc = -1;
                break;
            }
        }
    }
    for (size_t i = 0; i < c->n_syndrome && rc == 0; i++) {
        const voleith_gf16_syndrome_entry_t *sy = &c->syndrome_constraints[i];

        for (size_t j = 0; j < (size_t)sy->t * sy->idx_bits; j++) {
            size_t w = c->syndrome_bits[sy->idx_off + j];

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
voleith_gf16_circuit_validate(const voleith_gf16_circuit_t *c)
{
    if (!c)
        return -1;
    size_t n = c->n_wires;
    for (size_t i = 0; i < n; i++) {
        const voleith_gf16_wire_entry_t *w = &c->wires[i];
        switch (w->kind) {
        case VOLEITH_GF16_WIRE_WITNESS:
        case VOLEITH_GF16_WIRE_INSTANCE:
        case VOLEITH_GF16_WIRE_CONST:
            break;
        case VOLEITH_GF16_WIRE_XOR:
        case VOLEITH_GF16_WIRE_MUL:
            if (w->a >= i || w->b >= i)
                return -1;
            break;
        case VOLEITH_GF16_WIRE_XOR_CONST:
        case VOLEITH_GF16_WIRE_LINEAR_MAP:
        case VOLEITH_GF16_WIRE_SQUARE:
            if (w->a >= i)
                return -1;
            break;
        }
    }
    for (size_t i = 0; i < c->n_constraints; i++) {
        const voleith_gf16_constraint_entry_t *con = &c->constraints[i];
        switch (con->kind) {
        case VOLEITH_GF16_CONSTRAINT_ZERO:
            if (con->a >= n)
                return -1;
            break;
        case VOLEITH_GF16_CONSTRAINT_EQUAL:
            if (con->a >= n || con->b >= n)
                return -1;
            break;
        case VOLEITH_GF16_CONSTRAINT_PRODUCT:
            if (con->a >= n || con->b >= n || con->c >= n)
                return -1;
            break;
        }
    }
    for (size_t i = 0; i < c->n_lt; i++) {
        const voleith_gf16_lt_entry_t *lt = &c->lt_constraints[i];
        size_t cnt = (size_t)2 * lt->width;
        /* The relation has degree width + 1, which the prover and the
         * verifier refuse above VOLEITH_QS_D_MAX. */
        if (lt->width == 0 || lt->width > VOLEITH_QS_D_MAX - 1u ||
            lt->bits_off > c->n_lt_bits || cnt > c->n_lt_bits - lt->bits_off)
            return -1;
        for (size_t j = 0; j < cnt; j++)
            if (c->lt_bits[lt->bits_off + j] >= n)
                return -1;
    }
    for (size_t i = 0; i < c->n_syndrome; i++) {
        const voleith_gf16_syndrome_entry_t *sy = &c->syndrome_constraints[i];
        size_t block_bytes = ((size_t)sy->p + 7u) / 8u;
        uint64_t n_idx = (uint64_t)sy->t * sy->idx_bits;
        uint64_t cnt = n_idx + sy->p;

        if (sy->t == 0 || sy->idx_bits == 0 || sy->p == 0 || sy->n0 == 0)
            return -1;
        /* The relation has degree idx_bits, which the prover and the
         * verifier refuse above VOLEITH_QS_D_MAX - 1; the evaluator
         * decodes an index into 32 bits (syndrome_eval.h). */
        if (sy->idx_bits > VOLEITH_QS_D_MAX - 1u)
            return -1;
        /* The prover and the verifier compute the column count n0 * p
         * in 32 bits and size their per-column table by it. */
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
    if (c->n_syndrome > 0 && gf16_circuit_syndrome_s_public(c) != 0)
        return -1;
    if ((c->n_lt > 0 || c->n_syndrome > 0) &&
        gf16_circuit_operands_are_bits(c) != 0)
        return -1;
    return 0;
}

const voleith_gf16_wire_entry_t *
voleith_gf16_circuit_wires(const voleith_gf16_circuit_t *c)
{
    return c->wires;
}

const voleith_gf16_constraint_entry_t *
voleith_gf16_circuit_constraints(const voleith_gf16_circuit_t *c)
{
    return c->constraints;
}

/* ================================================================
 * Evaluation
 * ================================================================ */

VOLEITH_SECRET_BODY static int
voleith_gf16_circuit_eval_body(const voleith_gf16_circuit_t *c,
                               const voleith_gf16_t *witness,
                               const voleith_gf16_t *instance,
                               voleith_gf16_t *wire_vals)
{
    voleith_builder_enter();
    if (!c || !wire_vals)
        return -1;

    size_t witness_idx = 0;
    size_t instance_idx = 0;

    for (size_t i = 0; i < c->n_wires; i++) {
        const voleith_gf16_wire_entry_t *w = &c->wires[i];
        uint16_t val = 0;

        switch (w->kind) {
        case VOLEITH_GF16_WIRE_WITNESS:
            val = witness ? witness[witness_idx++] : 0;
            break;
        case VOLEITH_GF16_WIRE_INSTANCE:
            val = instance ? instance[instance_idx++] : 0;
            break;
        case VOLEITH_GF16_WIRE_CONST:
            val = w->const_val;
            break;
        case VOLEITH_GF16_WIRE_XOR:
            val = wire_vals[w->a] ^ wire_vals[w->b];
            break;
        case VOLEITH_GF16_WIRE_XOR_CONST:
            val = wire_vals[w->a] ^ w->const_val;
            break;
        case VOLEITH_GF16_WIRE_LINEAR_MAP:
            val = apply_linear_map(w->matrix, wire_vals[w->a]);
            break;
        case VOLEITH_GF16_WIRE_SQUARE:
            val = voleith_gf16_mul(wire_vals[w->a], wire_vals[w->a]);
            break;
        case VOLEITH_GF16_WIRE_MUL:
            val = voleith_gf16_mul(wire_vals[w->a], wire_vals[w->b]);
            break;
        }

        wire_vals[i] = val;
    }

    return voleith_gf16_circuit_check_constraints(c, wire_vals);
}

/* Public entry of the body above; the stack it used is wiped on the way
 * out (core/stack_scrub.h). */
int
voleith_gf16_circuit_eval(const voleith_gf16_circuit_t *c,
                          const voleith_gf16_t *witness,
                          const voleith_gf16_t *instance,
                          voleith_gf16_t *wire_vals)
{
    int rc;

    rc = voleith_gf16_circuit_eval_body(c, witness, instance, wire_vals);
    voleith_builder_leave();
    return rc;
}

/*
 * One syndrome entry on the wire values: decode the t indexes (most
 * significant bit first) and the p syndrome bits, then check s = M * e^T
 * (syndrome_eval.h).  The indexes are the secret error positions; the
 * decoding reads wires in a public order and the check does not branch on
 * them.  Returns 1 if the entry holds, 0 if it does not, -1 if an allocation
 * failed.  A syndrome wire is public and enters the prover's and the
 * verifier's relation with its whole value, so a value other than 0 or 1 is
 * not a syndrome bit and the entry does not hold.
 */
static int
gf16_syndrome_entry_eval(const voleith_gf16_syndrome_entry_t *sy,
                         const voleith_gf16_wire_id *idx,
                         const voleith_gf16_wire_id *s_wires,
                         const voleith_gf16_t *wire_vals)
{
    size_t block_bytes = ((size_t)sy->p + 7u) / 8u;
    uint32_t *g = calloc(sy->t, sizeof(uint32_t));
    uint8_t *s = calloc(block_bytes, 1);
    unsigned int s_high = 0, idx_high = 0;
    int rc = -1;

    if (g == NULL || s == NULL)
        goto out;
    for (uint32_t k = 0; k < sy->t; k++) {
        const voleith_gf16_wire_id *kb = idx + (size_t)k * sy->idx_bits;
        uint32_t v = 0;

        for (uint32_t b = 0; b < sy->idx_bits; b++) {
            unsigned int x = wire_vals[kb[b]];

            idx_high |= x >> 1;
            v = (v << 1) | (x & 1u);
        }
        g[k] = v;
    }
    for (uint32_t j = 0; j < sy->p; j++) {
        unsigned int v = wire_vals[s_wires[j]];

        s_high |= v >> 1;
        s[j >> 3] |= (uint8_t)((v & 1u) << (j & 7u));
    }
    rc = voleith_syndrome_eval(g, sy->t, sy->idx_bits, sy->p, sy->n0, sy->M, s);
    /*
     * rc is 1, 0 or -1 (an allocation).  Whether the entry holds follows the
     * secret indexes, so it is combined with s_high and idx_high without a
     * branch on it; the test below is on the allocation failure.  idx_high:
     * an index wire with a value other than 0 or 1 is not an index bit (the
     * prover and the verifier use its whole value), and the entry does not
     * hold.
     */
    if (rc >= 0)
        rc &= (int)((s_high | idx_high) == 0);

out:
    if (g != NULL)
        voleith_secure_zero(g, (size_t)sy->t * sizeof(uint32_t));
    free(g);
    free(s);
    return rc;
}

VOLEITH_SECRET_BODY static int
voleith_gf16_circuit_check_constraints_body(const voleith_gf16_circuit_t *c,
                                            const voleith_gf16_t *wire_vals)
{
    voleith_builder_enter();
    /*
     * Every constraint is checked and the failures are ORed into `bad`: the
     * place of the first constraint a witness violates is a property of the
     * witness, so the function does not return there.
     */
    unsigned int bad = 0;

    for (size_t i = 0; i < c->n_constraints; i++) {
        const voleith_gf16_constraint_entry_t *con = &c->constraints[i];
        switch (con->kind) {
        case VOLEITH_GF16_CONSTRAINT_ZERO:
            bad |= wire_vals[con->a];
            break;
        case VOLEITH_GF16_CONSTRAINT_EQUAL:
            bad |= (unsigned int)(wire_vals[con->a] ^ wire_vals[con->b]);
            break;
        case VOLEITH_GF16_CONSTRAINT_PRODUCT: {
            uint16_t prod =
                voleith_gf16_mul(wire_vals[con->a], wire_vals[con->b]);
            bad |= (unsigned int)(prod ^ wire_vals[con->c]);
            break;
        }
        }
    }
    /*
     * Less-than: value(A) < value(B), MSB-first bit wires (each 0/1).  Every
     * bit pair is read: the position of the first difference is a property
     * of the witness, so the loop does not stop there.
     */
    for (size_t i = 0; i < c->n_lt; i++) {
        const voleith_gf16_lt_entry_t *lt = &c->lt_constraints[i];
        const voleith_gf16_wire_id *bits = c->lt_bits + lt->bits_off;
        unsigned int lt_holds = 0, seen = 0, high = 0;
        for (unsigned int j = 0; j < lt->width; j++) {
            unsigned int av = wire_vals[bits[j]];
            unsigned int bv = wire_vals[bits[lt->width + j]];
            unsigned int aj = av & 1u, bj = bv & 1u;
            unsigned int diff = aj ^ bj;

            /* first differing bit: A<B iff a=0,b=1 */
            lt_holds |= (seen ^ 1u) & diff & bj;
            seen |= diff;
            high |= (av | bv) >> 1;
        }
        /* An operand wire with a value other than 0 or 1 is not a bit: the
         * prover and the verifier use its whole value, and the entry does
         * not hold. */
        bad |= (lt_holds ^ 1u) | high;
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
        const voleith_gf16_syndrome_entry_t *sy = &c->syndrome_constraints[i];
        int r =
            gf16_syndrome_entry_eval(sy, c->syndrome_bits + sy->idx_off,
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
voleith_gf16_circuit_check_constraints(const voleith_gf16_circuit_t *c,
                                       const voleith_gf16_t *wire_vals)
{
    int rc;

    rc = voleith_gf16_circuit_check_constraints_body(c, wire_vals);
    voleith_builder_leave();
    return rc;
}
