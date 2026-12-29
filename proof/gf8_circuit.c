/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * gf8_circuit.c - GF(2⁸) element-level circuit definition, builder, and evaluation
 */

#include "gf8_circuit.h"
#include "circuit_fail.h"
#include "circuit_public.h"
#include "qs_degree.h"
#include "gf8_grostl_norm_const.h"
#include "gf8_norm_const.h"
#include "syndrome_eval.h"
#include "../core/field.h"
#include "../core/stack_scrub.h"
#include "../core/util.h"
#include <stdlib.h>
#include <string.h>

/* Initial capacity for dynamic arrays */
#define INITIAL_WIRE_CAP 64
#define INITIAL_CONSTRAINT_CAP 16

struct voleith_gf8_circuit {
    voleith_gf8_wire_entry_t *wires;
    size_t n_wires;
    size_t cap_wires;

    voleith_gf8_constraint_entry_t *constraints;
    size_t n_constraints;
    size_t cap_constraints;

    /* Less-than constraints (Option 3: separate table, so the fixed-degree
     * constraint path above stays byte-identical). lt_bits is the shared pool
     * of bit-wire ids each lt_entry indexes into (2*width ids per entry). */
    voleith_gf8_lt_entry_t *lt_constraints;
    size_t n_lt;
    size_t cap_lt;
    voleith_gf8_wire_id *lt_bits;
    size_t n_lt_bits;
    size_t cap_lt_bits;

    /* Syndrome constraints (Option 3: separate table, fixed-degree path stays
     * byte-identical).  syndrome_bits is the shared pool of bit-wire ids each
     * entry indexes into (t*idx_bits index bits then p s bits per entry). */
    voleith_gf8_syndrome_entry_t *syndrome_constraints;
    size_t n_syndrome;
    size_t cap_syndrome;
    voleith_gf8_wire_id *syndrome_bits;
    size_t n_syndrome_bits;
    size_t cap_syndrome_bits;

    /* AES norm round-pair constraints (Option 3: separate table, fixed-degree
     * path stays byte-identical).  norm_wires is the shared pool of wire ids
     * each entry indexes into (4*nst ids per entry: state_in, nib, s_tilde,
     * k0).  Norm pairs ride the existing d=2 opening, so there is no
     * max-degree field: qs_degree is unaffected. */
    voleith_gf8_norm_entry_t *norm_constraints;
    size_t n_norm;
    size_t cap_norm;
    voleith_gf8_wire_id *norm_wires;
    size_t n_norm_wires;
    size_t cap_norm_wires;

    /* Grostl norm round-pair constraints (sibling table of the AES norm one;
     * Grostl's linear layer differs, so the AES norm path stays byte-identical).
     * grostl_norm_wires is the shared pool each entry indexes into (3*nst ids
     * per entry: state_in, norm, s_tilde; no secret round key). */
    voleith_gf8_grostl_norm_entry_t *grostl_norm_constraints;
    size_t n_grostl_norm;
    size_t cap_grostl_norm;
    voleith_gf8_wire_id *grostl_norm_wires;
    size_t n_grostl_norm_wires;
    size_t cap_grostl_norm_wires;

    /* degree-7 S-box evaluation constraints (cipher-agnostic core shared by the
     * AES and Grostl d7 circuits).  d7_wires is the shared pool each entry
     * indexes into (2*nst ids per entry: in, out). */
    voleith_gf8_d7_entry_t *d7_constraints;
    size_t n_d7;
    size_t cap_d7;
    voleith_gf8_wire_id *d7_wires;
    size_t n_d7_wires;
    size_t cap_d7_wires;

    /* AES degree-7 meet-in-the-middle round-pair constraints (the AES-specific
     * wrapper around the d7 S-box core).  aes_d7_wires is the shared pool each
     * entry indexes into (3*nst ids per entry: state_in, s_tilde, k_odd). */
    voleith_gf8_aes_d7_entry_t *aes_d7_constraints;
    size_t n_aes_d7;
    size_t cap_aes_d7;
    voleith_gf8_wire_id *aes_d7_wires;
    size_t n_aes_d7_wires;
    size_t cap_aes_d7_wires;

    /* Grostl degree-7 meet-in-the-middle round-pair constraints (the Grostl-
     * specific wrapper around the d7 S-box core, sibling of the AES d7 table;
     * Grostl's linear layer differs and it has no secret round key).
     * grostl_d7_wires is the shared pool each entry indexes into (2*nst ids per
     * entry: state_in, s_tilde). */
    voleith_gf8_grostl_d7_entry_t *grostl_d7_constraints;
    size_t n_grostl_d7;
    size_t cap_grostl_d7;
    voleith_gf8_wire_id *grostl_d7_wires;
    size_t n_grostl_d7_wires;
    size_t cap_grostl_d7_wires;

    /* Tracked maximum QuickSilver opening degree over all constraint families
     * (LT width+1, syndrome idx_bits, and any high-degree assert registered via
     * voleith_gf8_circuit_set_max_qs_degree).  0 if none; qs_degree floors at 2,
     * so degree-2-only circuits stay byte-identical.  Fixed-width per the stdint
     * preference; bounded by VOLEITH_QS_D_MAX. */
    uint32_t max_qs_degree;

    size_t n_witness;
    size_t n_instance;
    size_t n_const;          /* CONST input-wire count */
    size_t n_mul;            /* add_mul gate count */
    size_t n_assert_product; /* assert_product constraint count */
    int alloc_ok;            /* 0 if any append failed */

    /*
     * Incremental resource ceilings (0 == unlimited; the default).  When set
     * via voleith_gf8_circuit_set_limits(), append_wire refuses to grow the
     * circuit past wire_cap total wires or gate_cap gate (non-input) wires,
     * clearing alloc_ok the moment a ceiling would be crossed.  This bounds a
     * bulk emitter (a Tier 2a registry body) as it runs instead of only after
     * the whole body has been materialized.
     */
    size_t wire_cap;
    size_t gate_cap;
};

/* ================================================================
 * Helpers
 * ================================================================ */

/* Append a wire entry; returns the new voleith_gf8_wire_id or VOLEITH_GF8_WIRE_ID_INVALID */
static voleith_gf8_wire_id
append_wire(voleith_gf8_circuit_t *c, voleith_gf8_wire_entry_t entry)
{
    /*
     * Incremental resource caps (0 == unlimited).  Checked at the sole
     * wire-append choke point so a bulk emitter is stopped the moment a
     * ceiling is crossed, never after the whole body has materialized.  A
     * refused append clears alloc_ok, exactly like an allocation failure, so
     * every existing voleith_gf8_circuit_ok() caller already catches it.
     */
    if (c->wire_cap != 0 && c->n_wires >= c->wire_cap) {
        c->alloc_ok = 0;
        return VOLEITH_GF8_WIRE_ID_INVALID;
    }
    if (c->gate_cap != 0 && entry.kind != VOLEITH_GF8_WIRE_WITNESS &&
        entry.kind != VOLEITH_GF8_WIRE_INSTANCE &&
        entry.kind != VOLEITH_GF8_WIRE_CONST &&
        c->n_wires - c->n_witness - c->n_instance - c->n_const >= c->gate_cap) {
        c->alloc_ok = 0;
        return VOLEITH_GF8_WIRE_ID_INVALID;
    }

    if (c->n_wires == c->cap_wires) {
        size_t new_cap = c->cap_wires * 2;
        voleith_gf8_wire_entry_t *p =
            realloc(c->wires, new_cap * sizeof(voleith_gf8_wire_entry_t));
        if (!p) {
            c->alloc_ok = 0;
            return VOLEITH_GF8_WIRE_ID_INVALID;
        }
        c->wires = p;
        c->cap_wires = new_cap;
    }
    voleith_gf8_wire_id id = (voleith_gf8_wire_id)c->n_wires;
    c->wires[c->n_wires++] = entry;
    return id;
}

/* Append a constraint; marks alloc_ok=0 on failure */
static void
append_constraint(voleith_gf8_circuit_t *c,
                  voleith_gf8_constraint_entry_t entry)
{
    if (c->n_constraints == c->cap_constraints) {
        size_t new_cap = c->cap_constraints * 2;
        voleith_gf8_constraint_entry_t *p = realloc(
            c->constraints, new_cap * sizeof(voleith_gf8_constraint_entry_t));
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
 * Apply an 8×8 GF(2) matrix to a GF(2⁸) element.
 * matrix[i] is row i; output bit i = popcount(matrix[i] & a) mod 2.
 */
static uint8_t
apply_linear_map(const uint8_t M[8], uint8_t a)
{
    uint8_t result = 0;
    for (int i = 0; i < 8; i++) {
        uint8_t masked = M[i] & a;
        /* Compute parity of masked byte */
        masked ^= masked >> 4;
        masked ^= masked >> 2;
        masked ^= masked >> 1;
        result |= (uint8_t)((masked & 1u) << i);
    }
    return result;
}

/*
 * Frobenius squaring matrix for GF(2⁸) with polynomial x^8+x^4+x^3+x+1.
 *
 * a² is GF(2)-linear: if a = Σ aᵢ·αⁱ, then a² = Σ aᵢ·α^(2i).
 * We precompute the 8 columns of the squaring matrix (α^0, α^2, α^4, ...,
 * α^14 each reduced mod P_8), then transpose to get rows.
 *
 * α² = 0x04
 * α⁴ = 0x10
 * α⁶ = 0x40
 * α⁸  = α⁴+α³+α+1 = 0x1B  (from P_8: α⁸ = α⁴+α³+α+1)
 * α^10 = α²·α⁸ = 0x04·0x1B = gf8_mul(4,0x1B) = 0x6C (need to compute)
 * α^12 = α²·α^10 = ...
 * α^14 = α²·α^12 = ...
 *
 * Hardcoded values: row i of M_sq satisfies (M_sq · a)[i] = bit i of a².
 * Computed from: the column j of M_sq is the bit representation of α^(2j).
 */
static const uint8_t GF8_SQUARE_MATRIX[8] = {
    /* Row 0: which input bits contribute to output bit 0 of a²? */
    /* a² = a0·1 + a1·α² + a2·α⁴ + a3·α⁶ + a4·α⁸ + a5·α^10 + a6·α^12 + a7·α^14 */
    /* α^0  = 0x01, bit 0 of: 0x01=1, 0x04=0, 0x10=0, 0x40=0,
                              0x1B=1, ?, ?, ?                               */
    /* Pre-computed values (verified by direct computation below):
     * alpha^0  = 0x01
     * alpha^2  = 0x04
     * alpha^4  = 0x10
     * alpha^6  = 0x40
     * alpha^8  = 0x1B  (= alpha^4 + alpha^3 + alpha + 1)
     * alpha^10 = 0x6C  (= alpha^2 * 0x1B; carry-less: 0x04*0x1B = 0x4+0x8+0x10+0x40 = 0x6C? let me verify)
     *   0x04 * 0x1B: shift 0x1B left by 2 bits = 0x6C. No reduction needed since degree <= 7.
     * alpha^12 = alpha^2 * alpha^10 = 0x04 * 0x6C
     *   shift 0x6C left by 2 = 0x1B0 -> reduce: 0x1B0 XOR (0x11B << 0) = 0x1B0 XOR 0x11B = 0x0AB? No.
     *   Actually alpha^12 = alpha^4 * alpha^8 = 0x10 * 0x1B = shift 0x1B by 4 = 0x1B0
     *   0x1B0 = 0b110110000. Bits 8 set. Reduce: XOR 0x11B (= x^8+x^4+x^3+x+1) -> 0x1B0 XOR 0x11B = 0x0AB?
     *   0x1B0 = 0001 1011 0000
     *   0x11B = 0001 0001 1011
     *   XOR  = 0000 1010 1011 = 0xAB. Wait that's 9 bits? Let me redo:
     *   0x1B0 = 256+128+32+16 = 432. In binary: 1 1011 0000 (9 bits).
     *   0x11B = 283 = 1 0001 1011 (9 bits).
     *   XOR = 0 1010 1011 = 0xAB. Yes, alpha^12 = 0xAB.
     * alpha^14 = alpha^2 * alpha^12 = 0x04 * 0xAB:
     *   shift 0xAB left by 2: 0x2AC = 10 1010 1100.
     *   Bit 9 set: XOR 0x11B: 0x2AC XOR 0x11B = 0x197? Wait:
     *   0x2AC = 0010 1010 1100
     *   0x11B = 0001 0001 1011
     *   XOR   = 0011 1011 0111 = 0x3B7? That can't be right (>8 bits).
     *   Let me redo. 0xAB * 0x04 = shift left 2:
     *   0xAB = 1010 1011
     *   << 2  = 10 1010 1100 = 0x2AC (10 bits)
     *   Reduce bit 9: XOR (0x11B << 1) = 0x236
     *     0x2AC XOR 0x236 = 0x09A
     *   Reduce bit 8: 0x09A has bit 8? 0x09A = 154. Bit 8 = 0. Done.
     *   alpha^14 = 0x9A? Let me double-check with alpha^14 = alpha^8 * alpha^6:
     *   0x1B * 0x40: shift 0x1B left by 6 = 0x6C0.
     *   0x6C0 = 0110 1100 0000 (11 bits).
     *   Reduce bit 10: XOR (0x11B << 2) = 0x46C
     *     0x6C0 XOR 0x46C = 0x2AC
     *   Reduce bit 9: XOR (0x11B << 1) = 0x236
     *     0x2AC XOR 0x236 = 0x09A
     *   Reduce bit 8: bit 8 of 0x09A = 0. Done.
     *   alpha^14 = 0x9A. Confirmed.
     *
     * Summary:
     *   a0 -> col 0: alpha^0  = 0x01
     *   a1 -> col 1: alpha^2  = 0x04
     *   a2 -> col 2: alpha^4  = 0x10
     *   a3 -> col 3: alpha^6  = 0x40
     *   a4 -> col 4: alpha^8  = 0x1B
     *   a5 -> col 5: alpha^10 = 0x6C
     *   a6 -> col 6: alpha^12 = 0xAB
     *   a7 -> col 7: alpha^14 = 0x9A
     *
     * The matrix M_sq has column j = alpha^(2j) as a bit vector.
     * Row i of M_sq = the set of j such that bit i of alpha^(2j) is 1.
     *
     * Columns (bit vectors, LSB = row 0):
     *   col 0 (0x01): row 0
     *   col 1 (0x04): row 2
     *   col 2 (0x10): row 4
     *   col 3 (0x40): row 6
     *   col 4 (0x1B = 0001 1011): rows 0,1,3,4
     *   col 5 (0x6C = 0110 1100): rows 2,3,5,6
     *   col 6 (0xAB = 1010 1011): rows 0,1,3,5,7
     *   col 7 (0x9A = 1001 1010): rows 1,3,4,7
     *
     * Row i = sum (as byte) of 2^j for each j where bit i of col_j is 1:
     *   row 0: cols {0,4,6}     = 0x01+0x10+0x40     = bit0,bit4,bit6 -> 0b01010001 = 0x51
     *   row 1: cols {4,6,7}                           = bit4,bit6,bit7 -> 0b11010000 = 0xD0
     *   row 2: cols {1,5}                             = bit1,bit5      -> 0b00100010 = 0x22
     *   row 3: cols {4,5,6,7}                         = bit4,bit5,bit6,bit7 -> 0b11110000 = 0xF0?
     *          Wait. Col 4 has row 3: yes (0x1B bit3=1). Col 5 has row 3: 0x6C=0110 1100 bit3=1.
     *          Col 6 has row 3: 0xAB=1010 1011 bit3=1. Col 7 has row 3: 0x9A=1001 1010 bit3=1.
     *          row 3: bits {4,5,6,7} -> 0b11110000 = 0xF0
     *   row 4: cols {2,4,7}     col2: bit4=1(0x10=0001 0000 bit4=1), col4: 0x1B bit4=1, col7: 0x9A=1001 1010 bit4=1
     *          row 4: bits {2,4,7} -> 0b10010100 = 0x94
     *   row 5: cols {5,6}       col5: 0x6C=0110 1100 bit5=1, col6: 0xAB=1010 1011 bit5=1
     *          row 5: bits {5,6} -> 0b01100000 = 0x60
     *   row 6: cols {3,5}       col3: 0x40 bit6=1, col5: 0x6C bit6=1
     *          row 6: bits {3,6} -> 0b01001000 = 0x48? Wait bit 3 of col3: j=3, so bit position in row byte is 2^3=8?
     *          No, I'm confusing myself. Let me redo clearly.
     *
     *          Row i of M_sq is a byte where bit j is 1 iff bit i of alpha^(2j) is 1.
     *          row 6: bit j = 1 iff bit 6 of alpha^(2j) is 1.
     *            j=0: bit6 of 0x01 = 0
     *            j=1: bit6 of 0x04 = 0
     *            j=2: bit6 of 0x10 = 0
     *            j=3: bit6 of 0x40 = 1  -> j=3
     *            j=4: bit6 of 0x1B = 0
     *            j=5: bit6 of 0x6C = 1  -> j=5 (0x6C = 0110 1100, bit6=1)
     *            j=6: bit6 of 0xAB = 0  (0xAB = 1010 1011, bit6=0)
     *            j=7: bit6 of 0x9A = 0  (0x9A = 1001 1010, bit6=0)
     *          row 6 = (1<<3)|(1<<5) = 0x08|0x20 = 0x28
     *   row 7: bit j = 1 iff bit 7 of alpha^(2j) is 1.
     *            j=0: 0
     *            j=1: 0
     *            j=2: 0
     *            j=3: 0
     *            j=4: 0
     *            j=5: 0x6C=0110 1100, bit7=0
     *            j=6: 0xAB=1010 1011, bit7=1  -> j=6
     *            j=7: 0x9A=1001 1010, bit7=1  -> j=7
     *          row 7 = (1<<6)|(1<<7) = 0x40|0x80 = 0xC0
     *
     * Let me redo rows 0-5 more carefully:
     * row 0: bit j = 1 iff bit 0 of alpha^(2j) is 1.
     *   j=0: 0x01 bit0=1 -> j=0
     *   j=1: 0x04 bit0=0
     *   j=2: 0x10 bit0=0
     *   j=3: 0x40 bit0=0
     *   j=4: 0x1B=0001 1011 bit0=1 -> j=4
     *   j=5: 0x6C=0110 1100 bit0=0
     *   j=6: 0xAB=1010 1011 bit0=1 -> j=6
     *   j=7: 0x9A=1001 1010 bit0=0
     *   row 0 = (1<<0)|(1<<4)|(1<<6) = 0x01|0x10|0x40 = 0x51 ✓
     *
     * row 1: bit j = 1 iff bit 1 of alpha^(2j) is 1.
     *   j=0: 0x01 bit1=0
     *   j=1: 0x04 bit1=0
     *   j=2: 0x10 bit1=0
     *   j=3: 0x40 bit1=0
     *   j=4: 0x1B=0001 1011 bit1=1 -> j=4
     *   j=5: 0x6C=0110 1100 bit1=0
     *   j=6: 0xAB=1010 1011 bit1=1 -> j=6
     *   j=7: 0x9A=1001 1010 bit1=1 -> j=7
     *   row 1 = (1<<4)|(1<<6)|(1<<7) = 0x10|0x40|0x80 = 0xD0 ✓
     *
     * row 2: bit j = 1 iff bit 2 of alpha^(2j) is 1.
     *   j=0: 0
     *   j=1: 0x04 bit2=1 -> j=1
     *   j=2: 0
     *   j=3: 0
     *   j=4: 0x1B=0001 1011 bit2=0
     *   j=5: 0x6C=0110 1100 bit2=1 -> j=5
     *   j=6: 0xAB=1010 1011 bit2=0
     *   j=7: 0x9A=1001 1010 bit2=0
     *   row 2 = (1<<1)|(1<<5) = 0x02|0x20 = 0x22 ✓
     *
     * row 3: bit j = 1 iff bit 3 of alpha^(2j) is 1.
     *   j=0: 0
     *   j=1: 0
     *   j=2: 0
     *   j=3: 0
     *   j=4: 0x1B=0001 1011 bit3=1 -> j=4
     *   j=5: 0x6C=0110 1100 bit3=1 -> j=5
     *   j=6: 0xAB=1010 1011 bit3=1 -> j=6
     *   j=7: 0x9A=1001 1010 bit3=1 -> j=7
     *   row 3 = (1<<4)|(1<<5)|(1<<6)|(1<<7) = 0x10|0x20|0x40|0x80 = 0xF0 ✓
     *
     * row 4: bit j = 1 iff bit 4 of alpha^(2j) is 1.
     *   j=0: 0
     *   j=1: 0
     *   j=2: 0x10 bit4=1 -> j=2
     *   j=3: 0
     *   j=4: 0x1B=0001 1011 bit4=1 -> j=4
     *   j=5: 0x6C=0110 1100 bit4=0
     *   j=6: 0xAB=1010 1011 bit4=0
     *   j=7: 0x9A=1001 1010 bit4=1 -> j=7
     *   row 4 = (1<<2)|(1<<4)|(1<<7) = 0x04|0x10|0x80 = 0x94 ✓
     *
     * row 5: bit j = 1 iff bit 5 of alpha^(2j) is 1.
     *   j=0: 0
     *   j=1: 0
     *   j=2: 0
     *   j=3: 0
     *   j=4: 0x1B=0001 1011 bit5=0
     *   j=5: 0x6C=0110 1100 bit5=1 -> j=5
     *   j=6: 0xAB=1010 1011 bit5=1 -> j=6
     *   j=7: 0x9A=1001 1010 bit5=0
     *   row 5 = (1<<5)|(1<<6) = 0x20|0x40 = 0x60 ✓
     *
     * Final matrix rows: {0x51, 0xD0, 0x22, 0xF0, 0x94, 0x60, 0x28, 0xC0}
     */
    0x51, 0xD0, 0x22, 0xF0, 0x94, 0x60, 0x28, 0xC0};

/* ================================================================
 * Lifecycle
 * ================================================================ */

voleith_gf8_circuit_t *
voleith_gf8_circuit_new(void)
{
    voleith_gf8_circuit_t *c = calloc(1, sizeof(voleith_gf8_circuit_t));
    if (!c)
        return NULL;

    c->wires = calloc(INITIAL_WIRE_CAP, sizeof(voleith_gf8_wire_entry_t));
    if (!c->wires) {
        free(c);
        return NULL;
    }
    c->cap_wires = INITIAL_WIRE_CAP;

    c->constraints =
        calloc(INITIAL_CONSTRAINT_CAP, sizeof(voleith_gf8_constraint_entry_t));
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
voleith_gf8_circuit_free(voleith_gf8_circuit_t *c)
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
    free(c->norm_constraints);
    free(c->norm_wires);
    free(c->grostl_norm_constraints);
    free(c->grostl_norm_wires);
    free(c->d7_constraints);
    free(c->d7_wires);
    free(c->aes_d7_constraints);
    free(c->aes_d7_wires);
    free(c->grostl_d7_constraints);
    free(c->grostl_d7_wires);
    free(c);
}

void
voleith_gf8_circuit_set_limits(voleith_gf8_circuit_t *c, size_t max_wires,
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

voleith_gf8_wire_id
voleith_gf8_add_witness(voleith_gf8_circuit_t *c)
{
    voleith_gf8_wire_entry_t e = {
        .kind = VOLEITH_GF8_WIRE_WITNESS,
        .a = VOLEITH_GF8_WIRE_ID_INVALID,
        .b = VOLEITH_GF8_WIRE_ID_INVALID,
        .const_val = 0,
        .matrix = {0},
    };
    voleith_gf8_wire_id id = append_wire(c, e);
    if (id != VOLEITH_GF8_WIRE_ID_INVALID)
        c->n_witness++;
    return id;
}

voleith_gf8_wire_id
voleith_gf8_add_instance(voleith_gf8_circuit_t *c)
{
    voleith_gf8_wire_entry_t e = {
        .kind = VOLEITH_GF8_WIRE_INSTANCE,
        .a = VOLEITH_GF8_WIRE_ID_INVALID,
        .b = VOLEITH_GF8_WIRE_ID_INVALID,
        .const_val = 0,
        .matrix = {0},
    };
    voleith_gf8_wire_id id = append_wire(c, e);
    if (id != VOLEITH_GF8_WIRE_ID_INVALID)
        c->n_instance++;
    return id;
}

voleith_gf8_wire_id
voleith_gf8_add_const(voleith_gf8_circuit_t *c, uint8_t val)
{
    voleith_gf8_wire_entry_t e = {
        .kind = VOLEITH_GF8_WIRE_CONST,
        .a = VOLEITH_GF8_WIRE_ID_INVALID,
        .b = VOLEITH_GF8_WIRE_ID_INVALID,
        .const_val = val,
        .matrix = {0},
    };
    voleith_gf8_wire_id id = append_wire(c, e);
    if (id != VOLEITH_GF8_WIRE_ID_INVALID)
        c->n_const++;
    return id;
}

voleith_gf8_wire_id
voleith_gf8_add_xor(voleith_gf8_circuit_t *c, voleith_gf8_wire_id a,
                    voleith_gf8_wire_id b)
{
    voleith_gf8_wire_entry_t e = {
        .kind = VOLEITH_GF8_WIRE_XOR,
        .a = a,
        .b = b,
        .const_val = 0,
        .matrix = {0},
    };
    return append_wire(c, e);
}

voleith_gf8_wire_id
voleith_gf8_add_xor_const(voleith_gf8_circuit_t *c, voleith_gf8_wire_id a,
                          uint8_t k)
{
    voleith_gf8_wire_entry_t e = {
        .kind = VOLEITH_GF8_WIRE_XOR_CONST,
        .a = a,
        .b = VOLEITH_GF8_WIRE_ID_INVALID,
        .const_val = k,
        .matrix = {0},
    };
    return append_wire(c, e);
}

voleith_gf8_wire_id
voleith_gf8_add_linear_map(voleith_gf8_circuit_t *c, voleith_gf8_wire_id a,
                           const uint8_t M[8])
{
    voleith_gf8_wire_entry_t e = {
        .kind = VOLEITH_GF8_WIRE_LINEAR_MAP,
        .a = a,
        .b = VOLEITH_GF8_WIRE_ID_INVALID,
        .const_val = 0,
    };
    memcpy(e.matrix, M, 8);
    return append_wire(c, e);
}

voleith_gf8_wire_id
voleith_gf8_add_square(voleith_gf8_circuit_t *c, voleith_gf8_wire_id a)
{
    voleith_gf8_wire_entry_t e = {
        .kind = VOLEITH_GF8_WIRE_SQUARE,
        .a = a,
        .b = VOLEITH_GF8_WIRE_ID_INVALID,
        .const_val = 0,
        .matrix = {0},
    };
    return append_wire(c, e);
}

/*
 * FAEST GF(2⁴) norm-nibble basis as GF(2⁸) bytes (AES field).  The four fixed
 * subfield basis elements that the committed 4 norm bits are coordinates in:
 * c = b₀·basis[0] + b₁·basis[1] + b₂·basis[2] + b₃·basis[3].  Derived from
 * faest-ref's bfSSS_beta_squares / bfSSS_beta_cubes (oracle only) via
 * tools/faest-ref-diagnostics/diag_norm_basis.c, agrees across λ=128/192/256,
 * and verified to be the fixed field of Frobenius⁴ (x¹⁶ = x) in which the
 * subfield norm a⁻¹⁷ always lies.
 */
static const uint8_t gf8_norm_nibble_basis[4] = {0x01, 0x50, 0xb0, 0x0c};

voleith_gf8_wire_id
voleith_gf8_add_nibble(voleith_gf8_circuit_t *c, voleith_gf8_wire_id packed,
                       unsigned int which)
{
    /*
     * Select the low (which == 0) or high (which == 1) 4-bit nibble as a byte
     * with the top 4 bits zeroed.  out bit i = packed bit (i + shift) for
     * i < 4, else 0.  Pure GF(2)-linear mask/shift, so free.
     */
    unsigned int shift = (which ? 4u : 0u);
    uint8_t M[8] = {0};
    for (unsigned int i = 0; i < 4; i++)
        M[i] = (uint8_t)(1u << (i + shift));
    return voleith_gf8_add_linear_map(c, packed, M);
}

voleith_gf8_wire_id
voleith_gf8_add_norm_embed(voleith_gf8_circuit_t *c, voleith_gf8_wire_id nib)
{
    /*
     * Embed the low nibble of `nib` into its GF(2⁸) byte via the basis map
     * c = Σₖ nibₖ · basis[k].  Column k of the 8×8 GF(2) matrix is basis[k]
     * (k < 4; high nibble bits unused), so out[i] bit k = bit i of basis[k].
     * Pure GF(2)-linear map, so free.
     */
    uint8_t M[8] = {0};
    for (unsigned int i = 0; i < 8; i++)
        for (unsigned int k = 0; k < 4; k++)
            if ((gf8_norm_nibble_basis[k] >> i) & 1u)
                M[i] |= (uint8_t)(1u << k);
    return voleith_gf8_add_linear_map(c, nib, M);
}

voleith_gf8_wire_id
voleith_gf8_add_mul(voleith_gf8_circuit_t *c, voleith_gf8_wire_id a,
                    voleith_gf8_wire_id b)
{
    voleith_gf8_wire_entry_t e = {
        .kind = VOLEITH_GF8_WIRE_MUL,
        .a = a,
        .b = b,
        .const_val = 0,
        .matrix = {0},
    };
    voleith_gf8_wire_id id = append_wire(c, e);
    if (id != VOLEITH_GF8_WIRE_ID_INVALID)
        c->n_mul++;
    return id;
}

voleith_gf8_wire_id
voleith_gf8_add_mux(voleith_gf8_circuit_t *c, voleith_gf8_wire_id a,
                    voleith_gf8_wire_id b, voleith_gf8_wire_id sel)
{
    /*
     * MUX(a, b, sel) = a XOR (sel · (b XOR a))
     *
     * Expansion:
     *   diff = b XOR a        (free XOR gate)
     *   prod = sel · diff     (one MUL gate - costs one VOLE slot)
     *   out  = a XOR prod     (free XOR gate)
     */
    voleith_gf8_wire_id diff = voleith_gf8_add_xor(c, b, a);
    if (diff == VOLEITH_GF8_WIRE_ID_INVALID)
        return VOLEITH_GF8_WIRE_ID_INVALID;

    voleith_gf8_wire_id prod = voleith_gf8_add_mul(c, sel, diff);
    if (prod == VOLEITH_GF8_WIRE_ID_INVALID)
        return VOLEITH_GF8_WIRE_ID_INVALID;

    return voleith_gf8_add_xor(c, a, prod);
}

voleith_gf8_wire_id
voleith_gf8_add_scale_instance(voleith_gf8_circuit_t *c, voleith_gf8_wire_id a,
                               voleith_gf8_wire_id b)
{
    /*
     * b must reference an already-declared INSTANCE wire.  Rejecting a
     * witness/gate operand here (and again in circuit_validate) is what keeps
     * the free path public-only: a secret operand would need a VOLE slot.
     */
    if (b >= c->n_wires || c->wires[b].kind != VOLEITH_GF8_WIRE_INSTANCE) {
        c->alloc_ok = 0;
        return VOLEITH_GF8_WIRE_ID_INVALID;
    }
    voleith_gf8_wire_entry_t e = {
        .kind = VOLEITH_GF8_WIRE_SCALE_INSTANCE,
        .a = a,
        .b = b,
        .const_val = 0,
        .matrix = {0},
    };
    /* Not counted as a MUL: consumes no VOLE slot. */
    return append_wire(c, e);
}

voleith_gf8_wire_id
voleith_gf8_add_mux_instance(voleith_gf8_circuit_t *c, voleith_gf8_wire_id a,
                             voleith_gf8_wire_id b, voleith_gf8_wire_id sel)
{
    /*
     * MUX(a, b, sel) = a XOR (sel · (b XOR a)), with sel an instance wire so
     * the scale gate is free.
     *
     *   diff = b XOR a                    (free XOR gate)
     *   prod = scale_instance(diff, sel)  (free: sel is public)
     *   out  = a XOR prod                 (free XOR gate)
     */
    voleith_gf8_wire_id diff = voleith_gf8_add_xor(c, b, a);
    if (diff == VOLEITH_GF8_WIRE_ID_INVALID)
        return VOLEITH_GF8_WIRE_ID_INVALID;

    voleith_gf8_wire_id prod = voleith_gf8_add_scale_instance(c, diff, sel);
    if (prod == VOLEITH_GF8_WIRE_ID_INVALID)
        return VOLEITH_GF8_WIRE_ID_INVALID;

    return voleith_gf8_add_xor(c, a, prod);
}

void
voleith_gf8_mul_matrix(uint8_t out[8], uint8_t c)
{
    /*
     * Column j of the map x -> c·x is c·αʲ (αʲ = the element with only bit j
     * set).  Scatter each column bit into the row-major matrix that
     * apply_linear_map consumes: out[i] bit j = bit i of c·αʲ.  The bit is
     * moved with shifts, with no branch on c.
     */
    for (int i = 0; i < 8; i++)
        out[i] = 0;
    for (int j = 0; j < 8; j++) {
        unsigned int col = voleith_gf8_mul(c, (uint8_t)(1u << j));
        for (int i = 0; i < 8; i++)
            out[i] |= (uint8_t)(((col >> i) & 1u) << j);
    }
}

void
voleith_gf8_assert_zero(voleith_gf8_circuit_t *c, voleith_gf8_wire_id w)
{
    voleith_gf8_constraint_entry_t e = {
        .kind = VOLEITH_GF8_CONSTRAINT_ZERO,
        .a = w,
        .b = VOLEITH_GF8_WIRE_ID_INVALID,
        .c = VOLEITH_GF8_WIRE_ID_INVALID,
    };
    append_constraint(c, e);
}

void
voleith_gf8_assert_equal(voleith_gf8_circuit_t *c, voleith_gf8_wire_id a,
                         voleith_gf8_wire_id b)
{
    voleith_gf8_constraint_entry_t e = {
        .kind = VOLEITH_GF8_CONSTRAINT_EQUAL,
        .a = a,
        .b = b,
        .c = VOLEITH_GF8_WIRE_ID_INVALID,
    };
    append_constraint(c, e);
}

void
voleith_gf8_assert_product(voleith_gf8_circuit_t *c, voleith_gf8_wire_id a,
                           voleith_gf8_wire_id b,
                           voleith_gf8_wire_id c_expected)
{
    voleith_gf8_constraint_entry_t e = {
        .kind = VOLEITH_GF8_CONSTRAINT_PRODUCT,
        .a = a,
        .b = b,
        .c = c_expected,
    };
    append_constraint(c, e);
    if (c->alloc_ok)
        c->n_assert_product++;
}

void
voleith_gf8_assert_product3(voleith_gf8_circuit_t *c, voleith_gf8_wire_id a,
                            voleith_gf8_wire_id b, voleith_gf8_wire_id cc,
                            voleith_gf8_wire_id d_expected)
{
    voleith_gf8_constraint_entry_t e = {
        .kind = VOLEITH_GF8_CONSTRAINT_PRODUCT3,
        .a = a,
        .b = b,
        .c = cc,
        .d = d_expected,
    };
    append_constraint(c, e);
}

void
voleith_gf8_assert_lt(voleith_gf8_circuit_t *c,
                      const voleith_gf8_wire_id *a_bits,
                      const voleith_gf8_wire_id *b_bits, unsigned int width)
{
    if (!c || !a_bits || !b_bits || width == 0) {
        if (c)
            c->alloc_ok = 0;
        return;
    }

    /* Grow the bit pool by 2*width ids. */
    size_t need = c->n_lt_bits + (size_t)2 * width;
    if (need > c->cap_lt_bits) {
        size_t new_cap = c->cap_lt_bits ? c->cap_lt_bits : 32;
        while (new_cap < need)
            new_cap *= 2;
        voleith_gf8_wire_id *p =
            realloc(c->lt_bits, new_cap * sizeof(voleith_gf8_wire_id));
        if (!p) {
            c->alloc_ok = 0;
            return;
        }
        c->lt_bits = p;
        c->cap_lt_bits = new_cap;
    }

    /* Grow the LT entry table. */
    if (c->n_lt == c->cap_lt) {
        size_t new_cap = c->cap_lt ? c->cap_lt * 2 : 8;
        voleith_gf8_lt_entry_t *p = realloc(
            c->lt_constraints, new_cap * sizeof(voleith_gf8_lt_entry_t));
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
voleith_gf8_circuit_lt_count(const voleith_gf8_circuit_t *c)
{
    return c->n_lt;
}

const voleith_gf8_lt_entry_t *
voleith_gf8_circuit_lt_constraints(const voleith_gf8_circuit_t *c)
{
    return c->lt_constraints;
}

const voleith_gf8_wire_id *
voleith_gf8_circuit_lt_bits(const voleith_gf8_circuit_t *c)
{
    return c->lt_bits;
}

void
voleith_gf8_assert_aes_norm_roundpair(voleith_gf8_circuit_t *c,
                                      const voleith_gf8_wire_id *state_in,
                                      const voleith_gf8_wire_id *norm,
                                      const voleith_gf8_wire_id *s_tilde,
                                      const voleith_gf8_wire_id *k0,
                                      unsigned int nst, int last_pair)
{
    if (!c || !state_in || !norm || !s_tilde || !k0 || nst == 0) {
        if (c)
            c->alloc_ok = 0;
        return;
    }

    /* Grow the wire pool by 4*nst ids (state_in, nib, s_tilde, k0). */
    size_t need = c->n_norm_wires + (size_t)4 * nst;
    if (need > c->cap_norm_wires) {
        size_t new_cap = c->cap_norm_wires ? c->cap_norm_wires : 64;
        while (new_cap < need)
            new_cap *= 2;
        voleith_gf8_wire_id *p =
            realloc(c->norm_wires, new_cap * sizeof(voleith_gf8_wire_id));
        if (!p) {
            c->alloc_ok = 0;
            return;
        }
        c->norm_wires = p;
        c->cap_norm_wires = new_cap;
    }

    /* Grow the norm entry table. */
    if (c->n_norm == c->cap_norm) {
        size_t new_cap = c->cap_norm ? c->cap_norm * 2 : 8;
        voleith_gf8_norm_entry_t *p = realloc(
            c->norm_constraints, new_cap * sizeof(voleith_gf8_norm_entry_t));
        if (!p) {
            c->alloc_ok = 0;
            return;
        }
        c->norm_constraints = p;
        c->cap_norm = new_cap;
    }

    size_t off = c->n_norm_wires;
    for (unsigned int i = 0; i < nst; i++)
        c->norm_wires[off + 0 * nst + i] = state_in[i];
    for (unsigned int i = 0; i < nst; i++)
        c->norm_wires[off + 1 * nst + i] = norm[i];
    for (unsigned int i = 0; i < nst; i++)
        c->norm_wires[off + 2 * nst + i] = s_tilde[i];
    for (unsigned int i = 0; i < nst; i++)
        c->norm_wires[off + 3 * nst + i] = k0[i];
    c->n_norm_wires += (size_t)4 * nst;

    c->norm_constraints[c->n_norm].wires_off = off;
    c->norm_constraints[c->n_norm].nst = nst;
    c->norm_constraints[c->n_norm].last_pair = last_pair ? 1 : 0;
    c->n_norm++;
}

size_t
voleith_gf8_circuit_norm_count(const voleith_gf8_circuit_t *c)
{
    return c->n_norm;
}

const voleith_gf8_norm_entry_t *
voleith_gf8_circuit_norm_constraints(const voleith_gf8_circuit_t *c)
{
    return c->norm_constraints;
}

const voleith_gf8_wire_id *
voleith_gf8_circuit_norm_wires(const voleith_gf8_circuit_t *c)
{
    return c->norm_wires;
}

void
voleith_gf8_assert_grostl_norm_roundpair(voleith_gf8_circuit_t *c,
                                         const voleith_gf8_wire_id *state_in,
                                         const voleith_gf8_wire_id *norm,
                                         const voleith_gf8_wire_id *s_tilde,
                                         unsigned int nst, unsigned int cols,
                                         const uint8_t shift[8], int is_q,
                                         unsigned int odd_round)
{
    if (!c || !state_in || !norm || !s_tilde || !shift || nst == 0 ||
        cols == 0 || (unsigned int)(GROSTL_NORM_ROWS * cols) != nst) {
        if (c)
            c->alloc_ok = 0;
        return;
    }

    /* Grow the wire pool by 3*nst ids (state_in, norm, s_tilde). */
    size_t need = c->n_grostl_norm_wires + (size_t)3 * nst;
    if (need > c->cap_grostl_norm_wires) {
        size_t new_cap =
            c->cap_grostl_norm_wires ? c->cap_grostl_norm_wires : 256;
        while (new_cap < need)
            new_cap *= 2;
        voleith_gf8_wire_id *p = realloc(c->grostl_norm_wires,
                                         new_cap * sizeof(voleith_gf8_wire_id));
        if (!p) {
            c->alloc_ok = 0;
            return;
        }
        c->grostl_norm_wires = p;
        c->cap_grostl_norm_wires = new_cap;
    }

    /* Grow the Grostl norm entry table. */
    if (c->n_grostl_norm == c->cap_grostl_norm) {
        size_t new_cap = c->cap_grostl_norm ? c->cap_grostl_norm * 2 : 8;
        voleith_gf8_grostl_norm_entry_t *p =
            realloc(c->grostl_norm_constraints, new_cap * sizeof(*p));
        if (!p) {
            c->alloc_ok = 0;
            return;
        }
        c->grostl_norm_constraints = p;
        c->cap_grostl_norm = new_cap;
    }

    size_t off = c->n_grostl_norm_wires;
    for (unsigned int i = 0; i < nst; i++)
        c->grostl_norm_wires[off + 0 * nst + i] = state_in[i];
    for (unsigned int i = 0; i < nst; i++)
        c->grostl_norm_wires[off + 1 * nst + i] = norm[i];
    for (unsigned int i = 0; i < nst; i++)
        c->grostl_norm_wires[off + 2 * nst + i] = s_tilde[i];
    c->n_grostl_norm_wires += (size_t)3 * nst;

    voleith_gf8_grostl_norm_entry_t *e =
        &c->grostl_norm_constraints[c->n_grostl_norm];
    e->wires_off = off;
    e->nst = nst;
    e->cols = cols;
    for (int r = 0; r < 8; r++)
        e->shift[r] = shift[r];
    e->odd_round = (uint8_t)odd_round;
    e->is_q = is_q ? 1u : 0u;
    c->n_grostl_norm++;
}

size_t
voleith_gf8_circuit_grostl_norm_count(const voleith_gf8_circuit_t *c)
{
    return c->n_grostl_norm;
}

const voleith_gf8_grostl_norm_entry_t *
voleith_gf8_circuit_grostl_norm_constraints(const voleith_gf8_circuit_t *c)
{
    return c->grostl_norm_constraints;
}

const voleith_gf8_wire_id *
voleith_gf8_circuit_grostl_norm_wires(const voleith_gf8_circuit_t *c)
{
    return c->grostl_norm_wires;
}

void
voleith_gf8_assert_d7_sbox(voleith_gf8_circuit_t *c,
                           const voleith_gf8_wire_id *in,
                           const voleith_gf8_wire_id *out, unsigned int nst)
{
    if (!c || !in || !out || nst == 0) {
        if (c)
            c->alloc_ok = 0;
        return;
    }

    /* Grow the wire pool by 2*nst ids (in, out). */
    size_t need = c->n_d7_wires + (size_t)2 * nst;
    if (need > c->cap_d7_wires) {
        size_t new_cap = c->cap_d7_wires ? c->cap_d7_wires : 64;
        while (new_cap < need)
            new_cap *= 2;
        voleith_gf8_wire_id *p =
            realloc(c->d7_wires, new_cap * sizeof(voleith_gf8_wire_id));
        if (!p) {
            c->alloc_ok = 0;
            return;
        }
        c->d7_wires = p;
        c->cap_d7_wires = new_cap;
    }

    /* Grow the d7 entry table. */
    if (c->n_d7 == c->cap_d7) {
        size_t new_cap = c->cap_d7 ? c->cap_d7 * 2 : 8;
        voleith_gf8_d7_entry_t *p = realloc(
            c->d7_constraints, new_cap * sizeof(voleith_gf8_d7_entry_t));
        if (!p) {
            c->alloc_ok = 0;
            return;
        }
        c->d7_constraints = p;
        c->cap_d7 = new_cap;
    }

    size_t off = c->n_d7_wires;
    for (unsigned int i = 0; i < nst; i++)
        c->d7_wires[off + 0 * nst + i] = in[i];
    for (unsigned int i = 0; i < nst; i++)
        c->d7_wires[off + 1 * nst + i] = out[i];
    c->n_d7_wires += (size_t)2 * nst;

    c->d7_constraints[c->n_d7].wires_off = off;
    c->d7_constraints[c->n_d7].nst = nst;
    c->n_d7++;

    /* A d7 S-box opens at QuickSilver degree 7. */
    voleith_gf8_circuit_set_max_qs_degree(c, 7u);
}

size_t
voleith_gf8_circuit_d7_count(const voleith_gf8_circuit_t *c)
{
    return c->n_d7;
}

const voleith_gf8_d7_entry_t *
voleith_gf8_circuit_d7_constraints(const voleith_gf8_circuit_t *c)
{
    return c->d7_constraints;
}

const voleith_gf8_wire_id *
voleith_gf8_circuit_d7_wires(const voleith_gf8_circuit_t *c)
{
    return c->d7_wires;
}

void
voleith_gf8_assert_aes_d7_roundpair(voleith_gf8_circuit_t *c,
                                    const voleith_gf8_wire_id *state_in,
                                    const voleith_gf8_wire_id *s_tilde,
                                    const voleith_gf8_wire_id *k_odd,
                                    unsigned int nst)
{
    if (!c || !state_in || !s_tilde || !k_odd || nst == 0) {
        if (c)
            c->alloc_ok = 0;
        return;
    }

    /* Grow the wire pool by 3*nst ids (state_in, s_tilde, k_odd). */
    size_t need = c->n_aes_d7_wires + (size_t)3 * nst;
    if (need > c->cap_aes_d7_wires) {
        size_t new_cap = c->cap_aes_d7_wires ? c->cap_aes_d7_wires : 64;
        while (new_cap < need)
            new_cap *= 2;
        voleith_gf8_wire_id *p =
            realloc(c->aes_d7_wires, new_cap * sizeof(voleith_gf8_wire_id));
        if (!p) {
            c->alloc_ok = 0;
            return;
        }
        c->aes_d7_wires = p;
        c->cap_aes_d7_wires = new_cap;
    }

    /* Grow the entry table. */
    if (c->n_aes_d7 == c->cap_aes_d7) {
        size_t new_cap = c->cap_aes_d7 ? c->cap_aes_d7 * 2 : 8;
        voleith_gf8_aes_d7_entry_t *p =
            realloc(c->aes_d7_constraints,
                    new_cap * sizeof(voleith_gf8_aes_d7_entry_t));
        if (!p) {
            c->alloc_ok = 0;
            return;
        }
        c->aes_d7_constraints = p;
        c->cap_aes_d7 = new_cap;
    }

    size_t off = c->n_aes_d7_wires;
    for (unsigned int i = 0; i < nst; i++)
        c->aes_d7_wires[off + 0 * nst + i] = state_in[i];
    for (unsigned int i = 0; i < nst; i++)
        c->aes_d7_wires[off + 1 * nst + i] = s_tilde[i];
    for (unsigned int i = 0; i < nst; i++)
        c->aes_d7_wires[off + 2 * nst + i] = k_odd[i];
    c->n_aes_d7_wires += (size_t)3 * nst;

    c->aes_d7_constraints[c->n_aes_d7].wires_off = off;
    c->aes_d7_constraints[c->n_aes_d7].nst = nst;
    c->n_aes_d7++;

    /* The meet-in-the-middle match opens at QuickSilver degree 7. */
    voleith_gf8_circuit_set_max_qs_degree(c, 7u);
}

size_t
voleith_gf8_circuit_aes_d7_count(const voleith_gf8_circuit_t *c)
{
    return c->n_aes_d7;
}

const voleith_gf8_aes_d7_entry_t *
voleith_gf8_circuit_aes_d7_constraints(const voleith_gf8_circuit_t *c)
{
    return c->aes_d7_constraints;
}

const voleith_gf8_wire_id *
voleith_gf8_circuit_aes_d7_wires(const voleith_gf8_circuit_t *c)
{
    return c->aes_d7_wires;
}

void
voleith_gf8_assert_grostl_d7_roundpair(voleith_gf8_circuit_t *c,
                                       const voleith_gf8_wire_id *state_in,
                                       const voleith_gf8_wire_id *s_tilde,
                                       unsigned int nst, unsigned int cols,
                                       const uint8_t shift[8], int is_q,
                                       unsigned int odd_round)
{
    if (!c || !state_in || !s_tilde || !shift || nst == 0 || cols == 0 ||
        (unsigned int)(GROSTL_NORM_ROWS * cols) != nst) {
        if (c)
            c->alloc_ok = 0;
        return;
    }

    /* Grow the wire pool by 2*nst ids (state_in, s_tilde). */
    size_t need = c->n_grostl_d7_wires + (size_t)2 * nst;
    if (need > c->cap_grostl_d7_wires) {
        size_t new_cap = c->cap_grostl_d7_wires ? c->cap_grostl_d7_wires : 256;
        while (new_cap < need)
            new_cap *= 2;
        voleith_gf8_wire_id *p =
            realloc(c->grostl_d7_wires, new_cap * sizeof(voleith_gf8_wire_id));
        if (!p) {
            c->alloc_ok = 0;
            return;
        }
        c->grostl_d7_wires = p;
        c->cap_grostl_d7_wires = new_cap;
    }

    /* Grow the Grostl d7 entry table. */
    if (c->n_grostl_d7 == c->cap_grostl_d7) {
        size_t new_cap = c->cap_grostl_d7 ? c->cap_grostl_d7 * 2 : 8;
        voleith_gf8_grostl_d7_entry_t *p =
            realloc(c->grostl_d7_constraints, new_cap * sizeof(*p));
        if (!p) {
            c->alloc_ok = 0;
            return;
        }
        c->grostl_d7_constraints = p;
        c->cap_grostl_d7 = new_cap;
    }

    size_t off = c->n_grostl_d7_wires;
    for (unsigned int i = 0; i < nst; i++)
        c->grostl_d7_wires[off + 0 * nst + i] = state_in[i];
    for (unsigned int i = 0; i < nst; i++)
        c->grostl_d7_wires[off + 1 * nst + i] = s_tilde[i];
    c->n_grostl_d7_wires += (size_t)2 * nst;

    voleith_gf8_grostl_d7_entry_t *e =
        &c->grostl_d7_constraints[c->n_grostl_d7];
    e->wires_off = off;
    e->nst = nst;
    e->cols = cols;
    for (int r = 0; r < 8; r++)
        e->shift[r] = shift[r];
    e->odd_round = (uint8_t)odd_round;
    e->is_q = is_q ? 1u : 0u;
    c->n_grostl_d7++;

    /* The meet-in-the-middle match opens at QuickSilver degree 7. */
    voleith_gf8_circuit_set_max_qs_degree(c, 7u);
}

size_t
voleith_gf8_circuit_grostl_d7_count(const voleith_gf8_circuit_t *c)
{
    return c->n_grostl_d7;
}

const voleith_gf8_grostl_d7_entry_t *
voleith_gf8_circuit_grostl_d7_constraints(const voleith_gf8_circuit_t *c)
{
    return c->grostl_d7_constraints;
}

const voleith_gf8_wire_id *
voleith_gf8_circuit_grostl_d7_wires(const voleith_gf8_circuit_t *c)
{
    return c->grostl_d7_wires;
}

void
voleith_gf8_assert_syndrome(voleith_gf8_circuit_t *c,
                            const voleith_gf8_wire_id *idx_bit_wires,
                            const voleith_gf8_wire_id *s_bit_wires, uint32_t t,
                            uint32_t idx_bits, uint32_t p, uint32_t n0,
                            const uint8_t *M)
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

    /* Grow the shared syndrome bit pool. */
    if (need > c->cap_syndrome_bits) {
        size_t new_cap = c->cap_syndrome_bits ? c->cap_syndrome_bits : 64;
        while (new_cap < need)
            new_cap *= 2;
        voleith_gf8_wire_id *np =
            realloc(c->syndrome_bits, new_cap * sizeof(voleith_gf8_wire_id));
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
        voleith_gf8_syndrome_entry_t *np =
            realloc(c->syndrome_constraints,
                    new_cap * sizeof(voleith_gf8_syndrome_entry_t));
        if (!np) {
            c->alloc_ok = 0;
            return;
        }
        c->syndrome_constraints = np;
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

    voleith_gf8_syndrome_entry_t *e = &c->syndrome_constraints[c->n_syndrome];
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
voleith_gf8_circuit_syndrome_count(const voleith_gf8_circuit_t *c)
{
    return c->n_syndrome;
}

const voleith_gf8_syndrome_entry_t *
voleith_gf8_circuit_syndrome_constraints(const voleith_gf8_circuit_t *c)
{
    return c->syndrome_constraints;
}

const voleith_gf8_wire_id *
voleith_gf8_circuit_syndrome_bits(const voleith_gf8_circuit_t *c)
{
    return c->syndrome_bits;
}

/* ================================================================
 * Introspection
 * ================================================================ */

size_t
voleith_gf8_circuit_wire_count(const voleith_gf8_circuit_t *c)
{
    return c->n_wires;
}

size_t
voleith_gf8_circuit_witness_count(const voleith_gf8_circuit_t *c)
{
    return c->n_witness;
}

size_t
voleith_gf8_circuit_instance_count(const voleith_gf8_circuit_t *c)
{
    return c->n_instance;
}

size_t
voleith_gf8_circuit_gate_count(const voleith_gf8_circuit_t *c)
{
    /* Gates are the produced (non-input) wires: every XOR, XOR_CONST,
     * LINEAR_MAP, SQUARE, and MUL wire.  The inputs are WITNESS, INSTANCE,
     * and CONST wires. */
    return c->n_wires - c->n_witness - c->n_instance - c->n_const;
}

size_t
voleith_gf8_circuit_mul_count(const voleith_gf8_circuit_t *c)
{
    return c->n_mul;
}

void
voleith_gf8_circuit_set_max_qs_degree(voleith_gf8_circuit_t *c, uint32_t d)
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
voleith_gf8_circuit_qs_degree(const voleith_gf8_circuit_t *c)
{
    /* Baseline degree-2 (MUL gate / assert_product).  Every elevated-degree
     * constraint family folds its degree into the single tracked maximum
     * c->max_qs_degree at registration: an LT constraint of width w contributes
     * w+1, a syndrome constraint contributes idx_bits, and a high-degree assert
     * contributes its declared degree via voleith_gf8_circuit_set_max_qs_degree.
     * d is derived, not transmitted; degree-2-only circuits stay at 2
     * (byte-identical). */
    unsigned int d = 2u;
    if (c->max_qs_degree > d)
        d = c->max_qs_degree;
    return d;
}

size_t
voleith_gf8_circuit_assert_product_count(const voleith_gf8_circuit_t *c)
{
    return c->n_assert_product;
}

size_t
voleith_gf8_circuit_constraint_count(const voleith_gf8_circuit_t *c)
{
    return c->n_constraints;
}

size_t
voleith_gf8_qs_ell(const voleith_gf8_circuit_t *c)
{
    return c->n_witness + c->n_mul;
}

int
voleith_gf8_circuit_ok(const voleith_gf8_circuit_t *c)
{
    return c->alloc_ok;
}

void
voleith_gf8_circuit_fail(voleith_gf8_circuit_t *c)
{
    if (c)
        c->alloc_ok = 0;
}

/* See circuit_public.h. */
void
voleith_gf8_circuit_mark_public(const voleith_gf8_circuit_t *c, uint8_t *bits,
                                size_t from, size_t to)
{
    for (size_t i = from; i < to; i++) {
        const voleith_gf8_wire_entry_t *w = &c->wires[i];
        unsigned int pub = 0;

        switch (w->kind) {
        case VOLEITH_GF8_WIRE_INSTANCE:
        case VOLEITH_GF8_WIRE_CONST:
            pub = 1;
            break;
        case VOLEITH_GF8_WIRE_XOR:
        case VOLEITH_GF8_WIRE_SCALE_INSTANCE: /* b is an instance wire */
            if (w->a < i && w->b < i)
                pub = (bits[w->a >> 3] >> (w->a & 7u)) &
                      (bits[w->b >> 3] >> (w->b & 7u)) & 1u;
            break;
        case VOLEITH_GF8_WIRE_XOR_CONST:
        case VOLEITH_GF8_WIRE_LINEAR_MAP:
        case VOLEITH_GF8_WIRE_SQUARE:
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
gf8_circuit_syndrome_s_public(const voleith_gf8_circuit_t *c)
{
    uint8_t *bits = calloc((c->n_wires + 7u) / 8u + 1u, 1);
    int rc = 0;

    if (bits == NULL)
        return -1;
    voleith_gf8_circuit_mark_public(c, bits, 0, c->n_wires);
    for (size_t i = 0; i < c->n_syndrome && rc == 0; i++) {
        const voleith_gf8_syndrome_entry_t *sy = &c->syndrome_constraints[i];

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
 * voleith_gf8_circuit_validate in gf8_circuit.h): the prover
 * and the verifier use the whole value of such a wire in a relation that is
 * the less-than or the syndrome relation only over 0 and 1.  A wire is a bit
 * by construction when it is
 *   - a constant 0 or 1,
 *   - a linear map whose rows other than row 0 are zero (one output bit),
 *   - a wire w with the constraint w * w = w (voleith_gf8_assert_product(c,
 *     w, w, w)), whatever its kind,
 *   - the XOR, the product or the square of such wires, or the XOR of one
 *     with a constant 0 or 1.
 * A witness or an instance wire is one only with the product constraint.
 * Runs after the wire table, the constraints and the entries have been
 * checked.  Returns 0, or -1 for an operand that is not such a wire or a
 * failed allocation.
 */
static int
gf8_circuit_operands_are_bits(const voleith_gf8_circuit_t *c)
{
    size_t n = c->n_wires;
    uint8_t *bits = calloc((n + 7u) / 8u + 1u, 1);
    int rc = 0;

    if (bits == NULL)
        return -1;
    for (size_t i = 0; i < c->n_constraints; i++) {
        const voleith_gf8_constraint_entry_t *con = &c->constraints[i];

        if (con->kind == VOLEITH_GF8_CONSTRAINT_PRODUCT && con->a == con->b &&
            con->b == con->c)
            bits[con->a >> 3] |= (uint8_t)(1u << (con->a & 7u));
    }
    for (size_t i = 0; i < n; i++) {
        const voleith_gf8_wire_entry_t *w = &c->wires[i];
        unsigned int bit = 0, rest = 0;

        switch (w->kind) {
        case VOLEITH_GF8_WIRE_CONST:
            bit = w->const_val <= 1u;
            break;
        case VOLEITH_GF8_WIRE_LINEAR_MAP:
            for (unsigned int r = 1; r < 8u; r++)
                rest |= w->matrix[r];
            bit = rest == 0u;
            break;
        case VOLEITH_GF8_WIRE_XOR:
        case VOLEITH_GF8_WIRE_MUL:
            bit = (bits[w->a >> 3] >> (w->a & 7u)) &
                  (bits[w->b >> 3] >> (w->b & 7u)) & 1u;
            break;
        case VOLEITH_GF8_WIRE_XOR_CONST:
            bit = (bits[w->a >> 3] >> (w->a & 7u)) & (w->const_val <= 1u) & 1u;
            break;
        case VOLEITH_GF8_WIRE_SQUARE:
            bit = (bits[w->a >> 3] >> (w->a & 7u)) & 1u;
            break;
        default: /* witness, instance, scale by an instance wire */
            break;
        }
        bits[i >> 3] |= (uint8_t)(bit << (i & 7u));
    }
    for (size_t i = 0; i < c->n_lt && rc == 0; i++) {
        const voleith_gf8_lt_entry_t *lt = &c->lt_constraints[i];

        for (size_t j = 0; j < (size_t)2 * lt->width; j++) {
            size_t w = c->lt_bits[lt->bits_off + j];

            if (!((bits[w >> 3] >> (w & 7u)) & 1u)) {
                rc = -1;
                break;
            }
        }
    }
    for (size_t i = 0; i < c->n_syndrome && rc == 0; i++) {
        const voleith_gf8_syndrome_entry_t *sy = &c->syndrome_constraints[i];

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
voleith_gf8_circuit_validate(const voleith_gf8_circuit_t *c)
{
    if (!c)
        return -1;
    size_t n = c->n_wires;
    for (size_t i = 0; i < n; i++) {
        const voleith_gf8_wire_entry_t *w = &c->wires[i];
        switch (w->kind) {
        case VOLEITH_GF8_WIRE_WITNESS:
        case VOLEITH_GF8_WIRE_INSTANCE:
        case VOLEITH_GF8_WIRE_CONST:
            break;
        case VOLEITH_GF8_WIRE_XOR:
        case VOLEITH_GF8_WIRE_MUL:
            if (w->a >= i || w->b >= i)
                return -1;
            break;
        case VOLEITH_GF8_WIRE_SCALE_INSTANCE:
            /* Re-check operand kind: b must be an instance wire, so a forged
             * blob cannot smuggle a witness operand through the free path. */
            if (w->a >= i || w->b >= i ||
                c->wires[w->b].kind != VOLEITH_GF8_WIRE_INSTANCE)
                return -1;
            break;
        case VOLEITH_GF8_WIRE_XOR_CONST:
        case VOLEITH_GF8_WIRE_LINEAR_MAP:
        case VOLEITH_GF8_WIRE_SQUARE:
            if (w->a >= i)
                return -1;
            break;
        }
    }
    for (size_t i = 0; i < c->n_constraints; i++) {
        const voleith_gf8_constraint_entry_t *con = &c->constraints[i];
        switch (con->kind) {
        case VOLEITH_GF8_CONSTRAINT_ZERO:
            if (con->a >= n)
                return -1;
            break;
        case VOLEITH_GF8_CONSTRAINT_EQUAL:
            if (con->a >= n || con->b >= n)
                return -1;
            break;
        case VOLEITH_GF8_CONSTRAINT_PRODUCT:
            if (con->a >= n || con->b >= n || con->c >= n)
                return -1;
            break;
        case VOLEITH_GF8_CONSTRAINT_PRODUCT3:
            if (con->a >= n || con->b >= n || con->c >= n || con->d >= n)
                return -1;
            break;
        }
    }
    for (size_t i = 0; i < c->n_lt; i++) {
        const voleith_gf8_lt_entry_t *lt = &c->lt_constraints[i];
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
        const voleith_gf8_syndrome_entry_t *sy = &c->syndrome_constraints[i];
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
    if (c->n_syndrome > 0 && gf8_circuit_syndrome_s_public(c) != 0)
        return -1;
    if ((c->n_lt > 0 || c->n_syndrome > 0) &&
        gf8_circuit_operands_are_bits(c) != 0)
        return -1;
    for (size_t i = 0; i < c->n_norm; i++) {
        const voleith_gf8_norm_entry_t *nm = &c->norm_constraints[i];
        size_t cnt = (size_t)4 * nm->nst;
        /* An AES state: the evaluator indexes 16 bytes whatever nst
         * says. */
        if (nm->nst != 16u || nm->wires_off + cnt > c->n_norm_wires)
            return -1;
        for (size_t j = 0; j < cnt; j++)
            if (c->norm_wires[nm->wires_off + j] >= n)
                return -1;
    }
    for (size_t i = 0; i < c->n_grostl_norm; i++) {
        const voleith_gf8_grostl_norm_entry_t *nm =
            &c->grostl_norm_constraints[i];
        size_t cnt = (size_t)3 * nm->nst;
        if (nm->nst == 0 || nm->nst > GROSTL_NORM_MAX_STATE || nm->cols == 0 ||
            nm->cols > GROSTL_NORM_MAX_COLS ||
            (size_t)(GROSTL_NORM_ROWS * nm->cols) != nm->nst ||
            nm->wires_off + cnt > c->n_grostl_norm_wires)
            return -1;
        for (size_t j = 0; j < cnt; j++)
            if (c->grostl_norm_wires[nm->wires_off + j] >= n)
                return -1;
    }
    for (size_t i = 0; i < c->n_d7; i++) {
        const voleith_gf8_d7_entry_t *d7 = &c->d7_constraints[i];
        size_t cnt = (size_t)2 * d7->nst;
        if (d7->nst == 0 || d7->wires_off + cnt > c->n_d7_wires)
            return -1;
        for (size_t j = 0; j < cnt; j++)
            if (c->d7_wires[d7->wires_off + j] >= n)
                return -1;
    }
    for (size_t i = 0; i < c->n_aes_d7; i++) {
        const voleith_gf8_aes_d7_entry_t *a = &c->aes_d7_constraints[i];
        size_t cnt = (size_t)3 * a->nst;
        if (a->nst != 16u || a->wires_off + cnt > c->n_aes_d7_wires)
            return -1;
        for (size_t j = 0; j < cnt; j++)
            if (c->aes_d7_wires[a->wires_off + j] >= n)
                return -1;
    }
    for (size_t i = 0; i < c->n_grostl_d7; i++) {
        const voleith_gf8_grostl_d7_entry_t *a = &c->grostl_d7_constraints[i];
        size_t cnt = (size_t)2 * a->nst;
        if (a->nst == 0 || a->nst > GROSTL_NORM_MAX_STATE || a->cols == 0 ||
            a->cols > GROSTL_NORM_MAX_COLS ||
            (size_t)(GROSTL_NORM_ROWS * a->cols) != a->nst ||
            a->wires_off + cnt > c->n_grostl_d7_wires)
            return -1;
        for (size_t j = 0; j < cnt; j++)
            if (c->grostl_d7_wires[a->wires_off + j] >= n)
                return -1;
    }
    return 0;
}

const voleith_gf8_wire_entry_t *
voleith_gf8_circuit_wires(const voleith_gf8_circuit_t *c)
{
    return c->wires;
}

const voleith_gf8_constraint_entry_t *
voleith_gf8_circuit_constraints(const voleith_gf8_circuit_t *c)
{
    return c->constraints;
}

/* ================================================================
 * Evaluation
 * ================================================================ */

/* Forward AES S-box of one byte via the d7 construction (conjugate product
 * x^254 then the GF8_NORM_AFFINE_C affine) -- the clear-domain collapse of
 * gf8p_d7_sbox_line / ZK.SBoxEval. */
static uint8_t
gf8_d7_sbox_byte(uint8_t x)
{
    uint8_t conj = x, z = 1;
    for (int j = 1; j <= 7; j++) {
        conj = apply_linear_map(GF8_NORM_SQ, conj); /* x^(2^j) */
        z = voleith_gf8_mul(z, conj);               /* z = x^254 */
    }
    uint8_t acc = GF8_NORM_AFFINE_C[8], zc = z;
    acc ^= voleith_gf8_mul(GF8_NORM_AFFINE_C[0], zc);
    for (int k = 1; k < 8; k++) {
        zc = apply_linear_map(GF8_NORM_SQ, zc);
        acc ^= voleith_gf8_mul(GF8_NORM_AFFINE_C[k], zc);
    }
    return acc;
}

/* Inverse AES S-box of one byte: inverse affine (GF8_NORM_INV_AFFINE on y^0x63)
 * then x^254 -- the clear-domain collapse of ZK.InverseSBoxEval. */
static uint8_t
gf8_d7_invsbox_byte(uint8_t y)
{
    uint8_t s = apply_linear_map(GF8_NORM_INV_AFFINE, (uint8_t)(y ^ 0x63u));
    uint8_t conj = s, z = 1;
    for (int j = 1; j <= 7; j++) {
        conj = apply_linear_map(GF8_NORM_SQ, conj);
        z = voleith_gf8_mul(z, conj);
    }
    return z;
}

VOLEITH_SECRET_BODY static int
voleith_gf8_circuit_eval_body(const voleith_gf8_circuit_t *c,
                              const uint8_t *witness, const uint8_t *instance,
                              uint8_t *wire_vals)
{
    voleith_builder_enter();
    if (!c || !wire_vals)
        return -1;

    size_t witness_idx = 0;
    size_t instance_idx = 0;

    for (size_t i = 0; i < c->n_wires; i++) {
        const voleith_gf8_wire_entry_t *w = &c->wires[i];
        uint8_t val = 0;

        switch (w->kind) {
        case VOLEITH_GF8_WIRE_WITNESS:
            val = witness ? witness[witness_idx++] : 0;
            break;
        case VOLEITH_GF8_WIRE_INSTANCE:
            val = instance ? instance[instance_idx++] : 0;
            break;
        case VOLEITH_GF8_WIRE_CONST:
            val = w->const_val;
            break;
        case VOLEITH_GF8_WIRE_XOR:
            val = wire_vals[w->a] ^ wire_vals[w->b];
            break;
        case VOLEITH_GF8_WIRE_XOR_CONST:
            val = wire_vals[w->a] ^ w->const_val;
            break;
        case VOLEITH_GF8_WIRE_LINEAR_MAP:
            val = apply_linear_map(w->matrix, wire_vals[w->a]);
            break;
        case VOLEITH_GF8_WIRE_SQUARE:
            val = apply_linear_map(GF8_SQUARE_MATRIX, wire_vals[w->a]);
            break;
        case VOLEITH_GF8_WIRE_MUL:
        case VOLEITH_GF8_WIRE_SCALE_INSTANCE:
            val = voleith_gf8_mul(wire_vals[w->a], wire_vals[w->b]);
            break;
        }

        wire_vals[i] = val;
    }

    /* Returns 1 if all constraints satisfied, 0 if any violated, -1 on error. */
    return voleith_gf8_circuit_check_constraints(c, wire_vals);
}

/* Public entry of the body above; the stack it used is wiped on the way
 * out (core/stack_scrub.h). */
int
voleith_gf8_circuit_eval(const voleith_gf8_circuit_t *c, const uint8_t *witness,
                         const uint8_t *instance, uint8_t *wire_vals)
{
    int rc;

    rc = voleith_gf8_circuit_eval_body(c, witness, instance, wire_vals);
    voleith_builder_leave();
    return rc;
}

/*
 * One syndrome entry on the wire values: decode the t indexes (most
 * significant bit first) and the p syndrome bits, then check s = M * e^T
 * (syndrome_eval.h).  The indexes are the secret error positions; the
 * decoding reads wires in a public order and the check does not branch on
 * them.  A syndrome wire is public (the validator requires it) and enters
 * the prover's and the verifier's relation with its whole value, so a value
 * other than 0x00 or 0x01 is not a syndrome bit and the entry does not hold.
 * Returns 1 if the entry holds, 0 if it does not, -1 if an allocation
 * failed.
 */
static int
gf8_syndrome_entry_eval(const voleith_gf8_syndrome_entry_t *sy,
                        const voleith_gf8_wire_id *idx,
                        const voleith_gf8_wire_id *s_wires,
                        const uint8_t *wire_vals)
{
    size_t block_bytes = ((size_t)sy->p + 7u) / 8u;
    uint32_t *g = calloc(sy->t, sizeof(uint32_t));
    uint8_t *s = calloc(block_bytes, 1);
    unsigned int s_high = 0, idx_high = 0;
    int rc = -1;

    if (g == NULL || s == NULL)
        goto out;
    for (uint32_t k = 0; k < sy->t; k++) {
        const voleith_gf8_wire_id *kb = idx + (size_t)k * sy->idx_bits;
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

/*
 * Returns 1 if every constraint holds for wire_vals, 0 if any is violated,
 * -1 if the check of a syndrome entry could not allocate.  The arguments are
 * not checked for NULL (voleith_gf8_circuit_eval does that).
 */
VOLEITH_SECRET_BODY static int
voleith_gf8_circuit_check_constraints_body(const voleith_gf8_circuit_t *c,
                                           const uint8_t *wire_vals)
{
    voleith_builder_enter();
    /*
     * Every constraint is checked and the failures are ORed into `bad`: the
     * place of the first constraint (and, in an S-box entry, the first state
     * byte) a witness violates is a property of the witness, so the function
     * does not return there.  The returns that remain are on the circuit's
     * public shape and on an allocation failure.
     */
    unsigned int bad = 0;

    for (size_t i = 0; i < c->n_constraints; i++) {
        const voleith_gf8_constraint_entry_t *con = &c->constraints[i];
        switch (con->kind) {
        case VOLEITH_GF8_CONSTRAINT_ZERO:
            bad |= wire_vals[con->a];
            break;
        case VOLEITH_GF8_CONSTRAINT_EQUAL:
            bad |= (unsigned int)(wire_vals[con->a] ^ wire_vals[con->b]);
            break;
        case VOLEITH_GF8_CONSTRAINT_PRODUCT: {
            uint8_t prod =
                voleith_gf8_mul(wire_vals[con->a], wire_vals[con->b]);
            bad |= (unsigned int)(prod ^ wire_vals[con->c]);
            break;
        }
        case VOLEITH_GF8_CONSTRAINT_PRODUCT3: {
            uint8_t prod = voleith_gf8_mul(
                voleith_gf8_mul(wire_vals[con->a], wire_vals[con->b]),
                wire_vals[con->c]);
            bad |= (unsigned int)(prod ^ wire_vals[con->d]);
            break;
        }
        }
    }
    /*
     * Less-than: value(A) < value(B), MSB-first bit wires (each 0x00/0x01).
     * Every bit pair is read: the position of the first difference is a
     * property of the witness, so the loop does not stop there.
     */
    for (size_t i = 0; i < c->n_lt; i++) {
        const voleith_gf8_lt_entry_t *lt = &c->lt_constraints[i];
        const voleith_gf8_wire_id *bits = c->lt_bits + lt->bits_off;
        unsigned int lt_holds = 0, seen = 0; /* A < B ? */
        unsigned int high = 0;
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
        const voleith_gf8_syndrome_entry_t *sy = &c->syndrome_constraints[i];
        int r =
            gf8_syndrome_entry_eval(sy, c->syndrome_bits + sy->idx_off,
                                    c->syndrome_bits + sy->s_off, wire_vals);

        /* An allocation failure is no property of the witness. */
        if (r < 0)
            return -1;
        bad |= (unsigned int)r ^ 1u;
    }
    /*
     * AES norm round-pairs: cleartext check of the two folded relations.  Mirror
     * of the prover/verifier accumulate at byte level (all Delta-coefficients
     * collapse to the plain value).  For each state byte: reconstruct the even
     * round S-box output st_b (b=0,1) via the conjugate-domain affine, forward
     * ShiftRows/MixColumns/AddRoundKey, recover the odd round S-box input s from
     * the committed reset state, and require s_sq*st0 == s and s*st1 == st0.
     */
    for (size_t e = 0; e < c->n_norm; e++) {
        const voleith_gf8_norm_entry_t *nm = &c->norm_constraints[e];
        unsigned int nst = nm->nst;
        if (nst == 0 || nst > 16u)
            return 0;
        const voleith_gf8_wire_id *state_in =
            c->norm_wires + nm->wires_off + 0 * nst;
        const voleith_gf8_wire_id *norm_c =
            c->norm_wires + nm->wires_off + 1 * nst;
        const voleith_gf8_wire_id *s_tilde =
            c->norm_wires + nm->wires_off + 2 * nst;
        const voleith_gf8_wire_id *k0 = c->norm_wires + nm->wires_off + 3 * nst;

        uint8_t Csq[9];
        for (int k = 0; k < 9; k++)
            Csq[k] = apply_linear_map(GF8_NORM_SQ, GF8_NORM_AFFINE_C[k]);

        uint8_t stpre[2][16], sr[2][16], st[2][16];
        for (unsigned int i = 0; i < nst; i++) {
            uint8_t conj[8], y[4];
            conj[0] = wire_vals[state_in[i]];
            for (int j = 1; j < 8; j++)
                conj[j] = apply_linear_map(GF8_NORM_SQ, conj[j - 1]);
            y[0] = wire_vals[norm_c[i]];
            for (int k = 1; k < 4; k++)
                y[k] = apply_linear_map(GF8_NORM_SQ, y[k - 1]);
            for (int b = 0; b < 2; b++) {
                unsigned int t = (unsigned int)b;
                const uint8_t *Cb = b ? Csq : GF8_NORM_AFFINE_C;
                uint8_t acc = 0;
                for (unsigned int cidx = 0; cidx < 8; cidx++) {
                    unsigned int comp = (cidx + t) % 8u;
                    uint8_t sd =
                        voleith_gf8_mul(conj[(comp + 4u) % 8u], y[comp % 4u]);
                    acc ^= voleith_gf8_mul(Cb[cidx], sd);
                }
                stpre[b][i] = (uint8_t)(acc ^ Cb[8]);
            }
        }
        for (int b = 0; b < 2; b++)
            for (unsigned int i = 0; i < nst; i++)
                sr[b][i] = stpre[b][GF8_NORM_SHIFTROWS[i]];
        for (int b = 0; b < 2; b++) {
            uint8_t v2 = b ? 0x04 : 0x02, v3 = b ? 0x05 : 0x03;
            for (unsigned int col = 0; col * 4u < nst; col++) {
                unsigned int i0 = 4 * col, i1 = i0 + 1, i2 = i0 + 2,
                             i3 = i0 + 3;
                uint8_t a0 = sr[b][i0], a1 = sr[b][i1], a2 = sr[b][i2],
                        a3 = sr[b][i3];
                st[b][i0] = (uint8_t)(voleith_gf8_mul(v2, a0) ^
                                      voleith_gf8_mul(v3, a1) ^ a2 ^ a3);
                st[b][i1] = (uint8_t)(a0 ^ voleith_gf8_mul(v2, a1) ^
                                      voleith_gf8_mul(v3, a2) ^ a3);
                st[b][i2] = (uint8_t)(a0 ^ a1 ^ voleith_gf8_mul(v2, a2) ^
                                      voleith_gf8_mul(v3, a3));
                st[b][i3] = (uint8_t)(voleith_gf8_mul(v3, a0) ^ a1 ^ a2 ^
                                      voleith_gf8_mul(v2, a3));
            }
        }
        for (unsigned int i = 0; i < nst; i++) {
            uint8_t kk = wire_vals[k0[i]];
            st[0][i] ^= kk;
            st[1][i] ^= voleith_gf8_mul(kk, kk);
        }
        for (unsigned int i = 0; i < nst; i++) {
            voleith_gf8_wire_id sw = s_tilde[GF8_NORM_INV_SHIFTROWS[i]];
            uint8_t sv = apply_linear_map(GF8_NORM_INV_AFFINE,
                                          (uint8_t)(wire_vals[sw] ^ 0x63));
            uint8_t ssq = voleith_gf8_mul(sv, sv);
            bad |= (unsigned int)(voleith_gf8_mul(ssq, st[0][i]) ^ sv);
            bad |= (unsigned int)(voleith_gf8_mul(sv, st[1][i]) ^ st[0][i]);
        }
    }
    /*
     * Grostl norm round-pairs: cleartext check (byte-level mirror of the
     * prover/verifier accumulate, same two folded relations as the AES norm
     * path).  Differs only in the linear layer: ShiftBytes + MixBytes and a
     * public odd-round AddRoundConstant in place of the secret round key.
     */
    for (size_t e = 0; e < c->n_grostl_norm; e++) {
        const voleith_gf8_grostl_norm_entry_t *nm =
            &c->grostl_norm_constraints[e];
        unsigned int nst = nm->nst, cols = nm->cols;
        if (nst == 0 || nst > GROSTL_NORM_MAX_STATE)
            return 0;
        const voleith_gf8_wire_id *state_in =
            c->grostl_norm_wires + nm->wires_off + 0 * nst;
        const voleith_gf8_wire_id *norm_c =
            c->grostl_norm_wires + nm->wires_off + 1 * nst;
        const voleith_gf8_wire_id *s_tilde =
            c->grostl_norm_wires + nm->wires_off + 2 * nst;

        uint8_t fwd[GROSTL_NORM_MAX_STATE], inv[GROSTL_NORM_MAX_STATE];
        uint8_t rc[GROSTL_NORM_MAX_STATE];
        grostl_norm_build_shift(cols, nm->shift, fwd, inv);
        grostl_norm_round_const(nm->is_q, cols, nm->odd_round, rc);

        uint8_t Csq[9];
        for (int k = 0; k < 9; k++)
            Csq[k] = apply_linear_map(GF8_NORM_SQ, GF8_NORM_AFFINE_C[k]);

        uint8_t stpre[2][GROSTL_NORM_MAX_STATE], sr[2][GROSTL_NORM_MAX_STATE];
        uint8_t st[2][GROSTL_NORM_MAX_STATE];
        for (unsigned int i = 0; i < nst; i++) {
            uint8_t conj[8], y[4];
            conj[0] = wire_vals[state_in[i]];
            for (int j = 1; j < 8; j++)
                conj[j] = apply_linear_map(GF8_NORM_SQ, conj[j - 1]);
            y[0] = wire_vals[norm_c[i]];
            for (int k = 1; k < 4; k++)
                y[k] = apply_linear_map(GF8_NORM_SQ, y[k - 1]);
            for (int b = 0; b < 2; b++) {
                unsigned int t = (unsigned int)b;
                const uint8_t *Cb = b ? Csq : GF8_NORM_AFFINE_C;
                uint8_t acc = 0;
                for (unsigned int cidx = 0; cidx < 8; cidx++) {
                    unsigned int comp = (cidx + t) % 8u;
                    uint8_t sd =
                        voleith_gf8_mul(conj[(comp + 4u) % 8u], y[comp % 4u]);
                    acc ^= voleith_gf8_mul(Cb[cidx], sd);
                }
                stpre[b][i] = (uint8_t)(acc ^ Cb[8]);
            }
        }
        /* ShiftBytes. */
        for (int b = 0; b < 2; b++)
            for (unsigned int i = 0; i < nst; i++)
                sr[b][i] = stpre[b][fwd[i]];
        /* MixBytes: per 8-byte column, out row r = sum_j MIX[r][j]*in[j];
         * b=1 squares each multiplier. */
        for (int b = 0; b < 2; b++) {
            for (unsigned int col = 0; col < cols; col++) {
                for (unsigned int r = 0; r < GROSTL_NORM_ROWS; r++) {
                    uint8_t acc = 0;
                    for (unsigned int j = 0; j < GROSTL_NORM_ROWS; j++) {
                        uint8_t mul = GROSTL_NORM_MIX[r][j];
                        if (b)
                            mul = apply_linear_map(GF8_NORM_SQ, mul);
                        acc ^= voleith_gf8_mul(
                            mul, sr[b][j + GROSTL_NORM_ROWS * col]);
                    }
                    st[b][r + GROSTL_NORM_ROWS * col] = acc;
                }
            }
        }
        /* Odd-round public AddRoundConstant (b=1 squares it). */
        for (unsigned int i = 0; i < nst; i++) {
            st[0][i] ^= rc[i];
            st[1][i] ^= apply_linear_map(GF8_NORM_SQ, rc[i]);
        }
        for (unsigned int i = 0; i < nst; i++) {
            voleith_gf8_wire_id sw = s_tilde[inv[i]];
            uint8_t sv = apply_linear_map(GF8_NORM_INV_AFFINE,
                                          (uint8_t)(wire_vals[sw] ^ 0x63));
            uint8_t ssq = voleith_gf8_mul(sv, sv);
            bad |= (unsigned int)(voleith_gf8_mul(ssq, st[0][i]) ^ sv);
            bad |= (unsigned int)(voleith_gf8_mul(sv, st[1][i]) ^ st[0][i]);
        }
    }
    /*
     * degree-7 S-box evals: cleartext check of out[i] == Sbox(in[i]), the
     * byte-level collapse of the prover/verifier d7 accumulate.  S-box output
     * is the conjugate product z = in^254 (6 muls over the Frobenius conjugates)
     * mapped through the AES affine linearized polynomial GF8_NORM_AFFINE_C.
     */
    for (size_t e = 0; e < c->n_d7; e++) {
        const voleith_gf8_d7_entry_t *d7 = &c->d7_constraints[e];
        unsigned int nst = d7->nst;
        const voleith_gf8_wire_id *in = c->d7_wires + d7->wires_off + 0 * nst;
        const voleith_gf8_wire_id *out = c->d7_wires + d7->wires_off + 1 * nst;

        for (unsigned int i = 0; i < nst; i++)
            bad |= (unsigned int)(wire_vals[out[i]] ^
                                  gf8_d7_sbox_byte(wire_vals[in[i]]));
    }
    /*
     * AES degree-7 meet-in-the-middle round pairs: cleartext check of the
     * uniform match b_i == st_i, where st = AddRoundKey(MixColumns(ShiftRows(
     * SubBytes(state_in))), k_odd) and b = InverseSBox(InverseShiftRows(
     * s_tilde)).  Byte-level collapse of the prover/verifier accumulate.
     */
    for (size_t e = 0; e < c->n_aes_d7; e++) {
        const voleith_gf8_aes_d7_entry_t *a = &c->aes_d7_constraints[e];
        unsigned int nst = a->nst;
        if (nst != 16u)
            return 0;
        const voleith_gf8_wire_id *state_in =
            c->aes_d7_wires + a->wires_off + 0 * nst;
        const voleith_gf8_wire_id *s_tilde =
            c->aes_d7_wires + a->wires_off + 1 * nst;
        const voleith_gf8_wire_id *k_odd =
            c->aes_d7_wires + a->wires_off + 2 * nst;

        /* Forward: SubBytes, ShiftRows, MixColumns, AddRoundKey(k_odd). */
        uint8_t so[16], sr[16], st[16];
        for (unsigned int i = 0; i < 16; i++)
            so[i] = gf8_d7_sbox_byte(wire_vals[state_in[i]]);
        for (unsigned int i = 0; i < 16; i++)
            sr[i] = so[GF8_NORM_SHIFTROWS[i]];
        for (unsigned int col = 0; col < 4; col++) {
            unsigned int i0 = 4 * col, i1 = i0 + 1, i2 = i0 + 2, i3 = i0 + 3;
            uint8_t a0 = sr[i0], a1 = sr[i1], a2 = sr[i2], a3 = sr[i3];
            st[i0] = (uint8_t)(voleith_gf8_mul(2, a0) ^ voleith_gf8_mul(3, a1) ^
                               a2 ^ a3);
            st[i1] = (uint8_t)(a0 ^ voleith_gf8_mul(2, a1) ^
                               voleith_gf8_mul(3, a2) ^ a3);
            st[i2] = (uint8_t)(a0 ^ a1 ^ voleith_gf8_mul(2, a2) ^
                               voleith_gf8_mul(3, a3));
            st[i3] = (uint8_t)(voleith_gf8_mul(3, a0) ^ a1 ^ a2 ^
                               voleith_gf8_mul(2, a3));
        }
        for (unsigned int i = 0; i < 16; i++)
            st[i] ^= wire_vals[k_odd[i]];

        /* Backward: InverseShiftRows then InverseSBox; require b == st. */
        for (unsigned int i = 0; i < 16; i++) {
            uint8_t iss = wire_vals[s_tilde[GF8_NORM_INV_SHIFTROWS[i]]];
            bad |= (unsigned int)(gf8_d7_invsbox_byte(iss) ^ st[i]);
        }
    }
    /*
     * Grostl degree-7 meet-in-the-middle round pairs: cleartext check of the
     * uniform match b_i == st_i, where st = AddRoundConstant_odd(MixBytes(
     * ShiftBytes(SubBytes(state_in)))) and b = InverseSBox(InverseShiftBytes(
     * s_tilde)).  Byte-level collapse of the prover/verifier accumulate; the
     * Grostl sibling of the AES d7 loop above with Grostl's linear layer and a
     * public AddRoundConstant (no round key).
     */
    for (size_t e = 0; e < c->n_grostl_d7; e++) {
        const voleith_gf8_grostl_d7_entry_t *a = &c->grostl_d7_constraints[e];
        unsigned int nst = a->nst, cols = a->cols;
        if (nst == 0 || nst > GROSTL_NORM_MAX_STATE)
            return 0;
        const voleith_gf8_wire_id *state_in =
            c->grostl_d7_wires + a->wires_off + 0 * nst;
        const voleith_gf8_wire_id *s_tilde =
            c->grostl_d7_wires + a->wires_off + 1 * nst;

        uint8_t fwd[GROSTL_NORM_MAX_STATE], inv[GROSTL_NORM_MAX_STATE];
        uint8_t rc[GROSTL_NORM_MAX_STATE];
        grostl_norm_build_shift(cols, a->shift, fwd, inv);
        grostl_norm_round_const(a->is_q, cols, a->odd_round, rc);

        /* Forward: SubBytes, ShiftBytes, MixBytes, odd AddRoundConstant. */
        uint8_t so[GROSTL_NORM_MAX_STATE], sr[GROSTL_NORM_MAX_STATE];
        uint8_t st[GROSTL_NORM_MAX_STATE];
        for (unsigned int i = 0; i < nst; i++)
            so[i] = gf8_d7_sbox_byte(wire_vals[state_in[i]]);
        for (unsigned int i = 0; i < nst; i++)
            sr[i] = so[fwd[i]];
        for (unsigned int col = 0; col < cols; col++) {
            for (unsigned int r = 0; r < GROSTL_NORM_ROWS; r++) {
                uint8_t acc = 0;
                for (unsigned int j = 0; j < GROSTL_NORM_ROWS; j++)
                    acc ^= voleith_gf8_mul(GROSTL_NORM_MIX[r][j],
                                           sr[j + GROSTL_NORM_ROWS * col]);
                st[r + GROSTL_NORM_ROWS * col] = acc;
            }
        }
        for (unsigned int i = 0; i < nst; i++)
            st[i] ^= rc[i];

        /* Backward: InverseShiftBytes then InverseSBox; require b == st. */
        for (unsigned int i = 0; i < nst; i++) {
            uint8_t iss = wire_vals[s_tilde[inv[i]]];
            bad |= (unsigned int)(gf8_d7_invsbox_byte(iss) ^ st[i]);
        }
    }
    return bad == 0u;
}

/* Public entry of the body above; the stack it used is wiped on the way
 * out (core/stack_scrub.h). */
int
voleith_gf8_circuit_check_constraints(const voleith_gf8_circuit_t *c,
                                      const uint8_t *wire_vals)
{
    int rc;

    rc = voleith_gf8_circuit_check_constraints_body(c, wire_vals);
    voleith_builder_leave();
    return rc;
}
