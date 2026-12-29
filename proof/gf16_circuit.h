/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * gf16_circuit.h - GF(2^16) element-level circuit definition API
 *
 * The GF(2^16) counterpart to gf8_circuit.h.  Each wire carries a single
 * GF(2^16) element (a voleith_gf16_t) rather than a byte, and one VOLE slot
 * is consumed per GF(2^16) multiplication (add_mul); all GF(2)-linear
 * operations (XOR, squaring, linear maps) are free.
 *
 * This is the native proving field for standalone RLNC membership (the
 * coefficient field is GF(2^16); see docs/ERASURE_CODES_DESIGN.md), avoiding
 * the 3x mul-gate cost a GF(2^8)^2 tower would impose on a verify path that
 * is linear in circuit size.
 *
 * VOLE slot layout (identical structure to gf8, element width doubled):
 *   Slots  0 .. n_witness-1       witness elements, in declaration order
 *   Slots  n_witness .. ell-1     add_mul gate outputs, in gate order
 *   (ell = n_witness + n_mul)
 *
 * Wire IDs are sequential non-negative integers assigned in creation order,
 * so the wire table is always in topological order.
 */

#ifndef VOLEITH_GF16_CIRCUIT_H
#define VOLEITH_GF16_CIRCUIT_H

#include <stdint.h>
#include <stddef.h>

#include "../core/field16.h"

/* Wire identifier - index into the circuit's wire table */
typedef uint32_t voleith_gf16_wire_id;

/* Sentinel for "no wire" / invalid wire */
#define VOLEITH_GF16_WIRE_ID_INVALID UINT32_MAX

/*
 * Wire kinds - determines how the wire's GF(2^16) value is computed.
 * Operations marked "free" cost zero VOLE slots because they are
 * GF(2)-linear: their VOLE tags are derived from input tags.  MUL wires
 * cost one VOLE slot each (the QuickSilver multiplication check).
 */
typedef enum {
    VOLEITH_GF16_WIRE_WITNESS, /* private input: GF(2^16) element from witness */
    VOLEITH_GF16_WIRE_INSTANCE, /* public input:  GF(2^16) element from instance */
    VOLEITH_GF16_WIRE_CONST,    /* constant element; value in const_val */
    VOLEITH_GF16_WIRE_XOR, /* output = a XOR b          (free: GF(2)-linear) */
    VOLEITH_GF16_WIRE_XOR_CONST, /* output = a XOR const_val  (free: GF(2)-linear) */
    VOLEITH_GF16_WIRE_LINEAR_MAP, /* output = M.a for 16x16 GF(2) matrix M (free) */
    VOLEITH_GF16_WIRE_SQUARE, /* output = a^2 = Frobenius(a) (free: GF(2)-linear) */
    VOLEITH_GF16_WIRE_MUL, /* output = a . b in GF(2^16)  (costs one VOLE slot) */
} voleith_gf16_wire_kind_t;

/*
 * A single wire entry.
 *
 * For primary inputs (WITNESS/INSTANCE/CONST) the input wire fields are
 * unused (VOLEITH_GF16_WIRE_ID_INVALID).  For unary gates (LINEAR_MAP, SQUARE,
 * XOR_CONST) a holds the input, b is VOLEITH_GF16_WIRE_ID_INVALID.  For binary gates
 * (XOR, MUL) both a and b hold input wire IDs.
 *
 * const_val: for CONST and XOR_CONST, the embedded constant element.
 * matrix:    for LINEAR_MAP, the 16x16 GF(2) matrix stored row-major.  Row i
 *            is matrix[i] (a uint16_t); bit j of matrix[i] is the (i,j) entry.
 *            Output bit i = parity(matrix[i] & a_bits).
 */
typedef struct {
    voleith_gf16_wire_kind_t kind;
    voleith_gf16_wire_id
        a; /* first input wire, or VOLEITH_GF16_WIRE_ID_INVALID */
    voleith_gf16_wire_id
        b;              /* second input wire, or VOLEITH_GF16_WIRE_ID_INVALID */
    uint16_t const_val; /* for CONST and XOR_CONST */
    uint16_t matrix[16]; /* for LINEAR_MAP: row i of the 16x16 GF(2) matrix */
} voleith_gf16_wire_entry_t;

/*
 * Constraint types - assertions the verifier checks.
 *   ZERO:    wire a must equal 0x0000.
 *   EQUAL:   wire a must equal wire b.
 *   PRODUCT: wire a . wire b must equal wire c (QuickSilver assert_product).
 */
typedef enum {
    VOLEITH_GF16_CONSTRAINT_ZERO,
    VOLEITH_GF16_CONSTRAINT_EQUAL,
    VOLEITH_GF16_CONSTRAINT_PRODUCT,
} voleith_gf16_constraint_kind_t;

typedef struct {
    voleith_gf16_constraint_kind_t kind;
    voleith_gf16_wire_id a;
    voleith_gf16_wire_id b;
    voleith_gf16_wire_id c;
} voleith_gf16_constraint_entry_t;

/*
 * Less-than constraint (degree-(width+1) QuickSilver, zero VOLE slots).
 * Asserts value(A) < value(B), A and B unsigned width-bit integers given as
 * MSB-first arrays of bit wires (each 0x0000 or 0x0001).  Bits live in the
 * circuit's shared LT pool: A = pool[bits_off .. +width-1], B = the next
 * width.  Separate table so the fixed-degree path stays byte-identical; any
 * LT constraint raises the QS opening degree to width+1.
 */
typedef struct {
    size_t bits_off;
    unsigned int width;
} voleith_gf16_lt_entry_t;

/*
 * Syndrome constraint (degree-idx_bits QuickSilver, zero VOLE slots).  GF(2^16)
 * twin of voleith_gf8_syndrome_entry_t: asserts s = M*e^T against a committed weight-t
 * support in the global-bit equality-polynomial form,
 *
 *     s_j = XOR_{k=0..t-1} M[j, g_k]   for j = 0 .. p-1,
 *
 * g_k committed as idx_bits MSB-first bit wires; M[j,g_k] a degree-idx_bits
 * multilinear.  One zero-slot degree-idx_bits assert-zero constraint per
 * syndrome bit, batched into the same zk_hash.  Pool layout for this entry:
 *   pool[idx_off + k*idx_bits + b]   MSB-first bit b of index g_k
 *   pool[s_off + j]                  syndrome bit s_j (public / instance)
 * M is a private owned copy: (n0-1) circulant first-row blocks, block_bytes
 * each (the buffer voleith_rs_opener_argus_syndrome() consumes).  Any syndrome
 * constraint raises the QS opening degree to idx_bits.
 */
typedef struct {
    size_t idx_off;
    size_t s_off;
    uint32_t t;
    uint32_t idx_bits;
    uint32_t p;
    uint32_t n0;
    const uint8_t *M;
    size_t m_bytes;
} voleith_gf16_syndrome_entry_t;

/* The GF(2^16) circuit - opaque type, built via the API below. */
typedef struct voleith_gf16_circuit voleith_gf16_circuit_t;

/* ================================================================
 * Lifecycle
 * ================================================================ */

voleith_gf16_circuit_t *voleith_gf16_circuit_new(void);
void voleith_gf16_circuit_free(voleith_gf16_circuit_t *c);

/*
 * Set incremental resource ceilings: at most max_wires total wires and
 * max_gates gate (non-input) wires.  0 means unlimited (the default).  When
 * a ceiling would be crossed an add_* call fails (returns
 * VOLEITH_GF16_WIRE_ID_INVALID and clears voleith_gf16_circuit_ok()).
 */
void voleith_gf16_circuit_set_limits(voleith_gf16_circuit_t *c,
                                     size_t max_wires, size_t max_gates);

/* ================================================================
 * Builder API
 *
 * Functions returning voleith_gf16_wire_id return VOLEITH_GF16_WIRE_ID_INVALID on allocation
 * failure.  Void functions discard errors (check voleith_gf16_circuit_ok()).
 * ================================================================ */

voleith_gf16_wire_id voleith_gf16_add_witness(voleith_gf16_circuit_t *c);
voleith_gf16_wire_id voleith_gf16_add_instance(voleith_gf16_circuit_t *c);
voleith_gf16_wire_id voleith_gf16_add_const(voleith_gf16_circuit_t *c,
                                            uint16_t val);
voleith_gf16_wire_id voleith_gf16_add_xor(voleith_gf16_circuit_t *c,
                                          voleith_gf16_wire_id a,
                                          voleith_gf16_wire_id b);
voleith_gf16_wire_id voleith_gf16_add_xor_const(voleith_gf16_circuit_t *c,
                                                voleith_gf16_wire_id a,
                                                uint16_t k);

/*
 * Add a GF(2)-linear map gate: output = M . a for the 16x16 GF(2) matrix M.
 * M is row-major: M[i] is row i; output bit i = parity(M[i] & a_bits).  Free.
 */
voleith_gf16_wire_id voleith_gf16_add_linear_map(voleith_gf16_circuit_t *c,
                                                 voleith_gf16_wire_id a,
                                                 const uint16_t M[16]);

/* Add a Frobenius squaring gate: output = a^2 in GF(2^16).  Free. */
voleith_gf16_wire_id voleith_gf16_add_square(voleith_gf16_circuit_t *c,
                                             voleith_gf16_wire_id a);

/*
 * Add a multiplication gate: output = a . b in GF(2^16).  Costs one VOLE
 * slot.  VOLE slot index = n_witness + (mul gate count before this call).
 */
voleith_gf16_wire_id voleith_gf16_add_mul(voleith_gf16_circuit_t *c,
                                          voleith_gf16_wire_id a,
                                          voleith_gf16_wire_id b);

/*
 * Add a 2-to-1 MUX gate: output = (sel == 0x0000) ? a : b, expanded as
 * diff = b XOR a (free), prod = sel . diff (one MUL), out = a XOR prod (free).
 * Costs one VOLE slot.
 *
 * SOUNDNESS PRECONDITION: sel must be 0x0000 or 0x0001.  This is NOT enforced
 * here.  When sel is a witness (prover-controlled), the caller MUST constrain
 * it to {0,1} with voleith_gf16_assert_product(c, sel, sel, sel); omitting the
 * constraint is a soundness break -- a malicious prover can set sel to any
 * field element and make the "MUX" select an arbitrary affine combination
 * a + sel.(b - a) rather than a or b.  The constraint is deliberately left to
 * the caller so a single selector driving several muxes (e.g. one direction
 * bit over every byte of a node) pays the booleanity constraint once rather
 * than per mux.  See emit_switch in circuits/permutation_gf16_circuit.c for
 * the canonical assert-once-then-mux pattern.
 */
voleith_gf16_wire_id voleith_gf16_add_mux(voleith_gf16_circuit_t *c,
                                          voleith_gf16_wire_id a,
                                          voleith_gf16_wire_id b,
                                          voleith_gf16_wire_id sel);

/* ================================================================
 * Constraints
 * ================================================================ */

void voleith_gf16_assert_zero(voleith_gf16_circuit_t *c,
                              voleith_gf16_wire_id w);
void voleith_gf16_assert_equal(voleith_gf16_circuit_t *c,
                               voleith_gf16_wire_id a, voleith_gf16_wire_id b);
/*
 * Assert that a . b == c_expected in GF(2^16).  Free: it checks the
 * polynomial relation on existing committed wire values, no VOLE slot.
 */
void voleith_gf16_assert_product(voleith_gf16_circuit_t *c,
                                 voleith_gf16_wire_id a, voleith_gf16_wire_id b,
                                 voleith_gf16_wire_id c_expected);

/* ================================================================
 * Introspection
 * ================================================================ */

size_t voleith_gf16_circuit_wire_count(const voleith_gf16_circuit_t *c);
size_t voleith_gf16_circuit_witness_count(const voleith_gf16_circuit_t *c);
size_t voleith_gf16_circuit_instance_count(const voleith_gf16_circuit_t *c);
size_t voleith_gf16_circuit_gate_count(const voleith_gf16_circuit_t *c);
size_t voleith_gf16_circuit_mul_count(const voleith_gf16_circuit_t *c);
/* Register a high-degree assert's QuickSilver opening degree (monotonic max;
 * feeds qs_degree).  d may be any degree up to VOLEITH_QS_D_MAX, no cap below
 * it; the prover/verifier reject qs_degree > VOLEITH_QS_D_MAX. */
void voleith_gf16_circuit_set_max_qs_degree(voleith_gf16_circuit_t *c,
                                            uint32_t d);
/* Max QuickSilver constraint degree d (opens a_0..a_d; mask region d*lambda
 * bits).  Max over all constraint families (baseline 2 plus LT, syndrome, or
 * high-degree asserts); derived per-circuit, not transmitted.  A v2 parameter
 * set proves d == 2 only (VOLEITH_QS_D_V2): prove and verify return an error
 * for d > 2 on a v2 set, so LT and syndrome constraints need a v3 set. */
unsigned int voleith_gf16_circuit_qs_degree(const voleith_gf16_circuit_t *c);
size_t
voleith_gf16_circuit_assert_product_count(const voleith_gf16_circuit_t *c);
size_t voleith_gf16_circuit_constraint_count(const voleith_gf16_circuit_t *c);

/* Number of VOLE slots: ell = n_witness + n_mul (in GF(2^16) elements). */
size_t voleith_gf16_qs_ell(const voleith_gf16_circuit_t *c);

int voleith_gf16_circuit_ok(const voleith_gf16_circuit_t *c);

/*
 * Validate that every wire-id reference is in range (gate inputs strictly
 * below the gate index, constraint wires below n_wires) and that every
 * side-table entry has a shape the prover and the verifier take: a
 * less-than width of at most VOLEITH_QS_D_MAX - 1 (31; the macro is in
 * proof/qs_degree.h), public syndrome wires.
 *
 * A less-than operand wire and a syndrome index wire must be a bit by
 * construction: a constant 0 or 1; a linear map whose rows other than row
 * 0 are zero; a wire w with voleith_gf16_assert_product(c, w, w, w); the
 * output of voleith_gf16_add_xor, voleith_gf16_add_mul or
 * voleith_gf16_add_square over such wires, or of voleith_gf16_add_xor_const
 * over one with a constant 0 or 1.  A witness or an instance wire is a bit
 * only with the product constraint, and a wire with that constraint in
 * other positions (w * x = w) is not one.  The rule is the one of
 * voleith_gf8_circuit_validate.
 *
 * Returns 0 on success, -1 on an out-of-range reference, a malformed
 * entry, an operand wire that is not a bit by construction, a NULL
 * circuit, or a failed allocation (a circuit with a less-than or a
 * syndrome entry needs one).  Called by the prove / verify entry points to
 * fail fast on a malformed circuit.
 */
int voleith_gf16_circuit_validate(const voleith_gf16_circuit_t *c);

const voleith_gf16_wire_entry_t *
voleith_gf16_circuit_wires(const voleith_gf16_circuit_t *c);
const voleith_gf16_constraint_entry_t *
voleith_gf16_circuit_constraints(const voleith_gf16_circuit_t *c);

/*
 * Assert value(A) < value(B) as unsigned width-bit integers.  a_bits/b_bits
 * are MSB-first arrays of `width` bit wires each (0x0000/0x0001).  The
 * builder takes any wire; voleith_gf16_circuit_validate (and so prove and
 * verify) refuses an operand wire that is not a bit by construction, and a
 * width above VOLEITH_QS_D_MAX - 1 (31).  Zero VOLE slots; raises the QS opening
 * degree to width+1.
 */
void voleith_gf16_assert_lt(voleith_gf16_circuit_t *c,
                            const voleith_gf16_wire_id *a_bits,
                            const voleith_gf16_wire_id *b_bits,
                            unsigned int width);

size_t voleith_gf16_circuit_lt_count(const voleith_gf16_circuit_t *c);
const voleith_gf16_lt_entry_t *
voleith_gf16_circuit_lt_constraints(const voleith_gf16_circuit_t *c);
const voleith_gf16_wire_id *
voleith_gf16_circuit_lt_bits(const voleith_gf16_circuit_t *c);

/*
 * Assert the QC-MDPC syndrome relation s = M*e^T (global-bit form; see
 * voleith_gf16_syndrome_entry_t).  GF(2^16) twin of voleith_gf8_assert_syndrome.
 *   idx_bit_wires  t*idx_bits MSB-first index bit wires (0x0000/0x0001);
 *                  voleith_gf16_circuit_validate refuses one that is not a
 *                  bit by construction.
 *   s_bit_wires    p syndrome bit wires.  Each MUST be public: an instance
 *                  wire, a constant, or a gate with no VOLE slot over
 *                  public wires; voleith_gf16_circuit_validate (and so
 *                  prove and verify) refuses a committed one.
 *   M              (n0-1) circulant first-row blocks of block_bytes each
 *                  (block_bytes = ceil(p/8)); copied in.  NULL only if n0 == 1.
 * Zero VOLE slots; raises the QS opening degree to idx_bits.
 */
void voleith_gf16_assert_syndrome(voleith_gf16_circuit_t *c,
                                  const voleith_gf16_wire_id *idx_bit_wires,
                                  const voleith_gf16_wire_id *s_bit_wires,
                                  uint32_t t, uint32_t idx_bits, uint32_t p,
                                  uint32_t n0, const uint8_t *M);

size_t voleith_gf16_circuit_syndrome_count(const voleith_gf16_circuit_t *c);
const voleith_gf16_syndrome_entry_t *
voleith_gf16_circuit_syndrome_constraints(const voleith_gf16_circuit_t *c);
const voleith_gf16_wire_id *
voleith_gf16_circuit_syndrome_bits(const voleith_gf16_circuit_t *c);

/*
 * Fill M with the 16x16 GF(2) Frobenius squaring matrix for GF(2^16) under
 * m16 = x^16 + x^12 + x^3 + x + 1: column j is (x^j)^2 reduced mod m16, so
 * (M . a_bits) equals the bit vector of a^2.  Row-major (M[i] = row i).  The
 * QuickSilver prover and verifier use this to push VOLE tags through a
 * SQUARE gate as a GF(2)-linear map.
 */
void voleith_gf16_square_matrix(uint16_t M[16]);

/* ================================================================
 * Circuit evaluation (for testing and witness checking)
 *
 * Inputs and outputs are GF(2^16) element arrays (one voleith_gf16_t per
 * wire), not packed bytes.
 * ================================================================ */

/*
 * Evaluate the circuit.  witness: witness_count elements; instance:
 * instance_count elements; wire_vals: output, wire_count elements (caller
 * allocates).  Returns 1 if all constraints hold, 0 if any is violated, -1
 * on error (NULL circuit or output buffer, or a failed allocation: the check
 * of a syndrome entry allocates).  A syndrome entry does not hold when one
 * of its syndrome wires or index wires has a value other than 0 or 1, and a
 * less-than entry does not hold when one of its operand wires has.
 */
int voleith_gf16_circuit_eval(const voleith_gf16_circuit_t *c,
                              const voleith_gf16_t *witness,
                              const voleith_gf16_t *instance,
                              voleith_gf16_t *wire_vals);

/*
 * Check whether all constraints hold for a wire_vals buffer from
 * voleith_gf16_circuit_eval().  Returns 1 if all pass, 0 if any fail, -1 if
 * an allocation failed.
 */
int voleith_gf16_circuit_check_constraints(const voleith_gf16_circuit_t *c,
                                           const voleith_gf16_t *wire_vals);

#endif /* VOLEITH_GF16_CIRCUIT_H */
