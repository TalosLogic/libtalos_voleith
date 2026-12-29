/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * test_shipshape_conformance.c - Fingerprint conformance + alias corpus for
 * the Shipshape (.ship) parser.
 *
 * Covers W3.8 of the implementation plan: the hand-curated
 * cross-parser corpus mandated by ISA design §5.5 (and §8.4 item 12, second
 * half).  Every input here is checked against the 16-byte canonical
 * fingerprint of the equivalent hand-built GF(2^8) circuit
 * (voleith_gf8_circuit_fingerprint, proof/gf8_circuit_fingerprint.h).
 * Per ISA §5.5 any disagreement is a release-blocker.
 *
 * The corpus is organized by the axes §5.5 enumerates:
 *
 *   Group A: parse-then-reparse fingerprint idempotence.  The same source,
 *            parsed twice, yields byte-identical fingerprints (the lowering
 *            is deterministic; canonical order is emission order, §5.4).
 *   Group B: every sugar form lowers to its desugared C-built equivalent
 *            (SUM, FROBENIUS_K, CONST_BIT, ASSERT_BIT, ASSERT_CONST, MUX,
 *            INV, LINEAR_MAP squaring-matrix canonicalization, the bit
 *            refinement on WITNESS).
 *   Group C: every byte-literal encoding.  Hex digit case is an alias: two
 *            spellings of the same byte produce the identical fingerprint
 *            at every literal site (CONST, ADD_CONST, ASSERT_CONST,
 *            LINEAR_MAP matrix), including the 0x00 / 0xff boundaries.
 *   Group D: every region-marker placement.  Regions are a side table
 *            (ISA §2.8) and never enter the fingerprint: a subcircuit call
 *            and the equivalent inlined gates hash identically while their
 *            region tables differ; placement does not perturb the hash.
 *   Group E: gate-ordering edge cases.  Independent gates emitted in
 *            different source order lower to differently-ordered wire
 *            tables and MUST hash differently (§5.4); the redundant-
 *            constraint example (§5.4) likewise hashes differently.
 *   Group F: the opcodes and vector operands major 2 adds.  Each of the
 *            seven opcodes lowers to the tables of the C builder the spec
 *            names; the sugar forms among them and the vector operand
 *            forms hash like their written-out expansions.
 *            One file per opcode is also pinned to a fixed fingerprint, so
 *            a later change to a lowering (in the parser or in the C
 *            builder it calls) shows up here.
 *   Group G: the seven raw-circuit statements (spec 4.3.6, 5.10 - 5.15),
 *            one file each, pinned.  That each lowers to the table entry of
 *            its C builder is checked in test_shipshape_raw_opcodes.c.
 */

#include "aes_key_schedule_gf8_circuit.h"
#include "gf8_circuit.h"
#include "gf8_circuit_fingerprint.h"
#include "indexed_merkle_vt_gf8_circuit.h"
#include "range_gf8_circuit.h"
#include "shipshape.h"

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int test_count = 0;
static int pass_count = 0;

static void
check(const char *name, int cond)
{
    test_count++;
    if (cond) {
        pass_count++;
    } else {
        printf("  FAIL: %s\n", name);
    }
}

/* Header prefix shared by every corpus source. */
#define HDR                                                                    \
    ".shipshape 2\n"                                                           \
    "field GF(2^8) irreducible 0x11B\n"                                        \
    "stdlib crypto-v1\n"

/* Parse `src` with default limits into *p; returns the code. */
static int
parse(const char *src, voleith_shipshape_parsed_t *p)
{
    return voleith_shipshape_parse_buffer(p, src, 0, NULL);
}

/*
 * Write the canonical fingerprint of *c into out.  Returns 1 on success, 0
 * if c is NULL or the fingerprint call fails.
 */
static int
fp_of(const voleith_gf8_circuit_t *c,
      uint8_t out[VOLEITH_GF8_CIRCUIT_FINGERPRINT_BYTES])
{
    if (c == NULL)
        return 0;
    return voleith_gf8_circuit_fingerprint(c, out) == 0;
}

/* True iff two circuits share the same canonical fingerprint (ISA §5.3). */
static int
fp_eq(const voleith_gf8_circuit_t *a, const voleith_gf8_circuit_t *b)
{
    uint8_t fa[VOLEITH_GF8_CIRCUIT_FINGERPRINT_BYTES];
    uint8_t fb[VOLEITH_GF8_CIRCUIT_FINGERPRINT_BYTES];

    if (!fp_of(a, fa) || !fp_of(b, fb))
        return 0;
    return memcmp(fa, fb, sizeof(fa)) == 0;
}

/*
 * Parse `src`, compare the resulting circuit's fingerprint to `ref` built by
 * the hand-written gf8 builders, record one check named `name`, and free
 * both the parsed result and `ref`.
 */
static void
lowers_to(const char *name, const char *src, voleith_gf8_circuit_t *ref)
{
    voleith_shipshape_parsed_t p;
    int r;

    r = parse(src, &p);
    check(name, r == 0 && fp_eq(p.circuit, ref));
    voleith_shipshape_parsed_free(&p);
    voleith_gf8_circuit_free(ref);
}

/*
 * Parse the two sources, record one check named `name` asserting both parse
 * and lower to the identical fingerprint, and free both results.  Used for
 * alias pairs: two spellings that MUST agree.
 */
static void
same_fp(const char *name, const char *src_a, const char *src_b)
{
    voleith_shipshape_parsed_t pa, pb;
    int ra, rb;

    ra = parse(src_a, &pa);
    rb = parse(src_b, &pb);
    check(name, ra == 0 && rb == 0 && fp_eq(pa.circuit, pb.circuit));
    voleith_shipshape_parsed_free(&pa);
    voleith_shipshape_parsed_free(&pb);
}

/*
 * Parse the two sources, record one check named `name` asserting both parse
 * but lower to DIFFERENT fingerprints, and free both results.  Used for the
 * §5.4 distinctness cases.
 */
static void
diff_fp(const char *name, const char *src_a, const char *src_b)
{
    voleith_shipshape_parsed_t pa, pb;
    int ra, rb;

    ra = parse(src_a, &pa);
    rb = parse(src_b, &pb);
    check(name, ra == 0 && rb == 0 && pa.circuit != NULL &&
                    pb.circuit != NULL && !fp_eq(pa.circuit, pb.circuit));
    voleith_shipshape_parsed_free(&pa);
    voleith_shipshape_parsed_free(&pb);
}

/* ================================================================
 * Group A: parse-then-reparse fingerprint idempotence.
 * ================================================================ */

/*
 * Parse `src` twice and assert the two fingerprints are byte-identical: the
 * lowering is fully deterministic, so re-parsing the same text reproduces
 * the same canonical circuit (ISA §5.2-§5.4).
 */
static void
idempotent(const char *name, const char *src)
{
    voleith_shipshape_parsed_t p1, p2;
    uint8_t f1[VOLEITH_GF8_CIRCUIT_FINGERPRINT_BYTES];
    uint8_t f2[VOLEITH_GF8_CIRCUIT_FINGERPRINT_BYTES];
    int r1, r2, ok;

    r1 = parse(src, &p1);
    r2 = parse(src, &p2);
    ok = r1 == 0 && r2 == 0 && fp_of(p1.circuit, f1) && fp_of(p2.circuit, f2) &&
         memcmp(f1, f2, sizeof(f1)) == 0;
    check(name, ok);
    voleith_shipshape_parsed_free(&p1);
    voleith_shipshape_parsed_free(&p2);
}

static void
test_idempotence(void)
{
    /* A mixed gate / assertion body. */
    idempotent("idem: gates and assertions", HDR "WITNESS -> %a : byte\n"
                                                 "WITNESS -> %b : byte\n"
                                                 "ADD %a %b -> %s\n"
                                                 "MUL %a %b -> %p\n"
                                                 "ADD_CONST %a 0x1b -> %t\n"
                                                 "SQUARE %b -> %q\n"
                                                 "ASSERT_EQUAL %s %t\n");

    /* Every sugar form in one source. */
    idempotent("idem: full sugar set", HDR "WITNESS -> %a : byte\n"
                                           "WITNESS -> %b : byte\n"
                                           "WITNESS -> %c : byte\n"
                                           "SUM %a %b %c -> %d\n"
                                           "FROBENIUS_K 3 %a -> %e\n"
                                           "CONST_BIT 1 -> %one\n"
                                           "INV %a -> %ai\n"
                                           "ASSERT_BIT %one -> %ob : bit\n"
                                           "ASSERT_CONST %a 0x00\n");

    /* A user subcircuit call (regions exercised). */
    idempotent("idem: subcircuit call", HDR
               "subcircuit user/mac (%x : byte, %y : byte) -> (%z : byte) {\n"
               "MUL %x %y -> %z\n"
               "}\n"
               "WITNESS -> %a : byte\n"
               "WITNESS -> %b : byte\n"
               "user/mac(%a, %b) -> %c\n");

    /* A Tier 2a registry call. */
    idempotent("idem: registry sbox call",
               HDR "WITNESS -> %x : byte\n"
                   "stdlib/crypto/aes/sbox(%x) -> %y\n");
}

/* ================================================================
 * Group B: every sugar form lowers to its desugared C equivalent.
 * ================================================================ */

static void
test_sugar_forms(void)
{
    voleith_gf8_circuit_t *c;
    voleith_gf8_wire_id a, b, cc, sel;

    /* SUM -> chained ADD (n-1 XOR). */
    c = voleith_gf8_circuit_new();
    a = voleith_gf8_add_witness(c);
    b = voleith_gf8_add_witness(c);
    cc = voleith_gf8_add_witness(c);
    {
        voleith_gf8_wire_id acc = voleith_gf8_add_xor(c, a, b);
        voleith_gf8_add_xor(c, acc, cc);
    }
    lowers_to("sugar: SUM -> chained ADD",
              HDR "WITNESS -> %a : byte\n"
                  "WITNESS -> %b : byte\n"
                  "WITNESS -> %c : byte\n"
                  "SUM %a %b %c -> %d\n",
              c);

    /* FROBENIUS_K 1 -> a single SQUARE (k == 1 boundary). */
    c = voleith_gf8_circuit_new();
    a = voleith_gf8_add_witness(c);
    voleith_gf8_add_square(c, a);
    lowers_to("sugar: FROBENIUS_K 1 -> SQUARE",
              HDR "WITNESS -> %a : byte\n"
                  "FROBENIUS_K 1 %a -> %c\n",
              c);

    /* CONST_BIT 1 -> CONST 0x01. */
    c = voleith_gf8_circuit_new();
    voleith_gf8_add_const(c, 0x01);
    lowers_to("sugar: CONST_BIT 1 -> CONST 0x01", HDR "CONST_BIT 1 -> %one\n",
              c);

    /* CONST_BIT 0 -> CONST 0x00. */
    c = voleith_gf8_circuit_new();
    voleith_gf8_add_const(c, 0x00);
    lowers_to("sugar: CONST_BIT 0 -> CONST 0x00", HDR "CONST_BIT 0 -> %zero\n",
              c);

    /* ASSERT_BIT a -> a' : bit  desugars to ASSERT_PRODUCT(a, a, a); no new
     * wire is introduced (the name aliases the same wire). */
    c = voleith_gf8_circuit_new();
    a = voleith_gf8_add_witness(c);
    voleith_gf8_assert_product(c, a, a, a);
    lowers_to("sugar: ASSERT_BIT -> ASSERT_PRODUCT(a,a,a)",
              HDR "WITNESS -> %a : byte\n"
                  "ASSERT_BIT %a -> %ab : bit\n",
              c);

    /* ASSERT_CONST a k  desugars to ASSERT_ZERO(ADD_CONST(a, k)). */
    c = voleith_gf8_circuit_new();
    a = voleith_gf8_add_witness(c);
    {
        voleith_gf8_wire_id t = voleith_gf8_add_xor_const(c, a, 0x63);
        voleith_gf8_assert_zero(c, t);
    }
    lowers_to("sugar: ASSERT_CONST -> ADD_CONST + ASSERT_ZERO",
              HDR "WITNESS -> %a : byte\n"
                  "ASSERT_CONST %a 0x63\n",
              c);

    /* MUX sel a b -> c  desugars to diff = b^a; prod = sel*diff; out = a^prod
     * (one MUL slot).  The selector must carry the bit refinement, so the
     * `: bit` WITNESS first emits its booleanity ASSERT_PRODUCT(sel,sel,sel)
     * (see lower_input_decl); the hand-built reference must include it. */
    c = voleith_gf8_circuit_new();
    sel = voleith_gf8_add_witness(c);
    voleith_gf8_assert_product(c, sel, sel, sel);
    a = voleith_gf8_add_witness(c);
    b = voleith_gf8_add_witness(c);
    voleith_gf8_add_mux(c, a, b, sel);
    lowers_to("sugar: MUX -> diff/prod/out three-gate expansion",
              HDR "WITNESS -> %sel : bit\n"
                  "WITNESS -> %a : byte\n"
                  "WITNESS -> %b : byte\n"
                  "MUX %sel %a %b -> %c\n",
              c);

    /* INV a -> c  desugars to the canonical witness + two ASSERT_PRODUCT
     * gadget (Step 4). */
    c = voleith_gf8_circuit_new();
    a = voleith_gf8_add_witness(c);
    {
        voleith_gf8_wire_id ci = voleith_gf8_add_witness(c);
        voleith_gf8_wire_id a2 = voleith_gf8_add_square(c, a);
        voleith_gf8_assert_product(c, a2, ci, a);
        voleith_gf8_wire_id c2 = voleith_gf8_add_square(c, ci);
        voleith_gf8_assert_product(c, a, c2, ci);
    }
    lowers_to("sugar: INV -> witness + 2x ASSERT_PRODUCT gadget",
              HDR "WITNESS -> %a : byte\n"
                  "INV %a -> %ai\n",
              c);

    /* LINEAR_MAP with the squaring matrix canonicalizes to SQUARE. */
    c = voleith_gf8_circuit_new();
    a = voleith_gf8_add_witness(c);
    voleith_gf8_add_square(c, a);
    lowers_to("sugar: LINEAR_MAP squaring matrix -> SQUARE",
              HDR "WITNESS -> %a : byte\n"
                  "LINEAR_MAP [0x51 0xD0 0x22 0xF0 0x94 0x60 0x28 0xC0] "
                  "%a -> %c\n",
              c);

    /* The `: bit` refinement on a WITNESS is NOT free: it emits a booleanity
     * ASSERT_PRODUCT(a,a,a) alongside the WITNESS wire (lower_input_decl), so
     * it lowers to one WITNESS wire plus that constraint. */
    c = voleith_gf8_circuit_new();
    a = voleith_gf8_add_witness(c);
    voleith_gf8_assert_product(c, a, a, a);
    voleith_gf8_add_square(c, a);
    lowers_to("sugar: WITNESS : bit -> WITNESS + booleanity ASSERT_PRODUCT",
              HDR "WITNESS -> %a : bit\n"
                  "SQUARE %a -> %b\n",
              c);
}

/* ================================================================
 * Group C: every byte-literal encoding (hex digit case is an alias).
 * ================================================================ */

static void
test_literal_encodings(void)
{
    voleith_gf8_circuit_t *c;
    voleith_gf8_wire_id a;

    /* CONST: 0x1b and 0x1B are the same byte. */
    same_fp("lit: CONST hex case alias", HDR "CONST 0x1b -> %c\n",
            HDR "CONST 0x1B -> %c\n");

    /* ADD_CONST: mixed-case alias on a non-trivial byte. */
    same_fp("lit: ADD_CONST hex case alias",
            HDR "WITNESS -> %a : byte\n"
                "ADD_CONST %a 0xaB -> %c\n",
            HDR "WITNESS -> %a : byte\n"
                "ADD_CONST %a 0xAb -> %c\n");

    /* ASSERT_CONST: the 0xff / 0xFF boundary. */
    same_fp("lit: ASSERT_CONST 0xff boundary alias",
            HDR "WITNESS -> %a : byte\n"
                "ASSERT_CONST %a 0xff\n",
            HDR "WITNESS -> %a : byte\n"
                "ASSERT_CONST %a 0xFF\n");

    /* LINEAR_MAP matrix: an all-lowercase squaring matrix still
     * canonicalizes to SQUARE (and equals the C-built SQUARE). */
    c = voleith_gf8_circuit_new();
    a = voleith_gf8_add_witness(c);
    voleith_gf8_add_square(c, a);
    lowers_to("lit: LINEAR_MAP lowercase squaring matrix -> SQUARE",
              HDR "WITNESS -> %a : byte\n"
                  "LINEAR_MAP [0x51 0xd0 0x22 0xf0 0x94 0x60 0x28 0xc0] "
                  "%a -> %c\n",
              c);

    /* The 0x00 boundary lowers to CONST 0x00 regardless of spelling. */
    c = voleith_gf8_circuit_new();
    voleith_gf8_add_const(c, 0x00);
    lowers_to("lit: CONST 0x00 boundary", HDR "CONST 0x00 -> %z\n", c);
}

/* ================================================================
 * Group D: every region-marker placement (regions are a side table).
 * ================================================================ */

static void
test_region_placement(void)
{
    voleith_shipshape_parsed_t p;
    voleith_gf8_circuit_t *c;
    voleith_gf8_wire_id a;
    int r;

    /*
     * A user/<...> call and the equivalent inlined gates produce the identical
     * fingerprint: the region table (1 entry vs 0) does not enter the hash.
     */
    same_fp("region: subcircuit call hashes as inlined gates",
            HDR "subcircuit user/sq (%x : byte) -> (%y : byte) {\n"
                "SQUARE %x -> %y\n"
                "}\n"
                "WITNESS -> %a : byte\n"
                "user/sq(%a) -> %b\n",
            HDR "WITNESS -> %a : byte\n"
                "SQUARE %a -> %b\n");

    /* That call carries exactly one region; the inlined form carries none. */
    r = parse(HDR "subcircuit user/sq (%x : byte) -> (%y : byte) {\n"
                  "SQUARE %x -> %y\n"
                  "}\n"
                  "WITNESS -> %a : byte\n"
                  "user/sq(%a) -> %b\n",
              &p);
    check("region: call records one region", r == 0 && p.n_regions == 1);
    voleith_shipshape_parsed_free(&p);
    r = parse(HDR "WITNESS -> %a : byte\n"
                  "SQUARE %a -> %b\n",
              &p);
    check("region: inlined form records no region", r == 0 && p.n_regions == 0);
    voleith_shipshape_parsed_free(&p);

    /*
     * Region placement: a call at the FIRST body statement vs the LAST body
     * statement, with the same surrounding gate, lowers to the same wire
     * table only when the emission order is the same.  Here the call is the
     * first statement after the witness in both; the region's first_witness
     * tracks where its witnesses land, not where it sits in the hash.
     *
     * Build the reference: witness %a, then the sbox gadget (one inv
     * witness + two products), then a SQUARE of the original witness.
     */
    c = voleith_gf8_circuit_new();
    a = voleith_gf8_add_witness(c);
    (void)voleith_aes_gf8_sbox(c, a);
    voleith_gf8_add_square(c, a);
    lowers_to("region: registry call then gate lowers to C builder",
              HDR "WITNESS -> %a : byte\n"
                  "stdlib/crypto/aes/sbox(%a) -> %s\n"
                  "SQUARE %a -> %q\n",
              c);

    /* The region for that call spans its single inv witness (slot 1). */
    r = parse(HDR "WITNESS -> %a : byte\n"
                  "stdlib/crypto/aes/sbox(%a) -> %s\n"
                  "SQUARE %a -> %q\n",
              &p);
    check("region: registry region spans its inv witness",
          r == 0 && p.n_regions == 1 &&
              strcmp(p.regions[0].name, "stdlib/crypto/aes/sbox") == 0 &&
              p.regions[0].first_witness == 1 && p.regions[0].n_witness == 1);
    voleith_shipshape_parsed_free(&p);

    /*
     * Two calls in one file: regions are recorded in inlining order and the
     * fingerprint matches the hand-built two-sbox circuit.
     */
    c = voleith_gf8_circuit_new();
    a = voleith_gf8_add_witness(c);
    (void)voleith_aes_gf8_sbox(c, a);
    (void)voleith_aes_gf8_sbox(c, a);
    r = parse(HDR "WITNESS -> %a : byte\n"
                  "stdlib/crypto/aes/sbox(%a) -> %s1\n"
                  "stdlib/crypto/aes/sbox(%a) -> %s2\n",
              &p);
    check("region: two calls hash to two-sbox circuit",
          r == 0 && fp_eq(p.circuit, c));
    check("region: two calls record two regions in order",
          r == 0 && p.n_regions == 2 && p.regions[0].first_witness == 1 &&
              p.regions[1].first_witness == 2);
    voleith_shipshape_parsed_free(&p);
    voleith_gf8_circuit_free(c);
}

/* ================================================================
 * Group E: gate-ordering edge cases (§5.4 distinctness).
 * ================================================================ */

static void
test_gate_ordering(void)
{
    /*
     * Independent gates in different source order lower to differently
     * ordered wire tables and MUST hash differently: canonical order is
     * emission order, content-based re-sorting is forbidden (§5.4).
     */
    diff_fp("order: ADD-then-SQUARE differs from SQUARE-then-ADD",
            HDR "WITNESS -> %a : byte\n"
                "WITNESS -> %b : byte\n"
                "ADD %a %b -> %s\n"
                "SQUARE %a -> %q\n",
            HDR "WITNESS -> %a : byte\n"
                "WITNESS -> %b : byte\n"
                "SQUARE %a -> %q\n"
                "ADD %a %b -> %s\n");

    /* Declaration order matters too: swapping two witnesses reorders the
     * input slots and changes the hash. */
    diff_fp("order: swapped WITNESS declarations differ",
            HDR "WITNESS -> %a : byte\n"
                "WITNESS -> %b : byte\n"
                "MUL %a %b -> %p\n",
            HDR "WITNESS -> %b : byte\n"
                "WITNESS -> %a : byte\n"
                "MUL %a %b -> %p\n");

    /*
     * §5.4 redundant-constraint example: CONST 0x01 + ASSERT_BIT carries an
     * extra (always-true) PRODUCT constraint relative to CONST_BIT 1 and
     * hashes differently, even though both pin the wire to the bit 1.
     */
    diff_fp("order: CONST+ASSERT_BIT differs from CONST_BIT",
            HDR "CONST 0x01 -> %x\n"
                "ASSERT_BIT %x -> %y : bit\n",
            HDR "CONST_BIT 1 -> %x\n");
}

/* ================================================================
 * Group F: the opcodes and vector operand forms major 2 adds.
 * ================================================================ */

/* Append `n` WITNESS wires to c, writing their ids to w. */
static void
add_witnesses(voleith_gf8_circuit_t *c, voleith_gf8_wire_id *w, size_t n)
{
    for (size_t i = 0; i < n; i++)
        w[i] = voleith_gf8_add_witness(c);
}

/* Append `n` bit WITNESS wires: each with its booleanity constraint, the
 * lowering of `WITNESS -> %v : bit[n]`. */
static void
add_bit_witnesses(voleith_gf8_circuit_t *c, voleith_gf8_wire_id *w, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        w[i] = voleith_gf8_add_witness(c);
        voleith_gf8_assert_product(c, w[i], w[i], w[i]);
    }
}

/* The wire BIT <i> lowers to: a LINEAR_MAP with row 0 = 1 << i. */
static voleith_gf8_wire_id
add_bit_extract(voleith_gf8_circuit_t *c, voleith_gf8_wire_id a, unsigned int i)
{
    uint8_t M[8] = {0};

    M[0] = (uint8_t)(1u << i);
    return voleith_gf8_add_linear_map(c, a, M);
}

static void
test_general_ops_forms(void)
{
    voleith_gf8_circuit_t *c;
    voleith_gf8_wire_id w[16], x[8], y[8], s, t;

    /* ASSERT_PRODUCT3: one PRODUCT3 constraint. */
    c = voleith_gf8_circuit_new();
    add_witnesses(c, w, 4);
    voleith_gf8_assert_product3(c, w[0], w[1], w[2], w[3]);
    lowers_to("ops: ASSERT_PRODUCT3 -> assert_product3",
              HDR "WITNESS -> %a : byte\n"
                  "WITNESS -> %b : byte\n"
                  "WITNESS -> %c : byte\n"
                  "WITNESS -> %d : byte\n"
                  "ASSERT_PRODUCT3 %a %b %c %d\n",
              c);
    /* The operand order is part of the constraint. */
    diff_fp("ops: ASSERT_PRODUCT3 target position matters",
            HDR "WITNESS -> %a : byte\n"
                "WITNESS -> %d : byte\n"
                "ASSERT_PRODUCT3 %a %a %a %d\n",
            HDR "WITNESS -> %a : byte\n"
                "WITNESS -> %d : byte\n"
                "ASSERT_PRODUCT3 %d %a %a %a\n");

    /* ASSERT_LT over two bit[4] witness vectors: one less-than entry. */
    c = voleith_gf8_circuit_new();
    add_bit_witnesses(c, w, 4);
    add_bit_witnesses(c, w + 4, 4);
    voleith_gf8_assert_lt(c, w, w + 4, 4);
    lowers_to("ops: ASSERT_LT bit[4] -> assert_lt",
              HDR "WITNESS -> %a : bit[4]\n"
                  "WITNESS -> %b : bit[4]\n"
                  "ASSERT_LT %a %b\n",
              c);
    /* The less-than table is in the fingerprint: swapping the operands is
     * a different circuit. */
    diff_fp("ops: ASSERT_LT a b differs from ASSERT_LT b a",
            HDR "WITNESS -> %a : bit[4]\n"
                "WITNESS -> %b : bit[4]\n"
                "ASSERT_LT %a %b\n",
            HDR "WITNESS -> %a : bit[4]\n"
                "WITNESS -> %b : bit[4]\n"
                "ASSERT_LT %b %a\n");

    /* ASSERT_LT over `++` chains of BIT outputs, most significant first:
     * the low three bits of a witness byte against those of an instance
     * byte. */
    c = voleith_gf8_circuit_new();
    s = voleith_gf8_add_witness(c);
    t = voleith_gf8_add_instance(c);
    for (unsigned int i = 0; i < 3; i++)
        x[i] = add_bit_extract(c, s, 2 - i);
    for (unsigned int i = 0; i < 3; i++)
        y[i] = add_bit_extract(c, t, 2 - i);
    voleith_gf8_assert_lt(c, x, y, 3);
    lowers_to("ops: BIT + ASSERT_LT over ++ chains",
              HDR "WITNESS -> %v : byte\n"
                  "INSTANCE -> %bound : byte\n"
                  "BIT 2 %v -> %v2\n"
                  "BIT 1 %v -> %v1\n"
                  "BIT 0 %v -> %v0\n"
                  "BIT 2 %bound -> %b2\n"
                  "BIT 1 %bound -> %b1\n"
                  "BIT 0 %bound -> %b0\n"
                  "ASSERT_LT %v2 ++ %v1 ++ %v0 %b2 ++ %b1 ++ %b0\n",
              c);

    /* MUX_INSTANCE: the three wires of voleith_gf8_add_mux_instance, and
     * the same wires written as ADD, SCALE_INSTANCE, ADD. */
    c = voleith_gf8_circuit_new();
    add_witnesses(c, w, 2);
    s = voleith_gf8_add_instance(c);
    voleith_gf8_add_mux_instance(c, w[0], w[1], s);
    lowers_to("ops: MUX_INSTANCE -> add_mux_instance",
              HDR "WITNESS -> %a : byte\n"
                  "WITNESS -> %b : byte\n"
                  "INSTANCE -> %sel : byte\n"
                  "MUX_INSTANCE %sel %a %b -> %c\n",
              c);
    same_fp("ops: MUX_INSTANCE == ADD, SCALE_INSTANCE, ADD",
            HDR "WITNESS -> %a : byte\n"
                "WITNESS -> %b : byte\n"
                "INSTANCE -> %sel : byte\n"
                "MUX_INSTANCE %sel %a %b -> %c\n",
            HDR "WITNESS -> %a : byte\n"
                "WITNESS -> %b : byte\n"
                "INSTANCE -> %sel : byte\n"
                "ADD %b %a -> %diff\n"
                "SCALE_INSTANCE %diff %sel -> %prod\n"
                "ADD %a %prod -> %c\n");

    /* NIBBLE: voleith_gf8_add_nibble, and the LINEAR_MAP with its matrix. */
    c = voleith_gf8_circuit_new();
    s = voleith_gf8_add_witness(c);
    voleith_gf8_add_nibble(c, s, 0);
    voleith_gf8_add_nibble(c, s, 1);
    lowers_to("ops: NIBBLE 0 / 1 -> add_nibble",
              HDR "WITNESS -> %a : byte\n"
                  "NIBBLE 0 %a -> %lo\n"
                  "NIBBLE 1 %a -> %hi\n",
              c);
    same_fp("ops: NIBBLE == LINEAR_MAP with the nibble matrix",
            HDR "WITNESS -> %a : byte\n"
                "NIBBLE 0 %a -> %lo\n"
                "NIBBLE 1 %a -> %hi\n",
            HDR "WITNESS -> %a : byte\n"
                "LINEAR_MAP [0x01 0x02 0x04 0x08 0x00 0x00 0x00 0x00] "
                "%a -> %lo\n"
                "LINEAR_MAP [0x10 0x20 0x40 0x80 0x00 0x00 0x00 0x00] "
                "%a -> %hi\n");

    /* BIT: a LINEAR_MAP with row 0 = 1 << i; the `bit` type is erased. */
    c = voleith_gf8_circuit_new();
    s = voleith_gf8_add_witness(c);
    add_bit_extract(c, s, 0);
    add_bit_extract(c, s, 5);
    add_bit_extract(c, s, 7);
    lowers_to("ops: BIT -> LINEAR_MAP wire",
              HDR "WITNESS -> %a : byte\n"
                  "BIT 0 %a -> %b0\n"
                  "BIT 5 %a -> %b5\n"
                  "BIT 7 %a -> %b7\n",
              c);
    same_fp("ops: BIT == LINEAR_MAP with the extraction matrix",
            HDR "WITNESS -> %a : byte\n"
                "BIT 5 %a -> %b5\n",
            HDR "WITNESS -> %a : byte\n"
                "LINEAR_MAP [0x20 0x00 0x00 0x00 0x00 0x00 0x00 0x00] "
                "%a -> %b5\n");

    /* ASSERT_LT_BYTES: the gates of voleith_indexed_merkle_gf8_assert_lt. */
    c = voleith_gf8_circuit_new();
    add_witnesses(c, w, 3);
    add_witnesses(c, w + 3, 3);
    voleith_indexed_merkle_gf8_assert_lt(c, w, w + 3, 3);
    lowers_to("ops: ASSERT_LT_BYTES -> indexed_merkle assert_lt",
              HDR "WITNESS -> %a : byte[3]\n"
                  "WITNESS -> %b : byte[3]\n"
                  "ASSERT_LT_BYTES %a %b\n",
              c);
    /* A `++` chain is the same operand as the vector it spells out. */
    same_fp("ops: ASSERT_LT_BYTES chain == whole vector",
            HDR "WITNESS -> %a : byte[3]\n"
                "WITNESS -> %b : byte[3]\n"
                "ASSERT_LT_BYTES %a %b\n",
            HDR "WITNESS -> %a : byte[3]\n"
                "WITNESS -> %b : byte[3]\n"
                "ASSERT_LT_BYTES %a[0] ++ %a[1] ++ %a[2] %b\n");

    /* ASSERT_IN_RANGE: the gates of voleith_assert_in_range_gf8, operands
     * value, low, high. */
    c = voleith_gf8_circuit_new();
    add_witnesses(c, w, 2);
    for (size_t i = 0; i < 4; i++)
        w[2 + i] = voleith_gf8_add_instance(c);
    voleith_assert_in_range_gf8(c, w, w + 2, w + 4, 2);
    lowers_to("ops: ASSERT_IN_RANGE -> assert_in_range",
              HDR "WITNESS -> %v : byte[2]\n"
                  "INSTANCE -> %lo : byte[2]\n"
                  "INSTANCE -> %hi : byte[2]\n"
                  "ASSERT_IN_RANGE %v %lo %hi\n",
              c);
    diff_fp("ops: ASSERT_IN_RANGE low and high are not interchangeable",
            HDR "WITNESS -> %v : byte[2]\n"
                "INSTANCE -> %lo : byte[2]\n"
                "INSTANCE -> %hi : byte[2]\n"
                "ASSERT_IN_RANGE %v %lo %hi\n",
            HDR "WITNESS -> %v : byte[2]\n"
                "INSTANCE -> %lo : byte[2]\n"
                "INSTANCE -> %hi : byte[2]\n"
                "ASSERT_IN_RANGE %v %hi %lo\n");

    /* Vector ADD, ASSERT_EQUAL, ASSERT_ZERO: one scalar statement per
     * element, in element order. */
    same_fp("ops: vector ADD == per-element ADD",
            HDR "WITNESS -> %a : byte[3]\n"
                "WITNESS -> %b : byte[3]\n"
                "ADD %a %b -> %c\n",
            HDR "WITNESS -> %a : byte[3]\n"
                "WITNESS -> %b : byte[3]\n"
                "ADD %a[0] %b[0] -> %c0\n"
                "ADD %a[1] %b[1] -> %c1\n"
                "ADD %a[2] %b[2] -> %c2\n");
    same_fp("ops: vector ASSERT_EQUAL == per-element ASSERT_EQUAL",
            HDR "WITNESS -> %a : byte[3]\n"
                "INSTANCE -> %b : byte[3]\n"
                "ASSERT_EQUAL %a %b\n",
            HDR "WITNESS -> %a : byte[3]\n"
                "INSTANCE -> %b : byte[3]\n"
                "ASSERT_EQUAL %a[0] %b[0]\n"
                "ASSERT_EQUAL %a[1] %b[1]\n"
                "ASSERT_EQUAL %a[2] %b[2]\n");
    same_fp("ops: vector ASSERT_ZERO == per-element ASSERT_ZERO",
            HDR "WITNESS -> %a : byte[3]\n"
                "ASSERT_ZERO %a\n",
            HDR "WITNESS -> %a : byte[3]\n"
                "ASSERT_ZERO %a[0]\n"
                "ASSERT_ZERO %a[1]\n"
                "ASSERT_ZERO %a[2]\n");
    /* A chain reorders elements; the constraints follow the chain. */
    same_fp("ops: chain operand order is element order",
            HDR "WITNESS -> %a : byte[2]\n"
                "WITNESS -> %x : byte\n"
                "WITNESS -> %b : byte[3]\n"
                "ASSERT_EQUAL %x ++ %a %b\n",
            HDR "WITNESS -> %a : byte[2]\n"
                "WITNESS -> %x : byte\n"
                "WITNESS -> %b : byte[3]\n"
                "ASSERT_EQUAL %x %b[0]\n"
                "ASSERT_EQUAL %a[0] %b[1]\n"
                "ASSERT_EQUAL %a[1] %b[2]\n");
    /* The element of a vector ADD output is the wire the scalar ADD of the
     * same elements would have produced. */
    same_fp("ops: vector ADD output elements index like scalar outputs",
            HDR "WITNESS -> %a : byte[2]\n"
                "WITNESS -> %b : byte[2]\n"
                "ADD %a %b -> %c\n"
                "MUL %c[0] %c[1] -> %p\n",
            HDR "WITNESS -> %a : byte[2]\n"
                "WITNESS -> %b : byte[2]\n"
                "ADD %a[0] %b[0] -> %c0\n"
                "ADD %a[1] %b[1] -> %c1\n"
                "MUL %c0 %c1 -> %p\n");

    /* The two spellings of the version line give one circuit: the header
     * is not hashed. */
    same_fp("ops: .shipshape 2 and .shipshape 2.0 hash the same",
            HDR "WITNESS -> %a : byte[2]\n"
                "WITNESS -> %b : byte[2]\n"
                "ASSERT_LT_BYTES %a %b\n",
            ".shipshape 2.0\n"
            "field GF(2^8) irreducible 0x11B\n"
            "stdlib crypto-v1\n"
            "WITNESS -> %a : byte[2]\n"
            "WITNESS -> %b : byte[2]\n"
            "ASSERT_LT_BYTES %a %b\n");

    idempotent("ops: idempotent over every added form",
               HDR "WITNESS -> %a : byte[2]\n"
                   "INSTANCE -> %b : byte[2]\n"
                   "WITNESS -> %d : bit[2]\n"
                   "ADD %a %b -> %s\n"
                   "ASSERT_EQUAL %s %b\n"
                   "ASSERT_ZERO %s\n"
                   "NIBBLE 1 %a[0] -> %n\n"
                   "BIT 0 %a[1] -> %b0\n"
                   "BIT 1 %a[1] -> %b1\n"
                   "MUX_INSTANCE %b[0] %a[0] %a[1] -> %m\n"
                   "ASSERT_PRODUCT3 %a[0] %a[1] %n %m\n"
                   "ASSERT_LT %d %b1 ++ %b0\n"
                   "ASSERT_LT_BYTES %a %b\n"
                   "ASSERT_IN_RANGE %a %b %b\n");
}

/*
 * Parse `src` and compare its fingerprint to the 16 fixed bytes of
 * `golden`; record one check named `name`.
 */
static void
pinned(const char *name, const char *src,
       const uint8_t golden[VOLEITH_GF8_CIRCUIT_FINGERPRINT_BYTES])
{
    uint8_t f[VOLEITH_GF8_CIRCUIT_FINGERPRINT_BYTES];
    voleith_shipshape_parsed_t p;
    int r;

    r = parse(src, &p);
    check(name,
          r == 0 && fp_of(p.circuit, f) && memcmp(f, golden, sizeof(f)) == 0);
    voleith_shipshape_parsed_free(&p);
}

/*
 * One file per added opcode, pinned.  A file valid in one 2.x release parses
 * to the same fingerprint in every later one (spec 1.5); these are the
 * values that promise is held to for the seven opcodes.  Each was taken
 * from the C-built circuit of the matching lowers_to case in
 * test_general_ops_forms (fingerprint layout voleith-gf8-circuit-cf-v2).
 */
static void
test_general_ops_pins(void)
{
    static const uint8_t fp_product3[16] = {0xdf, 0x85, 0x6c, 0x0b, 0x5a, 0x05,
                                            0xe3, 0xed, 0x06, 0xab, 0x85, 0x64,
                                            0x11, 0x1a, 0x28, 0x9c};
    static const uint8_t fp_lt[16] = {0x53, 0x15, 0xe0, 0x29, 0xbd, 0x68,
                                      0xa2, 0xc1, 0xeb, 0xaa, 0xbd, 0x08,
                                      0x84, 0xa8, 0xdd, 0xb0};
    static const uint8_t fp_mux_instance[16] = {
        0x4d, 0xa4, 0xe6, 0x98, 0xd1, 0xa0, 0xe7, 0xf8,
        0x12, 0x49, 0xea, 0xd7, 0xf3, 0x55, 0xaf, 0x88};
    static const uint8_t fp_nibble[16] = {0x15, 0x40, 0xd9, 0x23, 0x39, 0xd1,
                                          0x63, 0xed, 0xbe, 0xae, 0xd1, 0xae,
                                          0x2a, 0x3c, 0xe2, 0xdf};
    static const uint8_t fp_bit[16] = {0x0a, 0x34, 0x81, 0x94, 0x8e, 0xda,
                                       0x57, 0x05, 0xc4, 0xda, 0x08, 0x0b,
                                       0xd3, 0x1f, 0x8d, 0x44};
    static const uint8_t fp_lt_bytes[16] = {0x82, 0xcc, 0x9a, 0x55, 0xb1, 0xf8,
                                            0x01, 0xf4, 0x3f, 0xb5, 0x50, 0xce,
                                            0xf8, 0xcc, 0x76, 0xfe};
    static const uint8_t fp_in_range[16] = {0xc7, 0xe9, 0x58, 0x15, 0xa9, 0xa3,
                                            0x48, 0x21, 0xeb, 0x1f, 0x38, 0x07,
                                            0x7a, 0xcb, 0x62, 0xd6};

    pinned("pin: ASSERT_PRODUCT3",
           HDR "WITNESS -> %a : byte\n"
               "WITNESS -> %b : byte\n"
               "WITNESS -> %c : byte\n"
               "WITNESS -> %d : byte\n"
               "ASSERT_PRODUCT3 %a %b %c %d\n",
           fp_product3);
    pinned("pin: ASSERT_LT",
           HDR "WITNESS -> %a : bit[4]\n"
               "WITNESS -> %b : bit[4]\n"
               "ASSERT_LT %a %b\n",
           fp_lt);
    pinned("pin: MUX_INSTANCE",
           HDR "WITNESS -> %a : byte\n"
               "WITNESS -> %b : byte\n"
               "INSTANCE -> %sel : byte\n"
               "MUX_INSTANCE %sel %a %b -> %c\n",
           fp_mux_instance);
    pinned("pin: NIBBLE",
           HDR "WITNESS -> %a : byte\n"
               "NIBBLE 0 %a -> %lo\n"
               "NIBBLE 1 %a -> %hi\n",
           fp_nibble);
    pinned("pin: BIT",
           HDR "WITNESS -> %a : byte\n"
               "BIT 0 %a -> %b0\n"
               "BIT 5 %a -> %b5\n"
               "BIT 7 %a -> %b7\n",
           fp_bit);
    pinned("pin: ASSERT_LT_BYTES",
           HDR "WITNESS -> %a : byte[3]\n"
               "WITNESS -> %b : byte[3]\n"
               "ASSERT_LT_BYTES %a %b\n",
           fp_lt_bytes);
    pinned("pin: ASSERT_IN_RANGE",
           HDR "WITNESS -> %v : byte[2]\n"
               "INSTANCE -> %lo : byte[2]\n"
               "INSTANCE -> %hi : byte[2]\n"
               "ASSERT_IN_RANGE %v %lo %hi\n",
           fp_in_range);
}

/*
 * Group G: one file per raw-circuit statement, pinned.  Each value was
 * taken from the C-built circuit the file lowers to (fingerprint layout
 * voleith-gf8-circuit-cf-v2).
 */
static void
test_raw_ops_pins(void)
{
    static const uint8_t fp_norm_embed[16] = {
        0x52, 0xe3, 0x2a, 0xa4, 0xf7, 0x83, 0x2d, 0x69,
        0x57, 0xd2, 0xf3, 0xda, 0x28, 0x94, 0x8f, 0x82};
    static const uint8_t fp_d7_sbox[16] = {0x3c, 0x64, 0x66, 0xb5, 0xfb, 0xc2,
                                           0x87, 0xe5, 0xdd, 0xfa, 0x16, 0xca,
                                           0xe6, 0xfc, 0xea, 0xb0};
    static const uint8_t fp_aes_norm[16] = {0xc3, 0x88, 0x91, 0xd5, 0x25, 0x41,
                                            0xd6, 0x18, 0xf8, 0xa8, 0x9d, 0x13,
                                            0x6c, 0x80, 0xa8, 0x78};
    static const uint8_t fp_aes_d7[16] = {0x6b, 0x71, 0x02, 0xe9, 0xd0, 0xcd,
                                          0x7e, 0x63, 0x1a, 0x00, 0x19, 0xbe,
                                          0xc0, 0xdd, 0xf3, 0xee};
    static const uint8_t fp_grostl_norm[16] = {
        0x3f, 0xdc, 0x75, 0x29, 0x80, 0xec, 0x3d, 0xc6,
        0xab, 0xdb, 0x12, 0x18, 0x6b, 0xd4, 0x42, 0x5c};
    static const uint8_t fp_grostl_d7[16] = {0x51, 0x3f, 0x43, 0xfb, 0x1d, 0xaf,
                                             0x48, 0x40, 0xbc, 0xed, 0x1f, 0xf3,
                                             0xa0, 0xb0, 0xc0, 0x94};
    static const uint8_t fp_syndrome[16] = {0x0c, 0xe7, 0xee, 0x3d, 0xa2, 0xa7,
                                            0xb6, 0xa7, 0xec, 0xe3, 0xcc, 0xee,
                                            0x6d, 0xd5, 0x72, 0x97};

    pinned("pin: NORM_EMBED",
           HDR "WITNESS -> %a : byte\n"
               "NORM_EMBED %a -> %c\n",
           fp_norm_embed);
    pinned("pin: ASSERT_D7_SBOX",
           HDR "WITNESS -> %in : byte[4]\n"
               "INSTANCE -> %out : byte[4]\n"
               "ASSERT_D7_SBOX %in %out\n",
           fp_d7_sbox);
    pinned("pin: ASSERT_AES_NORM_ROUNDPAIR",
           HDR "WITNESS -> %st : byte[16]\n"
               "WITNESS -> %nm : byte[16]\n"
               "WITNESS -> %sx : byte[16]\n"
               "WITNESS -> %k0 : byte[16]\n"
               "ASSERT_AES_NORM_ROUNDPAIR 1 %st %nm %sx %k0\n",
           fp_aes_norm);
    pinned("pin: ASSERT_AES_D7_ROUNDPAIR",
           HDR "WITNESS -> %st : byte[16]\n"
               "WITNESS -> %sx : byte[16]\n"
               "WITNESS -> %k : byte[16]\n"
               "ASSERT_AES_D7_ROUNDPAIR %st %sx %k\n",
           fp_aes_d7);
    pinned("pin: ASSERT_GROSTL_NORM_ROUNDPAIR",
           HDR "WITNESS -> %st : byte[64]\n"
               "WITNESS -> %nm : byte[64]\n"
               "WITNESS -> %sx : byte[64]\n"
               "ASSERT_GROSTL_NORM_ROUNDPAIR 0 1 [0 1 2 3 4 5 6 7] "
               "%st %nm %sx\n",
           fp_grostl_norm);
    pinned("pin: ASSERT_GROSTL_D7_ROUNDPAIR",
           HDR "WITNESS -> %st : byte[64]\n"
               "WITNESS -> %sx : byte[64]\n"
               "ASSERT_GROSTL_D7_ROUNDPAIR 1 3 [1 3 5 7 0 2 4 6] %st %sx\n",
           fp_grostl_d7);
    pinned("pin: ASSERT_SYNDROME",
           HDR "WITNESS -> %g : byte[2]\n"
               "INSTANCE -> %s : byte[4]\n"
               "BIT 2 %g[0] -> %b0\n"
               "BIT 1 %g[0] -> %b1\n"
               "BIT 0 %g[0] -> %b2\n"
               "BIT 2 %g[1] -> %b3\n"
               "BIT 1 %g[1] -> %b4\n"
               "BIT 0 %g[1] -> %b5\n"
               "ASSERT_SYNDROME 3 2 0x0B "
               "%b0 ++ %b1 ++ %b2 ++ %b3 ++ %b4 ++ %b5 %s\n",
           fp_syndrome);
}

int
main(void)
{
    printf("test_shipshape_conformance: starting\n");
    test_idempotence();
    test_sugar_forms();
    test_literal_encodings();
    test_region_placement();
    test_gate_ordering();
    test_general_ops_forms();
    test_general_ops_pins();
    test_raw_ops_pins();
    printf("test_shipshape_conformance: %d/%d passed\n", pass_count,
           test_count);
    return (pass_count == test_count) ? 0 : 1;
}
