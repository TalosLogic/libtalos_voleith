/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * test_shipshape_adversarial.c - Adversarial regression corpus for the
 * Shipshape (.ship) parser (W4.3 of the implementation plan;
 * ISA design 8.4 item 12).
 *
 * Deterministic ctest counterpart to the libFuzzer harness (fuzz/): every
 * input here is a hand-written adversarial case driven through the public
 * voleith_shipshape_parse_buffer entry point.  Each case asserts the parser
 * rejects the input with the defined error code (and, by running to
 * completion under the test build, that it never crashes or hangs).  The
 * four groups are the axes ISA 8.4 item 12 enumerates:
 *
 *   Group A: each Goal 2 registry rule violated once (ISA 1.5 Goal 2).
 *   Group B: each enforceable 5.1 resource bound exceeded by exactly one.
 *   Group C: an illegal byte (outside FORMAT 2.1's charset) in several
 *            positions.
 *   Group D: truncation at every structural boundary of the grammar.
 *   Group E: the opcodes and vector operands major 2 adds: each bound
 *            of theirs exceeded by exactly one, a truncation of each, and
 *            a `byte` wire passed where a `bit` is required.
 *
 * Two more: the bounds on constraints, regions and calls, and name lookup
 * in tables too large for a scan.
 *
 * These overlap deliberately with the negative cases in
 * test_shipshape_parser.c; this file is the consolidated regression corpus
 * the fuzzer's findings feed into, kept self-contained per ISA 8.4 item 12.
 */

#include "shipshape.h"

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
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

/* A minimal well-formed header (format major 2, crypto-v1). */
#define HDR                                                                    \
    ".shipshape 2\n"                                                           \
    "field GF(2^8) irreducible 0x11B\n"                                        \
    "stdlib crypto-v1\n"

static const char HDR_STR[] = HDR;

/* Parse [buf, buf+len) with the given limits; free the result; return code. */
static int
adv_lim(const char *buf, size_t len, const voleith_shipshape_limits_t *lim)
{
    voleith_shipshape_parsed_t p;
    int r;

    r = voleith_shipshape_parse_buffer(&p, buf, len, lim);
    voleith_shipshape_parsed_free(&p);
    return r;
}

/* Parse a NUL-terminated source with default limits. */
static int
adv(const char *buf)
{
    return adv_lim(buf, 0, NULL);
}

/* Parse an explicit-length buffer (for embedded NULs) with default limits. */
static int
adv_n(const char *buf, size_t len)
{
    return adv_lim(buf, len, NULL);
}

/* ================================================================
 * Group A: each Goal 2 registry rule violated once.
 * ================================================================ */

static void
test_goal2_rules(void)
{
    /* (i) Defining a stdlib name is forbidden: definitions are user/<...> only
     * (STDLIB Goal 2 (i); FORMAT S4). */
    check("goal2: stdlib definition => SUBCIRCUIT",
          adv(HDR "subcircuit stdlib/crypto/aes/sbox (%x : byte) -> "
                  "(%y : byte) {\n"
                  "SQUARE %x -> %y\n"
                  "}\n") == VOLEITH_SHIPSHAPE_ERR_SUBCIRCUIT);

    /* (ii) An unregistered stdlib/crypto name is rejected at the name,
     * before any operand is resolved. */
    check("goal2: unknown crypto name => REGISTRY",
          adv(HDR "WITNESS -> %x : byte\n"
                  "stdlib/crypto/aes/nope(%x) -> %y\n") ==
              VOLEITH_SHIPSHAPE_ERR_REGISTRY);

    /* (ii) An unknown name: the KDF entries carry a _norm or _d7 suffix. */
    check("goal2: kdf name without a form suffix => REGISTRY",
          adv(HDR "WITNESS -> %k : byte[16]\n"
                  "stdlib/crypto/kdf/ctr_cmac_aes_128(%k) -> %o\n") ==
              VOLEITH_SHIPSHAPE_ERR_REGISTRY);

    /* (ii) An entry of format major 1 that has no major 2 body is an unknown
     * name: the frozen-form aes/encrypt_128 and the truncated Grostl hash. */
    check("goal2: removed major 1 entry aes/encrypt_128 => REGISTRY",
          adv(HDR "WITNESS -> %key : byte[16]\n"
                  "WITNESS -> %pt : byte[16]\n"
                  "stdlib/crypto/aes/encrypt_128(%key, %pt) -> %ct\n") ==
              VOLEITH_SHIPSHAPE_ERR_REGISTRY);
    check("goal2: removed major 1 entry grostl/hash_256_t27 => REGISTRY",
          adv(HDR "WITNESS -> %m : byte[0]\n"
                  "stdlib/crypto/grostl/hash_256_t27(%m) -> %h\n") ==
              VOLEITH_SHIPSHAPE_ERR_REGISTRY);

    /* (iii) A format major 1 file is rejected at the header. */
    check("goal2: format major 1 => HEADER",
          adv(".shipshape 1\n"
              "field GF(2^8) irreducible 0x11B\n"
              "stdlib crypto-v1\n"
              "WITNESS -> %x : byte\n"
              "stdlib/crypto/aes/sbox(%x) -> %y\n") ==
              VOLEITH_SHIPSHAPE_ERR_HEADER);

    /* (iii) An unsupported declared stdlib version is rejected outright at the
     * header, so the body is never reached.  (Only crypto-v1 is accepted in
     * format major 2.) */
    check("goal2: version mismatch => HEADER",
          adv(".shipshape 2\n"
              "field GF(2^8) irreducible 0x11B\n"
              "stdlib crypto-v2\n"
              "WITNESS -> %x : byte\n"
              "stdlib/crypto/aes/sbox(%x) -> %y\n") ==
              VOLEITH_SHIPSHAPE_ERR_HEADER);

    /* The structural namespace is empty in v1: any call into it is rejected
     * like an undefined subcircuit (FORMAT S4, ISA 4). */
    check("goal2: structural namespace call => SUBCIRCUIT",
          adv(HDR "WITNESS -> %x : byte\n"
                  "stdlib/structural/xor8(%x) -> %y\n") ==
              VOLEITH_SHIPSHAPE_ERR_SUBCIRCUIT);
}

/* ================================================================
 * Group B: each 5.1 resource bound exceeded by exactly one.
 * ================================================================ */

static void
test_bounds_plus_one(void)
{
    static char buf[1 << 17];
    voleith_shipshape_limits_t lim;
    size_t off;
    int i;

    /* MAX_IDENT_LEN (256, including the sigil): a wire token of 256 chars
     * (sigil + 255) is accepted; 257 (sigil + 256) is rejected. */
    off = (size_t)snprintf(buf, sizeof(buf), HDR "WITNESS -> %%");
    for (i = 0; i < 255; i++)
        buf[off++] = 'a';
    off += (size_t)snprintf(buf + off, sizeof(buf) - off, " : byte\n");
    check("bound: ident at cap (256) accepted", adv_n(buf, off) == 0);

    off = (size_t)snprintf(buf, sizeof(buf), HDR "WITNESS -> %%");
    for (i = 0; i < 256; i++)
        buf[off++] = 'a';
    off += (size_t)snprintf(buf + off, sizeof(buf) - off, " : byte\n");
    check("bound: ident over cap (257) => IDENT",
          adv_n(buf, off) == VOLEITH_SHIPSHAPE_ERR_IDENT);

    /* MAX_LINE_BYTES via a tight limit: with max_line_bytes = 40 (the header
     * lines are shorter), a 40-byte body line passes and a 41-byte one is
     * rejected.  The body line is a comment so its content is unconstrained. */
    lim = (voleith_shipshape_limits_t){0, 0, 0, 40, 0, 0, 0, 0};
    off = (size_t)snprintf(buf, sizeof(buf), HDR);
    buf[off++] = '#';
    for (i = 0; i < 39; i++) /* '#' + 39 = 40 bytes on the line */
        buf[off++] = 'a';
    buf[off++] = '\n';
    check("bound: line at cap (40) accepted",
          adv_lim(buf, off, &lim) != VOLEITH_SHIPSHAPE_ERR_LINE_TOO_LONG);

    off = (size_t)snprintf(buf, sizeof(buf), HDR);
    buf[off++] = '#';
    for (i = 0; i < 40; i++) /* '#' + 40 = 41 bytes on the line */
        buf[off++] = 'a';
    buf[off++] = '\n';
    check("bound: line over cap (41) => LINE_TOO_LONG",
          adv_lim(buf, off, &lim) == VOLEITH_SHIPSHAPE_ERR_LINE_TOO_LONG);

    /* MAX_FILE_BYTES via a tight limit: a 10-byte input passes the size gate
     * at max_file_bytes = 10 and is rejected at 9 (checked before any read). */
    lim = (voleith_shipshape_limits_t){0, 0, 10, 0, 0, 0, 0, 0};
    check("bound: file at cap (10) passes size gate",
          adv_lim("AAAAAAAAAA", 10, &lim) !=
              VOLEITH_SHIPSHAPE_ERR_FILE_TOO_BIG);
    lim = (voleith_shipshape_limits_t){0, 0, 9, 0, 0, 0, 0, 0};
    check("bound: file over cap (10 > 9) => FILE_TOO_BIG",
          adv_lim("AAAAAAAAAA", 10, &lim) ==
              VOLEITH_SHIPSHAPE_ERR_FILE_TOO_BIG);

    /* MAX_WIRES via a tight limit: with max_wires = 4, a byte[4] declaration
     * fits and byte[5] is one over. */
    lim = (voleith_shipshape_limits_t){4, 0, 0, 0, 0, 0, 0, 0};
    check("bound: wires at cap (4) accepted",
          adv_lim(HDR "WITNESS -> %v : byte[4]\n", 0, &lim) == 0);
    check("bound: wires over cap (5 > 4) => LIMIT",
          adv_lim(HDR "WITNESS -> %v : byte[5]\n", 0, &lim) ==
              VOLEITH_SHIPSHAPE_ERR_LIMIT);

    /* MAX_GATES via a tight limit: three ADD gates fit at max_gates = 3 and
     * the third is one over at max_gates = 2 (the two witnesses are inputs,
     * not gates). */
    lim = (voleith_shipshape_limits_t){0, 3, 0, 0, 0, 0, 0, 0};
    check("bound: gates at cap (3) accepted",
          adv_lim(HDR "WITNESS -> %a : byte\n"
                      "WITNESS -> %b : byte\n"
                      "ADD %a %b -> %s\n"
                      "ADD %a %b -> %t\n"
                      "ADD %a %b -> %u\n",
                  0, &lim) == 0);
    lim = (voleith_shipshape_limits_t){0, 2, 0, 0, 0, 0, 0, 0};
    check("bound: gates over cap (3 > 2) => LIMIT",
          adv_lim(HDR "WITNESS -> %a : byte\n"
                      "WITNESS -> %b : byte\n"
                      "ADD %a %b -> %s\n"
                      "ADD %a %b -> %t\n"
                      "ADD %a %b -> %u\n",
                  0, &lim) == VOLEITH_SHIPSHAPE_ERR_LIMIT);

    /* MAX_VECTOR_LEN (2^20): a one-over vector length is rejected before any
     * wire is allocated. */
    check("bound: vector over MAX_VECTOR_LEN (2^20 + 1) => LIMIT",
          adv(HDR "WITNESS -> %v : byte[1048577]\n") ==
              VOLEITH_SHIPSHAPE_ERR_LIMIT);

    /* MAX_INLINE_DEPTH (64): a call chain deeper than the cap aborts while
     * inlining, before the gate array grows. */
    off = (size_t)snprintf(buf, sizeof(buf), HDR);
    off +=
        (size_t)snprintf(buf + off, sizeof(buf) - off,
                         "subcircuit user/d0 (%%x : byte) -> (%%y : byte) {\n"
                         "SQUARE %%x -> %%y\n}\n");
    for (i = 1; i <= 70; i++)
        off += (size_t)snprintf(
            buf + off, sizeof(buf) - off,
            "subcircuit user/d%d (%%x : byte) -> (%%y : byte) {\n"
            "user/d%d(%%x) -> %%y\n}\n",
            i, i - 1);
    off += (size_t)snprintf(buf + off, sizeof(buf) - off,
                            "WITNESS -> %%a : byte\n"
                            "user/d70(%%a) -> %%b\n");
    check("bound: inline depth over cap (70 > 64) => INLINE_DEPTH",
          adv_n(buf, off) == VOLEITH_SHIPSHAPE_ERR_INLINE_DEPTH);

    /* MAX_MATRIX_BYTES (8): a LINEAR_MAP matrix must be exactly 8 bytes; a
     * ninth literal is rejected (the parser expects ']' after the eighth). */
    check("bound: LINEAR_MAP matrix over 8 bytes => GATE",
          adv(HDR "WITNESS -> %a : byte\n"
                  "LINEAR_MAP [0x01 0x02 0x04 0x08 0x10 0x20 0x40 0x80 0xff] "
                  "%a -> %c\n") == VOLEITH_SHIPSHAPE_ERR_GATE);

    /*
     * MAX_GATES on the Tier 2a registry path: a stdlib/crypto body emits its
     * gates in bulk through the C builders, not the per-statement budget
     * helpers, so the circuit's incremental gate cap is what bounds it.  An
     * aes/encrypt_128_norm body (thousands of gates) is rejected under a
     * tight max_gates, and accepted under default limits.  The 32 key/pt
     * witnesses are inputs and do not count toward max_gates.
     */
    check("bound: registry body over tight max_gates => LIMIT",
          adv_lim(HDR "WITNESS -> %key : byte[16]\n"
                      "WITNESS -> %pt : byte[16]\n"
                      "stdlib/crypto/aes/encrypt_128_norm(%key, %pt) -> %ct\n",
                  0, &(voleith_shipshape_limits_t){0, 50, 0, 0, 0, 0, 0, 0}) ==
              VOLEITH_SHIPSHAPE_ERR_LIMIT);
    check("bound: same registry body under default limits parses",
          adv(HDR
              "WITNESS -> %key : byte[16]\n"
              "WITNESS -> %pt : byte[16]\n"
              "stdlib/crypto/aes/encrypt_128_norm(%key, %pt) -> %ct\n") == 0);
}

/* ================================================================
 * Group C: an illegal byte (outside FORMAT 2.1's charset) in several
 * positions.  The charset is checked per physical line on read, so any
 * illegal byte anywhere on a body line is VOLEITH_SHIPSHAPE_ERR_CHARSET,
 * comments included.
 * ================================================================ */

/*
 * HDR followed by one body line "<pre><byte><post>\n"; parsed with an
 * explicit length so a NUL byte does not truncate the buffer.
 */
static int
line_with_byte(const char *pre, unsigned char b, const char *post)
{
    static char buf[256];
    size_t off;

    off = (size_t)snprintf(buf, sizeof(buf), "%s%s", HDR_STR, pre);
    buf[off++] = (char)b;
    off += (size_t)snprintf(buf + off, sizeof(buf) - off, "%s\n", post);
    return adv_n(buf, off);
}

static void
test_illegal_bytes(void)
{
    /* NUL inside a comment (the case that also defeats strlen-based length). */
    check("illegal: NUL in comment => CHARSET",
          line_with_byte("# c", 0x00, "omment") ==
              VOLEITH_SHIPSHAPE_ERR_CHARSET);

    /* Vertical tab between tokens. */
    check("illegal: VT (0x0B) between tokens => CHARSET",
          line_with_byte("WITNESS ", 0x0B, "-> %a : byte") ==
              VOLEITH_SHIPSHAPE_ERR_CHARSET);

    /* Unit separator at the start of a body line. */
    check("illegal: US (0x1F) at line start => CHARSET",
          line_with_byte("", 0x1F, "") == VOLEITH_SHIPSHAPE_ERR_CHARSET);

    /* DEL, the high end of the excluded control range. */
    check("illegal: DEL (0x7F) in a token => CHARSET",
          line_with_byte("CONST 0x6", 0x7F, " -> %c") ==
              VOLEITH_SHIPSHAPE_ERR_CHARSET);

    /* A non-ASCII high byte. */
    check("illegal: high byte (0x80) => CHARSET",
          line_with_byte("CONST ", 0x80, "") == VOLEITH_SHIPSHAPE_ERR_CHARSET);
    check("illegal: 0xFF => CHARSET",
          line_with_byte("CONST ", 0xFF, "") == VOLEITH_SHIPSHAPE_ERR_CHARSET);
}

/* ================================================================
 * Group D: truncation at every structural boundary.
 * ================================================================ */

static void
test_truncations(void)
{
    /* Empty input. */
    check("trunc: empty => EMPTY", adv_n("", 0) == VOLEITH_SHIPSHAPE_ERR_EMPTY);

    /* Inside the magic line. */
    check("trunc: partial magic => HEADER",
          adv(".shipshap") == VOLEITH_SHIPSHAPE_ERR_HEADER);

    /* After the magic, before the field line. */
    check("trunc: magic only => HEADER",
          adv(".shipshape 2\n") == VOLEITH_SHIPSHAPE_ERR_HEADER);

    /* After the field line, before the stdlib line. */
    check("trunc: magic + field, no stdlib => HEADER",
          adv(".shipshape 2\n"
              "field GF(2^8) irreducible 0x11B\n") ==
              VOLEITH_SHIPSHAPE_ERR_HEADER);

    /* A declaration keyword with nothing after it. */
    check("trunc: WITNESS with no arrow => DECL",
          adv(HDR "WITNESS\n") == VOLEITH_SHIPSHAPE_ERR_DECL);

    /* A declaration cut off before its type. */
    check("trunc: decl with no type => rejected",
          adv(HDR "WITNESS -> %w :\n") != 0);

    /* A vector type with an open bracket and no length or close. */
    check("trunc: vector type, unclosed bracket => rejected",
          adv(HDR "WITNESS -> %v : byte[\n") != 0);

    /* A gate missing its second operand. */
    check("trunc: gate missing operand => GATE",
          adv(HDR "WITNESS -> %a : byte\n"
                  "ADD %a\n") == VOLEITH_SHIPSHAPE_ERR_GATE);

    /* A gate missing its output clause. */
    check("trunc: gate missing output => GATE",
          adv(HDR "WITNESS -> %a : byte\n"
                  "WITNESS -> %b : byte\n"
                  "ADD %a %b\n") == VOLEITH_SHIPSHAPE_ERR_GATE);

    /* A truncated byte literal ("0x" with no hex digits). */
    check("trunc: truncated byte literal => LITERAL",
          adv(HDR "CONST 0x\n") == VOLEITH_SHIPSHAPE_ERR_LITERAL);

    /* A truncated opcode is an unknown opcode. */
    check("trunc: truncated opcode => GATE",
          adv(HDR "WITNESS -> %a : byte\n"
                  "AD %a -> %b\n") == VOLEITH_SHIPSHAPE_ERR_GATE);

    /* A subcircuit body with no closing brace. */
    check("trunc: unclosed subcircuit body => SUBCIRCUIT",
          adv(HDR "subcircuit user/f (%x : byte) -> (%y : byte) {\n"
                  "SQUARE %x -> %y\n") == VOLEITH_SHIPSHAPE_ERR_SUBCIRCUIT);

    /* A call cut off after the opening parenthesis. */
    check("trunc: unclosed call args => rejected",
          adv(HDR "subcircuit user/f (%x : byte) -> (%y : byte) {\n"
                  "SQUARE %x -> %y\n"
                  "}\n"
                  "WITNESS -> %a : byte\n"
                  "user/f(\n") != 0);
}

/* ================================================================
 * Group E: the opcodes and vector operands major 2 adds.
 * ================================================================ */

static void
test_general_ops(void)
{
    voleith_shipshape_limits_t lim;

    /* The opcodes are in format 2.0; a file cannot ask for a later minor.
     * A minor this parser does not know is refused at the header. */
    check("ops: format 2.1 => HEADER",
          adv(".shipshape 2.1\n"
              "field GF(2^8) irreducible 0x11B\n"
              "stdlib crypto-v1\n"
              "WITNESS -> %a : bit\n"
              "WITNESS -> %b : bit\n"
              "ASSERT_LT %a %b\n") == VOLEITH_SHIPSHAPE_ERR_HEADER);

    /* MAX_LT_WIDTH (31): 31 bits fit, 32 is one over. */
    check("bound: ASSERT_LT width at cap (31) accepted",
          adv(HDR "WITNESS -> %a : bit[31]\n"
                  "WITNESS -> %b : bit[31]\n"
                  "ASSERT_LT %a %b\n") == 0);
    check("bound: ASSERT_LT width over cap (32) => LIMIT",
          adv(HDR "WITNESS -> %a : bit[32]\n"
                  "WITNESS -> %b : bit[32]\n"
                  "ASSERT_LT %a %b\n") == VOLEITH_SHIPSHAPE_ERR_LIMIT);

    /* ASSERT_LT_BYTES on one byte adds 75 wires (2 CONST, 72 gates, the
     * closing gate) to the 2 inputs: 77 wires, 73 gates. */
    lim = (voleith_shipshape_limits_t){77, 0, 0, 0, 0, 0, 0, 0};
    check("bound: ASSERT_LT_BYTES wires at cap (77) accepted",
          adv_lim(HDR "WITNESS -> %a : byte\n"
                      "WITNESS -> %b : byte\n"
                      "ASSERT_LT_BYTES %a %b\n",
                  0, &lim) == 0);
    lim = (voleith_shipshape_limits_t){76, 0, 0, 0, 0, 0, 0, 0};
    check("bound: ASSERT_LT_BYTES wires over cap (77 > 76) => LIMIT",
          adv_lim(HDR "WITNESS -> %a : byte\n"
                      "WITNESS -> %b : byte\n"
                      "ASSERT_LT_BYTES %a %b\n",
                  0, &lim) == VOLEITH_SHIPSHAPE_ERR_LIMIT);
    lim = (voleith_shipshape_limits_t){0, 73, 0, 0, 0, 0, 0, 0};
    check("bound: ASSERT_LT_BYTES gates at cap (73) accepted",
          adv_lim(HDR "WITNESS -> %a : byte\n"
                      "WITNESS -> %b : byte\n"
                      "ASSERT_LT_BYTES %a %b\n",
                  0, &lim) == 0);
    lim = (voleith_shipshape_limits_t){0, 72, 0, 0, 0, 0, 0, 0};
    check("bound: ASSERT_LT_BYTES gates over cap (73 > 72) => LIMIT",
          adv_lim(HDR "WITNESS -> %a : byte\n"
                      "WITNESS -> %b : byte\n"
                      "ASSERT_LT_BYTES %a %b\n",
                  0, &lim) == VOLEITH_SHIPSHAPE_ERR_LIMIT);

    /* ASSERT_IN_RANGE on one byte adds 148 wires (two comparisons of 2
     * CONST and 72 gates) to the 3 inputs: 151 wires, 144 gates. */
    lim = (voleith_shipshape_limits_t){151, 0, 0, 0, 0, 0, 0, 0};
    check("bound: ASSERT_IN_RANGE wires at cap (151) accepted",
          adv_lim(HDR "WITNESS -> %v : byte\n"
                      "WITNESS -> %lo : byte\n"
                      "WITNESS -> %hi : byte\n"
                      "ASSERT_IN_RANGE %v %lo %hi\n",
                  0, &lim) == 0);
    lim = (voleith_shipshape_limits_t){150, 0, 0, 0, 0, 0, 0, 0};
    check("bound: ASSERT_IN_RANGE wires over cap (151 > 150) => LIMIT",
          adv_lim(HDR "WITNESS -> %v : byte\n"
                      "WITNESS -> %lo : byte\n"
                      "WITNESS -> %hi : byte\n"
                      "ASSERT_IN_RANGE %v %lo %hi\n",
                  0, &lim) == VOLEITH_SHIPSHAPE_ERR_LIMIT);
    lim = (voleith_shipshape_limits_t){0, 144, 0, 0, 0, 0, 0, 0};
    check("bound: ASSERT_IN_RANGE gates at cap (144) accepted",
          adv_lim(HDR "WITNESS -> %v : byte\n"
                      "WITNESS -> %lo : byte\n"
                      "WITNESS -> %hi : byte\n"
                      "ASSERT_IN_RANGE %v %lo %hi\n",
                  0, &lim) == 0);
    lim = (voleith_shipshape_limits_t){0, 143, 0, 0, 0, 0, 0, 0};
    check("bound: ASSERT_IN_RANGE gates over cap (144 > 143) => LIMIT",
          adv_lim(HDR "WITNESS -> %v : byte\n"
                      "WITNESS -> %lo : byte\n"
                      "WITNESS -> %hi : byte\n"
                      "ASSERT_IN_RANGE %v %lo %hi\n",
                  0, &lim) == VOLEITH_SHIPSHAPE_ERR_LIMIT);

    /* A vector ADD is budgeted as a whole before any wire is added: four
     * XOR gates fit at max_gates = 4 and not at 3. */
    lim = (voleith_shipshape_limits_t){0, 4, 0, 0, 0, 0, 0, 0};
    check("bound: vector ADD gates at cap (4) accepted",
          adv_lim(HDR "WITNESS -> %a : byte[4]\n"
                      "ADD %a %a -> %c\n",
                  0, &lim) == 0);
    lim = (voleith_shipshape_limits_t){0, 3, 0, 0, 0, 0, 0, 0};
    check("bound: vector ADD gates over cap (4 > 3) => LIMIT",
          adv_lim(HDR "WITNESS -> %a : byte[4]\n"
                      "ADD %a %a -> %c\n",
                  0, &lim) == VOLEITH_SHIPSHAPE_ERR_LIMIT);
    /* The three gates of a MUX_INSTANCE likewise. */
    lim = (voleith_shipshape_limits_t){0, 2, 0, 0, 0, 0, 0, 0};
    check("bound: MUX_INSTANCE gates over cap (3 > 2) => LIMIT",
          adv_lim(HDR "INSTANCE -> %s : byte\n"
                      "WITNESS -> %a : byte\n"
                      "MUX_INSTANCE %s %a %a -> %c\n",
                  0, &lim) == VOLEITH_SHIPSHAPE_ERR_LIMIT);

    /* MAX_VECTOR_LEN (2^20) bounds a `++` result, in a vector operand and
     * in a call argument: a whole 2^20 vector is at the cap, and one more
     * element is over it. */
    check("bound: vector operand at MAX_VECTOR_LEN accepted",
          adv(HDR "WITNESS -> %v : byte[1048576]\n"
                  "ASSERT_ZERO %v\n") == 0);
    check("bound: ++ operand over MAX_VECTOR_LEN => LIMIT",
          adv(HDR "WITNESS -> %v : byte[1048576]\n"
                  "ASSERT_ZERO %v ++ %v[0]\n") == VOLEITH_SHIPSHAPE_ERR_LIMIT);
    check("bound: ++ call argument over MAX_VECTOR_LEN => LIMIT",
          adv(HDR "subcircuit user/f (%x : byte[4]) {\n"
                  "ASSERT_ZERO %x[0]\n"
                  "}\n"
                  "WITNESS -> %v : byte[1048576]\n"
                  "user/f(%v[0] ++ %v)\n") == VOLEITH_SHIPSHAPE_ERR_LIMIT);

    /* A `byte` wire where a `bit` is required. */
    check("type: ASSERT_LT on byte operands => TYPE",
          adv(HDR "WITNESS -> %a : byte\n"
                  "WITNESS -> %b : byte\n"
                  "ASSERT_LT %a %b\n") == VOLEITH_SHIPSHAPE_ERR_TYPE);
    check("type: ASSERT_LT on instance bytes => TYPE",
          adv(HDR "INSTANCE -> %a : byte[4]\n"
                  "WITNESS -> %b : bit[4]\n"
                  "ASSERT_LT %a %b\n") == VOLEITH_SHIPSHAPE_ERR_TYPE);
    /* A byte may not be relabelled `bit` by passing it to a subcircuit:
     * neither to select a MUX nor to enter an ASSERT_LT. */
    check("type: byte laundered through a bit parameter into MUX => TYPE",
          adv(HDR
              "subcircuit user/m (%s : bit, %a : byte, %b : byte) -> "
              "(%c : byte) {\n"
              "MUX %s %a %b -> %c\n"
              "}\n"
              "WITNESS -> %sel : byte\n"
              "WITNESS -> %x : byte\n"
              "WITNESS -> %y : byte\n"
              "user/m(%sel, %x, %y) -> %o\n") == VOLEITH_SHIPSHAPE_ERR_TYPE);
    check("type: byte laundered through a bit parameter into ASSERT_LT "
          "=> TYPE",
          adv(HDR "subcircuit user/lt (%a : bit[2], %b : bit[2]) {\n"
                  "ASSERT_LT %a %b\n"
                  "}\n"
                  "WITNESS -> %x : byte[2]\n"
                  "WITNESS -> %y : bit[2]\n"
                  "user/lt(%x, %y)\n") == VOLEITH_SHIPSHAPE_ERR_TYPE);
    /* A secret selector on the free mux would need a VOLE slot. */
    check("type: MUX_INSTANCE with a witness selector => TYPE",
          adv(HDR
              "WITNESS -> %s : bit\n"
              "WITNESS -> %a : byte\n"
              "MUX_INSTANCE %s %a %a -> %c\n") == VOLEITH_SHIPSHAPE_ERR_TYPE);

    /* Truncations of the added statements. */
    check("trunc: ASSERT_PRODUCT3 missing an operand => GATE",
          adv(HDR "WITNESS -> %a : byte\n"
                  "ASSERT_PRODUCT3 %a %a %a\n") == VOLEITH_SHIPSHAPE_ERR_GATE);
    check("trunc: ASSERT_LT missing an operand => GATE",
          adv(HDR "WITNESS -> %a : bit\n"
                  "ASSERT_LT %a\n") == VOLEITH_SHIPSHAPE_ERR_GATE);
    check("trunc: MUX_INSTANCE missing its output => GATE",
          adv(HDR "INSTANCE -> %s : byte\n"
                  "WITNESS -> %a : byte\n"
                  "MUX_INSTANCE %s %a %a\n") == VOLEITH_SHIPSHAPE_ERR_GATE);
    check("trunc: NIBBLE missing its literal => GATE",
          adv(HDR "WITNESS -> %a : byte\n"
                  "NIBBLE\n") == VOLEITH_SHIPSHAPE_ERR_GATE);
    check("trunc: BIT missing its operand => GATE",
          adv(HDR "BIT 3\n") == VOLEITH_SHIPSHAPE_ERR_GATE);
    check("trunc: ASSERT_LT_BYTES missing an operand => GATE",
          adv(HDR "WITNESS -> %a : byte[2]\n"
                  "ASSERT_LT_BYTES %a\n") == VOLEITH_SHIPSHAPE_ERR_GATE);
    check("trunc: ASSERT_IN_RANGE missing an operand => GATE",
          adv(HDR "WITNESS -> %a : byte[2]\n"
                  "ASSERT_IN_RANGE %a %a\n") == VOLEITH_SHIPSHAPE_ERR_GATE);
    check("trunc: chain cut after ++ => GATE",
          adv(HDR "WITNESS -> %a : byte[2]\n"
                  "ASSERT_EQUAL %a %a[0] ++\n") == VOLEITH_SHIPSHAPE_ERR_GATE);
    check("trunc: vector ADD missing its output => GATE",
          adv(HDR "WITNESS -> %a : byte[2]\n"
                  "ADD %a %a\n") == VOLEITH_SHIPSHAPE_ERR_GATE);
}

/* ================================================================
 * MAX_CONSTRAINTS, MAX_REGIONS and MAX_CALL_COST (spec 3.7), through
 * caller limits; MAX_CALL_WIRES at its ceiling.
 * ================================================================ */

/* Parse `src` with a constraint limit and a region limit (0 = the ceiling). */
static int
adv_cr(const char *src, size_t max_constraints, size_t max_regions)
{
    voleith_shipshape_limits_t lim = {0, 0, 0, 0, 0, 0, 0, 0};

    lim.max_constraints = max_constraints;
    lim.max_regions = max_regions;
    return adv_lim(src, 0, &lim);
}

/* `src` holds exactly `n` constraints (n >= 2): it parses at a limit of n
 * and is refused at n - 1. */
static void
constraint_count_is(const char *what, const char *src, size_t n)
{
    char label[200];

    snprintf(label, sizeof(label), "constraints: %s at cap (%zu) accepted",
             what, n);
    check(label, adv_cr(src, n, 0) == 0);
    snprintf(label, sizeof(label), "constraints: %s over cap => LIMIT", what);
    check(label, adv_cr(src, n - 1, 0) == VOLEITH_SHIPSHAPE_ERR_LIMIT);
}

/* `src` holds exactly `n` call sites after inlining (n >= 2). */
static void
region_count_is(const char *what, const char *src, size_t n)
{
    char label[200];

    snprintf(label, sizeof(label), "regions: %s at cap (%zu) accepted", what,
             n);
    check(label, adv_cr(src, 0, n) == 0);
    snprintf(label, sizeof(label), "regions: %s over cap => LIMIT", what);
    check(label, adv_cr(src, 0, n - 1) == VOLEITH_SHIPSHAPE_ERR_LIMIT);
}

/* `src` has a call cost of exactly `n` (n >= 2). */
static void
call_cost_is(const char *what, const char *src, uint64_t n)
{
    voleith_shipshape_limits_t lim = {0, 0, 0, 0, 0, 0, 0, 0};
    char label[200];

    lim.max_call_cost = n;
    snprintf(label, sizeof(label), "call cost: %s at cap (%llu) accepted", what,
             (unsigned long long)n);
    check(label, adv_lim(src, 0, &lim) == 0);
    lim.max_call_cost = n - 1;
    snprintf(label, sizeof(label), "call cost: %s over cap => LIMIT", what);
    check(label, adv_lim(src, 0, &lim) == VOLEITH_SHIPSHAPE_ERR_LIMIT);
}

/* `src` has a syndrome work of exactly `n` (n >= 2). */
static void
syndrome_work_is(const char *what, const char *src, uint64_t n)
{
    voleith_shipshape_limits_t lim = {0, 0, 0, 0, 0, 0, 0, 0};
    char label[200];

    lim.max_syndrome_work = n;
    snprintf(label, sizeof(label), "syndrome work: %s at cap (%llu) accepted",
             what, (unsigned long long)n);
    check(label, adv_lim(src, 0, &lim) == 0);
    lim.max_syndrome_work = n - 1;
    snprintf(label, sizeof(label), "syndrome work: %s over cap => LIMIT", what);
    check(label, adv_lim(src, 0, &lim) == VOLEITH_SHIPSHAPE_ERR_LIMIT);
}

#define BITS6                                                                  \
    "BIT 2 %g[0] -> %b0\n"                                                     \
    "BIT 1 %g[0] -> %b1\n"                                                     \
    "BIT 0 %g[0] -> %b2\n"                                                     \
    "BIT 2 %g[1] -> %b3\n"                                                     \
    "BIT 1 %g[1] -> %b4\n"                                                     \
    "BIT 0 %g[1] -> %b5\n"

static void
test_constraint_and_region_bounds(void)
{
    static char src[4096];
    size_t off;

    /* The constraint table: one per entry. */
    constraint_count_is("ASSERT_ZERO of 8",
                        HDR "WITNESS -> %a : byte[8]\n"
                            "ASSERT_ZERO %a\n",
                        8);
    constraint_count_is("a bit[5] witness", HDR "WITNESS -> %b : bit[5]\n", 5);
    constraint_count_is("INV",
                        HDR "WITNESS -> %a : byte\n"
                            "INV %a -> %c\n",
                        2);
    constraint_count_is("a body inlined twice",
                        HDR "subcircuit user/z (%v : byte[3]) {\n"
                            "ASSERT_ZERO %v\n"
                            "}\n"
                            "WITNESS -> %a : byte[3]\n"
                            "user/z(%a)\n"
                            "user/z(%a)\n",
                        6);

    /* A side-table entry: one per wire id it holds. */
    constraint_count_is("ASSERT_LT of width 4 (4 + 4 bits, 2 * 4 ids)",
                        HDR "WITNESS -> %a : bit[4]\n"
                            "WITNESS -> %b : bit[4]\n"
                            "ASSERT_LT %a %b\n",
                        16);
    constraint_count_is("ASSERT_D7_SBOX of 4 (2 * 4 ids)",
                        HDR "WITNESS -> %i : byte[4]\n"
                            "WITNESS -> %o : byte[4]\n"
                            "ASSERT_D7_SBOX %i %o\n",
                        8);
    constraint_count_is("an AES norm round pair (4 * 16 ids)",
                        HDR "WITNESS -> %a : byte[16]\n"
                            "WITNESS -> %b : byte[16]\n"
                            "WITNESS -> %c : byte[16]\n"
                            "WITNESS -> %d : byte[16]\n"
                            "ASSERT_AES_NORM_ROUNDPAIR 0 %a %b %c %d\n",
                        64);
    constraint_count_is("an AES d7 round pair (3 * 16 ids)",
                        HDR "WITNESS -> %a : byte[16]\n"
                            "WITNESS -> %b : byte[16]\n"
                            "WITNESS -> %c : byte[16]\n"
                            "ASSERT_AES_D7_ROUNDPAIR %a %b %c\n",
                        48);
    constraint_count_is("a Grostl norm round pair (3 * 64 ids)",
                        HDR "WITNESS -> %a : byte[64]\n"
                            "WITNESS -> %b : byte[64]\n"
                            "WITNESS -> %c : byte[64]\n"
                            "ASSERT_GROSTL_NORM_ROUNDPAIR 0 1 "
                            "[0 1 2 3 4 5 6 7] %a %b %c\n",
                        192);
    constraint_count_is("a Grostl d7 round pair (2 * 64 ids)",
                        HDR "WITNESS -> %a : byte[64]\n"
                            "WITNESS -> %b : byte[64]\n"
                            "ASSERT_GROSTL_D7_ROUNDPAIR 0 1 "
                            "[0 1 2 3 4 5 6 7] %a %b\n",
                        128);
    /* 6 index bits, 4 syndrome wires, 1 matrix byte. */
    constraint_count_is("ASSERT_SYNDROME (6 + 4 ids, 1 matrix byte)",
                        HDR "WITNESS -> %g : byte[2]\n"
                            "INSTANCE -> %s : byte[4]\n" BITS6
                            "ASSERT_SYNDROME 3 2 0x0B "
                            "%b0 ++ %b1 ++ %b2 ++ %b3 ++ %b4 ++ %b5 %s\n",
                        11);

    /* A registry body is counted like the file's own statements: the
     * S-box holds 2 PRODUCT constraints; AES-128 norm holds 160 entries of
     * the constraint table and five round pairs of 64 ids. */
    constraint_count_is("stdlib aes/sbox",
                        HDR "WITNESS -> %x : byte\n"
                            "stdlib/crypto/aes/sbox(%x) -> %y\n",
                        2);
    constraint_count_is("stdlib aes/encrypt_128_norm (160 + 5 * 64)",
                        HDR "WITNESS -> %key : byte[16]\n"
                            "INSTANCE -> %pt : byte[16]\n"
                            "stdlib/crypto/aes/encrypt_128_norm(%key, %pt) "
                            "-> %ct\n",
                        480);
    constraint_count_is("stdlib aes/encrypt_128_d7 (80 + 5 * 48)",
                        HDR "WITNESS -> %key : byte[16]\n"
                            "INSTANCE -> %pt : byte[16]\n"
                            "stdlib/crypto/aes/encrypt_128_d7(%key, %pt) "
                            "-> %ct\n",
                        320);

    /* Regions: one per call site after inlining. */
    region_count_is("two registry calls",
                    HDR "WITNESS -> %x : byte\n"
                        "stdlib/crypto/aes/sbox(%x) -> %y\n"
                        "stdlib/crypto/aes/sbox(%y) -> %z\n",
                    2);
    region_count_is("a body inlined twice",
                    HDR "subcircuit user/z (%v : byte[3]) {\n"
                        "ASSERT_ZERO %v\n"
                        "}\n"
                        "WITNESS -> %a : byte[3]\n"
                        "user/z(%a)\n"
                        "user/z(%a)\n",
                    2);

    /*
     * Bodies that only call each other: b0 is empty and b<i> calls b<i-1>
     * twice, so a call of b<k> is 2^(k+1) - 1 call sites and no wire, no
     * gate and no constraint.  Only the region bound sees it.
     */
    off = (size_t)snprintf(src, sizeof(src),
                           HDR "subcircuit user/b0 () {\n"
                               "}\n");
    for (int i = 1; i <= 8; i++)
        off += (size_t)snprintf(src + off, sizeof(src) - off,
                                "subcircuit user/b%d () {\n"
                                "user/b%d()\n"
                                "user/b%d()\n"
                                "}\n",
                                i, i - 1, i - 1);
    snprintf(src + off, sizeof(src) - off, "user/b8()\n");
    region_count_is("a doubling chain of depth 8", src, 511);
    check("regions: the chain holds no constraint (limit 1 accepted)",
          adv_cr(src, 1, 0) == 0);

    /*
     * Call cost: the wires in a call's arguments, plus the bytes of a user
     * body's text, once per call.  The body of user/e is one comment line
     * of 13 bytes with its newline; it adds nothing to any table.
     */
    call_cost_is("a 13-byte body called twice",
                 HDR "subcircuit user/e () {\n"
                     "# 0123456789\n"
                     "}\n"
                     "user/e()\n"
                     "user/e()\n",
                 26);
    call_cost_is("5 argument wires, three calls, an empty body",
                 HDR "subcircuit user/f (%a : byte[5]) {\n"
                     "}\n"
                     "WITNESS -> %v : byte[5]\n"
                     "user/f(%v)\n"
                     "user/f(%v)\n"
                     "user/f(%v)\n",
                 15);
    call_cost_is("two registry calls of one argument wire",
                 HDR "WITNESS -> %x : byte\n"
                     "stdlib/crypto/aes/sbox(%x) -> %y\n"
                     "stdlib/crypto/aes/sbox(%y) -> %z\n",
                 2);
    /* b1 and b2 are two call lines of 10 bytes each; b2 is inlined once
     * and b1 twice: 3 * 20. */
    call_cost_is("nested bodies, each inlining counted",
                 HDR "subcircuit user/b0 () {\n"
                     "}\n"
                     "subcircuit user/b1 () {\n"
                     "user/b0()\n"
                     "user/b0()\n"
                     "}\n"
                     "subcircuit user/b2 () {\n"
                     "user/b1()\n"
                     "user/b1()\n"
                     "}\n"
                     "user/b2()\n",
                 60);

    /*
     * MAX_CALL_WIRES: the arguments of one call hold at most 2^21 wires.
     * Two whole vectors of 2^20 are at the bound; one more wire is over,
     * and it is refused when the argument is read, before the arity.
     */
    check("call wires: two arguments of 2^20 wires accepted",
          adv(HDR "subcircuit user/g (%a : byte[1048576], "
                  "%b : byte[1048576]) {\n"
                  "}\n"
                  "WITNESS -> %v : byte[1048576]\n"
                  "user/g(%v, %v)\n") == 0);
    check("call wires: 2^21 + 1 argument wires => LIMIT",
          adv(HDR "subcircuit user/g (%a : byte[1048576], "
                  "%b : byte[1048576]) {\n"
                  "}\n"
                  "WITNESS -> %v : byte[1048576]\n"
                  "user/g(%v, %v, %v[0])\n") == VOLEITH_SHIPSHAPE_ERR_LIMIT);
    /* The widest registry signature is CMAC with a 256-bit key and its
     * longest message: 2^20 + 32 argument wires. */
    check("call wires: 2^20 + 32 argument wires accepted",
          adv(HDR "subcircuit user/w (%k : byte[32], "
                  "%m : byte[1048576]) {\n"
                  "}\n"
                  "WITNESS -> %k : byte[32]\n"
                  "WITNESS -> %m : byte[1048576]\n"
                  "user/w(%k, %m)\n") == 0);

    /* A limit above the ceiling is clamped, and 0 selects the ceiling. */
    check("constraints, regions: limits above the ceilings accepted",
          adv_cr(HDR "WITNESS -> %a : byte[8]\n"
                     "ASSERT_ZERO %a\n",
                 VOLEITH_SHIPSHAPE_MAX_CONSTRAINTS + 1,
                 VOLEITH_SHIPSHAPE_MAX_REGIONS + 1) == 0);
}

/* ================================================================
 * MAX_SYNDROME_WORK (spec 3.7): over every ASSERT_SYNDROME after inlining,
 * t * 2^idx_bits + ones * p, ones the set bits among the (n0 - 1) * p
 * matrix bits.  It is what the statement costs to prove and to verify:
 * before the bound, a file of 138 bytes with one statement of two 24-bit
 * indexes took 124 s to prove and 3.0 s to verify (measured).  The
 * statements here are parsed, not proved.
 * ================================================================ */

/* Two 3-bit indexes over %g and four syndrome wires: t = 2, p = 4. */
#define SYN_DECLS                                                              \
    "WITNESS -> %g : byte[2]\n"                                                \
    "INSTANCE -> %s : byte[4]\n" BITS6
#define SYN_IDX "%b0 ++ %b1 ++ %b2 ++ %b3 ++ %b4 ++ %b5"

static void
test_syndrome_work(void)
{
    voleith_shipshape_limits_t lim = {0, 0, 0, 0, 0, 0, 0, 0};

    /* 2 * 2^3 leaves; 0x0B has three of its four matrix bits set. */
    syndrome_work_is("t 2, 3 bits, p 4, matrix 0x0B (16 + 3 * 4)",
                     HDR SYN_DECLS "ASSERT_SYNDROME 3 2 0x0B " SYN_IDX " %s\n",
                     28);
    /* The high bits of a block's last byte are not matrix bits. */
    syndrome_work_is("the same with the unused bits set (0xFB)",
                     HDR SYN_DECLS "ASSERT_SYNDROME 3 2 0xFB " SYN_IDX " %s\n",
                     28);
    syndrome_work_is("a zero matrix (16)",
                     HDR SYN_DECLS "ASSERT_SYNDROME 3 2 0x00 " SYN_IDX " %s\n",
                     16);
    syndrome_work_is("no matrix, n0 = 1 (16)",
                     HDR SYN_DECLS "ASSERT_SYNDROME 3 1 " SYN_IDX " %s\n", 16);
    /* Two blocks: 0x0B has three bits set and 0x06 two. */
    syndrome_work_is(
        "n0 = 3, matrix 0x0B06 (16 + 5 * 4)",
        HDR SYN_DECLS "ASSERT_SYNDROME 3 3 0x0B06 " SYN_IDX " %s\n", 36);
    /* One index of 6 bits: the work doubles with each index bit. */
    syndrome_work_is("t 1, 6 bits (64)",
                     HDR SYN_DECLS "ASSERT_SYNDROME 6 1 " SYN_IDX " %s\n", 64);
    /* The work of a file is the sum over its statements ... */
    syndrome_work_is("two statements (28 + 28)",
                     HDR SYN_DECLS "ASSERT_SYNDROME 3 2 0x0B " SYN_IDX " %s\n"
                                   "ASSERT_SYNDROME 3 2 0x0B " SYN_IDX " %s\n",
                     56);
    /* ... and a statement in a body counts once per inlining. */
    syndrome_work_is("one statement in a body called twice",
                     HDR
                     "subcircuit user/y (%g : byte[2], %s : byte[4]) {\n" BITS6
                     "ASSERT_SYNDROME 3 2 0x0B " SYN_IDX " %s\n"
                     "}\n"
                     "WITNESS -> %g : byte[2]\n"
                     "INSTANCE -> %s : byte[4]\n"
                     "user/y(%g, %s)\n"
                     "user/y(%g, %s)\n",
                     56);

    /*
     * The ceiling, with no caller limit: two indexes of 31 bits are 2^32,
     * at the bound; a third is over.  A caller limit above the ceiling is
     * clamped to it.
     */
    check("syndrome work: 2 * 2^31 at the ceiling accepted",
          adv(HDR "WITNESS -> %d : bit[62]\n"
                  "INSTANCE -> %s : byte[1]\n"
                  "ASSERT_SYNDROME 31 1 %d %s\n") == 0);
    check("syndrome work: 3 * 2^31 over the ceiling => LIMIT",
          adv(HDR
              "WITNESS -> %d : bit[93]\n"
              "INSTANCE -> %s : byte[1]\n"
              "ASSERT_SYNDROME 31 1 %d %s\n") == VOLEITH_SHIPSHAPE_ERR_LIMIT);
    lim.max_syndrome_work = UINT64_MAX;
    check("syndrome work: a limit above the ceiling is clamped",
          adv_lim(HDR "WITNESS -> %d : bit[93]\n"
                      "INSTANCE -> %s : byte[1]\n"
                      "ASSERT_SYNDROME 31 1 %d %s\n",
                  0, &lim) == VOLEITH_SHIPSHAPE_ERR_LIMIT &&
              adv_lim(HDR "WITNESS -> %d : bit[62]\n"
                          "INSTANCE -> %s : byte[1]\n"
                          "ASSERT_SYNDROME 31 1 %d %s\n",
                      0, &lim) == 0);
    /* The other limits do not see it: 94 wires, a constraint count of 187. */
    lim = (voleith_shipshape_limits_t){200, 200, 0, 0, 200, 0, 0, 0};
    check("syndrome work: refused under small wire and constraint limits",
          adv_lim(HDR "WITNESS -> %d : bit[93]\n"
                      "INSTANCE -> %s : byte[1]\n"
                      "ASSERT_SYNDROME 31 1 %d %s\n",
                  0, &lim) == VOLEITH_SHIPSHAPE_ERR_LIMIT);
}

/*
 * The syndrome wires of ASSERT_SYNDROME must be public (spec 5.15, S14): an
 * INSTANCE wire, a constant, or a gate with no witness slot over public
 * wires.  The prover and the verifier take them as known values, and a
 * proof over a committed one does not verify, so the statement is a type
 * error.
 */
#define SYN_D "WITNESS -> %d : bit[6]\n"
#define SYN_SUB                                                                \
    "subcircuit user/y (%d : bit[6], %s : byte[4]) {\n"                        \
    "ASSERT_SYNDROME 3 1 %d %s\n"                                              \
    "}\n"

static void
test_syndrome_public(void)
{
    check("syndrome s: INSTANCE wires accepted",
          adv(HDR SYN_D "INSTANCE -> %s : byte[4]\n"
                        "ASSERT_SYNDROME 3 1 %d %s\n") == 0);
    check("syndrome s: constants accepted",
          adv(HDR SYN_D "CONST 0x00 -> %z\n"
                        "ASSERT_SYNDROME 3 1 %d %z ++ %z ++ %z ++ %z\n") == 0);
    check("syndrome s: ADD of two INSTANCE vectors accepted",
          adv(HDR SYN_D "INSTANCE -> %a : byte[4]\n"
                        "INSTANCE -> %b : byte[4]\n"
                        "ADD %a %b -> %s\n"
                        "ASSERT_SYNDROME 3 1 %d %s\n") == 0);
    check("syndrome s: SQUARE of an INSTANCE wire accepted",
          adv(HDR SYN_D
              "INSTANCE -> %a : byte[4]\n"
              "SQUARE %a[0] -> %q\n"
              "ASSERT_SYNDROME 3 1 %d %q ++ %a[1] ++ %a[2] ++ %a[3]\n") == 0);
    check("syndrome s: a parameter bound to INSTANCE wires accepted",
          adv(HDR SYN_SUB SYN_D "INSTANCE -> %s : byte[4]\n"
                                "user/y(%d, %s)\n") == 0);

    check("syndrome s: WITNESS wires => TYPE",
          adv(HDR SYN_D
              "WITNESS -> %s : byte[4]\n"
              "ASSERT_SYNDROME 3 1 %d %s\n") == VOLEITH_SHIPSHAPE_ERR_TYPE);
    check("syndrome s: one WITNESS wire among INSTANCE wires => TYPE",
          adv(HDR SYN_D
              "INSTANCE -> %a : byte[4]\n"
              "WITNESS -> %w : byte\n"
              "ASSERT_SYNDROME 3 1 %d %a[0] ++ %a[1] ++ %w ++ %a[3]\n") ==
              VOLEITH_SHIPSHAPE_ERR_TYPE);
    check("syndrome s: ADD of an INSTANCE and a WITNESS vector => TYPE",
          adv(HDR SYN_D
              "INSTANCE -> %a : byte[4]\n"
              "WITNESS -> %b : byte[4]\n"
              "ADD %a %b -> %s\n"
              "ASSERT_SYNDROME 3 1 %d %s\n") == VOLEITH_SHIPSHAPE_ERR_TYPE);
    check("syndrome s: MUL of two INSTANCE wires => TYPE",
          adv(HDR SYN_D
              "INSTANCE -> %a : byte[4]\n"
              "MUL %a[0] %a[1] -> %m\n"
              "ASSERT_SYNDROME 3 1 %d %m ++ %a[1] ++ %a[2] ++ %a[3]\n") ==
              VOLEITH_SHIPSHAPE_ERR_TYPE);
    check("syndrome s: a parameter bound to WITNESS wires => TYPE",
          adv(HDR SYN_SUB SYN_D
              "WITNESS -> %s : byte[4]\n"
              "user/y(%d, %s)\n") == VOLEITH_SHIPSHAPE_ERR_TYPE);
    check("syndrome s: the index bits themselves => TYPE",
          adv(HDR SYN_D "ASSERT_SYNDROME 3 1 %d %d\n") ==
              VOLEITH_SHIPSHAPE_ERR_TYPE);
}

/* ================================================================
 * Name lookup at scale.  The parser finds a wire name in its scope, and a
 * `user/` name among the definitions, through an index whose cost per
 * lookup grows with the logarithm of the table.  Before 2.0.0 both were
 * scans (measured: 80,000 names in 97.7 s, 40,000 definitions in 18.9 s),
 * and at LOOKUP_N a scan does not finish inside the CTest default timeout
 * of 1,500 s (by the square law from those two figures, not measured).
 * ================================================================ */

#define LOOKUP_N ((size_t)400000) /* names of the flat scope; definitions */
#define LOOKUP_M ((size_t)20000)  /* names of the two checked scopes */
#define LOOKUP_SIG ((size_t)4000) /* parameters of the one wide signature */

/* Parse `src` with `tail` written at offset `base`; returns the code. */
static int
adv_tail(char *src, size_t cap, size_t base, const char *tail)
{
    size_t n = strlen(tail);

    if (n >= cap - base)
        return 1;
    memcpy(src + base, tail, n + 1);
    return adv_n(src, base + n);
}

static void
test_name_lookup(void)
{
    const size_t cap = LOOKUP_N * 64 + 4096;
    voleith_shipshape_parsed_t p;
    char name[64], tail[128];
    char *src;
    size_t off, base;
    int r, ok;

    src = malloc(cap);
    check("lookup: source buffer allocated", src != NULL);
    if (src == NULL)
        return;

    /*
     * One flat scope: LOOKUP_N constants, then one use of each, last name
     * first.  The names arrive in ascending (length, bytes) order.
     */
    off = (size_t)snprintf(src, cap, HDR);
    for (size_t i = 0; i < LOOKUP_N; i++)
        off +=
            (size_t)snprintf(src + off, cap - off, "CONST 0x00 -> %%c%zu\n", i);
    for (size_t i = 0; i < LOOKUP_N; i++)
        off += (size_t)snprintf(src + off, cap - off, "ASSERT_ZERO %%c%zu\n",
                                LOOKUP_N - 1 - i);
    r = voleith_shipshape_parse_buffer(&p, src, off, NULL);
    check("lookup: a flat scope of LOOKUP_N names parses", r == 0);
    snprintf(name, sizeof(name), "c%zu", LOOKUP_N - 1);
    check("lookup: flat scope, every declaration in the table",
          r == 0 && p.n_decls == LOOKUP_N &&
              strcmp(p.decls[LOOKUP_N - 1].name, name) == 0);
    voleith_shipshape_parsed_free(&p);

    /*
     * Each name resolves to its own entry: vector i has i % 8 + 1 elements
     * and the file uses its last one, which is out of range in any entry
     * that is shorter.
     */
    off = (size_t)snprintf(src, cap, HDR);
    for (size_t i = 0; i < LOOKUP_M; i++)
        off +=
            (size_t)snprintf(src + off, cap - off,
                             "WITNESS -> %%v%zu : byte[%zu]\n", i, i % 8 + 1);
    for (size_t i = 0; i < LOOKUP_M; i++) {
        size_t j = LOOKUP_M - 1 - i;

        off += (size_t)snprintf(src + off, cap - off,
                                "ASSERT_ZERO %%v%zu[%zu]\n", j, j % 8);
    }
    base = off;
    r = voleith_shipshape_parse_buffer(&p, src, off, NULL);
    ok = r == 0 && p.n_decls == LOOKUP_M;
    for (size_t i = 0; ok && i < LOOKUP_M; i++) {
        snprintf(name, sizeof(name), "v%zu", i);
        ok = p.decls[i].length == i % 8 + 1 &&
             strcmp(p.decls[i].name, name) == 0;
    }
    check("lookup: the last element of each of LOOKUP_M vectors resolves", ok);
    voleith_shipshape_parsed_free(&p);
    snprintf(tail, sizeof(tail), "ASSERT_ZERO %%v%zu[%zu]\n", LOOKUP_M / 2,
             (LOOKUP_M / 2) % 8 + 1);
    check("lookup: one element past a vector's own length => TYPE",
          adv_tail(src, cap, base, tail) == VOLEITH_SHIPSHAPE_ERR_TYPE);
    check("lookup: the first name defined again => REDEF",
          adv_tail(src, cap, base, "CONST 0x00 -> %v0\n") ==
              VOLEITH_SHIPSHAPE_ERR_REDEF);
    snprintf(tail, sizeof(tail), "CONST 0x00 -> %%v%zu\n", LOOKUP_M - 1);
    check("lookup: the last name defined again => REDEF",
          adv_tail(src, cap, base, tail) == VOLEITH_SHIPSHAPE_ERR_REDEF);
    snprintf(tail, sizeof(tail), "ASSERT_ZERO %%v%zu[0]\n", LOOKUP_M);
    check("lookup: the name after the last => UNDEF",
          adv_tail(src, cap, base, tail) == VOLEITH_SHIPSHAPE_ERR_UNDEF);
    check("lookup: the common prefix of every name => UNDEF",
          adv_tail(src, cap, base, "ASSERT_ZERO %v[0]\n") ==
              VOLEITH_SHIPSHAPE_ERR_UNDEF);
    snprintf(tail, sizeof(tail), "ASSERT_ZERO %%v%zu0[0]\n", LOOKUP_M - 1);
    check("lookup: a defined name with one more character => UNDEF",
          adv_tail(src, cap, base, tail) == VOLEITH_SHIPSHAPE_ERR_UNDEF);

    /*
     * A body scope of LOOKUP_M names, inlined twice.  Each inlining has its
     * own scope, and the caller's scope is in force again after it.
     */
    off = (size_t)snprintf(
        src, cap,
        HDR "subcircuit user/big (%%x : byte) -> (%%y : byte) {\n"
            "ADD %%x %%x -> %%t0\n");
    for (size_t i = 1; i < LOOKUP_M; i++)
        off += (size_t)snprintf(src + off, cap - off,
                                "ADD %%t%zu %%x -> %%t%zu\n", i - 1, i);
    off += (size_t)snprintf(src + off, cap - off,
                            "ADD %%t%zu %%x -> %%y\n"
                            "}\n"
                            "WITNESS -> %%a : byte\n"
                            "user/big(%%a) -> %%r0\n"
                            "user/big(%%r0) -> %%r1\n"
                            "ADD %%r0 %%r1 -> %%z\n",
                            LOOKUP_M - 1);
    base = off;
    r = voleith_shipshape_parse_buffer(&p, src, off, NULL);
    check("lookup: a body of LOOKUP_M names inlined twice parses",
          r == 0 && p.n_regions == 2);
    voleith_shipshape_parsed_free(&p);
    check("lookup: a body name used at the top level => UNDEF",
          adv_tail(src, cap, base, "ADD %t0 %a -> %q\n") ==
              VOLEITH_SHIPSHAPE_ERR_UNDEF);
    check("lookup: a parameter name used at the top level => UNDEF",
          adv_tail(src, cap, base, "ADD %x %a -> %q\n") ==
              VOLEITH_SHIPSHAPE_ERR_UNDEF);
    check("lookup: a caller name defined again after the calls => REDEF",
          adv_tail(src, cap, base, "ADD %a %z -> %r1\n") ==
              VOLEITH_SHIPSHAPE_ERR_REDEF);

    /* LOOKUP_N definitions, then one call of each, last definition first. */
    off = (size_t)snprintf(src, cap, HDR);
    for (size_t i = 0; i < LOOKUP_N; i++)
        off += (size_t)snprintf(src + off, cap - off,
                                "subcircuit user/f%zu () {\n"
                                "}\n",
                                i);
    for (size_t i = 0; i < LOOKUP_N; i++)
        off += (size_t)snprintf(src + off, cap - off, "user/f%zu()\n",
                                LOOKUP_N - 1 - i);
    base = off;
    r = voleith_shipshape_parse_buffer(&p, src, off, NULL);
    ok = r == 0 && p.n_regions == LOOKUP_N;
    for (size_t i = 0; ok && i < LOOKUP_N; i++) {
        snprintf(name, sizeof(name), "user/f%zu", LOOKUP_N - 1 - i);
        ok = strcmp(p.regions[i].name, name) == 0;
    }
    check("lookup: each of LOOKUP_N calls resolves to its own definition", ok);
    voleith_shipshape_parsed_free(&p);
    snprintf(tail, sizeof(tail),
             "subcircuit user/f%zu () {\n"
             "}\n",
             LOOKUP_N / 2);
    check("lookup: a definition repeated => REDEF",
          adv_tail(src, cap, base, tail) == VOLEITH_SHIPSHAPE_ERR_REDEF);
    snprintf(tail, sizeof(tail), "user/f%zu()\n", LOOKUP_N);
    check("lookup: a call of the name after the last => SUBCIRCUIT",
          adv_tail(src, cap, base, tail) == VOLEITH_SHIPSHAPE_ERR_SUBCIRCUIT);
    check("lookup: a call of the common prefix => SUBCIRCUIT",
          adv_tail(src, cap, base, "user/f()\n") ==
              VOLEITH_SHIPSHAPE_ERR_SUBCIRCUIT);

    /*
     * A signature of LOOKUP_SIG parameters on one line (under
     * MAX_LINE_BYTES): the names of a list are checked against each other
     * (S1) through the same index.  All distinct, then the last one given
     * the name of the first.
     */
    off = (size_t)snprintf(src, cap, HDR "subcircuit user/wide (");
    for (size_t i = 0; i + 1 < LOOKUP_SIG; i++)
        off += (size_t)snprintf(src + off, cap - off, "%%p%zu : byte, ", i);
    base = off;
    snprintf(tail, sizeof(tail),
             "%%p%zu : byte) {\n"
             "}\n",
             LOOKUP_SIG - 1);
    check("lookup: a signature of LOOKUP_SIG distinct parameters parses",
          adv_tail(src, cap, base, tail) == 0);
    check("lookup: its last parameter named as its first => REDEF",
          adv_tail(src, cap, base,
                   "%p0 : byte) {\n"
                   "}\n") == VOLEITH_SHIPSHAPE_ERR_REDEF);

    free(src);
}

int
main(void)
{
    printf("test_shipshape_adversarial: starting\n");
    test_goal2_rules();
    test_bounds_plus_one();
    test_illegal_bytes();
    test_truncations();
    test_general_ops();
    test_constraint_and_region_bounds();
    test_syndrome_work();
    test_syndrome_public();
    test_name_lookup();
    printf("test_shipshape_adversarial: %d/%d passed\n", pass_count,
           test_count);
    return (pass_count == test_count) ? 0 : 1;
}
