/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * test_untrusted_alloc.c - what untrusted bytes can make the library
 * allocate, and whether a refused input gives all of it back.
 *
 * Three entry points take sizes from bytes the caller has not checked:
 *
 *   1. The Bristol parser.  The header's gate, wire and output-value counts
 *      are 32-bit numbers in a few bytes.  They must be refused when the
 *      input cannot hold what they declare, or when the wire count is above
 *      the caller's limit, before anything is allocated from them.  A file
 *      of 15 bytes used to get a wire map of 64 MiB, one of 25 bytes a
 *      circuit of 16,777,216 wires.
 *   2. The Shipshape parser.  A refused file must leave no allocation
 *      behind.  A byte-string selector followed by a byte the lexer refuses
 *      used to leak the decoded string.
 *   3. The erasure retriever.  voleith_rs_retriever_init sizes its chunk
 *      store from the metadata (k * chunk_size), so it must check that the
 *      metadata is the one R commits to before it allocates.  It used to
 *      allocate first.
 *
 * The allocator is intercepted with the linker's --wrap mechanism (GNU ld;
 * the CMake target is gated to non-Apple hosts, like
 * test_builder_alloc_fail).  The wrapper counts live blocks, records the
 * largest request, and can refuse requests above a threshold.  The threshold
 * keeps a regression from committing gigabytes on the machine that runs the
 * test: a parser that asks for the large block gets NULL, and the check on
 * the largest request fails.
 */

#include "bristol.h"
#include "proof.h"
#include "rs_dataset.h"
#include "rs_retriever.h"
#include "shipshape.h"

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* The real allocators, provided by the linker under --wrap. */
extern void *__real_malloc(size_t);
extern void *__real_calloc(size_t, size_t);
extern void *__real_realloc(void *, size_t);
extern void __real_free(void *);

void *__wrap_malloc(size_t);
void *__wrap_calloc(size_t, size_t);
void *__wrap_realloc(void *, size_t);
void __wrap_free(void *);

static long g_live;           /* blocks allocated and not yet freed */
static size_t g_max_req;      /* largest request since track_begin() */
static size_t g_refuse_above; /* refuse larger requests; 0: none */

static int
track_request(size_t n)
{
    if (n > g_max_req)
        g_max_req = n;
    return g_refuse_above != 0 && n > g_refuse_above;
}

void *
__wrap_malloc(size_t n)
{
    void *p;

    if (track_request(n))
        return NULL;
    p = __real_malloc(n);
    if (p != NULL)
        g_live++;
    return p;
}

void *
__wrap_calloc(size_t n, size_t sz)
{
    void *p;

    if (track_request(sz != 0 && n > SIZE_MAX / sz ? SIZE_MAX : n * sz))
        return NULL;
    p = __real_calloc(n, sz);
    if (p != NULL)
        g_live++;
    return p;
}

void *
__wrap_realloc(void *old, size_t n)
{
    void *p;

    if (track_request(n))
        return NULL;
    p = __real_realloc(old, n);
    if (old == NULL && p != NULL)
        g_live++;
    else if (old != NULL && p == NULL && n == 0)
        g_live--;
    return p;
}

void
__wrap_free(void *p)
{
    if (p != NULL)
        g_live--;
    __real_free(p);
}

/* Start a measurement: forget the largest request, set the threshold. */
static void
track_begin(size_t refuse_above)
{
    g_max_req = 0;
    g_refuse_above = refuse_above;
}

/* Stop refusing; g_max_req keeps the largest request of the measurement. */
static void
track_end(void)
{
    g_refuse_above = 0;
}

static int pass_count = 0;
static int test_count = 0;

static void
check(const char *group, const char *what, int cond)
{
    test_count++;
    if (cond)
        pass_count++;
    else
        printf("  FAIL: [%s] %s\n", group, what);
}

/* Requests above REFUSE are refused while a hostile input is parsed; a
 * refused input must not have asked for more than SMALL. */
#define REFUSE ((size_t)4 << 20)
#define SMALL ((size_t)64 << 10)

/* ------------------------------------------------------------ Bristol */

/*
 * Parse `file` under `cfg` with large requests refused.  Requires the
 * result code `want`; for a refusal, no request above SMALL; and in every
 * case no block left behind.
 */
static void
bristol_case(const char *name, const char *file,
             const voleith_bristol_config_t *cfg, int want, int want_small)
{
    voleith_bristol_parsed_t p;
    long live = g_live;
    int r;

    track_begin(REFUSE);
    r = voleith_bristol_parse_buffer(&p, file, strlen(file), cfg);
    if (r == 0)
        voleith_bristol_parsed_free(&p);
    track_end();
    if (r != want)
        printf("  [%s] returned %d, expected %d\n", name, r, want);
    check(name, "result code", r == want);
    if (want_small)
        check(name, "nothing large was requested", g_max_req <= SMALL);
    check(name, "no block left behind", g_live == live);
}

static void
test_bristol(void)
{
    voleith_bristol_input_role_t role = VOLEITH_BRISTOL_WITNESS;
    voleith_bristol_config_t none = {NULL, 0, 0};
    voleith_bristol_config_t one = {&role, 1, 0};
    voleith_bristol_config_t one_1000 = {&role, 1, 1000};
    voleith_bristol_config_t one_2p29 = {&role, 1, (size_t)1 << 29};
    voleith_bristol_config_t one_nolimit = {&role, 1, SIZE_MAX};
    voleith_bristol_parsed_t p;
    int r;

    printf("=== Bristol: header counts ===\n");

    /* Wires that no input bit and no gate line can define. */
    bristol_case("16,777,216 wires, no inputs, no gates",
                 "0 16777216\n0\n0\n\n", &none, VOLEITH_BRISTOL_ERR_WIRE_COUNT,
                 1);
    bristol_case("4,294,967,295 wires, no inputs, no gates",
                 "0 4294967295\n0\n0\n\n", &none,
                 VOLEITH_BRISTOL_ERR_WIRE_COUNT, 1);

    /* A gate count the input cannot hold (it would cover the wire count). */
    bristol_case("4,294,967,295 gates and wires, no gate lines",
                 "4294967295 4294967295\n0\n0\n\n", &none,
                 VOLEITH_BRISTOL_ERR_GATE_SYNTAX, 1);

    /* An output-value count its header line cannot hold. */
    bristol_case("4,294,967,295 output values, no sizes",
                 "0 0\n0\n4294967295\n\n", &none, VOLEITH_BRISTOL_ERR_HEADER,
                 1);
    bristol_case("3 output values, 2 sizes", "0 0\n0\n3 0 0\n\n", &none,
                 VOLEITH_BRISTOL_ERR_HEADER, 1);

    /* Input bits: bounded by max_wires only. */
    bristol_case("1,001 input bits, max_wires 1,000", "0 1001\n1 1001\n0\n\n",
                 &one_1000, VOLEITH_BRISTOL_ERR_LIMIT, 1);
    bristol_case("1,000 input bits, max_wires 1,000", "0 1000\n1 1000\n0\n\n",
                 &one_1000, 0, 0);
    bristol_case("2^28 + 1 input bits, default max_wires",
                 "0 268435457\n1 268435457\n0\n\n", &one,
                 VOLEITH_BRISTOL_ERR_LIMIT, 1);

    /*
     * A caller may raise the limit.  The count is then accepted and the
     * parser goes on to allocate the wire map, which this test's allocator
     * refuses: the code is ERR_ALLOC, not ERR_LIMIT, and the request seen is
     * the map (4 bytes per wire; above SIZE_MAX on a 32-bit size_t).
     */
    track_begin(REFUSE);
    r = voleith_bristol_parse_buffer(&p, "0 268435457\n1 268435457\n0\n\n", 0,
                                     &one_2p29);
    check("2^28 + 1 input bits, max_wires 2^29", "accepted by the limit",
          r == VOLEITH_BRISTOL_ERR_ALLOC &&
              g_max_req >= (size_t)268435457 * 4u);
    track_begin(REFUSE);
    r = voleith_bristol_parse_buffer(&p, "0 4294967295\n1 4294967295\n0\n\n", 0,
                                     &one_nolimit);
    check("2^32 - 1 input bits, max_wires SIZE_MAX", "accepted by the limit",
          r == VOLEITH_BRISTOL_ERR_ALLOC && g_max_req >= (size_t)UINT32_MAX);
    track_end();

    /*
     * The shortest gate line there is ("1 1 0 0EQ", 9 bytes), alone and in
     * a file that is exactly as long as its gate count needs: the bound on
     * the gate count must not refuse a file the gate loop accepts.
     */
    bristol_case("one gate, shortest line, no final newline",
                 "1 1\n0\n1 1\n\n1 1 0 0EQ", &none, 0, 0);
    bristol_case("three gates, shortest lines, no final newline",
                 "3 3\n0\n1 3\n\n1 1 0 0EQ\n1 1 1 1EQ\n1 1 0 2EQ", &none, 0, 0);
    /* One gate line short of the header: the code this always had. */
    bristol_case("three gates declared, two lines",
                 "3 3\n0\n1 3\n\n1 1 0 0EQ\n1 1 1 1EQ\n", &none,
                 VOLEITH_BRISTOL_ERR_GATE_SYNTAX, 1);
}

/* ---------------------------------------------------------- Shipshape */

#define SS_HEADER                                                              \
    ".shipshape 2\nfield GF(2^8) irreducible 0x11B\nstdlib crypto-v1\n\n"      \
    "WITNESS -> %key : byte[16]\nINSTANCE -> %fixed : byte[8]\n"
#define SS_CALL "stdlib/crypto/kdf/ctr_cmac_aes_128_norm"

static void
shipshape_case(const char *name, const char *file, int want_ok)
{
    voleith_shipshape_parsed_t p;
    long live = g_live;
    int r;

    r = voleith_shipshape_parse_buffer(&p, file, strlen(file), NULL);
    if (r == 0)
        voleith_shipshape_parsed_free(&p);
    check(name, want_ok ? "parses" : "refused", want_ok ? r == 0 : r < 0);
    if (g_live != live)
        printf("  [%s] %ld block(s) left behind\n", name, g_live - live);
    check(name, "no block left behind", g_live == live);
}

static void
test_shipshape(void)
{
    printf("=== Shipshape: a refused file leaves nothing allocated ===\n");
    shipshape_case("valid call", SS_HEADER SS_CALL "[32](%key, %fixed) -> %d\n",
                   1);
    /* '$' is not a token: the lexer refuses it after the selector. */
    shipshape_case("byte-string selector, then a lexer error",
                   SS_HEADER SS_CALL "[0x00112233 $](%key, %fixed) -> %d\n", 0);
    shipshape_case("one-byte selector, then a lexer error",
                   SS_HEADER SS_CALL "[0x00 $](%key, %fixed) -> %d\n", 0);
    shipshape_case("integer selector, byte string, then a lexer error",
                   SS_HEADER SS_CALL "[32, 0x0011 $](%key, %fixed) -> %d\n", 0);
    shipshape_case("integer selector, then a lexer error",
                   SS_HEADER SS_CALL "[32 $](%key, %fixed) -> %d\n", 0);
    shipshape_case("byte-string selector of the wrong kind",
                   SS_HEADER SS_CALL "[0x00112233](%key, %fixed) -> %d\n", 0);
    shipshape_case("byte-string selector, line ends",
                   SS_HEADER SS_CALL "[0x00112233\n", 0);
}

/* ---------------------------------------------------------- retriever */

static void
meta_set(voleith_rs_metadata_t *m, uint32_t chunk_size, uint64_t file_len,
         uint16_t n, uint16_t k)
{
    memset(m, 0, sizeof(*m));
    m->cr_profile = VOLEITH_RS_CR_128;
    m->chunk_size = chunk_size;
    m->file_len = file_len;
    m->n = n;
    m->k = k;
}

static int
retriever_try(const char *name, const uint8_t *root, const uint8_t *R,
              const voleith_rs_metadata_t *m)
{
    voleith_rs_retriever_t r;
    long live = g_live;
    int rc;

    track_begin(REFUSE);
    rc = voleith_rs_retriever_init(
        &r, VOLEITH_RS_CR_128, NULL, &voleith_params_em_128f,
        VOLEITH_EC_MATRIX_CAUCHY, 0, root, R, 32, m, NULL);
    if (rc == VOLEITH_EC_OK)
        voleith_rs_retriever_free(&r);
    track_end();
    check(name, "no block left behind", g_live == live);
    return rc;
}

static void
test_retriever(void)
{
    voleith_rs_metadata_t m;
    uint8_t root[32], other_root[32], R[32], forged_R[32];
    int rc;

    printf("=== Retriever: R is checked before the chunk store is sized ===\n");
    memset(root, 0x11, sizeof(root));
    memset(other_root, 0x12, sizeof(other_root));
    memset(forged_R, 0x22, sizeof(forged_R));

    /* A descriptor nobody committed to: 1 GiB chunks under an arbitrary R. */
    meta_set(&m, (uint32_t)1 << 30, (uint64_t)1 << 30, 1, 1);
    rc = retriever_try("1 GiB chunk, arbitrary R", root, forged_R, &m);
    check("1 GiB chunk, arbitrary R", "refused as a verification failure",
          rc == VOLEITH_EC_ERR_VERIFY);
    check("1 GiB chunk, arbitrary R", "nothing large was requested",
          g_max_req <= SMALL);

    /* The honest case: R computed from this root and metadata. */
    meta_set(&m, 64, 128, 4, 2);
    check("honest descriptor", "R computed",
          voleith_rs_compute_R(root, sizeof(root), &m, R, sizeof(R)) ==
              VOLEITH_EC_OK);
    rc = retriever_try("honest descriptor", root, R, &m);
    check("honest descriptor", "init succeeds", rc == VOLEITH_EC_OK);

    /* The same R with one field of the descriptor changed. */
    meta_set(&m, 65, 128, 4, 2);
    check("chunk_size changed", "refused",
          retriever_try("chunk_size changed", root, R, &m) ==
              VOLEITH_EC_ERR_VERIFY);
    meta_set(&m, 64, 129, 4, 2);
    check("file_len changed", "refused",
          retriever_try("file_len changed", root, R, &m) ==
              VOLEITH_EC_ERR_VERIFY);
    meta_set(&m, 64, 128, 5, 2);
    check("n changed", "refused",
          retriever_try("n changed", root, R, &m) == VOLEITH_EC_ERR_VERIFY);
    meta_set(&m, 64, 128, 4, 3);
    check("k changed", "refused",
          retriever_try("k changed", root, R, &m) == VOLEITH_EC_ERR_VERIFY);
    meta_set(&m, 64, 128, 4, 2);
    check("root changed", "refused",
          retriever_try("root changed", other_root, R, &m) ==
              VOLEITH_EC_ERR_VERIFY);
}

int
main(void)
{
    test_bristol();
    test_shipshape();
    test_retriever();
    printf("%d/%d tests passed\n", pass_count, test_count);
    return pass_count == test_count ? 0 : 1;
}
