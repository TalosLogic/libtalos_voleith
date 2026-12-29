/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * fuzz_shipshape.c - libFuzzer harness for the Shipshape (.ship) parser
 * entry point (ISA 1.5 last parser invariant; 8.4 item 11).
 *
 * A .ship file is untrusted input; the parser must stay memory-safe and
 * terminate on any byte sequence.  This harness feeds arbitrary bytes to
 * voleith_shipshape_parse_buffer.  When a file parses it also runs the
 * generic witness generator over the result, on all-zero inputs: that walks
 * every wire and every constraint table the file wrote, the round-pair map
 * included, which the parse alone does not.  The result is ignored (zero
 * inputs seldom satisfy a circuit).  No proof is made or verified.  Build
 * with -DVOLEITH_FUZZ=ON (Clang); see fuzz/README.md.
 */

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "shipshape.h"
#include "shipshape_witness.h"

/* Run the witness generator on all-zero inputs and discard what it makes. */
static void
witness_gen_zero(const voleith_shipshape_parsed_t *p)
{
    size_t ext_len = voleith_shipshape_external_witness_len(p);
    size_t inst_len = voleith_gf8_circuit_instance_count(p->circuit);
    uint8_t *ext, *inst, *wit = NULL;
    size_t wit_len = 0;

    ext = calloc(ext_len ? ext_len : 1, 1);
    inst = calloc(inst_len ? inst_len : 1, 1);
    if (ext != NULL && inst != NULL &&
        voleith_shipshape_witness_gen(p, ext, ext_len, inst, inst_len,
                                      VOLEITH_SHIPSHAPE_WITGEN_SELF_CHECK, &wit,
                                      &wit_len) == 0)
        free(wit);
    free(ext);
    free(inst);
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    voleith_shipshape_parsed_t p;
    voleith_shipshape_limits_t limits;
    char *copy;

    /*
     * parse_buffer treats len == 0 as "call strlen", so it needs a
     * NUL-terminated buffer; fuzz data is not terminated.  Copy into a
     * size + 1 buffer (the same invariant parse_file guarantees) and pass the
     * explicit length.  The exact-size copy keeps AddressSanitizer able to
     * catch a one-past-the-end read.
     */
    copy = malloc(size + 1);
    if (copy == NULL)
        return 0;
    memcpy(copy, data, size);
    copy[size] = '\0';

    /*
     * Tight resource limits so a single input cannot drive a multi-gigabyte
     * allocation and stall the fuzzer.  The parser is memory-safe regardless
     * of the limits; these only bound throughput.
     */
    limits.max_wires = (size_t)1 << 16;
    limits.max_gates = (size_t)1 << 16;
    limits.max_file_bytes = (size_t)1 << 20;
    limits.max_line_bytes = (size_t)1 << 16;
    limits.max_constraints = (size_t)1 << 16;
    limits.max_regions = (size_t)1 << 12;
    limits.max_call_cost = (uint64_t)1 << 22;
    limits.max_syndrome_work = (uint64_t)1 << 20;

    if (voleith_shipshape_parse_buffer(&p, copy, size, &limits) == 0) {
        witness_gen_zero(&p);
        voleith_shipshape_parsed_free(&p);
    }

    free(copy);
    return 0;
}
