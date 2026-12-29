/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * parsers/bristol.h - Bristol Fashion circuit parser
 *
 * Parses the Bristol Fashion boolean-circuit file format and constructs a
 * voleith_circuit_t that can be passed directly to voleith_prove /
 * voleith_verify.
 *
 * Bristol Fashion format summary:
 *   Line 1: <n_gates> <n_wires>
 *   Line 2: <n_input_values> <bits_1> <bits_2> ...
 *   Line 3: <n_output_values> <bits_1> <bits_2> ...
 *   <blank line>
 *   One gate line per gate: <n_in> <n_out> [in_wires...] <out_wire> <type>
 *
 * Supported gate types: XOR, AND, INV, EQ, EQW.
 * Unsupported (rejected): MAND and all other types.
 *
 * Because Bristol has no witness/instance distinction, callers supply a
 * per-input-value role array (voleith_bristol_config_t) that maps each
 * file input value to WITNESS or INSTANCE.
 *
 * Output wires are returned to the caller as voleith_wire_id arrays; the caller
 * attaches constraints (assert_equal, assert_zero) as their use case
 * demands.
 */

#ifndef VOLEITH_PARSERS_BRISTOL_H
#define VOLEITH_PARSERS_BRISTOL_H

#include <stddef.h>
#include <stdint.h>

#include "circuit.h"

/* ================================================================
 * Error codes
 * ================================================================ */

/*
 * All parse functions return 0 on success or one of these negative values
 * on failure.  Every error path frees any partial allocations before
 * returning, including the partially-built circuit.
 */
typedef enum {
    VOLEITH_BRISTOL_ERR_IO = -1,     /* file open / read failure */
    VOLEITH_BRISTOL_ERR_HEADER = -2, /* header lines malformed or missing */
    VOLEITH_BRISTOL_ERR_ROLE_MISMATCH =
        -3, /* n_input_roles != file's n_input_values */
    VOLEITH_BRISTOL_ERR_GATE_SYNTAX =
        -4, /* gate line malformed (wrong arity) */
    VOLEITH_BRISTOL_ERR_UNKNOWN_GATE = -5, /* gate type not in the v1 set */
    VOLEITH_BRISTOL_ERR_WIRE_ORDER =
        -6, /* input wire out of range or not yet defined, or
               output wire id out of range */
    VOLEITH_BRISTOL_ERR_WIRE_REDEF = -7, /* output wire id already assigned */
    VOLEITH_BRISTOL_ERR_WIRE_COUNT = -8, /* total wires defined != n_wires */
    VOLEITH_BRISTOL_ERR_ALLOC = -9,      /* allocation failure */
    VOLEITH_BRISTOL_ERR_OLD_FORMAT =
        -10, /* detected pre-Fashion older format */
    VOLEITH_BRISTOL_ERR_LIMIT =
        -11, /* declared wire count above the caller's max_wires */
} voleith_bristol_error_t;

/*
 * Default limit on the wire count a file may declare (header line 1), used
 * when voleith_bristol_config_t.max_wires is 0.  See "Untrusted files"
 * below.
 */
#define VOLEITH_BRISTOL_DEFAULT_MAX_WIRES ((size_t)1 << 28)

/* ================================================================
 * Input role configuration
 * ================================================================ */

/*
 * Whether a Bristol input value maps to a private witness or a public
 * instance in the proof system.  One role per input value (not per bit).
 */
typedef enum {
    VOLEITH_BRISTOL_WITNESS,  /* private input: bits go to add_witness() */
    VOLEITH_BRISTOL_INSTANCE, /* public input: bits go to add_instance() */
} voleith_bristol_input_role_t;

/*
 * Configuration passed to the parser.  The caller must supply one role entry
 * per input value declared in the file header; the parser validates that
 * n_input_roles matches the file's n_input_values and returns
 * VOLEITH_BRISTOL_ERR_ROLE_MISMATCH if they differ.
 *
 * max_wires is the largest wire count (header line 1) the parser accepts;
 * a file that declares more is refused with VOLEITH_BRISTOL_ERR_LIMIT before
 * anything is allocated from the count.  0 selects
 * VOLEITH_BRISTOL_DEFAULT_MAX_WIRES.  A caller may set it lower, or higher up
 * to the format's own maximum (wire ids are 32-bit, so a value above
 * UINT32_MAX means "no limit").  INITIALIZE THE WHOLE STRUCT, for example
 * `voleith_bristol_config_t cfg = {roles, n, 0};`, or `= {0}` before
 * assigning the fields: the field is new in 2.0.0, and a struct declared
 * without an initializer leaves it indeterminate.
 *
 * The parser does not retain a pointer to this struct after the parse call
 * returns.
 */
typedef struct {
    const voleith_bristol_input_role_t *input_roles; /* length n_input_roles */
    size_t n_input_roles;
    size_t max_wires; /* 0: VOLEITH_BRISTOL_DEFAULT_MAX_WIRES */
} voleith_bristol_config_t;

/* ================================================================
 * Parse result
 * ================================================================ */

/*
 * Output of a successful parse.  All pointer fields are heap-allocated;
 * use voleith_bristol_parsed_free() to release them all at once, or take
 * ownership of individual fields and free them separately.
 *
 * input_wires and output_wires are flattened across all input/output values
 * in file order.  Use input_value_sizes[i] to slice input_wires into the
 * bits belonging to each input value (and likewise for output).
 *
 * The circuit is built with topological ordering matching the file.  No
 * constraints are added by the parser; the caller attaches them via
 * voleith_circuit_assert_zero / voleith_circuit_assert_equal.
 *
 * Callers must validate n_input_values, input_value_sizes[], and
 * n_output_wires against their expected circuit shape before indexing
 * the returned arrays or sizing witness/instance buffers.  The parser
 * makes no assumptions about the circuit's purpose.
 */
typedef struct {
    voleith_circuit_t *circuit; /* parser-built circuit; caller frees */

    voleith_wire_id *input_wires; /* flattened input wire IDs, file order */
    size_t n_input_wires;         /* sum of input_value_sizes[] */

    voleith_wire_id *output_wires; /* flattened output wire IDs, file order */
    size_t n_output_wires;         /* sum of output_value_sizes[] */

    size_t *
        input_value_sizes; /* bit-counts per input value (length n_input_values) */
    size_t n_input_values;

    size_t *
        output_value_sizes; /* bit-counts per output value (length n_output_values) */
    size_t n_output_values;
} voleith_bristol_parsed_t;

/* ================================================================
 * Parse API
 * ================================================================ */

/*
 * Untrusted files.  The memory and time of a parse are bounded by the
 * length of the input and by max_wires, checked before any allocation that
 * depends on a header count:
 *
 *   - the gate count against the bytes that follow the header (a gate line
 *     is at least 9 bytes): VOLEITH_BRISTOL_ERR_GATE_SYNTAX, the code a
 *     gate list shorter than declared has always had;
 *   - the wire count against the input bits plus the gate count (every wire
 *     is an input bit or the output of one gate line):
 *     VOLEITH_BRISTOL_ERR_WIRE_COUNT, the code an undefined wire has always
 *     had;
 *   - the output-value count against the bytes left on its header line:
 *     VOLEITH_BRISTOL_ERR_HEADER;
 *   - the wire count against max_wires: VOLEITH_BRISTOL_ERR_LIMIT.
 *
 * The first three refuse only files the parser refused before, earlier and
 * without the allocation; a file with one of these defects and a malformed
 * gate line now reports the header-level code where it used to report the
 * gate's.  The declared input bits are the one count a file's length does
 * not bound (an input wire has no line of its own), which is what max_wires
 * is for.  voleith_bristol_parse_file reads the whole file into memory; the
 * caller chooses which file.
 *
 * Parse a Bristol Fashion circuit from the file at `path`.
 *
 * On success, fills `out` and returns 0.  The caller owns all fields of
 * `out` and must eventually call voleith_bristol_parsed_free() (or free
 * each field individually).
 *
 * On failure, returns a negative voleith_bristol_error_t code.  `out` is
 * zeroed before returning; no partial allocations are leaked.
 */
int voleith_bristol_parse_file(voleith_bristol_parsed_t *, const char *,
                               const voleith_bristol_config_t *);

/*
 * Parse a Bristol Fashion circuit from an in-memory buffer.
 *
 * `buf` must be NUL-terminated (or `len` bytes may be provided if the
 * buffer is not NUL-terminated; the parser reads at most `len` bytes).
 * If `len` is 0 the parser uses strlen(buf).
 *
 * Return value and ownership are the same as voleith_bristol_parse_file().
 */
int voleith_bristol_parse_buffer(voleith_bristol_parsed_t *, const char *,
                                 size_t, const voleith_bristol_config_t *);

/*
 * Release all memory owned by a parsed result.
 *
 * Safe to call on a zero-initialised struct (the common cleanup pattern:
 * declare as `voleith_bristol_parsed_t p = {0};` and call this
 * unconditionally on all exit paths).  Each pointer field is freed if
 * non-NULL; the circuit is released via voleith_circuit_free().
 * The struct is zeroed on return.
 */
void voleith_bristol_parsed_free(voleith_bristol_parsed_t *);

#endif /* VOLEITH_PARSERS_BRISTOL_H */
