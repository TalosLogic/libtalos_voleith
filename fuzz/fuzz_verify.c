/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * fuzz_verify.c - libFuzzer harness for the raw verifiers: voleith_verify,
 * voleith_gf8_verify and voleith_gf16_verify, on a v2 and a v3 parameter
 * set.
 *
 * A proof is untrusted input: the verifier must stay memory-safe and
 * terminate on any byte sequence.  The trusted side is fixed
 * (fuzz_verify_common.h): the circuit, the parameter set, the public
 * instance and the fs_seed.  The input is one selector byte followed by the
 * proof:
 *
 *   byte 0      case, taken modulo 6: field (GF(2), GF(2^8), GF(2^16)) x
 *               set (em_128f, em_128f_v3)
 *   bytes 1..   the proof, header included
 *
 * A proof body has one valid length per case and random bytes do not pass
 * the header check, so fuzz_verify_seedgen writes one valid proof per case
 * as seeds; from them the fuzzer reaches the grinding check, the challenge
 * decoding, the vector-commitment reconstruction and, for inputs that keep
 * the commitment intact, the consistency and QuickSilver checks.
 *
 * The harness does not look at the verdict.  That no changed proof is
 * accepted is a soundness statement, tested elsewhere; this harness is for
 * memory safety and termination.
 *
 * Build with -DVOLEITH_FUZZ=ON (Clang); see fuzz/README.md.
 */

#include "fuzz_verify_common.h"

#include <stdlib.h>
#include <string.h>

int LLVMFuzzerInitialize(int *, char ***);
int LLVMFuzzerTestOneInput(const uint8_t *, size_t);

static fuzz_verify_circuits_t g_circuits;

int
LLVMFuzzerInitialize(int *argc, char ***argv)
{
    (void)argc;
    (void)argv;
    fuzz_verify_mk(&g_circuits);
    return 0;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    voleith_proof_t proof;
    uint8_t *copy;
    size_t len;

    if (size < 1u)
        return 0;
    len = size - 1u;

    /* Exact-size copy: an over-read lands in ASan-poisoned memory rather
     * than in the rest of the fuzz buffer. */
    copy = malloc(len != 0 ? len : 1);
    if (copy == NULL)
        return 0;
    memcpy(copy, data + 1, len);
    proof.data = copy;
    proof.len = len;

    (void)fuzz_verify_case(&g_circuits, data[0] % FUZZ_VERIFY_N_CASES, &proof);

    free(copy);
    return 0;
}
