/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * fuzz_verify_seedgen.c - write the seed corpus of fuzz_verify: one valid
 * proof per case, each preceded by its selector byte.
 *
 * A proof is binary and cannot be written by hand, so the seeds are
 * generated from the statements of fuzz_verify_common.h, the ones the
 * harness verifies against.  They are regenerable and go under the
 * gitignored corpus-work tree:
 *
 *   mkdir -p fuzz/corpus-work/verify
 *   ./build-fuzz/fuzz/fuzz_verify_seedgen fuzz/corpus-work
 *
 * The prover seed is a constant: the library has no random source, the
 * statements hold no secret, and a fixed seed makes the corpus reproducible.
 */

#include "fuzz_verify_common.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const uint8_t PROVER_SEED[32] = "voleith-fuzz-verify prover seed";

static int
prove_case(const fuzz_verify_circuits_t *cs, unsigned int k,
           voleith_proof_t *out)
{
    const voleith_params_t *p = fuzz_verify_params(k);
    const uint8_t *fs = (const uint8_t *)FUZZ_VERIFY_FS_SEED;

    switch (k / 2u) {
    case 0:
        if (cs->bit == NULL)
            return -1;
        return voleith_prove(out, p, cs->bit, fuzz_verify_bit_wit,
                             sizeof(fuzz_verify_bit_wit), fuzz_verify_bit_inst,
                             sizeof(fuzz_verify_bit_inst), fs,
                             FUZZ_VERIFY_FS_SEED_LEN, NULL, PROVER_SEED);
    case 1:
        if (cs->gf8 == NULL)
            return -1;
        return voleith_gf8_prove(
            out, p, cs->gf8, fuzz_verify_gf8_wit, sizeof(fuzz_verify_gf8_wit),
            fuzz_verify_gf8_inst, sizeof(fuzz_verify_gf8_inst), fs,
            FUZZ_VERIFY_FS_SEED_LEN, NULL, PROVER_SEED);
    default:
        if (cs->gf16 == NULL)
            return -1;
        return voleith_gf16_prove(out, p, cs->gf16, fuzz_verify_gf16_wit, 2,
                                  fuzz_verify_gf16_inst, 1, fs,
                                  FUZZ_VERIFY_FS_SEED_LEN, NULL, PROVER_SEED);
    }
}

static int
write_seed(const char *path, uint8_t selector, const voleith_proof_t *proof)
{
    FILE *f = fopen(path, "wb");

    if (f == NULL) {
        fprintf(stderr, "seedgen: cannot open %s for writing\n", path);
        return -1;
    }
    if (fwrite(&selector, 1, 1, f) != 1 ||
        fwrite(proof->data, 1, proof->len, f) != proof->len) {
        fprintf(stderr, "seedgen: short write to %s\n", path);
        fclose(f);
        return -1;
    }
    fclose(f);
    printf("seedgen: wrote %zu bytes to %s\n", proof->len + 1u, path);
    return 0;
}

int
main(int argc, char **argv)
{
    static const char *const names[FUZZ_VERIFY_N_CASES] = {
        "bit_em_128f",    "bit_em_128f_v3", "gf8_em_128f",
        "gf8_em_128f_v3", "gf16_em_128f",   "gf16_em_128f_v3",
    };
    const char *outdir = (argc > 1) ? argv[1] : "fuzz/corpus-work";
    fuzz_verify_circuits_t cs;
    char path[1024];
    int rc = 0;

    fuzz_verify_mk(&cs);
    for (unsigned int k = 0; k < FUZZ_VERIFY_N_CASES; k++) {
        voleith_proof_t proof = {NULL, 0};

        if (prove_case(&cs, k, &proof) != 0) {
            fprintf(stderr, "seedgen: prove failed for %s\n", names[k]);
            rc = 1;
            continue;
        }
        /* The seed must verify in the harness, or it steers nothing. */
        if (fuzz_verify_case(&cs, k, &proof) != 0) {
            fprintf(stderr, "seedgen: self-verify failed for %s\n", names[k]);
            rc = 1;
        } else {
            snprintf(path, sizeof(path), "%s/verify/valid_%s", outdir,
                     names[k]);
            if (write_seed(path, (uint8_t)k, &proof) != 0)
                rc = 1;
        }
        voleith_proof_free(&proof);
    }
    voleith_circuit_free(cs.bit);
    voleith_gf8_circuit_free(cs.gf8);
    voleith_gf16_circuit_free(cs.gf16);
    return rc;
}
