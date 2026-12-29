/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * test_crt_wcrt.c - FAEST v3 CRT lift (Wcrt) known-answer test.
 *
 * The lead correctness checkpoint for block-1 T1.1.  For each FAEST-EM
 * parameter set it:
 *
 *   1. builds the CRT tables (moduli, Mtree, Wcrt) clean-room from the
 *      spec (crt/crt_tables.c);
 *   2. self-check (spec Section 6.2 property 1): reconstructs Delta =
 *      Wcrt * Delta' and confirms its residues modulo each M_i match
 *      the corresponding residue block of Delta'.  This holds for ANY
 *      consistent choice of moduli, so it isolates an arithmetic bug
 *      from a moduli-selection mismatch;
 *   3. KAT: confirms ToField(Wcrt * Delta') equals the oracle's
 *      expected bytes (tests/crt_wcrt_kat.inc, from faest-ref v3.0.3).
 *
 * The KAT pins the same-degree irreducible ordering: the match holds
 * under the VCRT_IRRED_ORDER convention (ascending coefficient-integer
 * value) that voleith_vcrt_build uses.  On a KAT failure this dumps the moduli
 * so a convention regression is diagnosable at a glance.
 */

#include "crt_tables.h"
#include "gf2x.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "crt_wcrt_kat.inc"

static int test_count = 0;
static int pass_count = 0;

static void
check(const char *name, int cond)
{
    test_count++;
    if (cond)
        pass_count++;
    else
        printf("  FAIL: %s\n", name);
}

static void
print_hex(const char *label, const uint8_t *b, size_t n)
{
    printf("    %s: ", label);
    for (size_t i = 0; i < n; i++)
        printf("%02x", b[i]);
    printf("\n");
}

static void
print_moduli(const vcrt_tables_t *t)
{
    printf("    moduli:");
    for (unsigned int i = 0; i < t->tau; i++)
        printf(" d%u=0x%llx", t->di[i], (unsigned long long)t->Mi[i].w[0]);
    printf("\n");
}

/*
 * Spec Section 6.2 property 1: for Delta = Wcrt * Delta', the residue of
 * Delta modulo M_i must equal residue block i of Delta'.  Returns 1 if
 * it holds for every tree, else 0.
 */
static int
check_property1(const vcrt_tables_t *t, const uint8_t *delta_prime,
                const uint8_t *dbin_bytes, size_t dbin_len)
{
    gf2x_t dbin, r;

    voleith_gf2x_load_bytes(&dbin, dbin_bytes, dbin_len);
    for (unsigned int i = 0; i < t->tau; i++) {
        voleith_gf2x_mod(&r, &dbin, &t->Mi[i]);
        for (unsigned int b = 0; b < t->di[i]; b++) {
            unsigned int g = t->start[i] + b;
            unsigned int want = (delta_prime[g / 8] >> (g % 8)) & 1u;
            if (voleith_gf2x_getbit(&r, b) != want)
                return 0;
        }
    }
    return 1;
}

int
main(void)
{
    size_t nkats = sizeof(crt_wcrt_kats) / sizeof(crt_wcrt_kats[0]);
    vcrt_tables_t *t = calloc(1, sizeof(*t));

    if (t == NULL) {
        printf("FAIL: allocation\n");
        return 1;
    }

    for (size_t idx = 0; idx < nkats; idx++) {
        const struct crt_wcrt_kat *kat = &crt_wcrt_kats[idx];
        uint8_t out[32];
        char name[80];

        snprintf(name, sizeof(name), "%s build", kat->name);
        if (voleith_vcrt_build(t, kat->set) != 0) {
            check(name, 0);
            continue;
        }
        check(name, 1);

        snprintf(name, sizeof(name), "%s n_delta bytes", kat->name);
        check(name, (t->n_delta + 7) / 8 == kat->delta_len);
        snprintf(name, sizeof(name), "%s lambda bytes", kat->name);
        check(name, t->lambda / 8 == kat->expected_len);

        voleith_vcrt_apply_wcrt(t, kat->delta, out, kat->expected_len);

        snprintf(name, sizeof(name), "%s property-1 (self-consistent CRT lift)",
                 kat->name);
        check(name, check_property1(t, kat->delta, out, kat->expected_len));

        snprintf(name, sizeof(name), "%s KAT (ToField(Wcrt*Delta'))",
                 kat->name);
        if (memcmp(out, kat->expected, kat->expected_len) == 0) {
            check(name, 1);
        } else {
            check(name, 0);
            print_hex("got     ", out, kat->expected_len);
            print_hex("expected", kat->expected, kat->expected_len);
            print_moduli(t);
        }
    }

    free(t);
    printf("test_crt_wcrt: %d/%d checks passed\n", pass_count, test_count);
    return (pass_count == test_count) ? 0 : 1;
}
