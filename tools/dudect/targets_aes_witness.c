/* Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * AES witness-builder timing targets.
 *
 *   voleith_aes128_norm_gf8_build_witness   (circuits/aes_norm_gf8_circuit.c)
 *   voleith_aes128_d7_gf8_build_witness     (circuits/aes_d7_gf8_circuit.c)
 *
 * A witness builder runs AES on the prover's secret: the key here.  The
 * plaintext is public and the same in both classes.  The classes are two
 * fixed keys that differ in what reaches the first-round S-boxes:
 *
 *   class 0: key = plaintext, so all sixteen first-round S-box inputs are
 *            zero;
 *   class 1: key = plaintext ^ 0xa5.., so none is.
 *
 * Zero is the input a variable-time inversion treats differently.  Until
 * 2.0.0 the norm-form builder inverted with a loop that returned at once
 * for zero: its median time was 13 % lower in class 0 than in class 1 on
 * the machine that found it, and this target reports that as a leak when
 * run against that code.  The degree-7 builder used a 256-byte S-box table
 * then; a table lookup is a secret-indexed memory access, which a timing
 * test of this kind does not reliably see, so for the degree-7 target a
 * pass is a regression guard for the computed S-box and not evidence about
 * tables.
 *
 * The AES-256 builders, the CMAC and KDF builders and the node hashes call
 * the same data-path and key-schedule code.
 */
#include "dudect_target.h"

#include "aes_d7_gf8_circuit.h"
#include "aes_norm_gf8_circuit.h"

#include <stdint.h>
#include <string.h>

static volatile uint8_t aes_wb_sink;

typedef struct {
    uint8_t key[16];
    uint8_t pt[16];
} aes_wb_state_t;

static const uint8_t aes_wb_plaintext[16] = {0x32, 0x43, 0xf6, 0xa8, 0x88, 0x5a,
                                             0x30, 0x8d, 0x31, 0x31, 0x98, 0xa2,
                                             0xe0, 0x37, 0x07, 0x34};

static void
aes_wb_setup(int cls, void *state)
{
    aes_wb_state_t *s = (aes_wb_state_t *)state;

    memcpy(s->pt, aes_wb_plaintext, 16);
    for (int i = 0; i < 16; i++)
        s->key[i] = (uint8_t)(aes_wb_plaintext[i] ^ (cls ? 0xa5u : 0x00u));
}

static void
aes128_norm_wb_run(const void *state)
{
    const aes_wb_state_t *s = (const aes_wb_state_t *)state;
    uint8_t witness[VOLEITH_AES128_NORM_GF8_WITNESS_BYTES];
    uint8_t ct[16];

    voleith_aes128_norm_gf8_build_witness(s->key, s->pt, witness, ct);
    /* Visible side effect to defeat dead-code elimination. */
    aes_wb_sink ^= witness[VOLEITH_AES128_NORM_GF8_WITNESS_BYTES - 1] ^ ct[0];
}

static void
aes128_d7_wb_run(const void *state)
{
    const aes_wb_state_t *s = (const aes_wb_state_t *)state;
    uint8_t witness[VOLEITH_AES128_D7_GF8_WITNESS_BYTES];
    uint8_t ct[16];

    voleith_aes128_d7_gf8_build_witness(s->key, s->pt, witness, ct);
    aes_wb_sink ^= witness[VOLEITH_AES128_D7_GF8_WITNESS_BYTES - 1] ^ ct[0];
}

const dudect_target_t target_voleith_aes128_norm_gf8_build_witness = {
    .name = "voleith_aes128_norm_gf8_build_witness",
    .setup_class = aes_wb_setup,
    .run = aes128_norm_wb_run,
    .state_size = sizeof(aes_wb_state_t),
    .reps_per_trial = 1,
};

const dudect_target_t target_voleith_aes128_d7_gf8_build_witness = {
    .name = "voleith_aes128_d7_gf8_build_witness",
    .setup_class = aes_wb_setup,
    .run = aes128_d7_wb_run,
    .state_size = sizeof(aes_wb_state_t),
    .reps_per_trial = 1,
};
