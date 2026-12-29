/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * kdf_ctr_cmac_d7_gf8_circuit.h - KDF in Counter Mode (NIST SP 800-108r1-upd1
 * Section 4.1) using GF(2^8) AES-CMAC with the FAEST v3 degree-7 S-box.
 *
 * Sibling of kdf_ctr_cmac_norm_gf8_circuit.h: same derived key material (same
 * NIST KDF, same AES-CMAC PRF), but each inner AES call uses the degree-7
 * data path, so the witness is smaller.  The KDF-CTR mode logic is shared
 * verbatim with the norm circuit through kdf_ctr_cmac_gf8_internal.h
 * (variant 2).
 */

#ifndef VOLEITH_KDF_CTR_CMAC_D7_GF8_CIRCUIT_H
#define VOLEITH_KDF_CTR_CMAC_D7_GF8_CIRCUIT_H

#include "../proof/circuit.h" /* VOLEITH_STACK_BUF_MAX */
#include "../proof/gf8_circuit.h"
#include "aes_cmac_d7_gf8_circuit.h" /* aes_cmac_d7_gf8_* helpers */
#include <stddef.h>
#include <stdint.h>

/*
 * voleith_kdf_ctr_cmac_d7_gf8_circuit - KDF-CTR(AES-CMAC), degree-7 S-box data path.
 * Arguments and return value match voleith_kdf_ctr_cmac_norm_gf8_circuit:
 * returns 0, or -1 if (4 + fixed_input_bytes) exceeds the internal stack-VLA
 * bound, key_bytes is not 16 or 32, output_bytes is 0 or more than 2^32 - 1
 * blocks of 16 bytes, or a required array is NULL.  The witness builder
 * returns -1 for the same arguments, for a failed allocation and for a
 * witness whose size does not fit a size_t, and writes nothing then.
 */
int voleith_kdf_ctr_cmac_d7_gf8_circuit(
    voleith_gf8_circuit_t *c, const voleith_gf8_wire_id *key, size_t key_bytes,
    const voleith_gf8_wire_id *fixed_input, size_t fixed_input_bytes,
    voleith_gf8_wire_id *output, size_t output_bytes);

/* Total AES calls: n * voleith_aes_cmac_d7_gf8_n_aes_calls(4 + fixed_input_bytes),
 * where n = ceil(output_bytes / 16).  0 for an output or a fixed-input
 * length the builders refuse and for a count that does not fit a size_t. */
static inline size_t
voleith_kdf_ctr_cmac_d7_gf8_n_aes_calls(size_t output_bytes,
                                        size_t fixed_input_bytes)
{
    size_t n, per;

    /* An output length the builders refuse (none, one of more than 2^32 - 1
     * blocks, the range of the counter, or one whose block count wraps) has
     * no AES call: 0, so that no size is given for a call that fails. */
    if (output_bytes == 0 || output_bytes > SIZE_MAX - 15u ||
        (uint64_t)((output_bytes + 15u) / 16u) > UINT32_MAX)
        return 0;
    /* A fixed input the builders refuse, in the terms of their test (the
     * 4 + fixed_input_bytes wire ids of a message in VOLEITH_STACK_BUF_MAX
     * bytes): 0 as well.  Written so that the sum below cannot wrap. */
    if (fixed_input_bytes >
        VOLEITH_STACK_BUF_MAX / sizeof(voleith_gf8_wire_id) - 4u)
        return 0;
    n = (output_bytes + 15) / 16;
    per = voleith_aes_cmac_d7_gf8_n_aes_calls(4 + fixed_input_bytes);
    if (n > SIZE_MAX / per) /* the count does not fit a size_t */
        return 0;
    return n * per;
}

/* Required witness buffer size:
 *   key_bytes + voleith_kdf_ctr_cmac_d7_gf8_n_aes_calls(...) * inv_per_call
 * where inv_per_call = VOLEITH_AES128_D7_GF8_WITNESS_BYTES - 16 (AES-128) or
 * VOLEITH_AES256_D7_GF8_WITNESS_BYTES - 32 (AES-256).  0 for what the
 * builders refuse: a key_bytes other than 16 or 32, an output of 0 bytes,
 * of more than 2^32 - 1 blocks or one whose block count wraps, a fixed input
 * above their limit; and 0 for a size that does not fit a size_t (no
 * accepted length where size_t has 64 bits), which the witness builder
 * refuses as well. */
static inline size_t
voleith_kdf_ctr_cmac_d7_gf8_witness_bytes(size_t key_bytes, size_t output_bytes,
                                          size_t fixed_input_bytes)
{
    size_t inv_per_call = (key_bytes == 16)
                              ? (VOLEITH_AES128_D7_GF8_WITNESS_BYTES - 16u)
                              : (VOLEITH_AES256_D7_GF8_WITNESS_BYTES - 32u);
    size_t calls = voleith_kdf_ctr_cmac_d7_gf8_n_aes_calls(output_bytes,
                                                           fixed_input_bytes);

    /* What the builders refuse (a key that is not 16 or 32 bytes; an output
     * or a fixed-input length, which has no AES call above), and a size that
     * does not fit a size_t, which the witness builder refuses as well. */
    if ((key_bytes != 16 && key_bytes != 32) || calls == 0 ||
        calls > (SIZE_MAX - key_bytes) / inv_per_call)
        return 0;
    return key_bytes + calls * inv_per_call;
}

int voleith_kdf_ctr_cmac_d7_gf8_build_witness(
    const uint8_t *key, size_t key_bytes, const uint8_t *fixed_input,
    size_t fixed_input_bytes, size_t output_bytes, uint8_t *witness_out,
    uint8_t *output_out);

#endif /* VOLEITH_KDF_CTR_CMAC_D7_GF8_CIRCUIT_H */
