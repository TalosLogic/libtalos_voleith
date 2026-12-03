/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * kdf_ctr_cmac_d7_gf8_circuit.c - KDF-CTR(AES-CMAC) with the FAEST v3 degree-7
 * S-box.  See kdf_ctr_cmac_d7_gf8_circuit.h.
 *
 * The KDF-CTR mode logic is shared with the frozen and norm circuits through
 * kdf_ctr_cmac_gf8_internal.h; this file drives the shared skeletons with
 * variant = 2.  Same derived key material as the frozen KDF, smaller witness.
 */

#include "kdf_ctr_cmac_d7_gf8_circuit.h"
#include "kdf_ctr_cmac_gf8_internal.h"

int
kdf_ctr_cmac_d7_gf8_circuit(voleith_gf8_circuit_t *c, const gf8_wire_id *key,
                            size_t key_bytes, const gf8_wire_id *fixed_input,
                            size_t fixed_input_bytes, gf8_wire_id *output,
                            size_t output_bytes)
{
    return kdf_circuit_skeleton(c, key, key_bytes, fixed_input,
                                fixed_input_bytes, output, output_bytes, 2);
}

int
kdf_ctr_cmac_d7_gf8_build_witness(const uint8_t *key, size_t key_bytes,
                                  const uint8_t *fixed_input,
                                  size_t fixed_input_bytes, size_t output_bytes,
                                  uint8_t *witness_out, uint8_t *output_out)
{
    return kdf_witness_skeleton(key, key_bytes, fixed_input, fixed_input_bytes,
                                output_bytes, witness_out, output_out, 2);
}
