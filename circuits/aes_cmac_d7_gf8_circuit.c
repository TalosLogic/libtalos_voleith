/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * aes_cmac_d7_gf8_circuit.c - AES-CMAC as a GF(2^8) element circuit (RFC 4493)
 * with the FAEST v3 degree-7 S-box.  See aes_cmac_d7_gf8_circuit.h.
 *
 * The CMAC mode logic is shared with the norm circuit through
 * aes_cmac_gf8_internal.h; this file is the degree-7 instantiation, driving the
 * shared skeletons with variant = 2.  Same tag as the norm MAC (RFC 4493).
 */

#include "aes_cmac_d7_gf8_circuit.h"
#include "aes_cmac_gf8_internal.h"
#include "stack_scrub.h"

void
voleith_aes_cmac_d7_gf8_circuit(voleith_gf8_circuit_t *c,
                                const voleith_gf8_wire_id *key,
                                size_t key_bytes,
                                const voleith_gf8_wire_id *message,
                                size_t message_bytes,
                                voleith_gf8_wire_id tag[16])
{
    cmac_circuit_skeleton(c, key, key_bytes, message, message_bytes, tag, 2);
}

VOLEITH_SECRET_BODY static int
voleith_aes_cmac_d7_gf8_build_witness_body(const uint8_t *key, size_t key_bytes,
                                           const uint8_t *message,
                                           size_t message_bytes,
                                           uint8_t *witness_out,
                                           uint8_t tag_out[16])
{
    voleith_builder_enter();
    return cmac_witness_skeleton(key, key_bytes, message, message_bytes,
                                 witness_out, tag_out, 2);
}

/* Public entry of the body above; the stack it used is wiped on the way
 * out (core/stack_scrub.h). */
int
voleith_aes_cmac_d7_gf8_build_witness(const uint8_t *key, size_t key_bytes,
                                      const uint8_t *message,
                                      size_t message_bytes,
                                      uint8_t *witness_out, uint8_t tag_out[16])
{
    int rc;

    rc = voleith_aes_cmac_d7_gf8_build_witness_body(
        key, key_bytes, message, message_bytes, witness_out, tag_out);
    voleith_builder_leave();
    return rc;
}
