/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * voleith_gf16.h - VOLEitH zero-knowledge proof library, GF(2^16) circuits
 * and RLNC (umbrella header)
 *
 * One of the four umbrella headers that make up the public API (see
 * voleith.h and docs/PUBLIC_API.md).
 *
 * The GF(2^16) circuit carries one field element (two bytes) per wire and
 * per VOLE slot.  It is the circuit type for linear algebra over GF(2^16):
 * random linear network coding (RLNC) and permutation arguments.
 *
 *   gf16_circuit.h   - circuit builder (voleith_gf16_circuit_*)
 *   gf16_proof.h     - voleith_gf16_prove / voleith_gf16_verify
 *
 * Circuit building blocks:
 *
 *   rlnc_gf16_circuit.h               - RLNC coded-symbol relation
 *   rlnc_gf16_cert_circuit.h          - RLNC symbol certificate
 *   rlnc_confidential_gf16_circuit.h  - confidential RLNC
 *   permutation_gf16_circuit.h        - permutation argument
 *
 * RLNC outside the circuit (encoder, decoder, confidential codec):
 *
 *   rlnc.h, rlnc_confidential.h
 *
 * Parameter sets are the ones in proof.h; the GF(2^16) prover takes the
 * same voleith_params_t.
 */

#ifndef VOLEITH_GF16_H
#define VOLEITH_GF16_H

#include "voleith_version.h"

/* GF(2^16) proof system: circuit builder and prove/verify API */
#include "gf16_circuit.h"
#include "gf16_proof.h"
#include "proof_header.h"

/* Circuit building blocks */
#include "rlnc_gf16_circuit.h"
#include "rlnc_gf16_cert_circuit.h"
#include "rlnc_confidential_gf16_circuit.h"
#include "permutation_gf16_circuit.h"

/* RLNC encoder / decoder and the confidential codec */
#include "erasure.h"
#include "rlnc.h"
#include "rlnc_confidential.h"

#endif /* VOLEITH_GF16_H */
