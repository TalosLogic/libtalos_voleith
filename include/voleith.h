/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * voleith.h - VOLEitH zero-knowledge proof library, bit-level (GF(2))
 * circuits (umbrella header)
 *
 * The public API is what the four umbrella headers declare:
 *
 *   voleith.h          - bit-level circuits (this header)
 *   voleith_gf8.h      - byte (GF(2^8)) circuits, ring signatures, opener,
 *                        Reed-Solomon erasure coding
 *   voleith_gf16.h     - GF(2^16) circuits and RLNC
 *   voleith_parsers.h  - Bristol Fashion and Shipshape circuit files
 *
 * Include the umbrella headers, not the headers they include.  A header no
 * umbrella includes is internal and may change in any release.  The full
 * list of public headers and names is docs/PUBLIC_API.md.
 *
 * ================================================================
 * Proof system
 * ================================================================
 *
 * 1. Build a circuit describing your computation using circuit.h:
 *
 *      voleith_circuit_t *c = voleith_circuit_new();
 *
 *      // Declare inputs
 *      voleith_wire_id key = voleith_circuit_add_witness(c);   // private
 *      voleith_wire_id pub = voleith_circuit_add_instance(c);  // public
 *
 *      // Add gates (XOR/NOT are free; AND gates determine proof cost)
 *      voleith_wire_id a = voleith_circuit_add_and(c, key, pub);
 *      voleith_wire_id x = voleith_circuit_add_xor(c, a, key);
 *
 *      // Constrain outputs
 *      voleith_circuit_assert_zero(c, x);
 *
 * 2. Prove knowledge of a witness satisfying the circuit:
 *
 *      voleith_proof_t proof;
 *      int rc = voleith_prove(&proof, &voleith_params_em_128f, c,
 *                             witness_bytes, witness_len,
 *                             instance_bytes, instance_len,
 *                             fs_seed, fs_seed_len, NULL, NULL);
 *
 *      (the trailing NULLs are the threading options and the optional
 *       prove seed; NULL, NULL = single-threaded and deterministic)
 *
 * 3. Verify:
 *
 *      rc = voleith_verify(&proof, &voleith_params_em_128f, c,
 *                          instance_bytes, instance_len,
 *                          fs_seed, fs_seed_len, NULL);
 *      voleith_proof_free(&proof);
 *      voleith_circuit_free(c);
 *
 * ================================================================
 * Circuit building blocks
 * ================================================================
 *
 * Pre-built sub-circuits for common operations.  Each appends gates
 * to an existing circuit and returns wire IDs for composition:
 *
 *   voleith_aes128_circuit / voleith_aes256_circuit     - AES encrypt
 *   voleith_aes_cmac_circuit                    - AES-CMAC MAC
 *   voleith_kdf_ctr_cmac_circuit                - NIST SP 800-108 KDF-CTR
 *   voleith_keccak_sponge_circuit       - SHA-3 and SHAKE (FIPS 202)
 *   voleith_assert_lt_bit / voleith_assert_in_range_bit - comparisons
 *   voleith_merkle_bit_vt_path_circuit          - Merkle path (any bit-level node hash)
 *   voleith_indexed_merkle_bit_vt_nonmember_circuit - indexed Merkle non-membership
 *
 * Keccak has constraints of degree above 2, so a circuit that contains it is
 * proved on a v3 parameter set (names ending in _v3); a v2 set rejects it.
 * The bit-level node hashes (node_hash_bit_vt.h) are SHAKE128-256,
 * SHAKE256-512, SHA3-256 and SHA3-512.  AES and Keccak can share one proof
 * only on this circuit type.
 *
 * ================================================================
 * Ring signatures on the bit-level circuit
 * ================================================================
 *
 *   rs_membership_bit.h   - ring membership (SHAKE / SHA-3 trees)
 *   rs_bit.h              - composable ring signature
 *   ring_sig_v1_bit.h     - RSv1 wrappers
 *   rs_epoch_bit.h        - epoch-scoped signatures
 *   rs_opener_shake.h     - opener (traceable signatures)
 *
 * ================================================================
 * AND gate costs (proof size and prover work)
 * ================================================================
 *
 *   AES-128 encrypt:              6,400 AND gates
 *   AES-256 encrypt:              8,832 AND gates
 *   AES-128-CMAC (128-bit key): 12,800 AND gates (2 AES-128 calls)
 *   AES-256-CMAC (256-bit key): 17,664 AND gates (2 AES-256 calls)
 *   KDF-CTR (n outputs, 128):   n × 12,800 AND gates
 *   KDF-CTR (n outputs, 256):   n × 17,664 AND gates
 *
 * ================================================================
 * Parameter sets (security levels)
 * ================================================================
 *
 *   voleith_params_em_128s / _128f  - 128-bit security (slow/fast)
 *   voleith_params_em_192s / _192f  - 192-bit security
 *   voleith_params_em_256s / _256f  - 256-bit security
 *
 *   and the v3 form of each, with the suffix _v3
 *   (voleith_params_em_128f_v3 and so on).
 *
 * ================================================================
 * Wire encoding conventions
 * ================================================================
 *
 *   Witness/instance bytes are bit-packed in little-endian bit order:
 *   byte[0] bit 0 = wire 0 (first declared witness/instance wire).
 *
 *   For multi-byte values (AES keys, hash outputs, etc.):
 *   byte k, bit b → wire 8k+b, where bit 0 = LSB, bit 7 = MSB.
 */

#ifndef VOLEITH_H
#define VOLEITH_H

#include "voleith_version.h"

/* Runtime CPU feature detection */
#include "cpu.h"

/* Proof system: circuit builder and prove/verify API */
#include "circuit.h"
#include "proof.h"
#include "proof_header.h"

/* Circuit building blocks */
#include "aes_circuit.h"
#include "aes_cmac_circuit.h"
#include "kdf_ctr_cmac_circuit.h"
#include "keccak_sponge_circuit.h"
#include "compare_bit.h"

/* Hash-agnostic (vt-driven) bit-level Merkle / IMT stack */
#include "node_hash_bit_vt.h"
#include "merkle_bit_vt_circuit.h"
#include "indexed_merkle_bit_vt_circuit.h"
#include "merkle_bit_vt_helpers.h"

/* Ring signatures on the bit-level circuit */
#include "rs_membership_bit.h"
#include "rs_membership_bit_circuit.h"
#include "rs_bit.h"
#include "rs_bit_circuit.h"
#include "ring_sig_v1_bit.h"
#include "rs_epoch_bit.h"
#include "rs_opener_shake.h"

#endif /* VOLEITH_H */
