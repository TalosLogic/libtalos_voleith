/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * voleith_gf8.h - VOLEitH GF(2⁸) element-level proof library (umbrella header)
 *
 * Include this single header to access the full GF(2⁸) element-level API.
 *
 * ================================================================
 * GF(2⁸) proof system
 * ================================================================
 *
 * The GF(2⁸) element-level variant carries one field element (byte) per
 * wire and per VOLE slot.  This is more efficient than the bit-level
 * variant when the circuit's natural data type is bytes: a byte costs one
 * wire and one VOLE slot instead of eight.
 *
 * 1. Build a circuit using gf8_circuit.h:
 *
 *      voleith_gf8_circuit_t *c = voleith_gf8_circuit_new();
 *
 *      // Declare inputs (one wire = one byte)
 *      voleith_gf8_wire_id key_byte = voleith_gf8_add_witness(c);   // private
 *      voleith_gf8_wire_id pub_byte = voleith_gf8_add_instance(c);  // public
 *
 *      // Free gates: XOR, linear maps, squaring
 *      voleith_gf8_wire_id xored = voleith_gf8_add_xor(c, key_byte, pub_byte);
 *
 *      // Mul gate costs one VOLE slot (cf. AND gate in bit-level variant)
 *      voleith_gf8_wire_id prod = voleith_gf8_add_mul(c, key_byte, pub_byte);
 *
 *      // Constrain outputs
 *      voleith_gf8_assert_zero(c, xored);
 *
 * 2. Prove:
 *
 *      voleith_proof_t proof;
 *      int rc = voleith_gf8_prove(&proof, &voleith_params_em_128f, c,
 *                                 witness_bytes, witness_len,
 *                                 instance_bytes, instance_len,
 *                                 fs_seed, fs_seed_len, NULL, NULL);
 *
 *      (the trailing NULLs are the threading options and the optional
 *       prove seed; NULL, NULL = single-threaded and deterministic)
 *
 * 3. Verify:
 *
 *      rc = voleith_gf8_verify(&proof, &voleith_params_em_128f, c,
 *                              instance_bytes, instance_len,
 *                              fs_seed, fs_seed_len, NULL);
 *      voleith_proof_free(&proof);
 *      voleith_gf8_circuit_free(c);
 *
 * ================================================================
 * Circuit building blocks
 * ================================================================
 *
 * Pre-built sub-circuits for common byte-oriented operations.
 * Each appends gates to an existing circuit and returns voleith_gf8_wire_id
 * arrays for composition.
 *
 * AES, CMAC, the KDF and Grøstl come in two S-box forms.  Both compute
 * the same function (same ciphertext, MAC, key or digest); they differ in
 * witness layout and gate stream, and so in proof bytes:
 *
 *   norm  - FAEST paired-round S-box.  For the v2 parameter sets; a v3
 *           set rejects a norm circuit.
 *   d7    - FAEST v3 degree-7 S-box.  For the v3 parameter sets (names
 *           ending in _v3); a v2 set rejects a d7 circuit.
 *
 *   voleith_aes128_norm_gf8_circuit / voleith_aes256_norm_gf8_circuit   - AES encrypt
 *   voleith_aes128_d7_gf8_circuit   / voleith_aes256_d7_gf8_circuit
 *   voleith_aes_cmac_norm_gf8_circuit / voleith_aes_cmac_d7_gf8_circuit - AES-CMAC MAC
 *   voleith_kdf_ctr_cmac_norm_gf8_circuit / voleith_kdf_ctr_cmac_d7_gf8_circuit
 *                                               - NIST SP 800-108 KDF-CTR
 *   voleith_grostl256_norm_gf8_circuit / voleith_grostl512_norm_gf8_circuit - Grøstl hash
 *   voleith_grostl256_d7_gf8_circuit   / voleith_grostl512_d7_gf8_circuit
 *   voleith_assert_in_range_gf8                         - range check
 *   voleith_merkle_vt_gf8_path_circuit                  - Merkle path (any node hash)
 *   voleith_merkle_vt_gf8_indexed_nonmember_circuit     - indexed Merkle non-membership
 *
 * The S-box and the AES key schedule that both forms share:
 *
 *   voleith_aes_gf8_sbox                                - one S-box
 *   voleith_aes128_gf8_expand_key / voleith_aes256_gf8_expand_key
 *                                               - round keys for the
 *                                                 *_encrypt_rk entry points
 *
 * The 1.x circuits with one inverse byte per data-path S-box
 * (aes128_gf8_circuit, aes_cmac_gf8_circuit, kdf_ctr_cmac_gf8_circuit,
 * grostl256_gf8_circuit, ...) and
 * the fixed-hash Merkle circuits (merkle_gf8_*, merkle_grostl_gf8_*,
 * indexed_merkle_gf8_*, indexed_merkle_grostl_gf8_*) were removed in 2.0.0.
 * The Merkle circuits are replaced by the vt-driven ones above.
 *
 * ================================================================
 * Node-hash vt registry
 * ================================================================
 *
 * The vt-driven (hash-agnostic) Merkle / IMT circuits, the ring signature
 * layers and the erasure chunk tree accept any voleith_node_hash_vt.  Each
 * hash below exists as <name>_norm (v2 sets) and <name>_d7 (v3 sets); the
 * two give the same node bytes, so the same tree root:
 *
 *   voleith_node_hash_aes_dm             - AES-128 Davies-Meyer    (16B, 2⁶⁴  CR)
 *   voleith_node_hash_hirose             - Hirose-AES-256 variable (32B, 2¹²⁸ CR)
 *   voleith_node_hash_hirose_fixed32     - Hirose-AES-256 fixed-32 (32B, 2¹²⁸ CR)
 *   voleith_node_hash_hirose_fixed96     - Hirose-AES-256 fixed-96 (32B, 2¹²⁸ CR)
 *   voleith_node_hash_grostl256_fixed    - Grøstl-256 fixed-input  (32B, 2¹²⁸ CR)
 *   voleith_node_hash_grostl512_fixed    - Grøstl-512 fixed-input  (64B, 2²⁵⁶ CR)
 *   voleith_node_hash_grostl256_fixed128 - Grøstl-256 2-block leaf (32B, 128B cap)
 *   voleith_node_hash_grostl512_fixed256 - Grøstl-512 2-block leaf (64B, 256B cap)
 *
 * for example voleith_node_hash_aes_dm_norm and voleith_node_hash_aes_dm_d7.
 * The unsuffixed vts of 1.x and the four Merkle-Damgård Grøstl vts were
 * removed in 2.0.0.
 *
 * See circuits/node_hash_vt.h for the vt struct and the rationale per
 * variant.
 *
 * ================================================================
 * RSv1 ring signatures
 * ================================================================
 *
 * voleith_rsv1_* wraps the vt-driven Merkle / IMT circuits into a
 * non-interactive ring signature with optional revocation.  Statement:
 * "I know sk such that OWF(sk) is in the membership tree at root R
 * (and, optionally, NOT in the revocation IMT at root V); m is bound
 * via Fiat-Shamir."
 *
 *   voleith_rsv1_ring_build(cfg, sks, n, root_out, paths_out, ...)
 *   voleith_rsv1_sign(sig, cfg, params, sk, R, membership, V, revocation,
 *                     m, m_len, opts, seed)
 *   voleith_rsv1_verify(sig, cfg, params, R, V, m, m_len, opts)
 *   voleith_ring_sig_pack / _unpack    - on-the-wire envelope ("VRS1")
 *
 * See proof/ring_sig_v1_gf8.h and docs/RSV1_DESIGN.md for the full API
 * and protocol spec.
 *
 * ================================================================
 * Witness sizes
 * ================================================================
 *
 * Witness bytes per call, key included (one byte = one witness wire):
 *
 *                       norm                           d7
 *   AES-128 encrypt     VOLEITH_AES128_NORM_GF8_WITNESS_BYTES  VOLEITH_AES128_D7_GF8_WITNESS_BYTES
 *                       (176)                          (136)
 *   AES-256 encrypt     VOLEITH_AES256_NORM_GF8_WITNESS_BYTES  VOLEITH_AES256_D7_GF8_WITNESS_BYTES
 *                       (252)                          (196)
 *   AES-CMAC            voleith_aes_cmac_norm_gf8_witness_bytes()
 *                                                      voleith_aes_cmac_d7_gf8_witness_bytes()
 *   KDF-CTR             voleith_kdf_ctr_cmac_norm_gf8_witness_bytes()
 *                                                      voleith_kdf_ctr_cmac_d7_gf8_witness_bytes()
 *   Grøstl              voleith_grostl256_norm_gf8_witness_bytes() and the like
 *   Merkle / IMT        the vt's leaf_invin_bytes() and inode_invin_bytes()
 *
 * All caller-supplied wires (key bytes, path nodes, etc.) also cost
 * one witness slot each.
 *
 * ================================================================
 * Two-phase API (Signal KVAC / shared transcript)
 * ================================================================
 *
 * For hybrid protocols that share a Fiat-Shamir transcript with a
 * classical credential scheme, use the two-phase API:
 *
 *   voleith_gf8_prove_commit()    - Phase 1: commit (produces blob)
 *   voleith_gf8_prove_respond()   - Phase 2: complete proof from external chall_1
 *
 *   voleith_gf8_verify_reconstruct() - Phase 1: BAVC reconstruct (produces blob)
 *   voleith_gf8_verify_respond()     - Phase 2: verify from external chall_1
 *
 * See gf8_proof.h for full documentation and the usage pattern.
 *
 * ================================================================
 * Parameter sets
 * ================================================================
 *
 * Reused from proof.h (same parameter sets as the bit-level variant):
 *
 *   voleith_params_em_128s / _128f  - 128-bit security (slow/fast)
 *   voleith_params_em_192s / _192f  - 192-bit security
 *   voleith_params_em_256s / _256f  - 256-bit security
 *
 * and the v3 form of each, with the suffix _v3 (voleith_params_em_128f_v3
 * and so on).  A v2 set takes the norm circuits and node hashes; a v3 set
 * takes the d7 ones.
 *
 * ================================================================
 * Wire encoding conventions
 * ================================================================
 *
 *   Witness and instance arrays are byte arrays: one byte per wire.
 *   byte[i] corresponds to the i-th voleith_gf8_add_witness() /
 *   voleith_gf8_add_instance() call.
 *
 *   For multi-byte values (AES keys, hash outputs, etc.):
 *   byte k → the k-th wire, where byte 0 = least-significant byte.
 */

#ifndef VOLEITH_GF8_H
#define VOLEITH_GF8_H

#include "voleith_version.h"

/* GF(2⁸) proof system: circuit builder and prove/verify API */
#include "gf8_circuit.h"
#include "gf8_proof.h"
#include "proof_header.h"

/* Circuit building blocks: norm S-box (v2 sets), degree-7 S-box (v3 sets) */
#include "aes_key_schedule_gf8_circuit.h"
#include "aes_norm_gf8_circuit.h"
#include "aes_d7_gf8_circuit.h"
#include "aes_cmac_norm_gf8_circuit.h"
#include "aes_cmac_d7_gf8_circuit.h"
#include "kdf_ctr_cmac_norm_gf8_circuit.h"
#include "kdf_ctr_cmac_d7_gf8_circuit.h"
#include "grostl_norm_gf8_circuit.h"
#include "grostl_d7_gf8_circuit.h"
#include "range_gf8_circuit.h"

/* Hash-agnostic (vt-driven) Merkle / IMT stack */
#include "node_hash_vt.h"
#include "merkle_vt_gf8_circuit.h"
#include "indexed_merkle_vt_gf8_circuit.h"
#include "merkle_vt_gf8_helpers.h"
#include "indexed_merkle_vt_gf8_helpers.h"

/* Ring signatures: membership core + composable config + RSv1 wrappers */
#include "rs_membership_gf8.h"
#include "rs_membership_gf8_circuit.h"
#include "rs_gf8.h"
#include "rs_gf8_circuit.h"
#include "rs_leaf_gf8_circuit.h"
#include "ring_sig_v1_gf8.h"
#include "rs_epoch_gf8.h"
#include "rs_opener_gf8.h"
#include "rs_opener_argus_gf8.h"

/*
 * Reed-Solomon erasure-coding data availability: the RS code, dataset /
 * metadata layer, chunk membership tree (node hash selectable per the
 * node_vt convention in rs_membership.h), the chunk-membership certificate
 * circuit + proof, the wire format, and the retriever.  These were an
 * internal surface through 1.11.x; promoted to the public API in 1.12.0.
 */
#include "erasure.h"
#include "rs.h"
#include "rs_dataset.h"
#include "rs_membership.h"
#include "rs_wire.h"
#include "rs_consistency.h"
#include "rs_retriever.h"
#include "rs_chunk_cert_circuit.h"
#include "rs_chunk_cert_proof.h"

#endif /* VOLEITH_GF8_H */
