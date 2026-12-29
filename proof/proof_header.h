/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * proof_header.h - Fixed 48-byte metadata header at the start of every
 *                  serialized proof.
 *
 * The header names the parameter set and the VOLE commitment variant the
 * proof was made under, and binds the proof to one circuit and one params
 * struct through two 16-byte SHAKE-128 fingerprints.  All 48 bytes are
 * absorbed by H_3 and by H_2^1 (docs/FS_HASH_INPUTS.md, D2 and D4), so a
 * change to any header byte invalidates the proof.
 *
 * Layout, format version 2 (libtalos_voleith 2.x).  This comment is the
 * definition of the format:
 *
 *   offset  size  field
 *   ------  ----  -----
 *      0     4    MAGIC          = 'T','L','O','S'
 *      4     1    FORMAT_VERSION = 0x02
 *      5     1    FS_KIND        = 0 (VOLEITH_FS_SHAKE)
 *      6     1    BAVC_KIND      = 0 (VOLEITH_BAVC_STANDARD)
 *      7     1    PARAM_SET_ID   VOLEITH_PARAM_EM_*  (0..5)
 *      8     2    FLAGS          = 0 (little-endian)
 *     10     1    VOLE_KIND      VOLEITH_VOLE_V2 (0) | VOLEITH_VOLE_V3_CRT (1)
 *     11     5    RESERVED       = 0
 *     16    16    CIRCUIT_FP     SHAKE-128 of canonical circuit bytes
 *     32    16    PARAMS_FP      SHAKE-128 of canonical params bytes
 *     48   ...    proof body
 *
 * PARAM_SET_ID and VOLE_KIND together name one of the twelve parameter
 * sets.  FS_KIND and BAVC_KIND have one defined value each; FLAGS and
 * RESERVED have none.  The parser rejects every other value.  A verifier
 * also requires bytes 4..15 to be the ones its own params struct produces
 * (voleith_proof_header_check_identity and its GF(2^8) / GF(2^16) forms),
 * so a header cannot name a set other than the one the proof verifies
 * under.
 *
 * Format version 1 (releases 1.3.0 - 1.13.0) had the same layout with
 * FORMAT_VERSION = 0x01 and VOLE_KIND as the first RESERVED byte.  Every
 * proof of those releases was made with a public root seed (see
 * voleith_proof_seed_is_public in proof.h) and is rejected on the version
 * byte.
 */

#ifndef VOLEITH_PROOF_HEADER_H
#define VOLEITH_PROOF_HEADER_H

#include <stddef.h>
#include <stdint.h>

#include "proof.h" /* voleith_params_t (transitively voleith_circuit_t) */

/* ================================================================
 * Constants
 * ================================================================ */

#define VOLEITH_PROOF_HEADER_BYTES 48
#define VOLEITH_PROOF_FINGERPRINT_BYTES 16

#define VOLEITH_PROOF_MAGIC_0 ((uint8_t)'T')
#define VOLEITH_PROOF_MAGIC_1 ((uint8_t)'L')
#define VOLEITH_PROOF_MAGIC_2 ((uint8_t)'O')
#define VOLEITH_PROOF_MAGIC_3 ((uint8_t)'S')

#define VOLEITH_PROOF_FORMAT_VERSION ((uint8_t)0x02)

/* Format version carried by releases 1.3.0 - 1.13.0; never accepted. */
#define VOLEITH_PROOF_FORMAT_VERSION_1X ((uint8_t)0x01)

/*
 * The variant identifier enums (voleith_fs_kind_t, voleith_bavc_kind_t,
 * voleith_vole_kind_t, voleith_param_set_id_t) are declared in proof.h,
 * which is already included above, so they are visible here.
 */

/* ================================================================
 * Header struct
 * ================================================================ */

typedef struct {
    uint8_t magic[4];
    uint8_t format_version;
    uint8_t fs_kind;
    uint8_t bavc_kind;
    uint8_t param_set_id;
    uint16_t flags;
    uint8_t vole_kind;
    uint8_t reserved[5];
    uint8_t circuit_fp[VOLEITH_PROOF_FINGERPRINT_BYTES];
    uint8_t params_fp[VOLEITH_PROOF_FINGERPRINT_BYTES];
} voleith_proof_header_t;

/* ================================================================
 * Parse / serialize
 * ================================================================ */

/*
 * Parse VOLEITH_PROOF_HEADER_BYTES bytes into *out.
 *
 * Validates the statically-constrained fixed prefix (bytes 0..15):
 * magic, format version, FS_KIND and BAVC_KIND equal to 0, PARAM_SET_ID and
 * VOLE_KIND in range, zero flags, zero reserved bytes.
 * Fingerprint bytes (16..47) are copied verbatim without validation;
 * their correctness against a specific circuit / params is the job of
 * voleith_proof_header_check_identity.
 *
 * Returns 0 on success, -1 if the input is too short or any constrained
 * field is malformed.  When -1 is returned the contents of *out are
 * unspecified.
 *
 * Accepts len >= VOLEITH_PROOF_HEADER_BYTES so callers may pass the
 * full proof length without slicing.
 */
int voleith_proof_header_parse(voleith_proof_header_t *out,
                               const uint8_t *bytes, size_t len);

/*
 * Serialize *h into the buffer at out, using *len as input + output.
 *
 * Two calling modes, distinguished by `out`:
 *
 *  1. Size query (out == NULL): write the required buffer size
 *     (VOLEITH_PROOF_HEADER_BYTES) into *len and return 0.  Useful for
 *     allocating a correctly-sized buffer before serializing.  The
 *     contents of *h are not inspected in this mode.
 *
 *  2. Write (out != NULL): *len is the caller-supplied buffer capacity.
 *     If *len < VOLEITH_PROOF_HEADER_BYTES the call fails (returns -1)
 *     without writing.  Otherwise the header is validated and serialized,
 *     *len is updated to the number of bytes actually written
 *     (VOLEITH_PROOF_HEADER_BYTES), and 0 is returned.
 *
 * Validates the same fixed-prefix constraints as parse before writing,
 * so a malformed struct is rejected rather than silently producing
 * unparseable bytes.
 *
 * Returns 0 on success, -1 on any of: NULL len, NULL h, insufficient
 * buffer (*len too small in write mode), or out-of-range struct field.
 * On failure no bytes are written and *len is unchanged.
 */
int voleith_proof_header_serialize(uint8_t *out, size_t *len,
                                   const voleith_proof_header_t *h);

/*
 * Returns 1 if bytes[0..len) starts with a format-version-1 header
 * (releases 1.3.0 - 1.13.0): the magic followed by
 * VOLEITH_PROOF_FORMAT_VERSION_1X.  Only those five bytes are examined.
 * Returns 0 otherwise, including for NULL or len <
 * VOLEITH_PROOF_HEADER_BYTES.
 */
int voleith_proof_header_is_1x(const uint8_t *bytes, size_t len);

/*
 * The PARAM_SET_ID of a params struct that has passed
 * voleith_params_validate.  A v2 set and its v3 form share an id; VOLE_KIND
 * tells them apart.  Within a lambda the s set is told from the f set by
 * its tau (v2 and v3 share the s tau; any other tau is the f set).
 */
voleith_param_set_id_t voleith_params_set_id(const voleith_params_t *params);

/*
 * Fill *h with the header of a proof made under *params: bytes 0..15 as in
 * the layout above, both fingerprints zeroed for the caller to fill in.
 * *params must have passed voleith_params_validate.
 */
void voleith_proof_header_init(voleith_proof_header_t *h,
                               const voleith_params_t *params);

/* ================================================================
 * Identity binding
 * ================================================================ */

/*
 * Check that *h is the header of a proof for the caller-supplied
 * (bit-level) circuit and params: bytes 4..15 equal those
 * voleith_proof_header_init produces for *params, and circuit_fp and
 * params_fp match fingerprints computed over the circuit and the params.
 * The fingerprint comparison is constant-time.  Returns 0 on match, -1 on
 * mismatch or NULL args.
 */
int voleith_proof_header_check_identity(const voleith_proof_header_t *h,
                                        const voleith_circuit_t *circuit,
                                        const voleith_params_t *params);

/*
 * GF(2^8) variant of check_identity.  Forward-declares the circuit
 * type via the struct tag so this header does not need to drag in
 * gf8_circuit.h; the implementation includes it.
 */
struct voleith_gf8_circuit;

int voleith_proof_header_check_identity_gf8(
    const voleith_proof_header_t *h, const struct voleith_gf8_circuit *circuit,
    const voleith_params_t *params);

/*
 * GF(2^16) variant of check_identity.  Forward-declares the circuit type via
 * the struct tag so this header does not need to drag in gf16_circuit.h; the
 * implementation includes it.
 */
struct voleith_gf16_circuit;

int voleith_proof_header_check_identity_gf16(
    const voleith_proof_header_t *h, const struct voleith_gf16_circuit *circuit,
    const voleith_params_t *params);

/* ================================================================
 * Public inspection helper
 * ================================================================ */

/*
 * Read and validate the metadata header of a proof.  Does NOT verify
 * the proof contents or check identity against any circuit / params;
 * use voleith_proof_header_check_identity for that.
 *
 * Intended use: routing proofs to the appropriate verifier
 * configuration before invoking voleith_verify - e.g., picking a
 * params struct based on header_out->param_set_id and
 * header_out->vole_kind.
 *
 * If header_out is non-NULL, the parsed header is written there on
 * success.  If header_out is NULL, the header is parsed and validated
 * without being stored - useful for a fast "does this carry a current
 * header?" check, or for skipping past the header in a proof multiplexer.
 *
 * Returns:
 *   0  - proof->data starts with a well-formed format-version-2 header.
 *        When header_out != NULL, *header_out has been populated.
 *  -1  - proof is NULL, has no data, is shorter than the header, or
 *        the header bytes are malformed (bad magic, wrong version,
 *        out-of-range field, nonzero flags / reserved).  A 1.x proof
 *        returns -1 here, with or without a header; use
 *        voleith_proof_header_is_1x to tell a format-version-1 header
 *        apart.
 */
int voleith_proof_inspect(const voleith_proof_t *proof,
                          voleith_proof_header_t *header_out);

#endif /* VOLEITH_PROOF_HEADER_H */
