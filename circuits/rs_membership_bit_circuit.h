/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * rs_membership_bit_circuit.h - base-GF(2) ring-signature membership
 * circuit builder (ticket N3), the SHAKE / SHA-3 analogue of
 * rs_membership_gf8_circuit.h.
 *
 * Builds, onto a base-GF(2) voleith_circuit_t, the membership relation
 * "I know sk whose leaf = owf_hash(sk) sits in the tree with root R"
 * (secret leaf index, siblings hidden for ring anonymity) and, when
 * cfg->depth_r > 0, the revocation relation "my leaf is NOT in the
 * revocation set V" via the indexed-Merkle non-membership circuit.
 *
 * The committed Keccak states (the inv_in regions) are witness wires
 * appended by the node-hash / merkle sub-circuits; the layout records
 * their byte offsets so voleith_rs_membership_bit_pack_witness fills the
 * same bytes the circuit reads.
 */

#ifndef VOLEITH_RS_MEMBERSHIP_BIT_CIRCUIT_H
#define VOLEITH_RS_MEMBERSHIP_BIT_CIRCUIT_H

#include "../proof/circuit.h"
#include "../proof/rs_membership_bit.h"

/*
 * Append the membership (and, iff cfg->depth_r > 0, revocation) relation
 * to circuit c and fill *layout_out with the witness / instance byte
 * layout.  The circuit declares, in order: sk witness, sibling witness,
 * leaf-direction witness (byte-padded), [revocation externals], the
 * membership_root instance (and, when enabled, the revocation-root
 * instance), then the node-hash / walk sub-circuits whose committed
 * states extend the witness.
 *
 * Returns 0 on success, -1 on a NULL arg, a cfg that fails validate, an
 * over-wide node, a sub-circuit failure, or an allocation failure.
 */
int voleith_rs_membership_bit_build_circuit(
    voleith_circuit_t *c, const voleith_rs_membership_bit_config_t *cfg,
    voleith_rs_membership_bit_layout_t *layout_out);

#endif /* VOLEITH_RS_MEMBERSHIP_BIT_CIRCUIT_H */
