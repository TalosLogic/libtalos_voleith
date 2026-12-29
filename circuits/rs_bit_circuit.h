/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * rs_bit_circuit.h - composable base-GF(2) ring-signature circuit builder
 * (the SHAKE / SHA-3 analogue of rs_gf8_circuit.h, V1/V2/V3/V4/V6).
 *
 * voleith_rs_bit_build_circuit appends, in canonical order:
 *   - sk (+ V3 attribute) witness, V4 commit id/rand witness
 *   - [V5 opener] support bits (byte-padded) witness, and the opener id
 *     witness when V4 is off; with V4 on the opener id is the V4 commit id,
 *     one witness
 *   - membership siblings + secret direction (byte-padded) witness
 *   - [V6] epoch sk_t + epoch siblings + leaf salt witness
 *   - [revocation / spent-set] external witness
 *   - instance wires (membership root, [C], [scope, T], [bounds],
 *     [rev root], [spent root], [V6 epoch directions = bits of t])
 *   - [V6] epoch walk: leaf_hash(sk_t) up to epoch_root
 *   - leaf = owf(head || attrs [|| opener id] [|| salt]); head = sk (V1) or
 *     epoch_root (V6); membership walk; bind root
 *   - [V4] C = leaf_hash(0x01 || id || rand); bind C
 *   - [V2] T = leaf_hash(0x02 || key || scope), key = sk or sk_t; bind T
 *   - [V3] predicate gates over the attribute wires
 *   - [revocation] indexed non-membership of the leaf in V
 *   - [V2 spent-set] indexed non-membership of T in the spent set
 *   - [V5 opener] syndrome s = M * e^T over the committed support, the
 *     support strictly ascending and below n (zero-slot less-than
 *     constraints of degree idx_bits + 1), and the SHAKE DEM of the id
 *
 * V6 (forward-secure epoch) requires cfg->membership.sk_bytes == 0: the
 * per-epoch secret sk_t replaces the static sk as the leaf anchor and
 * nullifier key, and the ring leaf is owf(epoch_root || attrs || salt).
 * The epoch key schedule itself is out of circuit (proof/rs_epoch_bit.h);
 * the only in-circuit V6 cost is a Merkle membership walk over the epoch
 * tree, so there are no AES gates.
 */

#ifndef VOLEITH_RS_BIT_CIRCUIT_H
#define VOLEITH_RS_BIT_CIRCUIT_H

#include "../proof/circuit.h"
#include "../proof/rs_bit.h"

int voleith_rs_bit_build_circuit(voleith_circuit_t *c,
                                 const voleith_rs_bit_config_t *cfg,
                                 voleith_rs_bit_layout_t *layout_out);

#endif /* VOLEITH_RS_BIT_CIRCUIT_H */
