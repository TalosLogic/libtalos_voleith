/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * keccak_sponge_circuit.h - FIPS 202 sponge (SHAKE / SHA-3) as a GF(2) circuit
 *
 * The functions layer on top of the Keccak-f[1600] permutation circuit
 * (keccak_circuit.h, K1), mirroring the Grostl module's "primitive circuit +
 * functions" split.  One parameterized sponge covers all six FIPS 202
 * functions; they differ only in the rate/capacity split, the domain-separation
 * pad byte (0x1F for the SHAKE XOFs, 0x06 for SHA-3), and the output length.
 *
 * The sponge itself is linear: absorbing XORs each padded message block into
 * the rate region of the running state, and squeezing reads the rate region
 * back out.  Only the permutation is nonlinear, so the in-circuit cost is
 * essentially one degree-16 Keccak permutation per absorbed/squeezed block.
 *
 * As with the AES and Grostl circuits, this builder computes the function over
 * caller-supplied message wires and returns the digest wires; the caller
 * decides each message wire's kind (witness / instance) and whether to bind the
 * digest wires to a public value.  ichor's SHAKE/SHA-3 primitives and the NIST
 * FIPS 202 KAT vectors are the dev-time oracle only (not a runtime dependency).
 *
 * Message and output lengths are byte-aligned (multiples of 8 bits): this
 * covers every practical caller and the byte-oriented KAT subset, and keeps the
 * committed permutation states byte-aligned in the witness array.
 */

#ifndef VOLEITH_KECCAK_SPONGE_CIRCUIT_H
#define VOLEITH_KECCAK_SPONGE_CIRCUIT_H

#include "keccak_circuit.h"
#include "../proof/circuit.h"

#include <stddef.h>
#include <stdint.h>

/* The six FIPS 202 functions covered by the parameterized sponge. */
typedef enum {
    VOLEITH_KECCAK_SHAKE128 = 0, /* XOF,   rate 168, pad 0x1F */
    VOLEITH_KECCAK_SHAKE256,     /* XOF,   rate 136, pad 0x1F */
    VOLEITH_KECCAK_SHA3_224,     /* 224b,  rate 144, pad 0x06 */
    VOLEITH_KECCAK_SHA3_256,     /* 256b,  rate 136, pad 0x06 */
    VOLEITH_KECCAK_SHA3_384,     /* 384b,  rate 104, pad 0x06 */
    VOLEITH_KECCAK_SHA3_512,     /* 512b,  rate  72, pad 0x06 */
} voleith_keccak_fn_t;

/*
 * Rate (bytes) and domain pad byte for `fn`.  Returns 0 on success and writes
 * the non-NULL out params; returns -1 for an unknown function.
 */
int voleith_keccak_fn_rate(voleith_keccak_fn_t fn, unsigned int *rate_bytes,
                           uint8_t *pad_byte);

/*
 * Fixed output length in bits for the SHA-3 functions (224/256/384/512), or 0
 * for the SHAKE XOFs (the caller chooses the output length).
 */
unsigned int voleith_keccak_fn_fixed_out_bits(voleith_keccak_fn_t fn);

/*
 * Number of Keccak-f[1600] permutation instances the circuit uses for a message
 * of `msg_bits` bits and an output of `out_bits` bits (both multiples of 8):
 * the absorb blocks plus any extra squeeze permutations when out_bits exceeds
 * the rate.  Returns 0 for every argument the builders refuse: an unknown
 * function, a SHA-3 function with an out_bits other than
 * voleith_keccak_fn_fixed_out_bits(fn), a msg_bits or out_bits that is not
 * a multiple of 8, and an out_bits of 0.  (Before 2.0.0 the last two gave a
 * count.)  At least 1 otherwise.
 */
size_t voleith_keccak_sponge_perms(voleith_keccak_fn_t fn, size_t msg_bits,
                                   size_t out_bits);

/*
 * Full witness byte length: the external message bytes (msg_bits / 8) precede
 * the internal committed permutation states (VOLEITH_KECCAK_PERM_WITNESS_BYTES each),
 * following the GF(2^8) witness-layout convention (external wires first).
 * Returns 0 where voleith_keccak_sponge_perms does: the builders refuse those
 * arguments and there is no witness.  (Before 2.0.0 it returned msg_bits / 8
 * for them.)
 */
size_t voleith_keccak_sponge_witness_bytes(voleith_keccak_fn_t fn,
                                           size_t msg_bits, size_t out_bits);

/*
 * Build the parameterized FIPS 202 sponge for `fn`.
 *
 * `msg` are the msg_bits caller-declared message bit wires, bit 8*j+k being bit
 * k (LSB first) of message byte j.  `out` receives out_bits digest bit wires in
 * the same byte order (they alias committed st24 rate bits).  msg_bits and
 * out_bits must be multiples of 8.
 *
 * Output length.  FIPS 202 fixes the output of SHA3-224, SHA3-256, SHA3-384
 * and SHA3-512 at 224, 256, 384 and 512 bits, and this builder accepts no
 * other out_bits for them (voleith_keccak_fn_fixed_out_bits).  A shorter
 * value is a truncation, which is the caller's to do outside the function:
 * build the full output and use a prefix of `out`, knowing that the
 * collision resistance falls with the length kept.  For an output of another
 * length from the function itself, use SHAKE128 or SHAKE256, which take any
 * out_bits that is a multiple of 8.
 *
 * On an invalid argument (NULL msg or out, a bit count that is not a multiple
 * of 8, out_bits == 0, an unknown fn, a SHA-3 function with an out_bits other
 * than its own) or an allocation failure nothing is
 * added, `out` is filled with VOLEITH_WIRE_ID_INVALID and voleith_circuit_ok()
 * returns 0 from then on.  No-op when c is NULL.
 */
void voleith_keccak_sponge_circuit(voleith_circuit_t *c, voleith_keccak_fn_t fn,
                                   const voleith_wire_id *msg, size_t msg_bits,
                                   voleith_wire_id *out, size_t out_bits);

/*
 * Fill the full witness array (voleith_keccak_sponge_witness_bytes long) for the
 * circuit above: the msg_bits/8 message bytes first, then each permutation's
 * four committed states (st6/st12/st18/st24), in the add_witness order the
 * circuit builder uses.  `msg` points at msg_bits/8 message bytes.
 *
 * Returns 0, or -1 when msg or witness is NULL, msg_bits or out_bits is not
 * a multiple of 8, out_bits is 0, fn is not a FIPS 202 function, or fn is a
 * SHA-3 function and out_bits is not its fixed length (the circuit builder
 * refuses the same); nothing is written then.  (Returned nothing before
 * 2.0.0.)
 */
int voleith_keccak_sponge_build_witness(voleith_keccak_fn_t fn,
                                        const uint8_t *msg, size_t msg_bits,
                                        size_t out_bits, uint8_t *witness);

#endif /* VOLEITH_KECCAK_SPONGE_CIRCUIT_H */
