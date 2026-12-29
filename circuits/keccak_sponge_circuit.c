/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * keccak_sponge_circuit.c - FIPS 202 sponge (SHAKE / SHA-3) as a GF(2) circuit
 *
 * Clean-room from FIPS 202 Sections 4 (SPONGE) and 6.1/6.2 (SHA-3, SHAKE).  See
 * keccak_sponge_circuit.h for the surface and conventions.
 */

#include "keccak_sponge_circuit.h"
#include "../core/keccak_wiring.h"
#include "../core/stack_scrub.h"
#include "../core/util.h"
#include "../proof/circuit_fail.h"

#include <stdlib.h>
#include <string.h>

/*
 * State-string bit index for byte `byte_idx` (0..199), bit `k` (0..7, LSB
 * first).  FIPS 202 serializes lane L = state[L] little-endian, so state byte
 * (8*L + bb) holds bits z = 8*bb .. 8*bb+7 of lane L, and lane L bit z is state
 * bit 64*L + z.  Hence byte_idx -> L = byte_idx/8, bb = byte_idx%8, z = 8*bb+k.
 */
static inline unsigned int
sponge_state_bit(unsigned int byte_idx, unsigned int k)
{
    return 64u * (byte_idx / 8u) + 8u * (byte_idx % 8u) + k;
}

/*
 * The pad10*1 + domain byte value at padded-message byte `gbyte`.  Positions
 * [msg_bytes, padded_len) are padding: the first carries the domain suffix, the
 * last carries 0x80, and they coincide when only one pad byte is needed.
 */
static uint8_t
sponge_pad_byte(size_t gbyte, size_t msg_bytes, size_t padded_len, uint8_t pad)
{
    uint8_t v = 0;

    if (gbyte == msg_bytes)
        v ^= pad;
    if (gbyte == padded_len - 1u)
        v |= 0x80u;
    return v;
}

int
voleith_keccak_fn_rate(voleith_keccak_fn_t fn, unsigned int *rate_bytes,
                       uint8_t *pad_byte)
{
    unsigned int r;
    uint8_t p;

    switch (fn) {
    case VOLEITH_KECCAK_SHAKE128:
        r = 168u;
        p = 0x1Fu;
        break;
    case VOLEITH_KECCAK_SHAKE256:
        r = 136u;
        p = 0x1Fu;
        break;
    case VOLEITH_KECCAK_SHA3_224:
        r = 144u;
        p = 0x06u;
        break;
    case VOLEITH_KECCAK_SHA3_256:
        r = 136u;
        p = 0x06u;
        break;
    case VOLEITH_KECCAK_SHA3_384:
        r = 104u;
        p = 0x06u;
        break;
    case VOLEITH_KECCAK_SHA3_512:
        r = 72u;
        p = 0x06u;
        break;
    default:
        return -1;
    }
    if (rate_bytes)
        *rate_bytes = r;
    if (pad_byte)
        *pad_byte = p;
    return 0;
}

unsigned int
voleith_keccak_fn_fixed_out_bits(voleith_keccak_fn_t fn)
{
    switch (fn) {
    case VOLEITH_KECCAK_SHA3_224:
        return 224u;
    case VOLEITH_KECCAK_SHA3_256:
        return 256u;
    case VOLEITH_KECCAK_SHA3_384:
        return 384u;
    case VOLEITH_KECCAK_SHA3_512:
        return 512u;
    default:
        return 0u; /* SHAKE XOFs: caller chooses */
    }
}

/*
 * FIPS 202 fixes the output of SHA3-224, -256, -384 and -512 at that many
 * bits; only SHAKE128 and SHAKE256 take a length.  Returns 1 if `fn` (a known
 * function) produces out_bits bits.
 */
static int
sponge_out_bits_ok(voleith_keccak_fn_t fn, size_t out_bits)
{
    unsigned int fixed = voleith_keccak_fn_fixed_out_bits(fn);

    return fixed == 0u || out_bits == (size_t)fixed;
}

size_t
voleith_keccak_sponge_perms(voleith_keccak_fn_t fn, size_t msg_bits,
                            size_t out_bits)
{
    unsigned int r;
    size_t msg_bytes, out_bytes, fill, padded_len, n_absorb, first, extra;

    if (voleith_keccak_fn_rate(fn, &r, NULL) != 0)
        return 0;
    if (!sponge_out_bits_ok(fn, out_bits))
        return 0;
    /* The other lengths the builders refuse: not whole bytes, no output.
     * A count for them would size a witness of a call that fails. */
    if ((msg_bits & 7u) != 0u || (out_bits & 7u) != 0u || out_bits == 0u)
        return 0;
    msg_bytes = msg_bits / 8u;
    out_bytes = out_bits / 8u;
    fill = (size_t)r - (msg_bytes % (size_t)r); /* [1, r] */
    padded_len = msg_bytes + fill;
    n_absorb = padded_len / (size_t)r;
    /* The last absorb permutation yields the first squeeze block for free. */
    first = (out_bytes < (size_t)r) ? out_bytes : (size_t)r;
    extra = (out_bytes - first + (size_t)r - 1u) / (size_t)r;
    return n_absorb + extra;
}

size_t
voleith_keccak_sponge_witness_bytes(voleith_keccak_fn_t fn, size_t msg_bits,
                                    size_t out_bits)
{
    size_t perms = voleith_keccak_sponge_perms(fn, msg_bits, out_bits);

    if (perms == 0u) /* arguments the builders refuse: no witness */
        return 0;
    return msg_bits / 8u + perms * (size_t)VOLEITH_KECCAK_PERM_WITNESS_BYTES;
}

/* Mark the circuit failed and set every output id to the invalid id. */
static void
sponge_fail(voleith_circuit_t *c, voleith_wire_id *out, size_t out_bits)
{
    if (out)
        for (size_t i = 0; i < out_bits; i++)
            out[i] = VOLEITH_WIRE_ID_INVALID;
    voleith_circuit_fail(c);
}

void
voleith_keccak_sponge_circuit(voleith_circuit_t *c, voleith_keccak_fn_t fn,
                              const voleith_wire_id *msg, size_t msg_bits,
                              voleith_wire_id *out, size_t out_bits)
{
    unsigned int r;
    uint8_t pad;
    size_t msg_bytes, out_bytes, fill, padded_len, n_absorb, produced, blk;
    voleith_wire_id c0, c1;
    voleith_wire_id *st0, *st24, *prev;
    int have_prev = 0;

    if (!c)
        return;

    /*
     * From here on a return that adds nothing clears the circuit's ok flag and
     * gives out[] defined ids: a caller that goes on would otherwise hold a
     * circuit that passes as ok without the hash relation.
     */
    if (!msg || !out || (msg_bits & 7u) || (out_bits & 7u)) {
        sponge_fail(c, out, out_bits);
        return;
    }
    if (voleith_keccak_fn_rate(fn, &r, &pad) != 0) {
        sponge_fail(c, out, out_bits);
        return;
    }
    msg_bytes = msg_bits / 8u;
    out_bytes = out_bits / 8u;
    if (out_bytes == 0u || !sponge_out_bits_ok(fn, out_bits)) {
        sponge_fail(c, out, out_bits);
        return;
    }

    st0 = malloc((size_t)VOLEITH_KECCAK_STATE_BITS * sizeof(voleith_wire_id));
    st24 = malloc((size_t)VOLEITH_KECCAK_STATE_BITS * sizeof(voleith_wire_id));
    prev = malloc((size_t)VOLEITH_KECCAK_STATE_BITS * sizeof(voleith_wire_id));
    if (!st0 || !st24 || !prev) {
        free(st0);
        free(st24);
        free(prev);
        sponge_fail(c, out, out_bits);
        return;
    }

    c0 = voleith_circuit_add_const(c, 0u);
    c1 = voleith_circuit_add_const(c, 1u);

    fill = (size_t)r - (msg_bytes % (size_t)r);
    padded_len = msg_bytes + fill;
    n_absorb = padded_len / (size_t)r;
    produced = 0u;

    /* Absorb: st0 = prev_state XOR (block on the rate region, 0 on capacity). */
    for (blk = 0; blk < n_absorb; blk++) {
        for (unsigned int byte = 0; byte < VOLEITH_KECCAK_STATE_BYTES; byte++) {
            for (unsigned int k = 0; k < 8u; k++) {
                unsigned int bi = sponge_state_bit(byte, k);
                if (byte < r) {
                    size_t gbyte = blk * (size_t)r + byte;
                    voleith_wire_id src;
                    if (gbyte < msg_bytes) {
                        src = msg[8u * gbyte + k];
                    } else {
                        uint8_t pv =
                            sponge_pad_byte(gbyte, msg_bytes, padded_len, pad);
                        src = ((pv >> k) & 1u) ? c1 : c0;
                    }
                    st0[bi] = have_prev
                                  ? voleith_circuit_add_xor(c, prev[bi], src)
                                  : src;
                } else {
                    st0[bi] = have_prev ? prev[bi] : c0;
                }
            }
        }
        voleith_keccak_f1600_perm_circuit(c, st0, st24);
        memcpy(prev, st24,
               (size_t)VOLEITH_KECCAK_STATE_BITS * sizeof(voleith_wire_id));
        have_prev = 1;

        /* The last absorb permutation's output is the first squeeze block. */
        if (blk == n_absorb - 1u)
            for (unsigned int j = 0; j < r && produced < out_bytes;
                 j++, produced++)
                for (unsigned int k = 0; k < 8u; k++)
                    out[8u * produced + k] = st24[sponge_state_bit(j, k)];
    }

    /* Squeeze the remaining output: re-permute the full state, emit the rate. */
    while (produced < out_bytes) {
        voleith_keccak_f1600_perm_circuit(c, prev, st24);
        memcpy(prev, st24,
               (size_t)VOLEITH_KECCAK_STATE_BITS * sizeof(voleith_wire_id));
        for (unsigned int j = 0; j < r && produced < out_bytes; j++, produced++)
            for (unsigned int k = 0; k < 8u; k++)
                out[8u * produced + k] = st24[sponge_state_bit(j, k)];
    }

    free(st0);
    free(st24);
    free(prev);
}

VOLEITH_SECRET_BODY static int
voleith_keccak_sponge_build_witness_body(voleith_keccak_fn_t fn,
                                         const uint8_t *msg, size_t msg_bits,
                                         size_t out_bits, uint8_t *witness)
{
    voleith_builder_enter();
    unsigned int r;
    uint8_t pad;
    size_t msg_bytes, out_bytes, fill, padded_len, n_absorb, produced, blk, wi;
    uint8_t state[VOLEITH_KECCAK_STATE_BYTES];
    uint8_t in_state[VOLEITH_KECCAK_STATE_BYTES];

    if (!msg || !witness || (msg_bits & 7u) || (out_bits & 7u))
        return -1;
    if (voleith_keccak_fn_rate(fn, &r, &pad) != 0)
        return -1;
    msg_bytes = msg_bits / 8u;
    out_bytes = out_bits / 8u;
    if (out_bytes == 0u || !sponge_out_bits_ok(fn, out_bits))
        return -1;

    /* External message bytes precede the internal committed states. */
    memcpy(witness, msg, msg_bytes);
    wi = msg_bytes;

    fill = (size_t)r - (msg_bytes % (size_t)r);
    padded_len = msg_bytes + fill;
    n_absorb = padded_len / (size_t)r;
    produced = 0u;
    memset(state, 0, sizeof(state));

    for (blk = 0; blk < n_absorb; blk++) {
        memcpy(in_state, state, sizeof(state));
        for (unsigned int j = 0; j < r; j++) {
            size_t gbyte = blk * (size_t)r + j;
            uint8_t mv = (gbyte < msg_bytes) ? msg[gbyte]
                                             : sponge_pad_byte(gbyte, msg_bytes,
                                                               padded_len, pad);
            in_state[j] ^= mv;
        }
        voleith_keccak_f1600_perm_build_witness(in_state, witness + wi);
        wi += VOLEITH_KECCAK_PERM_WITNESS_BYTES;
        /* state <- st24 (the last of the four committed states). */
        memcpy(state, witness + wi - VOLEITH_KECCAK_STATE_BYTES, sizeof(state));
        if (blk == n_absorb - 1u)
            produced += (out_bytes < (size_t)r) ? out_bytes : (size_t)r;
    }

    while (produced < out_bytes) {
        memcpy(in_state, state, sizeof(state));
        voleith_keccak_f1600_perm_build_witness(in_state, witness + wi);
        wi += VOLEITH_KECCAK_PERM_WITNESS_BYTES;
        memcpy(state, witness + wi - VOLEITH_KECCAK_STATE_BYTES, sizeof(state));
        produced += (out_bytes - produced < (size_t)r) ? (out_bytes - produced)
                                                       : (size_t)r;
    }
    /* The sponge state of a secret message. */
    voleith_secure_zero(state, sizeof(state));
    voleith_secure_zero(in_state, sizeof(in_state));
    return 0;
}

/* Public entry of the body above; the stack it used is wiped on the way
 * out (core/stack_scrub.h). */
int
voleith_keccak_sponge_build_witness(voleith_keccak_fn_t fn, const uint8_t *msg,
                                    size_t msg_bits, size_t out_bits,
                                    uint8_t *witness)
{
    int rc;

    rc = voleith_keccak_sponge_build_witness_body(fn, msg, msg_bits, out_bits,
                                                  witness);
    voleith_builder_leave();
    return rc;
}
