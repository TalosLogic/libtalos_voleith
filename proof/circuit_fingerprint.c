/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * circuit_fingerprint.c - Compute the 16-byte SHAKE-128 circuit fingerprint.
 *
 * See circuit_fingerprint.h for the canonical serialization spec.
 */

#include "circuit_fingerprint.h"

#include "circuit_highdeg.h"
#include "circuit_syndrome.h"

#include "../core/hash.h"
#include "../core/util.h"

#include <string.h>

/* ================================================================
 * Helpers
 * ================================================================ */

/* Returns the underlying absorb status (0, or VOLEITH_HASH_ERR_FINALIZED). */
static int
absorb_u8(voleith_hash_ctx_t *ctx, uint8_t v)
{
    return voleith_shake128_absorb(ctx, &v, 1);
}

/*
 * Normalize an operand: VOLEITH_WIRE_ID_INVALID maps to 0 on the wire so the
 * fingerprint does not depend on which sentinel value a producer
 * happens to use for "unused".  Any valid wire id passes through
 * unchanged.
 */
static uint32_t
normalize_operand(voleith_wire_id w)
{
    return (w == VOLEITH_WIRE_ID_INVALID) ? 0u : (uint32_t)w;
}

/*
 * Section tags, one per constraint table.  The numbers are shared with the
 * GF(2^8) and GF(2^16) fingerprints; a bit-level circuit has these two tables.
 * The sections follow the constraint list in ascending tag order and both are
 * absorbed, with count 0 for an empty table.
 */
enum { FP_SECTION_SYNDROME = 0x07, FP_SECTION_HIGHDEG = 0x08 };

/* Section header: the tag byte, then the entry count. */
static int
absorb_section(voleith_hash_ctx_t *ctx, uint8_t tag, size_t n_entries)
{
    int rc;

    rc = absorb_u8(ctx, tag);
    rc |= voleith_shake128_absorb_u32_le(ctx, (uint32_t)n_entries);
    return rc;
}

/*
 * A run of wire ids from a table's pool, as stored.  A table entry has no
 * unused wire position, so there is nothing to normalize.
 */
static int
absorb_wire_ids(voleith_hash_ctx_t *ctx, const voleith_wire_id *pool,
                size_t off, size_t n)
{
    size_t k;
    int rc = 0;

    for (k = 0; k < n; k++)
        rc |= voleith_shake128_absorb_u32_le(ctx, (uint32_t)pool[off + k]);
    return rc;
}

/*
 * The public matrix M is absorbed in full, with its length first.  The index
 * bit wires and the syndrome bit wires are absorbed from their own pool
 * offsets, so the result does not depend on how the pool is laid out.
 */
static int
absorb_syndrome(voleith_hash_ctx_t *ctx, const voleith_circuit_t *circuit)
{
    const voleith_syndrome_entry_bit_t *e;
    const voleith_wire_id *pool;
    size_t n, j;
    int rc;

    n = voleith_circuit_syndrome_bit_count(circuit);
    e = voleith_circuit_syndrome_bit_constraints(circuit);
    pool = voleith_circuit_syndrome_bit_wires(circuit);

    rc = absorb_section(ctx, FP_SECTION_SYNDROME, n);
    for (j = 0; j < n; j++) {
        rc |= voleith_shake128_absorb_u32_le(ctx, e[j].t);
        rc |= voleith_shake128_absorb_u32_le(ctx, e[j].idx_bits);
        rc |= voleith_shake128_absorb_u32_le(ctx, e[j].p);
        rc |= voleith_shake128_absorb_u32_le(ctx, e[j].n0);
        rc |= voleith_shake128_absorb_u64_le(ctx, (uint64_t)e[j].m_bytes);
        if (e[j].m_bytes > 0)
            rc |= voleith_shake128_absorb(ctx, e[j].M, e[j].m_bytes);
        rc |= absorb_wire_ids(ctx, pool, e[j].idx_off,
                              (size_t)e[j].t * e[j].idx_bits);
        rc |= absorb_wire_ids(ctx, pool, e[j].s_off, (size_t)e[j].p);
    }
    return rc;
}

static int
absorb_highdeg(voleith_hash_ctx_t *ctx, const voleith_circuit_t *circuit)
{
    const voleith_highdeg_entry_t *e;
    const voleith_wire_id *pool;
    size_t n, j;
    int rc;

    n = voleith_circuit_highdeg_count(circuit);
    e = voleith_circuit_highdeg_entries(circuit);
    pool = voleith_circuit_highdeg_wires(circuit);

    rc = absorb_section(ctx, FP_SECTION_HIGHDEG, n);
    for (j = 0; j < n; j++) {
        rc |= voleith_shake128_absorb_u32_le(ctx, e[j].relation);
        rc |= voleith_shake128_absorb_u32_le(ctx, e[j].degree);
        rc |= voleith_shake128_absorb_u32_le(ctx, e[j].aux);
        rc |= voleith_shake128_absorb_u32_le(ctx, e[j].n_wires);
        rc |= absorb_wire_ids(ctx, pool, e[j].wires_off, (size_t)e[j].n_wires);
    }
    return rc;
}

/* ================================================================
 * Public API
 * ================================================================ */

int
voleith_circuit_fingerprint(const voleith_circuit_t *circuit,
                            uint8_t out[VOLEITH_CIRCUIT_FINGERPRINT_BYTES])
{
    voleith_hash_ctx_t ctx;
    const voleith_wire_entry_t *wires;
    const voleith_constraint_entry_t *constraints;
    size_t n_wires, n_constraints, i;
    int rc = 0;
    /* Domain tag plus the explicit 0x00 terminator from the spec. */
    static const uint8_t domain_tag[] =
        VOLEITH_CIRCUIT_FINGERPRINT_DOMAIN_TAG "\x00";

    if (circuit == NULL || out == NULL)
        return -1;

    n_wires = voleith_circuit_wire_count(circuit);
    n_constraints = voleith_circuit_constraint_count(circuit);
    wires = voleith_circuit_wires(circuit);
    constraints = voleith_circuit_constraints(circuit);

    voleith_shake128_init(&ctx);

    /*
     * sizeof(domain_tag) includes the implicit '\0' terminator that
     * the compiler appends to the string literal, plus the explicit
     * 0x00 we glued on - so the final absorbed length is the
     * 21-character tag + the spec's 0x00, totaling 22 bytes.  Subtract
     * 1 to avoid double-absorbing the implicit terminator.
     */
    rc |= voleith_shake128_absorb(&ctx, domain_tag, sizeof(domain_tag) - 1);

    rc |= voleith_shake128_absorb_u32_le(&ctx, (uint32_t)n_wires);
    rc |= voleith_shake128_absorb_u32_le(
        &ctx, (uint32_t)voleith_circuit_witness_count(circuit));
    rc |= voleith_shake128_absorb_u32_le(
        &ctx, (uint32_t)voleith_circuit_instance_count(circuit));
    rc |= voleith_shake128_absorb_u32_le(
        &ctx, (uint32_t)voleith_circuit_and_gate_count(circuit));
    rc |= voleith_shake128_absorb_u32_le(&ctx, (uint32_t)n_constraints);
    /*
     * The opening degree is derived from the tables below, except for a
     * degree declared through voleith_circuit_set_max_qs_degree, which no
     * table records.  It sets the number of opened coefficients, so it is
     * part of the circuit's identity.
     */
    rc |= voleith_shake128_absorb_u32_le(
        &ctx, (uint32_t)voleith_circuit_qs_degree(circuit));

    for (i = 0; i < n_wires; i++) {
        rc |= absorb_u8(&ctx, (uint8_t)wires[i].kind);
        rc |=
            voleith_shake128_absorb_u32_le(&ctx, normalize_operand(wires[i].a));
        rc |=
            voleith_shake128_absorb_u32_le(&ctx, normalize_operand(wires[i].b));
        /* const_bit is meaningful only for VOLEITH_WIRE_KIND_CONST; for other
         * wire kinds the builder leaves it at 0 so this is a no-op. */
        rc |= absorb_u8(&ctx, wires[i].const_bit);
    }

    for (i = 0; i < n_constraints; i++) {
        rc |= absorb_u8(&ctx, (uint8_t)constraints[i].kind);
        rc |= voleith_shake128_absorb_u32_le(
            &ctx, normalize_operand(constraints[i].a));
        rc |= voleith_shake128_absorb_u32_le(
            &ctx, normalize_operand(constraints[i].b));
    }

    rc |= absorb_syndrome(&ctx, circuit);
    rc |= absorb_highdeg(&ctx, circuit);

    /* nonzero only on absorb-after-squeeze (unreachable here, single squeeze
     * below); propagated defensively rather than silently dropped. */
    if (rc != 0) {
        voleith_hash_ctx_clear(&ctx);
        return -1;
    }

    voleith_shake128_squeeze(&ctx, out, VOLEITH_CIRCUIT_FINGERPRINT_BYTES);
    voleith_hash_ctx_clear(&ctx);

    return 0;
}
