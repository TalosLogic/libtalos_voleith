/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * gf8_circuit_fingerprint.c - Compute the 16-byte SHAKE-128 fingerprint over
 *                             a GF(2^8) element-level circuit.
 *
 * See gf8_circuit_fingerprint.h for the canonical serialization spec.
 */

#include "gf8_circuit_fingerprint.h"

#include "../core/hash.h"
#include "../core/util.h"

#include <string.h>

/* Returns the underlying absorb status (0, or VOLEITH_HASH_ERR_FINALIZED). */
static int
absorb_u8(voleith_hash_ctx_t *ctx, uint8_t v)
{
    return voleith_shake128_absorb(ctx, &v, 1);
}

/*
 * Normalize an operand: VOLEITH_GF8_WIRE_ID_INVALID maps to 0 on the wire so the
 * fingerprint does not depend on which sentinel a producer uses for
 * "unused".  Valid wire ids pass through unchanged.
 */
static uint32_t
normalize_operand(voleith_gf8_wire_id w)
{
    return (w == VOLEITH_GF8_WIRE_ID_INVALID) ? 0u : (uint32_t)w;
}

/*
 * Section tags, one per constraint table.  The sections follow the constraint
 * list in ascending tag order and every one is absorbed, with count 0 for an
 * empty table.
 */
enum {
    FP_SECTION_AES_NORM = 0x01,
    FP_SECTION_GROSTL_NORM = 0x02,
    FP_SECTION_LT = 0x03,
    FP_SECTION_D7_SBOX = 0x04,
    FP_SECTION_AES_D7 = 0x05,
    FP_SECTION_GROSTL_D7 = 0x06,
    FP_SECTION_SYNDROME = 0x07
};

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
absorb_wire_ids(voleith_hash_ctx_t *ctx, const voleith_gf8_wire_id *pool,
                size_t off, size_t n)
{
    size_t k;
    int rc = 0;

    for (k = 0; k < n; k++)
        rc |= voleith_shake128_absorb_u32_le(ctx, (uint32_t)pool[off + k]);
    return rc;
}

static int
absorb_aes_norm(voleith_hash_ctx_t *ctx, const voleith_gf8_circuit_t *circuit)
{
    const voleith_gf8_norm_entry_t *e;
    const voleith_gf8_wire_id *pool;
    size_t n, j;
    int rc;

    n = voleith_gf8_circuit_norm_count(circuit);
    e = voleith_gf8_circuit_norm_constraints(circuit);
    pool = voleith_gf8_circuit_norm_wires(circuit);

    rc = absorb_section(ctx, FP_SECTION_AES_NORM, n);
    for (j = 0; j < n; j++) {
        rc |= voleith_shake128_absorb_u32_le(ctx, (uint32_t)e[j].nst);
        rc |= absorb_u8(ctx, (uint8_t)(e[j].last_pair ? 1 : 0));
        rc |= absorb_wire_ids(ctx, pool, e[j].wires_off, (size_t)4 * e[j].nst);
    }
    return rc;
}

static int
absorb_grostl_norm(voleith_hash_ctx_t *ctx,
                   const voleith_gf8_circuit_t *circuit)
{
    const voleith_gf8_grostl_norm_entry_t *e;
    const voleith_gf8_wire_id *pool;
    size_t n, j;
    int rc;

    n = voleith_gf8_circuit_grostl_norm_count(circuit);
    e = voleith_gf8_circuit_grostl_norm_constraints(circuit);
    pool = voleith_gf8_circuit_grostl_norm_wires(circuit);

    rc = absorb_section(ctx, FP_SECTION_GROSTL_NORM, n);
    for (j = 0; j < n; j++) {
        rc |= voleith_shake128_absorb_u32_le(ctx, (uint32_t)e[j].nst);
        rc |= voleith_shake128_absorb_u32_le(ctx, (uint32_t)e[j].cols);
        rc |= absorb_u8(ctx, e[j].is_q);
        rc |= absorb_u8(ctx, e[j].odd_round);
        rc |= voleith_shake128_absorb(ctx, e[j].shift, sizeof(e[j].shift));
        rc |= absorb_wire_ids(ctx, pool, e[j].wires_off, (size_t)3 * e[j].nst);
    }
    return rc;
}

static int
absorb_lt(voleith_hash_ctx_t *ctx, const voleith_gf8_circuit_t *circuit)
{
    const voleith_gf8_lt_entry_t *e;
    const voleith_gf8_wire_id *pool;
    size_t n, j;
    int rc;

    n = voleith_gf8_circuit_lt_count(circuit);
    e = voleith_gf8_circuit_lt_constraints(circuit);
    pool = voleith_gf8_circuit_lt_bits(circuit);

    rc = absorb_section(ctx, FP_SECTION_LT, n);
    for (j = 0; j < n; j++) {
        rc |= voleith_shake128_absorb_u32_le(ctx, (uint32_t)e[j].width);
        rc |= absorb_wire_ids(ctx, pool, e[j].bits_off, (size_t)2 * e[j].width);
    }
    return rc;
}

static int
absorb_d7_sbox(voleith_hash_ctx_t *ctx, const voleith_gf8_circuit_t *circuit)
{
    const voleith_gf8_d7_entry_t *e;
    const voleith_gf8_wire_id *pool;
    size_t n, j;
    int rc;

    n = voleith_gf8_circuit_d7_count(circuit);
    e = voleith_gf8_circuit_d7_constraints(circuit);
    pool = voleith_gf8_circuit_d7_wires(circuit);

    rc = absorb_section(ctx, FP_SECTION_D7_SBOX, n);
    for (j = 0; j < n; j++) {
        rc |= voleith_shake128_absorb_u32_le(ctx, (uint32_t)e[j].nst);
        rc |= absorb_wire_ids(ctx, pool, e[j].wires_off, (size_t)2 * e[j].nst);
    }
    return rc;
}

static int
absorb_aes_d7(voleith_hash_ctx_t *ctx, const voleith_gf8_circuit_t *circuit)
{
    const voleith_gf8_aes_d7_entry_t *e;
    const voleith_gf8_wire_id *pool;
    size_t n, j;
    int rc;

    n = voleith_gf8_circuit_aes_d7_count(circuit);
    e = voleith_gf8_circuit_aes_d7_constraints(circuit);
    pool = voleith_gf8_circuit_aes_d7_wires(circuit);

    rc = absorb_section(ctx, FP_SECTION_AES_D7, n);
    for (j = 0; j < n; j++) {
        rc |= voleith_shake128_absorb_u32_le(ctx, (uint32_t)e[j].nst);
        rc |= absorb_wire_ids(ctx, pool, e[j].wires_off, (size_t)3 * e[j].nst);
    }
    return rc;
}

static int
absorb_grostl_d7(voleith_hash_ctx_t *ctx, const voleith_gf8_circuit_t *circuit)
{
    const voleith_gf8_grostl_d7_entry_t *e;
    const voleith_gf8_wire_id *pool;
    size_t n, j;
    int rc;

    n = voleith_gf8_circuit_grostl_d7_count(circuit);
    e = voleith_gf8_circuit_grostl_d7_constraints(circuit);
    pool = voleith_gf8_circuit_grostl_d7_wires(circuit);

    rc = absorb_section(ctx, FP_SECTION_GROSTL_D7, n);
    for (j = 0; j < n; j++) {
        rc |= voleith_shake128_absorb_u32_le(ctx, (uint32_t)e[j].nst);
        rc |= voleith_shake128_absorb_u32_le(ctx, (uint32_t)e[j].cols);
        rc |= absorb_u8(ctx, e[j].is_q);
        rc |= absorb_u8(ctx, e[j].odd_round);
        rc |= voleith_shake128_absorb(ctx, e[j].shift, sizeof(e[j].shift));
        rc |= absorb_wire_ids(ctx, pool, e[j].wires_off, (size_t)2 * e[j].nst);
    }
    return rc;
}

/*
 * The public matrix M is absorbed in full, with its length first.  The index
 * bit wires and the syndrome bit wires are absorbed from their own pool
 * offsets, so the result does not depend on how the pool is laid out.
 */
static int
absorb_syndrome(voleith_hash_ctx_t *ctx, const voleith_gf8_circuit_t *circuit)
{
    const voleith_gf8_syndrome_entry_t *e;
    const voleith_gf8_wire_id *pool;
    size_t n, j;
    int rc;

    n = voleith_gf8_circuit_syndrome_count(circuit);
    e = voleith_gf8_circuit_syndrome_constraints(circuit);
    pool = voleith_gf8_circuit_syndrome_bits(circuit);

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

int
voleith_gf8_circuit_fingerprint(
    const voleith_gf8_circuit_t *circuit,
    uint8_t out[VOLEITH_GF8_CIRCUIT_FINGERPRINT_BYTES])
{
    voleith_hash_ctx_t ctx;
    const voleith_gf8_wire_entry_t *wires;
    const voleith_gf8_constraint_entry_t *constraints;
    size_t n_wires, n_constraints, i;
    int rc = 0;
    /*
     * Domain tag plus the spec's 0x00 terminator.  sizeof() includes
     * the compiler-appended implicit '\0' on the string literal, so
     * subtract 1 to absorb only the 25-byte tag + the explicit 0x00.
     */
    static const uint8_t domain_tag[] =
        VOLEITH_GF8_CIRCUIT_FINGERPRINT_DOMAIN_TAG "\x00";

    if (circuit == NULL || out == NULL)
        return -1;

    n_wires = voleith_gf8_circuit_wire_count(circuit);
    n_constraints = voleith_gf8_circuit_constraint_count(circuit);
    wires = voleith_gf8_circuit_wires(circuit);
    constraints = voleith_gf8_circuit_constraints(circuit);

    voleith_shake128_init(&ctx);

    rc |= voleith_shake128_absorb(&ctx, domain_tag, sizeof(domain_tag) - 1);

    rc |= voleith_shake128_absorb_u32_le(&ctx, (uint32_t)n_wires);
    rc |= voleith_shake128_absorb_u32_le(
        &ctx, (uint32_t)voleith_gf8_circuit_witness_count(circuit));
    rc |= voleith_shake128_absorb_u32_le(
        &ctx, (uint32_t)voleith_gf8_circuit_instance_count(circuit));
    rc |= voleith_shake128_absorb_u32_le(
        &ctx, (uint32_t)voleith_gf8_circuit_mul_count(circuit));
    rc |= voleith_shake128_absorb_u32_le(&ctx, (uint32_t)n_constraints);
    /*
     * The opening degree is derived from the tables below, except for a
     * degree declared through voleith_gf8_circuit_set_max_qs_degree, which
     * no table records.  It sets the number of opened coefficients, so it is
     * part of the circuit's identity.
     */
    rc |= voleith_shake128_absorb_u32_le(
        &ctx, (uint32_t)voleith_gf8_circuit_qs_degree(circuit));

    for (i = 0; i < n_wires; i++) {
        rc |= absorb_u8(&ctx, (uint8_t)wires[i].kind);
        rc |=
            voleith_shake128_absorb_u32_le(&ctx, normalize_operand(wires[i].a));
        rc |=
            voleith_shake128_absorb_u32_le(&ctx, normalize_operand(wires[i].b));
        /*
         * const_val is meaningful only for CONST and XOR_CONST; the
         * builder leaves it at 0 for other kinds, so absorbing it
         * unconditionally is safe and keeps the encoding fixed-width.
         */
        rc |= absorb_u8(&ctx, wires[i].const_val);
        /*
         * matrix is populated only for LINEAR_MAP; zero-filled for
         * other kinds.  Always absorb the full 8 bytes for fixed-width
         * encoding.
         */
        rc |= voleith_shake128_absorb(&ctx, wires[i].matrix,
                                      sizeof(wires[i].matrix));
    }

    for (i = 0; i < n_constraints; i++) {
        rc |= absorb_u8(&ctx, (uint8_t)constraints[i].kind);
        rc |= voleith_shake128_absorb_u32_le(
            &ctx, normalize_operand(constraints[i].a));
        rc |= voleith_shake128_absorb_u32_le(
            &ctx, normalize_operand(constraints[i].b));
        rc |= voleith_shake128_absorb_u32_le(
            &ctx, normalize_operand(constraints[i].c));
        /*
         * The fourth operand `d` exists only for PRODUCT3 and is absorbed
         * only for that kind, appended after `c`.  The kind byte comes
         * first, so the encoding stays unambiguous.
         */
        if (constraints[i].kind == VOLEITH_GF8_CONSTRAINT_PRODUCT3)
            rc |= voleith_shake128_absorb_u32_le(
                &ctx, normalize_operand(constraints[i].d));
    }

    rc |= absorb_aes_norm(&ctx, circuit);
    rc |= absorb_grostl_norm(&ctx, circuit);
    rc |= absorb_lt(&ctx, circuit);
    rc |= absorb_d7_sbox(&ctx, circuit);
    rc |= absorb_aes_d7(&ctx, circuit);
    rc |= absorb_grostl_d7(&ctx, circuit);
    rc |= absorb_syndrome(&ctx, circuit);

    /* nonzero only on absorb-after-squeeze (unreachable here, single squeeze
     * below); propagated defensively rather than silently dropped. */
    if (rc != 0) {
        voleith_hash_ctx_clear(&ctx);
        return -1;
    }

    voleith_shake128_squeeze(&ctx, out, VOLEITH_GF8_CIRCUIT_FINGERPRINT_BYTES);
    voleith_hash_ctx_clear(&ctx);

    return 0;
}
