/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * test_argument_checks.c - arguments the builders, validators and size
 * functions refuse.
 *
 * Each case below was accepted before 2.0.0 and gave a circuit that passed
 * as ok without its relation, a witness written from memory nobody had set,
 * a verdict that prove and verify did not share, or a crash:
 *
 *   1. The GF(2^8) and GF(2^16) evaluators read bit 0 of a syndrome wire.
 *      A public syndrome value 0x02 passed as the bit 0; the prover and the
 *      verifier use the whole value, and the proof did not verify.
 *   2. The GF(2^8) and GF(2^16) validators did not bound the index width of
 *      a syndrome entry (the GF(2) one did): at most VOLEITH_QS_D_MAX - 1.
 *   3. The three *_commit_blob_size functions and voleith_chall1_bytes
 *      dereferenced a NULL argument.
 *   4. voleith_rs_bit_config_validate summed the attribute widths, and the
 *      two commitment lengths, without a guard against wrap-around.
 *   5. voleith_rs_bit_pack_witness returned 0 when a step after the
 *      commitment step failed.
 *   6. The GF(2^8) CMAC witness builders returned nothing; the KDF witness
 *      builder took a NULL fixed input with a length.
 *   7. Zero counts: a KDF output of no bytes, a range check of width 0, an
 *      RLNC relation over no source, an opener DEM over an empty support.
 *   8. The Keccak sponge took any output length for a SHA-3 function.
 *      FIPS 202 fixes it; only the SHAKE functions take a length.
 *   9. Last, because the library before the fix crashed on them: a KDF
 *      fixed-input length and an indexed-Merkle target width near SIZE_MAX,
 *      which wrapped a sum.
 *
 * Every refusal has a control next to it: the same call with a valid
 * argument is accepted, so a refusal for another reason does not pass.
 *
 * The index wires of the syndrome entries carry w * w = w: the validators
 * refuse an entry over wires that are not bits by construction
 * (tests/test_operand_bits.c), and the refusals tested here are others.
 */

#include "aes_cmac_d7_gf8_circuit.h"
#include "aes_cmac_norm_gf8_circuit.h"
#include "circuit.h"
#include "compare_bit.h"
#include "field16.h"
#include "gf16_circuit.h"
#include "gf16_proof.h"
#include "gf8_circuit.h"
#include "gf8_proof.h"
#include "indexed_merkle_bit_vt_circuit.h"
#include "indexed_merkle_vt_gf8_circuit.h"
#include "kdf_ctr_cmac_circuit.h"
#include "kdf_ctr_cmac_d7_gf8_circuit.h"
#include "kdf_ctr_cmac_norm_gf8_circuit.h"
#include "keccak_sponge_circuit.h"
#include "node_hash_bit_vt.h"
#include "node_hash_vt.h"
#include "proof.h"
#include "qs_degree.h"
#include "range_gf8_circuit.h"
#include "rlnc_gf16_circuit.h"
#include "rs_bit.h"
#include "rs_bit_circuit.h"
#include "rs_opener_gf8_circuit.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int test_count = 0;
static int pass_count = 0;

static void
check(const char *name, int cond)
{
    test_count++;
    if (cond)
        pass_count++;
    else
        printf("  FAIL: %s\n", name);
}

/* ---- 1 and 2: syndrome entries, GF(2^8) and GF(2^16) ---- */

#define SYN_P 7u
#define SYN_IB 4u
static const uint8_t SYN_M[1] = {0x5a};

/*
 * One entry: t = 1, idx_bits = SYN_IB, p = 7, n0 = 2.  The index is 15,
 * above n0 * p = 14, so it selects no column and the syndrome is zero.
 */
static void
test_syndrome_value_gf8(void)
{
    voleith_gf8_circuit_t *c = voleith_gf8_circuit_new();
    voleith_gf8_wire_id idx[SYN_IB], s[SYN_P];
    uint8_t wit[SYN_IB], inst[SYN_P], wv[64];

    for (unsigned int i = 0; i < SYN_IB; i++) {
        idx[i] = voleith_gf8_add_witness(c);
        voleith_gf8_assert_product(c, idx[i], idx[i], idx[i]);
    }
    for (unsigned int j = 0; j < SYN_P; j++)
        s[j] = voleith_gf8_add_instance(c);
    voleith_gf8_assert_syndrome(c, idx, s, 1, SYN_IB, SYN_P, 2, SYN_M);
    check("GF(2^8) syndrome: circuit built and valid",
          voleith_gf8_circuit_ok(c) && voleith_gf8_circuit_validate(c) == 0 &&
              voleith_gf8_circuit_wire_count(c) <= sizeof(wv));
    memset(wit, 1, sizeof(wit));
    memset(inst, 0, sizeof(inst));
    check("GF(2^8) syndrome: s = 0 holds",
          voleith_gf8_circuit_eval(c, wit, inst, wv) == 1);
    inst[0] = 0x01;
    check("GF(2^8) syndrome: s_0 = 0x01 does not hold",
          voleith_gf8_circuit_eval(c, wit, inst, wv) == 0);
    inst[0] = 0x02;
    check("GF(2^8) syndrome: s_0 = 0x02 does not hold",
          voleith_gf8_circuit_eval(c, wit, inst, wv) == 0);
    inst[0] = 0x00;
    inst[SYN_P - 1u] = 0xfe;
    check("GF(2^8) syndrome: s_6 = 0xfe does not hold",
          voleith_gf8_circuit_eval(c, wit, inst, wv) == 0);
    voleith_gf8_circuit_free(c);
}

static void
test_syndrome_value_gf16(void)
{
    voleith_gf16_circuit_t *c = voleith_gf16_circuit_new();
    voleith_gf16_wire_id idx[SYN_IB], s[SYN_P];
    voleith_gf16_t wit[SYN_IB], inst[SYN_P], wv[64];

    for (unsigned int i = 0; i < SYN_IB; i++) {
        idx[i] = voleith_gf16_add_witness(c);
        voleith_gf16_assert_product(c, idx[i], idx[i], idx[i]);
    }
    for (unsigned int j = 0; j < SYN_P; j++)
        s[j] = voleith_gf16_add_instance(c);
    voleith_gf16_assert_syndrome(c, idx, s, 1, SYN_IB, SYN_P, 2, SYN_M);
    check("GF(2^16) syndrome: circuit built and valid",
          voleith_gf16_circuit_ok(c) && voleith_gf16_circuit_validate(c) == 0 &&
              voleith_gf16_circuit_wire_count(c) <= sizeof(wv) / sizeof(wv[0]));
    for (unsigned int i = 0; i < SYN_IB; i++)
        wit[i] = 1;
    memset(inst, 0, sizeof(inst));
    check("GF(2^16) syndrome: s = 0 holds",
          voleith_gf16_circuit_eval(c, wit, inst, wv) == 1);
    inst[0] = 0x0001;
    check("GF(2^16) syndrome: s_0 = 0x0001 does not hold",
          voleith_gf16_circuit_eval(c, wit, inst, wv) == 0);
    inst[0] = 0x0002;
    check("GF(2^16) syndrome: s_0 = 0x0002 does not hold",
          voleith_gf16_circuit_eval(c, wit, inst, wv) == 0);
    inst[0] = 0x0100;
    check("GF(2^16) syndrome: s_0 = 0x0100 does not hold",
          voleith_gf16_circuit_eval(c, wit, inst, wv) == 0);
    voleith_gf16_circuit_free(c);
}

/* validate() of a circuit with one entry of the given index width. */
static int
syndrome_width_gf8(uint32_t idx_bits)
{
    voleith_gf8_circuit_t *c = voleith_gf8_circuit_new();
    voleith_gf8_wire_id idx[64], s[SYN_P];
    int rc;

    for (uint32_t i = 0; i < idx_bits; i++) {
        idx[i] = voleith_gf8_add_witness(c);
        voleith_gf8_assert_product(c, idx[i], idx[i], idx[i]);
    }
    for (unsigned int j = 0; j < SYN_P; j++)
        s[j] = voleith_gf8_add_instance(c);
    voleith_gf8_assert_syndrome(c, idx, s, 1, idx_bits, SYN_P, 2, SYN_M);
    rc = voleith_gf8_circuit_ok(c) ? voleith_gf8_circuit_validate(c) : -2;
    voleith_gf8_circuit_free(c);
    return rc;
}

static int
syndrome_width_gf16(uint32_t idx_bits)
{
    voleith_gf16_circuit_t *c = voleith_gf16_circuit_new();
    voleith_gf16_wire_id idx[64], s[SYN_P];
    int rc;

    for (uint32_t i = 0; i < idx_bits; i++) {
        idx[i] = voleith_gf16_add_witness(c);
        voleith_gf16_assert_product(c, idx[i], idx[i], idx[i]);
    }
    for (unsigned int j = 0; j < SYN_P; j++)
        s[j] = voleith_gf16_add_instance(c);
    voleith_gf16_assert_syndrome(c, idx, s, 1, idx_bits, SYN_P, 2, SYN_M);
    rc = voleith_gf16_circuit_ok(c) ? voleith_gf16_circuit_validate(c) : -2;
    voleith_gf16_circuit_free(c);
    return rc;
}

static void
test_syndrome_width(void)
{
    check("GF(2^8) validator: idx_bits 31 accepted",
          syndrome_width_gf8(VOLEITH_QS_D_MAX - 1u) == 0);
    check("GF(2^8) validator: idx_bits 32 refused",
          syndrome_width_gf8(VOLEITH_QS_D_MAX) == -1);
    check("GF(2^8) validator: idx_bits 34 refused",
          syndrome_width_gf8(34u) == -1);
    check("GF(2^16) validator: idx_bits 31 accepted",
          syndrome_width_gf16(VOLEITH_QS_D_MAX - 1u) == 0);
    check("GF(2^16) validator: idx_bits 32 refused",
          syndrome_width_gf16(VOLEITH_QS_D_MAX) == -1);
    check("GF(2^16) validator: idx_bits 34 refused",
          syndrome_width_gf16(34u) == -1);
}

/* ---- 3: size functions on NULL ---- */

static void
test_sizes_null(void)
{
    const voleith_params_t *p = &voleith_params_em_128f;
    voleith_circuit_t *cb = voleith_circuit_new();
    voleith_gf8_circuit_t *c8 = voleith_gf8_circuit_new();
    voleith_gf16_circuit_t *c16 = voleith_gf16_circuit_new();

    voleith_circuit_assert_zero(
        cb, voleith_circuit_add_and(cb, voleith_circuit_add_witness(cb),
                                    voleith_circuit_add_witness(cb)));
    voleith_gf8_assert_zero(c8,
                            voleith_gf8_add_mul(c8, voleith_gf8_add_witness(c8),
                                                voleith_gf8_add_witness(c8)));
    voleith_gf16_assert_zero(
        c16, voleith_gf16_add_mul(c16, voleith_gf16_add_witness(c16),
                                  voleith_gf16_add_witness(c16)));

    check("commit_blob_size: valid arguments give a size",
          voleith_commit_blob_size(p, cb) != 0 &&
              voleith_gf8_commit_blob_size(p, c8) != 0 &&
              voleith_gf16_commit_blob_size(p, c16) != 0);
    check("voleith_commit_blob_size(NULL, c) == 0",
          voleith_commit_blob_size(NULL, cb) == 0);
    check("voleith_commit_blob_size(p, NULL) == 0",
          voleith_commit_blob_size(p, NULL) == 0);
    check("voleith_gf8_commit_blob_size(NULL, c) == 0",
          voleith_gf8_commit_blob_size(NULL, c8) == 0);
    check("voleith_gf8_commit_blob_size(p, NULL) == 0",
          voleith_gf8_commit_blob_size(p, NULL) == 0);
    check("voleith_gf16_commit_blob_size(NULL, c) == 0",
          voleith_gf16_commit_blob_size(NULL, c16) == 0);
    check("voleith_gf16_commit_blob_size(p, NULL) == 0",
          voleith_gf16_commit_blob_size(p, NULL) == 0);
    check("voleith_chall1_bytes(p) != 0", voleith_chall1_bytes(p) != 0);
    check("voleith_chall1_bytes(NULL) == 0", voleith_chall1_bytes(NULL) == 0);

    voleith_circuit_free(cb);
    voleith_gf8_circuit_free(c8);
    voleith_gf16_circuit_free(c16);
}

/* ---- 4 and 5: GF(2) ring-signature configuration and packer ---- */

static void
test_rs_bit(void)
{
    const voleith_node_hash_bit_vt *H = &voleith_node_hash_bit_shake128_256;
    voleith_rs_bit_attr_field_t fields[2] = {
        {4, VOLEITH_RS_BIT_ATTR_PRED_EQ},
        {4, VOLEITH_RS_BIT_ATTR_PRED_EQ},
    };
    voleith_rs_bit_attr_schema_t schema = {2, fields};
    voleith_rs_bit_config_t cfg;
    voleith_rs_bit_path_t paths[2];
    voleith_rs_bit_layout_t layout;
    voleith_circuit_t *c;
    uint8_t sks[32], id[16], blind[32], root[32], sib[64];
    uint8_t *w;

    memset(&cfg, 0, sizeof(cfg));
    cfg.membership.tree_hash = H;
    cfg.membership.sk_bytes = 16;
    cfg.membership.depth_m = 2;
    cfg.attr_schema = &schema;
    check("rs_bit config: attribute widths {4, 4} accepted",
          voleith_rs_bit_config_validate(&cfg) == 0);
    fields[0].width_bytes = SIZE_MAX - 3u;
    check("rs_bit config: attribute widths {SIZE_MAX - 3, 4} refused",
          voleith_rs_bit_config_validate(&cfg) == -1);
    fields[0].width_bytes = 4;

    cfg.attr_schema = NULL;
    cfg.enable_commitment = 1;
    cfg.commit_id_bytes = 16;
    cfg.commit_rand_bytes = 32;
    check("rs_bit config: commitment lengths 16 + 32 accepted",
          voleith_rs_bit_config_validate(&cfg) == 0);
    cfg.commit_id_bytes = SIZE_MAX - 15u;
    check("rs_bit config: commitment lengths that wrap refused",
          voleith_rs_bit_config_validate(&cfg) == -1);

    /* The packer: a commitment, a revocation tree, and no revocation
     * record in the path.  The commitment step succeeds and the revocation
     * step fails; the return value must say so. */
    for (int i = 0; i < 32; i++) {
        sks[i] = (uint8_t)(i * 7 + 1);
        blind[i] = (uint8_t)(i * 3 + 5);
    }
    for (int i = 0; i < 16; i++)
        id[i] = (uint8_t)(0x40 + i);
    memset(&cfg, 0, sizeof(cfg));
    cfg.membership.tree_hash = H;
    cfg.membership.sk_bytes = 16;
    cfg.membership.depth_m = 1;
    cfg.membership.depth_r = 1;
    cfg.enable_commitment = 1;
    cfg.commit_id_bytes = 16;
    cfg.commit_rand_bytes = 32;
    c = voleith_circuit_new();
    memset(paths, 0, sizeof(paths));
    if (c == NULL || voleith_rs_bit_config_validate(&cfg) != 0 ||
        voleith_rs_bit_ring_build(&cfg, sks, NULL, 2, root, paths, sib) != 0 ||
        voleith_rs_bit_build_circuit(c, &cfg, &layout) != 0) {
        check("rs_bit packer: setup", 0);
        voleith_circuit_free(c);
        return;
    }
    w = calloc(layout.witness_bytes, 1);
    if (w == NULL) {
        check("rs_bit packer: witness buffer", 0);
        voleith_circuit_free(c);
        return;
    }
    check("rs_bit packer: no revocation record in the path",
          paths[0].membership.rev_siblings == NULL);
    check("rs_bit packer: a failed step after the commitment returns -1",
          voleith_rs_bit_pack_witness(&cfg, &layout, sks, NULL, &paths[0], id,
                                      blind, w) == -1);
    free(w);
    voleith_circuit_free(c);
}

/* ---- 6: GF(2^8) CMAC and KDF witness builders ---- */

static void
test_cmac_kdf_witness(void)
{
    static const uint8_t key[32] = {1,  2,  3,  4,  5,  6,  7,  8,  9,  10, 11,
                                    12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22,
                                    23, 24, 25, 26, 27, 28, 29, 30, 31, 32};
    static const uint8_t msg[24] = "argument checks, cmac..";
    static uint8_t wit[8192];
    uint8_t tag[16], tag2[16], out[16], untouched[16];

    memset(untouched, 0xEE, sizeof(untouched));
    check("CMAC witness buffers large enough",
          voleith_aes_cmac_norm_gf8_witness_bytes(32, sizeof(msg)) <=
                  sizeof(wit) &&
              voleith_aes_cmac_d7_gf8_witness_bytes(32, sizeof(msg)) <=
                  sizeof(wit) &&
              voleith_kdf_ctr_cmac_norm_gf8_witness_bytes(16, 16, 8) <=
                  sizeof(wit) &&
              voleith_kdf_ctr_cmac_d7_gf8_witness_bytes(16, 16, 8) <=
                  sizeof(wit));

    check("CMAC norm witness: valid arguments return 0",
          voleith_aes_cmac_norm_gf8_build_witness(key, 16, msg, sizeof(msg),
                                                  wit, tag) == 0);
    check("CMAC d7 witness: valid arguments return 0, same tag",
          voleith_aes_cmac_d7_gf8_build_witness(key, 16, msg, sizeof(msg), wit,
                                                tag2) == 0 &&
              memcmp(tag, tag2, 16) == 0);
    check("CMAC norm witness: an empty message (NULL, 0) returns 0",
          voleith_aes_cmac_norm_gf8_build_witness(key, 16, NULL, 0, wit, tag) ==
              0);
    memcpy(tag, untouched, 16);
    check("CMAC norm witness: key length 24 returns -1, tag not written",
          voleith_aes_cmac_norm_gf8_build_witness(key, 24, msg, sizeof(msg),
                                                  wit, tag) == -1 &&
              memcmp(tag, untouched, 16) == 0);
    check("CMAC d7 witness: key length 24 returns -1, tag not written",
          voleith_aes_cmac_d7_gf8_build_witness(key, 24, msg, sizeof(msg), wit,
                                                tag) == -1 &&
              memcmp(tag, untouched, 16) == 0);
    check("CMAC norm witness: NULL key returns -1",
          voleith_aes_cmac_norm_gf8_build_witness(NULL, 16, msg, sizeof(msg),
                                                  wit, tag) == -1);
    check("CMAC d7 witness: NULL message with a length returns -1",
          voleith_aes_cmac_d7_gf8_build_witness(key, 16, NULL, 8, wit, tag) ==
              -1);

    check("KDF norm witness: valid arguments return 0",
          voleith_kdf_ctr_cmac_norm_gf8_build_witness(key, 16, msg, 8, 16, wit,
                                                      out) == 0);
    check("KDF d7 witness: valid arguments return 0",
          voleith_kdf_ctr_cmac_d7_gf8_build_witness(key, 16, msg, 8, 16, wit,
                                                    out) == 0);
    check("KDF norm witness: an empty fixed input (NULL, 0) returns 0",
          voleith_kdf_ctr_cmac_norm_gf8_build_witness(key, 16, NULL, 0, 16, wit,
                                                      out) == 0);
    check("KDF norm witness: NULL fixed input with length 8 returns -1",
          voleith_kdf_ctr_cmac_norm_gf8_build_witness(key, 16, NULL, 8, 16, wit,
                                                      out) == -1);
    check("KDF d7 witness: NULL fixed input with length 8 returns -1",
          voleith_kdf_ctr_cmac_d7_gf8_build_witness(key, 16, NULL, 8, 16, wit,
                                                    out) == -1);
    check("KDF norm witness: output_bytes 0 returns -1",
          voleith_kdf_ctr_cmac_norm_gf8_build_witness(key, 16, msg, 8, 0, wit,
                                                      out) == -1);
    check("KDF d7 witness: output_bytes 0 returns -1",
          voleith_kdf_ctr_cmac_d7_gf8_build_witness(key, 16, msg, 8, 0, wit,
                                                    out) == -1);
}

/* ---- 7: zero counts ---- */

static void
test_zero_counts(void)
{
    /* GF(2) KDF. */
    {
        voleith_circuit_t *c = voleith_circuit_new();
        voleith_wire_id key[128], fi[64], out[128];

        for (int i = 0; i < 128; i++)
            key[i] = voleith_circuit_add_witness(c);
        for (int i = 0; i < 64; i++)
            fi[i] = voleith_circuit_add_instance(c);
        voleith_kdf_ctr_cmac_circuit(c, key, 128, fi, 64, out, 128);
        check("GF(2) KDF: output_bits 128 builds", voleith_circuit_ok(c));
        voleith_kdf_ctr_cmac_circuit(c, key, 128, fi, 64, out, 0);
        check("GF(2) KDF: output_bits 0 fails the circuit",
              !voleith_circuit_ok(c));
        voleith_circuit_free(c);

        c = voleith_circuit_new();
        for (int i = 0; i < 128; i++)
            key[i] = voleith_circuit_add_witness(c);
        for (int i = 0; i < 64; i++)
            fi[i] = voleith_circuit_add_instance(c);
        voleith_kdf_ctr_cmac_circuit(c, key, 128, fi, 64, out, 4);
        check("GF(2) KDF: output_bits 4 fails the circuit",
              !voleith_circuit_ok(c));
        voleith_circuit_free(c);
    }

    /* GF(2^8) KDF circuits. */
    {
        voleith_gf8_circuit_t *c = voleith_gf8_circuit_new();
        voleith_gf8_wire_id key[16], fi[8], out[16];

        for (int i = 0; i < 16; i++)
            key[i] = voleith_gf8_add_witness(c);
        for (int i = 0; i < 8; i++)
            fi[i] = voleith_gf8_add_instance(c);
        check("GF(2^8) KDF norm circuit: output_bytes 16 returns 0",
              voleith_kdf_ctr_cmac_norm_gf8_circuit(c, key, 16, fi, 8, out,
                                                    16) == 0);
        check("GF(2^8) KDF norm circuit: output_bytes 0 returns -1",
              voleith_kdf_ctr_cmac_norm_gf8_circuit(c, key, 16, fi, 8, out,
                                                    0) == -1);
        check("GF(2^8) KDF d7 circuit: output_bytes 0 returns -1",
              voleith_kdf_ctr_cmac_d7_gf8_circuit(c, key, 16, fi, 8, out, 0) ==
                  -1);
        check("GF(2^8) KDF norm circuit: NULL output returns -1",
              voleith_kdf_ctr_cmac_norm_gf8_circuit(c, key, 16, fi, 8, NULL,
                                                    16) == -1);
        voleith_gf8_circuit_free(c);
    }

    /* Range checks. */
    {
        voleith_gf8_circuit_t *c = voleith_gf8_circuit_new();
        voleith_circuit_t *b = voleith_circuit_new();
        voleith_gf8_wire_id v[2], lo[2], hi[2];
        voleith_wire_id x[2], l[2], h[2];

        for (int i = 0; i < 2; i++) {
            v[i] = voleith_gf8_add_witness(c);
            lo[i] = voleith_gf8_add_instance(c);
            hi[i] = voleith_gf8_add_instance(c);
            x[i] = voleith_circuit_add_witness(b);
            l[i] = voleith_circuit_add_instance(b);
            h[i] = voleith_circuit_add_instance(b);
        }
        voleith_assert_in_range_gf8(c, v, lo, hi, 2);
        check("assert_in_range_gf8: width 2 builds", voleith_gf8_circuit_ok(c));
        voleith_assert_in_range_gf8(c, v, lo, hi, 0);
        check("assert_in_range_gf8: width 0 fails the circuit",
              !voleith_gf8_circuit_ok(c));
        voleith_assert_in_range_bit(b, x, l, h, 2);
        check("assert_in_range_bit: width 2 builds", voleith_circuit_ok(b));
        voleith_assert_in_range_bit(b, x, l, h, 0);
        check("assert_in_range_bit: width 0 fails the circuit",
              !voleith_circuit_ok(b));
        voleith_gf8_circuit_free(c);
        voleith_circuit_free(b);
    }

    /* RLNC membership relations over no source. */
    for (int which = 0; which < 3; which++) {
        static const voleith_gf16_t pub[4] = {3, 5, 7, 9};
        static const char *const names[3] = {
            "rlnc membership",
            "rlnc coded_vector",
            "rlnc membership_secret",
        };
        char label[96];

        for (size_t k = 2;; k = 0) {
            voleith_gf16_circuit_t *c = voleith_gf16_circuit_new();
            voleith_gf16_wire_id w[8];

            for (int i = 0; i < 8; i++)
                w[i] = voleith_gf16_add_witness(c);
            if (which == 0)
                voleith_rlnc_gf16_membership_circuit(c, w, pub, w + 4, k, 2);
            else if (which == 1)
                voleith_rlnc_gf16_coded_vector_circuit(c, w, pub, w + 4, k, 2);
            else
                voleith_rlnc_gf16_membership_secret_circuit(c, w, w + 4, w + 6,
                                                            k, 2);
            snprintf(label, sizeof(label), "%s: k = %zu %s", names[which], k,
                     k ? "builds" : "fails the circuit");
            check(label, (voleith_gf16_circuit_ok(c) != 0) == (k != 0));
            voleith_gf16_circuit_free(c);
            if (k == 0)
                break;
        }
    }

    /* GF(2^8) opener DEM over an empty support. */
    {
        static const uint8_t ds[16] = {9, 9, 9};
        static const uint8_t support[16] = {1, 2, 3};
        static uint8_t invin[4096];
        voleith_gf8_circuit_t *c = voleith_gf8_circuit_new();
        voleith_gf8_wire_id sup[16], id[32], ct[32];

        for (int i = 0; i < 16; i++)
            sup[i] = voleith_gf8_add_witness(c);
        for (int i = 0; i < 32; i++) {
            id[i] = voleith_gf8_add_witness(c);
            ct[i] = voleith_gf8_add_instance(c);
        }
        check("opener DEM AES-DM: a 16-byte support returns 0",
              voleith_rs_opener_dem_aesdm_d7_gf8(c, sup, 16, ds, id, ct, 16) ==
                  0);
        check("opener DEM AES-DM: an empty support returns -1",
              voleith_rs_opener_dem_aesdm_d7_gf8(c, sup, 0, ds, id, ct, 16) ==
                  -1);
        check("opener DEM Grostl-256: a 16-byte support returns 0",
              voleith_rs_opener_dem_grostl256_d7_gf8(c, sup, 16, ds, id, ct,
                                                     32) == 0);
        check("opener DEM Grostl-256: an empty support returns -1",
              voleith_rs_opener_dem_grostl256_d7_gf8(c, sup, 0, ds, id, ct,
                                                     32) == -1);
        check("opener KDF Grostl-256 witness: buffer large enough",
              voleith_rs_opener_kdf_grostl256_d7_invin_bytes(16) <=
                  sizeof(invin));
        check("opener KDF Grostl-256 witness: a 16-byte support returns 0",
              voleith_rs_opener_kdf_grostl256_d7_build_witness(ds, support, 16,
                                                               invin) == 0);
        check("opener KDF Grostl-256 witness: an empty support returns -1",
              voleith_rs_opener_kdf_grostl256_d7_build_witness(ds, support, 0,
                                                               invin) == -1);
        voleith_gf8_circuit_free(c);
    }
}

/* ---- 8: SHA-3 output length ---- */

/* 1 if the sponge circuit of (fn, 64 message bits, out_bits) builds. */
static int
sponge_builds(voleith_keccak_fn_t fn, size_t out_bits)
{
    static voleith_wire_id out[2048];
    voleith_circuit_t *c = voleith_circuit_new();
    voleith_wire_id msg[64];
    int ok;

    for (int i = 0; i < 64; i++)
        msg[i] = voleith_circuit_add_witness(c);
    voleith_keccak_sponge_circuit(c, fn, msg, 64, out, out_bits);
    ok = voleith_circuit_ok(c) != 0;
    voleith_circuit_free(c);
    return ok;
}

static void
test_sha3_length(void)
{
    static const struct {
        voleith_keccak_fn_t fn;
        const char *name;
        size_t fixed;
    } sha3[4] = {
        {VOLEITH_KECCAK_SHA3_224, "SHA3-224", 224},
        {VOLEITH_KECCAK_SHA3_256, "SHA3-256", 256},
        {VOLEITH_KECCAK_SHA3_384, "SHA3-384", 384},
        {VOLEITH_KECCAK_SHA3_512, "SHA3-512", 512},
    };
    static const size_t other[5] = {128, 224, 256, 512, 1024};
    static const uint8_t msg[8] = "sha3 len";
    static uint8_t wit[16384], mark[16384];
    char label[96];

    for (int f = 0; f < 4; f++) {
        snprintf(label, sizeof(label), "%s: its own length builds",
                 sha3[f].name);
        check(label, sponge_builds(sha3[f].fn, sha3[f].fixed) &&
                         voleith_keccak_sponge_perms(sha3[f].fn, 64,
                                                     sha3[f].fixed) == 1);
        for (int o = 0; o < 5; o++) {
            if (other[o] == sha3[f].fixed)
                continue;
            snprintf(label, sizeof(label),
                     "%s: out_bits %zu fails the circuit, perms 0",
                     sha3[f].name, other[o]);
            check(label, !sponge_builds(sha3[f].fn, other[o]) &&
                             voleith_keccak_sponge_perms(sha3[f].fn, 64,
                                                         other[o]) == 0);
        }
    }
    check("SHAKE128: out_bits 128, 512 and 2048 build",
          sponge_builds(VOLEITH_KECCAK_SHAKE128, 128) &&
              sponge_builds(VOLEITH_KECCAK_SHAKE128, 512) &&
              sponge_builds(VOLEITH_KECCAK_SHAKE128, 2048));
    check("SHAKE256: out_bits 256 and 1024 build",
          sponge_builds(VOLEITH_KECCAK_SHAKE256, 256) &&
              sponge_builds(VOLEITH_KECCAK_SHAKE256, 1024));

    /* The witness side refuses the same: nothing is written. */
    memset(mark, 0xEE, sizeof(mark));
    memcpy(wit, mark, sizeof(wit));
    check("SHA3-256 witness with out_bits 512: -1, nothing written",
          voleith_keccak_sponge_build_witness(VOLEITH_KECCAK_SHA3_256, msg, 64,
                                              512, wit) == -1 &&
              memcmp(wit, mark, sizeof(wit)) == 0);
    check("SHA3-256 witness with a NULL message: -1",
          voleith_keccak_sponge_build_witness(VOLEITH_KECCAK_SHA3_256, NULL, 64,
                                              256, wit) == -1);
    check("SHA3-256 witness with out_bits 256: 0, written",
          voleith_keccak_sponge_witness_bytes(VOLEITH_KECCAK_SHA3_256, 64,
                                              256) <= sizeof(wit) &&
              voleith_keccak_sponge_build_witness(VOLEITH_KECCAK_SHA3_256, msg,
                                                  64, 256, wit) == 0 &&
              memcmp(wit, msg, 8) == 0 && memcmp(wit, mark, 64) != 0);
}

/* ---- 9: sums that wrapped (the library before the fix crashed here) ---- */

static void
test_wrapping_sums(void)
{
    static const uint8_t key[16] = {1, 2,  3,  4,  5,  6,  7,  8,
                                    9, 10, 11, 12, 13, 14, 15, 16};
    static const uint8_t fixed[8] = {0};
    static const uint8_t dirs[1] = {0};
    static uint8_t wit[8192];
    static voleith_gf8_wire_id w8[256];
    static voleith_wire_id w1[1024];
    const size_t half = SIZE_MAX / 2u + 1u;
    voleith_gf8_circuit_t *c8 = voleith_gf8_circuit_new();
    voleith_circuit_t *cb = voleith_circuit_new();
    voleith_gf8_wire_id root8[64];
    voleith_wire_id root1[512];
    uint8_t out[16];

    check("KDF norm witness: a fixed-input length near SIZE_MAX returns -1",
          voleith_kdf_ctr_cmac_norm_gf8_build_witness(
              key, 16, fixed, SIZE_MAX - 2u, 16, wit, out) == -1);
    check("KDF d7 witness: a fixed-input length near SIZE_MAX returns -1",
          voleith_kdf_ctr_cmac_d7_gf8_build_witness(
              key, 16, fixed, SIZE_MAX - 2u, 16, wit, out) == -1);

    for (size_t i = 0; i < sizeof(w8) / sizeof(w8[0]); i++)
        w8[i] = voleith_gf8_add_witness(c8);
    for (size_t i = 0; i < sizeof(w1) / sizeof(w1[0]); i++)
        w1[i] = voleith_circuit_add_witness(cb);
    check("indexed Merkle GF(2^8): target 16, index 8 returns 0",
          voleith_merkle_vt_gf8_indexed_nonmember_circuit(
              c8, &voleith_node_hash_aes_dm_norm, w8, 16, w8 + 16, w8 + 32,
              w8 + 48, 8, w8 + 64, dirs, 1, root8) == 0);
    check("indexed Merkle GF(2^8): a target width of 2^(N-1) returns -1",
          voleith_merkle_vt_gf8_indexed_nonmember_circuit(
              c8, &voleith_node_hash_aes_dm_norm, w8, half, w8, w8, w8, 8, w8,
              dirs, 1, root8) == -1);
    check("indexed Merkle GF(2^8), secret directions: the same returns -1",
          voleith_merkle_vt_gf8_indexed_nonmember_circuit_secret_dir(
              c8, &voleith_node_hash_aes_dm_norm, w8, half, w8, w8, w8, 8, w8,
              w8, 1, root8) == -1);
    /* The index width has its own test in each builder: a target of one
     * byte with an index of SIZE_MAX - 1 wrapped the old sum as well. */
    check("indexed Merkle GF(2^8): an index width of SIZE_MAX - 1 returns -1",
          voleith_merkle_vt_gf8_indexed_nonmember_circuit(
              c8, &voleith_node_hash_aes_dm_norm, w8, 1, w8, w8, w8,
              SIZE_MAX - 1u, w8, dirs, 1, root8) == -1);
    check("indexed Merkle GF(2^8), secret directions: the same returns -1",
          voleith_merkle_vt_gf8_indexed_nonmember_circuit_secret_dir(
              c8, &voleith_node_hash_aes_dm_norm, w8, 1, w8, w8, w8,
              SIZE_MAX - 1u, w8, w8, 1, root8) == -1);
    /* A record has a value and an index: a width of 0 is refused (a target
     * width of 0 was a comparison of nothing, and both 0 an array of no
     * elements). */
    check("indexed Merkle GF(2^8): a target width of 0 returns -1",
          voleith_merkle_vt_gf8_indexed_nonmember_circuit(
              c8, &voleith_node_hash_aes_dm_norm, w8, 0, w8, w8, w8, 8, w8,
              dirs, 1, root8) == -1);
    check("indexed Merkle GF(2^8): an index width of 0 returns -1",
          voleith_merkle_vt_gf8_indexed_nonmember_circuit(
              c8, &voleith_node_hash_aes_dm_norm, w8, 16, w8 + 16, w8 + 32,
              w8 + 48, 0, w8 + 64, dirs, 1, root8) == -1);
    check("indexed Merkle GF(2^8), secret directions: a target width of 0 "
          "returns -1",
          voleith_merkle_vt_gf8_indexed_nonmember_circuit_secret_dir(
              c8, &voleith_node_hash_aes_dm_norm, w8, 0, w8, w8, w8, 8, w8, w8,
              1, root8) == -1);
    check("indexed Merkle GF(2^8), secret directions: an index width of 0 "
          "returns -1",
          voleith_merkle_vt_gf8_indexed_nonmember_circuit_secret_dir(
              c8, &voleith_node_hash_aes_dm_norm, w8, 16, w8 + 16, w8 + 32,
              w8 + 48, 0, w8 + 64, w8, 1, root8) == -1);
    check("indexed Merkle GF(2): target 128, index 64 returns 0",
          voleith_indexed_merkle_bit_vt_nonmember_circuit(
              cb, &voleith_node_hash_bit_shake128_256, NULL, w1, 128, w1 + 128,
              w1 + 256, w1 + 384, 64, w1 + 448, dirs, 1, root1) == 0);
    check("indexed Merkle GF(2): a target width of 2^(N-1) returns -1",
          voleith_indexed_merkle_bit_vt_nonmember_circuit(
              cb, &voleith_node_hash_bit_shake128_256, NULL, w1, half, w1, w1,
              w1, 64, w1, dirs, 1, root1) == -1);

    check("indexed Merkle GF(2): an index width of SIZE_MAX - 1 returns -1",
          voleith_indexed_merkle_bit_vt_nonmember_circuit(
              cb, &voleith_node_hash_bit_shake128_256, NULL, w1, 8, w1, w1, w1,
              SIZE_MAX - 1u, w1, dirs, 1, root1) == -1);

    voleith_gf8_circuit_free(c8);
    voleith_circuit_free(cb);
}

int
main(void)
{
    printf("=== refused arguments ===\n");
    test_syndrome_value_gf8();
    test_syndrome_value_gf16();
    test_syndrome_width();
    test_sizes_null();
    test_rs_bit();
    test_cmac_kdf_witness();
    test_zero_counts();
    test_sha3_length();
    test_wrapping_sums();
    printf("%d/%d tests passed\n", pass_count, test_count);
    return pass_count == test_count ? 0 : 1;
}
