/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * test_length_bounds.c - lengths and indexes the builders and packers
 * refuse.
 *
 * Each case below was accepted before 2.0.0.  The first five gave a result
 * for other sizes than the ones asked for; the last crashed:
 *
 *   1. KDF in counter mode: an output length near SIZE_MAX wrapped the
 *      block count to 0.  Nothing was built and the call reported success.
 *   2. GF(2) opener DEM: a message length of 2^(N-3) bytes wrapped the bit
 *      count, and the circuit hashed the prefix without the support.  The
 *      size functions of the KDF and of the Keccak sponge gave a size for
 *      lengths their builders refuse.
 *   3. voleith_rs_bit_config_validate and
 *      voleith_rs_membership_bit_validate had no ceiling on the key, scope
 *      and commitment widths; the builders multiply them by eight.
 *   4. The two composable packers took a revocation or spent-set neighbour
 *      index outside its tree and packed the witness of the index modulo
 *      the tree size.
 *   5. voleith_rs_leaf_gf8_build_circuit built the hash of an empty
 *      preimage.
 *   6. The opener's syndrome gadget took an index width too small for
 *      n = n0 * p and wrote a truncated n into the circuit; the AES-DM KDF
 *      witness builder returned nothing, also for an empty support.
 *   7. Last, because the library before the fix crashed on them: a Grostl
 *      opener DEM and KDF message length, and a SHAKE node-hash leaf length,
 *      near SIZE_MAX; a product n0 * p that wraps; a NULL message of the
 *      AES-DM KDF witness; a NULL node hash in the six GF(2^8) Merkle path
 *      builders.
 *   8. From the third review: the KDF size functions gave a size for an
 *      output beyond the counter's range; voleith_rs_bit_nullifier and
 *      voleith_rs_bit_commitment did not validate their configuration; the
 *      GF(2) packer refused a missing revocation or spent-set record after
 *      it had copied the key; the variable-leaf Hirose node hash and the
 *      Grostl hash builders counted 0 iterations or blocks for a length in
 *      the last bytes of size_t and reported success.
 *
 * Every refusal has a control next to it: the same call with a valid
 * argument is accepted.
 */

#include "circuit.h"
#include "gf8_circuit.h"
#include "grostl_d7_gf8_circuit.h"
#include "grostl_norm_gf8_circuit.h"
#include "kdf_ctr_cmac_circuit.h"
#include "kdf_ctr_cmac_d7_gf8_circuit.h"
#include "kdf_ctr_cmac_norm_gf8_circuit.h"
#include "keccak_circuit.h"
#include "keccak_sponge_circuit.h"
#include "indexed_merkle_vt_gf8_circuit.h"
#include "merkle_vt_gf8_circuit.h"
#include "node_hash_bit_vt.h"
#include "node_hash_vt.h"
#include "proof.h"
#include "rs_bit.h"
#include "rs_bit_circuit.h"
#include "rs_gf8.h"
#include "rs_gf8_circuit.h"
#include "rs_leaf_gf8_circuit.h"
#include "rs_membership_bit.h"
#include "rs_opener_dem_shake_bit.h"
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

/* ---- 1: KDF output length ---- */

static void
test_kdf_output(void)
{
    static const uint8_t key[16] = {1, 2,  3,  4,  5,  6,  7,  8,
                                    9, 10, 11, 12, 13, 14, 15, 16};
    static const uint8_t fixed[8] = {7, 7, 7};
    /* A message of the builders' longest fixed input and its four counter
     * bytes, and one byte more. */
    static const uint8_t fixed_max[VOLEITH_STACK_BUF_MAX /
                                   sizeof(voleith_gf8_wire_id)] = {7, 7, 7};
    const size_t fi_max = sizeof(fixed_max) - 4u;
    static uint8_t wit[16384];
    static voleith_wire_id bkey[128], bfixed[64], bout[128];
    voleith_gf8_circuit_t *c8 = voleith_gf8_circuit_new();
    voleith_circuit_t *cb = voleith_circuit_new();
    voleith_gf8_wire_id k8[16], f8[8], o8[16];
    uint8_t out[16];
    size_t before;

    printf("=== KDF output length ===\n");
    if (c8 == NULL || cb == NULL) {
        check("KDF: circuits", 0);
        voleith_gf8_circuit_free(c8);
        voleith_circuit_free(cb);
        return;
    }
    for (int i = 0; i < 16; i++)
        k8[i] = voleith_gf8_add_witness(c8);
    for (int i = 0; i < 8; i++)
        f8[i] = voleith_gf8_add_instance(c8);

    check("KDF norm circuit: 16 output bytes returns 0",
          voleith_kdf_ctr_cmac_norm_gf8_circuit(c8, k8, 16, f8, 8, o8, 16) ==
              0);
    before = voleith_gf8_circuit_wire_count(c8);
    check("KDF norm circuit: SIZE_MAX output bytes returns -1",
          voleith_kdf_ctr_cmac_norm_gf8_circuit(c8, k8, 16, f8, 8, o8,
                                                SIZE_MAX) == -1 &&
              voleith_gf8_circuit_wire_count(c8) == before);
    check("KDF d7 circuit: 16 output bytes returns 0",
          voleith_kdf_ctr_cmac_d7_gf8_circuit(c8, k8, 16, f8, 8, o8, 16) == 0);
    before = voleith_gf8_circuit_wire_count(c8);
    check("KDF d7 circuit: SIZE_MAX - 14 output bytes returns -1",
          voleith_kdf_ctr_cmac_d7_gf8_circuit(c8, k8, 16, f8, 8, o8,
                                              SIZE_MAX - 14u) == -1 &&
              voleith_gf8_circuit_wire_count(c8) == before);

    check("KDF norm witness: buffer large enough",
          voleith_kdf_ctr_cmac_norm_gf8_witness_bytes(16, 16, 8) <=
                  sizeof(wit) &&
              voleith_kdf_ctr_cmac_d7_gf8_witness_bytes(16, 16, 8) <=
                  sizeof(wit));
    check("KDF norm witness: 16 output bytes returns 0",
          voleith_kdf_ctr_cmac_norm_gf8_build_witness(key, 16, fixed, 8, 16,
                                                      wit, out) == 0);
    check("KDF norm witness: SIZE_MAX output bytes returns -1",
          voleith_kdf_ctr_cmac_norm_gf8_build_witness(
              key, 16, fixed, 8, SIZE_MAX, wit, out) == -1);
    check("KDF d7 witness: 16 output bytes returns 0",
          voleith_kdf_ctr_cmac_d7_gf8_build_witness(key, 16, fixed, 8, 16, wit,
                                                    out) == 0);
    check("KDF d7 witness: SIZE_MAX output bytes returns -1",
          voleith_kdf_ctr_cmac_d7_gf8_build_witness(key, 16, fixed, 8, SIZE_MAX,
                                                    wit, out) == -1);

    /* The size functions give no size for a length the builders refuse
     * (they gave the key length, or a wrapped product). */
    check("KDF sizes: a 16-byte output has AES calls and a witness",
          voleith_kdf_ctr_cmac_norm_gf8_n_aes_calls(16, 8) > 0 &&
              voleith_kdf_ctr_cmac_norm_gf8_witness_bytes(16, 16, 8) > 16 &&
              voleith_kdf_ctr_cmac_d7_gf8_n_aes_calls(16, 8) > 0 &&
              voleith_kdf_ctr_cmac_d7_gf8_witness_bytes(16, 16, 8) > 16);
    check("KDF sizes: 0 for SIZE_MAX output bytes",
          voleith_kdf_ctr_cmac_norm_gf8_n_aes_calls(SIZE_MAX, 8) == 0 &&
              voleith_kdf_ctr_cmac_norm_gf8_witness_bytes(16, SIZE_MAX, 8) ==
                  0 &&
              voleith_kdf_ctr_cmac_d7_gf8_n_aes_calls(SIZE_MAX, 8) == 0 &&
              voleith_kdf_ctr_cmac_d7_gf8_witness_bytes(16, SIZE_MAX, 8) == 0);
    check("KDF sizes: 0 for an output of no bytes",
          voleith_kdf_ctr_cmac_norm_gf8_witness_bytes(16, 0, 8) == 0 &&
              voleith_kdf_ctr_cmac_d7_gf8_witness_bytes(16, 0, 8) == 0);
#if SIZE_MAX / 16u > UINT32_MAX
    /* Between the two, where a size_t counts more than 2^32 - 1 blocks: a
     * block count that does not wrap and is beyond the counter's range,
     * which the builders refuse as well.  These gave a size, a wrapped one
     * for the larger lengths.  (With a size_t of 32 bits every block count
     * that does not wrap is in the counter's range and has AES calls.) */
    check("KDF sizes: 0 for SIZE_MAX / 2 output bytes",
          voleith_kdf_ctr_cmac_norm_gf8_n_aes_calls(SIZE_MAX / 2u, 8) == 0 &&
              voleith_kdf_ctr_cmac_norm_gf8_witness_bytes(16, SIZE_MAX / 2u,
                                                          8) == 0 &&
              voleith_kdf_ctr_cmac_d7_gf8_n_aes_calls(SIZE_MAX / 2u, 8) == 0 &&
              voleith_kdf_ctr_cmac_d7_gf8_witness_bytes(16, SIZE_MAX / 2u, 8) ==
                  0);
    {
        const size_t last = (size_t)UINT32_MAX * 16u; /* 2^32 - 1 blocks */

        check("KDF sizes: the last length of the counter has a size",
              voleith_kdf_ctr_cmac_norm_gf8_n_aes_calls(last, 8) > 0 &&
                  voleith_kdf_ctr_cmac_norm_gf8_witness_bytes(16, last, 8) >
                      16 &&
                  voleith_kdf_ctr_cmac_d7_gf8_n_aes_calls(last, 8) > 0 &&
                  voleith_kdf_ctr_cmac_d7_gf8_witness_bytes(16, last, 8) > 16);
        check("KDF sizes: 0 one byte beyond the counter's range",
              voleith_kdf_ctr_cmac_norm_gf8_n_aes_calls(last + 1u, 8) == 0 &&
                  voleith_kdf_ctr_cmac_norm_gf8_witness_bytes(16, last + 1u,
                                                              8) == 0 &&
                  voleith_kdf_ctr_cmac_d7_gf8_n_aes_calls(last + 1u, 8) == 0 &&
                  voleith_kdf_ctr_cmac_d7_gf8_witness_bytes(16, last + 1u, 8) ==
                      0);
    }
#endif

    /* The fixed input and the key: the size functions follow the builders'
     * tests of them too.  They gave a size for a fixed input above the
     * limit (a wrapped one where 4 + fixed_input_bytes wraps) and for any
     * key length. */
    check("KDF sizes: the longest fixed input has a size and its witness is "
          "built",
          voleith_kdf_ctr_cmac_norm_gf8_n_aes_calls(16, fi_max) > 0 &&
              voleith_kdf_ctr_cmac_d7_gf8_n_aes_calls(16, fi_max) > 0 &&
              voleith_kdf_ctr_cmac_norm_gf8_witness_bytes(16, 16, fi_max) >
                  16 &&
              voleith_kdf_ctr_cmac_norm_gf8_witness_bytes(16, 16, fi_max) <=
                  sizeof(wit) &&
              voleith_kdf_ctr_cmac_d7_gf8_witness_bytes(16, 16, fi_max) > 16 &&
              voleith_kdf_ctr_cmac_d7_gf8_witness_bytes(16, 16, fi_max) <=
                  sizeof(wit) &&
              voleith_kdf_ctr_cmac_norm_gf8_build_witness(
                  key, 16, fixed_max, fi_max, 16, wit, out) == 0 &&
              voleith_kdf_ctr_cmac_d7_gf8_build_witness(
                  key, 16, fixed_max, fi_max, 16, wit, out) == 0);
    check("KDF sizes: 0 one byte above the fixed input's limit, and the "
          "witness builders return -1",
          voleith_kdf_ctr_cmac_norm_gf8_n_aes_calls(16, fi_max + 1u) == 0 &&
              voleith_kdf_ctr_cmac_d7_gf8_n_aes_calls(16, fi_max + 1u) == 0 &&
              voleith_kdf_ctr_cmac_norm_gf8_witness_bytes(16, 16,
                                                          fi_max + 1u) == 0 &&
              voleith_kdf_ctr_cmac_d7_gf8_witness_bytes(16, 16, fi_max + 1u) ==
                  0 &&
              voleith_kdf_ctr_cmac_norm_gf8_build_witness(
                  key, 16, fixed_max, fi_max + 1u, 16, wit, out) == -1 &&
              voleith_kdf_ctr_cmac_d7_gf8_build_witness(
                  key, 16, fixed_max, fi_max + 1u, 16, wit, out) == -1);
    check("KDF sizes: 0 for a fixed input whose sum with 4 wraps",
          voleith_kdf_ctr_cmac_norm_gf8_n_aes_calls(16, SIZE_MAX - 3u) == 0 &&
              voleith_kdf_ctr_cmac_norm_gf8_witness_bytes(16, 16,
                                                          SIZE_MAX - 3u) == 0 &&
              voleith_kdf_ctr_cmac_d7_gf8_n_aes_calls(16, SIZE_MAX) == 0 &&
              voleith_kdf_ctr_cmac_d7_gf8_witness_bytes(16, 16,
                                                        SIZE_MAX / 2u) == 0);
    check("KDF sizes: 0 for a key of 24 bytes, a size for one of 32",
          voleith_kdf_ctr_cmac_norm_gf8_witness_bytes(24, 16, 8) == 0 &&
              voleith_kdf_ctr_cmac_d7_gf8_witness_bytes(24, 16, 8) == 0 &&
              voleith_kdf_ctr_cmac_norm_gf8_witness_bytes(32, 16, 8) > 32 &&
              voleith_kdf_ctr_cmac_d7_gf8_witness_bytes(32, 16, 8) > 32);

    for (int i = 0; i < 128; i++)
        bkey[i] = voleith_circuit_add_witness(cb);
    for (int i = 0; i < 64; i++)
        bfixed[i] = voleith_circuit_add_instance(cb);
    voleith_kdf_ctr_cmac_circuit(cb, bkey, 128, bfixed, 64, bout, 128);
    check("KDF GF(2) circuit: 128 output bits leaves the circuit ok",
          voleith_circuit_ok(cb));
    /* A whole number of bytes whose block count wraps.  No array has that
     * length, and the builder must not write one. */
    voleith_kdf_ctr_cmac_circuit(cb, bkey, 128, bfixed, 64, bout,
                                 SIZE_MAX - 7u);
    check("KDF GF(2) circuit: SIZE_MAX - 7 output bits clears ok",
          !voleith_circuit_ok(cb));

    voleith_gf8_circuit_free(c8);
    voleith_circuit_free(cb);
}

/* ---- 2: GF(2) opener DEM message length ---- */

static void
test_dem_shake_bit(void)
{
    static const uint8_t ds[16] = {9, 9, 9};
    static const uint32_t indices[2] = {3, 9};
    static uint8_t states[8192];
    const size_t wraps = SIZE_MAX / 8u + 1u; /* 2^(N-3) */
    voleith_wire_id idx[8], id[128], ct[128];
    voleith_circuit_t *c = voleith_circuit_new();

    printf("=== GF(2) opener DEM message length ===\n");
    if (c == NULL) {
        check("DEM: circuit", 0);
        return;
    }
    for (int i = 0; i < 8; i++)
        idx[i] = voleith_circuit_add_witness(c);
    for (int i = 0; i < 128; i++) {
        id[i] = voleith_circuit_add_witness(c);
        ct[i] = voleith_circuit_add_instance(c);
    }
    voleith_rs_opener_dem_shake_bit(c, VOLEITH_KECCAK_SHAKE128, ds, sizeof(ds),
                                    idx, 2, 4, 1, id, ct, 16);
    check("DEM circuit: a 1-byte message leaves the circuit ok",
          voleith_circuit_ok(c));
    check("DEM states: buffer large enough",
          voleith_rs_opener_dem_shake_bit_state_bytes(
              VOLEITH_KECCAK_SHAKE128, sizeof(ds), 1, 16) <= sizeof(states));
    check("DEM states: a 1-byte message returns 0",
          voleith_rs_opener_dem_shake_bit_build_states(
              VOLEITH_KECCAK_SHAKE128, ds, sizeof(ds), indices, 2, 4, 1, 16,
              states) == 0);
    /* No support, no index width, no output.  (These three are also in
     * test_builder_alloc_fail.c, which is not built on macOS.) */
    check("DEM states: t = 0 returns -1",
          voleith_rs_opener_dem_shake_bit_build_states(
              VOLEITH_KECCAK_SHAKE128, ds, sizeof(ds), indices, 0, 4, 1, 16,
              states) == -1);
    check("DEM states: idx_bits = 0 returns -1",
          voleith_rs_opener_dem_shake_bit_build_states(
              VOLEITH_KECCAK_SHAKE128, ds, sizeof(ds), indices, 2, 0, 1, 16,
              states) == -1);
    check("DEM states: id_len = 0 returns -1",
          voleith_rs_opener_dem_shake_bit_build_states(
              VOLEITH_KECCAK_SHAKE128, ds, sizeof(ds), indices, 2, 4, 1, 0,
              states) == -1);
    check("DEM states: a message of 2^(N-3) bytes returns -1",
          voleith_rs_opener_dem_shake_bit_build_states(
              VOLEITH_KECCAK_SHAKE128, ds, sizeof(ds), indices, 2, 4, wraps, 16,
              states) == -1);
    check("DEM state bytes: 0 for a message of 2^(N-3) bytes",
          voleith_rs_opener_dem_shake_bit_state_bytes(
              VOLEITH_KECCAK_SHAKE128, sizeof(ds), wraps, 16) == 0);
    voleith_rs_opener_dem_shake_bit(c, VOLEITH_KECCAK_SHAKE128, ds, sizeof(ds),
                                    idx, 2, 4, wraps, id, ct, 16);
    check("DEM circuit: a message of 2^(N-3) bytes clears ok",
          !voleith_circuit_ok(c));
    voleith_circuit_free(c);
}

/* The sponge's two size functions: 0 for every length its builders refuse.
 * (For SHAKE they gave a count for an output of no bits or of 12 bits, and
 * the witness length was msg_bits / 8 for any refused length.) */
static void
test_sponge_sizes(void)
{
    printf("=== Keccak sponge size functions ===\n");
    check("sponge sizes: SHAKE128, 64 message bits, 128 output bits",
          voleith_keccak_sponge_perms(VOLEITH_KECCAK_SHAKE128, 64, 128) == 1 &&
              voleith_keccak_sponge_witness_bytes(VOLEITH_KECCAK_SHAKE128, 64,
                                                  128) ==
                  8u + VOLEITH_KECCAK_PERM_WITNESS_BYTES);
    check("sponge sizes: an empty message has one permutation",
          voleith_keccak_sponge_perms(VOLEITH_KECCAK_SHAKE256, 0, 256) == 1);
    check("sponge sizes: 0 for SHAKE with no output bits",
          voleith_keccak_sponge_perms(VOLEITH_KECCAK_SHAKE128, 64, 0) == 0 &&
              voleith_keccak_sponge_witness_bytes(VOLEITH_KECCAK_SHAKE128, 64,
                                                  0) == 0);
    check("sponge sizes: 0 for SHAKE with 12 output bits",
          voleith_keccak_sponge_perms(VOLEITH_KECCAK_SHAKE128, 64, 12) == 0 &&
              voleith_keccak_sponge_witness_bytes(VOLEITH_KECCAK_SHAKE128, 64,
                                                  12) == 0);
    check("sponge sizes: 0 for a message of 60 bits",
          voleith_keccak_sponge_perms(VOLEITH_KECCAK_SHAKE128, 60, 128) == 0 &&
              voleith_keccak_sponge_witness_bytes(VOLEITH_KECCAK_SHAKE128, 60,
                                                  128) == 0);
    check("sponge sizes: no witness bytes for SHA3-256 with 512 output bits",
          voleith_keccak_sponge_witness_bytes(VOLEITH_KECCAK_SHA3_256, 64,
                                              512) == 0);
}

/* ---- 3: GF(2) ring-signature widths ---- */

static void
test_rs_bit_widths(void)
{
    const voleith_node_hash_bit_vt *H = &voleith_node_hash_bit_shake128_256;
    voleith_rs_membership_bit_config_t m;
    voleith_rs_bit_config_t cfg;

    printf("=== GF(2) ring-signature widths ===\n");
    memset(&m, 0, sizeof(m));
    m.tree_hash = H;
    m.depth_m = 2;
    m.sk_bytes = VOLEITH_RS_MEMBERSHIP_BIT_SK_MAX_BYTES;
    check("membership: the widest key accepted",
          voleith_rs_membership_bit_validate(&m) == 0);
    m.sk_bytes = VOLEITH_RS_MEMBERSHIP_BIT_SK_MAX_BYTES + 1u;
    check("membership: one byte wider refused",
          voleith_rs_membership_bit_validate(&m) == -1);
    m.sk_bytes = SIZE_MAX / 8u + 17u; /* times eight: 128 */
    check("membership: a key width of 2^(N-3) + 16 refused",
          voleith_rs_membership_bit_validate(&m) == -1);

    memset(&cfg, 0, sizeof(cfg));
    cfg.membership.tree_hash = H;
    cfg.membership.depth_m = 2;
    cfg.membership.sk_bytes = VOLEITH_RS_MEMBERSHIP_BIT_SK_MAX_BYTES;
    cfg.scope_bytes = VOLEITH_RS_BIT_FIELD_MAX_BYTES;
    cfg.enable_commitment = 1;
    cfg.commit_id_bytes = VOLEITH_RS_BIT_FIELD_MAX_BYTES;
    cfg.commit_rand_bytes = VOLEITH_RS_BIT_FIELD_MAX_BYTES;
    check("config: the widest key, scope, id and randomness accepted",
          voleith_rs_bit_config_validate(&cfg) == 0);
    cfg.membership.sk_bytes = SIZE_MAX / 8u + 17u;
    check("config: a key width of 2^(N-3) + 16 refused",
          voleith_rs_bit_config_validate(&cfg) == -1);
    cfg.membership.sk_bytes = 16;
    cfg.scope_bytes = VOLEITH_RS_BIT_FIELD_MAX_BYTES + 1u;
    check("config: a scope one byte wider refused",
          voleith_rs_bit_config_validate(&cfg) == -1);
    cfg.scope_bytes = 8;
    cfg.commit_id_bytes = VOLEITH_RS_BIT_FIELD_MAX_BYTES + 1u;
    check("config: an id one byte wider refused",
          voleith_rs_bit_config_validate(&cfg) == -1);
    cfg.commit_id_bytes = 16;
    cfg.commit_rand_bytes = SIZE_MAX / 8u + 17u;
    check("config: a randomness width of 2^(N-3) + 16 refused",
          voleith_rs_bit_config_validate(&cfg) == -1);
    cfg.commit_rand_bytes = 16;
    check("config: the control after the refusals accepted",
          voleith_rs_bit_config_validate(&cfg) == 0);

    /* The nullifier and the commitment are computed for a valid
     * configuration with the module on and for no other: they summed the
     * two widths of an unchecked configuration. */
    {
        static const uint8_t in[2u * VOLEITH_RS_BIT_FIELD_MAX_BYTES + 2u] = {
            7, 5, 3};
        uint8_t out[64];

        check("nullifier: a valid configuration returns 0",
              H->node_bytes <= sizeof(out) &&
                  voleith_rs_bit_nullifier(&cfg, in, in + 16, out) == 0);
        check("commitment: a valid configuration returns 0",
              voleith_rs_bit_commitment(&cfg, in, in + 16, out) == 0);
        cfg.scope_bytes = VOLEITH_RS_BIT_FIELD_MAX_BYTES + 1u;
        check("nullifier: a scope one byte wider returns -1",
              voleith_rs_bit_nullifier(&cfg, in, in + 16, out) == -1);
        check("commitment: the same configuration returns -1",
              voleith_rs_bit_commitment(&cfg, in, in + 16, out) == -1);
        cfg.scope_bytes = 0;
        check("nullifier: without a scope returns -1",
              voleith_rs_bit_nullifier(&cfg, in, in + 16, out) == -1);
        cfg.scope_bytes = 8;
        cfg.enable_commitment = 0;
        cfg.commit_id_bytes = 0;
        cfg.commit_rand_bytes = 0;
        check("commitment: without the commitment module returns -1",
              voleith_rs_bit_config_validate(&cfg) == 0 &&
                  voleith_rs_bit_commitment(&cfg, in, in + 16, out) == -1);
    }
}

/* ---- 4: neighbour indexes of the composable packers ---- */

/* The packers do not judge a record: any bytes stand for one here. */
static const uint8_t RECORD[256] = {3, 1, 4, 1, 5, 9, 2, 6};

static void
test_packer_gf8(void)
{
    const voleith_params_t *params = &voleith_params_em_128f_v3;
    static uint8_t sib[4096];
    voleith_gf8_circuit_t *c = voleith_gf8_circuit_new();
    voleith_rs_config_t cfg;
    voleith_rs_layout_t layout;
    voleith_rs_path_t paths[4], p;
    uint8_t sks[64], root[64];
    uint8_t *w, *w2;

    printf("=== GF(2^8) packer: neighbour indexes ===\n");
    for (int i = 0; i < 64; i++)
        sks[i] = (uint8_t)(i * 5 + 3);
    memset(&cfg, 0, sizeof(cfg));
    cfg.membership.tree_hash = &voleith_node_hash_aes_dm_d7;
    cfg.membership.sk_bytes = 16;
    cfg.membership.depth_m = 2;
    cfg.membership.depth_r = 2;
    cfg.scope_bytes = 8;
    cfg.depth_s = 2;
    memset(paths, 0, sizeof(paths));
    if (c == NULL || voleith_rs_config_validate(&cfg) != 0 ||
        voleith_rs_ring_build(&cfg, sks, NULL, 4, root, paths, sib) != 0 ||
        voleith_rs_build_circuit(c, &cfg, params, &layout) != 0) {
        check("GF(2^8) packer: setup", 0);
        voleith_gf8_circuit_free(c);
        return;
    }
    w = calloc(layout.witness_bytes, 1);
    w2 = calloc(layout.witness_bytes, 1);
    if (w == NULL || w2 == NULL) {
        check("GF(2^8) packer: witness buffers", 0);
        goto out;
    }
    p = paths[1];
    p.scope = RECORD;
    p.membership.rev_siblings = RECORD;
    p.membership.rev_low_value = RECORD;
    p.membership.rev_low_next = RECORD + 64;
    p.membership.rev_next_index = RECORD + 128;
    p.spent_siblings = RECORD;
    p.spent_low_value = RECORD;
    p.spent_low_next = RECORD + 64;
    p.spent_next_index = RECORD + 128;
    p.membership.rev_adj_leaf_index = 1;
    p.spent_adj_leaf_index = 3;
    check("GF(2^8) packer: neighbour indexes 1 and 3 of 4 return 0",
          voleith_rs_pack_witness(&cfg, &layout, sks + 16, NULL, &p, NULL, NULL,
                                  w) == 0);
    /* Index 5 has the low two bits of index 1. */
    p.membership.rev_adj_leaf_index = 5;
    check("GF(2^8) packer: revocation neighbour index 5 of 4 returns -1",
          voleith_rs_pack_witness(&cfg, &layout, sks + 16, NULL, &p, NULL, NULL,
                                  w2) == -1);
    p.membership.rev_adj_leaf_index = (size_t)-1;
    check("GF(2^8) packer: revocation neighbour index SIZE_MAX returns -1",
          voleith_rs_pack_witness(&cfg, &layout, sks + 16, NULL, &p, NULL, NULL,
                                  w2) == -1);
    p.membership.rev_adj_leaf_index = 1;
    p.spent_adj_leaf_index = 4;
    check("GF(2^8) packer: spent-set neighbour index 4 of 4 returns -1",
          voleith_rs_pack_witness(&cfg, &layout, sks + 16, NULL, &p, NULL, NULL,
                                  w2) == -1);
    p.spent_adj_leaf_index = 3;
    check("GF(2^8) packer: the control after the refusals returns 0",
          voleith_rs_pack_witness(&cfg, &layout, sks + 16, NULL, &p, NULL, NULL,
                                  w2) == 0 &&
              memcmp(w, w2, layout.witness_bytes) == 0);
out:
    free(w);
    free(w2);
    voleith_gf8_circuit_free(c);
}

static void
test_packer_bit(void)
{
    const voleith_node_hash_bit_vt *H = &voleith_node_hash_bit_shake128_256;
    static uint8_t sib[4096];
    voleith_circuit_t *c = voleith_circuit_new();
    voleith_rs_bit_config_t cfg;
    voleith_rs_bit_layout_t layout;
    voleith_rs_bit_path_t paths[4], p;
    uint8_t sks[64], root[64];
    uint8_t *w, *w2;

    printf("=== GF(2) packer: neighbour indexes ===\n");
    for (int i = 0; i < 64; i++)
        sks[i] = (uint8_t)(i * 7 + 1);
    memset(&cfg, 0, sizeof(cfg));
    cfg.membership.tree_hash = H;
    cfg.membership.sk_bytes = 16;
    cfg.membership.depth_m = 2;
    cfg.membership.depth_r = 2;
    cfg.scope_bytes = 8;
    cfg.depth_s = 2;
    memset(paths, 0, sizeof(paths));
    if (c == NULL || voleith_rs_bit_config_validate(&cfg) != 0 ||
        voleith_rs_bit_ring_build(&cfg, sks, NULL, 4, root, paths, sib) != 0 ||
        voleith_rs_bit_build_circuit(c, &cfg, &layout) != 0) {
        check("GF(2) packer: setup", 0);
        voleith_circuit_free(c);
        return;
    }
    w = calloc(layout.witness_bytes, 1);
    w2 = calloc(layout.witness_bytes, 1);
    if (w == NULL || w2 == NULL) {
        check("GF(2) packer: witness buffers", 0);
        goto out;
    }
    p = paths[2];
    p.scope = RECORD;
    p.membership.rev_siblings = RECORD;
    p.membership.rev_low_value = RECORD;
    p.membership.rev_low_next = RECORD + 64;
    p.membership.rev_next_index = RECORD + 128;
    p.spent_siblings = RECORD;
    p.spent_low_value = RECORD;
    p.spent_low_next = RECORD + 64;
    p.spent_next_index = RECORD + 128;
    p.membership.rev_adj_leaf_index = 1;
    p.spent_adj_leaf_index = 3;
    check("GF(2) packer: neighbour indexes 1 and 3 of 4 return 0",
          voleith_rs_bit_pack_witness(&cfg, &layout, sks + 32, NULL, &p, NULL,
                                      NULL, w) == 0);
    p.membership.rev_adj_leaf_index = 5;
    check("GF(2) packer: revocation neighbour index 5 of 4 returns -1",
          voleith_rs_bit_pack_witness(&cfg, &layout, sks + 32, NULL, &p, NULL,
                                      NULL, w2) == -1);
    p.membership.rev_adj_leaf_index = 1;
    p.spent_adj_leaf_index = 7;
    check("GF(2) packer: spent-set neighbour index 7 of 4 returns -1",
          voleith_rs_bit_pack_witness(&cfg, &layout, sks + 32, NULL, &p, NULL,
                                      NULL, w2) == -1);
    p.spent_adj_leaf_index = 3;
    /* A refused index is refused before anything is copied: the key must
     * not be in the buffer of a refused call. */
    memset(w2, 0, layout.witness_bytes);
    p.membership.leaf_index = 6;
    check("GF(2) packer: leaf index 6 of 4 returns -1, nothing written",
          voleith_rs_bit_pack_witness(&cfg, &layout, sks + 32, NULL, &p, NULL,
                                      NULL, w2) == -1 &&
              w2[layout.membership.sk_off] == 0 &&
              memcmp(w2, w2 + 1, layout.witness_bytes - 1u) == 0);
    p.membership.leaf_index = 2;
    /* The same for a missing record: refused with the other arguments. */
    p.membership.rev_siblings = NULL;
    check("GF(2) packer: no revocation siblings returns -1, nothing written",
          voleith_rs_bit_pack_witness(&cfg, &layout, sks + 32, NULL, &p, NULL,
                                      NULL, w2) == -1 &&
              w2[layout.membership.sk_off] == 0 &&
              memcmp(w2, w2 + 1, layout.witness_bytes - 1u) == 0);
    p.membership.rev_siblings = RECORD;
    p.spent_low_next = NULL;
    check("GF(2) packer: no spent-set record returns -1, nothing written",
          voleith_rs_bit_pack_witness(&cfg, &layout, sks + 32, NULL, &p, NULL,
                                      NULL, w2) == -1 &&
              w2[layout.membership.sk_off] == 0 &&
              memcmp(w2, w2 + 1, layout.witness_bytes - 1u) == 0);
    p.spent_low_next = RECORD + 64;
    check("GF(2) packer: the control after the refusals returns 0",
          voleith_rs_bit_pack_witness(&cfg, &layout, sks + 32, NULL, &p, NULL,
                                      NULL, w2) == 0 &&
              memcmp(w, w2, layout.witness_bytes) == 0);
out:
    free(w);
    free(w2);
    voleith_circuit_free(c);
}

/* The epoch index of the GF(2) packer, tested against the epoch tree as the
 * GF(2^8) packer tests it. */
static void
test_packer_bit_epoch(void)
{
    const voleith_node_hash_bit_vt *H = &voleith_node_hash_bit_shake128_256;
    static uint8_t sib[4096];
    voleith_circuit_t *c = voleith_circuit_new();
    voleith_rs_bit_config_t cfg;
    voleith_rs_bit_layout_t layout;
    voleith_rs_bit_path_t paths[2], p;
    uint8_t roots[64], root[64];
    uint8_t *w, *w2;

    printf("=== GF(2) packer: epoch index ===\n");
    for (int i = 0; i < 64; i++)
        roots[i] = (uint8_t)(i * 11 + 5);
    memset(&cfg, 0, sizeof(cfg));
    cfg.membership.tree_hash = H;
    cfg.membership.depth_m = 1;
    cfg.depth_e = 2;
    cfg.epoch_sk_bytes = 16;
    memset(paths, 0, sizeof(paths));
    if (c == NULL || voleith_rs_bit_config_validate(&cfg) != 0 ||
        voleith_rs_bit_ring_build_epoch(&cfg, roots, NULL, NULL, 2, root, paths,
                                        sib) != 0 ||
        voleith_rs_bit_build_circuit(c, &cfg, &layout) != 0) {
        check("GF(2) epoch packer: setup", 0);
        voleith_circuit_free(c);
        return;
    }
    w = calloc(layout.witness_bytes, 1);
    w2 = calloc(layout.witness_bytes, 1);
    if (w == NULL || w2 == NULL) {
        check("GF(2) epoch packer: witness buffers", 0);
        goto out;
    }
    /* The packer does not judge the epoch tree: any bytes stand for the
     * epoch key and its siblings. */
    p = paths[0];
    p.epoch_sk = RECORD + 200;
    p.epoch_siblings = RECORD;
    p.epoch = 3;
    check("GF(2) epoch packer: epoch 3 of 4 returns 0",
          voleith_rs_bit_pack_witness(&cfg, &layout, NULL, NULL, &p, NULL, NULL,
                                      w) == 0);
    p.epoch = 4;
    check("GF(2) epoch packer: epoch 4 of 4 returns -1, nothing written",
          voleith_rs_bit_pack_witness(&cfg, &layout, NULL, NULL, &p, NULL, NULL,
                                      w2) == -1 &&
              w2[0] == 0 && memcmp(w2, w2 + 1, layout.witness_bytes - 1u) == 0);
    p.epoch = 7; /* the low two bits of epoch 3 */
    check("GF(2) epoch packer: epoch 7 of 4 returns -1",
          voleith_rs_bit_pack_witness(&cfg, &layout, NULL, NULL, &p, NULL, NULL,
                                      w2) == -1);
    p.epoch = 3;
    check("GF(2) epoch packer: the control after the refusals returns 0",
          voleith_rs_bit_pack_witness(&cfg, &layout, NULL, NULL, &p, NULL, NULL,
                                      w2) == 0 &&
              memcmp(w, w2, layout.witness_bytes) == 0);
out:
    free(w);
    free(w2);
    voleith_circuit_free(c);
}

/* ---- 5: the leaf of an empty preimage ---- */

static void
test_leaf_empty(void)
{
    const voleith_node_hash_vt *H = &voleith_node_hash_aes_dm_d7;
    voleith_gf8_circuit_t *c = voleith_gf8_circuit_new();
    voleith_gf8_wire_id sk[16], out[64];
    size_t before;

    printf("=== leaf of an empty preimage ===\n");
    if (c == NULL) {
        check("leaf: circuit", 0);
        return;
    }
    for (int i = 0; i < 16; i++)
        sk[i] = voleith_gf8_add_witness(c);
    check("leaf circuit: a 16-byte key returns 0",
          voleith_rs_leaf_gf8_build_circuit(c, H, sk, 16, NULL, 0, out) == 0);
    before = voleith_gf8_circuit_wire_count(c);
    check("leaf circuit: an empty preimage returns -1, nothing added",
          voleith_rs_leaf_gf8_build_circuit(c, H, NULL, 0, NULL, 0, out) ==
                  -1 &&
              voleith_gf8_circuit_wire_count(c) == before);
    voleith_gf8_circuit_free(c);
}

/* ---- 6: the opener's syndrome gadget and AES-DM KDF witness ---- */

/* The gadget's test set: p = 7, n0 = 2 (n = 14), t = 2, one block. */
static const uint8_t GADGET_M[1] = {0x5a};

static void
test_opener_gadget(void)
{
    static const uint8_t ds[16] = {9, 9, 9};
    static const uint8_t support[16] = {1, 2, 3};
    static uint8_t invin[4096];
    voleith_gf8_circuit_t *c = voleith_gf8_circuit_new();
    voleith_gf8_wire_id sup[16], s[7];
    size_t before;

    printf("=== opener syndrome gadget, AES-DM KDF witness ===\n");
    if (c == NULL) {
        check("gadget: circuit", 0);
        return;
    }
    for (int i = 0; i < 16; i++)
        sup[i] = voleith_gf8_add_witness(c);
    for (int j = 0; j < 7; j++)
        s[j] = voleith_gf8_add_instance(c);
    check("syndrome gadget: n = 14 in 4 index bits returns 0",
          voleith_rs_opener_syndrome_gf8(c, sup, s, 2, 4, 7, 2, GADGET_M) == 0);
    before = voleith_gf8_circuit_wire_count(c);
    check("syndrome gadget: n = 14 in 3 index bits returns -1, nothing added",
          voleith_rs_opener_syndrome_gf8(c, sup, s, 2, 3, 7, 2, GADGET_M) ==
                  -1 &&
              voleith_gf8_circuit_wire_count(c) == before);
    check("syndrome gadget: an index width of 32 returns -1, nothing added",
          voleith_rs_opener_syndrome_gf8(c, sup, s, 2, 32, 7, 2, GADGET_M) ==
                  -1 &&
              voleith_gf8_circuit_wire_count(c) == before);
    voleith_gf8_circuit_free(c);

    check("AES-DM KDF witness: buffer large enough",
          voleith_rs_opener_kdf_aesdm_d7_invin_bytes(16) <= sizeof(invin));
    check("AES-DM KDF witness: a 16-byte support returns 0",
          voleith_rs_opener_kdf_aesdm_d7_build_witness(ds, support, 16,
                                                       invin) == 0);
    memset(invin, 0xa5, sizeof(invin));
    check("AES-DM KDF witness: an empty support returns -1, nothing written",
          voleith_rs_opener_kdf_aesdm_d7_build_witness(ds, support, 0, invin) ==
                  -1 &&
              invin[0] == 0xa5 && invin[119] == 0xa5);
}

/* ---- 7: arguments the library crashed on before the fix ---- */

static void
test_near_size_max(void)
{
    const voleith_node_hash_bit_vt *H = &voleith_node_hash_bit_shake128_256;
    static const uint8_t ds[16] = {9, 9, 9};
    static const uint8_t support[16] = {1, 2, 3};
    static uint8_t invin[8192];
    static voleith_wire_id leaf[128], node[512];
    static const uint8_t dirs[1] = {0};
    voleith_gf8_circuit_t *c8 = voleith_gf8_circuit_new();
    voleith_circuit_t *cb = voleith_circuit_new();
    voleith_gf8_wire_id sup[16], id[32], ct[32], root8[64];
    uint8_t out[64];
    size_t before;

    printf("=== arguments that crashed before the fix ===\n");
    if (c8 == NULL || cb == NULL) {
        check("near SIZE_MAX: circuits", 0);
        voleith_gf8_circuit_free(c8);
        voleith_circuit_free(cb);
        return;
    }
    for (int i = 0; i < 16; i++)
        sup[i] = voleith_gf8_add_witness(c8);
    for (int i = 0; i < 32; i++) {
        id[i] = voleith_gf8_add_witness(c8);
        ct[i] = voleith_gf8_add_instance(c8);
    }
    check("opener DEM Grostl-256: a 16-byte support returns 0",
          voleith_rs_opener_dem_grostl256_d7_gf8(c8, sup, 16, ds, id, ct, 32) ==
              0);
    before = voleith_gf8_circuit_wire_count(c8);
    check("opener DEM Grostl-256: a support of SIZE_MAX bytes returns -1",
          voleith_rs_opener_dem_grostl256_d7_gf8(c8, sup, SIZE_MAX, ds, id, ct,
                                                 32) == -1 &&
              voleith_gf8_circuit_wire_count(c8) == before);
    check("opener KDF Grostl-256 witness: buffer large enough",
          voleith_rs_opener_kdf_grostl256_d7_invin_bytes(16) <= sizeof(invin));
    check("opener KDF Grostl-256 witness: a 16-byte support returns 0",
          voleith_rs_opener_kdf_grostl256_d7_build_witness(ds, support, 16,
                                                           invin) == 0);
    check("opener KDF Grostl-256 witness: SIZE_MAX - 5 bytes returns -1",
          voleith_rs_opener_kdf_grostl256_d7_build_witness(
              ds, support, SIZE_MAX - 5u, invin) == -1);

    check("SHAKE node hash: buffer large enough",
          H->leaf_invin_bytes(16) <= sizeof(invin));
    check("SHAKE node hash: leaf witness of 16 bytes returns 0",
          H->leaf_build_witness(support, 16, invin) == 0);
    check("SHAKE node hash: leaf witness of SIZE_MAX bytes returns -1",
          H->leaf_build_witness(support, SIZE_MAX, invin) == -1);
    check("SHAKE node hash: leaf hash of 16 bytes returns 0",
          H->leaf_hash(support, 16, out) == 0);
    check("SHAKE node hash: leaf hash of SIZE_MAX bytes returns -1",
          H->leaf_hash(support, SIZE_MAX, out) == -1);
    check("SHAKE node hash: no state bytes for a leaf of SIZE_MAX bytes",
          H->leaf_invin_bytes(SIZE_MAX) == 0);

    for (int i = 0; i < 128; i++)
        leaf[i] = voleith_circuit_add_witness(cb);
    H->leaf_circuit(cb, leaf, 128, node);
    check("SHAKE node hash: a leaf circuit of 128 bits leaves the circuit ok",
          voleith_circuit_ok(cb));
    H->leaf_circuit(cb, leaf, SIZE_MAX - 3u, node);
    check("SHAKE node hash: a leaf circuit of SIZE_MAX - 3 bits clears ok",
          !voleith_circuit_ok(cb));

    /* n0 * p = 2^32 wraps to 0. */
    before = voleith_gf8_circuit_wire_count(c8);
    check("syndrome gadget: n0 * p = 2^32 returns -1, nothing added",
          voleith_rs_opener_syndrome_gf8(c8, sup, ct, 2, 4, 0x80000000u, 2,
                                         GADGET_M) == -1 &&
              voleith_gf8_circuit_wire_count(c8) == before);
    check("AES-DM KDF witness: a NULL support returns -1",
          voleith_rs_opener_kdf_aesdm_d7_build_witness(ds, NULL, 16, invin) ==
              -1);

    /* A NULL node hash; the control of each builder is in the tests of the
     * builders. */
    check("Merkle path: a NULL node hash returns -1",
          voleith_merkle_vt_gf8_path_circuit(c8, NULL, sup, 16, id, dirs, 1,
                                             root8) == -1);
    check("Merkle path, secret directions: the same returns -1",
          voleith_merkle_vt_gf8_path_circuit_secret_dir(c8, NULL, sup, 16, id,
                                                        ct, 1, root8) == -1);
    check("Merkle path from a leaf node, public directions: the same",
          voleith_merkle_vt_gf8_path_from_leaf_node_public_dir(
              c8, NULL, sup, id, ct, 1, root8) == -1);
    check("Merkle path from a leaf node, secret directions: the same",
          voleith_merkle_vt_gf8_path_from_leaf_node_secret_dir(
              c8, NULL, sup, id, ct, 1, root8) == -1);
    check("indexed Merkle: a NULL node hash returns -1",
          voleith_merkle_vt_gf8_indexed_nonmember_circuit(
              c8, NULL, sup, 4, sup + 4, sup + 8, sup + 12, 4, id, dirs, 1,
              root8) == -1);
    check("indexed Merkle, secret directions: the same returns -1",
          voleith_merkle_vt_gf8_indexed_nonmember_circuit_secret_dir(
              c8, NULL, sup, 4, sup + 4, sup + 8, sup + 12, 4, id, ct, 1,
              root8) == -1);
    check("Merkle builders: the circuit is as before the six refusals",
          voleith_gf8_circuit_wire_count(c8) == before);

    voleith_gf8_circuit_free(c8);
    voleith_circuit_free(cb);
}

/* ---- 9: hash lengths whose block count wraps ---- */

/*
 * The variable-leaf Hirose node hash counts (len + 16) / 16 iterations and
 * the Grostl hash (len + 9 + B - 1) / B blocks.  For a length in the last
 * bytes of size_t the sum wraps and the count is 0: nothing was hashed, the
 * circuit stayed valid and the calls returned success.  Only lengths with a
 * count of 0 are used here, so that nothing reads the short buffers; and one
 * Hirose length with a count that does not wrap and a witness size that
 * does not fit a size_t, which is refused before a buffer is touched.
 */
static void
test_hash_lengths(void)
{
    static const voleith_node_hash_vt *const vts[2] = {
        &voleith_node_hash_hirose_norm, &voleith_node_hash_hirose_d7};
    static const char *const vt_name[2] = {"Hirose norm", "Hirose d7"};
    static const uint8_t data[32] = {1, 2, 3};
    static uint8_t inv[8192];
    voleith_gf8_wire_id w[32], node[64];
    uint8_t out[64];
    char name[96];

    printf("=== hash lengths near SIZE_MAX ===\n");
    for (int v = 0; v < 2; v++) {
        const voleith_node_hash_vt *h = vts[v];
        voleith_gf8_circuit_t *c = voleith_gf8_circuit_new();

        snprintf(name, sizeof(name), "%s leaf: 16 bytes hash and have a size",
                 vt_name[v]);
        check(name, h->leaf_invin_bytes(16) > 0 &&
                        h->leaf_invin_bytes(16) <= sizeof(inv) &&
                        h->leaf_hash(data, 16, out) == 0 &&
                        h->leaf_build_witness(data, 16, inv) == 0);
        /* The size of these was 0 before the length test as well (a wrapped
         * count of 0 times the bytes of an iteration): the check states the
         * contract and pins no change.  The four below it do. */
        snprintf(name, sizeof(name), "%s leaf: size 0 for SIZE_MAX - 15 bytes",
                 vt_name[v]);
        check(name, h->leaf_invin_bytes(SIZE_MAX - 15u) == 0 &&
                        h->leaf_invin_bytes(SIZE_MAX) == 0);
        /* A count that does not wrap, times the bytes of an iteration, does
         * not fit a size_t: the size was a wrapped product.  The witness
         * builder is called only when the size is 0, as it returns then
         * before it reads or writes anything. */
        snprintf(name, sizeof(name),
                 "%s leaf: size 0 and witness -1 for SIZE_MAX / 16 bytes",
                 vt_name[v]);
        check(name, h->leaf_invin_bytes(SIZE_MAX / 16u) == 0 &&
                        h->leaf_build_witness(data, SIZE_MAX / 16u, inv) == -1);
        snprintf(name, sizeof(name), "%s leaf: hash of SIZE_MAX - 15 bytes -1",
                 vt_name[v]);
        check(name, h->leaf_hash(data, SIZE_MAX - 15u, out) == -1);
        snprintf(name, sizeof(name),
                 "%s leaf: witness of SIZE_MAX - 15 bytes -1", vt_name[v]);
        check(name, h->leaf_build_witness(data, SIZE_MAX - 15u, inv) == -1);
        if (c != NULL) {
            for (unsigned int i = 0; i < 32; i++)
                w[i] = voleith_gf8_add_witness(c);
            h->leaf_circuit(c, w, SIZE_MAX - 15u, node);
        }
        snprintf(name, sizeof(name),
                 "%s leaf: circuit of SIZE_MAX - 15 bytes is failed",
                 vt_name[v]);
        check(name, c != NULL && !voleith_gf8_circuit_ok(c));
        voleith_gf8_circuit_free(c);
    }

    check("Grostl sizes: a 55-byte message has a witness",
          voleith_grostl256_norm_gf8_witness_bytes(55) > 55 &&
              voleith_grostl512_norm_gf8_witness_bytes(55) > 55 &&
              voleith_grostl256_d7_gf8_witness_bytes(55) > 55 &&
              voleith_grostl512_d7_gf8_witness_bytes(55) > 55);
    check("Grostl sizes: 0 for a length whose block count wraps",
          voleith_grostl256_norm_gf8_witness_bytes(SIZE_MAX - 71u) == 0 &&
              voleith_grostl512_norm_gf8_witness_bytes(SIZE_MAX - 135u) == 0 &&
              voleith_grostl256_d7_gf8_witness_bytes(SIZE_MAX - 71u) == 0 &&
              voleith_grostl512_d7_gf8_witness_bytes(SIZE_MAX - 135u) == 0 &&
              voleith_grostl256_norm_gf8_witness_bytes(SIZE_MAX) == 0 &&
              voleith_grostl512_d7_gf8_witness_bytes(SIZE_MAX) == 0);
    check("Grostl sizes: 0 for a size that does not fit",
          voleith_grostl256_norm_gf8_witness_bytes(SIZE_MAX / 8u) == 0 &&
              voleith_grostl512_d7_gf8_witness_bytes(SIZE_MAX / 8u) == 0);
    /* The four witness builders return nothing: for a length whose block
     * count wraps they write nothing (they wrote the output transform's
     * bytes after a copy of the message). */
    {
        int untouched = 1;

        memset(inv, 0xA5, sizeof(inv));
        voleith_grostl256_norm_gf8_build_witness(data, SIZE_MAX - 71u, inv);
        voleith_grostl512_norm_gf8_build_witness(data, SIZE_MAX - 135u, inv);
        voleith_grostl256_d7_gf8_build_witness(data, SIZE_MAX - 71u, inv);
        voleith_grostl512_d7_gf8_build_witness(data, SIZE_MAX - 135u, inv);
        for (size_t i = 0; i < sizeof(inv); i++)
            untouched &= inv[i] == 0xA5;
        check("Grostl witness builders: a wrapping length writes nothing",
              untouched);
        voleith_grostl256_norm_gf8_build_witness(data, 16, inv);
        check("Grostl witness builders: control, a 16-byte message is written",
              memcmp(inv, data, 16) == 0);
    }
    for (int v = 0; v < 4; v++) {
        static const char *const gname[4] = {"256 norm", "512 norm", "256 d7",
                                             "512 d7"};
        voleith_gf8_circuit_t *c = voleith_gf8_circuit_new();

        if (c != NULL) {
            for (unsigned int i = 0; i < 32; i++)
                w[i] = voleith_gf8_add_witness(c);
            if (v == 0)
                voleith_grostl256_norm_gf8_circuit(c, w, SIZE_MAX - 71u, node);
            else if (v == 1)
                voleith_grostl512_norm_gf8_circuit(c, w, SIZE_MAX - 135u, node);
            else if (v == 2)
                voleith_grostl256_d7_gf8_circuit(c, w, SIZE_MAX - 71u, node);
            else
                voleith_grostl512_d7_gf8_circuit(c, w, SIZE_MAX - 135u, node);
        }
        snprintf(name, sizeof(name),
                 "Grostl-%s: circuit of a wrapping length is failed", gname[v]);
        check(name, c != NULL && !voleith_gf8_circuit_ok(c));
        voleith_gf8_circuit_free(c);
    }
}

int
main(void)
{
    printf("=== refused lengths and indexes ===\n");
    test_kdf_output();
    test_dem_shake_bit();
    test_sponge_sizes();
    test_rs_bit_widths();
    test_packer_gf8();
    test_packer_bit();
    test_packer_bit_epoch();
    test_leaf_empty();
    test_opener_gadget();
    test_near_size_max();
    test_hash_lengths();
    printf("%d/%d tests passed\n", pass_count, test_count);
    return pass_count == test_count ? 0 : 1;
}
