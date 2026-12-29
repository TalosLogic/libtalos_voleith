/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * test_rs_epoch_bit.c - V6 forward-secure epoch layer for the base-GF(2)
 * (FIPS 202) ring signature: epoch keygen + ring build, sign/verify at an
 * epoch (convenience wrapper and explicit path), forward-security advance,
 * state serialize/load, wrong-epoch reject, epoch-scoped nullifier
 * linkability, and V6 combined with a V3 attribute predicate.  SHAKE128-256
 * under the v3 base prover.
 */

#include "rs_bit.h"
#include "rs_epoch_bit.h"
#include "node_hash_bit_vt.h"
#include "proof.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures;

static void
check(const char *name, int ok)
{
    printf("%s: %s\n", ok ? "PASS" : "FAIL", name);
    if (!ok)
        failures++;
}

static const voleith_node_hash_bit_vt *const H =
    &voleith_node_hash_bit_shake128_256;
#define W 32u
#define DEPTH_E 3u /* 2^3 = 8 epochs */
#define DEPTH_M 2u /* up to 4 ring members */
#define NMEM 3u
static const voleith_params_t *const P = &voleith_params_em_128f_v3;

static void
base_cfg(voleith_rs_bit_config_t *cfg)
{
    memset(cfg, 0, sizeof(*cfg));
    cfg->membership.tree_hash = H;
    cfg->membership.sk_bytes = 0; /* V6: no static sk */
    cfg->membership.depth_m = DEPTH_M;
    cfg->depth_e = DEPTH_E;
    cfg->epoch_sk_bytes = 16u;
}

/*
 * Keygen N members, build the epoch ring, and return the live states and
 * siblings storage.  Returns 0 on success.
 */
static int
setup_ring(const voleith_rs_bit_config_t *cfg, const uint8_t *salts_or_null,
           voleith_rs_epoch_bit_state_t *states, uint8_t *root,
           voleith_rs_bit_path_t *paths, uint8_t *sib)
{
    uint8_t roots[NMEM * W];
    uint8_t master[16];
    size_t i, j;

    for (i = 0; i < NMEM; i++) {
        for (j = 0; j < 16; j++)
            master[j] = (uint8_t)(0x20u + i * 16u + j);
        if (voleith_rs_epoch_bit_keygen(
                cfg, master, salts_or_null ? salts_or_null + i * W : NULL,
                &states[i], roots + i * W) != 0)
            return -1;
    }
    return voleith_rs_bit_ring_build_epoch(cfg, roots, NULL, salts_or_null,
                                           NMEM, root, paths, sib);
}

static void
free_states(voleith_rs_epoch_bit_state_t *states)
{
    for (size_t i = 0; i < NMEM; i++)
        voleith_rs_epoch_bit_state_clear(&states[i]);
}

static void
test_roundtrip_wrapper(void)
{
    voleith_rs_bit_config_t cfg;
    voleith_rs_epoch_bit_state_t states[NMEM];
    voleith_rs_bit_path_t paths[NMEM];
    uint8_t root[W], sib[NMEM * DEPTH_M * W];
    voleith_rs_bit_public_t pub;
    voleith_rs_bit_sig_t sig = {0};
    const uint8_t msg[] = "epoch roundtrip";
    const size_t signer = 1u;

    base_cfg(&cfg);
    check("v6 setup ring",
          setup_ring(&cfg, NULL, states, root, paths, sib) == 0);

    memset(&pub, 0, sizeof(pub));
    pub.membership_root = root;
    pub.epoch = 5u;

    check("v6 wrapper sign",
          voleith_rs_epoch_bit_sign(&sig, &states[signer], &cfg, P, NULL,
                                    &paths[signer], NULL, NULL, &pub, msg,
                                    sizeof(msg), NULL, NULL) == 0);
    check("v6 wrapper verify", voleith_rs_bit_verify(&sig, &cfg, P, &pub, msg,
                                                     sizeof(msg), NULL) == 0);

    /* The wrapper forwards opts and seed: a seed changes the signature and
     * is reproducible; the worker count does not change the bytes. */
    {
        uint8_t seed[32];
        voleith_threading_opts_t two = {2, NULL};
        voleith_rs_bit_sig_t s1 = {0}, s1b = {0}, s1t = {0};
        int ok;

        for (size_t j = 0; j < sizeof(seed); j++)
            seed[j] = (uint8_t)(0x3cu ^ (j * 11u));
        ok = voleith_rs_epoch_bit_sign(&s1, &states[signer], &cfg, P, NULL,
                                       &paths[signer], NULL, NULL, &pub, msg,
                                       sizeof(msg), NULL, seed) == 0 &&
             voleith_rs_epoch_bit_sign(&s1b, &states[signer], &cfg, P, NULL,
                                       &paths[signer], NULL, NULL, &pub, msg,
                                       sizeof(msg), NULL, seed) == 0 &&
             voleith_rs_epoch_bit_sign(&s1t, &states[signer], &cfg, P, NULL,
                                       &paths[signer], NULL, NULL, &pub, msg,
                                       sizeof(msg), &two, seed) == 0;
        check("v6 wrapper sign with a seed", ok);
        check("v6 seeded signature verifies",
              ok && voleith_rs_bit_verify(&s1, &cfg, P, &pub, msg, sizeof(msg),
                                          &two) == 0);
        check("v6 seed changes the signature",
              ok && s1.len == sig.len &&
                  memcmp(s1.data, sig.data, sig.len) != 0);
        check("v6 same seed, same signature",
              ok && s1.len == s1b.len &&
                  memcmp(s1.data, s1b.data, s1.len) == 0);
        check("v6 worker count does not change the signature",
              ok && s1.len == s1t.len &&
                  memcmp(s1.data, s1t.data, s1.len) == 0);
        voleith_rs_bit_sig_free(&s1);
        voleith_rs_bit_sig_free(&s1b);
        voleith_rs_bit_sig_free(&s1t);
    }

    /* Wrong epoch in pub must not verify. */
    pub.epoch = 4u;
    check("v6 wrong-epoch reject",
          voleith_rs_bit_verify(&sig, &cfg, P, &pub, msg, sizeof(msg), NULL) !=
              0);

    voleith_rs_bit_sig_free(&sig);
    free_states(states);
}

static void
test_explicit_path(void)
{
    voleith_rs_bit_config_t cfg;
    voleith_rs_epoch_bit_state_t states[NMEM];
    voleith_rs_bit_path_t paths[NMEM];
    uint8_t root[W], sib[NMEM * DEPTH_M * W];
    uint8_t sk_t[16], epoch_sib[DEPTH_E * W];
    voleith_rs_bit_public_t pub;
    voleith_rs_bit_sig_t sig = {0};
    const uint8_t msg[] = "explicit path";
    const size_t signer = 0u;
    const uint64_t t = 2u;

    base_cfg(&cfg);
    if (setup_ring(&cfg, NULL, states, root, paths, sib) != 0) {
        check("v6 explicit setup", 0);
        return;
    }

    check("v6 derive sk_t",
          voleith_rs_epoch_bit_derive_sk(&states[signer], t, sk_t) == 0);
    check("v6 epoch path",
          voleith_rs_epoch_bit_path(&states[signer], t, epoch_sib) == 0);

    paths[signer].epoch = t;
    paths[signer].epoch_sk = sk_t;
    paths[signer].epoch_siblings = epoch_sib;
    paths[signer].epoch_salt = NULL;

    memset(&pub, 0, sizeof(pub));
    pub.membership_root = root;
    pub.epoch = t;

    check("v6 explicit sign",
          voleith_rs_bit_sign(&sig, &cfg, P, NULL, NULL, &paths[signer], NULL,
                              NULL, &pub, msg, sizeof(msg), NULL, NULL) == 0);
    check("v6 explicit verify", voleith_rs_bit_verify(&sig, &cfg, P, &pub, msg,
                                                      sizeof(msg), NULL) == 0);

    voleith_rs_bit_sig_free(&sig);
    free_states(states);
}

static void
test_forward_security(void)
{
    voleith_rs_bit_config_t cfg;
    voleith_rs_epoch_bit_state_t states[NMEM];
    voleith_rs_bit_path_t paths[NMEM];
    uint8_t root[W], sib[NMEM * DEPTH_M * W];
    uint8_t sk_t[16];
    voleith_rs_bit_public_t pub;
    voleith_rs_bit_sig_t sig = {0};
    const uint8_t msg[] = "advance";
    const size_t signer = 2u;

    base_cfg(&cfg);
    if (setup_ring(&cfg, NULL, states, root, paths, sib) != 0) {
        check("v6 advance setup", 0);
        return;
    }

    /* Retire epochs < 4. */
    check("v6 advance to 4",
          voleith_rs_epoch_bit_state_advance(&states[signer], 4u) == 0);
    check("v6 old epoch unreachable",
          voleith_rs_epoch_bit_derive_sk(&states[signer], 1u, sk_t) != 0);
    check("v6 backward advance rejected",
          voleith_rs_epoch_bit_state_advance(&states[signer], 3u) != 0);

    memset(&pub, 0, sizeof(pub));
    pub.membership_root = root;
    pub.epoch = 6u; /* still live */
    check("v6 sign after advance",
          voleith_rs_epoch_bit_sign(&sig, &states[signer], &cfg, P, NULL,
                                    &paths[signer], NULL, NULL, &pub, msg,
                                    sizeof(msg), NULL, NULL) == 0);
    check("v6 verify after advance",
          voleith_rs_bit_verify(&sig, &cfg, P, &pub, msg, sizeof(msg), NULL) ==
              0);

    voleith_rs_bit_sig_free(&sig);
    free_states(states);
}

static void
test_serialize_load(void)
{
    voleith_rs_bit_config_t cfg;
    voleith_rs_epoch_bit_state_t states[NMEM], loaded;
    voleith_rs_bit_path_t paths[NMEM];
    uint8_t root[W], sib[NMEM * DEPTH_M * W];
    uint8_t *buf = NULL;
    size_t len, wrote = 0;
    voleith_rs_bit_public_t pub;
    voleith_rs_bit_sig_t sig = {0};
    const uint8_t msg[] = "serialize";
    const size_t signer = 1u;
    int ok;

    base_cfg(&cfg);
    if (setup_ring(&cfg, NULL, states, root, paths, sib) != 0) {
        check("v6 serialize setup", 0);
        return;
    }
    /* Advance so the cover has more than one block (exercise the format). */
    (void)voleith_rs_epoch_bit_state_advance(&states[signer], 3u);

    len = voleith_rs_epoch_bit_state_serialized_len(&states[signer]);
    check("v6 serialized len", len > 0);
    buf = malloc(len ? len : 1);
    ok = buf != NULL &&
         voleith_rs_epoch_bit_state_serialize(&states[signer], buf, len,
                                              &wrote) == 0 &&
         wrote == len;
    check("v6 serialize", ok);
    check("v6 load",
          voleith_rs_epoch_bit_state_load(&loaded, &cfg, buf, len) == 0);

    memset(&pub, 0, sizeof(pub));
    pub.membership_root = root;
    pub.epoch = 5u;
    check("v6 sign from loaded state",
          voleith_rs_epoch_bit_sign(&sig, &loaded, &cfg, P, NULL,
                                    &paths[signer], NULL, NULL, &pub, msg,
                                    sizeof(msg), NULL, NULL) == 0);
    check("v6 verify from loaded state",
          voleith_rs_bit_verify(&sig, &cfg, P, &pub, msg, sizeof(msg), NULL) ==
              0);

    /*
     * A truncated buffer must be rejected.  Clear the successfully-loaded
     * state first: state_load memsets state_out at entry, so reusing the live
     * struct here would orphan its heap allocations.
     */
    if (len > 1) {
        voleith_rs_epoch_bit_state_clear(&loaded);
        check("v6 load truncated reject",
              voleith_rs_epoch_bit_state_load(&loaded, &cfg, buf, len - 1) !=
                  0);
    }

    voleith_rs_bit_sig_free(&sig);
    voleith_rs_epoch_bit_state_clear(&loaded);
    free(buf);
    free_states(states);
}

static void
test_epoch_nullifier(void)
{
    voleith_rs_bit_config_t cfg;
    voleith_rs_epoch_bit_state_t states[NMEM];
    voleith_rs_bit_path_t paths[NMEM];
    uint8_t root[W], sib[NMEM * DEPTH_M * W];
    uint8_t scope[8], sk2[16], sk6[16], t2[W], t6[W], t2b[W];
    voleith_rs_bit_public_t pub;
    voleith_rs_bit_sig_t sig = {0};
    const uint8_t msg[] = "epoch nullifier";
    const size_t signer = 0u;

    base_cfg(&cfg);
    cfg.scope_bytes = 8u;
    if (setup_ring(&cfg, NULL, states, root, paths, sib) != 0) {
        check("v6 nullifier setup", 0);
        return;
    }
    memset(scope, 0x5A, 8);

    /* The nullifier keys off the per-epoch sk_t, so it is epoch-scoped:
     * same (epoch, scope) -> same T; different epoch -> different T. */
    (void)voleith_rs_epoch_bit_derive_sk(&states[signer], 2u, sk2);
    (void)voleith_rs_epoch_bit_derive_sk(&states[signer], 6u, sk6);
    voleith_rs_bit_nullifier(&cfg, sk2, scope, t2);
    voleith_rs_bit_nullifier(&cfg, sk2, scope, t2b);
    voleith_rs_bit_nullifier(&cfg, sk6, scope, t6);
    check("v6 nullifier deterministic", memcmp(t2, t2b, W) == 0);
    check("v6 nullifier epoch-scoped", memcmp(t2, t6, W) != 0);

    memset(&pub, 0, sizeof(pub));
    pub.membership_root = root;
    pub.scope = scope;
    pub.nullifier = t2;
    pub.epoch = 2u;
    paths[signer].scope = scope;

    check("v6+nullifier sign",
          voleith_rs_epoch_bit_sign(&sig, &states[signer], &cfg, P, NULL,
                                    &paths[signer], NULL, NULL, &pub, msg,
                                    sizeof(msg), NULL, NULL) == 0);
    check("v6+nullifier verify", voleith_rs_bit_verify(&sig, &cfg, P, &pub, msg,
                                                       sizeof(msg), NULL) == 0);

    /* Published T must match the signing epoch's nullifier. */
    pub.nullifier = t6;
    check("v6 wrong-T reject", voleith_rs_bit_verify(&sig, &cfg, P, &pub, msg,
                                                     sizeof(msg), NULL) != 0);

    voleith_rs_bit_sig_free(&sig);
    free_states(states);
}

static void
test_epoch_attribute(void)
{
    voleith_rs_bit_config_t cfg;
    voleith_rs_bit_attr_field_t field = {4u, VOLEITH_RS_BIT_ATTR_PRED_RANGE};
    voleith_rs_bit_attr_schema_t schema = {1u, &field};
    voleith_rs_epoch_bit_state_t states[NMEM];
    voleith_rs_bit_path_t paths[NMEM];
    uint8_t root[W], sib[NMEM * DEPTH_M * W];
    uint8_t roots[NMEM * W], master[16], attrs[NMEM * 4u], bounds[8];
    voleith_rs_bit_public_t pub;
    voleith_rs_bit_sig_t sig = {0};
    const uint8_t msg[] = "epoch+attr";
    const size_t signer = 1u;
    size_t i, j;

    base_cfg(&cfg);
    cfg.attr_schema = &schema;

    /* Each member's attribute = 2026 (in [2000, 2100]). */
    for (i = 0; i < NMEM; i++) {
        attrs[i * 4u] = (uint8_t)2026u;
        attrs[i * 4u + 1u] = (uint8_t)(2026u >> 8);
        attrs[i * 4u + 2u] = 0;
        attrs[i * 4u + 3u] = 0;
        for (j = 0; j < 16; j++)
            master[j] = (uint8_t)(0x40u + i * 16u + j);
        if (voleith_rs_epoch_bit_keygen(&cfg, master, NULL, &states[i],
                                        roots + i * W) != 0) {
            check("v6+attr keygen", 0);
            return;
        }
    }
    if (voleith_rs_bit_ring_build_epoch(&cfg, roots, attrs, NULL, NMEM, root,
                                        paths, sib) != 0) {
        check("v6+attr ring", 0);
        return;
    }

    bounds[0] = (uint8_t)2000u;
    bounds[1] = (uint8_t)(2000u >> 8);
    bounds[2] = 0;
    bounds[3] = 0;
    bounds[4] = (uint8_t)2100u;
    bounds[5] = (uint8_t)(2100u >> 8);
    bounds[6] = 0;
    bounds[7] = 0;

    memset(&pub, 0, sizeof(pub));
    pub.membership_root = root;
    pub.bounds = bounds;
    pub.epoch = 3u;

    check("v6+attr sign", voleith_rs_epoch_bit_sign(
                              &sig, &states[signer], &cfg, P,
                              attrs + signer * 4u, &paths[signer], NULL, NULL,
                              &pub, msg, sizeof(msg), NULL, NULL) == 0);
    check("v6+attr verify", voleith_rs_bit_verify(&sig, &cfg, P, &pub, msg,
                                                  sizeof(msg), NULL) == 0);

    voleith_rs_bit_sig_free(&sig);
    free_states(states);
}

/*
 * The epoch hash must be at least as collision resistant as the tree hash.
 * No hash in the library has the tree's node width and a lower strength, so
 * the weaker one here is a copy of the tree hash with cr_bits lowered.
 */
static void
test_epoch_hash_strength(void)
{
    voleith_rs_bit_config_t cfg;
    voleith_node_hash_bit_vt other = *H;

    base_cfg(&cfg);
    check("validate: epoch hash left to the tree hash is accepted",
          voleith_rs_bit_config_validate(&cfg) == 0);
    cfg.epoch_hash = &other;
    check("validate: an epoch hash as strong as the tree hash is accepted",
          voleith_rs_bit_config_validate(&cfg) == 0);
    other.cr_bits = H->cr_bits * 2u;
    check("validate: a stronger epoch hash is accepted",
          voleith_rs_bit_config_validate(&cfg) == 0);
    other.cr_bits = H->cr_bits / 2u;
    check("validate: a weaker epoch hash is refused",
          voleith_rs_bit_config_validate(&cfg) == -1);
    other.cr_bits = H->cr_bits - 1u;
    check("validate: an epoch hash one bit weaker is refused",
          voleith_rs_bit_config_validate(&cfg) == -1);
}

int
main(void)
{
    test_epoch_hash_strength();
    test_roundtrip_wrapper();
    test_explicit_path();
    test_forward_security();
    test_serialize_load();
    test_epoch_nullifier();
    test_epoch_attribute();

    printf("\n%s\n", failures == 0 ? "ALL PASS" : "SOME FAILED");
    return failures == 0 ? 0 : 1;
}
