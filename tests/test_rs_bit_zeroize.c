/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * test_rs_bit_zeroize.c - a GF(2) ring-signature sign frees no heap block
 * that still holds the signer's secrets.
 *
 * voleith_rs_bit_sign builds the witness from the secret key, the committed
 * id and its blinding and, with the designated opener, the secret support.
 * On the way it copies them into heap buffers: the hash preimages
 * (proof/rs_bit.c), the SHAKE node hash's message and sponge states
 * (circuits/node_hash_shake_bit.c) and the opener's packed support
 * (circuits/rs_opener_dem_shake_bit.c).  Until 2.0.0 those buffers were
 * freed as they were: 17 blocks of a sign with a nullifier and a commitment
 * still held the key, the id or the blinding, and two blocks of a sign with
 * the opener held the packed support.
 *
 * The test intercepts the allocator, records the size of every block
 * allocated during the sign, and looks for each secret in every block at the
 * moment it is freed.  A block that realloc moves is checked too: the C
 * library frees the old copy as it is.  A control plants the key in a block
 * and frees it, to show that the recorder sees one.
 *
 * With no argument: membership, nullifier and commitment on em_128f_v3 with
 * the SHAKE128 tree (about a second), then two witness builders that had the
 * same defect (the opener's Groestl key derivation and the RLNC
 * certificate).  With the argument `opener`:
 * membership and the designated opener (single-threaded, registered under
 * the slow label).
 *
 * The allocator is intercepted with the linker's --wrap mechanism (GNU ld;
 * the CMake target is gated to non-Apple hosts, like test_keccak_rm_zeroize).
 */

#include "rs_bit.h"
#include "node_hash_bit_vt.h"
#include "proof.h"
#include "rlnc_gf16_cert_circuit.h"
#include "rs_opener_argus_gf8.h"
#include "rs_opener_gf8_circuit.h"
#include "rs_opener_shake.h"

#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* The real allocators, provided by the linker under --wrap. */
extern void *__real_malloc(size_t);
extern void *__real_calloc(size_t, size_t);
extern void *__real_realloc(void *, size_t);
extern void __real_free(void *);

#define MAX_LIVE 16384
#define N_NEEDLE 3

static struct {
    void *p;
    size_t n;
} g_live[MAX_LIVE];
static atomic_flag g_lock = ATOMIC_FLAG_INIT;
static int g_recording;
static int g_overflow;         /* more than MAX_LIVE blocks alive at once */
static long g_freed;           /* recorded blocks freed */
static long g_dirty[N_NEEDLE]; /* ... that held needle k */
static long g_moved[N_NEEDLE]; /* blocks holding needle k moved by realloc */
static const uint8_t *g_needle[N_NEEDLE];
static size_t g_needle_len[N_NEEDLE];

static void
rec_lock(void)
{
    while (atomic_flag_test_and_set(&g_lock))
        continue;
}

static void
rec_unlock(void)
{
    atomic_flag_clear(&g_lock);
}

static void
rec_add(void *p, size_t n)
{
    int i;

    if (p == NULL)
        return;
    rec_lock();
    for (i = 0; i < MAX_LIVE; i++) {
        if (g_live[i].p == NULL) {
            g_live[i].p = p;
            g_live[i].n = n;
            break;
        }
    }
    if (i == MAX_LIVE)
        g_overflow = 1;
    rec_unlock();
}

/* Forget p; its recorded size, or 0 when it was not recorded. */
static size_t
rec_take(void *p, int *found)
{
    size_t n = 0;

    *found = 0;
    rec_lock();
    for (int i = 0; i < MAX_LIVE; i++) {
        if (g_live[i].p == p) {
            n = g_live[i].n;
            g_live[i].p = NULL;
            *found = 1;
            break;
        }
    }
    rec_unlock();
    return n;
}

static int
holds(const uint8_t *p, size_t n, int k)
{
    size_t len = g_needle_len[k];

    if (g_needle[k] == NULL || len == 0 || n < len)
        return 0;
    for (size_t i = 0; i + len <= n; i++)
        if (p[i] == g_needle[k][0] && memcmp(p + i, g_needle[k], len) == 0)
            return 1;
    return 0;
}

/* Count the needles a block holds, into `count`. */
static void
scan(const void *p, size_t n, long *count)
{
    for (int k = 0; k < N_NEEDLE; k++) {
        if (holds(p, n, k)) {
            rec_lock();
            count[k]++;
            rec_unlock();
        }
    }
}

void *
__wrap_malloc(size_t n)
{
    void *p = __real_malloc(n);

    if (g_recording)
        rec_add(p, n);
    return p;
}

void *
__wrap_calloc(size_t a, size_t b)
{
    void *p = __real_calloc(a, b);

    if (g_recording)
        rec_add(p, a * b);
    return p;
}

void *
__wrap_realloc(void *p, size_t n)
{
    long held[N_NEEDLE] = {0};
    size_t old;
    void *q;
    int found = 0;

    if (!g_recording)
        return __real_realloc(p, n);
    old = (p != NULL) ? rec_take(p, &found) : 0;
    if (found)
        scan(p, old, held);
    q = __real_realloc(p, n);
    if (q == NULL) {
        if (found && n != 0)
            rec_add(p, old); /* the old block is still alive */
        return NULL;
    }
    if (q != p) {
        rec_lock();
        for (int k = 0; k < N_NEEDLE; k++)
            g_moved[k] += held[k];
        rec_unlock();
    }
    rec_add(q, n);
    return q;
}

void
__wrap_free(void *p)
{
    if (g_recording && p != NULL) {
        int found;
        size_t n = rec_take(p, &found);

        if (found) {
            rec_lock();
            g_freed++;
            rec_unlock();
            scan(p, n, g_dirty);
        }
    }
    __real_free(p);
}

static void
record_begin(void)
{
    memset(g_live, 0, sizeof(g_live));
    memset(g_dirty, 0, sizeof(g_dirty));
    memset(g_moved, 0, sizeof(g_moved));
    g_freed = 0;
    g_overflow = 0;
    g_recording = 1;
}

static void
record_end(void)
{
    g_recording = 0;
}

static int test_count = 0;
static int pass_count = 0;

static void
check(const char *name, int cond)
{
    test_count++;
    if (cond) {
        pass_count++;
        printf("  ok: %s\n", name);
    } else
        printf("FAIL: %s\n", name);
}

static uint64_t g_rng = 0x243f6a8885a308d3ull;

static uint8_t
rnd(void)
{
    g_rng ^= g_rng << 13;
    g_rng ^= g_rng >> 7;
    g_rng ^= g_rng << 17;
    return (uint8_t)(g_rng >> 24);
}

static void
fill(uint8_t *p, size_t n)
{
    for (size_t i = 0; i < n; i++)
        p[i] = rnd();
}

/* The recorder sees a secret in a block that is freed. */
static void
test_control(const uint8_t *sk, size_t sk_bytes)
{
    /*
     * Called through volatile pointers: a compiler that sees malloc, writes
     * and free together drops the writes or the whole block, which is what
     * it could do to the library's unwiped buffers too.
     */
    void *(*volatile alloc)(size_t) = malloc;
    void (*volatile release)(void *) = free;
    uint8_t *p;

    g_needle[0] = sk;
    g_needle_len[0] = sk_bytes;
    g_needle[1] = g_needle[2] = NULL;
    record_begin();
    p = alloc(64);
    if (p != NULL) {
        memset(p, 0xa5, 64);
        memcpy(p + 9, sk, sk_bytes);
        release(p);
    }
    record_end();
    check("control: a freed block holding the key is counted",
          p != NULL && g_freed == 1 && g_dirty[0] == 1);
}

static void
report(const char *tag, const char *const what[N_NEEDLE])
{
    char name[128];

    printf("  %s: %ld blocks freed during the sign\n", tag, g_freed);
    check("the recorder kept every block", !g_overflow && g_freed > 0);
    for (int k = 0; k < N_NEEDLE; k++) {
        snprintf(name, sizeof(name), "%s: no freed block holds %s (%ld do)",
                 tag, what[k], g_dirty[k]);
        check(name, g_dirty[k] == 0);
        snprintf(name, sizeof(name),
                 "%s: no block holding %s is moved by realloc (%ld are)", tag,
                 what[k], g_moved[k]);
        check(name, g_moved[k] == 0);
    }
}

/* Membership (SHAKE128 tree), nullifier and commitment. */
static void
test_sign_commitment(void)
{
    static const char *const what[N_NEEDLE] = {"the key", "the id",
                                               "the blinding"};
    static const uint8_t msg[] = "freed heap";
    const voleith_node_hash_bit_vt *H = &voleith_node_hash_bit_shake128_256;
    voleith_rs_bit_config_t cfg;
    voleith_rs_bit_path_t paths[2];
    voleith_rs_bit_public_t pub;
    voleith_rs_bit_sig_t sig;
    uint8_t sks[2 * 16], id[16], blind[32], root[32], sib[2 * 32], T[32], C[32];
    uint8_t scope[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    int rc;

    fill(sks, sizeof(sks));
    fill(id, sizeof(id));
    fill(blind, sizeof(blind));
    test_control(sks, 16);

    memset(&cfg, 0, sizeof(cfg));
    cfg.membership.tree_hash = H;
    cfg.membership.sk_bytes = 16;
    cfg.membership.depth_m = 1;
    cfg.scope_bytes = sizeof(scope);
    cfg.enable_commitment = 1;
    cfg.commit_id_bytes = sizeof(id);
    cfg.commit_rand_bytes = sizeof(blind);
    rc = voleith_rs_bit_config_validate(&cfg);
    if (rc == 0)
        rc = voleith_rs_bit_ring_build(&cfg, sks, NULL, 2, root, paths, sib);
    if (rc == 0)
        rc = voleith_rs_bit_nullifier(&cfg, sks, scope, T);
    if (rc == 0)
        rc = voleith_rs_bit_commitment(&cfg, id, blind, C);
    check("commitment: configuration, ring, nullifier and commitment", rc == 0);
    if (rc != 0)
        return;
    paths[0].scope = scope;
    memset(&pub, 0, sizeof(pub));
    pub.membership_root = root;
    pub.scope = scope;
    pub.nullifier = T;
    pub.commitment = C;

    g_needle[0] = sks;
    g_needle_len[0] = 16;
    g_needle[1] = id;
    g_needle_len[1] = sizeof(id);
    g_needle[2] = blind;
    g_needle_len[2] = sizeof(blind);
    memset(&sig, 0, sizeof(sig));
    record_begin();
    rc = voleith_rs_bit_sign(&sig, &cfg, &voleith_params_em_128f_v3, sks, NULL,
                             &paths[0], id, blind, &pub, msg, sizeof(msg) - 1u,
                             NULL, NULL);
    record_end();
    check("commitment: sign", rc == 0);
    report("commitment", what);
    voleith_rs_bit_sig_free(&sig);
}

/* Membership and the designated opener; the third secret is the support as
 * the opener's key derivation packs it (bit j of index k at stream bit
 * k * idx_bits + j, least significant first). */
static void
test_sign_opener(void)
{
    static const char *const what[N_NEEDLE] = {"the key", "the id",
                                               "the packed support"};
    static const uint8_t msg[] = "freed heap";
    const voleith_rs_opener_argus_params_t *op =
        voleith_rs_opener_argus_params(VOLEITH_RS_OPENER_ARGUS_SET_128_5);
    const voleith_node_hash_bit_vt *H = &voleith_node_hash_bit_shake128_256;
    voleith_rs_bit_config_t cfg;
    voleith_rs_bit_path_t paths[2];
    voleith_rs_bit_public_t pub;
    voleith_rs_bit_sig_t sig;
    uint8_t sks[2 * 16], ids[2 * 16], root[32], sib[2 * 32], ks[16], ct[16];
    uint8_t packed[32];
    uint8_t *M = NULL, *s = NULL;
    uint32_t *support = NULL;
    uint32_t idx_bits = 0;
    size_t Mlen;
    int rc;

    if (op == NULL) {
        check("opener: parameter set", 0);
        return;
    }
    while ((1u << idx_bits) < op->n)
        idx_bits++;
    Mlen = (size_t)(op->n0 - 1u) * op->block_bytes;
    M = calloc(Mlen, 1);
    s = calloc(op->block_bytes, 1);
    support = calloc(op->t, sizeof(*support));
    if (M == NULL || s == NULL || support == NULL) {
        check("opener: allocation", 0);
        goto out;
    }
    fill(sks, sizeof(sks));
    fill(ids, sizeof(ids));
    fill(M, Mlen);
    if (op->p % 8u != 0)
        for (uint32_t b = 0; b + 1u < op->n0; b++)
            M[(b + 1u) * op->block_bytes - 1u] &=
                (uint8_t)((1u << (op->p % 8u)) - 1u);
    /* An ascending support, one index in each stretch of n / t. */
    for (uint32_t k = 0; k < op->t; k++)
        support[k] = k * (op->n / op->t) + (uint32_t)(rnd() % 64u);
    memset(packed, 0, sizeof(packed));
    for (size_t bit = 0; bit < 8u * sizeof(packed); bit++) {
        uint32_t k = (uint32_t)(bit / idx_bits), j = (uint32_t)(bit % idx_bits);

        if (k < op->t)
            packed[bit / 8u] |=
                (uint8_t)(((support[k] >> j) & 1u) << (bit % 8u));
    }

    rc = voleith_rs_opener_argus_syndrome(op, s, M, support);
    if (rc == 0)
        rc = voleith_rs_opener_shake_keystream(op, ks, op->key_bytes, support);
    for (size_t i = 0; i < sizeof(ct); i++)
        ct[i] = (uint8_t)(ids[i] ^ ks[i]);
    memset(&cfg, 0, sizeof(cfg));
    cfg.membership.tree_hash = H;
    cfg.membership.sk_bytes = 16;
    cfg.membership.depth_m = 1;
    cfg.enable_opener = 1;
    cfg.opener_set = VOLEITH_RS_OPENER_ARGUS_SET_128_5;
    cfg.opener_pk = M;
    cfg.opener_pk_bytes = Mlen;
    if (rc == 0)
        rc = voleith_rs_bit_config_validate(&cfg);
    if (rc == 0)
        rc = voleith_rs_bit_ring_build_opener(&cfg, sks, NULL, ids, 2, root,
                                              paths, sib);
    check("opener: syndrome, keystream, configuration and ring",
          rc == 0 && op->key_bytes == sizeof(ks));
    if (rc != 0 || op->key_bytes != sizeof(ks))
        goto out;
    paths[0].opener_support = support;
    memset(&pub, 0, sizeof(pub));
    pub.membership_root = root;
    pub.opener_s = s;
    pub.opener_tag_ct = ct;

    g_needle[0] = sks;
    g_needle_len[0] = 16;
    g_needle[1] = ids;
    g_needle_len[1] = 16;
    g_needle[2] = packed;
    g_needle_len[2] = sizeof(packed);
    memset(&sig, 0, sizeof(sig));
    record_begin();
    rc = voleith_rs_bit_sign(&sig, &cfg, &voleith_params_em_128f_v3, sks, NULL,
                             &paths[0], ids, NULL, &pub, msg, sizeof(msg) - 1u,
                             NULL, NULL);
    record_end();
    check("opener: sign", rc == 0);
    report("opener", what);
    voleith_rs_bit_sig_free(&sig);

out:
    free(M);
    free(s);
    free(support);
}

/*
 * Two witness builders outside the ring signature that had the same defect.
 * The opener's Groestl key derivation copies its message, the packed support,
 * into a block buffer.  The RLNC certificate builder inverts the secret
 * coefficient matrix and copies the inverse out of a matrix it then frees.
 */
static void
test_builders(void)
{
    enum { KDF_MSG = 114, RLNC_M = 16 };
    static const uint8_t ds_iv[16] = {0x52, 0x53, 0x4f, 0x50};
    static voleith_gf16_t c_mat[RLNC_M * RLNC_M];
    static voleith_gf16_t w1[2 * RLNC_M * RLNC_M], w2[2 * RLNC_M * RLNC_M];
    uint8_t msg[KDF_MSG];
    uint8_t *invin;
    char name[128];
    int rc;

    fill(msg, sizeof(msg));
    invin = malloc(voleith_rs_opener_kdf_grostl256_d7_invin_bytes(KDF_MSG));
    if (invin == NULL) {
        check("builders: allocation", 0);
        return;
    }
    g_needle[0] = msg;
    g_needle_len[0] = 32;
    g_needle[1] = g_needle[2] = NULL;
    record_begin();
    voleith_rs_opener_kdf_grostl256_d7_build_witness(ds_iv, msg, KDF_MSG,
                                                     invin);
    record_end();
    snprintf(name, sizeof(name),
             "opener Groestl KDF builder: no freed block holds the message "
             "(%ld of %ld do)",
             g_dirty[0], g_freed);
    check(name, !g_overflow && g_freed > 0 && g_dirty[0] == 0);
    free(invin);

    /* The inverse is known after one call; look for it in a second. */
    for (size_t i = 0; i < RLNC_M * RLNC_M; i++)
        c_mat[i] = (voleith_gf16_t)(((unsigned int)rnd() << 8) | rnd());
    rc = voleith_rlnc_gf16_cert_build_witness(c_mat, RLNC_M, w1);
    check("RLNC certificate builder: the matrix has an inverse", rc == 0);
    if (rc != 0)
        return;
    g_needle[0] = (const uint8_t *)(w1 + RLNC_M * RLNC_M);
    g_needle_len[0] = 32; /* the first 16 elements of the inverse */
    record_begin();
    rc = voleith_rlnc_gf16_cert_build_witness(c_mat, RLNC_M, w2);
    record_end();
    snprintf(name, sizeof(name),
             "RLNC certificate builder: no freed block holds the inverse "
             "(%ld of %ld do)",
             g_dirty[0], g_freed);
    check(name, rc == 0 && !g_overflow && g_freed > 0 && g_dirty[0] == 0);
}

int
main(int argc, char **argv)
{
    int opener = argc > 1 && strcmp(argv[1], "opener") == 0;

    printf("rs_bit zeroize tests%s\n", opener ? " (opener)" : "");
    if (opener)
        test_sign_opener();
    else {
        test_sign_commitment();
        test_builders();
    }
    printf("\n%d/%d tests passed\n", pass_count, test_count);
    return (pass_count == test_count) ? 0 : 1;
}
