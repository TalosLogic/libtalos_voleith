/* Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * workloads_bit.c - ct_trace workloads for the GF(2) prover and the proof
 * machinery shared by the three fields.
 *
 * In every workload the two classes differ in a secret (witness, prover
 * randomness rho, VOLE material derived from them) and in nothing public:
 * the circuit, the instance, the Fiat-Shamir seed, chall_1 and the parameter
 * set are the same.
 *
 *  bit_prover_units   direct calls, whole: VOLE hash v2 at 192/256 with a
 *                     data length that is not a byte multiple, VOLE hash CRT,
 *                     the KOS check, compute_d with a prefix, the root-seed
 *                     derivation at 256, bit-ness and polynomial helpers.
 *  bit_commit_v3      voleith_prove_commit, whole call.
 *  bit_respond_v3     voleith_prove_respond up to chall_3, em_128f_v3, with
 *                     less-than, a monomial high-degree entry and syndromes.
 *  bit_v2_mixed       voleith_prove (one-shot) on the mixed circuits, up to
 *  bit_v3_mixed       chall_3; witness and prover seed differ.
 */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include <ichor/util.h>

#include "circuit.h"
#include "circuit_highdeg.h"
#include "circuit_syndrome.h"
#include "ct_trace.h"
#include "fiat_shamir.h"
#include "proof.h"
#include "prover.h"
#include "qs_bitness.h"
#include "qs_highdeg.h"
#include "syndrome_eval.h"
#include "vole_hash.h"

static const uint8_t wl_fs_seed[] = "ct_trace workload bit";
static voleith_threading_opts_t wl_opts;
static voleith_proof_t wl_proof;
static volatile uint8_t wl_sink;

static void
wl_one_thread(void)
{
    /* One thread and no pool: the library starts no thread and the
     * commitment runs on the traced thread (ct_trace.c, "Threads"). */
    wl_opts.nthreads = 1;
    wl_opts.pool = NULL;
}

static void
wl_fill(uint8_t *dst, size_t n, uint64_t x)
{
    for (size_t i = 0; i < n; i++) {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        dst[i] = (uint8_t)(x >> 32);
    }
}

static void
setbit(uint8_t *a, size_t i, unsigned int v)
{
    a[i / 8u] =
        (uint8_t)((a[i / 8u] & ~(1u << (i % 8u))) | ((v & 1u) << (i % 8u)));
}

static unsigned int
getbit(const uint8_t *a, size_t i)
{
    return (a[i / 8u] >> (i % 8u)) & 1u;
}

/* s = M * e^T for a support, by the definition in syndrome_eval.h. */
static void
syn_of(const uint32_t *idx, unsigned int t, unsigned int idx_bits,
       unsigned int p, unsigned int n0, const uint8_t *M, uint8_t *s)
{
    size_t bb = (p + 7u) / 8u;
    uint64_t n = (uint64_t)n0 * p;
    uint64_t lim = (idx_bits < 32u && ((uint64_t)1 << idx_bits) < n)
                       ? (uint64_t)1 << idx_bits
                       : n;

    memset(s, 0, bb);
    for (unsigned int k = 0; k < t; k++) {
        uint64_t g = idx[k];
        unsigned int b, pos;

        if (g >= lim)
            continue;
        b = (unsigned int)(g / p);
        pos = (unsigned int)(g % p);
        if (b == n0 - 1u) {
            s[pos / 8u] ^= (uint8_t)(1u << (pos % 8u));
        } else {
            const uint8_t *mb = M + (size_t)b * bb;

            for (unsigned int a = 0; a < p; a++)
                if ((mb[a / 8u] >> (a % 8u)) & 1u) {
                    unsigned int j = (pos + a) % p;

                    s[j / 8u] ^= (uint8_t)(1u << (j % 8u));
                }
        }
    }
}

/* ----- the mixed circuit ------------------------------------------------ */

#define MX_W 22u   /* free witness bits */
#define MX_LT 6u   /* less-than width */
#define MX_MONO 4u /* monomial wires */
#define MX_T 3u    /* syndrome: indexes per entry */
#define MX_IB 5u   /* syndrome: bits per index */
#define MX_P 11u   /* syndrome: block length */
#define MX_N0 2u
#define MX3_WIT (MX_W + 2u * MX_LT + MX_MONO + 2u * MX_T * MX_IB) /* 68 */
#define MX3_INST (1u + 2u * MX_P)                                 /* 23 */

static const uint8_t mx_M[2] = {0x6b, 0x05}; /* 11 bits, weight 7 */

static voleith_circuit_t *mx2_circuit, *mx3_circuit;
static uint8_t mx_wit[2][16]; /* per class: packed witness (mix3 layout) */
static uint8_t mx_inst[4];    /* packed instance (mix3 layout) */
static uint8_t mx2_inst[1];
static uint8_t cur_wit[16];
static uint32_t mxA[2][MX_T], mxB[2][MX_T];

static voleith_circuit_t *
mx_build(int v3)
{
    voleith_circuit_t *c = voleith_circuit_new();
    voleith_wire_id w[MX_W], t[MX_W], u[MX_W], h[9], c0, c1, inst0, p, x, g;

    if (c == NULL)
        abort();
    for (unsigned int i = 0; i < MX_W; i++)
        w[i] = voleith_circuit_add_witness(c);
    c0 = voleith_circuit_add_const(c, 0);
    c1 = voleith_circuit_add_const(c, 1);
    inst0 = voleith_circuit_add_instance(c);

    /* XOR chain (parity), through constants and double negation. */
    p = w[0];
    for (unsigned int i = 1; i < MX_W; i++)
        p = voleith_circuit_add_xor(c, p, w[i]);
    p = voleith_circuit_add_xor(c, p, c0);
    p = voleith_circuit_add_not(c, voleith_circuit_add_not(c, p));
    p = voleith_circuit_add_xor(c, voleith_circuit_add_xor(c, p, c1), c1);
    voleith_circuit_assert_equal(c, p, inst0);

    /* An XOR layer and its negation. */
    for (unsigned int i = 0; i < MX_W; i++) {
        t[i] = voleith_circuit_add_xor(c, w[i], w[(i + 7u) % MX_W]);
        u[i] = voleith_circuit_add_not(c, t[i]);
    }
    /* AND gates that are zero whatever the witness: t AND NOT t. */
    for (unsigned int i = 0; i < 8u; i++) {
        g = voleith_circuit_add_and(c, t[i], u[i]);
        voleith_circuit_assert_zero(c, g);
    }
    /* Free AND gates on witness bits. */
    for (unsigned int i = 0; i < 9u; i++)
        h[i] = voleith_circuit_add_and(c, w[i], w[i + 1u]);
    /* An AND chain. */
    x = w[0];
    for (unsigned int i = 1; i <= 5u; i++)
        x = voleith_circuit_add_and(c, x, t[i]);
    /* AND with constants and with an instance wire. */
    g = voleith_circuit_add_and(c, w[3], c1);
    voleith_circuit_assert_equal(c, g, w[3]);
    g = voleith_circuit_add_and(c, w[4], c0);
    voleith_circuit_assert_zero(c, g);
    (void)voleith_circuit_add_and(c, inst0, w[5]);
    voleith_circuit_assert_zero(c, voleith_circuit_add_xor(c, h[0], h[0]));

    if (v3) {
        voleith_wire_id a[MX_LT], b[MX_LT], m[MX_MONO];
        voleith_wire_id ia[MX_T * MX_IB], ib[MX_T * MX_IB];
        voleith_wire_id sa[MX_P], sb[MX_P];

        for (unsigned int i = 0; i < MX_LT; i++)
            a[i] = voleith_circuit_add_witness(c);
        for (unsigned int i = 0; i < MX_LT; i++)
            b[i] = voleith_circuit_add_witness(c);
        for (unsigned int i = 0; i < MX_MONO; i++)
            m[i] = voleith_circuit_add_witness(c);
        for (unsigned int i = 0; i < MX_T * MX_IB; i++)
            ia[i] = voleith_circuit_add_witness(c);
        for (unsigned int i = 0; i < MX_T * MX_IB; i++)
            ib[i] = voleith_circuit_add_witness(c);
        for (unsigned int i = 0; i < MX_P; i++)
            sa[i] = voleith_circuit_add_instance(c);
        for (unsigned int i = 0; i < MX_P; i++)
            sb[i] = voleith_circuit_add_instance(c);
        voleith_assert_lt_highdeg_bit(c, a, b, MX_LT);
        voleith_circuit_add_highdeg(c, VOLEITH_HIGHDEG_TEST_MONOMIAL, m,
                                    MX_MONO, MX_MONO, 0);
        voleith_assert_syndrome_bit(c, ia, sa, MX_T, MX_IB, MX_P, MX_N0, mx_M);
        voleith_assert_syndrome_bit(c, ib, sb, MX_T, MX_IB, MX_P, MX_N0, mx_M);
    }
    if (!voleith_circuit_ok(c) || voleith_circuit_validate(c) != 0)
        abort();
    return c;
}

static void
put_index(uint8_t *wit, size_t base, unsigned int k, uint32_t g)
{
    for (unsigned int b = 0; b < MX_IB; b++)
        setbit(wit, base + (size_t)k * MX_IB + b, (g >> (MX_IB - 1u - b)) & 1u);
}

static int mx_ready;

static void
mx_setup(void)
{
    uint8_t sA[2], sB[2], s[2];
    unsigned int par[2] = {0, 0};
    int found = 0;
    const uint32_t n = MX_N0 * MX_P; /* 22 */

    if (mx_ready)
        return;
    mx2_circuit = mx_build(0);
    mx3_circuit = mx_build(1);
    if (voleith_circuit_witness_count(mx3_circuit) != MX3_WIT ||
        voleith_circuit_instance_count(mx3_circuit) != MX3_INST)
        abort();

    /* Free bits: two unrelated patterns of equal parity. */
    memset(mx_wit, 0, sizeof(mx_wit));
    wl_fill(mx_wit[0], 3, 0x9e3779b97f4a7c15ULL);
    wl_fill(mx_wit[1], 3, 0xc2b2ae3d27d4eb4fULL);
    for (int cls = 0; cls < 2; cls++) {
        for (unsigned int i = MX_W; i < 24u; i++)
            setbit(mx_wit[cls], i, 0);
        for (unsigned int i = 0; i < MX_W; i++)
            par[cls] ^= getbit(mx_wit[cls], i);
    }
    if (par[0] != par[1])
        setbit(mx_wit[1], 13, getbit(mx_wit[1], 13) ^ 1u);
    {
        unsigned int diff = 0;

        for (unsigned int i = 0; i < MX_W; i++)
            diff += getbit(mx_wit[0], i) ^ getbit(mx_wit[1], i);
        if (diff < 6u)
            abort();
    }

    /* Less-than: first difference at the top (class 0) or the bottom. */
    {
        size_t a0 = MX_W, b0 = MX_W + MX_LT;

        setbit(mx_wit[0], b0 + 0u, 1); /* a = 000000, b = 100000 */
        for (unsigned int i = 0; i < MX_LT; i++) {
            setbit(mx_wit[1], a0 + i, i + 1u < MX_LT); /* a = 111110 */
            setbit(mx_wit[1], b0 + i, 1);              /* b = 111111 */
        }
    }
    /* Monomial: the zero bit is the first wire (class 0) or the last. */
    {
        size_t m0 = MX_W + 2u * MX_LT;

        for (unsigned int i = 0; i < MX_MONO; i++) {
            setbit(mx_wit[0], m0 + i, i != 0u);
            setbit(mx_wit[1], m0 + i, i + 1u != MX_MONO);
        }
    }
    /* Entry A: two disjoint supports of three distinct in-range indexes with
     * the same non-zero syndrome; class 0 spans both blocks. */
    for (uint32_t i = 0; i < n && !found; i++)
        for (uint32_t j = i + 1u; j < n && !found; j++)
            for (uint32_t k = j + 1u; k < n && !found; k++) {
                uint32_t T0[3] = {i, j, k};

                if (!(i < MX_P && k >= MX_P))
                    continue;
                syn_of(T0, 3, MX_IB, MX_P, MX_N0, mx_M, sA);
                if ((sA[0] | sA[1]) == 0)
                    continue;
                for (uint32_t a = 0; a < n && !found; a++)
                    for (uint32_t b = a + 1u; b < n && !found; b++)
                        for (uint32_t d = b + 1u; d < n && !found; d++) {
                            uint32_t T1[3] = {d, a, b}; /* unsorted */

                            if (a == i || a == j || a == k || b == i ||
                                b == j || b == k || d == i || d == j || d == k)
                                continue;
                            syn_of(T1, 3, MX_IB, MX_P, MX_N0, mx_M, s);
                            if (s[0] == sA[0] && s[1] == sA[1]) {
                                memcpy(mxA[0], T0, sizeof(T0));
                                memcpy(mxA[1], T1, sizeof(T1));
                                found = 1;
                            }
                        }
            }
    if (!found)
        abort();
    syn_of(mxA[0], 3, MX_IB, MX_P, MX_N0, mx_M, sA);
    /* Entry B: class 0 two equal indexes in the circulant block and one in
     * the identity block; class 1 the same single column in another slot,
     * with an index equal to n and the largest 5-bit index (no column). */
    mxB[0][0] = 3;
    mxB[0][1] = 3;
    mxB[0][2] = 15;
    mxB[1][0] = 31;
    mxB[1][1] = 15;
    mxB[1][2] = n;
    syn_of(mxB[0], 3, MX_IB, MX_P, MX_N0, mx_M, sB);
    syn_of(mxB[1], 3, MX_IB, MX_P, MX_N0, mx_M, s);
    if (s[0] != sB[0] || s[1] != sB[1] || (sB[0] | sB[1]) == 0)
        abort();
    for (int cls = 0; cls < 2; cls++) {
        size_t ia = MX_W + 2u * MX_LT + MX_MONO, ib = ia + MX_T * MX_IB;

        for (unsigned int k = 0; k < MX_T; k++) {
            put_index(mx_wit[cls], ia, k, mxA[cls][k]);
            put_index(mx_wit[cls], ib, k, mxB[cls][k]);
        }
    }
    /* Instance: parity, s_A, s_B. */
    memset(mx_inst, 0, sizeof(mx_inst));
    setbit(mx_inst, 0, par[0]);
    for (unsigned int j = 0; j < MX_P; j++) {
        setbit(mx_inst, 1u + j, getbit(sA, j));
        setbit(mx_inst, 1u + MX_P + j, getbit(sB, j));
    }
    mx2_inst[0] = (uint8_t)par[0];

    /* Both classes must give proofs that verify, on v2 (mix2) and v3. */
    for (int cls = 0; cls < 2; cls++) {
        static const uint8_t seed[32] = "ct_trace setup seed, public....";
        voleith_proof_t pr = {NULL, 0};

        if (voleith_prove(&pr, &voleith_params_em_128f, mx2_circuit,
                          mx_wit[cls], 3, mx2_inst, 1, wl_fs_seed,
                          sizeof(wl_fs_seed), NULL, seed) != 0 ||
            voleith_verify(&pr, &voleith_params_em_128f, mx2_circuit, mx2_inst,
                           1, wl_fs_seed, sizeof(wl_fs_seed), NULL) != 0)
            abort();
        voleith_proof_free(&pr);
        if (voleith_prove(&pr, &voleith_params_em_128f_v3, mx3_circuit,
                          mx_wit[cls], (MX3_WIT + 7u) / 8u, mx_inst,
                          (MX3_INST + 7u) / 8u, wl_fs_seed, sizeof(wl_fs_seed),
                          NULL, seed) != 0 ||
            voleith_verify(&pr, &voleith_params_em_128f_v3, mx3_circuit,
                           mx_inst, (MX3_INST + 7u) / 8u, wl_fs_seed,
                           sizeof(wl_fs_seed), NULL) != 0)
            abort();
        voleith_proof_free(&pr);
    }
    mx_ready = 1;
}

/* ----- bit_prover_units ------------------------------------------------- */

#define UN_ELL 203u /* not a byte multiple */
static uint8_t un_x[2][128], un_cur[128], un_sd[8 * 32 + 8],
    un_out[4 * 32 + 16];
static uint8_t un_rows[2][UN_ELL * 32u], un_rows_cur[UN_ELL * 32u];
static const uint8_t *un_rowp[UN_ELL];
static uint8_t un_bar[2][2][6 * 32], un_bar_cur[2][6 * 32];
static uint8_t un_hdr[48], un_rho[2][32], un_rho_cur[32];
static uint8_t un_seed_out[32], un_iv_out[16], un_pfx_out[32];
static uint8_t un_d[16], un_eu[4 * 32], un_eV[4 * 32], un_zc[33 * 32];
static uint8_t un_pa[33][32], un_pb[33][32], un_po[33][32];

static void
un_setup(void)
{
    mx_setup();
    wl_fill(un_sd, sizeof(un_sd), 0x452821e638d01377ULL);
    wl_fill(un_hdr, sizeof(un_hdr), 0xbe5466cf34e90c6cULL);
    for (int cls = 0; cls < 2; cls++) {
        wl_fill(un_x[cls], sizeof(un_x[cls]),
                0xc0ac29b7c97c50ddULL + (uint64_t)cls);
        wl_fill(un_rows[cls], sizeof(un_rows[cls]),
                0x3f84d5b5b5470917ULL + (uint64_t)cls);
        wl_fill(un_bar[cls][0], sizeof(un_bar[cls][0]),
                0x9216d5d98979fb1bULL + (uint64_t)cls);
        wl_fill(un_bar[cls][1], sizeof(un_bar[cls][1]),
                0xd1310ba698dfb5acULL + (uint64_t)cls);
        wl_fill(un_rho[cls], 32, 0x2ffd72dbd01adfb7ULL + (uint64_t)cls);
    }
    memset(un_x[0], 0, 40); /* class 0 starts with zero bytes */
    memset(un_x[1], 0xff, 40);
}

static void
un_prep(int cls)
{
    memcpy(un_cur, un_x[cls], sizeof(un_cur));
    memcpy(un_rows_cur, un_rows[cls], sizeof(un_rows_cur));
    memcpy(un_bar_cur, un_bar[cls], sizeof(un_bar_cur));
    memcpy(un_rho_cur, un_rho[cls], 32);
    memcpy(cur_wit, mx_wit[cls], sizeof(cur_wit));
    for (unsigned int j = 0; j < UN_ELL; j++)
        un_rowp[j] = un_rows_cur + (size_t)j * 32u;
}

static int
un_run(void)
{
    static const unsigned int lam[3] = {128, 192, 256};
    int rc = 0;

    for (unsigned int li = 0; li < 3; li++) {
        unsigned int lambda = lam[li], nb = lambda / 8u;
        voleith_transcript_t t;

        /* v2 VOLE hash on a secret vector, data length 203 and 256 bits. */
        voleith_vole_hash(un_out, un_sd, un_cur, UN_ELL, lambda);
        wl_sink ^= un_out[0];
        voleith_vole_hash(un_out, un_sd, un_cur, 256, lambda);
        wl_sink ^= un_out[1];
        /* v3 four-output hash and the KOS check (u bits, V rows, masks). */
        voleith_vole_hash_crt(un_out, un_sd, un_rows_cur, 7, un_cur, lambda);
        wl_sink ^= un_out[2];
        for (unsigned int j = 0; j < UN_ELL; j++)
            un_rowp[j] = un_rows_cur + (size_t)j * nb;
        rc |= voleith_vole_check_prove_crt(un_eu, un_eV, un_sd, un_cur, un_rowp,
                                           UN_ELL, un_bar_cur[0], un_bar_cur[1],
                                           6, lambda);
        wl_sink ^= un_eu[0] ^ un_eV[0];
        /* Root seed: witness of 68 bits (partial last byte), rho. */
        voleith_fs_root_seed_begin(&t, lambda, un_hdr, sizeof(un_hdr), MX3_WIT);
        voleith_fs_root_seed_absorb_bits(&t, cur_wit, MX3_WIT);
        voleith_fs_root_seed_instance(&t, sizeof(mx_inst));
        voleith_transcript_absorb(&t, mx_inst, sizeof(mx_inst));
        voleith_fs_root_seed_finish(&t, wl_fs_seed, sizeof(wl_fs_seed),
                                    un_rho_cur, un_seed_out, nb, un_iv_out, 16,
                                    un_pfx_out, nb);
        wl_sink ^= un_seed_out[0] ^ un_iv_out[0] ^ un_pfx_out[0];
        /* Bit-ness coefficients of a secret tag, degree 7. */
        voleith_qs_bitness_prove(un_zc, un_rows_cur, 7, lambda);
        wl_sink ^= un_zc[5u * nb];
        /* Lines and a product of secret polynomials. */
        voleith_qs_poly_line(un_pa, un_rows_cur, un_cur[41] & 1u, lambda);
        voleith_qs_poly_line(un_pb, un_rows_cur + 32, (un_cur[41] >> 1) & 1u,
                             lambda);
        voleith_qs_poly_mul(un_po, (const uint8_t(*)[32])un_pa, 1,
                            (const uint8_t(*)[32])un_pb, 1, lambda);
        wl_sink ^= un_po[2][0];
    }
    /* d of the mixed circuit with a lambda-bit secret prefix. */
    rc |= voleith_qs_compute_d(mx3_circuit, cur_wit, mx_inst, un_cur + 48, un_d,
                               0, NULL);
    rc |= voleith_qs_compute_d(mx3_circuit, cur_wit, mx_inst, un_cur + 48,
                               un_out, 128, un_rho_cur);
    wl_sink ^= un_d[0] ^ un_out[0];
    return rc;
}

/* ----- two-phase prove --------------------------------------------------- */

static uint8_t tp_rho[2][32], tp_rho_cur[32];
static uint8_t tp_chall1[VOLEITH_CHALL1_BYTES_MAX];
static uint8_t *tp_blob;
static voleith_prover_commit_t *tp_ctx;
static const voleith_params_t *tp_params;
static const voleith_circuit_t *tp_circuit;
static const uint8_t *tp_inst;

static void
tp_setup_common(void)
{
    mx_setup();
    wl_fill(tp_rho[0], 32, 0x636920d871574e69ULL);
    wl_fill(tp_rho[1], 32, 0xa458fea3f4933d7eULL);
    wl_fill(tp_chall1, sizeof(tp_chall1), 0x0d95748f728eb658ULL);
}

static void
tp_select(const voleith_params_t *params, int v3)
{
    tp_params = params;
    tp_circuit = v3 ? mx3_circuit : mx2_circuit;
    tp_inst = v3 ? mx_inst : mx2_inst;
    tp_blob = malloc(voleith_commit_blob_size(tp_params, tp_circuit));
    if (tp_blob == NULL)
        abort();
}

static void
tp_commit_prep(int cls)
{
    wl_one_thread();
    memcpy(cur_wit, mx_wit[cls], sizeof(cur_wit));
    memcpy(tp_rho_cur, tp_rho[cls], 32);
}

static int
tp_commit_run(void)
{
    return voleith_prove_commit(&tp_ctx, tp_params, tp_circuit, cur_wit,
                                tp_inst, wl_fs_seed, sizeof(wl_fs_seed),
                                tp_blob, &wl_opts, tp_rho_cur);
}

/* The commit runs untraced, on the class's witness and rho; chall_1 is the
 * same fixed public string in both classes. */
static void
tp_respond_prep(int cls)
{
    tp_commit_prep(cls);
    if (tp_commit_run() != 0)
        abort();
}

static int
tp_respond_run(void)
{
    return voleith_prove_respond(&wl_proof, tp_ctx, tp_circuit, cur_wit,
                                 tp_inst, tp_chall1,
                                 voleith_chall1_bytes(tp_params));
}

static void
tp_setup_v2(void)
{
    tp_setup_common();
    tp_select(&voleith_params_em_128f, 0);
}

static void
tp_setup_v3(void)
{
    tp_setup_common();
    tp_select(&voleith_params_em_128f_v3, 1);
}

/* One-shot prove on the mixed circuits (witness and prover seed differ). */
static int
tp_oneshot_run(void)
{
    int v3 = (tp_circuit == mx3_circuit);

    return voleith_prove(&wl_proof, tp_params, tp_circuit, cur_wit,
                         v3 ? (MX3_WIT + 7u) / 8u : 3u, tp_inst,
                         v3 ? (MX3_INST + 7u) / 8u : 1u, wl_fs_seed,
                         sizeof(wl_fs_seed), &wl_opts, tp_rho_cur);
}

/* ----- table ------------------------------------------------------------ */

#define WL(sym, name, what, setup, prep, run, whole)                           \
    static const ct_workload_t sym = {name, what, setup, prep, run, whole}

WL(wl_units, "bit_prover_units",
   "VOLE hash v2 and CRT, KOS check, root seed, bit-ness, polynomial helpers, "
   "compute_d, on secret inputs, at 128 / 192 / 256",
   un_setup, un_prep, un_run, 1);
WL(wl_commit_v3, "bit_commit_v3",
   "voleith_prove_commit, em_128f_v3, mixed circuit, whole call", tp_setup_v3,
   tp_commit_prep, tp_commit_run, 1);
WL(wl_respond_v3, "bit_respond_v3",
   "voleith_prove_respond, em_128f_v3, less-than, monomial, 2 syndromes",
   tp_setup_v3, tp_respond_prep, tp_respond_run, 0);
WL(wl_prove_v2_mix, "bit_v2_mixed",
   "voleith_prove, em_128f, mixed circuit (XOR, NOT, constants, AND)",
   tp_setup_v2, tp_commit_prep, tp_oneshot_run, 0);
WL(wl_prove_v3_mix, "bit_v3_mixed",
   "voleith_prove, em_128f_v3, mixed circuit with less-than, a monomial and "
   "2 syndromes",
   tp_setup_v3, tp_commit_prep, tp_oneshot_run, 0);

const ct_workload_t *const ct_workloads_bit[] = {
    &wl_units,        &wl_commit_v3,    &wl_respond_v3,
    &wl_prove_v2_mix, &wl_prove_v3_mix, NULL,
};
