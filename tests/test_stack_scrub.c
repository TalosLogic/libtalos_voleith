/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * test_stack_scrub.c - the public prover functions leave no stack behind.
 *
 * The provers wipe their named arrays, but the helpers that do one field
 * multiplication per call and the copies the compiler spills on its own stay
 * on the stack in frames that are dead when the prover returns.
 * Every public prove, prove_commit and prove_respond wipes
 * VOLEITH_STACK_SCRUB_BYTES below itself before it returns
 * (core/stack_scrub.h).
 *
 * Method.  The stack below this file's functions is filled with a pattern,
 * the call under test runs, and the same region is read back.  In the window
 * [WINDOW_SKIP, VOLEITH_STACK_SCRUB_BYTES - WINDOW_SKIP) below the caller
 * every byte must then be zero: not the pattern (the scrub reached it) and
 * not anything else (nothing was left).  The first WINDOW_SKIP bytes are left
 * out: they hold the frames of the wrapper in this file and of the public
 * entry function, which are above the scrub, and how large those are depends
 * on the compiler.
 *
 *   1. Control: a function that leaves 20 frames of data, with no scrub.
 *      At least half of the part of the window the frames reach holds bytes
 *      that are neither zero nor the prefill pattern.  This shows the
 *      read-back sees what dead frames wrote.
 *   2. The same function followed by voleith_stack_scrub: the window is zero.
 *   3. The nine public prover functions (one-shot, commit and respond, in
 *      the three fields), on one thread: the window is zero after each; each
 *      call does one wipe, counted over all threads of the process (at one
 *      thread a prove has no pool, so its jobs run on the calling thread
 *      and the public function's wipe covers them); and nothing below
 *      VOLEITH_SCRUB_STACK_NEED(VOLEITH_STACK_SCRUB_BYTES) (+ WINDOW_SKIP for
 *      the frames above the wipe) is touched, which is the stack the header
 *      says a prove needs.
 *   4. Seven public witness builders called on their own, with a secret key,
 *      round keys or message (AES-128 norm and d7 from the key and from the
 *      round keys, AES-CMAC, KDF-CTR-CMAC, the Keccak sponge).  They wipe
 *      VOLEITH_BUILDER_SCRUB_BYTES on the way out.  After each, the window
 *      [BUILDER_SKIP, VOLEITH_BUILDER_SCRUB_BYTES - WINDOW_SKIP) is zero,
 *      and no 8 consecutive bytes of the secret, or of the AES round keys
 *      made from it, are anywhere in the 64 KiB below the caller.  Before
 *      the builders had the wipe, part of a round key stayed in a slot the
 *      compiler had spilled a register to.
 *   5. A secret passed by value: voleith_rs_leaf_hash with a chunk index.
 *      The index is searched for as an 8-byte value in the whole 64 KiB
 *      below the caller, the first bytes included.  The public entry used
 *      to keep its arguments in registers that the wipe's own functions
 *      then saved to the stack, just above the wiped range.  Optimized
 *      builds only: without optimization the public entry stores its
 *      arguments in its own frame, which no wipe covers.
 *   6. Registers (x86-64, where the compiler has zero_call_used_regs):
 *      after the AES-128 norm builders no vector register holds 8
 *      consecutive bytes of the key or of a round key.
 *
 * Limits.  Only the calling thread's stack is read; pool workers are not
 * checked here.  The read-back looks at memory below the stack pointer, which
 * C does not define, so the test is built only on Linux and not under the
 * sanitizers (tests/CMakeLists.txt).  A build with VOLEITH_STACK_SCRUB_BYTES
 * below 8192 skips it, the builder cases included: the window would be
 * shorter than WINDOW_SKIP.  The zero window starts WINDOW_SKIP (2 KiB)
 * below the caller, so the frames nearest to it are searched for the secret
 * (cases 4 and 5) and not tested for zero.  The stack bound of case 3 has
 * that same 2 KiB of slack: a prove that used up to 2 KiB more than the
 * header's figure would pass it.  A prove with two or more threads is not
 * run here, so what its workers leave and whether they wipe is not seen.
 */

#include "aes_cmac_norm_gf8_circuit.h"
#include "aes_d7_gf8_circuit.h"
#include "aes_key_schedule_gf8_circuit.h"
#include "aes_norm_gf8_circuit.h"
#include "circuit.h"
#include "field.h"
#include "field16.h"
#include "gf16_circuit.h"
#include "gf16_proof.h"
#include "gf8_circuit.h"
#include "gf8_proof.h"
#include "kdf_ctr_cmac_norm_gf8_circuit.h"
#include "keccak_sponge_circuit.h"
#include "proof.h"
#include "rs_dataset.h"
#include "rs_membership.h"
#include "stack_scrub.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define PATTERN 0xA5u
#define REGION (4u * (size_t)VOLEITH_STACK_SCRUB_BYTES + 65536u)
#define SNAP_BYTES (REGION - 8192u)
#define WINDOW_SKIP 2048u
/* Below a builder: the frames of this file's caller, of the public entry and
 * of the top of the scrub.  Smaller than WINDOW_SKIP, because a builder's
 * whole stack is a few kilobytes and the residue was found 500 bytes down. */
#define BUILDER_SKIP 512u
/* How far below the caller the secret is searched for. */
#define SCAN_BYTES 65536u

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

static uint8_t *g_snap;

/* Fill REGION bytes of stack below the caller with the pattern. */
VOLEITH_NOINLINE static unsigned int
prefill(void)
{
    volatile uint8_t big[REGION];
    unsigned int s = 0;

    for (size_t i = 0; i < REGION; i++)
        big[i] = PATTERN;
    for (size_t i = 0; i < REGION; i += 4096u)
        s += big[i];
    return s;
}

/* Copy the stack below this function's frame: g_snap[i] is the byte i + 1
 * below the marker. */
VOLEITH_NOINLINE static void
snap(void)
{
    volatile uint8_t mark = 0;
    const volatile uint8_t *top = &mark;

    for (size_t i = 0; i < SNAP_BYTES; i++)
        g_snap[i] = *(top - 1 - i);
}

/* Bytes of the window that are not zero. */
static size_t
window_nonzero(void)
{
    size_t n = 0;

    for (size_t i = WINDOW_SKIP;
         i < (size_t)VOLEITH_STACK_SCRUB_BYTES - WINDOW_SKIP; i++)
        n += g_snap[i] != 0;
    return n;
}

/* Bytes of the window that are neither zero nor the pattern: data that a
 * dead frame wrote. */
static size_t
window_data(void)
{
    size_t n = 0;

    for (size_t i = WINDOW_SKIP;
         i < (size_t)VOLEITH_STACK_SCRUB_BYTES - WINDOW_SKIP; i++)
        n += g_snap[i] != 0 && g_snap[i] != PATTERN;
    return n;
}

/* The deepest byte of the snapshot that is not the pattern, plus one: how
 * far below the caller the call wrote. */
static size_t
deepest_written(void)
{
    size_t d = 0;

    for (size_t i = 0; i < SNAP_BYTES; i++)
        if (g_snap[i] != PATTERN)
            d = i + 1u;
    return d;
}

/* Bytes of the window that still hold the pattern. */
static size_t
window_pattern(void)
{
    size_t n = 0;

    for (size_t i = WINDOW_SKIP;
         i < (size_t)VOLEITH_STACK_SCRUB_BYTES - WINDOW_SKIP; i++)
        n += g_snap[i] == PATTERN;
    return n;
}

/* A callee that leaves 2000 bytes of data in each of `levels` frames. */
VOLEITH_NOINLINE static unsigned int
leave(unsigned int depth, unsigned int levels)
{
    volatile uint8_t buf[2000];
    unsigned int s = 0;

    for (unsigned int i = 0; i < sizeof(buf); i++)
        buf[i] = (uint8_t)(0x5au ^ i ^ depth);
    for (unsigned int i = 0; i < sizeof(buf); i += 97u)
        s += buf[i];
    if (levels > 1u)
        s += leave(depth + 1u, levels - 1u);
    return s + buf[7];
}

VOLEITH_NOINLINE static unsigned int
work(int scrub)
{
    unsigned int s = leave(0, 20);

    if (scrub)
        voleith_stack_scrub();
    return s;
}

/* ---- the calls under test, one frame each ---- */

static const uint8_t FS[] = "test_stack_scrub";
static const uint8_t SEED[32] = "test_stack_scrub seed seed seed";
static voleith_proof_t g_proof;
static int g_rc;

static voleith_circuit_t *g_bit;
static const uint8_t BIT_WIT[2] = {0xff, 0xff};
static const uint8_t BIT_INST[1] = {0x01};

static voleith_gf8_circuit_t *g_gf8;
static const uint8_t GF8_WIT[4] = {0x53, 0xca, 0x07, 0x1b};
static uint8_t g_gf8_inst[1];

static voleith_gf16_circuit_t *g_gf16;
static const voleith_gf16_t GF16_WIT[2] = {0x5a53, 0xc3ca};
static voleith_gf16_t g_gf16_inst[1];

static const voleith_params_t *g_params;
static voleith_gf8_prover_commit_t *g_ctx;
static voleith_prover_commit_t *g_bit_ctx;
static voleith_gf16_prover_commit_t *g_gf16_ctx;
static uint8_t *g_blob;
static uint8_t g_chall[VOLEITH_CHALL1_BYTES_MAX];

VOLEITH_NOINLINE static void
call_bit_prove(void)
{
    g_rc =
        voleith_prove(&g_proof, g_params, g_bit, BIT_WIT, sizeof(BIT_WIT),
                      BIT_INST, sizeof(BIT_INST), FS, sizeof(FS), NULL, SEED);
}

VOLEITH_NOINLINE static void
call_gf8_prove(void)
{
    g_rc = voleith_gf8_prove(&g_proof, g_params, g_gf8, GF8_WIT,
                             sizeof(GF8_WIT), g_gf8_inst, sizeof(g_gf8_inst),
                             FS, sizeof(FS), NULL, SEED);
}

VOLEITH_NOINLINE static void
call_gf16_prove(void)
{
    g_rc = voleith_gf16_prove(&g_proof, g_params, g_gf16, GF16_WIT, 2,
                              g_gf16_inst, 1, FS, sizeof(FS), NULL, SEED);
}

VOLEITH_NOINLINE static void
call_gf8_commit(void)
{
    g_rc =
        voleith_gf8_prove_commit(&g_ctx, g_params, g_gf8, GF8_WIT, g_gf8_inst,
                                 FS, sizeof(FS), g_blob, NULL, SEED);
}

VOLEITH_NOINLINE static void
call_gf8_respond(void)
{
    g_rc =
        voleith_gf8_prove_respond(&g_proof, g_ctx, g_gf8, GF8_WIT, g_gf8_inst,
                                  g_chall, voleith_chall1_bytes(g_params));
}

VOLEITH_NOINLINE static void
call_bit_commit(void)
{
    g_rc = voleith_prove_commit(&g_bit_ctx, g_params, g_bit, BIT_WIT, BIT_INST,
                                FS, sizeof(FS), g_blob, NULL, SEED);
}

VOLEITH_NOINLINE static void
call_bit_respond(void)
{
    g_rc = voleith_prove_respond(&g_proof, g_bit_ctx, g_bit, BIT_WIT, BIT_INST,
                                 g_chall, voleith_chall1_bytes(g_params));
}

VOLEITH_NOINLINE static void
call_gf16_commit(void)
{
    g_rc = voleith_gf16_prove_commit(&g_gf16_ctx, g_params, g_gf16, GF16_WIT,
                                     g_gf16_inst, FS, sizeof(FS), g_blob, NULL,
                                     SEED);
}

VOLEITH_NOINLINE static void
call_gf16_respond(void)
{
    g_rc = voleith_gf16_prove_respond(&g_proof, g_gf16_ctx, g_gf16, GF16_WIT,
                                      g_gf16_inst, g_chall,
                                      voleith_chall1_bytes(g_params));
}

/* ---- public witness builders called on their own ---- */

static const uint8_t B_KEY[16] = {0x91, 0xce, 0x0b, 0x48, 0x85, 0xc2,
                                  0xff, 0x3c, 0x79, 0xb6, 0xf3, 0x30,
                                  0x6d, 0xaa, 0xe7, 0x24};
static const uint8_t B_PT[16] = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
                                 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
                                 0xcc, 0xdd, 0xee, 0xff};
static uint8_t b_msg[32], b_rk[11][16], b_ks_invin[40];
static uint8_t b_witness[4096], b_out[64];
static uint8_t b_fwd[SCAN_BYTES];

VOLEITH_NOINLINE static void
call_aes_norm_witness(void)
{
    voleith_aes128_norm_gf8_build_witness(B_KEY, B_PT, b_witness, b_out);
    g_rc = 0;
}

VOLEITH_NOINLINE static void
call_aes_d7_witness(void)
{
    voleith_aes128_d7_gf8_build_witness(B_KEY, B_PT, b_witness, b_out);
    g_rc = 0;
}

VOLEITH_NOINLINE static void
call_aes_norm_rk_witness(void)
{
    voleith_aes128_norm_gf8_encrypt_rk_witness((const uint8_t(*)[16])b_rk, B_PT,
                                               b_witness, b_out);
    g_rc = 0;
}

VOLEITH_NOINLINE static void
call_aes_d7_rk_witness(void)
{
    voleith_aes128_d7_gf8_encrypt_rk_witness((const uint8_t(*)[16])b_rk, B_PT,
                                             b_witness, b_out);
    g_rc = 0;
}

/* A chunk index passed by value: 16 bits, the widest the leaf hash takes. */
#define LEAF_INDEX ((size_t)0xb7e3u)

VOLEITH_NOINLINE static void
call_leaf_hash(void)
{
    g_rc = voleith_rs_leaf_hash(VOLEITH_RS_CR_128, NULL, b_msg, b_msg,
                                LEAF_INDEX, 2, b_out, sizeof(b_out));
}

#if defined(__x86_64__) && VOLEITH_HAVE_ZERO_REGS
static uint8_t b_xmm[16][16];

/* The sixteen vector registers as the call before it left them. */
#define CAPTURE_XMM()                                                          \
    __asm__ volatile("movdqu %%xmm0, 0(%0)\n\t"                                \
                     "movdqu %%xmm1, 16(%0)\n\t"                               \
                     "movdqu %%xmm2, 32(%0)\n\t"                               \
                     "movdqu %%xmm3, 48(%0)\n\t"                               \
                     "movdqu %%xmm4, 64(%0)\n\t"                               \
                     "movdqu %%xmm5, 80(%0)\n\t"                               \
                     "movdqu %%xmm6, 96(%0)\n\t"                               \
                     "movdqu %%xmm7, 112(%0)\n\t"                              \
                     "movdqu %%xmm8, 128(%0)\n\t"                              \
                     "movdqu %%xmm9, 144(%0)\n\t"                              \
                     "movdqu %%xmm10, 160(%0)\n\t"                             \
                     "movdqu %%xmm11, 176(%0)\n\t"                             \
                     "movdqu %%xmm12, 192(%0)\n\t"                             \
                     "movdqu %%xmm13, 208(%0)\n\t"                             \
                     "movdqu %%xmm14, 224(%0)\n\t"                             \
                     "movdqu %%xmm15, 240(%0)"                                 \
                     :                                                         \
                     : "r"(&b_xmm[0][0])                                       \
                     : "memory")

VOLEITH_NOINLINE static void
regs_after_aes_norm(void)
{
    voleith_aes128_norm_gf8_build_witness(B_KEY, B_PT, b_witness, b_out);
    CAPTURE_XMM();
}

VOLEITH_NOINLINE static void
regs_after_aes_norm_rk(void)
{
    voleith_aes128_norm_gf8_encrypt_rk_witness((const uint8_t(*)[16])b_rk, B_PT,
                                               b_witness, b_out);
    CAPTURE_XMM();
}

/* Places in the captured registers where 8 consecutive bytes of `needle`
 * stand. */
static size_t
xmm_hits(const uint8_t *needle, size_t len)
{
    size_t n = 0;

    for (size_t o = 0; o + 8u <= len; o++)
        for (size_t r = 0; r < 16; r++)
            for (size_t k = 0; k + 8u <= 16u; k++)
                n += memcmp(&b_xmm[r][k], needle + o, 8) == 0;
    return n;
}
#endif

VOLEITH_NOINLINE static void
call_cmac_witness(void)
{
    voleith_aes_cmac_norm_gf8_build_witness(B_KEY, sizeof(B_KEY), b_msg,
                                            sizeof(b_msg), b_witness, b_out);
    g_rc = 0;
}

VOLEITH_NOINLINE static void
call_kdf_witness(void)
{
    g_rc = voleith_kdf_ctr_cmac_norm_gf8_build_witness(
        B_KEY, sizeof(B_KEY), b_msg, 8, 16, b_witness, b_out);
}

VOLEITH_NOINLINE static void
call_sponge_witness(void)
{
    g_rc = voleith_keccak_sponge_build_witness(VOLEITH_KECCAK_SHAKE128, b_msg,
                                               256, 256, b_witness);
}

/* Bytes of the builder window that are not zero. */
static size_t
builder_window_nonzero(void)
{
    size_t n = 0;

    for (size_t i = BUILDER_SKIP;
         i < (size_t)VOLEITH_BUILDER_SCRUB_BYTES - WINDOW_SKIP; i++)
        n += g_snap[i] != 0;
    return n;
}

/*
 * Places in the SCAN_BYTES below the caller where 8 consecutive bytes of
 * `needle` stand, in memory order.  The snapshot runs downward, so it is
 * turned round first.
 */
static size_t
needle_hits(const uint8_t *needle, size_t len)
{
    size_t n = 0;

    for (size_t k = 0; k < SCAN_BYTES; k++)
        b_fwd[k] = g_snap[SCAN_BYTES - 1u - k];
    for (size_t o = 0; o + 8u <= len; o++)
        for (size_t k = 0; k + 8u <= SCAN_BYTES; k++)
            n += memcmp(b_fwd + k, needle + o, 8) == 0;
    return n;
}

/* Run one builder over a prefilled stack: a zero window, and neither the
 * secret nor (when given) the round keys made from it left anywhere. */
static void
expect_builder_clean(const char *name, void (*fn)(void), const uint8_t *secret,
                     size_t secret_len, const uint8_t *derived,
                     size_t derived_len)
{
    char label[128];
    size_t nz, hs, hd;

    (void)prefill();
    fn();
    snap();
    nz = builder_window_nonzero();
    hs = needle_hits(secret, secret_len);
    hd = derived != NULL ? needle_hits(derived, derived_len) : 0;
    snprintf(label, sizeof(label), "%s: the call succeeds", name);
    check(label, g_rc == 0);
    snprintf(label, sizeof(label), "%s: the window below it is zero", name);
    check(label, nz == 0);
    snprintf(label, sizeof(label), "%s: no 8 bytes of the secret on the stack",
             name);
    check(label, hs == 0);
    snprintf(label, sizeof(label), "%s: no 8 bytes of a round key on the stack",
             name);
    check(label, hd == 0);
    if (nz != 0 || hs != 0 || hd != 0)
        printf("    %zu bytes not zero; found: secret %zu, round keys %zu\n",
               nz, hs, hd);
}

/* Run one call over a prefilled stack and require a zero window. */
static void
expect_clean(const char *name, void (*fn)(void))
{
    char label[128];
    size_t nz, pat, deep;
    size_t need =
        VOLEITH_SCRUB_STACK_NEED(VOLEITH_STACK_SCRUB_BYTES) + WINDOW_SKIP;
    unsigned long wipes, wipes_all;

    (void)prefill();
    wipes = voleith_stack_scrub_wipes();
    wipes_all = voleith_stack_scrub_wipes_all();
    fn();
    wipes = voleith_stack_scrub_wipes() - wipes;
    wipes_all = voleith_stack_scrub_wipes_all() - wipes_all;
    snap();
    nz = window_nonzero();
    pat = window_pattern();
    deep = deepest_written();
    snprintf(label, sizeof(label), "%s: the call succeeds", name);
    check(label, g_rc == 0);
    snprintf(label, sizeof(label), "%s: one wipe on the calling thread", name);
    check(label, wipes == 1u);
    if (wipes != 1u)
        printf("    %lu wipes\n", wipes);
    snprintf(label, sizeof(label), "%s: one wipe over all threads", name);
    check(label, wipes_all == 1u);
    if (wipes_all != 1u)
        printf("    %lu wipes over all threads\n", wipes_all);
    snprintf(label, sizeof(label),
             "%s: no more stack than the header says a prove needs", name);
    check(label, deep <= need);
    if (deep > need)
        printf("    wrote %zu bytes below the caller, %zu allowed\n", deep,
               need);
    snprintf(label, sizeof(label), "%s: the scrub reached the whole window",
             name);
    check(label, pat == 0);
    snprintf(label, sizeof(label), "%s: nothing is left in the window", name);
    check(label, nz == 0);
    if (nz != 0)
        printf("    %zu bytes not zero, %zu of them the pattern\n", nz, pat);
}

int
main(void)
{
    static const struct {
        const char *name;
        const voleith_params_t *p;
    } sets[2] = {
        {"em_128f", &voleith_params_em_128f},
        {"em_128f_v3", &voleith_params_em_128f_v3},
    };
    voleith_wire_id bx[16], ba;
    voleith_gf8_wire_id gx[4], ga;
    voleith_gf16_wire_id hx[2];
    size_t nz, reach, window;
    char name[96];

    printf("=== stack scrub after the public prover functions ===\n");
    if ((size_t)VOLEITH_STACK_SCRUB_BYTES < 8192u) {
        printf("VOLEITH_STACK_SCRUB_BYTES is %zu: skipped\n",
               (size_t)VOLEITH_STACK_SCRUB_BYTES);
        return 0;
    }
    g_snap = malloc(SNAP_BYTES);
    if (g_snap == NULL) {
        check("snapshot buffer", 0);
        return 1;
    }

    /* 1 and 2: the control and the scrub itself. */
    /* The 20 frames hold 2000 bytes of data each and reach at least 40,000
     * bytes below work(); a data byte is zero or the pattern by chance in 2
     * of 256 cases. */
    (void)prefill();
    (void)work(0);
    snap();
    window = (size_t)VOLEITH_STACK_SCRUB_BYTES - 2u * WINDOW_SKIP;
    reach = 40000u - WINDOW_SKIP;
    if (reach > window)
        reach = window;
    nz = window_data();
    check("control: dead frames leave their data in the window",
          nz >= reach / 2u);
    if (nz < reach / 2u)
        printf("    %zu data bytes, %zu expected at least\n", nz, reach / 2u);
    (void)prefill();
    (void)work(1);
    snap();
    check("scrub: the window is zero after 20 dead frames",
          window_nonzero() == 0);

    /* 3: circuits.  GF(2): a chain of 15 AND gates over 16 one bits, equal
     * to the instance bit.  GF(2^8) and GF(2^16): a chain of
     * multiplications equal to the instance element. */
    g_bit = voleith_circuit_new();
    g_gf8 = voleith_gf8_circuit_new();
    g_gf16 = voleith_gf16_circuit_new();
    if (g_bit == NULL || g_gf8 == NULL || g_gf16 == NULL) {
        check("circuits", 0);
        return 1;
    }
    for (int i = 0; i < 16; i++)
        bx[i] = voleith_circuit_add_witness(g_bit);
    ba = bx[0];
    for (int i = 1; i < 16; i++)
        ba = voleith_circuit_add_and(g_bit, ba, bx[i]);
    voleith_circuit_assert_equal(g_bit, ba,
                                 voleith_circuit_add_instance(g_bit));

    for (int i = 0; i < 4; i++)
        gx[i] = voleith_gf8_add_witness(g_gf8);
    ga = gx[0];
    for (int i = 1; i < 4; i++)
        ga = voleith_gf8_add_mul(g_gf8, ga, gx[i]);
    voleith_gf8_assert_equal(g_gf8, ga, voleith_gf8_add_instance(g_gf8));
    g_gf8_inst[0] = voleith_gf8_mul(
        voleith_gf8_mul(voleith_gf8_mul(GF8_WIT[0], GF8_WIT[1]), GF8_WIT[2]),
        GF8_WIT[3]);

    hx[0] = voleith_gf16_add_witness(g_gf16);
    hx[1] = voleith_gf16_add_witness(g_gf16);
    voleith_gf16_assert_equal(g_gf16,
                              voleith_gf16_add_mul(g_gf16, hx[0], hx[1]),
                              voleith_gf16_add_instance(g_gf16));
    g_gf16_inst[0] = voleith_gf16_mul(GF16_WIT[0], GF16_WIT[1]);
    check("circuits built", voleith_circuit_ok(g_bit) &&
                                voleith_gf8_circuit_ok(g_gf8) &&
                                voleith_gf16_circuit_ok(g_gf16));

    for (int s = 0; s < 2; s++) {
        g_params = sets[s].p;

        snprintf(name, sizeof(name), "GF(2) prove, %s", sets[s].name);
        expect_clean(name, call_bit_prove);
        voleith_proof_free(&g_proof);

        snprintf(name, sizeof(name), "GF(2^8) prove, %s", sets[s].name);
        expect_clean(name, call_gf8_prove);
        voleith_proof_free(&g_proof);

        snprintf(name, sizeof(name), "GF(2^16) prove, %s", sets[s].name);
        expect_clean(name, call_gf16_prove);
        voleith_proof_free(&g_proof);

        for (size_t i = 0; i < sizeof(g_chall); i++)
            g_chall[i] = (uint8_t)(0x3cu + 5u * i);

        /* Two-phase, GF(2). */
        g_blob = malloc(voleith_commit_blob_size(g_params, g_bit));
        if (g_blob == NULL) {
            check("commitment buffer", 0);
            continue;
        }
        snprintf(name, sizeof(name), "GF(2) prove_commit, %s", sets[s].name);
        expect_clean(name, call_bit_commit);
        if (g_rc == 0) {
            snprintf(name, sizeof(name), "GF(2) prove_respond, %s",
                     sets[s].name);
            expect_clean(name, call_bit_respond);
            voleith_proof_free(&g_proof);
        }
        voleith_prover_commit_free(g_bit_ctx);
        g_bit_ctx = NULL;
        free(g_blob);

        /* Two-phase, GF(2^16). */
        g_blob = malloc(voleith_gf16_commit_blob_size(g_params, g_gf16));
        if (g_blob == NULL) {
            check("commitment buffer", 0);
            continue;
        }
        snprintf(name, sizeof(name), "GF(2^16) prove_commit, %s", sets[s].name);
        expect_clean(name, call_gf16_commit);
        if (g_rc == 0) {
            snprintf(name, sizeof(name), "GF(2^16) prove_respond, %s",
                     sets[s].name);
            expect_clean(name, call_gf16_respond);
            voleith_proof_free(&g_proof);
        }
        voleith_gf16_prover_commit_free(g_gf16_ctx);
        g_gf16_ctx = NULL;
        free(g_blob);

        /* Two-phase, GF(2^8). */
        g_blob = malloc(voleith_gf8_commit_blob_size(g_params, g_gf8));
        if (g_blob == NULL) {
            check("commitment buffer", 0);
            continue;
        }
        snprintf(name, sizeof(name), "GF(2^8) prove_commit, %s", sets[s].name);
        expect_clean(name, call_gf8_commit);
        if (g_rc == 0) {
            snprintf(name, sizeof(name), "GF(2^8) prove_respond, %s",
                     sets[s].name);
            expect_clean(name, call_gf8_respond);
            voleith_proof_free(&g_proof);
        }
        voleith_gf8_prover_commit_free(g_ctx);
        g_ctx = NULL;
        free(g_blob);
        g_blob = NULL;
    }

    /* 4: witness builders on their own. */
    if ((size_t)VOLEITH_BUILDER_SCRUB_BYTES < 4096u) {
        printf("VOLEITH_BUILDER_SCRUB_BYTES is %zu: builder cases skipped\n",
               (size_t)VOLEITH_BUILDER_SCRUB_BYTES);
    } else {
        for (size_t i = 0; i < sizeof(b_msg); i++)
            b_msg[i] = (uint8_t)(0x57u * i + 0x2bu);
        voleith_aes128_gf8_expand_key_witness(B_KEY, b_ks_invin, b_rk);
        check("builders: the witness buffer is large enough",
              voleith_keccak_sponge_witness_bytes(VOLEITH_KECCAK_SHAKE128, 256,
                                                  256) <= sizeof(b_witness) &&
                  voleith_aes_cmac_norm_gf8_witness_bytes(
                      sizeof(B_KEY), sizeof(b_msg)) <= sizeof(b_witness) &&
                  voleith_kdf_ctr_cmac_norm_gf8_witness_bytes(
                      sizeof(B_KEY), 16, 8) <= sizeof(b_witness));
        /* Round keys 1 to 10: round key 0 is the key. */
        expect_builder_clean("AES-128 norm witness", call_aes_norm_witness,
                             B_KEY, sizeof(B_KEY), &b_rk[1][0], 160);
        expect_builder_clean("AES-128 d7 witness", call_aes_d7_witness, B_KEY,
                             sizeof(B_KEY), &b_rk[1][0], 160);
        expect_builder_clean("AES-CMAC norm witness", call_cmac_witness, B_KEY,
                             sizeof(B_KEY), &b_rk[1][0], 160);
        expect_builder_clean("KDF-CTR-CMAC norm witness", call_kdf_witness,
                             B_KEY, sizeof(B_KEY), &b_rk[1][0], 160);
        expect_builder_clean("Keccak sponge witness", call_sponge_witness,
                             b_msg, sizeof(b_msg), NULL, 0);
        /* From the round keys: all eleven are the secret. */
        check("builders: the round-key witness buffers are large enough",
              VOLEITH_AES128_NORM_GF8_ENC_INVIN_BYTES <= sizeof(b_witness) &&
                  VOLEITH_AES128_D7_GF8_ENC_STATE_BYTES <= sizeof(b_witness));
        expect_builder_clean("AES-128 norm witness from round keys",
                             call_aes_norm_rk_witness, &b_rk[0][0], 176, NULL,
                             0);
        expect_builder_clean("AES-128 d7 witness from round keys",
                             call_aes_d7_rk_witness, &b_rk[0][0], 176, NULL, 0);

        /* 5: a secret passed by value. */
        {
            size_t index = LEAF_INDEX, hits;

            (void)prefill();
            call_leaf_hash();
            snap();
            hits = needle_hits((const uint8_t *)&index, sizeof(index));
            check("leaf hash with an index by value: the call succeeds",
                  g_rc == VOLEITH_EC_OK);
#ifdef __OPTIMIZE__
            check("leaf hash with an index by value: the index is nowhere "
                  "below the caller",
                  hits == 0);
            if (hits != 0)
                printf("    the index stands in %zu places\n", hits);
#else
            printf("  not optimized: the by-value index check is skipped "
                   "(%zu places)\n",
                   hits);
#endif
        }

        /* 6: registers. */
#if defined(__x86_64__) && VOLEITH_HAVE_ZERO_REGS
        regs_after_aes_norm();
        check("registers after the AES-128 norm builder: no 8 bytes of the "
              "key or of a round key",
              xmm_hits(&b_rk[0][0], 176) == 0);
        regs_after_aes_norm_rk();
        check("registers after the AES-128 norm builder from round keys: no "
              "8 bytes of a round key",
              xmm_hits(&b_rk[0][0], 176) == 0);
#else
        printf("  no zero_call_used_regs in this build: the register check "
               "is skipped\n");
#endif
    }

    voleith_circuit_free(g_bit);
    voleith_gf8_circuit_free(g_gf8);
    voleith_gf16_circuit_free(g_gf16);
    free(g_snap);
    printf("%d/%d tests passed\n", pass_count, test_count);
    return pass_count == test_count ? 0 : 1;
}
