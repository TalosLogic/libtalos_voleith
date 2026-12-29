/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * shipshape_registry_build.c - live registry descriptors of Shipshape
 * format major 2 (stdlib crypto-v1), the call-site body inliner, and the D3
 * standalone-body builder.
 *
 * This is the hand-written source of truth that the freeze tool reads
 * to regenerate parsers/shipshape_registry_table.c.  Each descriptor names a
 * registry entry, records its signature layout and cost formulas, and
 * points at the inline function that emits its canonical body over
 * caller-supplied wires (the gate sequence of the hand-written
 * circuits/ builder; Goal 2(iii) / STDLIB D2 structural identity).
 * The parser lowers a `stdlib/crypto/<...>` call by handing the call
 * arguments' wires to voleith_shipshape_registry_inline(); the
 * standalone-body builder (D3) adds the signature's input wires as
 * WITNESS wires in signature order and then emits the same body, so the
 * resulting circuit's fingerprint is the entry's frozen body hash.
 *
 * Entry order here is canonical and MUST match the frozen table order
 * (the Shipshape spec §7.2).
 */

#include <stdlib.h>
#include <string.h>

#include "shipshape_registry.h"

#include "aes_cmac_norm_gf8_circuit.h"
#include "aes_cmac_d7_gf8_circuit.h"
#include "aes_d7_gf8_circuit.h"
#include "aes_key_schedule_gf8_circuit.h"
#include "aes_norm_gf8_circuit.h"
#include "circuit.h" /* VOLEITH_STACK_BUF_MAX */
#include "grostl_d7_gf8_circuit.h"
#include "grostl_norm_gf8_circuit.h"
#include "indexed_merkle_vt_gf8_circuit.h"
#include "kdf_ctr_cmac_d7_gf8_circuit.h"
#include "kdf_ctr_cmac_norm_gf8_circuit.h"
#include "merkle_vt_gf8_circuit.h"
#include "node_hash_vt.h"
#include "shipshape_node_hash_types.h"

/*
 * Maximum inferred length parameter, from the Shipshape spec §3.7
 * (MAX_VECTOR_LEN = 2^20).  The parser layer owns the canonical limit
 * constant (parsers/shipshape.h); duplicated here so the frozen table
 * records the bound without a forward dependency on the parser.
 */
#define SHIPSHAPE_REG_MAX_VECTOR_LEN (1u << 20)

/* Shorthand for the inferred-parameter slot in the signature tables. */
#define PARAM_LEN VOLEITH_SHIPSHAPE_REGISTRY_PARAM_LEN

/* ================================================================
 * Body inliners: each emits the entry's canonical body into the given
 * circuit over the caller's wires.  `in` is the signature inputs'
 * wires concatenated in signature order; the output's wires are
 * written to `out`.  Return 0 on success, -1 on allocation failure
 * (partial circuit; caller discards it).
 * ================================================================ */

static int
inl_aes_sbox(voleith_gf8_circuit_t *c, const voleith_gf8_wire_id *in,
             uint32_t param, voleith_gf8_wire_id *out)
{
    (void)param;
    out[0] = voleith_aes_gf8_sbox(c, in[0]);
    return 0;
}

static int
inl_aes_keyschedule_128(voleith_gf8_circuit_t *c, const voleith_gf8_wire_id *in,
                        uint32_t param, voleith_gf8_wire_id *out)
{
    voleith_gf8_wire_id rk[11][16];

    (void)param;
    voleith_aes128_gf8_expand_key(c, in, rk);
    memcpy(out, rk, sizeof(rk)); /* round-major flatten (STDLIB §2) */
    return 0;
}

static int
inl_aes_keyschedule_256(voleith_gf8_circuit_t *c, const voleith_gf8_wire_id *in,
                        uint32_t param, voleith_gf8_wire_id *out)
{
    voleith_gf8_wire_id rk[15][16];

    (void)param;
    voleith_aes256_gf8_expand_key(c, in, rk);
    memcpy(out, rk, sizeof(rk)); /* round-major flatten (STDLIB §2) */
    return 0;
}

/* ================================================================
 * Norm S-box body inliners: the FAEST paired-round norm data path.  The
 * AES key schedule is the 8-bit expansion of the keyschedule entries
 * above.
 * ================================================================ */

static int
inl_aes_encrypt_rounds_128_norm(voleith_gf8_circuit_t *c,
                                const voleith_gf8_wire_id *in, uint32_t param,
                                voleith_gf8_wire_id *out)
{
    voleith_gf8_wire_id rk[11][16];

    (void)param;
    memcpy(rk, in, sizeof(rk)); /* flat round-major -> rk[round][byte] */
    voleith_aes128_norm_gf8_encrypt_rk(c, rk, in + 176, out);
    return 0;
}

static int
inl_aes_encrypt_128_norm(voleith_gf8_circuit_t *c,
                         const voleith_gf8_wire_id *in, uint32_t param,
                         voleith_gf8_wire_id *out)
{
    (void)param;
    voleith_aes128_norm_gf8_circuit(c, in, in + 16, out);
    return 0;
}

static int
inl_aes_encrypt_rounds_256_norm(voleith_gf8_circuit_t *c,
                                const voleith_gf8_wire_id *in, uint32_t param,
                                voleith_gf8_wire_id *out)
{
    voleith_gf8_wire_id rk[15][16];

    (void)param;
    memcpy(rk, in, sizeof(rk)); /* flat round-major -> rk[round][byte] */
    voleith_aes256_norm_gf8_encrypt_rk(c, rk, in + 240, out);
    return 0;
}

static int
inl_aes_encrypt_256_norm(voleith_gf8_circuit_t *c,
                         const voleith_gf8_wire_id *in, uint32_t param,
                         voleith_gf8_wire_id *out)
{
    (void)param;
    voleith_aes256_norm_gf8_circuit(c, in, in + 32, out);
    return 0;
}

static int
inl_cmac_norm(voleith_gf8_circuit_t *c, const voleith_gf8_wire_id *in,
              size_t key_bytes, uint32_t param, voleith_gf8_wire_id *out)
{
    voleith_aes_cmac_norm_gf8_circuit(
        c, in, key_bytes, param > 0 ? in + key_bytes : NULL, param, out);
    return 0;
}

static int
inl_cmac_aes_128_norm(voleith_gf8_circuit_t *c, const voleith_gf8_wire_id *in,
                      uint32_t param, voleith_gf8_wire_id *out)
{
    return inl_cmac_norm(c, in, 16, param, out);
}

static int
inl_cmac_aes_256_norm(voleith_gf8_circuit_t *c, const voleith_gf8_wire_id *in,
                      uint32_t param, voleith_gf8_wire_id *out)
{
    return inl_cmac_norm(c, in, 32, param, out);
}

static int
inl_grostl_256_norm(voleith_gf8_circuit_t *c, const voleith_gf8_wire_id *in,
                    uint32_t param, voleith_gf8_wire_id *out)
{
    voleith_grostl256_norm_gf8_circuit(c, param > 0 ? in : NULL, param, out);
    return 0;
}

static int
inl_grostl_512_norm(voleith_gf8_circuit_t *c, const voleith_gf8_wire_id *in,
                    uint32_t param, voleith_gf8_wire_id *out)
{
    voleith_grostl512_norm_gf8_circuit(c, param > 0 ? in : NULL, param, out);
    return 0;
}

/* ================================================================
 * Cost formulas (the Shipshape spec §7.2): blocks is the derived block
 * count, invs the INV count == witness slots the body adds.  FIXED
 * entries carry their constant invs in the descriptor instead.
 * ================================================================ */

typedef void (*shipshape_reg_cost_fn)(uint32_t, size_t *, size_t *);

/* Norm cost formulas.  The CMAC count per AES call includes the 8-bit key
 * schedule; Grostl has no key schedule. */
static void
cost_cmac_aes_128_norm(uint32_t param, size_t *blocks, size_t *invs)
{
    size_t n_aes = voleith_aes_cmac_norm_gf8_n_aes_calls(param);

    *blocks = n_aes;
    *invs = 160 * n_aes;
}

static void
cost_cmac_aes_256_norm(uint32_t param, size_t *blocks, size_t *invs)
{
    size_t n_aes = voleith_aes_cmac_norm_gf8_n_aes_calls(param);

    *blocks = n_aes;
    *invs = 220 * n_aes;
}

static void
cost_grostl_256_norm(uint32_t param, size_t *blocks, size_t *invs)
{
    size_t b = ((size_t)param + 9 + 63) / 64; /* ceil((n + 9) / 64) */

    *blocks = b;
    *invs = 960 * b + 480;
}

static void
cost_grostl_512_norm(uint32_t param, size_t *blocks, size_t *invs)
{
    size_t b = ((size_t)param + 9 + 127) / 128; /* ceil((n + 9) / 128) */

    *blocks = b;
    *invs = 2688 * b + 1344;
}

/* ============================================================
 * Degree-7 S-box body inliners.  Same signatures as the norm entries;
 * degree-7 meet-in-the-middle data path.
 * ============================================================ */

static int
inl_aes_encrypt_rounds_128_d7(voleith_gf8_circuit_t *c,
                              const voleith_gf8_wire_id *in, uint32_t param,
                              voleith_gf8_wire_id *out)
{
    voleith_gf8_wire_id rk[11][16];

    (void)param;
    memcpy(rk, in, sizeof(rk));
    voleith_aes128_d7_gf8_encrypt_rk(c, rk, in + 176, out);
    return 0;
}

static int
inl_aes_encrypt_128_d7(voleith_gf8_circuit_t *c, const voleith_gf8_wire_id *in,
                       uint32_t param, voleith_gf8_wire_id *out)
{
    (void)param;
    voleith_aes128_d7_gf8_circuit(c, in, in + 16, out);
    return 0;
}

static int
inl_aes_encrypt_rounds_256_d7(voleith_gf8_circuit_t *c,
                              const voleith_gf8_wire_id *in, uint32_t param,
                              voleith_gf8_wire_id *out)
{
    voleith_gf8_wire_id rk[15][16];

    (void)param;
    memcpy(rk, in, sizeof(rk));
    voleith_aes256_d7_gf8_encrypt_rk(c, rk, in + 240, out);
    return 0;
}

static int
inl_aes_encrypt_256_d7(voleith_gf8_circuit_t *c, const voleith_gf8_wire_id *in,
                       uint32_t param, voleith_gf8_wire_id *out)
{
    (void)param;
    voleith_aes256_d7_gf8_circuit(c, in, in + 32, out);
    return 0;
}

static int
inl_cmac_d7(voleith_gf8_circuit_t *c, const voleith_gf8_wire_id *in,
            size_t key_bytes, uint32_t param, voleith_gf8_wire_id *out)
{
    voleith_aes_cmac_d7_gf8_circuit(
        c, in, key_bytes, param > 0 ? in + key_bytes : NULL, param, out);
    return 0;
}

static int
inl_cmac_aes_128_d7(voleith_gf8_circuit_t *c, const voleith_gf8_wire_id *in,
                    uint32_t param, voleith_gf8_wire_id *out)
{
    return inl_cmac_d7(c, in, 16, param, out);
}

static int
inl_cmac_aes_256_d7(voleith_gf8_circuit_t *c, const voleith_gf8_wire_id *in,
                    uint32_t param, voleith_gf8_wire_id *out)
{
    return inl_cmac_d7(c, in, 32, param, out);
}

static int
inl_grostl_256_d7(voleith_gf8_circuit_t *c, const voleith_gf8_wire_id *in,
                  uint32_t param, voleith_gf8_wire_id *out)
{
    voleith_grostl256_d7_gf8_circuit(c, param > 0 ? in : NULL, param, out);
    return 0;
}

static int
inl_grostl_512_d7(voleith_gf8_circuit_t *c, const voleith_gf8_wire_id *in,
                  uint32_t param, voleith_gf8_wire_id *out)
{
    voleith_grostl512_d7_gf8_circuit(c, param > 0 ? in : NULL, param, out);
    return 0;
}

static void
cost_cmac_aes_128_d7(uint32_t param, size_t *blocks, size_t *invs)
{
    size_t n_aes = voleith_aes_cmac_d7_gf8_n_aes_calls(param);

    *blocks = n_aes;
    *invs = (VOLEITH_AES128_D7_GF8_WITNESS_BYTES - 16u) * n_aes;
}

static void
cost_cmac_aes_256_d7(uint32_t param, size_t *blocks, size_t *invs)
{
    size_t n_aes = voleith_aes_cmac_d7_gf8_n_aes_calls(param);

    *blocks = n_aes;
    *invs = (VOLEITH_AES256_D7_GF8_WITNESS_BYTES - 32u) * n_aes;
}

/* Grostl d7: the committed witness is the per-pair reset states, counted by
 * the builder's own size function (message bytes excluded). */
static void
cost_grostl_256_d7(uint32_t param, size_t *blocks, size_t *invs)
{
    size_t b = ((size_t)param + 9 + 63) / 64; /* ceil((n + 9) / 64) */

    *blocks = b;
    *invs = voleith_grostl256_d7_gf8_witness_bytes(param) - param;
}

static void
cost_grostl_512_d7(uint32_t param, size_t *blocks, size_t *invs)
{
    size_t b = ((size_t)param + 9 + 127) / 128; /* ceil((n + 9) / 128) */

    *blocks = b;
    *invs = voleith_grostl512_d7_gf8_witness_bytes(param) - param;
}

/* ================================================================
 * Freeze grids (STDLIB §3.4).  FIXED entries use grid_fixed ({0}).
 * Each PARAMETRIC grid covers: the smallest legal instantiation (n=0),
 * one mid-size, each of the first two block boundaries (the value just
 * inside a block and the value that spills into the next), and the
 * published test-vector sizes.
 *
 *   CMAC (16-byte block): RFC 4493 Examples 1-4 are 0, 16, 40, 64 bytes;
 *   16 is exactly one block (subkey K1, no padding) and 17 spills to two
 *   (subkey K2, padded), so {0, 16, 17, 40, 64} hits both subkey paths,
 *   both block boundaries, and every RFC vector.
 *
 *   Grøstl block count is ceil((n + 9) / block_size) for both variants
 *   (8-byte length field; circuits/grostl_gf8_internal.h n_blocks_for).
 *   256 (64-byte block): 1->2 at 55/56, 2->3 at 119/120.
 *   512 (128-byte block): 1->2 at 119/120, 2->3 at 247/248.
 * ================================================================ */

static const uint32_t grid_fixed[] = {0};
static const uint32_t grid_cmac[] = {0, 16, 17, 40, 64};
static const uint32_t grid_grostl_256[] = {0, 55, 56, 64, 119, 120};
static const uint32_t grid_grostl_512[] = {0, 119, 120, 200, 247, 248};

/* ================================================================
 * Descriptor table (canonical order; matches the frozen table).
 * ================================================================ */

typedef int (*shipshape_reg_inline_fn)(voleith_gf8_circuit_t *,
                                       const voleith_gf8_wire_id *, uint32_t,
                                       voleith_gf8_wire_id *);

/* The same two for an entry with selectors: the values follow the param. */
typedef int (*shipshape_reg_sel_inline_fn)(voleith_gf8_circuit_t *,
                                           const voleith_gf8_wire_id *,
                                           uint32_t,
                                           const voleith_ss_sel_value_t *,
                                           voleith_gf8_wire_id *);
typedef void (*shipshape_reg_sel_cost_fn)(uint32_t,
                                          const voleith_ss_sel_value_t *,
                                          size_t *, size_t *);

/* ================================================================
 * Entries with selectors.
 *
 * kdf/ctr_cmac_aes_{128,256}_{norm,d7}[len](key, fixed) -> out[len]:
 * KDF in Counter Mode over AES-CMAC (circuits/kdf_ctr_cmac_*_gf8_circuit.h).
 * The selector is the output length in bytes; the inferred parameter is
 * the length of the fixed input.
 *
 * No entry takes a byte-string selector.  The fixed-input Grostl hash with
 * a caller-chosen initial value was considered and left out (maintainer,
 * 2026-12-20): the node hashes keep fixed initial values, and an initial
 * value chosen by the author of a file is outside the free-start analysis
 * of docs/CIRCUIT_DESIGN.md.
 * ================================================================ */

/*
 * Longest KDF fixed input.  The KDF builders refuse a message (4 counter
 * bytes and the fixed input) of more than VOLEITH_STACK_BUF_MAX /
 * sizeof(voleith_gf8_wire_id) wires (circuits/kdf_ctr_cmac_gf8_internal.h).
 */
#define SHIPSHAPE_REG_KDF_MAX_FIXED 1020u
_Static_assert(SHIPSHAPE_REG_KDF_MAX_FIXED + 4u ==
                   VOLEITH_STACK_BUF_MAX / sizeof(voleith_gf8_wire_id),
               "KDF fixed-input bound out of step with the KDF builders");

static int
inl_kdf_aes_128_norm(voleith_gf8_circuit_t *c, const voleith_gf8_wire_id *in,
                     uint32_t param, const voleith_ss_sel_value_t *sel,
                     voleith_gf8_wire_id *out)
{
    return voleith_kdf_ctr_cmac_norm_gf8_circuit(
        c, in, 16, param > 0 ? in + 16 : NULL, param, out, sel[0].value);
}

static int
inl_kdf_aes_256_norm(voleith_gf8_circuit_t *c, const voleith_gf8_wire_id *in,
                     uint32_t param, const voleith_ss_sel_value_t *sel,
                     voleith_gf8_wire_id *out)
{
    return voleith_kdf_ctr_cmac_norm_gf8_circuit(
        c, in, 32, param > 0 ? in + 32 : NULL, param, out, sel[0].value);
}

static int
inl_kdf_aes_128_d7(voleith_gf8_circuit_t *c, const voleith_gf8_wire_id *in,
                   uint32_t param, const voleith_ss_sel_value_t *sel,
                   voleith_gf8_wire_id *out)
{
    return voleith_kdf_ctr_cmac_d7_gf8_circuit(
        c, in, 16, param > 0 ? in + 16 : NULL, param, out, sel[0].value);
}

static int
inl_kdf_aes_256_d7(voleith_gf8_circuit_t *c, const voleith_gf8_wire_id *in,
                   uint32_t param, const voleith_ss_sel_value_t *sel,
                   voleith_gf8_wire_id *out)
{
    return voleith_kdf_ctr_cmac_d7_gf8_circuit(
        c, in, 32, param > 0 ? in + 32 : NULL, param, out, sel[0].value);
}

/* KDF cost: blocks is the AES call count, invs the witness bytes they add
 * (the per-call counts of the cmac entries above). */
static void
cost_kdf_aes_128_norm(uint32_t param, const voleith_ss_sel_value_t *sel,
                      size_t *blocks, size_t *invs)
{
    size_t n_aes =
        voleith_kdf_ctr_cmac_norm_gf8_n_aes_calls(sel[0].value, param);

    *blocks = n_aes;
    *invs = 160 * n_aes;
}

static void
cost_kdf_aes_256_norm(uint32_t param, const voleith_ss_sel_value_t *sel,
                      size_t *blocks, size_t *invs)
{
    size_t n_aes =
        voleith_kdf_ctr_cmac_norm_gf8_n_aes_calls(sel[0].value, param);

    *blocks = n_aes;
    *invs = 220 * n_aes;
}

static void
cost_kdf_aes_128_d7(uint32_t param, const voleith_ss_sel_value_t *sel,
                    size_t *blocks, size_t *invs)
{
    size_t n_aes = voleith_kdf_ctr_cmac_d7_gf8_n_aes_calls(sel[0].value, param);

    *blocks = n_aes;
    *invs = (VOLEITH_AES128_D7_GF8_WITNESS_BYTES - 16u) * n_aes;
}

static void
cost_kdf_aes_256_d7(uint32_t param, const voleith_ss_sel_value_t *sel,
                    size_t *blocks, size_t *invs)
{
    size_t n_aes = voleith_kdf_ctr_cmac_d7_gf8_n_aes_calls(sel[0].value, param);

    *blocks = n_aes;
    *invs = (VOLEITH_AES256_D7_GF8_WITNESS_BYTES - 32u) * n_aes;
}

/*
 * Freeze grids of the entries with selectors.  Point g is
 * (grid[g], sel_grid[g]).
 *
 * KDF, (fixed-input length, output length): the CMAC message is 4 counter
 * bytes and the fixed input, so 12 fills one block (subkey K1) and 13
 * spills into a second (subkey K2); 16 output bytes are one KDF iteration
 * and 17 are two, the second truncated.
 *   (0, 16) (12, 16) (13, 16) (12, 17) (12, 32) (60, 40)
 */
#define SEL_INT(v)                                                             \
    {                                                                          \
        VOLEITH_SS_SEL_INT, (v), NULL                                          \
    }

static const uint32_t grid_kdf[] = {0, 12, 13, 12, 12, 60};
static const voleith_ss_sel_value_t sel_grid_kdf[] = {
    SEL_INT(16), SEL_INT(16), SEL_INT(16),
    SEL_INT(17), SEL_INT(32), SEL_INT(40),
};

typedef struct {
    const char *fqn;
    voleith_shipshape_reg_kind_t kind;
    const char *signature;
    uint32_t param_min;
    uint32_t param_max;
    const uint32_t *grid;
    size_t grid_len;
    uint8_t n_inputs; /* signature input argument count */
    uint32_t in_len[VOLEITH_SHIPSHAPE_REGISTRY_MAX_INPUTS];
    uint32_t out_len;           /* single output's element count */
    uint8_t out_is_vector;      /* 0 only for the scalar sbox output */
    uint32_t fixed_invs;        /* FIXED: invs; PARAMETRIC: 0 (cost fn) */
    shipshape_reg_cost_fn cost; /* PARAMETRIC only; NULL for FIXED */
    shipshape_reg_inline_fn inl;
    uint8_t introduced_version; /* min stdlib version (crypto-vN) */
    /*
     * Selectors.  An entry that declares any (n_sels > 0) has inl and cost
     * NULL and is built by inl_sel and costed by cost_sel; sel_grid holds
     * grid_len * n_sels values, row g being the selector values of grid
     * point g.  An entry without selectors has all three NULL.
     */
    uint8_t n_sels;
    voleith_ss_sel_decl_t sels[VOLEITH_SHIPSHAPE_REG_MAX_SELS];
    const voleith_ss_sel_value_t *sel_grid;
    shipshape_reg_sel_inline_fn inl_sel;
    shipshape_reg_sel_cost_fn cost_sel;
} shipshape_reg_descriptor_t;

#define GRID(arr) (arr), (sizeof(arr) / sizeof((arr)[0]))

static const shipshape_reg_descriptor_t DESCRIPTORS[] = {
    /* ============================================================
     * Helper gadgets with the 8-bit S-box: one INV witness per S-box.
     * The AES key schedule of the norm and d7 entries below is this one.
     * ============================================================ */
    {"stdlib/crypto/aes/sbox",
     VOLEITH_SHIPSHAPE_REG_FIXED,
     "(in : byte) -> (out : byte)",
     0,
     0,
     GRID(grid_fixed),
     1,
     {1, 0},
     1,
     0,
     1,
     NULL,
     inl_aes_sbox,
     1,
     0,
     {{VOLEITH_SS_SEL_INT, 0, 0}},
     NULL,
     NULL,
     NULL},
    {"stdlib/crypto/aes/keyschedule_128",
     VOLEITH_SHIPSHAPE_REG_FIXED,
     "(key : byte[16]) -> (rk : byte[176])",
     0,
     0,
     GRID(grid_fixed),
     1,
     {16, 0},
     176,
     1,
     40,
     NULL,
     inl_aes_keyschedule_128,
     1,
     0,
     {{VOLEITH_SS_SEL_INT, 0, 0}},
     NULL,
     NULL,
     NULL},
    {"stdlib/crypto/aes/keyschedule_256",
     VOLEITH_SHIPSHAPE_REG_FIXED,
     "(key : byte[32]) -> (rk : byte[240])",
     0,
     0,
     GRID(grid_fixed),
     1,
     {32, 0},
     240,
     1,
     52,
     NULL,
     inl_aes_keyschedule_256,
     1,
     0,
     {{VOLEITH_SS_SEL_INT, 0, 0}},
     NULL,
     NULL,
     NULL},
    /* ============================================================
     * Norm S-box entries (FAEST paired-round arithmetization), for the
     * v2 parameter sets.
     * ============================================================ */
    {"stdlib/crypto/aes/encrypt_rounds_128_norm",
     VOLEITH_SHIPSHAPE_REG_FIXED,
     "(rk : byte[176], pt : byte[16]) -> (ct : byte[16])",
     0,
     0,
     GRID(grid_fixed),
     2,
     {176, 16},
     16,
     1,
     120,
     NULL,
     inl_aes_encrypt_rounds_128_norm,
     1,
     0,
     {{VOLEITH_SS_SEL_INT, 0, 0}},
     NULL,
     NULL,
     NULL},
    {"stdlib/crypto/aes/encrypt_128_norm",
     VOLEITH_SHIPSHAPE_REG_FIXED,
     "(key : byte[16], pt : byte[16]) -> (ct : byte[16])",
     0,
     0,
     GRID(grid_fixed),
     2,
     {16, 16},
     16,
     1,
     160,
     NULL,
     inl_aes_encrypt_128_norm,
     1,
     0,
     {{VOLEITH_SS_SEL_INT, 0, 0}},
     NULL,
     NULL,
     NULL},
    {"stdlib/crypto/aes/encrypt_rounds_256_norm",
     VOLEITH_SHIPSHAPE_REG_FIXED,
     "(rk : byte[240], pt : byte[16]) -> (ct : byte[16])",
     0,
     0,
     GRID(grid_fixed),
     2,
     {240, 16},
     16,
     1,
     168,
     NULL,
     inl_aes_encrypt_rounds_256_norm,
     1,
     0,
     {{VOLEITH_SS_SEL_INT, 0, 0}},
     NULL,
     NULL,
     NULL},
    {"stdlib/crypto/aes/encrypt_256_norm",
     VOLEITH_SHIPSHAPE_REG_FIXED,
     "(key : byte[32], pt : byte[16]) -> (ct : byte[16])",
     0,
     0,
     GRID(grid_fixed),
     2,
     {32, 16},
     16,
     1,
     220,
     NULL,
     inl_aes_encrypt_256_norm,
     1,
     0,
     {{VOLEITH_SS_SEL_INT, 0, 0}},
     NULL,
     NULL,
     NULL},
    {"stdlib/crypto/cmac/aes_128_norm",
     VOLEITH_SHIPSHAPE_REG_PARAMETRIC,
     "(key : byte[16], msg : byte[n]) -> (tag : byte[16])",
     0,
     SHIPSHAPE_REG_MAX_VECTOR_LEN,
     GRID(grid_cmac),
     2,
     {16, PARAM_LEN},
     16,
     1,
     0,
     cost_cmac_aes_128_norm,
     inl_cmac_aes_128_norm,
     1,
     0,
     {{VOLEITH_SS_SEL_INT, 0, 0}},
     NULL,
     NULL,
     NULL},
    {"stdlib/crypto/cmac/aes_256_norm",
     VOLEITH_SHIPSHAPE_REG_PARAMETRIC,
     "(key : byte[32], msg : byte[n]) -> (tag : byte[16])",
     0,
     SHIPSHAPE_REG_MAX_VECTOR_LEN,
     GRID(grid_cmac),
     2,
     {32, PARAM_LEN},
     16,
     1,
     0,
     cost_cmac_aes_256_norm,
     inl_cmac_aes_256_norm,
     1,
     0,
     {{VOLEITH_SS_SEL_INT, 0, 0}},
     NULL,
     NULL,
     NULL},
    {"stdlib/crypto/grostl/hash_256_norm",
     VOLEITH_SHIPSHAPE_REG_PARAMETRIC,
     "(msg : byte[n]) -> (out : byte[32])",
     0,
     SHIPSHAPE_REG_MAX_VECTOR_LEN,
     GRID(grid_grostl_256),
     1,
     {PARAM_LEN, 0},
     32,
     1,
     0,
     cost_grostl_256_norm,
     inl_grostl_256_norm,
     1,
     0,
     {{VOLEITH_SS_SEL_INT, 0, 0}},
     NULL,
     NULL,
     NULL},
    {"stdlib/crypto/grostl/hash_512_norm",
     VOLEITH_SHIPSHAPE_REG_PARAMETRIC,
     "(msg : byte[n]) -> (out : byte[64])",
     0,
     SHIPSHAPE_REG_MAX_VECTOR_LEN,
     GRID(grid_grostl_512),
     1,
     {PARAM_LEN, 0},
     64,
     1,
     0,
     cost_grostl_512_norm,
     inl_grostl_512_norm,
     1,
     0,
     {{VOLEITH_SS_SEL_INT, 0, 0}},
     NULL,
     NULL,
     NULL},
    /* ============================================================
     * Degree-7 S-box entries (FAEST v3), for the v3 parameter sets.
     * Same signatures as the norm entries.
     * ============================================================ */
    {"stdlib/crypto/aes/encrypt_rounds_128_d7",
     VOLEITH_SHIPSHAPE_REG_FIXED,
     "(rk : byte[176], pt : byte[16]) -> (ct : byte[16])",
     0,
     0,
     GRID(grid_fixed),
     2,
     {176, 16},
     16,
     1,
     80,
     NULL,
     inl_aes_encrypt_rounds_128_d7,
     1,
     0,
     {{VOLEITH_SS_SEL_INT, 0, 0}},
     NULL,
     NULL,
     NULL},
    {"stdlib/crypto/aes/encrypt_128_d7",
     VOLEITH_SHIPSHAPE_REG_FIXED,
     "(key : byte[16], pt : byte[16]) -> (ct : byte[16])",
     0,
     0,
     GRID(grid_fixed),
     2,
     {16, 16},
     16,
     1,
     120,
     NULL,
     inl_aes_encrypt_128_d7,
     1,
     0,
     {{VOLEITH_SS_SEL_INT, 0, 0}},
     NULL,
     NULL,
     NULL},
    {"stdlib/crypto/aes/encrypt_rounds_256_d7",
     VOLEITH_SHIPSHAPE_REG_FIXED,
     "(rk : byte[240], pt : byte[16]) -> (ct : byte[16])",
     0,
     0,
     GRID(grid_fixed),
     2,
     {240, 16},
     16,
     1,
     112,
     NULL,
     inl_aes_encrypt_rounds_256_d7,
     1,
     0,
     {{VOLEITH_SS_SEL_INT, 0, 0}},
     NULL,
     NULL,
     NULL},
    {"stdlib/crypto/aes/encrypt_256_d7",
     VOLEITH_SHIPSHAPE_REG_FIXED,
     "(key : byte[32], pt : byte[16]) -> (ct : byte[16])",
     0,
     0,
     GRID(grid_fixed),
     2,
     {32, 16},
     16,
     1,
     164,
     NULL,
     inl_aes_encrypt_256_d7,
     1,
     0,
     {{VOLEITH_SS_SEL_INT, 0, 0}},
     NULL,
     NULL,
     NULL},
    {"stdlib/crypto/cmac/aes_128_d7",
     VOLEITH_SHIPSHAPE_REG_PARAMETRIC,
     "(key : byte[16], msg : byte[n]) -> (tag : byte[16])",
     0,
     SHIPSHAPE_REG_MAX_VECTOR_LEN,
     GRID(grid_cmac),
     2,
     {16, PARAM_LEN},
     16,
     1,
     0,
     cost_cmac_aes_128_d7,
     inl_cmac_aes_128_d7,
     1,
     0,
     {{VOLEITH_SS_SEL_INT, 0, 0}},
     NULL,
     NULL,
     NULL},
    {"stdlib/crypto/cmac/aes_256_d7",
     VOLEITH_SHIPSHAPE_REG_PARAMETRIC,
     "(key : byte[32], msg : byte[n]) -> (tag : byte[16])",
     0,
     SHIPSHAPE_REG_MAX_VECTOR_LEN,
     GRID(grid_cmac),
     2,
     {32, PARAM_LEN},
     16,
     1,
     0,
     cost_cmac_aes_256_d7,
     inl_cmac_aes_256_d7,
     1,
     0,
     {{VOLEITH_SS_SEL_INT, 0, 0}},
     NULL,
     NULL,
     NULL},
    {"stdlib/crypto/grostl/hash_256_d7",
     VOLEITH_SHIPSHAPE_REG_PARAMETRIC,
     "(msg : byte[n]) -> (out : byte[32])",
     0,
     SHIPSHAPE_REG_MAX_VECTOR_LEN,
     GRID(grid_grostl_256),
     1,
     {PARAM_LEN, 0},
     32,
     1,
     0,
     cost_grostl_256_d7,
     inl_grostl_256_d7,
     1,
     0,
     {{VOLEITH_SS_SEL_INT, 0, 0}},
     NULL,
     NULL,
     NULL},
    {"stdlib/crypto/grostl/hash_512_d7",
     VOLEITH_SHIPSHAPE_REG_PARAMETRIC,
     "(msg : byte[n]) -> (out : byte[64])",
     0,
     SHIPSHAPE_REG_MAX_VECTOR_LEN,
     GRID(grid_grostl_512),
     1,
     {PARAM_LEN, 0},
     64,
     1,
     0,
     cost_grostl_512_d7,
     inl_grostl_512_d7,
     1,
     0,
     {{VOLEITH_SS_SEL_INT, 0, 0}},
     NULL,
     NULL,
     NULL},
    /* ============================================================
     * Entries with selectors (the Shipshape spec 6.5, 7.2).
     * ============================================================ */
    {.fqn = "stdlib/crypto/kdf/ctr_cmac_aes_128_norm",
     .kind = VOLEITH_SHIPSHAPE_REG_PARAMETRIC,
     .signature = "[len](key : byte[16], fixed : byte[n]) -> (out : byte[len])",
     .param_min = 0,
     .param_max = SHIPSHAPE_REG_KDF_MAX_FIXED,
     .grid = grid_kdf,
     .grid_len = sizeof(grid_kdf) / sizeof(grid_kdf[0]),
     .n_inputs = 2,
     .in_len = {16, PARAM_LEN},
     .out_len = VOLEITH_SHIPSHAPE_REGISTRY_SEL_LEN(0),
     .out_is_vector = 1,
     .fixed_invs = 0,
     .cost = NULL,
     .inl = NULL,
     .introduced_version = 1,
     .n_sels = 1,
     .sels = {{VOLEITH_SS_SEL_INT, 1, SHIPSHAPE_REG_MAX_VECTOR_LEN}},
     .sel_grid = sel_grid_kdf,
     .inl_sel = inl_kdf_aes_128_norm,
     .cost_sel = cost_kdf_aes_128_norm},
    {.fqn = "stdlib/crypto/kdf/ctr_cmac_aes_256_norm",
     .kind = VOLEITH_SHIPSHAPE_REG_PARAMETRIC,
     .signature = "[len](key : byte[32], fixed : byte[n]) -> (out : byte[len])",
     .param_min = 0,
     .param_max = SHIPSHAPE_REG_KDF_MAX_FIXED,
     .grid = grid_kdf,
     .grid_len = sizeof(grid_kdf) / sizeof(grid_kdf[0]),
     .n_inputs = 2,
     .in_len = {32, PARAM_LEN},
     .out_len = VOLEITH_SHIPSHAPE_REGISTRY_SEL_LEN(0),
     .out_is_vector = 1,
     .fixed_invs = 0,
     .cost = NULL,
     .inl = NULL,
     .introduced_version = 1,
     .n_sels = 1,
     .sels = {{VOLEITH_SS_SEL_INT, 1, SHIPSHAPE_REG_MAX_VECTOR_LEN}},
     .sel_grid = sel_grid_kdf,
     .inl_sel = inl_kdf_aes_256_norm,
     .cost_sel = cost_kdf_aes_256_norm},
    {.fqn = "stdlib/crypto/kdf/ctr_cmac_aes_128_d7",
     .kind = VOLEITH_SHIPSHAPE_REG_PARAMETRIC,
     .signature = "[len](key : byte[16], fixed : byte[n]) -> (out : byte[len])",
     .param_min = 0,
     .param_max = SHIPSHAPE_REG_KDF_MAX_FIXED,
     .grid = grid_kdf,
     .grid_len = sizeof(grid_kdf) / sizeof(grid_kdf[0]),
     .n_inputs = 2,
     .in_len = {16, PARAM_LEN},
     .out_len = VOLEITH_SHIPSHAPE_REGISTRY_SEL_LEN(0),
     .out_is_vector = 1,
     .fixed_invs = 0,
     .cost = NULL,
     .inl = NULL,
     .introduced_version = 1,
     .n_sels = 1,
     .sels = {{VOLEITH_SS_SEL_INT, 1, SHIPSHAPE_REG_MAX_VECTOR_LEN}},
     .sel_grid = sel_grid_kdf,
     .inl_sel = inl_kdf_aes_128_d7,
     .cost_sel = cost_kdf_aes_128_d7},
    {.fqn = "stdlib/crypto/kdf/ctr_cmac_aes_256_d7",
     .kind = VOLEITH_SHIPSHAPE_REG_PARAMETRIC,
     .signature = "[len](key : byte[32], fixed : byte[n]) -> (out : byte[len])",
     .param_min = 0,
     .param_max = SHIPSHAPE_REG_KDF_MAX_FIXED,
     .grid = grid_kdf,
     .grid_len = sizeof(grid_kdf) / sizeof(grid_kdf[0]),
     .n_inputs = 2,
     .in_len = {32, PARAM_LEN},
     .out_len = VOLEITH_SHIPSHAPE_REGISTRY_SEL_LEN(0),
     .out_is_vector = 1,
     .fixed_invs = 0,
     .cost = NULL,
     .inl = NULL,
     .introduced_version = 1,
     .n_sels = 1,
     .sels = {{VOLEITH_SS_SEL_INT, 1, SHIPSHAPE_REG_MAX_VECTOR_LEN}},
     .sel_grid = sel_grid_kdf,
     .inl_sel = inl_kdf_aes_256_d7,
     .cost_sel = cost_kdf_aes_256_d7},
};

#define N_DESCRIPTORS (sizeof(DESCRIPTORS) / sizeof(DESCRIPTORS[0]))

/* ================================================================
 * Public accessors
 * ================================================================ */

size_t
voleith_shipshape_registry_descriptor_count(void)
{
    return N_DESCRIPTORS;
}

uint8_t
voleith_shipshape_registry_introduced_version(size_t idx)
{
    if (idx >= N_DESCRIPTORS)
        return 0;
    return DESCRIPTORS[idx].introduced_version;
}

int
voleith_shipshape_registry_descriptor(size_t idx, const char **fqn,
                                      voleith_shipshape_reg_kind_t *kind,
                                      const char **signature,
                                      uint32_t *param_min, uint32_t *param_max)
{
    if (idx >= N_DESCRIPTORS)
        return -1;
    if (fqn)
        *fqn = DESCRIPTORS[idx].fqn;
    if (kind)
        *kind = DESCRIPTORS[idx].kind;
    if (signature)
        *signature = DESCRIPTORS[idx].signature;
    if (param_min)
        *param_min = DESCRIPTORS[idx].param_min;
    if (param_max)
        *param_max = DESCRIPTORS[idx].param_max;
    return 0;
}

size_t
voleith_shipshape_registry_grid(size_t idx, uint32_t *out, size_t max)
{
    if (idx >= N_DESCRIPTORS)
        return 0;
    const shipshape_reg_descriptor_t *d = &DESCRIPTORS[idx];
    if (out) {
        size_t n = (d->grid_len < max) ? d->grid_len : max;
        for (size_t i = 0; i < n; i++)
            out[i] = d->grid[i];
    }
    return d->grid_len;
}

size_t
voleith_shipshape_registry_selectors(
    size_t idx, voleith_ss_sel_decl_t out[VOLEITH_SHIPSHAPE_REG_MAX_SELS])
{
    if (idx >= N_DESCRIPTORS)
        return 0;
    const shipshape_reg_descriptor_t *d = &DESCRIPTORS[idx];
    if (out)
        for (size_t i = 0; i < d->n_sels; i++)
            out[i] = d->sels[i];
    return d->n_sels;
}

const voleith_ss_sel_value_t *
voleith_shipshape_registry_grid_sel(size_t idx, size_t g)
{
    if (idx >= N_DESCRIPTORS)
        return NULL;
    const shipshape_reg_descriptor_t *d = &DESCRIPTORS[idx];
    if (d->n_sels == 0 || d->sel_grid == NULL || g >= d->grid_len)
        return NULL;
    return d->sel_grid + g * d->n_sels;
}

int
voleith_shipshape_registry_sel_check(size_t idx,
                                     const voleith_ss_sel_value_t *sel,
                                     size_t n)
{
    if (idx >= N_DESCRIPTORS)
        return -1;
    const shipshape_reg_descriptor_t *d = &DESCRIPTORS[idx];
    if (n != d->n_sels || (n > 0 && sel == NULL))
        return -1;
    for (size_t i = 0; i < n; i++) {
        if (sel[i].kind != d->sels[i].kind)
            return -1;
        if (sel[i].kind == VOLEITH_SS_SEL_BYTES && sel[i].value > 0 &&
            sel[i].bytes == NULL)
            return -1;
        if (sel[i].value < d->sels[i].min || sel[i].value > d->sels[i].max)
            return -2;
    }
    return 0;
}

int
voleith_shipshape_registry_signature(
    size_t idx, size_t *n_inputs,
    uint32_t in_len[VOLEITH_SHIPSHAPE_REGISTRY_MAX_INPUTS], uint32_t *out_len,
    int *out_is_vector)
{
    if (idx >= N_DESCRIPTORS)
        return -1;
    const shipshape_reg_descriptor_t *d = &DESCRIPTORS[idx];
    if (n_inputs)
        *n_inputs = d->n_inputs;
    if (in_len)
        for (size_t i = 0; i < VOLEITH_SHIPSHAPE_REGISTRY_MAX_INPUTS; i++)
            in_len[i] = d->in_len[i];
    if (out_len)
        *out_len = d->out_len;
    if (out_is_vector)
        *out_is_vector = d->out_is_vector;
    return 0;
}

int
voleith_shipshape_registry_cost(size_t idx, uint32_t param,
                                const voleith_ss_sel_value_t *sel,
                                size_t *blocks, size_t *invs)
{
    size_t b, v;

    if (idx >= N_DESCRIPTORS)
        return -1;
    const shipshape_reg_descriptor_t *d = &DESCRIPTORS[idx];
    if (d->n_sels > 0) {
        if (sel == NULL || d->cost_sel == NULL)
            return -1;
        d->cost_sel(param, sel, &b, &v);
    } else if (d->cost != NULL) {
        d->cost(param, &b, &v);
    } else {
        b = 1;
        v = d->fixed_invs;
    }
    if (blocks)
        *blocks = b;
    if (invs)
        *invs = v;
    return 0;
}

int
voleith_shipshape_registry_inline(size_t idx, voleith_gf8_circuit_t *c,
                                  const voleith_gf8_wire_id *in, uint32_t param,
                                  const voleith_ss_sel_value_t *sel,
                                  voleith_gf8_wire_id *out)
{
    if (idx >= N_DESCRIPTORS)
        return -1;
    const shipshape_reg_descriptor_t *d = &DESCRIPTORS[idx];
    if (d->n_sels > 0) {
        if (sel == NULL || d->inl_sel == NULL)
            return -1;
        return d->inl_sel(c, in, param, sel, out);
    }
    return d->inl(c, in, param, out);
}

voleith_gf8_circuit_t *
voleith_shipshape_registry_build_standalone(size_t idx, uint32_t param,
                                            const voleith_ss_sel_value_t *sel)
{
    voleith_gf8_circuit_t *c;
    voleith_gf8_wire_id *in, *out;
    size_t n_in = 0, n_out;
    int rc;

    if (idx >= N_DESCRIPTORS)
        return NULL;
    const shipshape_reg_descriptor_t *d = &DESCRIPTORS[idx];
    /* The selector rule of a call site (registry_call). */
    if (d->n_sels > 0 &&
        voleith_shipshape_registry_sel_check(idx, sel, d->n_sels) != 0)
        return NULL;
    for (size_t i = 0; i < d->n_inputs; i++)
        n_in += (d->in_len[i] == PARAM_LEN) ? param : d->in_len[i];
    n_out = d->out_len;
    if (VOLEITH_SHIPSHAPE_REGISTRY_IS_SEL_LEN(d->out_len))
        n_out = sel[VOLEITH_SHIPSHAPE_REGISTRY_SEL_LEN(0) - d->out_len].value;

    c = voleith_gf8_circuit_new();
    if (c == NULL)
        return NULL;
    in = calloc(n_in ? n_in : 1, sizeof(*in));
    out = calloc(n_out ? n_out : 1, sizeof(*out));
    if (in == NULL || out == NULL) {
        free(in);
        free(out);
        voleith_gf8_circuit_free(c);
        return NULL;
    }
    for (size_t i = 0; i < n_in; i++)
        in[i] = voleith_gf8_add_witness(c);
    rc = voleith_shipshape_registry_inline(idx, c, in, param, sel, out);
    free(in);
    free(out);
    if (rc != 0) {
        voleith_gf8_circuit_free(c);
        return NULL;
    }
    return c;
}

int
voleith_shipshape_registry_body_hash(
    size_t idx, uint32_t param, const voleith_ss_sel_value_t *sel,
    uint8_t out[VOLEITH_SHIPSHAPE_REGISTRY_BODY_HASH_BYTES])
{
    voleith_gf8_circuit_t *c =
        voleith_shipshape_registry_build_standalone(idx, param, sel);
    if (c == NULL)
        return -1;
    int rc = voleith_gf8_circuit_fingerprint(c, out);
    voleith_gf8_circuit_free(c);
    return rc;
}

/* ================================================================
 * Hash-parametric descriptors (REG_HASH_PARAM).
 *
 * Six entries: merkle/path_secret, indexed_merkle/nonmember_secret,
 * ring_sig/v1, node_hash/leaf, node_hash/inode, merkle/path_from_leaf.
 * Each admits all node-hash type ids (all_type_ids) and carries a
 * multi-dimensional parameter grid whose body hashes are frozen by the
 * regenerated parsers/shipshape_registry_table.c.
 * ================================================================ */

/* ---- fn-pointer typedefs for the hash-parametric inliner/cost ---- */

typedef int (*ss_reg_hash_inline_fn)(voleith_gf8_circuit_t *,
                                     const voleith_node_hash_vt *,
                                     const uint32_t *,
                                     const voleith_gf8_wire_id *,
                                     voleith_gf8_wire_id *);

typedef void (*ss_reg_hash_cost_fn)(const voleith_node_hash_vt *,
                                    const uint32_t *, size_t *, size_t *);

/* ---- grid point type: (type_id, params[]) ---- */

typedef struct {
    uint16_t type_id;
    uint32_t params[VOLEITH_SHIPSHAPE_REG_MAX_PARAMS];
    uint8_t n_params;
} ss_reg_hash_grid_pt_t;

/* ---- live descriptor struct (mirrors shipshape_reg_descriptor_t) ---- */

typedef struct {
    const char *fqn;
    const char *signature;
    const uint16_t *types;
    size_t n_types;
    uint8_t n_params;
    uint8_t depth_param;
    uint8_t leaf_param;
    uint32_t param_min[VOLEITH_SHIPSHAPE_REG_MAX_PARAMS];
    uint32_t param_max[VOLEITH_SHIPSHAPE_REG_MAX_PARAMS];
    uint8_t n_inputs;
    voleith_ss_arglen_t in[VOLEITH_SHIPSHAPE_REGISTRY_MAX_INPUTS];
    uint8_t out_is_node_vec;
    const ss_reg_hash_grid_pt_t *grid;
    size_t grid_len;
    ss_reg_hash_inline_fn inl;
    ss_reg_hash_cost_fn cost;
    uint8_t introduced_version; /* min stdlib version (crypto-vN) */
    voleith_ss_leaf_rule_t leaf_rule;
} ss_reg_hash_descriptor_t;

/* ---- param-index constants per entry ---- */

/* merkle/path_secret: params[0]=depth, params[1]=L */
#define PSEC_DEPTH 0
#define PSEC_L 1

/* indexed_merkle/nonmember_secret: params[0]=tb, params[1]=ib, params[2]=depth */
#define IDX_TB 0
#define IDX_IB 1
#define IDX_DEPTH 2

/* ring_sig/v1: params[0]=skb, params[1]=depth */
#define RS_SKB 0
#define RS_DEPTH 1

/* node_hash/leaf: params[0]=L.  node_hash/inode has no parameters. */
#define NHL_L 0

/* merkle/path_from_leaf: params[0]=depth */
#define PFL_DEPTH 0

/* ---- the 16 type ids admitted by every hash-parametric entry ---- */

static const uint16_t all_type_ids[] = {
    VOLEITH_SHIPSHAPE_NHT_AES_DM_NORM,
    VOLEITH_SHIPSHAPE_NHT_AES_DM_D7,
    VOLEITH_SHIPSHAPE_NHT_HIROSE_NORM,
    VOLEITH_SHIPSHAPE_NHT_HIROSE_D7,
    VOLEITH_SHIPSHAPE_NHT_HIROSE_FIXED_32_NORM,
    VOLEITH_SHIPSHAPE_NHT_HIROSE_FIXED_32_D7,
    VOLEITH_SHIPSHAPE_NHT_HIROSE_FIXED_96_NORM,
    VOLEITH_SHIPSHAPE_NHT_HIROSE_FIXED_96_D7,
    VOLEITH_SHIPSHAPE_NHT_GROSTL_256_FIXED_NORM,
    VOLEITH_SHIPSHAPE_NHT_GROSTL_256_FIXED_D7,
    VOLEITH_SHIPSHAPE_NHT_GROSTL_512_FIXED_NORM,
    VOLEITH_SHIPSHAPE_NHT_GROSTL_512_FIXED_D7,
    VOLEITH_SHIPSHAPE_NHT_GROSTL_256_FIXED_128_NORM,
    VOLEITH_SHIPSHAPE_NHT_GROSTL_256_FIXED_128_D7,
    VOLEITH_SHIPSHAPE_NHT_GROSTL_512_FIXED_256_NORM,
    VOLEITH_SHIPSHAPE_NHT_GROSTL_512_FIXED_256_D7,
};

/* ================================================================
 * Body inliners
 * ================================================================ */

/*
 * merkle/path_secret: in = leaf[L] | siblings[depth*node] | dirs[depth]
 * Outputs: root[node].
 */
static int
inl_merkle_path_secret(voleith_gf8_circuit_t *c, const voleith_node_hash_vt *vt,
                       const uint32_t *p, const voleith_gf8_wire_id *in,
                       voleith_gf8_wire_id *out)
{
    size_t node;
    uint32_t L, depth;
    const voleith_gf8_wire_id *leaf, *sib, *dirs;

    node = vt->node_bytes;
    L = p[PSEC_L];
    depth = p[PSEC_DEPTH];
    leaf = in;
    sib = in + L;
    dirs = in + L + (size_t)depth * node;
    return voleith_merkle_vt_gf8_path_circuit_secret_dir(
        c, vt, L > 0 ? leaf : NULL, L, sib, dirs, depth, out);
}

/*
 * indexed_merkle/nonmember_secret:
 * in = target[tb] | low[tb] | hi[tb] | nidx[ib] |
 *      siblings[depth*node] | dirs[depth] | root_in[node]
 * (low=low_value, hi=low_next).  No outputs: asserts root internally.
 */
static int
inl_indexed_nonmember_secret(voleith_gf8_circuit_t *c,
                             const voleith_node_hash_vt *vt, const uint32_t *p,
                             const voleith_gf8_wire_id *in,
                             voleith_gf8_wire_id *out)
{
    size_t node, k;
    uint32_t tb, ib, depth;
    const voleith_gf8_wire_id *target, *low, *hi, *nidx, *sib, *dirs, *root_in;
    voleith_gf8_wire_id computed[VOLEITH_MERKLE_VT_MAX_NODE_BYTES];
    int rc;

    node = vt->node_bytes;
    tb = p[IDX_TB];
    ib = p[IDX_IB];
    depth = p[IDX_DEPTH];
    target = in;
    low = target + tb;
    hi = low + tb;
    nidx = hi + tb;
    sib = nidx + ib;
    dirs = sib + (size_t)depth * node;
    root_in = dirs + depth;
    rc = voleith_merkle_vt_gf8_indexed_nonmember_circuit_secret_dir(
        c, vt, target, tb, low, hi, nidx, ib, sib, dirs, depth, computed);
    if (rc != 0)
        return rc;
    for (k = 0; k < node; k++)
        voleith_gf8_assert_equal(c, computed[k], root_in[k]);
    (void)out;
    return 0;
}

/*
 * ring_sig/v1: in = sk[skb] | dirs[depth] | siblings[depth*node] | root_in[node]
 * No outputs: asserts root internally.
 */
static int
inl_ring_sig_v1(voleith_gf8_circuit_t *c, const voleith_node_hash_vt *vt,
                const uint32_t *p, const voleith_gf8_wire_id *in,
                voleith_gf8_wire_id *out)
{
    size_t node, k;
    uint32_t skb, depth;
    const voleith_gf8_wire_id *sk, *dirs, *sib, *root_in;
    voleith_gf8_wire_id leaf_node[VOLEITH_MERKLE_VT_MAX_NODE_BYTES];
    voleith_gf8_wire_id computed[VOLEITH_MERKLE_VT_MAX_NODE_BYTES];
    int rc;

    node = vt->node_bytes;
    skb = p[RS_SKB];
    depth = p[RS_DEPTH];
    sk = in;
    dirs = sk + skb;
    sib = dirs + depth;
    root_in = sib + (size_t)depth * node;
    vt->leaf_circuit(c, skb > 0 ? sk : NULL, skb, leaf_node);
    rc = voleith_merkle_vt_gf8_path_from_leaf_node_secret_dir(
        c, vt, leaf_node, sib, dirs, depth, computed);
    if (rc != 0)
        return rc;
    for (k = 0; k < node; k++)
        voleith_gf8_assert_equal(c, computed[k], root_in[k]);
    (void)out;
    return 0;
}

/*
 * node_hash/leaf: in = data[L].  Outputs: node[node].
 * The body is the vt's leaf circuit.
 */
static int
inl_node_hash_leaf(voleith_gf8_circuit_t *c, const voleith_node_hash_vt *vt,
                   const uint32_t *p, const voleith_gf8_wire_id *in,
                   voleith_gf8_wire_id *out)
{
    uint32_t L;

    L = p[NHL_L];
    vt->leaf_circuit(c, L > 0 ? in : NULL, L, out);
    return 0;
}

/*
 * node_hash/inode: in = left[node] | right[node].  Outputs: node[node].
 * The body is the vt's inode circuit.
 */
static int
inl_node_hash_inode(voleith_gf8_circuit_t *c, const voleith_node_hash_vt *vt,
                    const uint32_t *p, const voleith_gf8_wire_id *in,
                    voleith_gf8_wire_id *out)
{
    (void)p;
    vt->inode_circuit(c, in, in + vt->node_bytes, out);
    return 0;
}

/*
 * merkle/path_from_leaf:
 * in = leaf_node[node] | siblings[depth*node] | dirs[depth]
 * Outputs: root[node].  The leaf is not hashed here: leaf_node is a node
 * value the caller computed (for example with node_hash/leaf).
 */
static int
inl_merkle_path_from_leaf(voleith_gf8_circuit_t *c,
                          const voleith_node_hash_vt *vt, const uint32_t *p,
                          const voleith_gf8_wire_id *in,
                          voleith_gf8_wire_id *out)
{
    size_t node;
    uint32_t depth;
    const voleith_gf8_wire_id *leaf_node, *sib, *dirs;

    node = vt->node_bytes;
    depth = p[PFL_DEPTH];
    leaf_node = in;
    sib = leaf_node + node;
    dirs = sib + (size_t)depth * node;
    return voleith_merkle_vt_gf8_path_from_leaf_node_secret_dir(
        c, vt, leaf_node, sib, dirs, depth, out);
}

/* ================================================================
 * Cost functions
 * ================================================================ */

static void
cost_merkle_path_secret(const voleith_node_hash_vt *vt, const uint32_t *p,
                        size_t *blocks, size_t *invs)
{
    *blocks = (size_t)1 + p[PSEC_DEPTH];
    *invs = vt->leaf_invin_bytes(p[PSEC_L]) +
            (size_t)p[PSEC_DEPTH] * vt->inode_invin_bytes();
}

/* indexed: leaf record is low_value || low_next || next_index = 2*tb + ib */
static void
cost_indexed_nonmember_secret(const voleith_node_hash_vt *vt, const uint32_t *p,
                              size_t *blocks, size_t *invs)
{
    *blocks = (size_t)1 + p[IDX_DEPTH];
    *invs = vt->leaf_invin_bytes((size_t)2 * p[IDX_TB] + p[IDX_IB]) +
            (size_t)p[IDX_DEPTH] * vt->inode_invin_bytes();
}

static void
cost_ring_sig_v1(const voleith_node_hash_vt *vt, const uint32_t *p,
                 size_t *blocks, size_t *invs)
{
    *blocks = (size_t)1 + p[RS_DEPTH];
    *invs = vt->leaf_invin_bytes(p[RS_SKB]) +
            (size_t)p[RS_DEPTH] * vt->inode_invin_bytes();
}

static void
cost_node_hash_leaf(const voleith_node_hash_vt *vt, const uint32_t *p,
                    size_t *blocks, size_t *invs)
{
    *blocks = 1;
    *invs = vt->leaf_invin_bytes(p[NHL_L]);
}

static void
cost_node_hash_inode(const voleith_node_hash_vt *vt, const uint32_t *p,
                     size_t *blocks, size_t *invs)
{
    (void)p;
    *blocks = 1;
    *invs = vt->inode_invin_bytes();
}

static void
cost_merkle_path_from_leaf(const voleith_node_hash_vt *vt, const uint32_t *p,
                           size_t *blocks, size_t *invs)
{
    *blocks = p[PFL_DEPTH];
    *invs = (size_t)p[PFL_DEPTH] * vt->inode_invin_bytes();
}

/* ================================================================
 * Freeze grids (representative points).
 *
 * Each grid entry is (type_id, params[n_params]); every hash appears in
 * its norm and its d7 form with the same points.
 *
 *   hash                  node  leaf rule of the vt
 *   aes_dm                16    variable
 *   hirose                32    variable
 *   hirose_fixed_32       32    fixed 32, capacity 32
 *   hirose_fixed_96       32    fixed 32, capacity 96
 *   grostl_256_fixed      32    fixed 32, capacity 64
 *   grostl_512_fixed      64    fixed 64, capacity 128
 *   grostl_256_fixed_128  32    fixed 32, capacity 128
 *   grostl_512_fixed_256  64    fixed 64, capacity 256
 *
 * merkle/path_secret params: [depth, L].
 *   Variable leaf: depth in {2, 8}, L in {0, node}.
 *   Fixed leaf: {2, fixed}, {2, capacity} when it differs, {8, fixed}.
 * indexed_merkle/nonmember_secret params: [tb, ib, depth]; the leaf record
 *   is 2*tb + ib.  Variable leaf: {8, 8, 2}, {8, 8, 8}.  Fixed leaf: ib = 8
 *   and tb chosen so the record is the fixed width (depth 2 and 8) and the
 *   capacity (depth 2) when it differs.
 * ring_sig/v1 params: [skb, depth]; skb = the fixed width, or node for a
 *   variable leaf; depth in {2, 8}.
 * node_hash/leaf params: [L]; L in {0, node} for a variable leaf, the fixed
 *   width and the capacity otherwise.
 * node_hash/inode: no parameters, one point per type.
 * merkle/path_from_leaf params: [depth]; depth in {2, 8}.
 * All grids stay within the freeze tool's MAX_HASH_GRID (64).
 * ================================================================ */

#define GHASH_GRID(arr) (arr), (sizeof(arr) / sizeof((arr)[0]))

/* merkle/path_secret grid: params = {depth, L}. */
static const ss_reg_hash_grid_pt_t grid_merkle_path[] = {
    /* aes_dm (node=16, variable leaf) */
    {VOLEITH_SHIPSHAPE_NHT_AES_DM_NORM, {2, 0}, 2},
    {VOLEITH_SHIPSHAPE_NHT_AES_DM_NORM, {2, 16}, 2},
    {VOLEITH_SHIPSHAPE_NHT_AES_DM_NORM, {8, 0}, 2},
    {VOLEITH_SHIPSHAPE_NHT_AES_DM_NORM, {8, 16}, 2},
    {VOLEITH_SHIPSHAPE_NHT_AES_DM_D7, {2, 0}, 2},
    {VOLEITH_SHIPSHAPE_NHT_AES_DM_D7, {2, 16}, 2},
    {VOLEITH_SHIPSHAPE_NHT_AES_DM_D7, {8, 0}, 2},
    {VOLEITH_SHIPSHAPE_NHT_AES_DM_D7, {8, 16}, 2},
    /* hirose (node=32, variable leaf) */
    {VOLEITH_SHIPSHAPE_NHT_HIROSE_NORM, {2, 0}, 2},
    {VOLEITH_SHIPSHAPE_NHT_HIROSE_NORM, {2, 32}, 2},
    {VOLEITH_SHIPSHAPE_NHT_HIROSE_NORM, {8, 0}, 2},
    {VOLEITH_SHIPSHAPE_NHT_HIROSE_NORM, {8, 32}, 2},
    {VOLEITH_SHIPSHAPE_NHT_HIROSE_D7, {2, 0}, 2},
    {VOLEITH_SHIPSHAPE_NHT_HIROSE_D7, {2, 32}, 2},
    {VOLEITH_SHIPSHAPE_NHT_HIROSE_D7, {8, 0}, 2},
    {VOLEITH_SHIPSHAPE_NHT_HIROSE_D7, {8, 32}, 2},
    /* hirose_fixed_32 (node=32, leaf 32, capacity 32) */
    {VOLEITH_SHIPSHAPE_NHT_HIROSE_FIXED_32_NORM, {2, 32}, 2},
    {VOLEITH_SHIPSHAPE_NHT_HIROSE_FIXED_32_NORM, {8, 32}, 2},
    {VOLEITH_SHIPSHAPE_NHT_HIROSE_FIXED_32_D7, {2, 32}, 2},
    {VOLEITH_SHIPSHAPE_NHT_HIROSE_FIXED_32_D7, {8, 32}, 2},
    /* hirose_fixed_96 (node=32, leaf 32, capacity 96) */
    {VOLEITH_SHIPSHAPE_NHT_HIROSE_FIXED_96_NORM, {2, 32}, 2},
    {VOLEITH_SHIPSHAPE_NHT_HIROSE_FIXED_96_NORM, {2, 96}, 2},
    {VOLEITH_SHIPSHAPE_NHT_HIROSE_FIXED_96_NORM, {8, 32}, 2},
    {VOLEITH_SHIPSHAPE_NHT_HIROSE_FIXED_96_D7, {2, 32}, 2},
    {VOLEITH_SHIPSHAPE_NHT_HIROSE_FIXED_96_D7, {2, 96}, 2},
    {VOLEITH_SHIPSHAPE_NHT_HIROSE_FIXED_96_D7, {8, 32}, 2},
    /* grostl_256_fixed (node=32, leaf 32, capacity 64) */
    {VOLEITH_SHIPSHAPE_NHT_GROSTL_256_FIXED_NORM, {2, 32}, 2},
    {VOLEITH_SHIPSHAPE_NHT_GROSTL_256_FIXED_NORM, {2, 64}, 2},
    {VOLEITH_SHIPSHAPE_NHT_GROSTL_256_FIXED_NORM, {8, 32}, 2},
    {VOLEITH_SHIPSHAPE_NHT_GROSTL_256_FIXED_D7, {2, 32}, 2},
    {VOLEITH_SHIPSHAPE_NHT_GROSTL_256_FIXED_D7, {2, 64}, 2},
    {VOLEITH_SHIPSHAPE_NHT_GROSTL_256_FIXED_D7, {8, 32}, 2},
    /* grostl_512_fixed (node=64, leaf 64, capacity 128) */
    {VOLEITH_SHIPSHAPE_NHT_GROSTL_512_FIXED_NORM, {2, 64}, 2},
    {VOLEITH_SHIPSHAPE_NHT_GROSTL_512_FIXED_NORM, {2, 128}, 2},
    {VOLEITH_SHIPSHAPE_NHT_GROSTL_512_FIXED_NORM, {8, 64}, 2},
    {VOLEITH_SHIPSHAPE_NHT_GROSTL_512_FIXED_D7, {2, 64}, 2},
    {VOLEITH_SHIPSHAPE_NHT_GROSTL_512_FIXED_D7, {2, 128}, 2},
    {VOLEITH_SHIPSHAPE_NHT_GROSTL_512_FIXED_D7, {8, 64}, 2},
    /* grostl_256_fixed_128 (node=32, leaf 32, capacity 128) */
    {VOLEITH_SHIPSHAPE_NHT_GROSTL_256_FIXED_128_NORM, {2, 32}, 2},
    {VOLEITH_SHIPSHAPE_NHT_GROSTL_256_FIXED_128_NORM, {2, 128}, 2},
    {VOLEITH_SHIPSHAPE_NHT_GROSTL_256_FIXED_128_NORM, {8, 32}, 2},
    {VOLEITH_SHIPSHAPE_NHT_GROSTL_256_FIXED_128_D7, {2, 32}, 2},
    {VOLEITH_SHIPSHAPE_NHT_GROSTL_256_FIXED_128_D7, {2, 128}, 2},
    {VOLEITH_SHIPSHAPE_NHT_GROSTL_256_FIXED_128_D7, {8, 32}, 2},
    /* grostl_512_fixed_256 (node=64, leaf 64, capacity 256) */
    {VOLEITH_SHIPSHAPE_NHT_GROSTL_512_FIXED_256_NORM, {2, 64}, 2},
    {VOLEITH_SHIPSHAPE_NHT_GROSTL_512_FIXED_256_NORM, {2, 256}, 2},
    {VOLEITH_SHIPSHAPE_NHT_GROSTL_512_FIXED_256_NORM, {8, 64}, 2},
    {VOLEITH_SHIPSHAPE_NHT_GROSTL_512_FIXED_256_D7, {2, 64}, 2},
    {VOLEITH_SHIPSHAPE_NHT_GROSTL_512_FIXED_256_D7, {2, 256}, 2},
    {VOLEITH_SHIPSHAPE_NHT_GROSTL_512_FIXED_256_D7, {8, 64}, 2},
};

/* indexed_merkle/nonmember_secret grid: params = {tb, ib, depth}. */
static const ss_reg_hash_grid_pt_t grid_indexed_nonmember[] = {
    /* aes_dm (node=16, variable leaf) */
    {VOLEITH_SHIPSHAPE_NHT_AES_DM_NORM, {8, 8, 2}, 3},
    {VOLEITH_SHIPSHAPE_NHT_AES_DM_NORM, {8, 8, 8}, 3},
    {VOLEITH_SHIPSHAPE_NHT_AES_DM_D7, {8, 8, 2}, 3},
    {VOLEITH_SHIPSHAPE_NHT_AES_DM_D7, {8, 8, 8}, 3},
    /* hirose (node=32, variable leaf) */
    {VOLEITH_SHIPSHAPE_NHT_HIROSE_NORM, {8, 8, 2}, 3},
    {VOLEITH_SHIPSHAPE_NHT_HIROSE_NORM, {8, 8, 8}, 3},
    {VOLEITH_SHIPSHAPE_NHT_HIROSE_D7, {8, 8, 2}, 3},
    {VOLEITH_SHIPSHAPE_NHT_HIROSE_D7, {8, 8, 8}, 3},
    /* hirose_fixed_32 (node=32, leaf 32, capacity 32) */
    {VOLEITH_SHIPSHAPE_NHT_HIROSE_FIXED_32_NORM, {12, 8, 2}, 3},
    {VOLEITH_SHIPSHAPE_NHT_HIROSE_FIXED_32_NORM, {12, 8, 8}, 3},
    {VOLEITH_SHIPSHAPE_NHT_HIROSE_FIXED_32_D7, {12, 8, 2}, 3},
    {VOLEITH_SHIPSHAPE_NHT_HIROSE_FIXED_32_D7, {12, 8, 8}, 3},
    /* hirose_fixed_96 (node=32, leaf 32, capacity 96) */
    {VOLEITH_SHIPSHAPE_NHT_HIROSE_FIXED_96_NORM, {12, 8, 2}, 3},
    {VOLEITH_SHIPSHAPE_NHT_HIROSE_FIXED_96_NORM, {44, 8, 2}, 3},
    {VOLEITH_SHIPSHAPE_NHT_HIROSE_FIXED_96_NORM, {12, 8, 8}, 3},
    {VOLEITH_SHIPSHAPE_NHT_HIROSE_FIXED_96_D7, {12, 8, 2}, 3},
    {VOLEITH_SHIPSHAPE_NHT_HIROSE_FIXED_96_D7, {44, 8, 2}, 3},
    {VOLEITH_SHIPSHAPE_NHT_HIROSE_FIXED_96_D7, {12, 8, 8}, 3},
    /* grostl_256_fixed (node=32, leaf 32, capacity 64) */
    {VOLEITH_SHIPSHAPE_NHT_GROSTL_256_FIXED_NORM, {12, 8, 2}, 3},
    {VOLEITH_SHIPSHAPE_NHT_GROSTL_256_FIXED_NORM, {28, 8, 2}, 3},
    {VOLEITH_SHIPSHAPE_NHT_GROSTL_256_FIXED_NORM, {12, 8, 8}, 3},
    {VOLEITH_SHIPSHAPE_NHT_GROSTL_256_FIXED_D7, {12, 8, 2}, 3},
    {VOLEITH_SHIPSHAPE_NHT_GROSTL_256_FIXED_D7, {28, 8, 2}, 3},
    {VOLEITH_SHIPSHAPE_NHT_GROSTL_256_FIXED_D7, {12, 8, 8}, 3},
    /* grostl_512_fixed (node=64, leaf 64, capacity 128) */
    {VOLEITH_SHIPSHAPE_NHT_GROSTL_512_FIXED_NORM, {28, 8, 2}, 3},
    {VOLEITH_SHIPSHAPE_NHT_GROSTL_512_FIXED_NORM, {60, 8, 2}, 3},
    {VOLEITH_SHIPSHAPE_NHT_GROSTL_512_FIXED_NORM, {28, 8, 8}, 3},
    {VOLEITH_SHIPSHAPE_NHT_GROSTL_512_FIXED_D7, {28, 8, 2}, 3},
    {VOLEITH_SHIPSHAPE_NHT_GROSTL_512_FIXED_D7, {60, 8, 2}, 3},
    {VOLEITH_SHIPSHAPE_NHT_GROSTL_512_FIXED_D7, {28, 8, 8}, 3},
    /* grostl_256_fixed_128 (node=32, leaf 32, capacity 128) */
    {VOLEITH_SHIPSHAPE_NHT_GROSTL_256_FIXED_128_NORM, {12, 8, 2}, 3},
    {VOLEITH_SHIPSHAPE_NHT_GROSTL_256_FIXED_128_NORM, {60, 8, 2}, 3},
    {VOLEITH_SHIPSHAPE_NHT_GROSTL_256_FIXED_128_NORM, {12, 8, 8}, 3},
    {VOLEITH_SHIPSHAPE_NHT_GROSTL_256_FIXED_128_D7, {12, 8, 2}, 3},
    {VOLEITH_SHIPSHAPE_NHT_GROSTL_256_FIXED_128_D7, {60, 8, 2}, 3},
    {VOLEITH_SHIPSHAPE_NHT_GROSTL_256_FIXED_128_D7, {12, 8, 8}, 3},
    /* grostl_512_fixed_256 (node=64, leaf 64, capacity 256) */
    {VOLEITH_SHIPSHAPE_NHT_GROSTL_512_FIXED_256_NORM, {28, 8, 2}, 3},
    {VOLEITH_SHIPSHAPE_NHT_GROSTL_512_FIXED_256_NORM, {124, 8, 2}, 3},
    {VOLEITH_SHIPSHAPE_NHT_GROSTL_512_FIXED_256_NORM, {28, 8, 8}, 3},
    {VOLEITH_SHIPSHAPE_NHT_GROSTL_512_FIXED_256_D7, {28, 8, 2}, 3},
    {VOLEITH_SHIPSHAPE_NHT_GROSTL_512_FIXED_256_D7, {124, 8, 2}, 3},
    {VOLEITH_SHIPSHAPE_NHT_GROSTL_512_FIXED_256_D7, {28, 8, 8}, 3},
};

/* ring_sig/v1 grid: params = {skb, depth}. */
static const ss_reg_hash_grid_pt_t grid_ring_sig[] = {
    /* aes_dm (node=16, variable leaf) */
    {VOLEITH_SHIPSHAPE_NHT_AES_DM_NORM, {16, 2}, 2},
    {VOLEITH_SHIPSHAPE_NHT_AES_DM_NORM, {16, 8}, 2},
    {VOLEITH_SHIPSHAPE_NHT_AES_DM_D7, {16, 2}, 2},
    {VOLEITH_SHIPSHAPE_NHT_AES_DM_D7, {16, 8}, 2},
    /* hirose (node=32, variable leaf) */
    {VOLEITH_SHIPSHAPE_NHT_HIROSE_NORM, {32, 2}, 2},
    {VOLEITH_SHIPSHAPE_NHT_HIROSE_NORM, {32, 8}, 2},
    {VOLEITH_SHIPSHAPE_NHT_HIROSE_D7, {32, 2}, 2},
    {VOLEITH_SHIPSHAPE_NHT_HIROSE_D7, {32, 8}, 2},
    /* hirose_fixed_32 (node=32, leaf 32, capacity 32) */
    {VOLEITH_SHIPSHAPE_NHT_HIROSE_FIXED_32_NORM, {32, 2}, 2},
    {VOLEITH_SHIPSHAPE_NHT_HIROSE_FIXED_32_NORM, {32, 8}, 2},
    {VOLEITH_SHIPSHAPE_NHT_HIROSE_FIXED_32_D7, {32, 2}, 2},
    {VOLEITH_SHIPSHAPE_NHT_HIROSE_FIXED_32_D7, {32, 8}, 2},
    /* hirose_fixed_96 (node=32, leaf 32, capacity 96) */
    {VOLEITH_SHIPSHAPE_NHT_HIROSE_FIXED_96_NORM, {32, 2}, 2},
    {VOLEITH_SHIPSHAPE_NHT_HIROSE_FIXED_96_NORM, {32, 8}, 2},
    {VOLEITH_SHIPSHAPE_NHT_HIROSE_FIXED_96_D7, {32, 2}, 2},
    {VOLEITH_SHIPSHAPE_NHT_HIROSE_FIXED_96_D7, {32, 8}, 2},
    /* grostl_256_fixed (node=32, leaf 32, capacity 64) */
    {VOLEITH_SHIPSHAPE_NHT_GROSTL_256_FIXED_NORM, {32, 2}, 2},
    {VOLEITH_SHIPSHAPE_NHT_GROSTL_256_FIXED_NORM, {32, 8}, 2},
    {VOLEITH_SHIPSHAPE_NHT_GROSTL_256_FIXED_D7, {32, 2}, 2},
    {VOLEITH_SHIPSHAPE_NHT_GROSTL_256_FIXED_D7, {32, 8}, 2},
    /* grostl_512_fixed (node=64, leaf 64, capacity 128) */
    {VOLEITH_SHIPSHAPE_NHT_GROSTL_512_FIXED_NORM, {64, 2}, 2},
    {VOLEITH_SHIPSHAPE_NHT_GROSTL_512_FIXED_NORM, {64, 8}, 2},
    {VOLEITH_SHIPSHAPE_NHT_GROSTL_512_FIXED_D7, {64, 2}, 2},
    {VOLEITH_SHIPSHAPE_NHT_GROSTL_512_FIXED_D7, {64, 8}, 2},
    /* grostl_256_fixed_128 (node=32, leaf 32, capacity 128) */
    {VOLEITH_SHIPSHAPE_NHT_GROSTL_256_FIXED_128_NORM, {32, 2}, 2},
    {VOLEITH_SHIPSHAPE_NHT_GROSTL_256_FIXED_128_NORM, {32, 8}, 2},
    {VOLEITH_SHIPSHAPE_NHT_GROSTL_256_FIXED_128_D7, {32, 2}, 2},
    {VOLEITH_SHIPSHAPE_NHT_GROSTL_256_FIXED_128_D7, {32, 8}, 2},
    /* grostl_512_fixed_256 (node=64, leaf 64, capacity 256) */
    {VOLEITH_SHIPSHAPE_NHT_GROSTL_512_FIXED_256_NORM, {64, 2}, 2},
    {VOLEITH_SHIPSHAPE_NHT_GROSTL_512_FIXED_256_NORM, {64, 8}, 2},
    {VOLEITH_SHIPSHAPE_NHT_GROSTL_512_FIXED_256_D7, {64, 2}, 2},
    {VOLEITH_SHIPSHAPE_NHT_GROSTL_512_FIXED_256_D7, {64, 8}, 2},
};

/* node_hash/leaf grid: params = {L}. */
static const ss_reg_hash_grid_pt_t grid_node_hash_leaf[] = {
    /* aes_dm (node=16, variable leaf) */
    {VOLEITH_SHIPSHAPE_NHT_AES_DM_NORM, {0}, 1},
    {VOLEITH_SHIPSHAPE_NHT_AES_DM_NORM, {16}, 1},
    {VOLEITH_SHIPSHAPE_NHT_AES_DM_D7, {0}, 1},
    {VOLEITH_SHIPSHAPE_NHT_AES_DM_D7, {16}, 1},
    /* hirose (node=32, variable leaf) */
    {VOLEITH_SHIPSHAPE_NHT_HIROSE_NORM, {0}, 1},
    {VOLEITH_SHIPSHAPE_NHT_HIROSE_NORM, {32}, 1},
    {VOLEITH_SHIPSHAPE_NHT_HIROSE_D7, {0}, 1},
    {VOLEITH_SHIPSHAPE_NHT_HIROSE_D7, {32}, 1},
    /* hirose_fixed_32 (node=32, leaf 32, capacity 32) */
    {VOLEITH_SHIPSHAPE_NHT_HIROSE_FIXED_32_NORM, {32}, 1},
    {VOLEITH_SHIPSHAPE_NHT_HIROSE_FIXED_32_D7, {32}, 1},
    /* hirose_fixed_96 (node=32, leaf 32, capacity 96) */
    {VOLEITH_SHIPSHAPE_NHT_HIROSE_FIXED_96_NORM, {32}, 1},
    {VOLEITH_SHIPSHAPE_NHT_HIROSE_FIXED_96_NORM, {96}, 1},
    {VOLEITH_SHIPSHAPE_NHT_HIROSE_FIXED_96_D7, {32}, 1},
    {VOLEITH_SHIPSHAPE_NHT_HIROSE_FIXED_96_D7, {96}, 1},
    /* grostl_256_fixed (node=32, leaf 32, capacity 64) */
    {VOLEITH_SHIPSHAPE_NHT_GROSTL_256_FIXED_NORM, {32}, 1},
    {VOLEITH_SHIPSHAPE_NHT_GROSTL_256_FIXED_NORM, {64}, 1},
    {VOLEITH_SHIPSHAPE_NHT_GROSTL_256_FIXED_D7, {32}, 1},
    {VOLEITH_SHIPSHAPE_NHT_GROSTL_256_FIXED_D7, {64}, 1},
    /* grostl_512_fixed (node=64, leaf 64, capacity 128) */
    {VOLEITH_SHIPSHAPE_NHT_GROSTL_512_FIXED_NORM, {64}, 1},
    {VOLEITH_SHIPSHAPE_NHT_GROSTL_512_FIXED_NORM, {128}, 1},
    {VOLEITH_SHIPSHAPE_NHT_GROSTL_512_FIXED_D7, {64}, 1},
    {VOLEITH_SHIPSHAPE_NHT_GROSTL_512_FIXED_D7, {128}, 1},
    /* grostl_256_fixed_128 (node=32, leaf 32, capacity 128) */
    {VOLEITH_SHIPSHAPE_NHT_GROSTL_256_FIXED_128_NORM, {32}, 1},
    {VOLEITH_SHIPSHAPE_NHT_GROSTL_256_FIXED_128_NORM, {128}, 1},
    {VOLEITH_SHIPSHAPE_NHT_GROSTL_256_FIXED_128_D7, {32}, 1},
    {VOLEITH_SHIPSHAPE_NHT_GROSTL_256_FIXED_128_D7, {128}, 1},
    /* grostl_512_fixed_256 (node=64, leaf 64, capacity 256) */
    {VOLEITH_SHIPSHAPE_NHT_GROSTL_512_FIXED_256_NORM, {64}, 1},
    {VOLEITH_SHIPSHAPE_NHT_GROSTL_512_FIXED_256_NORM, {256}, 1},
    {VOLEITH_SHIPSHAPE_NHT_GROSTL_512_FIXED_256_D7, {64}, 1},
    {VOLEITH_SHIPSHAPE_NHT_GROSTL_512_FIXED_256_D7, {256}, 1},
};

/* node_hash/inode grid: no parameters. */
static const ss_reg_hash_grid_pt_t grid_node_hash_inode[] = {
    /* aes_dm (node=16, variable leaf) */
    {VOLEITH_SHIPSHAPE_NHT_AES_DM_NORM, {0}, 0},
    {VOLEITH_SHIPSHAPE_NHT_AES_DM_D7, {0}, 0},
    /* hirose (node=32, variable leaf) */
    {VOLEITH_SHIPSHAPE_NHT_HIROSE_NORM, {0}, 0},
    {VOLEITH_SHIPSHAPE_NHT_HIROSE_D7, {0}, 0},
    /* hirose_fixed_32 (node=32, leaf 32, capacity 32) */
    {VOLEITH_SHIPSHAPE_NHT_HIROSE_FIXED_32_NORM, {0}, 0},
    {VOLEITH_SHIPSHAPE_NHT_HIROSE_FIXED_32_D7, {0}, 0},
    /* hirose_fixed_96 (node=32, leaf 32, capacity 96) */
    {VOLEITH_SHIPSHAPE_NHT_HIROSE_FIXED_96_NORM, {0}, 0},
    {VOLEITH_SHIPSHAPE_NHT_HIROSE_FIXED_96_D7, {0}, 0},
    /* grostl_256_fixed (node=32, leaf 32, capacity 64) */
    {VOLEITH_SHIPSHAPE_NHT_GROSTL_256_FIXED_NORM, {0}, 0},
    {VOLEITH_SHIPSHAPE_NHT_GROSTL_256_FIXED_D7, {0}, 0},
    /* grostl_512_fixed (node=64, leaf 64, capacity 128) */
    {VOLEITH_SHIPSHAPE_NHT_GROSTL_512_FIXED_NORM, {0}, 0},
    {VOLEITH_SHIPSHAPE_NHT_GROSTL_512_FIXED_D7, {0}, 0},
    /* grostl_256_fixed_128 (node=32, leaf 32, capacity 128) */
    {VOLEITH_SHIPSHAPE_NHT_GROSTL_256_FIXED_128_NORM, {0}, 0},
    {VOLEITH_SHIPSHAPE_NHT_GROSTL_256_FIXED_128_D7, {0}, 0},
    /* grostl_512_fixed_256 (node=64, leaf 64, capacity 256) */
    {VOLEITH_SHIPSHAPE_NHT_GROSTL_512_FIXED_256_NORM, {0}, 0},
    {VOLEITH_SHIPSHAPE_NHT_GROSTL_512_FIXED_256_D7, {0}, 0},
};

/* merkle/path_from_leaf grid: params = {depth}. */
static const ss_reg_hash_grid_pt_t grid_merkle_path_from_leaf[] = {
    /* aes_dm (node=16, variable leaf) */
    {VOLEITH_SHIPSHAPE_NHT_AES_DM_NORM, {2}, 1},
    {VOLEITH_SHIPSHAPE_NHT_AES_DM_NORM, {8}, 1},
    {VOLEITH_SHIPSHAPE_NHT_AES_DM_D7, {2}, 1},
    {VOLEITH_SHIPSHAPE_NHT_AES_DM_D7, {8}, 1},
    /* hirose (node=32, variable leaf) */
    {VOLEITH_SHIPSHAPE_NHT_HIROSE_NORM, {2}, 1},
    {VOLEITH_SHIPSHAPE_NHT_HIROSE_NORM, {8}, 1},
    {VOLEITH_SHIPSHAPE_NHT_HIROSE_D7, {2}, 1},
    {VOLEITH_SHIPSHAPE_NHT_HIROSE_D7, {8}, 1},
    /* hirose_fixed_32 (node=32, leaf 32, capacity 32) */
    {VOLEITH_SHIPSHAPE_NHT_HIROSE_FIXED_32_NORM, {2}, 1},
    {VOLEITH_SHIPSHAPE_NHT_HIROSE_FIXED_32_NORM, {8}, 1},
    {VOLEITH_SHIPSHAPE_NHT_HIROSE_FIXED_32_D7, {2}, 1},
    {VOLEITH_SHIPSHAPE_NHT_HIROSE_FIXED_32_D7, {8}, 1},
    /* hirose_fixed_96 (node=32, leaf 32, capacity 96) */
    {VOLEITH_SHIPSHAPE_NHT_HIROSE_FIXED_96_NORM, {2}, 1},
    {VOLEITH_SHIPSHAPE_NHT_HIROSE_FIXED_96_NORM, {8}, 1},
    {VOLEITH_SHIPSHAPE_NHT_HIROSE_FIXED_96_D7, {2}, 1},
    {VOLEITH_SHIPSHAPE_NHT_HIROSE_FIXED_96_D7, {8}, 1},
    /* grostl_256_fixed (node=32, leaf 32, capacity 64) */
    {VOLEITH_SHIPSHAPE_NHT_GROSTL_256_FIXED_NORM, {2}, 1},
    {VOLEITH_SHIPSHAPE_NHT_GROSTL_256_FIXED_NORM, {8}, 1},
    {VOLEITH_SHIPSHAPE_NHT_GROSTL_256_FIXED_D7, {2}, 1},
    {VOLEITH_SHIPSHAPE_NHT_GROSTL_256_FIXED_D7, {8}, 1},
    /* grostl_512_fixed (node=64, leaf 64, capacity 128) */
    {VOLEITH_SHIPSHAPE_NHT_GROSTL_512_FIXED_NORM, {2}, 1},
    {VOLEITH_SHIPSHAPE_NHT_GROSTL_512_FIXED_NORM, {8}, 1},
    {VOLEITH_SHIPSHAPE_NHT_GROSTL_512_FIXED_D7, {2}, 1},
    {VOLEITH_SHIPSHAPE_NHT_GROSTL_512_FIXED_D7, {8}, 1},
    /* grostl_256_fixed_128 (node=32, leaf 32, capacity 128) */
    {VOLEITH_SHIPSHAPE_NHT_GROSTL_256_FIXED_128_NORM, {2}, 1},
    {VOLEITH_SHIPSHAPE_NHT_GROSTL_256_FIXED_128_NORM, {8}, 1},
    {VOLEITH_SHIPSHAPE_NHT_GROSTL_256_FIXED_128_D7, {2}, 1},
    {VOLEITH_SHIPSHAPE_NHT_GROSTL_256_FIXED_128_D7, {8}, 1},
    /* grostl_512_fixed_256 (node=64, leaf 64, capacity 256) */
    {VOLEITH_SHIPSHAPE_NHT_GROSTL_512_FIXED_256_NORM, {2}, 1},
    {VOLEITH_SHIPSHAPE_NHT_GROSTL_512_FIXED_256_NORM, {8}, 1},
    {VOLEITH_SHIPSHAPE_NHT_GROSTL_512_FIXED_256_D7, {2}, 1},
    {VOLEITH_SHIPSHAPE_NHT_GROSTL_512_FIXED_256_D7, {8}, 1},
};

/* ================================================================
 * Hash descriptor table (canonical order)
 * ================================================================ */

static const ss_reg_hash_descriptor_t HASH_DESCRIPTORS[] = {
    /*
     * merkle/path_secret
     * params[PSEC_DEPTH=0]=depth, params[PSEC_L=1]=L
     * in: leaf[L], siblings[depth*node], dirs[depth]
     * out: root[node]
     */
    {
        "stdlib/crypto/merkle/path_secret",
        "(leaf : byte[L], siblings : byte[depth*node], dirs : byte[depth])"
        " -> (root : byte[node])",
        all_type_ids,
        sizeof(all_type_ids) / sizeof(all_type_ids[0]),
        2,          /* n_params */
        PSEC_DEPTH, /* depth_param */
        PSEC_L,     /* leaf_param */
        {1, 0, 0},  /* param_min: depth>=1, L>=0 */
        {1u << 16, SHIPSHAPE_REG_MAX_VECTOR_LEN, 0}, /* param_max */
        3,                                           /* n_inputs */
        {
            {VOLEITH_SS_ARGLEN_PARAM, PSEC_L},
            {VOLEITH_SS_ARGLEN_DEPTH_TIMES_NODE, 0},
            {VOLEITH_SS_ARGLEN_PARAM, PSEC_DEPTH},
        },
        1, /* out_is_node_vec */
        GHASH_GRID(grid_merkle_path),
        inl_merkle_path_secret,
        cost_merkle_path_secret,
        1,
        VOLEITH_SS_LEAF_CAPACITY,
    },
    /*
     * indexed_merkle/nonmember_secret
     * params[IDX_TB=0]=tb, params[IDX_IB=1]=ib, params[IDX_DEPTH=2]=depth
     * in: target[tb], low[tb], hi[tb], nidx[ib],
     *     siblings[depth*node], dirs[depth], root_in[node]
     * out: none (assertion only)
     */
    {
        "stdlib/crypto/indexed_merkle/nonmember_secret",
        "(target : byte[tb], low : byte[tb], hi : byte[tb],"
        " nidx : byte[ib], siblings : byte[depth*node],"
        " dirs : byte[depth], root : byte[node])",
        all_type_ids,
        sizeof(all_type_ids) / sizeof(all_type_ids[0]),
        3,         /* n_params */
        IDX_DEPTH, /* depth_param */
        IDX_TB,    /* leaf_param (leaf record = 2*tb + ib, ib at IDX_TB + 1) */
        {1, 1, 1}, /* param_min: tb>=1, ib>=1, depth>=1 */
        {SHIPSHAPE_REG_MAX_VECTOR_LEN, SHIPSHAPE_REG_MAX_VECTOR_LEN,
         1u << 16}, /* param_max */
        7,          /* n_inputs */
        {
            {VOLEITH_SS_ARGLEN_PARAM, IDX_TB},
            {VOLEITH_SS_ARGLEN_PARAM, IDX_TB},
            {VOLEITH_SS_ARGLEN_PARAM, IDX_TB},
            {VOLEITH_SS_ARGLEN_PARAM, IDX_IB},
            {VOLEITH_SS_ARGLEN_DEPTH_TIMES_NODE, 0},
            {VOLEITH_SS_ARGLEN_PARAM, IDX_DEPTH},
            {VOLEITH_SS_ARGLEN_NODE, 0}, /* root_in[node]: exactly node_bytes */
        },
        0, /* out_is_node_vec: assertion-only */
        GHASH_GRID(grid_indexed_nonmember),
        inl_indexed_nonmember_secret,
        cost_indexed_nonmember_secret,
        1,
        VOLEITH_SS_LEAF_INDEXED_RECORD,
    },
    /*
     * ring_sig/v1
     * params[RS_SKB=0]=skb, params[RS_DEPTH=1]=depth
     * in: sk[skb], dirs[depth], siblings[depth*node], root_in[node]
     * out: none (assertion only)
     */
    {
        "stdlib/crypto/ring_sig/v1",
        "(sk : byte[skb], dirs : byte[depth], siblings : byte[depth*node],"
        " root : byte[node])",
        all_type_ids,
        sizeof(all_type_ids) / sizeof(all_type_ids[0]),
        2,         /* n_params */
        RS_DEPTH,  /* depth_param */
        RS_SKB,    /* leaf_param */
        {0, 1, 0}, /* param_min: skb>=0, depth>=1 */
        {SHIPSHAPE_REG_MAX_VECTOR_LEN, 1u << 16, 0}, /* param_max */
        4,                                           /* n_inputs */
        {
            {VOLEITH_SS_ARGLEN_PARAM, RS_SKB},
            {VOLEITH_SS_ARGLEN_PARAM, RS_DEPTH},
            {VOLEITH_SS_ARGLEN_DEPTH_TIMES_NODE, 0},
            {VOLEITH_SS_ARGLEN_NODE, 0}, /* root_in[node]: exactly node_bytes */
        },
        0, /* out_is_node_vec: assertion-only */
        GHASH_GRID(grid_ring_sig),
        inl_ring_sig_v1,
        cost_ring_sig_v1,
        1,
        VOLEITH_SS_LEAF_EXACT,
    },
    /*
     * node_hash/leaf
     * params[NHL_L=0]=L
     * in: data[L]
     * out: node[node]
     */
    {
        "stdlib/crypto/node_hash/leaf",
        "(data : byte[L]) -> (node : byte[node])",
        all_type_ids,
        sizeof(all_type_ids) / sizeof(all_type_ids[0]),
        1,         /* n_params */
        0,         /* depth_param: unused, no depth */
        NHL_L,     /* leaf_param */
        {0, 0, 0}, /* param_min: L>=0 */
        {SHIPSHAPE_REG_MAX_VECTOR_LEN, 0, 0}, /* param_max */
        1,                                    /* n_inputs */
        {
            {VOLEITH_SS_ARGLEN_PARAM, NHL_L},
        },
        1, /* out_is_node_vec */
        GHASH_GRID(grid_node_hash_leaf),
        inl_node_hash_leaf,
        cost_node_hash_leaf,
        1,
        VOLEITH_SS_LEAF_CAPACITY,
    },
    /*
     * node_hash/inode
     * no parameters
     * in: left[node], right[node]
     * out: node[node]
     */
    {
        "stdlib/crypto/node_hash/inode",
        "(left : byte[node], right : byte[node]) -> (node : byte[node])",
        all_type_ids,
        sizeof(all_type_ids) / sizeof(all_type_ids[0]),
        0,         /* n_params */
        0,         /* depth_param: unused */
        0,         /* leaf_param: unused */
        {0, 0, 0}, /* param_min */
        {0, 0, 0}, /* param_max */
        2,         /* n_inputs */
        {
            {VOLEITH_SS_ARGLEN_NODE, 0},
            {VOLEITH_SS_ARGLEN_NODE, 0},
        },
        1, /* out_is_node_vec */
        GHASH_GRID(grid_node_hash_inode),
        inl_node_hash_inode,
        cost_node_hash_inode,
        1,
        VOLEITH_SS_LEAF_NONE,
    },
    /*
     * merkle/path_from_leaf
     * params[PFL_DEPTH=0]=depth
     * in: leaf_node[node], siblings[depth*node], dirs[depth]
     * out: root[node]
     */
    {
        "stdlib/crypto/merkle/path_from_leaf",
        "(leaf_node : byte[node], siblings : byte[depth*node],"
        " dirs : byte[depth]) -> (root : byte[node])",
        all_type_ids,
        sizeof(all_type_ids) / sizeof(all_type_ids[0]),
        1,                /* n_params */
        PFL_DEPTH,        /* depth_param */
        0,                /* leaf_param: unused, the leaf is not hashed here */
        {1, 0, 0},        /* param_min: depth>=1 */
        {1u << 16, 0, 0}, /* param_max */
        3,                /* n_inputs */
        {
            {VOLEITH_SS_ARGLEN_NODE, 0},
            {VOLEITH_SS_ARGLEN_DEPTH_TIMES_NODE, 0},
            {VOLEITH_SS_ARGLEN_PARAM, PFL_DEPTH},
        },
        1, /* out_is_node_vec */
        GHASH_GRID(grid_merkle_path_from_leaf),
        inl_merkle_path_from_leaf,
        cost_merkle_path_from_leaf,
        1,
        VOLEITH_SS_LEAF_NONE,
    },
};

#define N_HASH_DESCRIPTORS                                                     \
    (sizeof(HASH_DESCRIPTORS) / sizeof(HASH_DESCRIPTORS[0]))

/* ================================================================
 * Public hash-parametric accessors
 * ================================================================ */

size_t
voleith_shipshape_reg_hash_descriptor_count(void)
{
    return N_HASH_DESCRIPTORS;
}

uint8_t
voleith_shipshape_reg_hash_introduced_version(size_t idx)
{
    if (idx >= N_HASH_DESCRIPTORS)
        return 0;
    return HASH_DESCRIPTORS[idx].introduced_version;
}

voleith_ss_leaf_rule_t
voleith_shipshape_reg_hash_leaf_rule(size_t idx)
{
    if (idx >= N_HASH_DESCRIPTORS)
        return VOLEITH_SS_LEAF_NONE;
    return HASH_DESCRIPTORS[idx].leaf_rule;
}

/*
 * The leaf rule (voleith_ss_leaf_rule_t).  The CAPACITY test is the one
 * voleith_rs_config_validate applies to a leaf preimage, the EXACT test the
 * one voleith_rs_membership_validate applies to the RSv1 secret key.
 */
int
voleith_shipshape_reg_hash_leaf_check(size_t idx,
                                      const voleith_node_hash_vt *vt,
                                      const uint32_t *params)
{
    const ss_reg_hash_descriptor_t *d;
    size_t leaf;

    if (idx >= N_HASH_DESCRIPTORS || vt == NULL || params == NULL)
        return -1;
    d = &HASH_DESCRIPTORS[idx];

    switch (d->leaf_rule) {
    case VOLEITH_SS_LEAF_NONE:
        return 0;
    case VOLEITH_SS_LEAF_EXACT:
        if (d->leaf_param >= d->n_params)
            return -1;
        leaf = params[d->leaf_param];
        if (vt->fixed_leaf_bytes != 0 && leaf != vt->fixed_leaf_bytes)
            return -1;
        return 0;
    case VOLEITH_SS_LEAF_CAPACITY:
        if (d->leaf_param >= d->n_params)
            return -1;
        leaf = params[d->leaf_param];
        break;
    case VOLEITH_SS_LEAF_INDEXED_RECORD:
        if ((size_t)d->leaf_param + 1 >= d->n_params)
            return -1;
        leaf = (size_t)2 * params[d->leaf_param] + params[d->leaf_param + 1];
        break;
    default:
        return -1;
    }

    /* CAPACITY and INDEXED_RECORD. */
    if (vt->leaf_block_bytes != 0)
        return (leaf <= vt->leaf_block_bytes) ? 0 : -1;
    if (vt->fixed_leaf_bytes != 0)
        return (leaf == vt->fixed_leaf_bytes) ? 0 : -1;
    return 0;
}

int
voleith_shipshape_reg_hash_descriptor(
    size_t idx, const char **fqn, const char **signature,
    const uint16_t **types, size_t *n_types, uint8_t *n_params,
    uint8_t *depth_param, uint8_t *leaf_param,
    uint32_t param_min[VOLEITH_SHIPSHAPE_REG_MAX_PARAMS],
    uint32_t param_max[VOLEITH_SHIPSHAPE_REG_MAX_PARAMS], uint8_t *n_inputs,
    voleith_ss_arglen_t in[VOLEITH_SHIPSHAPE_REGISTRY_MAX_INPUTS],
    uint8_t *out_is_node_vec)
{
    size_t i;

    if (idx >= N_HASH_DESCRIPTORS)
        return -1;
    const ss_reg_hash_descriptor_t *d = &HASH_DESCRIPTORS[idx];
    if (fqn)
        *fqn = d->fqn;
    if (signature)
        *signature = d->signature;
    if (types)
        *types = d->types;
    if (n_types)
        *n_types = d->n_types;
    if (n_params)
        *n_params = d->n_params;
    if (depth_param)
        *depth_param = d->depth_param;
    if (leaf_param)
        *leaf_param = d->leaf_param;
    if (param_min)
        for (i = 0; i < VOLEITH_SHIPSHAPE_REG_MAX_PARAMS; i++)
            param_min[i] = d->param_min[i];
    if (param_max)
        for (i = 0; i < VOLEITH_SHIPSHAPE_REG_MAX_PARAMS; i++)
            param_max[i] = d->param_max[i];
    if (n_inputs)
        *n_inputs = d->n_inputs;
    if (in)
        for (i = 0; i < VOLEITH_SHIPSHAPE_REGISTRY_MAX_INPUTS; i++)
            in[i] = d->in[i];
    if (out_is_node_vec)
        *out_is_node_vec = d->out_is_node_vec;
    return 0;
}

size_t
voleith_shipshape_reg_hash_grid(size_t idx,
                                voleith_shipshape_reg_hash_body_t *out,
                                size_t max)
{
    size_t n, i;

    if (idx >= N_HASH_DESCRIPTORS)
        return 0;
    const ss_reg_hash_descriptor_t *d = &HASH_DESCRIPTORS[idx];
    if (out != NULL) {
        n = (d->grid_len < max) ? d->grid_len : max;
        for (i = 0; i < n; i++) {
            out[i].type_id = d->grid[i].type_id;
            out[i].n_params = d->grid[i].n_params;
            for (size_t j = 0; j < VOLEITH_SHIPSHAPE_REG_MAX_PARAMS; j++)
                out[i].params[j] = d->grid[i].params[j];
            /* hash field left uninitialised; callers that need it call
             * voleith_shipshape_reg_hash_body_hash. */
        }
    }
    return d->grid_len;
}

int
voleith_shipshape_reg_hash_cost(size_t idx, const voleith_node_hash_vt *vt,
                                const uint32_t *params, size_t *blocks,
                                size_t *invs)
{
    size_t b, v;

    if (idx >= N_HASH_DESCRIPTORS)
        return -1;
    HASH_DESCRIPTORS[idx].cost(vt, params, &b, &v);
    if (blocks)
        *blocks = b;
    if (invs)
        *invs = v;
    return 0;
}

int
voleith_shipshape_reg_hash_inline(size_t idx, voleith_gf8_circuit_t *c,
                                  const voleith_node_hash_vt *vt,
                                  const uint32_t *params,
                                  const voleith_gf8_wire_id *in,
                                  voleith_gf8_wire_id *out)
{
    if (idx >= N_HASH_DESCRIPTORS)
        return -1;
    return HASH_DESCRIPTORS[idx].inl(c, vt, params, in, out);
}

/*
 * Compute the total number of input wires for entry idx at (vt, params).
 * Returns the wire count, or 0 on error (idx out of range or unknown
 * arglen kind; kind VOLEITH_SS_ARGLEN_DEPTH_TIMES_NODE requires depth_param to
 * be resolved before use, which is always true in the entries above).
 */
static size_t
hash_total_in_wires(size_t idx, const voleith_node_hash_vt *vt,
                    const uint32_t *params)
{
    size_t n, i;
    const ss_reg_hash_descriptor_t *d;

    if (idx >= N_HASH_DESCRIPTORS)
        return 0;
    d = &HASH_DESCRIPTORS[idx];
    n = 0;
    for (i = 0; i < d->n_inputs; i++) {
        switch (d->in[i].kind) {
        case VOLEITH_SS_ARGLEN_FIXED:
            n += d->in[i].value;
            break;
        case VOLEITH_SS_ARGLEN_PARAM:
            n += params[d->in[i].value];
            break;
        case VOLEITH_SS_ARGLEN_DEPTH_TIMES_NODE:
            n += (size_t)params[d->depth_param] * vt->node_bytes;
            break;
        case VOLEITH_SS_ARGLEN_NODE:
            n += vt->node_bytes;
            break;
        }
    }
    return n;
}

voleith_gf8_circuit_t *
voleith_shipshape_reg_hash_build_standalone(size_t idx, uint16_t type_id,
                                            const uint32_t *params)
{
    const ss_reg_hash_descriptor_t *d;
    const voleith_shipshape_node_hash_type_t *nht;
    const voleith_node_hash_vt *vt;
    voleith_gf8_circuit_t *c;
    voleith_gf8_wire_id *in, *out;
    size_t n_in, n_out;
    int rc;

    if (idx >= N_HASH_DESCRIPTORS)
        return NULL;
    d = &HASH_DESCRIPTORS[idx];

    nht = voleith_shipshape_node_hash_type_by_id(type_id);
    if (nht == NULL)
        return NULL;
    vt = nht->vt;

    /* The entry's leaf rule, as at a call site (registry_call_hash). */
    if (voleith_shipshape_reg_hash_leaf_check(idx, vt, params) != 0)
        return NULL;

    n_in = hash_total_in_wires(idx, vt, params);
    n_out = d->out_is_node_vec ? vt->node_bytes : 1;

    c = voleith_gf8_circuit_new();
    if (c == NULL)
        return NULL;
    in = calloc(n_in > 0 ? n_in : 1, sizeof(*in));
    out = calloc(n_out, sizeof(*out));
    if (in == NULL || out == NULL) {
        free(in);
        free(out);
        voleith_gf8_circuit_free(c);
        return NULL;
    }
    for (size_t i = 0; i < n_in; i++)
        in[i] = voleith_gf8_add_witness(c);
    rc = d->inl(c, vt, params, in, out);
    free(in);
    free(out);
    if (rc != 0) {
        voleith_gf8_circuit_free(c);
        return NULL;
    }
    return c;
}

int
voleith_shipshape_reg_hash_body_hash(
    size_t idx, uint16_t type_id, const uint32_t *params,
    uint8_t out[VOLEITH_SHIPSHAPE_REGISTRY_BODY_HASH_BYTES])
{
    voleith_gf8_circuit_t *c;
    int rc;

    c = voleith_shipshape_reg_hash_build_standalone(idx, type_id, params);
    if (c == NULL)
        return -1;
    rc = voleith_gf8_circuit_fingerprint(c, out);
    voleith_gf8_circuit_free(c);
    return rc;
}
