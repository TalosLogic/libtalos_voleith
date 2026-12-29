# libtalos_voleith

A general-purpose VOLE-in-the-Head (VOLEitH) zero-knowledge proof library in C.

libtalos_voleith lets you prove knowledge of a private witness satisfying any
Boolean or byte-oriented circuit, producing non-interactive proofs that any
party can verify with the public inputs alone.  Security rests entirely on
symmetric-key primitives (AES, SHAKE-128/256), giving post-quantum security
with no elliptic curve assumptions.

The underlying protocol is extracted and generalized from the FAEST v2.0
specification (NIST PQC Round 2 additional signatures submission).  FAEST uses
VOLEitH to prove knowledge of an AES key; this library exposes the same
machinery for arbitrary circuits.

### What is a VOLEitH proof?

A VOLE-in-the-Head proof lets a prover demonstrate that they know a private
witness `w` such that `C(w, x) = 0` for some public circuit `C` and public
instance `x`, without revealing anything about `w` beyond that fact.  The
protocol works by having the prover simulate a VOLE (Vector Oblivious Linear
Evaluation) correlation "in their head", commit to it via a GGM tree, and then
run the QuickSilver line-point zero-knowledge protocol over the committed
correlation.  The Fiat-Shamir transform (instantiated with SHAKE) compresses
the resulting interactive protocol into a single non-interactive proof blob.

The result is:

- **Non-interactive**: no back-and-forth with the verifier.
- **Publicly verifiable**: anyone with the circuit and public instance can
  verify.
- **Post-quantum**: security relies only on AES and SHAKE, not on number-theoretic
  assumptions that fall to Shor's algorithm.
- **General-purpose**: any circuit expressible in XOR/AND (bit-level) or
  XOR/affine/square/multiply (GF(2^8)) can be proved.  Unlike SNARK systems, no
  trusted setup is required.

The trade-off vs. SNARKs is proof size: VOLEitH proofs are kilobytes (5-17 KB
depending on circuit and security level), not hundreds of bytes.  The benefits
are no trusted setup, post-quantum security, and prover times measured in
milliseconds.

---

## Standards and specifications implemented

| Standard | Used for |
|----------|----------|
| FAEST v2.0 (NIST PQC Round 2 additional signatures) | VOLEitH protocol, QuickSilver proof system, GGM vector commitment, ConvertToVOLE, parameter sets |
| FAEST v3 (CRT masks + KOS check) | Optional v3 prover/verifier: CRT-sourced QuickSilver masks and the KOS 4-output check, enabling cheap high-degree constraints (degree-7 AES/Grøstl, degree-16 Keccak). Opt-in via the `em_*_v3` param sets; v2 byte-identical |
| FIPS 197 (AES) | AES-128 and AES-256 encryption - both as standard-eval primitive (for the PRG) and as Boolean / GF(2^8) circuit |
| FIPS 202 (SHA-3 / SHAKE) | SHAKE-128 and SHAKE-256 for Fiat-Shamir, commitment hashing, and challenge derivation; and SHAKE128/256 + SHA3-224/256/384/512 as in-circuit GF(2) degree-16 circuits (Keccak-f[1600] permutation + sponge) and as base-GF(2) Merkle node hashes |
| NIST SP 800-38A | AES-ECB validation vectors |
| NIST SP 800-108r1 | KDF in Counter Mode (KDF-CTR) using AES-CMAC as PRF |
| RFC 4493 | AES-CMAC subkey derivation, padding, and CBC-MAC chaining |
| Grøstl (SHA-3 finalist) | Grøstl-256 / Grøstl-512 hash, as standard-eval primitive and as a wide-node Merkle hash circuit |
| Hirose double-block-length (FSE 2006) | AES-256-keyed Hirose iteration, as a 32-byte / 2¹²⁸-CR Merkle node hash |
| RFC 6962 | Leaf / internal-node domain-separation prefix for the Grøstl Merkle circuit |

All protocol code is a clean-room implementation from the FAEST v2.0
specification.  No source from the FAEST reference implementation (`faest-ref`)
or any other VOLEitH library was copied; `faest-ref` is used only as a test
oracle for known-answer cross-validation.

---

## Security properties

- **Post-quantum secure.** No discrete log, no pairing, no elliptic curves.
  Security reduces to the difficulty of breaking AES and SHAKE.
- **Non-interactive.** Proofs are produced without any interaction with the
  verifier.  The Fiat-Shamir transform (instantiated with SHAKE) converts the
  interactive protocol into a standalone proof blob.
- **Publicly verifiable.** Anyone with the circuit description and public
  instance values can verify a proof.
- **Zero-knowledge.** The proof reveals nothing about the witness beyond the
  fact that a satisfying assignment exists.
- **Clean-room implementation.** All protocol code is derived from the FAEST
  v2.0 specification.  No faest-ref code was copied.

---

## Two proof system variants

The library offers two views of the same underlying protocol, suited to
different circuit styles.

- **Bit-level GF(2) QuickSilver** (`include/voleith.h`).  Each wire carries
  one bit; gates are XOR / AND / NOT.  XOR and NOT are free (linear in the
  VOLE correlation); AND gates determine proof cost.  Natural representation
  for circuits that are inherently bitwise (bitfield manipulation, comparison
  logic, custom Boolean functions).  See `examples/example_aes.c` for a
  minimal usage example.
- **Element-level GF(2⁸) QuickSilver** (`include/voleith_gf8.h`).  Each wire
  carries one byte; gates are XOR / affine linear map / squaring (all free)
  and GF(2⁸) multiply (one VOLE slot).  Byte-oriented computations (AES,
  CMAC, KDF, Merkle hashing) are about 8× more compact here than in the
  bit-level variant because witness and multiplication-gate counts shrink by
  a factor of 8.

**Use the GF(2⁸) variant for any circuit built from AES, CMAC, KDF, or
Merkle hashing.**  The bit-level variant is appropriate when the
computation is inherently bitwise and does not compose with the
byte-oriented building blocks.

The GF(2⁸) AES, CMAC, KDF and Grøstl building blocks and the node hashes
come in two S-box forms that compute the same function (same ciphertext, MAC,
digest, Merkle root) and differ in witness layout and proof bytes:

| Form | Suffix | Parameter sets |
|---|---|---|
| FAEST *norm* (paired-round S-box) | `_norm` | v2 (`em_*`); a v3 set rejects it |
| FAEST v3 degree-7 S-box | `_d7` | v3 (`em_*_v3`); a v2 set rejects it |

The S-box form of 1.x (the same names without a suffix, one inverse byte per
S-box) was removed in 2.0.0; see the changelog for the replacement of each
name.  See the building-blocks table below and
[`docs/DESIGN.md`](docs/DESIGN.md#faest-norm-s-box-arithmetization).

A minimal GF(2⁸) usage sketch:

```c
#include "voleith_gf8.h"

voleith_gf8_circuit_t *c = voleith_gf8_circuit_new();

voleith_gf8_wire_id key_byte = voleith_gf8_add_witness(c);   // private
voleith_gf8_wire_id pub_byte = voleith_gf8_add_instance(c);  // public

voleith_gf8_wire_id xored = voleith_gf8_add_xor(c, key_byte, pub_byte); // free
voleith_gf8_wire_id prod  = voleith_gf8_add_mul(c, key_byte, pub_byte); // 1 VOLE slot
voleith_gf8_assert_zero(c, xored);

voleith_proof_t proof;
/* opts NULL: single-threaded.  This witness is shorter than lambda bits,
 * so a caller-supplied random seed is required. */
voleith_gf8_prove(&proof, &voleith_params_em_128f, c,
                  witness_bytes, witness_len, instance_bytes, instance_len,
                  fs_seed, fs_seed_len, NULL, seed);

voleith_gf8_verify(&proof, &voleith_params_em_128f, c,
                   instance_bytes, instance_len, fs_seed, fs_seed_len, NULL);
```

For the parallel bit-level form (`voleith_circuit_*`,
`voleith_prove` / `voleith_verify`) and runnable side-by-side examples
exercising both variants over the same statement (AES-128 key knowledge),
see `examples/example_aes.c` and `examples/example_aes_gf8.c`.

---

## Circuit gate types and costs

| Gate | Bit-level cost | GF(2^8) cost |
|------|----------------|--------------|
| XOR / NOT | 0 AND gates | 0 mul gates |
| Affine linear map (MixColumns, basis change, etc.) | -- | 0 mul gates |
| Squaring in GF(2^8) | -- | 0 mul gates |
| AND | **1 AND gate** | -- |
| GF(2^8) multiply | -- | **1 mul gate** |

Only AND gates (bit-level) or GF(2^8) multiply gates (element-level) contribute
to proof size and prover computation.  All other operations are absorbed into
the VOLE linear homomorphism at no cost.

---

## Pre-built circuit building blocks

Both variants ship ready-to-compose sub-circuits for the common building
blocks.  Each appends gates to a caller-supplied circuit and returns wire IDs
for further composition.

| Building block | Functions | Notes |
|----------------|-----------|-------|
| AES-128 / AES-256 encryption | `voleith_aes128_circuit` / `voleith_aes256_circuit` (bit-level, Boyar-Peralta S-box, 32 AND gates); `aes{128,256}_norm_gf8_circuit` / `aes{128,256}_d7_gf8_circuit` (GF(2⁸)) | GF(2⁸): norm on v2 sets, d7 on v3 sets. |
| AES-CMAC (RFC 4493) | `voleith_aes_cmac_circuit` (bit-level); `voleith_aes_cmac_norm_gf8_circuit` / `voleith_aes_cmac_d7_gf8_circuit` (GF(2⁸)) | 128- or 256-bit key. |
| KDF-CTR (NIST SP 800-108r1 §4.1) | `voleith_kdf_ctr_cmac_circuit` (bit-level); `voleith_kdf_ctr_cmac_norm_gf8_circuit` / `voleith_kdf_ctr_cmac_d7_gf8_circuit` (GF(2⁸)) | AES-CMAC as PRF; 32-bit BE counter wired as circuit constants. |
| Norm S-box form (GF(2⁸), v2 sets) | `aes{128,256}_norm_gf8_circuit`, `grostl{256,512}_norm_gf8_circuit`, `voleith_aes_cmac_norm_gf8_circuit`, `voleith_kdf_ctr_cmac_norm_gf8_circuit`, and the `*_norm` node-hash vts | FAEST paired-round arithmetization.  Proved on v2 sets only (`em_*`); a v3 set rejects it. |
| Degree-7 (d7) S-box form (GF(2⁸), v3 sets) | `aes{128,256}_d7_gf8_circuit`, `grostl{256,512}_d7_gf8_circuit`, `voleith_aes_cmac_d7_gf8_circuit`, `voleith_kdf_ctr_cmac_d7_gf8_circuit`, and the `*_d7` node-hash vts | FAEST v3 meet-in-the-middle degree-7 S-box: same output as the norm form, smaller witness.  Proved on v3 sets only (`em_*_v3`); a v2 set rejects it. |
| Keccak / FIPS 202 (GF(2) circuit) | `voleith_keccak_f1600_circuit` (degree-16 permutation), `voleith_keccak_sponge_circuit` (SHAKE128/256, SHA3-224/256/384/512) | Clean-room FIPS 202. The degree-16 round-match (commit every 6th state) keeps the permutation small. Proved on v3 sets only (`em_*_v3`); a v2 set rejects it. |
| Merkle path (GF(2⁸), any node hash) | `voleith_merkle_vt_gf8_path_circuit` (+ `_secret_dir`) | Generic body parameterised by `voleith_node_hash_vt`.  Node hashes, each as `_norm` and `_d7`: AES-DM (16-byte nodes, 2⁶⁴ CR), Hirose-AES-256 (variable, fixed-32, fixed-96 leaf; 32-byte nodes, 2¹²⁸ CR), fixed-input Grøstl-256 / Grøstl-512 with a one-block or two-block leaf (32 / 64-byte nodes, 2¹²⁸ / 2²⁵⁶ CR). |
| Indexed Merkle non-membership (GF(2⁸), any node hash) | `voleith_merkle_vt_gf8_indexed_nonmember_circuit` (+ `_secret_dir`) | Same vt coverage as the generic Merkle path. |
| Base-GF(2) SHAKE / SHA-3 Merkle (FIPS 202 node) | `voleith_merkle_bit_vt_path_circuit` (+ `_secret_dir`), `voleith_indexed_merkle_bit_vt_nonmember_circuit` (+ `_secret_dir`), parameterised by `voleith_node_hash_bit_vt` | The all-FIPS-202 tree: SHAKE128-256b, SHAKE256-512b, SHA3-256, SHA3-512 node hashes on the Keccak sponge, with independent leaf/inode hash choice (same node width). GF(2)-typed; standalone (does not compose into the GF(2⁸) ring signature). |
| Ring signatures (RSv1) | `voleith_rsv1_sign` / `_verify`, `voleith_rs_membership_build_circuit`, `voleith_ring_sig_pack` / `_unpack` | Anonymous-member signature over a published ring with optional revocation.  Parameterised over any `voleith_node_hash_vt`; composes the OWF leaf hash, the secret-dir Merkle path, and the secret-dir indexed-Merkle non-member branch into one circuit. |
| Ring signatures (composable V2/V3/V4) | `voleith_rs_sign` / `_verify`, `voleith_rs_build_circuit`, `voleith_rs_sig_pack` / `_unpack` | Superset of RSv1 with independently-enableable modules: V2 linkable nullifier `T = AES-CMAC(sk, scope)` (+ optional in-circuit spent-set) , V3 hidden-attribute predicates (`EQ` / `RANGE` over `OWF(sk \|\| attributes)`), V4 claimable commitment `C = H(id \|\| rand)`.  One composed Fiat-Shamir transcript with a module-bitmap domain tag; `"VRSC"` wire format.  See [`docs/RING_SIGNATURES_DESIGN.md`](docs/RING_SIGNATURES_DESIGN.md). |
| Ring signatures (forward-secure V6) | `voleith_rs_epoch_keygen` / `_sign`, `voleith_rs_epoch_state_advance`, `voleith_rs_epoch_derive_sk` | Composable module (bit 5) adding per-identity epoch key evolution: a key captured at epoch t cannot sign for any earlier epoch.  Epoch tree walked in-circuit with public directions (bits of t) via the free scale-by-instance gate; GGM key schedule with erasure lives out of circuit.  Versioned forward-secure state.  See [`docs/RING_SIGNATURES_DESIGN.md`](docs/RING_SIGNATURES_DESIGN.md). |
| Ring signatures (designated opener V5) | `voleith_rs_opener_seal` / `voleith_rs_opener_verify` (+ the `enable_opener` config path) | Composable module (bit 6) adding post-quantum code-based traceability: a designated opener holding a QC-MDPC key recovers the signer's identity from a per-signature tag `prim_id \|\| s \|\| tag_ct`, while every other verifier learns only that some member signed.  Syndrome-based (no trapdoor); split-custody deployment.  Opens QuickSilver at degree 16-18 via the sparse syndrome + less-than gadgets, so it is proved on v3 sets only (`em_*_v3`); a v2 set rejects it.  See [`docs/RING_SIGNATURES_DESIGN.md`](docs/RING_SIGNATURES_DESIGN.md). |
| Bounded-range assertion | `voleith_assert_in_range_gf8` | Constrains `low <= value <= high` (inclusive) over little-endian byte-vector wires; builds on the indexed-Merkle comparison routine. |

For each building block, see [`docs/CIRCUIT_DESIGN.md`](docs/CIRCUIT_DESIGN.md):
concrete AND-gate / mul-slot cost formulas, the public-dir-vs-secret-dir
choice, the Grøstl `_T27` / `_T59` truncation rationale, the Hirose-AES-256
construction, the FAEST norm S-box family (the `_norm` circuits and vts),
the `voleith_node_hash_vt` interface, the indexed-Merkle
non-membership trust assumption (and the record-array validator that
catches the common operational foot-guns), and worked gate-count examples.
The ring-signature protocols (RSv1, the composable V2/V3/V4 superset, the
forward-secure V6 module, and the designated-opener V5 module)
and their Fiat-Shamir message-binding construction are in
[`docs/RING_SIGNATURES_DESIGN.md`](docs/RING_SIGNATURES_DESIGN.md); the proof
system and layered architecture are in [`docs/DESIGN.md`](docs/DESIGN.md).

Each building block has at least one runnable example in `examples/` (see
the Examples table below).

---

## Loading external circuits (Bristol Fashion)

Besides circuits built programmatically through the API, the library can
parse circuits in **Bristol Fashion**, the boolean-circuit file format used
as the standard comparison baseline across the MPC/ZK ecosystem (AES, DES,
SHA-256, adders, comparators, multipliers, etc.).  `parsers/bristol.h`
exposes `voleith_bristol_parse_file` / `voleith_bristol_parse_buffer`, which
read a Bristol file and build a bit-level `voleith_circuit_t` that feeds
directly into `voleith_prove` / `voleith_verify`.

Because Bristol has no witness-vs-instance distinction, the caller supplies a
per-input-value role array (`WITNESS` or `INSTANCE`); outputs are returned as
bare wire IDs for the caller to constrain.  Supported gates are XOR, AND,
INV, EQ, and EQW; `MAND` and the older pre-Fashion format are detected and
rejected.  A small corpus of canonical circuits (AES-128, AES-256, 64-bit
negate, 64×64 multiply) is vendored under `tests/data/bristol/` for
cross-validation, and `examples/example_bristol_aes128.c` proves AES-128 key
knowledge from the parsed Bristol circuit.

See [`docs/DESIGN.md` → "Bristol Fashion Circuit Parser"](docs/DESIGN.md#bristol-fashion-circuit-parser)
for the format, the role-assignment and ownership model, the single-pass
parse algorithm and its validation invariants, the full error-code list, and
the test corpus.

---

## Loading native circuits (Shipshape)

For GF(2⁸) element-level circuits the library also reads **Shipshape**
(`.ship`), a native text format designed for this proof system.  Unlike
Bristol, a Shipshape file is self-describing: it declares its own `WITNESS` /
`INSTANCE` / `CONST` wires, offers the full Tier 1 gate set with sugar
(`SUM`, `FROBENIUS_K`, `MUX`, `INV`, `ASSERT_*`), supports `user/*`
subcircuit definitions and inlining, and calls a hash-pinned Tier 2a
`stdlib/crypto/*` registry of cryptographic primitives (AES-128/256, AES-CMAC,
Grøstl-256/512, node hashes and Merkle paths) whose bodies are the gate
sequences of the C builders.

`parsers/shipshape.h` exposes `voleith_shipshape_parse_file` /
`voleith_shipshape_parse_buffer`, which build a `voleith_gf8_circuit_t`.
`parsers/shipshape_witness.h` then generates the full witness from just the
external input (the generic Tier 1 evaluator completes gadget-internal
witnesses such as the `INV` inverses), and the result feeds
`voleith_gf8_prove` / `voleith_gf8_verify`.  Circuit identity is the
16-byte `voleith_gf8_circuit_fingerprint`: any two conformant parsers lower a
file to a byte-identical circuit and the same fingerprint, so a proof binds
to its `.ship` source through the metadata header with no extra machinery.

A worked corpus lives under `tests/data/shipshape/` (AES and CMAC key
knowledge, public- and secret-direction Merkle paths, a range check and a
threshold check on a hashed value), and
`examples/example_shipshape_parse_prove.c` runs the full parse to witness to
prove to verify pipeline on one of them.

**Format major 2 (2.0.0).** A file starts with `.shipshape 2` and
`stdlib crypto-v1`. A `.shipshape 1` file from a 1.x release does not load
(`VOLEITH_SHIPSHAPE_ERR_HEADER`); the specification's §7.8 maps each removed
name to its replacement.

| Registry (`stdlib/crypto/...`) | Count | Contents |
|---|---|---|
| Standalone entries | 23 | `aes/sbox`, `aes/keyschedule_128`, `aes/keyschedule_256`; `aes/encrypt_rounds_128`, `aes/encrypt_128`, `aes/encrypt_rounds_256`, `aes/encrypt_256`, `cmac/aes_128`, `cmac/aes_256`, `grostl/hash_256`, `grostl/hash_512`, each as `_norm` and `_d7`; with a selector: `kdf/ctr_cmac_aes_128[len]`, `kdf/ctr_cmac_aes_256[len]`, each as `_norm` and `_d7` |
| Node-hash types | 16 | `aes_dm`, `hirose`, `hirose_fixed_32`, `hirose_fixed_96`, `grostl_256_fixed`, `grostl_512_fixed`, `grostl_256_fixed_128`, `grostl_512_fixed_256`, each as `_norm` and `_d7` |
| Hash-parametric entries | 6 | `merkle/path_secret[H]`, `merkle/path_from_leaf[H]`, `indexed_merkle/nonmember_secret[H]`, `ring_sig/v1[H]`, `node_hash/leaf[H]`, `node_hash/inode[H]` |

Use a `_norm` name with a v2 parameter set and a `_d7` name with a v3
parameter set. `[H]` is a bracket selector naming the node-hash type:
`stdlib/crypto/merkle/path_secret[hirose_fixed_32_norm](...)`.

A selector is a build-time value written in the bracket after an entry's
name; it is not a wire (specification §6.5). `[len]` is an integer, the
number of bytes the KDF derives:
`stdlib/crypto/kdf/ctr_cmac_aes_128_norm[32](%key, %fixed) -> %okm`.

Major 2 also adds seven opcodes and a vector operand form to the opcode set
of major 1 (specification §4.6):

| Statement | What it states or computes | Parameter sets |
|---|---|---|
| `ASSERT_LT a b` | `a < b` for two bit vectors, most significant bit first, width 1 to 31; one constraint, no multiplication | v3 (v2 at width 1) |
| `ASSERT_LT_BYTES a b` | `a < b` for two byte vectors, byte 0 least significant; built from gates, 24 multiplications per byte | v2, v3 |
| `ASSERT_IN_RANGE v lo hi` | `lo <= v <= hi` for three byte vectors; built from gates, 48 multiplications per byte | v2, v3 |
| `ASSERT_PRODUCT3 a b c d` | `a * b * c = d` | v2 |
| `MUX_INSTANCE sel a b -> c` | `a` or `b` by a public selector; no multiplication | v2, v3 |
| `NIBBLE i a -> c`, `BIT i a -> c` | the low or high nibble; bit `i`, typed `bit` | v2, v3 |
| `ADD`, `ASSERT_ZERO`, `ASSERT_EQUAL` with a vector or a `++` chain | the scalar statement, once per element | v2, v3 |

The "Parameter sets" column is measured on `em_128f` and `em_128f_v3`.

Seven more statements write what a raw circuit holds, so that a file can
state any circuit the builders of `proof/gf8_circuit.h` make (specification
§4.3.6, §5.10 to §5.15):

| Statement | What it states or computes | Parameter sets |
|---|---|---|
| `NORM_EMBED n -> c` | the GF(2^4) subfield element whose coordinates are the low nibble of `n`; one free wire | v2, v3 |
| `ASSERT_D7_SBOX in out` | `out[i]` is the AES S-box of `in[i]`; one constraint, no multiplication | v3 |
| `ASSERT_AES_NORM_ROUNDPAIR last state norm s_tilde k0` | two AES rounds, norm form, on 16-byte states | v2 |
| `ASSERT_AES_D7_ROUNDPAIR state s_tilde k_odd` | two AES rounds, degree-7 form | v3 |
| `ASSERT_GROSTL_NORM_ROUNDPAIR q round [shifts] state norm s_tilde` | two Grøstl rounds, norm form, on a 64-byte or 128-byte state | v2 |
| `ASSERT_GROSTL_D7_ROUNDPAIR q round [shifts] state s_tilde` | two Grøstl rounds, degree-7 form | v3 |
| `ASSERT_SYNDROME idx_bits n0 [matrix] idx s` | the syndrome of a quasi-cyclic code for an error vector given by its positions | v3 (v2 at index width 1 or 2) |

The commitments of a round pair written this way (the packed norm bytes and
the reset states) are `WITNESS` wires of the file, so the caller supplies
them; in a registry call the witness generator computes them.
`tests/data/shipshape/raw_aes128_norm.ship` and `raw_aes128_d7.ship` are
AES-128 written from these statements alone, with the fingerprint of the C
builder's circuit.

Compatibility within 2.x: a file valid in 2.a parses to the same circuit and
the same fingerprint in 2.b for b > a. A 2.x release may add opcodes (format
minor), registry entries and node-hash types (stdlib version) and a new
format major beside major 2, and may loosen a rule. A security fix may refuse
an unsound entry in any release.

Three runnable `.ship` examples exercise the constructions over the
`hirose_fixed_32_norm` node hash (32-byte nodes):
`example_shipshape_anon_membership` (anonymous group membership),
`example_shipshape_kvac` (a membership plus indexed-Merkle revocation
credential lifecycle), and `example_shipshape_ring_sig` (a ring signature with
Fiat-Shamir message binding).  A registered witness backend can
fill each construction's witness natively: an opt-in, fail-closed prover-side
speed-up over the generic evaluator (see [`docs/DESIGN.md`](docs/DESIGN.md)).

See [`docs/specs/SHIPSHAPE_SPEC.md`](docs/specs/SHIPSHAPE_SPEC.md) for the
format and witness layout (§2.4), and [`docs/DESIGN.md`](docs/DESIGN.md) for
the design rationale.

---

## Erasure coding and storage proofs

Beyond the proof system, the library ships a plaintext erasure-coding layer and
the zero-knowledge statements built on top of it, for verifiable distributed
storage and network coding.  These live in `erasure/` (a sibling to `vole/`,
depending only on `core/`) and do no I/O: the transport and the ledger / tracker
are the consuming application's job.

| Capability | Functions | Notes |
|------------|-----------|-------|
| Reed-Solomon (storage) | `voleith_rs_encode` / `_decode` / `_repair`, `voleith_rs_encode_indices` | Systematic `(n, k)` over GF(2⁸); any k of n chunks rebuild the blob (MDS).  Cauchy or Vandermonde generator.  `encode_indices` is the decode-once / encode-many healer primitive. |
| RLNC (transport) | `voleith_rlnc_*` encode / recode / decode | Random linear network coding over a new GF(2¹⁶) field (`core/field16.h`); coded symbols carry a coefficient vector and generation id; decode at rank k with rank-progress reporting. |
| RLNC membership (in circuit) | `rlnc_gf16_circuit` | Proves a coded symbol belongs to a committed generation (`y = c · X`) on the native GF(2¹⁶) prover.  Public-coefficient and both-secret (data-blind) orientations. |
| RLNC rank certificate (in circuit) | `rlnc_gf16_cert_circuit` | Knowledge-of-inverse full-rank statement (`C · C⁻¹ = I`): proves a hidden coefficient matrix is invertible without revealing it.  Standalone; it does not bind `C` to any particular packet set. |
| Confidential RLNC (paper 2) | `voleith_confrlnc_*`, `rlnc_confidential_gf16_circuit` | Secret-coefficient + secret-partial-permutation codec (Brahimi-Merazka) with a ZK encoding-correctness statement (AS-Waksman permutation gadget, `voleith_perm_gf16_circuit`).  Weak/computational security; not a substitute for AEAD. |
| Chunk membership certificate | `voleith_rs_chunk_cert_prove` / `_verify` (+ `_secret_dir`) | A non-interactive proof that a chunk is a genuine member of a dataset under its root `R`, via an FWK-blinded chunk Merkle tree (the FWK is never revealed).  Public-index and secret-index variants. |
| Dataset binding and wire format | `voleith_rs_compute_R` / `_verify_R`, `voleith_rs_metadata_serialize` / `_parse`, `voleith_rs_descriptor_serialize` / `_parse`, `voleith_rs_chunk_header_serialize` / `_parse` | `R = H(merkle_root ‖ H(serialize(metadata)))` binds the tree and dataset parameters together; the descriptor and per-chunk header are the canonical on-the-wire envelopes (design §6.10). |
| Retriever and consistency helpers | `voleith_rs_retriever_*`, `voleith_rs_check_consistency`, `voleith_rs_recover_index` | Local decision primitives: verify, dedup by recovered index, "do I have k distinct yet", decode, and the plaintext re-encode-and-compare consistency check. |

The native GF(2¹⁶) proving stack (`proof/gf16_prover.c` / `gf16_verifier.c` /
`gf16_circuit.c` / `gf16_proof.{c,h}`) mirrors the GF(2⁸) stack one element per
VOLE slot, for fastest verification on the high-throughput network-coding path.

See [`docs/ERASURE_CODES_DESIGN.md`](docs/ERASURE_CODES_DESIGN.md) for the codec
construction, the dataset commitment and wire format (§6.7 / §6.10), the library
boundary (§7.0), and the test-oracle strategy (Jerasure 2.0 + GF-Complete,
oracle-only and never linked).  Runnable examples: `example_rs_chunk_membership`,
`example_rs_heal`, `example_rs_wire`, `example_rlnc_gf16`,
`example_rlnc_gf16_private_vector`, and `example_rlnc_confidential`.

---

## Fiat-Shamir transform

`voleith_prove` / `voleith_verify` and `voleith_gf8_prove` /
`voleith_gf8_verify` run the complete Fiat-Shamir non-interactive protocol in
one call.  The `fs_seed` parameter is a caller-supplied domain separator that
binds the proof to its application context.

A **two-phase (shared-transcript) API** is also exposed in the GF(2⁸) variant
(`voleith_gf8_prove_commit` / `_respond`, `voleith_gf8_verify_reconstruct` /
`_respond`) for hybrid protocols that interleave a VOLEitH proof with a
classical credential scheme on a shared Fiat-Shamir transcript. The split
point is at `chall_1`, the first FS challenge derived from the BAVC (GGM
tree) commitment, so the challenge can incorporate elements from an outer
protocol (e.g. a Pedersen commitment) before the proof responds to it.  See
[`docs/DESIGN.md` → "Two-Phase Fiat-Shamir"](docs/DESIGN.md#two-phase-fiat-shamir-shared-transcript-composition)
for the rationale and protocol-level pseudocode.

---

## Parameter sets

Six FAEST-EM parameter sets at three security levels (128 / 192 / 256-bit)
with two GGM-tree depth choices each: `f` ("fast", shallower tree, optimised
for prover speed) and `s` ("small", deeper tree, ~25% smaller proof at
roughly 7× more PRG work during GGM expansion).  `voleith_params_em_128f`
through `voleith_params_em_256s`.

The `f` variants are strongly recommended for most applications; pick `s`
only when proof bytes on the wire are the binding constraint.

Each set has an optional **FAEST v3** twin (`voleith_params_em_128f_v3` …
`voleith_params_em_256s_v3`) that selects the v3 prover (CRT masks + KOS
check).  A v2 set proves the baseline QuickSilver degree only (MUL gates, the
assert family, the norm S-box); prove and verify return an error for a circuit
above it.  The degree-7 `_d7` S-box circuits, the degree-16 Keccak / SHAKE /
SHA-3 circuits and the less-than and syndrome constraints (the designated
opener) therefore need a v3 set; with the v2 `em_*` sets the prover and proofs are
byte-identical.  v3 is selected purely by the param set (a `vole_kind` byte in
the 48-byte proof header); the same prove/verify entry points dispatch on it.

Concrete proof sizes by parameter set (GF(2⁸) AES-128 norm circuit, ℓ = 176),
the `f`-vs-`s` trade-off in detail, and what "EM" names (the
leaf-commitment parameter family, not an Even-Mansour OWF; the AES-128
example proves *standard* AES-128, the FAEST-128f statement): see
[`docs/DESIGN.md` → "Parameter Sets"](docs/DESIGN.md#parameter-sets).

---

## Multi-threading

Both proving and verifying can run across multiple cores.  The prover threads
its VOLE commit and its QuickSilver phase; the verifier threads the matching
VOLE reconstruct and QuickSilver-verify phase.  Threading is opt-in through the
`voleith_threading_opts_t *` argument carried by the prove / verify / commit /
reconstruct / respond entry points and by every ring-signature and
chunk-certificate sign / prove / verify function, which selects the worker
count.  A `NULL` options pointer means single-threaded, so callers
that pass `NULL` are unaffected; pass
`&(voleith_threading_opts_t){ .nthreads = 0 }` to use every physical core.

Work is partitioned on public structure only (the tau repetitions, circuit DAG
levels, column blocks), so a threaded proof or verify is **bit-identical** to
the serial one at any worker count and the constant-time posture is unchanged.
Speedup is largest on heavy circuits such as wide Merkle / Grøstl membership
trees; the grinding loop and the Fiat-Shamir tail stay serial.

See [`docs/DESIGN.md` → "Prover and Verifier Parallelism"](docs/DESIGN.md#prover-and-verifier-parallelism-threading)
for the design, the determinism argument, and the per-worker scratch model.

---

## Performance at a glance

Measured on an Intel Core i9-13950HX (8 performance + 16 efficiency cores),
Turbo off, worker sweep capped at 16 (`em_128f`; AES-256 at `em_256f`). "Speedup"
is the best threaded run over the single-threaded run of the same build;
"norm saving" is the proof-size reduction from the FAEST norm S-box at
byte-identical output. Single-threaded performance is essentially unchanged from
1.11.0. Full method, absolute timings, and the v1.11.0 baseline are in
[`docs/BENCHMARKS.md`](docs/BENCHMARKS.md).

| circuit | prove speedup | verify speedup | norm proof saving |
| --- | --- | --- | --- |
| AES-128 | 2.4x | 2.3x | 9.6% |
| AES-256 | 2.8x | 3.3x | 7.9% |
| Merkle membership, depth 10, Hirose | 2.1x | 2.3x | 20.7% |
| Merkle membership, depth 10, Grøstl-256 | 2.0x | 2.4x | 24.0% |

The threading speedup is largest where there are more VOLE repetitions to spread
(AES-256 verify, 3.3x) and plateaus around 2x on the memory-bandwidth-bound
membership trees; the norm proof saving grows with how S-box-dominated the
circuit is, approaching the 25% ceiling on the all-Grøstl tree. The prove
plateau at 8 workers is this laptop's 8 performance cores, not a threading
ceiling: verify already keeps gaining through 16 here, and on homogeneous
many-core hardware prove scales further.

---

## Design and architecture

See [`docs/DESIGN.md`](docs/DESIGN.md) for the full technical design,
including protocol layering, two-variant rationale, soundness-critical paths,
parameter-set sizing trade-offs, the indexed
Merkle trust model, and the future-work roadmap.

## Security practices

- **Constant-time comparisons.** All secret-dependent equality checks use
  `voleith_const_memcmp()`, never `memcmp`.
- **Secure zeroing.** All contexts holding key material, VOLE correlations,
  witness data, or transient cryptographic state are zeroed on free with
  `voleith_secure_zero()` (`explicit_bzero` on Linux and the BSDs, a loop of
  byte writes through a volatile pointer elsewhere, macOS included).
- **Secret-dependent branches and table lookups.**  The AES S-box is a
  fixed circuit of gates and constraints, not a table, and the AES and
  Grøstl witness builders, which run the cipher or the hash in the clear on
  the secret, compute it too (a fixed inversion chain, no table, no early
  exit).  The prover loops over
  secret bits select with masks.  Not every path of prove is claimed
  constant-time: `docs/DESIGN.md` ("What is claimed constant-time") lists
  what is, with the evidence, and what is not.
- **Constant-time field arithmetic requires GCC or Clang.** The software
  GF(2^k) multiply keeps its masked, branch-free reduction constant-time with
  an inline-asm optimizer barrier.  The build hard-errors (`#error` in
  `core/field_scalar.c`) on compilers that lack it (e.g. MSVC) rather than
  silently emitting a variable-time path, so the constant-time guarantees here
  apply to GCC/Clang targets only.
- **The constant-time guarantee is tied to the default build.** A run of the
  timing harness (`tools/dudect/`) holds for the machine, compiler and flags
  it ran on, and no run is published with the library: run it on your own
  build. Do not add `-flto` without re-running the timing suite and
  re-checking the disassembly: LTO can
  inline both voleith's own optimizer barrier and ichor's out-of-line CT
  barriers (`ichor_ct_mask64` and friends) and silently reintroduce a
  secret-dependent branch. This matters most on the designated-opener path,
  whose constant-time property rests entirely on ichor's primitives and has no
  voleith-side dudect target of its own. Re-verifying after any toolchain change
  is the builder's responsibility.
- **Proofs from releases before 2.0.0 do not verify.** Provers in 1.0.0 -
  1.13.0 derived the VOLE root seed from public data, so each of their proofs
  discloses its witness. No verifier accepts them and there is no option to.
  `voleith_proof_seed_is_public()` tells such a proof apart from other
  failures.
- **Two-phase commit needs caller randomness.** `*_prove_commit` takes
  `rho`, `lambda / 8` bytes that the caller must draw from a strong random
  source for every call, because the caller chooses `chall_1` afterwards.
  The library has no random source of its own. Reusing `rho` with equal
  inputs and answering under two challenges discloses the witness. Answer
  each commitment once.
- **One-shot proving is deterministic unless a seed is given.** `*_prove`
  takes an optional `seed` of `lambda / 8` bytes. Without it, equal inputs
  give the same proof, so a proof of a guessable witness confirms the guess.
  The library refuses a witness of fewer than `lambda` bits without a seed;
  it cannot tell whether a longer witness is guessable. Pass a fresh random
  seed whenever the witness is not a high-entropy secret.
- **Security findings.** `docs/SECURITY_FINDINGS.md` lists what was found in
  1.0.0 - 1.13.0 and in the review before 2.0.0, who is affected and what to
  do.
- **Every proof carries the 48-byte header.** There is no header-less proof
  format: verification rejects a proof without a well-formed header as
  malformed, and checks the header against the caller's circuit and
  parameter set before it reconstructs the commitment. The
  `VOLEITH_LEGACY_VERIFY` build option of earlier releases is removed.
- **Soundness-critical paths implemented per spec.** The QuickSilver
  multiplication check, VOLEHash, and Fiat-Shamir transcript composition
  follow the FAEST specification of the parameter set in use (v2.0 for the
  v2 sets, v3.0 for the v3 sets) with no optimisation that changes what is
  checked.  One step is not part of FAEST and has an error term of its own:
  the designated opener's syndrome constraints are folded with a weight key.
  It and the other constructions that are not in FAEST are listed with
  their soundness error in `docs/DESIGN.md` ("Soundness error of
  constructions that are not in FAEST").
  Where the hash inputs differ from the specification because the statement
  is an arbitrary circuit, the differences are listed in
  `docs/FS_HASH_INPUTS.md`.
- **Parameter validation at the API boundary.** Every public entry point calls
  `voleith_params_validate()` before any work.
- **Provers reject invalid witnesses upfront.** Both proof-system variants
  fail fast when the witness violates a circuit constraint, rather than
  publishing a proof the verifier would later catch.

See [`docs/DESIGN.md`](docs/DESIGN.md#design-decisions-and-non-features) for
the full security-architecture write-up.

---

## Correctness testing

One library binary contains every compiled-in backend. `ctest` runs each
backend test twice on every host, once with hardware dispatch (`<NAME>`) and
once with the software floor forced via `ICHOR_FORCE_BACKEND` (`<NAME>_sw`).
The backend tests are those of the dispatched kernels, of the code that is
field arithmetic on top of them, of the software ciphers and hashes the
circuits are checked against, and one full proof per stack; the tests of the
layers above run once, with hardware dispatch
(`-DVOLEITH_TEST_SW_ALL=ON` gives every test its `_sw` twin). Both paths
are validated against the same known-answer vectors from multiple independent
sources:

- **AES primitive:** FIPS 197 (Appendices A and B), NIST SP 800-38A
  Appendix F.1, NIST CAVP AESVS (GFSbox, KeySbox, VarKey, VarTxt).
- **AES-CMAC:** RFC 4493 Examples 1-4, NIST CAVP CMAC vectors (partial /
  complete blocks, K1 / K2 paths, truncated tags).
- **KDF-CTR(AES-CMAC):** NIST CAVS 14.4 (4 vectors, AES-128 / AES-256).
- **Grøstl-256 / Grøstl-512:** NIST Grøstl ShortMsgKAT and LongMsgKAT
  known-answer vectors plus the Monte Carlo Test; the GF(2⁸) circuit is
  cross-checked against the software hash on every test run.
- **GF(2^k) arithmetic:** `faest-ref` Appendix A.1 known-answer vectors for
  every field size from GF(2^8) to GF(2^256).
- **PRG / GGM tree / vector commitment / AES circuit:** cross-validated
  against `faest-ref` test vectors at FAEST-EM-128F.
- **Proof system:** round-trip valid proofs, invalid-witness rejection,
  per-section tamper detection, cross-seed replay protection, instance
  binding, two-phase commit/respond consistency.

The full test-vector inventory is in
[`docs/DESIGN.md`](docs/DESIGN.md#correctness-testing).

---

## Public API and compatibility

The public API is what four umbrella headers in `include/` declare, directly
or through the headers they include:

| Header | Contents |
|---|---|
| `voleith.h` | Bit-level (GF(2)) circuits and prover; AES, CMAC, KDF, SHA-3 / SHAKE; bit-level Merkle trees and ring signatures |
| `voleith_gf8.h` | GF(2⁸) circuits and prover; norm and d7 AES, CMAC, KDF, Grøstl; node hashes, Merkle trees, ring signatures, opener; Reed-Solomon erasure coding |
| `voleith_gf16.h` | GF(2¹⁶) circuits and prover; RLNC |
| `voleith_parsers.h` | Bristol Fashion and Shipshape circuit files |

Include these four, not the headers they include.
[`docs/PUBLIC_API.md`](docs/PUBLIC_API.md) lists every public header and
name. It is generated from the sources by `tools/public_api/public_api.py`
and checked in the test suite and the pipeline. A library header that is not
listed there is internal and may change in any release.

Names: every public function, type, enumeration constant and macro starts
with `voleith_` or `VOLEITH_`, and so does every symbol the library exports.

Compatibility within 2.x:

- **Source.** A program that uses only the public API and compiles against
  2.a also compiles against 2.b for b > a.
- **Structs.** New fields may be added to public structs in a minor release.
  Zero-initialise an options struct (`voleith_threading_opts_t opts = {0};`);
  a zero field means the default. Use the named parameter sets
  (`voleith_params_em_128f` and so on) through a pointer; do not build a
  `voleith_params_t` by hand.
- **Wire formats.** Proofs, signatures and the other serialized objects keep
  their bytes within 2.x; the formats, their versions and the rules are in
  [`docs/WIRE_FORMATS.md`](docs/WIRE_FORMATS.md).
- **Binary.** Not promised. Recompile against each minor release. The shared
  library's soname carries the major and minor version for that reason.

There are no install rules; add the library to a CMake project with
`add_subdirectory` and link `voleith_core`.

Moving from 1.x: `tools/migrate_2_0/rename_2_0.py` rewrites the renamed
identifiers in a caller's sources (the list is
`tools/migrate_2_0/renames.txt`).

---

## Getting started

### Build

Requirements: CMake 3.16+, a C17 compiler (GCC or Clang), Linux or macOS
(x86_64 or aarch64). Little-endian hosts only: a big-endian build is refused at
compile time (`core/field.h`), because the library and `libtalos_ichor` have
not been audited or run on one. No third-party dependencies. The shared layer-0
symmetric primitives (AES, SHAKE/SHA3, Grøstl) come from **libtalos_ichor**, a
first-party Talos library bundled as a git submodule under `third_party/` and
built as part of this project; clone with `--recursive` (or run `git submodule
update --init`) so it is present. The default build is a single-binary fat
library that compiles every available backend (AES-NI, ARMv8 Crypto, CLMUL,
PMULL, plus portable constant-time fallbacks) and selects among them at runtime
based on the host CPU. There is no per-host build step.

```sh
git clone --recursive <repo-url>
cmake -B build
cmake --build build -j$(nproc)
ctest --test-dir build/tests --output-on-failure
```

Build options. The first four are *lean-build opt-outs*: omit a hardware
backend to shrink the binary or target a deployment that will never see the
corresponding ISA. The portable bitsliced AES backend and constant-time
scalar field backend are always compiled as the unconditional dispatch
floor.

| Option | Default | Description |
|--------|---------|-------------|
| `VOLEITH_AES_NI`       | ON  | Compile the x86_64 AES-NI backend |
| `VOLEITH_ARMV8_AES`    | ON  | Compile the aarch64 ARMv8 Crypto AES backend |
| `VOLEITH_CLMUL`        | ON  | Compile the x86_64 CLMUL field-multiply backend |
| `VOLEITH_PMULL`        | ON  | Compile the aarch64 PMULL field-multiply backend |
| `VOLEITH_BUILD_SHARED` | OFF | Build shared library (`libtalos_voleith.so`/`.dylib`) in addition to the static library. It exports `voleith_*`, `VOLEITH_*` and `ichor_*` only; the soname is `major.minor` |
| `VOLEITH_SANITIZE`     | OFF | Instrument the library, tests, and examples with ASan + UBSan (dev/CI; see [Sanitizer builds](#sanitizer-builds-asan--ubsan)) |
| `VOLEITH_TEST_SW_ALL`  | OFF | Register the software-profile `_sw` twin of every test, not only of the backend tests (see [Correctness testing](#correctness-testing)) |
| `VOLEITH_SANITIZE_THREAD` | OFF | Instrument the library, tests, and examples with ThreadSanitizer to find data races in the pooled prover/verifier paths (dev/CI; mutually exclusive with `VOLEITH_SANITIZE`/`VOLEITH_FUZZ`; see [Sanitizer builds](#sanitizer-builds-asan--ubsan)) |

The public prover functions wipe 64 KiB of stack below themselves before
they return, and each prover pool job does the same on its worker
(`core/stack_scrub.h`). The wipe needs 68 KiB (its size plus 4 KiB) below
the call on the calling thread, and below the job on a pool worker; a
thread with less faults on its guard page. For such threads build with a
smaller size: `-DVOLEITH_STACK_SCRUB_BYTES=n` in `CMAKE_C_FLAGS` (0 turns
the wipe off). The public witness builders and packers wipe 16 KiB below
themselves in the same way (`-DVOLEITH_BUILDER_SCRUB_BYTES=n`, plus 4 KiB).

A lean build deployed to a hardware-capable host emits a one-shot stderr
notice naming the missing backend and the configure flag that re-enables
it (suppressible with `VOLEITH_QUIET=1` in the environment). The dispatch
machinery, lean-build trade-offs, the `ICHOR_FORCE_BACKEND` testing
override, and the constant-time guarantees across every compiled-in
backend are documented in
[`docs/DESIGN.md` → Runtime Hardware Dispatch](docs/DESIGN.md#runtime-hardware-dispatch-single-binary-fat-builds).

### Sanitizer builds (ASan / UBSan)

`-DVOLEITH_SANITIZE=ON` instruments the library, tests, and examples with
AddressSanitizer and UndefinedBehaviorSanitizer (GCC or Clang). Use a
**dedicated build directory** so the instrumented binaries never land in a
release artifact:

```sh
cmake -B build-san -DVOLEITH_SANITIZE=ON -DCMAKE_BUILD_TYPE=RelWithDebInfo
cmake --build build-san -j$(nproc)

cd build-san
UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1 \
ASAN_OPTIONS=abort_on_error=1:detect_leaks=1 \
ctest --output-on-failure
```

Notes:

- The build aborts on the first UBSan finding (`-fno-sanitize-recover=all`), so
  a violation fails the offending `ctest` case instead of printing a warning the
  run otherwise ignores.
- Each backend test is registered twice (hardware dispatch and an
  `ICHOR_FORCE_BACKEND` software-forced `_sw` variant), so a single `ctest`
  run sanitizes both the hardware AES-NI / CLMUL paths and the portable
  constant-time floor.
- The instrumented software backends are slow without optimization. Build at
  `-O1` or above: `RelWithDebInfo` as above, or `Debug` with
  `-DCMAKE_C_FLAGS_DEBUG="-g -O1"` to keep `assert()` live, as the CI
  `sanitize` job does.
- LeakSanitizer (bundled with ASan) is on by default. Some test harnesses leak
  scratch allocations on an early failed check; for a first pass focused on
  memory-safety and UB, add `detect_leaks=0` to `ASAN_OPTIONS`, then re-run with
  leak detection on.
- `VOLEITH_SANITIZE` is ignored when `VOLEITH_FUZZ=ON`, which already applies the
  same sanitizers plus libFuzzer. Always configure into a fresh build directory;
  reusing one with different flags picks up a stale CMake cache.

### ThreadSanitizer builds (data races)

`-DVOLEITH_SANITIZE_THREAD=ON` instruments everything with ThreadSanitizer, the
data-race detector for the pooled prover/verifier paths (BAVC commit/reconstruct,
ConvertToVOLE, QuickSilver accumulate, the opener syndrome t-loop). TSan reports
the exact racing read/write pair with both stacks on a **single** run: it does
not need the race to actually produce a wrong answer, so one run of a pooled test
localizes a race that otherwise reproduces only intermittently. It shares
shadow-memory machinery with ASan and cannot be combined with `VOLEITH_SANITIZE`
or `VOLEITH_FUZZ`; use a dedicated build directory and keep `VOLEITH_THREADS=ON`
(a serial build has nothing to race).

```sh
cmake -B build-tsan -DVOLEITH_SANITIZE_THREAD=ON -DCMAKE_BUILD_TYPE=RelWithDebInfo
cmake --build build-tsan -j$(nproc)

# The pooled opener verify is the slow opener tests, so run them (not -LE slow):
cd build-tsan
TSAN_OPTIONS=halt_on_error=1:second_deadlock_stack=1:history_size=4 \
ctest -R "opener|thread_determinism" --output-on-failure

# Or a single heavy test directly:
TSAN_OPTIONS=halt_on_error=1 ./tests/test_rs_bit_opener
```

Notes:

- On Linux hosts with high mmap randomization (`vm.mmap_rnd_bits=32`), prefix the
  run with `setarch "$(uname -m)" -R` so TSan can map its shadow memory, exactly
  as the ASan workaround above. The CI `sanitize-thread` job does this.
- ichor's lock-free pool internals may draw TSan reports that reflect *its* own
  synchronization rather than a voleith bug; the frames that matter here are in
  `proof/verifier.c`, `proof/prover.c`, `vole/vole_crt.c`, and `vole/vc.c`. A TSan
  suppressions file (`TSAN_OPTIONS=suppressions=...`) can silence third-party
  frames if they drown out the signal.

### Minimal example

Prove and verify knowledge of an AES-128 key satisfying `AES(k, plaintext) = ciphertext`:

```c
#include "voleith_gf8.h"

int main(void) {
    voleith_gf8_circuit_t *c = voleith_gf8_circuit_new();

    voleith_gf8_wire_id key[16], pt[16], ct_expected[16], ct[16];
    for (int i = 0; i < 16; i++) key[i]         = voleith_gf8_add_witness(c);
    for (int i = 0; i < 16; i++) pt[i]          = voleith_gf8_add_instance(c);
    for (int i = 0; i < 16; i++) ct_expected[i] = voleith_gf8_add_instance(c);

    voleith_aes128_norm_gf8_circuit(c, key, pt, ct);   /* norm form: v2 set */
    for (int i = 0; i < 16; i++)
        voleith_gf8_assert_equal(c, ct[i], ct_expected[i]);

    uint8_t witness[VOLEITH_AES128_NORM_GF8_WITNESS_BYTES]; /* key + S-box witness */
    uint8_t instance[32];        /* plaintext || ciphertext */
    /* ... populate witness and instance ... */

    voleith_proof_t proof;
    const uint8_t fs_seed[] = "my-application-domain-v1";
    voleith_gf8_prove(&proof, &voleith_params_em_128f, c,
                      witness, sizeof(witness), instance, sizeof(instance),
                      fs_seed, sizeof(fs_seed) - 1, NULL, NULL);

    int ok = voleith_gf8_verify(&proof, &voleith_params_em_128f, c,
                                instance, sizeof(instance),
                                fs_seed, sizeof(fs_seed) - 1, NULL);

    voleith_proof_free(&proof);
    voleith_gf8_circuit_free(c);
    return ok == 0 ? 0 : 1;
}
```

See `examples/example_aes_gf8.c` for the complete runnable version including
witness construction with `voleith_aes128_norm_gf8_build_witness`.

---

## Examples

Runnable example programs in `examples/` exercise every circuit building
block in both proof-system variants, plus the Bristol Fashion parser:

| Example | What it proves |
|---------|----------------|
| `example_aes.c` / `example_aes_gf8.c`             | Knowledge of an AES-128 / AES-256 key |
| `example_aes_cmac.c` / `example_aes_cmac_gf8.c`   | Knowledge of a CMAC key producing a given tag |
| `example_kdf.c` / `example_kdf_gf8.c`             | Correct KDF-CTR(AES-CMAC) derivation from a secret key |
| `example_merkle_hirose_gf8.c`                    | Membership of a secret leaf at a public position in a Merkle tree: Hirose-AES-256 node hash (32-byte nodes, `voleith_node_hash_hirose_fixed32_norm`) through the vt-driven `voleith_merkle_vt_gf8_path_circuit`, plus prove/verify timing |
| `example_grostl_fixed_merkle.c`                   | The same statement with the fixed-input Grøstl-256 node hash (`voleith_node_hash_grostl256_fixed_norm`) |
| `example_indexed_merkle_gf8.c`                    | Non-membership of a value in an indexed Merkle tree (`voleith_merkle_vt_gf8_indexed_nonmember_circuit`, AES-DM node hash) |
| `example_bristol_aes128.c`                        | AES-128 key knowledge from a circuit loaded via the Bristol Fashion parser |
| `example_rs_v2_linkable_gf8.c`                    | Composable ring signature with a linkable nullifier: same signer+scope links, different scope does not |
| `example_rs_v3_attribute_gf8.c`                   | Composable ring signature proving a hidden attribute is in a public range (`age in [18,120]`) |
| `example_rs_v4_claimable_gf8.c`                   | Composable ring signature with a claimable commitment: sign anonymously, later claim authorship |
| `example_rs_v6_forward_secure_gf8.c`              | Forward-secure ring signature: sign at epoch 0, advance, sign at epoch 5, retired-epoch refusal, verifier epoch-window policy |
| `example_rs_v5_designated_opener_gf8.c`           | Designated-opener ring signature: enroll with the opener id in the leaf, sign anonymously, verify, then a designated opener traces the signature back to the signer (split-custody narrative) |
| `example_rs_composite_gf8.c`                      | All composable modules in one proof (membership + revocation + nullifier + spent-set + attribute + commitment) |
| `example_rs_chunk_membership.c`                   | RS storage use case end-to-end: FWK-blinded chunk membership certificate, retriever verify/dedup/decode, and the capability-3 consistency check |
| `example_rs_heal.c`                               | Healer repair flow: decode a dataset once from k survivors, then re-encode several lost chunks bit-identically (digests unchanged) |
| `example_rs_wire.c`                               | The RS dataset on the wire: serialize the descriptor and per-chunk packet, then parse them back, recompute R, and verify the certificate from the bytes |
| `example_aes_norm_d7_gf8.c`                       | AES-128 / AES-256 key knowledge with the FAEST norm and degree-7 S-boxes side by side, norm under the v2 prover and d7 under the v3 prover: identical ciphertext, witness bytes and proof size of each |
| `example_membership_vt_norm_d7_gf8.c`            | Depth-10 Merkle ring-membership (hidden leaf) comparing the `_norm` and `_d7` node-hash vts across the leaf / node hash choices a deployment would pick |
| `example_membership_bit_vt_fips202.c`            | Depth-10 base-GF(2) Merkle membership size breakdown across FIPS 202 node hashes: SHAKE128 and SHA3-256 (lambda 128), SHAKE256, the SHA3-512-leaf/SHAKE256-inode mix, and pure SHA3-512 (lambda 256) |
| `example_threading_aes_gf8.c` / `example_threading_membership_vt_gf8.c` / `example_threading_rlnc_gf16.c` | Prover speedup from the tau-rep thread pool at varying worker counts (AES, depth-10 Merkle membership, and the GF(2¹⁶) RLNC counterpart); the emitted proof is bit-identical at every count |
| `example_threading_verify_aes_gf8.c` / `example_threading_verify_membership_vt_gf8.c` | Verifier-side speedup from the thread pool (the verify twins of the prover threading examples); accept / reject is bit-identical at every worker count |

Each example builds the circuit, generates a valid witness, produces a proof,
verifies it, and prints circuit statistics (AND-gate count, ell, proof size)
plus PASS/FAIL.  After building, run them from the build directory:

```sh
./build/examples/example_aes_gf8
./build/examples/example_rs_composite_gf8
```

### Prove / verify benchmarking

`example_merkle_hirose_gf8` includes a small wall-clock benchmark in addition
to the correctness check.  It runs a few warmup iterations, then times 25
prove and 100 verify calls, and reports min / median / mean / max in
milliseconds.  `example_membership_vt_norm_d7_gf8` times the same statement
shape across the node hashes, and `example_bench_release` is the release
benchmark harness (norm and degree-7 forms).  To minimise scheduler noise,
pin the run to a single core with `taskset(1)`:

```sh
taskset -c 0 ./build/examples/example_merkle_hirose_gf8
```

The minimum is the cleanest estimate of intrinsic cost (timing noise on a
loaded OS is one-sided slow); the median is the typical run.  Quiesce other
CPU-heavy processes first.  Disabling CPU frequency scaling
(`cpupower frequency-set -g performance` on Linux) and SMT/Hyper-Threading
sibling load further reduces variance if you need it.

See [docs/DESIGN.md → Performance Benchmarking](docs/DESIGN.md#performance-benchmarking)
for the methodology and for the pattern to instrument your own circuits the
same way.

---

## References

Protocol specification (FAEST v2.0), academic papers (VOLEitH, QuickSilver,
half-tree, Hirose, Grøstl), standards documents (FIPS 197, FIPS 202, NIST SP
800-38A / 800-108r1, RFC 4493, RFC 6962), and reference implementations
(`faest-ref`, used as a test oracle only): see
[`docs/DESIGN.md` → References](docs/DESIGN.md#references).

The "Standards and specifications implemented" table near the top of this
README lists every standard the library implements, with a one-line role
description per standard.

---

## License

This project is licensed under the GNU Affero General Public License,
version 3.0 (AGPL-3.0-only). See [LICENSE](LICENSE) for the full text.

This library is a clean-room implementation derived from the FAEST v2.0
specification.  The FAEST reference implementation (`faest-ref`, MIT licensed)
was used only as a test oracle to generate known-answer vectors; no source code
was copied from it.

---

## Contributing and Issues

Bug reports and security issues should be filed on the project repository.
Security-sensitive reports should be sent privately to the maintainers before
public disclosure.
