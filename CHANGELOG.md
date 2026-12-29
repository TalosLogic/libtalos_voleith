# Changelog

All notable changes to libtalos_voleith are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [2.0.0] [2026-12-29]

Security release. Proofs and signatures made by any earlier release disclose
their witness and no longer verify. The proof format and the signature-layer
`fs_seed` change; see "Changed" for what callers must do.
`docs/SECURITY_FINDINGS.md` describes the findings named in the "Security"
section in full and says what users of 1.0.0 - 1.13.0 have to do.

### Security

`docs/SECURITY_FINDINGS.md` describes every finding named here: the
mechanism, the releases affected, what was measured, the fix and its tests.
The four entries below are the ones a user of 1.0.0 - 1.13.0 has to act on;
the tables after them list all findings by the identifier or the title they
have in that document. What a caller has to change because of the fixes is
the first entry of "Changed".

- **Witness recovery from any proof (all releases 1.0.0 through 1.13.0;
  finding S1).** The prover derived its VOLE root seed as
  `H_3(header || fs_seed)`, both public (the verifier needs them for
  `chall_1`). Anyone holding a proof and its public inputs could recompute
  the root seed, rebuild the VOLE mask, and unmask the full witness from the
  proof's `d` field: the signing key for a signature, and the signer's key
  and tree position for a ring signature. FAEST derives the seed as
  `H_3(sk || mu || rho)`; the secret input was lost when the signature was
  generalized to arbitrary circuits. Affects all three provers (GF(2),
  GF(2^8), GF(2^16)), v2 and v3, one-shot and two-phase, and everything
  built on them (`voleith_rsv1_*`, `voleith_rs_*`, the erasure-code proofs).

  Fixed: the root seed is now
  `H_3(header || le64(witness_bits) || witness || le64(instance_bytes) || instance || le64(fs_seed_bytes) || fs_seed || rho)`
  (`voleith_fs_root_seed_*` in `proof/fiat_shamir.h`). The witness supplies
  the secrecy; absorbing the instance and `fs_seed` guarantees one root seed
  is never used for two statements.

  **Every secret that was ever proven with an affected release must be
  treated as disclosed to anyone who saw the proof.**

- **A proof could be made for a false statement (all releases 1.0.0 through
  1.13.0; finding R1).** The QuickSilver check sends the hashed coefficients
  of the constraint polynomials except the highest one, and a constraint is
  checked only if its value is that highest coefficient: degree 3 on the v2
  parameter sets, the circuit's degree on the v3 sets. MUL / AND gates and
  `assert_product` on v2 sets, and `assert_zero` / `assert_equal` on v2 and
  v3 sets, were accumulated at their own lower degree, so their values sat
  in coefficients that are sent. A prover that sent the true coefficients
  for values violating those constraints was accepted. On v3 sets the same
  held for a MUL gate in a circuit of degree above 2 (the d7 circuits).
  Every public output of every circuit is tied by an `assert_zero` or
  `assert_equal`, so a proof, a signature or a ring signature could be
  produced without the secret. Affects all three provers (GF(2), GF(2^8),
  GF(2^16)) and everything built on them. Verification under an affected
  release gives no assurance that the prover knew a witness. FAEST is not
  affected: its constraints all have the check degree (v2.0 Fig. 6.23), and
  FAEST v3.0 raises lower ones with `DegLift` (Fig. 7.3).

  Fixed: every constraint is raised to the check degree by the matching
  power of Delta, in the prover and the verifier of all three fields, and
  MUL / AND / PRODUCT use `key[a]*key[b] + Delta*key[c]` on v2 sets as on
  v3. Proof sizes do not change; proof bytes do.

- **No verifier accepts a proof made by 1.0.0 - 1.13.0 (finding S2).** Such
  a proof authenticates nothing, because its witness is public. It fails
  verification on every path because of the format change, and the one-shot
  verifiers also reject it explicitly: its `iv` field is part of the same
  public `H_3` output as its root seed, which
  `voleith_proof_seed_is_public()` recognizes. There is no option to accept
  such proofs.

- **Fixed-key AES-CMAC tree hash is forgeable (1.13.0 and earlier; finding
  N8).** The CMAC node hash computed an inner node as `CMAC(K_node, L || R)`
  and a leaf as `CMAC(K_leaf, data)`, with both keys fixed constants in the
  library. CMAC is secure only while its key is secret. With the key known,
  a sibling can be computed for any root, any node and any position with two
  AES operations, so a membership or non-membership proof for a leaf that is
  not in the tree verifies; and a 16-byte leaf is recovered from its leaf
  hash, so a ring-signature public key computed with it reveals the secret
  key. Affected: `merkle_circuit` and `indexed_merkle_circuit` with
  `VOLEITH_MERKLE_HASH_AES_CMAC` or `VOLEITH_MERKLE_HASH_AES256_CMAC`; the
  same two choices in `merkle_gf8_circuit` and `indexed_merkle_gf8_circuit`;
  the node hash `voleith_node_hash_aes_cmac128` in every form, in the
  generic Merkle and indexed-Merkle circuits and as `tree_hash` or
  `owf_hash` of a ring signature; and the Shipshape node-hash types
  `aes_cmac_128` and `aes_cmac_128_norm`.

  Fixed by removal; see "Removed". AES-CMAC with a secret key is not
  affected: `voleith_aes_cmac_circuit`, `voleith_kdf_ctr_cmac_circuit`,
  their GF(2⁸) forms, and the ring-signature nullifier
  `AES-CMAC(sk, scope)`.

  **A tree or ring built with a CMAC node hash gives no assurance. Rebuild
  it with another node hash, and treat any ring-signature secret key whose
  public key was computed with it as disclosed.**

  The Shipshape node-hash types `aes_cmac_128` and `aes_cmac_128_norm` are
  removed with Shipshape format major 2 (see "Changed"); they have no
  successor.

- **Findings in the proof-system core,** from the witness leak and a
  review against the FAEST v2.0 and v3.0 specifications:

  | ID | Finding | Affected releases |
  |---|---|---|
  | S1 | Root seed derived from public data only | 1.0.0 - 1.13.0 |
  | S2 | Old proofs must be rejected | 1.0.0 - 1.13.0 |
  | S3 | One two-phase commitment answerable twice | 1.0.0 - 1.13.0 |
  | S4 | Signature layers bind the message with 64 bits | 1.0.0 - 1.13.0 |
  | S5 | No `H_4`; `iv` taken from the proof | 1.0.0 - 1.13.0 |
  | S6 | Grinding counter in host byte order | 1.0.0 - 1.13.0 |
  | S7 | Deterministic one-shot proof confirms a guessed witness | all |
  | S8 | v3 secrecy depends on the first lambda witness bits | 1.13.0 (v3 sets) |
  | S9 | `H_4` did not bind the statement digest on v3 sets | 1.13.0 (v3 sets) |
  | N1 | VOLE hash given element count instead of bit count (GF(2^8), GF(2^16), v2) | GF(2^8): all; GF(2^16): 1.9.0+ |
  | N2 | v2 VOLE hash region does not grow with constraint degree | 1.11.0+ |
  | N3 | GF(2) v2 witness length not a multiple of 8 | all |
  | N4 | v3 used beyond the witness length its proof covers | 1.13.0 (v3 sets) |
  | N5 | Parameter validation accepts unusable structs | all |
  | N7 | Key order, memory hygiene, byte order, stale comments | various |
  | N8 | Fixed-key AES-CMAC used as a tree hash | 1.0.0 - 1.13.0 |

- **Findings of the review before the release,** over the circuits, the
  signature, opener, erasure and RLNC layers, the two-phase interface, error
  paths, timing and the parsers. R10, R12, R24 and R30 were in code written
  for 2.0.0 and are not findings against a release:

  | ID | Finding | Affected releases |
  |---|---|---|
  | R1 | Constraint check did not enforce constraints below the check degree | 1.0.0 - 1.13.0 |
  | R2 | Syndrome constraint: two violations could cancel in the constraint hash | 1.11.0 - 1.13.0 |
  | R3 | Circuit builders could stop early and leave the circuit ok | 1.0.0 - 1.13.0 |
  | R4 | Opener, GF(2^8): padding bits of the packed support free | 1.11.0 - 1.13.0 |
  | R5 | Opener, GF(2): committed support not constrained | 1.13.0 |
  | R6 | Fixed-width leaf hashes truncated a wider record | 1.4.0 - 1.13.0 |
  | R7 | GF(2) Keccak round match: failed allocation dropped a segment from the check | 1.13.0 |
  | R8 | Opener: opening check accepted the support in any order | 1.11.0 - 1.13.0 |
  | R9 | Opener: caller-built parameter struct, caller-chosen KDF IV | 1.11.0 - 1.13.0, not traced |
  | R11 | Bristol parser: header counts not bounded | 1.5.0 - 1.13.0 |
  | R13 | Erasure retriever: chunk store sized before R was checked | 1.9.0 - 1.13.0 |
  | R14 | GF(2) validator accepted malformed high-degree and syndrome entries | 1.13.0 |
  | R15 | Two-phase: documented `chall_1` length was the v2 length | 1.13.0 (v3 sets) |
  | R16 | Two-phase: respond did not check the circuit | 1.0.0 - 1.13.0 |
  | R17 | v2: committed length narrowed to 32 bits without a bound | 1.0.0 - 1.13.0 |
  | R18 | Failed allocation in the opening gave a second proof on one commitment | 1.0.0 - 1.13.0 |
  | R19 | Keccak round match: prover scratch freed unwiped | 1.13.0 |
  | R20 | Keccak round match: table built at first use without synchronisation | 1.13.0 |
  | R21, R22, R31 | AES and Grostl witness builders: secret-dependent time, secret-indexed table | 1.12.0 - 1.13.0 |
  | R23 | Epoch-hash preimage option accepted with the nullifier | 1.10.0 - 1.13.0 |
  | R25 | GF(2) ring signature, commitment + opener: committed identity not tied to the opened one | 1.13.0 |
  | R26 | GF(2) ring signature: public syndrome with pad bits accepted | 1.13.0 |
  | R27 | GF(2^8) layout builders returned 0 for a short circuit; packer wrote past its buffer | not traced |
  | R28 | Syndrome over committed syndrome wires: no proof verifies | 1.11.0 - 1.13.0 |
  | R29 | Upfront syndrome evaluation branched on the secret error positions | 1.11.0 - 1.13.0 |
  | R32 | Prover loops branched on secret bits | 1.0.0 - 1.13.0 |
  | R33 | Secret buffers freed or left on the stack without a wipe | not traced |
  | R34 | Witness packers: Merkle path walk selected on the signer's leaf index | 1.8.0 - 1.13.0 |
  | R35 | Opener tag: first byte not checked when a signature was read | 1.11.0 - 1.13.0 |

- **Defects of released versions fixed without a finding number,** found
  while the format and interface changes of 2.0.0 were made:

  | Defect | Affected releases |
  |---|---|
  | Circuit fingerprint did not cover every constraint table | before 2.0.0 |
  | The circuit evaluators read past the syndrome matrix | 1.11.0 - 1.13.0 |
  | Circuit validation accepted two malformed side-table entries | 1.11.0 - 1.13.0; 1.12.0 - 1.13.0 |
  | A three-factor product was not refused on a v3 parameter set | 1.13.0 (v3 sets) |
  | Shipshape: no bound on calls or constraints that add no wire | 1.6.0 - 1.13.0 |
  | Shipshape: the cost of name lookup grew with the square of the scope | 1.6.0 - 1.13.0 |
  | Shipshape: a subcircuit signature could repeat a name | 1.6.0 - 1.13.0 |
  | Shipshape witness generation: choosing the regions to dispatch compared every pair | 1.6.0 - 1.13.0 |
  | Shipshape: a `bit` subcircuit parameter accepted a `byte` wire | 1.6.0 - 1.13.0 |

- **Review passes after R35.** None of what they found is a way to make a
  verifier accept a false statement. In code of a released version:

  | Item | What, in released code |
  |---|---|
  | Witness builders left key bytes on the stack; two path walks followed a secret index | spilled copies of keys below public witness builders; path walks of the secret-index chunk certificate (1.9.0 and later) and of three Shipshape witness backends (1.6.0 and later) selected on a bit of the secret index |
  | Code that followed a secret position | the indexed-Merkle lookup scanned and compared on the signer's leaf (its time gave the gap of the public list that holds the leaf); sibling reads at an address the leaf index chose; the opener's verify left between its stages; the evaluators returned at the first violated constraint |
  | Less-than and syndrome over wires that are not bits; relations the evaluators skipped; lengths and indexes without a bound | GF(2^8) and GF(2^16): the operand wires of a less-than and the index wires of a syndrome constraint must be bits by construction, which the library had left to the circuit's author; the GF(2) evaluator skipped the monomial and the round match; lengths near `SIZE_MAX`; indexes outside their tree |
  | Arguments that were accepted and are refused now | thirteen functions; table in the findings document |
  | Two-phase verify, GF(2^8) and GF(2^16): a NULL parameter set was read before it was checked (1.12.0) | NULL dereference |
  | GF(2) ring signature: the validator had no strength rule for the epoch hash (1.13.0) | caller-supplied hash only |
  | Opener syndrome: the range check of the support stopped at the first index out of range (1.11.0 - 1.13.0) | time of a refused call followed the position |
  | Third review pass | lengths whose count wraps in the variable-leaf Hirose node hashes and the Grostl hash builders |
  | AS-Waksman router: a select on a secret bit could be compiled to a jump | on one build, the instruction path of the router followed bits derived from the secret permutation; depends on the compiler |
  | Fourth review pass | the GF(2^8) packer copied the key into the caller's buffer before it refused NULL records; witness sizes that do not fit a `size_t` of 32 bits |

### Changed

- **Interface and behaviour changes that come with the security fixes.**
  The last column names the finding in `docs/SECURITY_FINDINGS.md`, which
  has the reason and the tests: "unnumbered" is its section "Defects of
  released versions fixed in 2.0.0 without a finding number" and "passes"
  its section "Review passes after R35".

  | What | Change | Finding |
  |---|---|---|
  | `voleith_chall1_bytes` | takes the parameter set, `voleith_chall1_bytes(params)`, and returns the length for it (88 / 128 / 168 bytes on the v2 sets, 136 / 200 / 264 on the v3 sets); `voleith_chall1_bytes_crt` is removed | R15 |
  | `voleith_prove_respond`, `voleith_verify_respond` and the `gf8_` / `gf16_` forms | take `chall_1_len` after `chall_1` (in `voleith_gf8_verify_respond` it comes before `pool`) and return -1 unless it is `voleith_chall1_bytes(params)`; they return -1 for a circuit other than the one committed or reconstructed | R15, R16 |
  | `voleith_bristol_config_t` | new field `max_wires` and new code `VOLEITH_BRISTOL_ERR_LIMIT`. 0 selects `VOLEITH_BRISTOL_DEFAULT_MAX_WIRES` (2^28); a caller may set it lower, or higher up to the format's 32-bit maximum. **Initialize the whole struct** (`= {roles, n, 0}` or `= {0}`): a struct declared without an initializer leaves the new field indeterminate, and a two-field initializer draws `-Wmissing-field-initializers` under `-Wextra`. No Bristol Fashion file that parsed before is refused, unless it declares more than 2^28 wires and the caller keeps the default; a file with a header defect and a malformed gate line now reports the header-level code first | R11 |
  | `voleith_rs_retriever_init` | verifies `R` against `(merkle_root, metadata)` before it allocates. A caller that passed an `R` that does not match the root and metadata now gets `VOLEITH_EC_ERR_VERIFY` from init instead of a retriever that rejects every chunk | R13 |
  | The opener functions that take a `const voleith_rs_opener_argus_params_t *` | accept only the pointer `voleith_rs_opener_argus_params()` returns and refuse any other struct, including a byte-identical copy (`VOLEITH_RS_OPENER_EARGS`; 0 from `_tag_bytes` and `_prim_id`; no write from `_ds_iv`). A caller that copied a parameter row must pass the library's pointer instead | R9 |
  | `voleith_rs_opener_argus_verify`, `voleith_rs_opener_shake_verify` | return `VOLEITH_RS_OPENER_EARGS` unless the support is strictly ascending. A tag whose `hash_id` this build does not have gives EUNSUPPORTED also when its syndrome does not match (it gave ESYNDROME) | R8, passes |
  | `voleith_rs_sig_unpack_init`, `voleith_rs_sig_unpack`, `voleith_rs_opener_argus_tag_parse` | a blob whose OPENER section is not `1 + block_bytes + key_bytes` long, does not start with the set's primitive id, or is present under a configuration without the opener is rejected; `_tag_parse` returns `VOLEITH_RS_OPENER_EUNSUPPORTED` for a tag whose first byte is not the set's primitive id. Every blob the library writes reads as before | R35 |
  | v3 parameter sets | a proof is rejected at prove and at verify when `ell' = committed bits + d - 1` (committed bits include the lambda-bit prefix) exceeds 123,744 for em_256s_v3, 187,560 for em_128s_v3, or 284,288 for the other four v3 sets. New `voleith_v3_max_hash_rows(params)` and `VOLEITH_V3_MAX_HASH_ROWS_W{6,7,8}` in `proof/proof.h` report the limit. Larger statements must use a v2 set; the v3-only circuits (opener, Keccak/SHAKE, syndrome) cannot be proven above it | N4 |
  | v2 parameter sets | prove and verify return -1, and `voleith_*_proof_byte_size` returns 0, for a VOLE length above `VOLEITH_V2_MAX_VOLE_BITS` (2^32 - 8) bits | R17 |
  | `voleith_gf8_assert_product3` | on a v3 set, prove and verify return an error for a circuit with any three-factor product | unnumbered |
  | `voleith_gf8_assert_lt`, `voleith_gf16_assert_lt` and the two `assert_syndrome` builders of those fields | the operand wires of a less-than entry and the index wires of a syndrome entry must be bits by construction. A circuit built by hand over bare witness wires is refused by the validators, and so by prove and verify, until each such wire gets `assert_product(c, w, w, w)`; that adds no VOLE slot and changes the circuit's fingerprint. A less-than width and a syndrome index width above `VOLEITH_QS_D_MAX - 1` = 31 are refused | passes |
  | Syndrome constraints, all three fields | the `s` wires must be public: an instance wire, a constant, or a gate with no VOLE slot whose operands are all public. An entry with `n0 * p` above 2^32 - 1 is refused | R28, unnumbered |
  | `voleith_gf8_assert_aes_norm_roundpair` and the degree-7 form | `voleith_gf8_circuit_validate` refuses an AES round-pair entry whose state is not 16 bytes | unnumbered |
  | Shipshape files | a name that appears twice in a parameter list, or twice in an output list, is `VOLEITH_SHIPSHAPE_ERR_REDEF`; an argument bound to a `bit` or `bit[N]` parameter must be `bit`-typed, `VOLEITH_SHIPSHAPE_ERR_TYPE` otherwise (declare the witness `bit`, or narrow the wire with `ASSERT_BIT` before the call); `ASSERT_SYNDROME` over `s` wires that are not public is a type error. These refuse files that 1.x accepted | unnumbered, R28 |
  | `*_circuit_eval`, `voleith_shipshape_witness_gen` | the evaluators can fail on allocation, which they report as -1 like their other errors; the self-check of the witness generator reports that as `VOLEITH_SHIPSHAPE_WITGEN_ALLOC` | R29 |
  | `voleith_rs_config_validate` | returns -1 for `epoch_hash_preimage_ok` with `scope_bytes > 0` | R23 |
  | `voleith_rs_membership_validate`, `voleith_rs_config_validate` | reject revocation, spent set and commitment whose record does not fit the leaf function of `tree_hash`. Use `hirose_fixed96`, `grostl256_fixed128` or `grostl512_fixed256`, or a variable-leaf hash, for those modules | R6 |
  | `voleith_rs_bit_config_validate`, `voleith_rs_membership_bit_validate` | the `cr_bits` of the epoch hash must be at least the tree hash's; the key, scope and commitment widths are at most 256 bytes (`VOLEITH_RS_MEMBERSHIP_BIT_SK_MAX_BYTES`, `VOLEITH_RS_BIT_FIELD_MAX_BYTES`) | passes |
  | GF(2) ring signature with the opener | the circuit asserts that the support is ascending and in range. Its degree becomes 17 for 128_5 and 18 for 256_2 and 256_5 (16 for 128_2, unchanged); measured at ring depth 10, proofs grow by 55 bytes for 128_5 and by 120 bytes for 256_2 and 256_5. Circuit fingerprints and proof bytes change for all four sets. Signing a support that is not ascending, distinct and in range fails, and sign and verify refuse an `opener_s` with a bit above `p` set | R5, R26 |
  | GF(2) ring signature with commitment and opener | the opener id is the first `key_bytes` of the commitment witness. The circuit, the witness layout and the proofs of configurations that enable both change; a configuration with one of the two, or neither, is unchanged | R25 |
  | GF(2^8) ring signature with the opener, sets 128_2, 256_2, 256_5 | the circuit gains one constraint, so its fingerprint and proof bytes change; sizes do not, and 128_5 is unchanged. `voleith_rs_sign` returns -1 for a public syndrome whose pad bits are set | R4, passes |
  | `voleith_rs_pack_witness`, `voleith_rs_bit_pack_witness` | return -1 for a revocation or spent-set neighbour index outside its tree, which was taken modulo the tree size. `voleith_rs_bit_pack_witness` also returns -1 for a leaf index outside the tree (taken modulo the tree size before) and tests the epoch index against the epoch tree | passes |
  | Circuit fingerprints | every circuit fingerprint changes (new domain tags `voleith-circuit-cf-v2`, `voleith-gf8-circuit-cf-v2`, `voleith-gf16-circuit-cf-v2`), and with it the `circuit_fp` field of every proof header and every Shipshape registry body hash | unnumbered |
  | Proof bytes | change for every proof (every constraint is raised to the check degree) and again for circuits with a syndrome constraint (new weights); sizes do not | R1, R2 |
  | Stack use of the prover and of the witness builders | 64 KiB of stack are wiped below every public `*_prove`, `*_prove_commit` and `*_prove_respond` and below every pool job of the prover; the wipe needs `VOLEITH_SCRUB_STACK_NEED(size)` of stack (71,680 bytes with the default). The size is the compile-time macro `VOLEITH_STACK_SCRUB_BYTES`; 0 turns the wipe off. The public witness builders and packers wipe `VOLEITH_BUILDER_SCRUB_BYTES` (16 KiB; 0 turns it off; the wipe needs 18,432 bytes of stack) | R33, passes |
  | Builders, witness builders, validators and size functions | refuse arguments they accepted (key lengths other than the two AES ones, lengths that wrap, zero counts and widths, NULL arguments): the tables of R3 and of "Arguments that were accepted and are refused now", and the list of "Less-than and syndrome over wires that are not bits" | R3, passes |
  | `voleith_bavc_open`, `voleith_open` (`vole/vc.h`, `vole/vole.h`; not in `docs/PUBLIC_API.md`) | return `VOLEITH_BAVC_OPEN_RETRY` (1) for "more than `T_open` nodes" and -1 for an error. A caller that compared their result with -1 to detect the node bound must compare with `VOLEITH_BAVC_OPEN_RETRY` | R18 |
  | `voleith_vole_hash` (`proof/vole_hash.h`; not in `docs/PUBLIC_API.md`) | takes the data length in bits (`x0_bits`) | N1 |
  | `voleith_vc_params_init`, `voleith_bavc_commit`, `voleith_bavc_open`, `voleith_bavc_reconstruct_ex` (`vole/vc.h`; not in `docs/PUBLIC_API.md`) | the initializer takes only the nine `(lambda, tau, w_grind, T_open)` tuples of the twelve named sets and refuses `n_leafcom != 2`; the other three return -1 for a struct that is not what the initializer makes | N5, passes |
  | `voleith_keccak_rm_init` (`proof/keccak_roundmatch.h`; not in `docs/PUBLIC_API.md`) | removed: the table it built is a compile-time constant | R20 |
  | `voleith_rs_opener_kdf_aesdm_d7_build_witness` (`circuits/rs_opener_gf8_circuit.h`; not in `docs/PUBLIC_API.md`) | returns `int` and refuses a NULL argument and an empty support | passes |

  New with these fixes: `tools/ct_trace` (opt-in,
  `-DVOLEITH_BUILD_CT_TRACE=ON`, x86_64 Linux), which records the program
  counter of every instruction of a call for two secrets and passes when
  the two records are equal (R32); `core/ct_mask.h`; eleven dudect targets
  in `tools/dudect/targets_prover_ct.c` and two for the AES witness
  builders; and the section "What is claimed constant-time" of
  `docs/DESIGN.md`.

- **Size functions give 0 for a length their builder refuses.**
  `voleith_keccak_sponge_perms` gave a count for SHAKE with an `out_bits`
  of 0 or not a multiple of 8, and for a `msg_bits` that is not a
  multiple of 8; `voleith_keccak_sponge_witness_bytes` gave `msg_bits / 8`
  for every refused argument. `voleith_kdf_ctr_cmac_norm_gf8_n_aes_calls`
  and `_witness_bytes`, and the two `_d7_` ones, gave the key length for
  an output of no bytes and a size, wrapped for the largest lengths, for
  an output of more than 2^32 - 1 blocks. All six return 0 there, as
  `voleith_rs_opener_dem_shake_bit_state_bytes` does. The four KDF ones
  return 0 for a fixed input above the builders' limit as well (1,020
  bytes; they gave a size, a wrapped one where `4 + fixed_input_bytes`
  wraps), and the two `_witness_bytes` for a key that is not 16 or 32
  bytes.
  A caller that sized a buffer with one of them for a call that fails now
  gets 0, not a size. Test: `tests/test_length_bounds.c`.

- **A build with both stack-wipe sizes 0 has no unused function.** With
  `VOLEITH_STACK_SCRUB_BYTES` or `VOLEITH_BUILDER_SCRUB_BYTES` set to 0
  clang reported the wipe's helpers as unused (`-Wunused-function`); they
  are compiled only where a wipe uses them. `core/stack_scrub.h` says that
  `VOLEITH_NOINLINE` is empty for a compiler other than gcc and clang and
  what that means for the wipe.

- **The Keccak sponge builder takes a SHA-3 function at its own output
  length only.** FIPS 202 fixes the output of SHA3-224, SHA3-256, SHA3-384
  and SHA3-512 at 224, 256, 384 and 512 bits. `voleith_keccak_sponge_circuit`
  with one of the four and another `out_bits` adds nothing and fails the
  circuit, `voleith_keccak_sponge_build_witness` writes nothing, and
  `voleith_keccak_sponge_perms` returns 0. A shorter value is a truncation
  the caller does outside the function, on a prefix of the output wires,
  with the lower collision resistance of the shorter value. For another
  length from the function itself, use SHAKE128 or SHAKE256, which take any
  multiple of 8 as before. The library's own uses (SHA3-256 and SHA3-512
  node hashes at 256 and 512 bits) are not affected.

- **`voleith_keccak_sponge_build_witness` returns `int`.** It was `void`
  and wrote nothing when it refused an argument (a NULL pointer, a bit
  count that is not a multiple of 8, an output of 0 bits, an unknown
  function, a SHA-3 function with another output length). It returns -1
  for that and 0 otherwise; the SHAKE and SHA-3 node hashes and the GF(2)
  opener DEM return its error and no longer copy from the unwritten
  buffer. A caller that ignores the result compiles as before.

- **`voleith_aes_cmac_norm_gf8_build_witness` and
  `voleith_aes_cmac_d7_gf8_build_witness` return `int`.** They were `void`
  and wrote nothing, the tag included, when they refused an argument (a
  NULL key or buffer, a key length other than 16 or 32, a NULL message with
  a length). They return -1 for that and 0 otherwise; the KDF witness
  builders and `voleith_rs_pack_witness` return their error. A caller that
  ignores the result compiles as before; the three examples that call them
  check it.

- **Builders refuse zero counts** (a KDF output of no bytes, a range check
  of width 0, an RLNC membership relation with `k = 0`, an opener DEM over
  an empty support): listed in `docs/SECURITY_FINDINGS.md`, "Arguments that
  were accepted and are refused now".

- **`tools/ct_trace`: stricter, and two more workloads.** A workload name
  that matches nothing is an error (exit status 2; it was ignored, and the
  status was 0 if another name matched). A record with no instruction in
  it fails (two empty records compared equal). Every child ends with the
  process that reads its record (`PR_SET_PDEATHSIG`): a tracer stopped by
  a timeout left two traced children running. `SIGCHLD` is reset to its
  default at start: a parent that ignored it made every `waitpid` fail.
  New workloads: `gf16_v3_syn` (the syndrome constraint over GF(2^16),
  27,434,869 instructions) and `vole_commit` (`voleith_commit` with no
  pool on two root seeds, 17,646,971). The second closes a gap: on a v2
  set the commitment jobs of a prove run on the worker thread, which is
  not traced, and the description of the prove workloads read as if they
  were recorded. 35 workloads in all; the nine of "Code that followed a
  secret position" (`docs/SECURITY_FINDINGS.md`) make 44.

- **`tools/ct_trace`: the commitment of a prove is recorded; four more
  workloads.** The prove workloads ask for one thread and pass no pool, the
  options a caller who passes none gets. The library then starts no thread,
  and the BAVC commitment, the PRG expansion and ConvertToVOLE run on the
  traced thread: they are in the record of every prove workload, where
  before they ran on a worker and were not. The records are about five
  times as long (`gf8_v2_mul`: 3,545,207 instructions with the pool,
  18,760,912 without). Other changes:
  - The four packer workloads compare leaf index 0 with 7 (it was 5): the
    two indexes differ in every direction bit.
  - The three syndrome workloads use the supports (3, 5) and (7, 8), which
    have the same syndrome `s_0 = s_1 = 1`. The supports used before,
    (2, 2) and (9, 9), both gave the zero error vector, so the product
    with `M` saw the same input in both classes. The setups check both
    supports with the evaluator.
  - New workloads: `vole_commit_192f` (44,228,948 instructions),
    `vole_commit_256f` (77,187,770), `vole_commit_128s` (126,326,046, of a
    default record size of 134,217,728) and
    `shipshape_witness_merkle_backend` (a Merkle path through the
    registered construction backend, direction bits 000 against 111;
    4,278,945).
  - With `--whole` a divergence is still only reported, but a workload
    whose child crashed, whose call failed or whose record is full now
    fails the run; it returned 0.
  - `ct_trace.c` says what a pass does not show: a secret length inside
    one size class of a libc memory function (the `memcpy` of glibc runs
    the same instructions for 3,000 and 3,001 bytes), and that a count is
    not a constant of the build.

  48 workloads; all pass on the library built from the commit before this
  one, 27 minutes with `--jobs 7` on 16 cores. The largest records:
  `vole_commit_128s`, `bit_v3_lt_256` (109,187,817) and `keccak_rm_segment`
  (101,483,083).

- **`tools/ct_trace`: sixty more workloads, in six files by area.** The
  review of the secret-handling paths traced 244 workloads outside the
  tree; 187 entry points of the library take a secret and 145 of them were
  in no workload of the tool. Sixty of the 244 are now in the tree, one
  for each function family the tool did not reach, so that a later change
  to one of them can be traced again. `ct_trace.c` reads seven tables
  (`ct_trace.h` lists them; a name that occurs twice is an error), and
  `--all` runs all 108.

  | File | Workloads | What they call |
  |---|---|---|
  | `workloads_bit.c` | 5 | `voleith_prove` on circuits with XOR, NOT, constants, AND, less-than, a monomial and two syndromes; `voleith_prove_commit`, `voleith_prove_respond`; the VOLE hash, KOS check, root-seed derivation and bit-ness helpers directly, at 128, 192 and 256 bits |
  | `workloads_gf8.c` | 5 | `voleith_gf8_prove` on circuits with every gate kind, PRODUCT3 and a Grostl norm round pair (v2), a generic degree-7 S-box and a Grostl d7 round pair (v3); the two-phase entries; `voleith_gf8_qs_prove_crt` on an AES d7 round pair with a less-than and a syndrome |
  | `workloads_field.c` | 8 | the software and carry-less field kernels; `voleith_vole_commit_crt`, `voleith_vcrt_apply_wcrt`; GF(2^16) proves with every gate kind and with a less-than; `voleith_gf16_prove_respond` |
  | `workloads_builders.c` | 14 | the AES-256, CMAC, KDF, Grostl-256/512, Keccak-f[1600] and sponge witness builders; the leaf hash and leaf witness of the Hirose and Grostl node-hash vtables; the four members of the SHAKE128 one |
  | `workloads_rs.c` | 16 | `voleith_rs_pack_witness` and `voleith_rs_bit_pack_witness` with revocation, nullifier, spent set, commitment, attributes, epoch tree and opener; the ring builders; nullifier, commitment, claim and leaf hash; the epoch key schedule; the opener's syndrome, KDF, pad and SHAKE keystream; `voleith_rs_sign` on a ring of depth 1 up to `chall_3` |
  | `workloads_erasure.c` | 12 | `voleith_ec_matrix_invert_ct`; confidential RLNC key generation, encryption and decryption; `voleith_perm_gf16_route`; the confidential-RLNC, RLNC and chunk-certificate witness builders; `voleith_rs_tree_root`; Shipshape witness generation through the AES and construction backends |

  Against the workloads as the review ran them: one thread and no pool, as
  above; the less-than operands and syndrome index wires of the GF(2^8)
  and GF(2^16) circuits carry the bit mark the validators now require; no
  workload that was expected to diverge (the controls, and the known
  early exits of `voleith_rs_recover_index` and
  `voleith_rs_retriever_decode`) is in the selection. All 60 pass on the
  library built from the commit before this one: 14 minutes with
  `--jobs 6` on 16 cores, the two classes equal in every record. The
  largest: `rs_gf8_sign` (59,164,554 instructions), `gf8_v3_mixed`
  (35,633,861), `gf16_v3_lt` (33,813,308). Not in the tree: the other 184
  workloads of the review, which stay a result of that review only.

- Tests made able to fail on what they test:
  `tests/test_circuit_validate_bit.c` passed a missing instance to the
  prover for the ten syndrome circuits the validator must refuse (the
  eleven high-degree ones have no instance), so for those "the prover
  refuses" held whatever the validator said; it passes an instance of the
  circuit's length, and one valid syndrome circuit is proved and verified
  with the same arguments. `tests/test_rs_bit_opener.c` and
  `tests/test_rs_opener_compose_gf8.c` say which of their pad-bit checks
  tests the rule (the sign one; a signature never verifies against
  another syndrome, which is in the Fiat-Shamir seed).

- More tests of that kind, from the review of the secret-handling paths.
  `tests/test_builder_alloc_fail.c`: nine witness-side sweeps (the two
  KDF witness builders, the four functions of the SHAKE node hash, the
  DEM states builder, and the two composable ring-signature packers on a
  ring with revocation, nullifier, spent set and commitment: 5 and 33
  allocations), each allocation failed in turn; a packer that dropped
  the result of a builder it calls would return 0 there, which no test
  showed. Not seen by a sweep: a caller's check of a builder that never
  allocates. `tests/test_argument_checks.c`: the index width of the three
  indexed-Merkle builders (only the target width was tested).
  `tests/test_rs_opener_compose_gf8.c`: every pad bit of the public
  syndrome, one at a time (bit 7 only was set). `tests/test_keccak_proof.c`:
  since the prover refuses a state that breaks the round match, the four
  "prove refuses or verify refuses" checks no longer reached the
  verifier; the verifier is given a proof of such a state again (made by
  the test-only unchecked prover of `proof/prover_internal.h`).
  `tests/test_length_bounds.c`: the epoch index of the GF(2) packer, and
  the three zero arguments of the DEM states builder, which were tested
  only in a test that is not built on macOS.

- Documentation: `proof/rs_gf8.h` and `proof/rs_bit.h` state the pad-bit
  rule of the public syndrome at the `opener_s` field (`rs_bit.h` said
  only that the low `p` bits are bound). `proof/rs_opener_shake.h` said
  the SHAKE primitive id is written into a tag's first byte; it goes into
  the IV only, and `voleith_rs_opener_argus_tag_parse` refuses a tag
  whose first byte is not the set's own hash id. `parsers/bristol.h`:
  `ERR_WIRE_ORDER` is also returned for an output wire id out of range.
  `core/stack_scrub.h` gives the figure for a caller-built syndrome entry
  of 31 index bits (about 65 KiB by the measured slope, above the default
  wipe). Ten comments in `proof/` still used the names of the 1.x layout
  ("zero-form", "zero error").

- Documentation: the README and `docs/DESIGN.md` said that
  `voleith_secure_zero` is `memset_s` on macOS. It is `explicit_bzero` on
  Linux and the BSDs and a loop of byte writes through a volatile pointer
  elsewhere, macOS included (`memset_s` is Annex K, which the library does
  not use). Both texts are corrected.

- Documentation: `proof/rs_gf8.h` says that the `VRSC` envelope
  authenticates nothing, so a caller-defined section is bound to the
  signature only if the caller puts it in the signed message.

- Documentation: the node hashes of a signer's epoch tree (the field
  `public_nodes` of the epoch state, and `epoch_siblings` of a path) were
  called public in `proof/rs_gf8.h`, `proof/rs_epoch_gf8.h`,
  `proof/rs_epoch_bit.h` and `docs/RING_SIGNATURES_DESIGN.md`, and secret in
  a comment of `proof/rs_bit.c`. They hold no key: nobody signs or derives
  an epoch key with them. They are not for publication either: they
  determine the epoch root, which is the member's leaf in the ring (with
  attributes, the first part of its preimage), so whoever holds them can
  tell which member signs. A signature takes the sibling nodes as witness
  and shows them to no verifier, and the state's clear wipes them; both
  were so before. These texts, and the comments at the same fields in
  `proof/rs_bit.h` and `proof/rs_epoch_gf8.c`, now say this. No code
  changed.

- **`voleith_rs_opener_kdf_grostl256_d7_build_witness` returns `int`.** It
  was `void` and returned without writing the witness when its allocation
  failed. It now returns -1 for that and for a NULL argument, 0 otherwise,
  and `voleith_rs_pack_witness` returns its error. A caller that ignores the
  result compiles as before. Test of the builder:
  `tests/test_builder_alloc_fail.c`; no test makes the allocation fail
  inside `voleith_rs_pack_witness`.

- Documentation: comments that described earlier behaviour are corrected.
  `proof/gf8_prover.c` (two places) gave the multiplication check in the
  layout of 1.0.0 - 1.13.0; `proof/gf8_prover.c`, `proof/gf16_prover.c` and
  `proof/gf8_proof.c` used that layout's names ("value-form", "zero error");
  `proof/prover.h` said the top coefficient of `voleith_qs_prove_crt` is 0
  (it is the hash of the constraint values); `proof/rs_bit.h` gave degree
  16 for every GF(2) ring signature (17 or 18 with an opener);
  `circuits/node_hash_vt.h` named one table with a fixed leaf width (every
  fixed-input table has one); `parsers/bristol.h` and `docs/DESIGN.md` said
  the Bristol parser requires each input wire id to be below the output
  wire id (it requires the wire to be defined by the header or an earlier
  line, which is what third-party files need).

- Documentation: the header of `circuits/rlnc_gf16_cert_circuit.h` described
  a cross-proof "generation binding" as delivered. That mechanism was unsound
  and was removed before this release; the comment now says what
  `docs/ERASURE_CODES_DESIGN.md` says (the certificate proves knowledge of
  some invertible matrix and is bound to packets only inside one circuit, as
  in the confidential RLNC circuit). The three RLNC examples say what a NULL
  prover seed means.

- **The public API is defined, and every public name has the `voleith_`
  or `VOLEITH_` prefix.**
  - The public API is what four umbrella headers declare: `voleith.h`
    (bit-level), `voleith_gf8.h`, `voleith_gf16.h` (new: the GF(2¹⁶) prover
    and RLNC) and `voleith_parsers.h` (new: Bristol Fashion and Shipshape).
    `voleith.h` now also covers SHA-3 / SHAKE, the bit-level Merkle circuits
    and the bit-level ring signatures. `docs/PUBLIC_API.md` lists every
    public header and name; it is generated by
    `tools/public_api/public_api.py` and checked by the test
    `public_api_check` and the pipeline. Any other header is internal.
  - Renamed: 237 identifiers gain the prefix (names of code that 2.0.0
    removes are not counted or listed). Functions and types gain
    `voleith_` (`aes128_circuit` is `voleith_aes128_circuit`, `wire_id` is
    `voleith_wire_id`, `gf8_wire_id` is `voleith_gf8_wire_id`,
    `merkle_vt_gf8_path_circuit` is `voleith_merkle_vt_gf8_path_circuit`);
    macros and enumeration constants gain `VOLEITH_` (`GF8_WIRE_MUL` is
    `VOLEITH_GF8_WIRE_MUL`, `AES128_NORM_GF8_WITNESS_BYTES` is
    `VOLEITH_AES128_NORM_GF8_WITNESS_BYTES`). The full list is
    `tools/migrate_2_0/renames.txt`;
    `python3 tools/migrate_2_0/rename_2_0.py FILE...` rewrites a caller's
    sources. Proof bytes are not affected. Other entries of this section use
    the new names. The list also holds the six renamed fields of
    `voleith_shipshape_region_t` (see the Shipshape entry below). It also
    maps the thirty Grostl node functions, which were made internal and
    not removed (`grostl256_d7_gf8_node_circuit`
    and the like) to their prefixed names, which are in no public header
    any more (`circuits/grostl_gf8_node_internal.h`): for those the rename
    is correct and not enough, the caller moves to the node-hash vtable
    (`voleith_node_hash_grostl*`, `circuits/node_hash_vt.h`).
  - Proof-size functions take the circuit and are correct on v2 and v3 sets:
    `voleith_proof_byte_size(params, circuit)`,
    `voleith_gf8_proof_byte_size(params, circuit)`,
    `voleith_gf16_proof_byte_size(params, circuit)`. The forms that took
    `ell` gave the v2 size only; they and the two `_circuit` forms are
    removed. `voleith_qs_ell` is declared in `circuit.h`.
  - Compatibility in 2.x is source-level (README, "Public API and
    compatibility"). The shared library's soname is `major.minor` instead of
    `major`, and it exports `voleith_*`, `VOLEITH_*` and `ichor_*` only.
  - The library version macros are in `include/voleith_version.h`, included
    by every umbrella header.

- **Proofs and signatures created by 1.13.0 and earlier no longer verify.**
  Re-issue them with a 2.0.0 prover, after replacing the secrets they
  disclosed.
- **Proof format.** Same layout and sizes. The 16-byte field before `ctr`
  holds `iv_pre` instead of `iv`, and the commitment blob ends with `iv_pre`.
  `ctr` is little-endian on every host (unchanged on little-endian hosts).
- **Proving fails once all 2^32 grinding counters are used.** The loop that
  searches for `ctr` returns an error after the last value instead of wrapping
  round, as FAEST v3 specifies (Fig 8.2); the same bound applies to v2 sets.
  Not reachable in practice, and no proof bytes change.
- **Proof header format version is 2.** Byte 4 of every proof is `0x02`
  (`VOLEITH_PROOF_FORMAT_VERSION`). A header carrying the 1.x value `0x01` is
  rejected on that byte, ahead of the public-seed check. The layout is
  otherwise unchanged and is defined in `proof/proof_header.h`.
  - Byte 10, which tells a v2 proof from a v3 one, is now the named field
    `vole_kind` of `voleith_proof_header_t`. It was `reserved[0]`; `reserved`
    is now 5 bytes.
  - The parser accepts only 0 in `FS_KIND` and `BAVC_KIND`. The value 1 named
    features that were never implemented, and no prover could produce it.
  - Verifiers require header bytes 4 - 15 to be the ones their own parameter
    set produces, in addition to the two fingerprints, so a header cannot
    name a set other than the one the proof verifies under.
  - New helpers: `voleith_proof_header_is_1x()`,
    `voleith_proof_header_init()`, `voleith_params_set_id()`.
- **Every serialized format that carries a proof has a new version, and the
  1.x version is rejected.** A 1.x proof does not verify under 2.0.0, so the
  envelopes around it say so on their version byte. All formats, their
  versions and the 2.x compatibility rules are in `docs/WIRE_FORMATS.md`.

  | Format | 1.x | 2.0.0 |
  |---|---|---|
  | Proof header (`TLOS`) | 1 | 2 |
  | RSv1 ring signature, GF(2^8) (`VRS1`) | 1 | 2 |
  | RSv1 ring signature, bit-level (`VRB1`) | 1 | 2 |
  | Composable ring signature (`VRSC`) | 1, 2 | 3 |
  | Erasure chunk header | 0x01 | 0x02 |

  - `VRS1`, `VRB1` and the chunk header keep their layout; only the version
    byte differs.
  - `VRSC` has one layout, the tagged sections that were version 2: a
    37-byte header, then `tag | be32 len | payload` per section. The
    proof-only layout (version 1) is gone. `voleith_rs_sig_pack` writes one
    PROOF section, so `voleith_rs_sig_packed_len` is 42 + proof bytes (was
    41 +), and `VOLEITH_RS_SIG_HEADER_BYTES` is 37 (was 41).
    `voleith_rs_sig_pack_init` no longer takes a format argument.
  - Unchanged: the erasure metadata and descriptor, the epoch key states
    (`VRSE`, `VRSB`), the RLNC packet, the opener tag.
- **`VOLEITH_RSV1_FS_SEED_BYTES`, `VOLEITH_RSV1_BIT_FS_SEED_BYTES`,
  `VOLEITH_RS_FS_SEED_BYTES`, `VOLEITH_RS_BIT_FS_SEED_BYTES` and
  `VOLEITH_RS_CHUNK_CERT_FS_SEED_BYTES` are 64 (were 16).** Callers of the
  `*_compute_fs_seed` functions must size their buffer with the constant; a
  buffer hardcoded to 16 bytes overflows.
- **`*_prove_commit` and `*_prove_commit_ex` take a new last argument
  `const uint8_t *rho`:** `lambda / 8` bytes of caller-supplied randomness,
  mixed into the root seed. It must come from a strong random source and be
  fresh for every call; the library has no random source of its own. `NULL`
  is rejected with -1. One-shot proving is still deterministic.
- **GF(2^8) and GF(2^16) v2 proof bytes change.** Correcting the VOLEHash
  data length (finding N1) changes `u~`, and so every GF(2^8) / GF(2^16) v2
  proof and signature. GF(2) proofs and all v3 proofs are unaffected by this
  change.
- **Degree-`d` v2 proof bytes change for `d > 2`.** Growing the VOLEHash data
  region with the degree (finding N2) changes `u~` for any v2 proof whose
  constraint degree is above 2 (for example the degree-7 syndrome proof), on
  all three provers. Degree-2 (baseline) v2 proofs and all v3 proofs are
  unchanged. 2.0.0 also stops proving such circuits on v2 sets (see "v2
  parameter sets prove the baseline QuickSilver degree only" below).
- **GF(2) v2 proof bytes change when `ell` is not a multiple of 8.** The
  bit-exact split (finding N3) changes `u~` for any GF(2) v2 proof whose
  witness-plus-AND-gate count is not a multiple of 8. GF(2) proofs with `ell`
  a multiple of 8 are byte-identical.
- **All v3 proof bytes change.** Three v3-only changes contribute. The derived
  witness prefix (finding S8 and `docs/FS_HASH_INPUTS.md` D6) adds `lambda`
  committed bits to every v3 proof, so `d` and the `tau-1` correction columns
  each grow by `lambda/8` bytes - `tau * lambda/8` per proof, on all three
  provers; the circuit's committed rows now start at committed offset `lambda`
  bits. Separately, the v3 `iv` now binds the statement digest `mu`
  (`iv = H_4(iv_pre || mu)`; finding S9 and `docs/FS_HASH_INPUTS.md` D3), so
  the whole seed tree - and every byte derived from it - differs from a 1.13.0
  v3 proof even at the same size. Third, the v3 consistency hash now parses
  its key string `chall_1` in the FAEST v3 order
  `r0 | r1 | r2 | r3 | s0 | s1 | s2 | s3 | t` (spec figure 4.4) instead of
  `s0..s3 | t | r0..r3`. All parts are uniform, so this is security-neutral;
  it lets the hash be checked against the FAEST v3 reference vectors
  (`tests/vole_hash_crt_kat.inc`, `tests/test_vole_hash_crt.c`). v2 proofs
  are unaffected by all three.
- **Prove/verify API collapsed from 39 entry points to 18.** For each of
  `voleith_`, `voleith_gf8_`, `voleith_gf16_` there are now exactly six:
  `prove`, `verify`, `prove_commit`, `prove_respond`, `verify_reconstruct`,
  `verify_respond`. Each takes what its widest former variant took: explicit
  witness / instance lengths, and a threading-options pointer. `prove` gains a
  trailing optional `seed` (the one-shot counterpart of `rho`; `NULL` keeps a
  long-enough witness's proof deterministic - see the short-witness rule
  below). `verify_reconstruct` gains trailing `instance` /
  `fs_seed` (bound into the v3 `iv` via `mu`; see finding S9). A `NULL`
  threading-options pointer now means single-threaded on every merged entry
  point; pass `&(voleith_threading_opts_t){ .nthreads = 0 }` for every
  physical core. The removed `_ex` / `_v2` / `_v2_ex` names and their
  behaviours are folded into these; see "Removed".
- **Signature and certificate functions take threading options and an
  optional seed.** The functions above the provers now end the same way the
  provers do. `voleith_rs_sign` and `voleith_rs_bit_sign` absorb their `_ex`
  twins. Each function below gains the trailing arguments shown; pass `NULL`
  for each to keep the former behaviour and the former bytes.

  | Function | New trailing arguments |
  |---|---|
  | `voleith_rs_sign`, `voleith_rs_bit_sign`, `voleith_rsv1_sign`, `voleith_rsv1_bit_sign`, `voleith_rs_epoch_sign`, `voleith_rs_epoch_bit_sign` | `opts, seed` |
  | `voleith_rs_chunk_cert_prove`, `voleith_rs_chunk_cert_prove_secret_dir` | `opts, seed` |
  | `voleith_rs_verify`, `voleith_rs_bit_verify`, `voleith_rsv1_verify`, `voleith_rsv1_bit_verify` | `opts` |
  | `voleith_rs_chunk_cert_verify`, `voleith_rs_chunk_cert_verify_secret_dir` | `opts` |

  `opts` is a `const voleith_threading_opts_t *`; `NULL` is single-threaded,
  and neither the bytes nor the verdict depend on the worker count. `seed` is
  `lambda / 8` bytes of caller randomness, handed to the prover and absorbed
  as `rho`. With a `NULL` seed a signature or certificate is deterministic in
  its inputs, so anyone who holds those inputs, the key included, can
  recompute it and compare. The library has no random source; a seed must
  come from the caller and be used once.

  Three more functions gain a `const voleith_threading_opts_t *opts`, so
  that no proving or verifying entry point is single-threaded only:

  | Function | Where `opts` goes | What it threads |
  |---|---|---|
  | `voleith_gf16_verify` | last | the VOLE reconstruct; the GF(2^16) QuickSilver verify stays serial |
  | `voleith_verify_reconstruct` (GF(2)) | after `commitment_out`, as in the GF(2^8) and GF(2^16) forms | the BAVC reconstruct, and the QuickSilver verify in `voleith_verify_respond` through the context |
  | `voleith_rs_retriever_offer` | last | the chunk-certificate verify |

  `NULL` is single-threaded on all three. For the GF(2)
  `voleith_verify_reconstruct` that is a change in speed only: it had no
  options argument and always created a pool sized to the physical cores.
  Blobs and verdicts are the same at any worker count.
- **Big-endian hosts are refused at compile time.** Parts of the library
  moved field elements and hash words between byte buffers and 64-bit words
  in host byte order, so a big-endian build would have produced proofs no
  other build verifies. The v2 VOLE hash and the GF(2^128/192/256) byte
  converters in `core/field.h` now convert little-endian explicitly
  (`voleith_load64_le` / `voleith_store64_le`); formats and little-endian
  output are unchanged. Big-endian support is not finished (the rest of the
  library and `libtalos_ichor` are unaudited and untested there), so
  `core/field.h` stops such a build with `#error` until it is.

- **Custom parameter sets are no longer accepted.** Prove and verify reject
  any `voleith_params_t` that is not field-for-field one of the twelve named
  sets (a copy of one is fine). The FAEST specifications give fixed
  `(tau, w_grind, T_open)` rows and cover no other combination. A v2 set
  with only `vole_kind` flipped to v3 is not a v3 set for the f variants
  (they use a different `tau` and `T_open`): use the `_v3` structs.
- **v2 parameter sets prove the baseline QuickSilver degree only.** On a v2
  set (`em_128f` ... `em_256s`), prove and verify return -1 for a circuit
  whose QuickSilver degree is above 2 (`VOLEITH_QS_D_V2`; FAEST v2 calls this
  layout degree 3). This holds for all three provers, one-shot and two-phase.
  - Affected: the degree-7 `_d7` AES / Grøstl / Hirose circuits and node
    hashes, Keccak / SHA-3 / SHAKE, the less-than and syndrome constraints,
    and therefore the designated opener. Use the `_v3` set of the same level.
  - Not affected: MUL / AND gates, the assert family and the norm S-box
    circuits, which stay on v2.
  - Reason: on v2 a high-degree proof was larger and slower than on v3.
    Measured on the d7 AES-128 circuit with `em_128f`, single-threaded: v2
    6644 bytes, 21.9 ms prove, 14.2 ms verify; v3 5170 bytes, 9.4 ms, 4.8 ms.
  - The proof-size functions return 0 for such a circuit on a v2 set.

- **Ring-signature nullifier circuit follows the parameter set.** The
  GF(2^8) ring signature proves `T` with the norm AES-CMAC / KDF-CTR-CMAC
  circuit on a v2 set and the degree-7 one on a v3 set, in place of the
  frozen circuit on both. `T` does not change. Signatures that use the
  nullifier change in bytes and size (4-member AES-DM ring, 16-byte `T`:
  20,500 to 19,220 bytes on `em_128f`, 21,249 to 18,804 on `em_128f_v3`).
  `voleith_rs_build_circuit` takes the parameter set as a new third
  argument and `voleith_rs_layout_t` gains a leading `vole_kind` field.
- **The GF(2^8) designated opener has one key-derivation form and is
  v3-only.** The opener KDF / OTP hash is always emitted on the degree-7
  S-box form. `voleith_rs_build_circuit` returns -1 for a config with
  `enable_opener` set on a v2 parameter set, so `voleith_rs_sign` and
  `voleith_rs_verify` fail for that pair (signing already failed there, in
  the prover, since the v2 degree limit). The opener section of the
  cfg-fingerprint is `opener_set || SHAKE256(M)[0:16] || hash_id`; the
  optional form byte is gone. Measured for set `128_5`, a depth-2 Hirose
  `_d7` tree and `em_128f_v3`: 68,416 bytes with the former default form,
  57,536 now.
- **`include/voleith_gf8.h` exposes the norm and degree-7 circuits and node
  hashes only.** The frozen-S-box family of 1.x is no longer reachable
  through either umbrella header (see "Removed"). The umbrella now includes
  `aes_{norm,d7}_gf8_circuit.h`, `aes_cmac_{norm,d7}_gf8_circuit.h`,
  `kdf_ctr_cmac_{norm,d7}_gf8_circuit.h` and
  `grostl_{norm,d7}_gf8_circuit.h`, and `circuits/node_hash_vt.h` declares
  eight node hashes in a norm and a d7 form each. Use norm on a v2 parameter
  set and d7 on a v3 set; a v2 set rejects a d7 circuit and a v3 set rejects
  a norm circuit, as before:

  | 1.x name | v2 set | v3 set |
  |---|---|---|
  | `voleith_node_hash_<h>` | `voleith_node_hash_<h>_norm` | `voleith_node_hash_<h>_d7` |
  | `aes128_gf8_circuit`, `aes256_gf8_circuit` | `voleith_aes128_norm_gf8_circuit`, `voleith_aes256_norm_gf8_circuit` | `voleith_aes128_d7_gf8_circuit`, `voleith_aes256_d7_gf8_circuit` |
  | `aes_cmac_gf8_circuit` | `voleith_aes_cmac_norm_gf8_circuit` | `voleith_aes_cmac_d7_gf8_circuit` |
  | `kdf_ctr_cmac_gf8_circuit` | `voleith_kdf_ctr_cmac_norm_gf8_circuit` | `voleith_kdf_ctr_cmac_d7_gf8_circuit` |
  | `grostl256_gf8_circuit`, `grostl512_gf8_circuit` | `voleith_grostl256_norm_gf8_circuit`, `voleith_grostl512_norm_gf8_circuit` | `voleith_grostl256_d7_gf8_circuit`, `voleith_grostl512_d7_gf8_circuit` |
  | `merkle_gf8_*`, `merkle_grostl_gf8_*` | `voleith_merkle_vt_gf8_path_circuit` with a `_norm` node hash | the same with a `_d7` node hash |
  | `indexed_merkle_gf8_*`, `indexed_merkle_grostl_gf8_*` | `voleith_merkle_vt_gf8_indexed_nonmember_circuit` with a `_norm` node hash | the same with a `_d7` node hash |

  `<h>` is one of `aes_dm`, `hirose`, `hirose_fixed32`,
  `hirose_fixed96`, `grostl256_fixed`, `grostl512_fixed`,
  `grostl256_fixed128`, `grostl512_fixed256`. `aes_cmac128` has no
  replacement (see "Security"). A norm or d7 circuit computes
  the same function as the frozen one of the same name: ciphertexts, MACs,
  digests, node hashes and Merkle roots do not change. Witness layout and
  proof bytes do. A node hash's name is part of the ring-signature config
  fingerprint, so a ring config over a `_norm` or `_d7` node hash is a
  different config from the same one over the frozen node hash, and
  signatures do not carry over.

- **The erasure chunk tree's default node hash follows the parameter set.**
  With `node_vt == NULL` the chunk-certificate and retriever functions use
  fixed-input Grøstl in the norm form on a v2 set and in the d7 form on a v3
  set, in place of the frozen form on both. Chunk digests, leaves, Merkle
  roots, sibling paths and the dataset root `R` do not change. Default
  certificates change in bytes and size, and a 1.x default certificate no
  longer verifies. Measured, 256-chunk dataset (depth 8), public index,
  single-threaded proof bytes:

  | Profile | Parameter set | 1.x default (frozen) | 2.0.0 default |
  |---|---|---|---|
  | `VOLEITH_RS_CR_128` | `em_128f` | 284,020 | 214,900 (norm) |
  | `VOLEITH_RS_CR_128` | `em_128f_v3` | 301,239 | 154,634 (d7) |
  | `VOLEITH_RS_CR_256` | `em_128f` | 786,036 | 592,500 (norm) |
  | `VOLEITH_RS_CR_256` | `em_128f_v3` | not provable (witness above the v3 length limit) | 423,642 (d7) |

  Signature changes:
  - `voleith_rs_chunk_node_vt(cr, params)` and
    `voleith_rs_chunk_node_vt_resolve(cr, node_vt, params)` take the
    parameter set. `params` may be `NULL` when the result is used only to
    hash (the two forms hash alike); the norm form is returned.
  - `voleith_rs_chunk_cert_build_circuit`,
    `voleith_rs_chunk_cert_build_circuit_secret_dir`,
    `voleith_rs_chunk_cert_build_witness` and
    `voleith_rs_chunk_cert_build_witness_secret_dir` take
    `const voleith_params_t *params` (after the circuit argument on the two
    circuit builders, first on the two witness builders) and return -1 when
    it is `NULL`.
  - The proof, verify and retriever functions keep their signatures; they
    already took `params`.

  A named `node_vt` is used as given. The frozen form is no longer the
  default of anything in the public API.
- **One-shot `*_prove` rejects a short witness without a seed.** A witness of
  fewer than `lambda` bits (8 per GF(2^8) witness element, 16 per GF(2^16)
  witness element; gate outputs do not count) now returns -1 unless the
  optional `seed` is supplied (finding S7, `docs/SECURITY_FINDINGS.md`). A
  witness of `lambda` bits or more proven with a `NULL` seed is
  proven deterministically (`rho = 0`). The ring-signature and
  chunk-certificate functions have witnesses above `lambda` bits and prove
  deterministically
  unless the caller passes their own optional seed. The RLNC circuits have no
  proving function in the library: the caller proves them with
  `voleith_gf16_prove`, and a short or guessable witness (such as a secret
  coding vector) must be given a fresh random seed there.
- **Bit-level AES S-box is the Boyar-Peralta circuit (32 AND gates).** It
  replaces the 36-AND tower-field S-box of 1.x in `voleith_aes_sbox_circuit`; there is
  one bit-level S-box, not two. Function signatures and every output value
  (ciphertext, MAC, derived key) are unchanged. The gate stream,
  witness layout, circuit fingerprint and proof bytes change for every
  circuit built on it: `voleith_aes128_circuit`, `voleith_aes256_circuit`,
  `voleith_aes_cmac_circuit` and `voleith_kdf_ctr_cmac_circuit`. The GF(2⁸) circuits and the
  Bristol circuit files are not affected.

  | | 1.x | 2.0.0 |
  |---|---|---|
  | AND gates per S-box | 36 | 32 |
  | `voleith_aes128_circuit` | 7,200 | 6,400 |
  | `voleith_aes256_circuit` | 9,936 | 8,832 |
  | AES-128 proof, `em_128f` | 17,844 B | 16,244 B |
  | AES-128 proof, `em_128f_v3` | 18,427 B | 16,727 B |

  Proof sizes are measured on the 2.0.0 provers with each S-box. A caller
  that depended on the 1.x gate stream can build that S-box with the circuit
  API (`voleith_circuit_add_xor` / `_add_and`).
- **Shipshape format major 2. A `.shipshape 1` file does not load.** The
  header is `.shipshape 2` (minor 0) and the stdlib line restarts at
  `stdlib crypto-v1`; a major 1 header, and `crypto-v2` / `-v3` / `-v4`, are
  rejected with `VOLEITH_SHIPSHAPE_ERR_HEADER`. The opcode set is the one of
  1.1 (`SCALE_INSTANCE` is available at minor 0) and seven more (see
  "Added"). The registry changes;
  a removed name is `VOLEITH_SHIPSHAPE_ERR_REGISTRY`. Specification:
  `docs/specs/SHIPSHAPE_SPEC.md`; the major 1 text is kept as
  `docs/specs/SHIPSHAPE_SPEC_MAJOR1.md`.

  | | Major 1 (`crypto-v4`) | Major 2 (`crypto-v1`) |
  |---|---|---|
  | Standalone entries | 29 | 19 |
  | Node-hash types | 16 | 16 |
  | Hash-parametric entries | 3 | 6 |

  To port a file: change the two header lines and replace each removed
  name. A replacement computes the same function with the same signature;
  its witness, circuit and fingerprint differ. `_norm` is for the v2
  parameter sets, `_d7` for the v3 sets.

  | 1.x standalone entry | v2 sets | v3 sets |
  |---|---|---|
  | `aes/encrypt_rounds_128` | `aes/encrypt_rounds_128_norm` | `aes/encrypt_rounds_128_d7` |
  | `aes/encrypt_128` | `aes/encrypt_128_norm` | `aes/encrypt_128_d7` |
  | `aes/encrypt_rounds_256` | `aes/encrypt_rounds_256_norm` | `aes/encrypt_rounds_256_d7` |
  | `aes/encrypt_256` | `aes/encrypt_256_norm` | `aes/encrypt_256_d7` |
  | `cmac/aes_128` | `cmac/aes_128_norm` | `cmac/aes_128_d7` |
  | `cmac/aes_256` | `cmac/aes_256_norm` | `cmac/aes_256_d7` |
  | `grostl/hash_256` | `grostl/hash_256_norm` | `grostl/hash_256_d7` (new) |
  | `grostl/hash_512` | `grostl/hash_512_norm` | `grostl/hash_512_d7` (new) |
  | `grostl/hash_256_t27`, `grostl/hash_256_t27_norm` | none | none |
  | `grostl/hash_512_t59`, `grostl/hash_512_t59_norm` | none | none |

  | 1.x node-hash type | v2 sets | v3 sets |
  |---|---|---|
  | `aes_dm` | `aes_dm_norm` | `aes_dm_d7` |
  | `hirose` | `hirose_norm` | `hirose_d7` |
  | `hirose_fixed_32` | `hirose_fixed_32_norm` | `hirose_fixed_32_d7` |
  | `grostl_256_fixed` | `grostl_256_fixed_norm` | `grostl_256_fixed_d7` |
  | `grostl_512_fixed` | `grostl_512_fixed_norm` | `grostl_512_fixed_d7` |
  | `grostl_256`, `grostl_256_t27`, `grostl_512`, `grostl_512_t59` | none | none |
  | `aes_cmac_128`, `aes_cmac_128_norm` | none (see "Security") | none |

  `aes/sbox`, `aes/keyschedule_128`, `aes/keyschedule_256` and the 1.x
  `_norm` / `_d7` names not listed above are kept. Every node-hash type id is
  renumbered (0 - 15; a `_norm` type is even, its `_d7` twin the next odd
  number). New types: `hirose_fixed_96`, `grostl_256_fixed_128`,
  `grostl_512_fixed_256` and the eight `_d7` types.

  Other changes:
  - New hash-parametric entries `node_hash/leaf[H]`, `node_hash/inode[H]` and
    `merkle/path_from_leaf[H]`. A Merkle path with public directions is
    composed from the first two (`tests/data/shipshape/merkle_path_public.ship`).
  - Leaf rule. Each hash-parametric entry carries a leaf rule in its registry
    row (`voleith_ss_leaf_rule_t`, `voleith_shipshape_reg_hash_leaf_rule`,
    `voleith_shipshape_reg_hash_leaf_check`). With a fixed-leaf node hash,
    `merkle/path_secret` and `node_hash/leaf` accept leaf data up to the
    hash's leaf capacity (`leaf_block_bytes`), and
    `indexed_merkle/nonmember_secret` a record `2*tb + ib` up to it; 1.x
    required the fixed width exactly. `ring_sig/v1` still requires the fixed
    width exactly.
  - `voleith_shipshape_region_t`: the fields `cv2_valid`, `cv2_type_id`,
    `cv2_n_params`, `cv2_depth_param`, `cv2_leaf_param`, `cv2_params` are
    `hash_valid`, `hash_type_id`, `hash_n_params`, `hash_depth_param`,
    `hash_leaf_param`, `hash_params`.
  - `include/voleith_parsers.h` also includes
    `parsers/shipshape_witgen_dispatch.h` and
    `parsers/shipshape_witgen_construction.h` (witness-backend registration)
    and `core/util.h` (`voleith_secure_zero`, `voleith_const_memcmp`).
  - Witness backends: `parsers/shipshape_witgen_cmac_grostl.{c,h}` is removed
    (every entry it served is removed); `parsers/shipshape_witgen_aes.{c,h}`
    serves the three kept helper entries; the construction backends cover the
    16 node-hash types.
  - The generic witness generator fills the Grøstl d7 commitments.
  - The four `examples/example_shipshape_*.c` build from the umbrella headers
    only and use `hirose_fixed_32_norm`.
  - The length of a `++` call argument is bounded by `MAX_VECTOR_LEN`
    (2^20) while the argument is read, `VOLEITH_SHIPSHAPE_ERR_LIMIT` above
    it, as rule S8 of the specification requires. Before, an oversized
    argument was built in full and then rejected for its length.

- **AES S-box and key schedule: `circuits/aes_key_schedule_gf8_circuit.h`,
  a public header.** `circuits/aes_gf8_circuit.{c,h}` is renamed to it and
  holds what the norm and d7 circuits use: `voleith_aes_gf8_sbox`,
  `voleith_aes128_gf8_expand_key`, `voleith_aes256_gf8_expand_key`, the two
  `_expand_key_witness` builders and `VOLEITH_AES_GF8_AFFINE_MATRIX`. These
  functions did not change. `include/voleith_gf8.h` includes the header,
  because `voleith_aes{128,256}_{norm,d7}_gf8_encrypt_rk` take round keys
  that these functions produce. `AES128_GF8_KS_INVIN_BYTES` and
  `AES256_GF8_KS_INVIN_BYTES` are `VOLEITH_AES128_GF8_KS_INVIN_BYTES` (40)
  and `VOLEITH_AES256_GF8_KS_INVIN_BYTES` (52).
  `voleith_indexed_merkle_gf8_assert_lt` is declared in
  `circuits/indexed_merkle_vt_gf8_circuit.h`.
- **Tests: the software-profile `_sw` twin is registered for the backend
  tests only.** 38 tests keep it: those of the dispatched kernels, of the
  CRT VOLE, the VOLE hash and QuickSilver, of the software ciphers and
  hashes the circuits are checked against, and full proofs on each stack
  (`docs/DESIGN.md`, "Test methodology"). The other tests run once, with
  hardware dispatch. `-DVOLEITH_TEST_SW_ALL=ON` registers the twin of every
  test, as before.
  - `test_shipshape_all_entries_proof` proves every standalone entry and,
    for each node-hash type, one hash-parametric entry; all 96 cases are
    still parsed and their generated witnesses checked against every
    constraint. `test_shipshape_all_entries_proof_full` (label `slow`)
    proves all 96.
  - `test_shipshape_witgen_construction_handlers` is removed; its cases are
    a subset of `test_shipshape_witgen_construction_grid`.
  - The pipeline's `sanitize` job builds at `-O1`.
- **Header comments on what `fs_seed` has to bind are corrected.**
  `proof/proof.h` and `proof/gf8_proof.h` still said that the transcript does
  not bind the circuit, the parameter set or the format version, and that the
  caller must hash them into `fs_seed` until "auto-binding lands in 1.3.0".
  The 48-byte proof header has carried them, and `chall_1` has absorbed it,
  since 1.3.0. The comments now say what the library binds itself, give the
  limit of the 16-byte fingerprints (`docs/FS_HASH_INPUTS.md`, D4), and show
  the header and `iv_pre` in the layout of the commitment blob. Comments only.

### Added

- **`tools/ct_trace`: sixteen more workloads, runs in parallel, and the
  wait for the worker thread left out of the comparison.** The tool compares
  the instruction paths of a call on two secrets (finding R32 in
  `docs/SECURITY_FINDINGS.md`). Tool code only; the library is unchanged.
  - New workloads, 31 in all. Measured on the 2.0.0 tree (x86_64, GCC, the
    hardware backends; one run of `--jobs 8 --all`):

    | Workload | What | Instructions, each secret | Divergences |
    |---|---|---|---|
    | `bit_v2_and_192` | GF(2) prove, `em_192f` | 6,963,921 | 0 |
    | `bit_v3_lt_256` | GF(2) prove, `em_256f_v3`, less-than | 56,317,022 | 0 |
    | `gf8_v2_mul_256` | GF(2^8) prove, `em_256f` | 11,104,703 | 0 |
    | `gf8_v3_lt_192` | GF(2^8) prove, `em_192f_v3`, less-than | 69,846,999 | 0 |
    | `gf8_v3_aes128_d7` | GF(2^8) prove, `em_128f_v3`, AES-128 d7, secret key | 60,053,089 | 0 |
    | `gf8_v2_aes128_norm` | GF(2^8) prove, `em_128f`, AES-128 norm, secret key | 19,841,011 | 0 |
    | `keccak_rm_segment` | `voleith_keccak_rm_segment_poly`, one segment, whole call | 101,483,090 | 0 |
    | `ichor_bitpack_128_5`, `_256_5` | `ichor_bitpack_le32` on the opener's support | 13,312; 27,903 | 0 |
    | `ichor_sample_128_5`, `_256_5` | `ichor_sample_fixed_weight` on a secret tape | 61,046; 193,001 | 0 |
    | `ichor_sort_128_5`, `_256_5` | `ichor_sample_sort_ascending` | 27,788; 73,136 | 0 |
    | `rs_opener_seal` | `voleith_rs_opener_seal`, whole call | 1,189,808 | 0 |
    | `rs_gf8_pack_witness_opener` | `voleith_rs_pack_witness` with the opener, two supports | 4,480,954 | 0 |
    | `rs_bit_pack_witness_opener` | `voleith_rs_bit_pack_witness` with the opener, two supports | 208,501 | 0 |

    The fifteen earlier workloads pass in the same run. Not traced: a whole
    ring-signature, opener or Keccak prove (a Keccak-f[1600] prove did not
    fit a record of 2^27 instructions), and the prove workloads with
    libtalos_ichor's software backends forced (bitsliced AES takes each
    past 100 million instructions; those runs were stopped unfinished).
  - The two secrets of a workload are traced at the same time, and
    `--jobs N` traces N workloads at the same time, each in its own
    process, reports in the usual order. All 31 with `--jobs 8` on a
    16-core machine: 12 min 42 s. The fifteen earlier ones took 25 minutes
    one after another.
  - The instructions the traced thread spends inside `pthread_mutex_lock`,
    `pthread_mutex_unlock`, the `pthread_cond_*` calls and `ichor_pool_wait`
    are counted and no longer compared. That path depends on which thread
    got there first. Measured before the change: `gf8_v2_mul` failed 2 runs
    of 4 with the same two witnesses, each time at one branch of
    `pthread_mutex_unlock` that tests for a waiting thread. After it: 8 runs
    at once, 8 pass, 3,545,000 instructions recorded in every run and
    between 962 and 1,554 not recorded. None of these calls takes a secret.

- `fuzz/fuzz_verify.c`: a libFuzzer harness for the raw verifiers
  (`voleith_verify`, `voleith_gf8_verify`, `voleith_gf16_verify`) on
  `em_128f` and `em_128f_v3`, with `fuzz/fuzz_verify_seedgen.c` writing one
  valid proof per case as seed corpus (`fuzz/README.md`).

- **Shipshape: selectors in the call bracket, and four entries that use
  them**, in format major 2 at minor 0 and stdlib `crypto-v1`.
  Specification: §6.5, §7.2.
  - A registry call may carry a list of build-time values between its
    name and its arguments: `fqn[sel, sel](args)`. A selector is an
    integer literal or a byte string (`0x` and an even number of hex
    digits; the byte-string token is new). Each entry declares how many
    selectors it takes, their form and their range. A one-identifier
    bracket on a hash-parametric entry parses as before. No entry
    declares a byte-string selector.
  - New entries, each as `_norm` and `_d7`:

    | Entry | Selector | Function |
    |---|---|---|
    | `kdf/ctr_cmac_aes_128`, `kdf/ctr_cmac_aes_256` | `len`, 1 to 1,048,576 | SP 800-108 KDF in counter mode over AES-CMAC, `len` output bytes; `voleith_kdf_ctr_cmac_{norm,d7}_gf8_circuit` |

  - Errors: a missing bracket, a wrong number of selectors or a wrong
    form is `VOLEITH_SHIPSHAPE_ERR_REGISTRY`; a value or a length outside
    the declared range is `VOLEITH_SHIPSHAPE_ERR_LIMIT`.
  - `voleith_shipshape_region_t` has two new fields, `n_sels` and `sels`:
    the selector values of the call. The region name of such a call is
    `fqn[sel,sel]`.
  - `parsers/shipshape_registry.h`: `voleith_ss_sel_kind_t`,
    `voleith_ss_sel_decl_t`, `voleith_ss_sel_value_t`,
    `VOLEITH_SHIPSHAPE_REG_MAX_SELS` (2),
    `voleith_shipshape_registry_selectors`, `_grid_sel`, `_sel_check`;
    `voleith_shipshape_reg_entry_t` has the fields `n_sels`, `sels` and
    `sel_values`. `voleith_shipshape_registry_cost`, `_inline`,
    `_build_standalone` and `_body_hash` take the selector values as a
    new argument (`NULL` for an entry without selectors).
  - Not included: no hash-parametric entry declares a second selector,
    so the bracket of those six entries still takes one node-hash type.
    There is no entry for the fixed-input Grøstl hash with a
    caller-chosen initial value: the Grøstl node hashes keep their fixed
    initial values (specification §7.7).
- **Shipshape: bounds on constraints, regions and calls.** Specification
  §3.7.

  | Bound | Value | Counts |
  |---|---|---|
  | `MAX_CONSTRAINTS` | 2^28 | one per entry of the constraint table; for an entry of a constraint side table, one per wire id it holds, plus the matrix bytes of a syndrome entry |
  | `MAX_REGIONS` | 2^20 | call sites after inlining: every call to a `user/*` subcircuit or a registry entry, a call in a body once per inlining |
  | `MAX_CALL_WIRES` | 2^21 | the wires in the arguments of one call, all arguments together |
  | `MAX_CALL_COST` | 2^32 | over every call after inlining: the wires in its arguments, plus the bytes of the body's text for a `user/*` call |
  | `MAX_SYNDROME_WORK` | 2^32 | over every `ASSERT_SYNDROME` after inlining: `t * 2^idx_bits + ones * p`, with `ones` the set bits among the `(n0 - 1) * p` matrix bits (§5.15) |

  - `voleith_shipshape_limits_t` has four new fields at its end,
    `max_constraints`, `max_regions`, `max_call_cost` and
    `max_syndrome_work` (0 selects the ceiling, as for the others). A
    positional initializer with four values still compiles and leaves all
    four at the ceiling. Code that declares the struct and assigns its
    four old fields one by one, without zeroing it, now passes four
    uninitialised limits and must set the new fields too
    (`fuzz/fuzz_shipshape.c` did).
  - `VOLEITH_SHIPSHAPE_MAX_CONSTRAINTS`, `VOLEITH_SHIPSHAPE_MAX_REGIONS`,
    `VOLEITH_SHIPSHAPE_MAX_CALL_WIRES`, `VOLEITH_SHIPSHAPE_MAX_CALL_COST`,
    `VOLEITH_SHIPSHAPE_MAX_SYNDROME_WORK`, in `parsers/shipshape.h`.
  - The syndrome work is what prove and verify do for a syndrome entry
    whatever its wire count: they visit every leaf of the index tree,
    `2^idx_bits` of them, for each of its `t` indexes, and make one pass
    over `p` field elements for each bit set in the matrix. Without the
    bound a file of 138 bytes and 49 wires with one statement of two
    24-bit indexes takes 124 s to prove and 3.0 s to verify. The four
    designated-opener sets are below the bound for any public matrix (at
    most 2^31.2, the 256_5 set with every matrix bit set).
  - `parsers/shipshape.h` states the working memory of a parse that the
    limits do not lower: about 30 MB for one statement's operands and
    what it adds before the constraint count is checked, and about 4
    bytes for each unit of call cost, which only `max_call_cost` bounds.
  - `fuzz_shipshape` also runs `voleith_shipshape_witness_gen` on what
    parsed, on all-zero inputs.
  - A file past a bound is `VOLEITH_SHIPSHAPE_ERR_LIMIT`. The region
    count and the call cost are checked before each call, the argument
    wires as each argument is read, the constraint count after each
    statement.
  - These are in 2.0.0 because a 2.x release may loosen a rule and may not
    tighten one: each bound may be raised later, none could be added
    later.
  - Measured counts: `aes/encrypt_128_norm` is 480 (160 constraint-table
    entries and 5 round pairs of 64 wire ids) and `aes/encrypt_128_d7`
    is 320 (80 and 5 round pairs of 48), each one region.
- **Shipshape: seven raw-circuit statements**, in format major 2 at minor
  0. With them every gate and constraint builder of `proof/gf8_circuit.h`
  has a statement, so a file can state a circuit the registry has no entry
  for. Specification: §4.3.6, §5.10 to §5.15, §4.6.

  | Statement | Lowers to | Spec |
  |---|---|---|
  | `NORM_EMBED n -> c` | `voleith_gf8_add_norm_embed`: one `LINEAR_MAP` wire | §4.3.6 |
  | `ASSERT_D7_SBOX in out` (two vectors of equal length) | `voleith_gf8_assert_d7_sbox`; opening degree 7 | §5.10 |
  | `ASSERT_AES_NORM_ROUNDPAIR last state norm s_tilde k0` (16 bytes each) | `voleith_gf8_assert_aes_norm_roundpair`; opening degree 2 | §5.11 |
  | `ASSERT_AES_D7_ROUNDPAIR state s_tilde k_odd` (16 bytes each) | `voleith_gf8_assert_aes_d7_roundpair`; opening degree 7 | §5.12 |
  | `ASSERT_GROSTL_NORM_ROUNDPAIR q round [8 shifts] state norm s_tilde` (64 or 128 bytes each) | `voleith_gf8_assert_grostl_norm_roundpair`; opening degree 2 | §5.13 |
  | `ASSERT_GROSTL_D7_ROUNDPAIR q round [8 shifts] state s_tilde` | `voleith_gf8_assert_grostl_d7_roundpair`; opening degree 7 | §5.14 |
  | `ASSERT_SYNDROME idx_bits n0 [matrix] idx s` | `voleith_gf8_assert_syndrome`; opening degree `idx_bits` | §5.15 |

  - Parameter sets, measured on `em_128f` and `em_128f_v3` with the
    C-built circuit each statement lowers to: the two norm round pairs
    prove on the v2 set only, the three degree-7 statements on the v3 set
    only, `NORM_EMBED` on both, `ASSERT_SYNDROME` on the v3 set and, at
    index width 1 or 2, on the v2 set.
  - The matrix of `ASSERT_SYNDROME` is a byte string, the token added for
    selectors. Its index wires must be `bit`-typed, as for `ASSERT_LT`.
    `VOLEITH_SHIPSHAPE_MAX_SYNDROME_INDEX_BITS` (31) and
    `VOLEITH_SHIPSHAPE_MAX_SYNDROME_COLUMNS` (2^21), in
    `parsers/shipshape.h`.
  - Narrower than the C builders: an AES round pair takes 16-byte states
    only, and a Grøstl round pair 64 or 128 bytes (the builders take other
    lengths).
  - A `LINEAR_MAP` carrying the squaring matrix still lowers to `SQUARE`
    (specification §8.3 Step 3). A circuit built in C that holds that
    matrix in a `LINEAR_MAP` wire therefore has no file with its
    fingerprint; no builder under `circuits/` makes one.
  - Witness: the commitments of a round pair written with these
    statements are `WITNESS` wires of the file and so are the caller's
    input. The generic witness generator no longer assumes that the norm
    wires of a round pair follow the pattern of the registry bodies.
  - The witness generator's self-check
    (`VOLEITH_SHIPSHAPE_WITGEN_SELF_CHECK`) evaluates every constraint
    table. Before, it evaluated the constraint table and the less-than
    table, so a wrong round-pair commitment passed it and failed at
    prove.
  - Corpus: `tests/data/shipshape/raw_aes128_norm.ship` and
    `raw_aes128_d7.ship`, AES-128 from these statements alone, each with
    the fingerprint and the witness of its C builder
    (`voleith_aes128_norm_gf8_circuit`, `voleith_aes128_d7_gf8_circuit`);
    fuzz seed `fuzz/corpus/shipshape/raw_opcodes.ship`.
  - Tests: `test_shipshape_raw_opcodes` (each statement against its C
    builder; rejections; the two AES files; prove and verify),
    `test_shipshape_conformance` (one pinned fingerprint per statement),
    `test_shipshape_examples` (the two files parse).
- **Shipshape: seven opcodes and vector operands**, in format major 2 at
  minor 0 (`.shipshape 2`). Major 1 has none of them. Specification: §4.6
  and the sections below.

  | Statement | Lowers to | Spec |
  |---|---|---|
  | `ASSERT_PRODUCT3 a b c d` | `voleith_gf8_assert_product3` | §5.6 |
  | `ASSERT_LT a b` (two `bit` vectors, width 1 to 31) | `voleith_gf8_assert_lt`: one less-than entry, opening degree width + 1 | §5.7 |
  | `ASSERT_LT_BYTES a b` (two byte vectors) | the gates of `voleith_indexed_merkle_gf8_assert_lt`; opening degree 2 | §5.8 |
  | `ASSERT_IN_RANGE v lo hi` (three byte vectors) | the gates of `voleith_assert_in_range_gf8`; opening degree 2 | §5.9 |
  | `MUX_INSTANCE sel a b -> c` (`sel` an `INSTANCE` wire) | `voleith_gf8_add_mux_instance`; no multiplication | §4.3.5 |
  | `NIBBLE i a -> c` | `voleith_gf8_add_nibble` | §4.3.3 |
  | `BIT i a -> c` (output typed `bit`) | one `LINEAR_MAP` wire | §4.3.4 |
  | `ADD`, `ASSERT_ZERO`, `ASSERT_EQUAL` with a whole vector or a `++` chain | the scalar statement, once per element | §4.2.1, §5.1, §5.2 |

  - Parameter sets, measured on `em_128f` and `em_128f_v3`: `ASSERT_LT` of
    width 2 or more needs a v3 set; `ASSERT_PRODUCT3` needs a v2 set (see
    "Changed", the first entry); the others prove on both. A file with both an
    `ASSERT_PRODUCT3` and an `ASSERT_LT` of width 2 or more parses and has
    no parameter set.
  - `ASSERT_LT` requires `bit`-typed operands; the constraint does not
    check that its wires hold 0 or 1.
  - `MUX_INSTANCE` does not require a `bit` selector. The selector is
    public; for a value outside {0, 1} the statement is
    `c = a + sel * (b + a)`.
  - `VOLEITH_SHIPSHAPE_MAX_LT_WIDTH` (31), in `parsers/shipshape.h`.
  - The gate sequences of `voleith_indexed_merkle_gf8_assert_lt` and
    `voleith_assert_in_range_gf8` are now fixed for format major 2: the
    specification writes them out and
    `tests/test_shipshape_conformance.c` pins one fingerprint per opcode.
  - The witness generator's self-check (`VOLEITH_SHIPSHAPE_WITGEN_SELF_CHECK`)
    evaluates the less-than table.
  - Corpus: `tests/data/shipshape/range_check.ship` (v2 sets) and
    `threshold_lt.ship` (v3 sets); fuzz seed
    `fuzz/corpus/shipshape/general_opcodes.ship`.
  - Tests: `test_shipshape_parser` (type and arity rules, the `bit`
    parameter rule), `test_shipshape_conformance` (each form
    against its C builder and its written-out expansion; pinned
    fingerprints), `test_shipshape_adversarial` (bounds, truncations),
    `test_shipshape_witness_proof` (prove and verify per opcode; false
    statements; the parameter-set limits), `test_shipshape_examples` (the
    two corpus files end to end), `test_gf8_norm_v3_reject` (the lone
    three-factor product).

- `voleith_proof_seed_is_public()` (`proof/proof.h`): reports whether a proof
  was made with a public root seed.
- `voleith_fs_root_seed_begin/_absorb_bits/_instance/_finish`, `voleith_fs_iv`
  and `voleith_fs_iv_is_public_seed` (`proof/fiat_shamir.h`).
- `docs/FS_HASH_INPUTS.md`: the inputs of every hash in the proof system,
  compared with the FAEST v2.0 and v3.0 figures, with the differences listed.
- `examples/example_v3_lowdeg_report`: proof size and prove / verify time of
  the range, RLNC, Reed-Solomon and Merkle families on the v2 and v3 provers.
- Tests:
  - v3 coverage of the low-degree families: the proving tests of the range,
    RLNC and Reed-Solomon chunk-certificate families now run on `em_128f` and
    on `em_128f_v3`, and each checks that a tampered proof and the other
    prover's parameter set are rejected.
  - `test_merkle_prove_gf8`: Merkle membership and indexed non-membership
    proved and verified, with norm node hashes on v2 and d7 node hashes on v3.
  - `test_v2_degree_limit`: for all three provers, a baseline circuit proves
    and verifies on a v2 set, and after its degree is raised to 3 prove,
    two-phase commit, verify and two-phase reconstruct each return an error;
    high-degree, d7 S-box and less-than circuits are refused at prove on all
    six v2 sets.
  - The d7, less-than, syndrome and opener tests that proved on v2 sets now
    prove on v3 sets (`test_gf8_proof`, `test_gf16_quicksilver`,
    `test_syndrome_gf16`, `test_syndrome_opener_e2e_gf8`,
    `test_rs_opener_sign_gf8`, `test_rs_opener_compose_gf8`,
    `test_rs_opener_oracle_gf8`, `test_shipshape_witness_proof` for the d7
    registry entry). The v2 round trips of d7 circuits are removed from
    `test_aes_d7_gf8_circuit`, `test_gf8_d7_sbox`,
    `test_grostl_d7_gf8_circuit`, `test_root_seed_secrecy` and
    `test_rs_opener_v3_gf8`; their v3 round trips stay.
  - `test_root_seed_secrecy`: two witnesses under identical public inputs give
    unrelated proofs, for all three provers under v2 and v3; `H_3` and `H_4`
    helper framing.
  - `test_ring_sig_secrecy`: two members signing the same message give
    signatures that share no commitment material and do not reveal the
    difference of their keys, for `voleith_rsv1_*`, `voleith_rs_*` and
    `voleith_rsv1_bit_*`. For the same three it checks that a seed gives a
    signature unrelated to the unseeded one, that a seed repeated gives the
    same bytes, and that two workers give the same bytes and verdict as one.
  - Seed and worker-count checks of the same kind for the other five
    functions: `voleith_rs_bit_sign` (`test_rs_bit`), `voleith_rs_epoch_sign`
    (`test_rs_gf8`), `voleith_rs_epoch_bit_sign` (`test_rs_epoch_bit`), and
    both chunk-certificate prove functions on `em_128f` and `em_128f_v3`
    (`test_erasure_rs_retriever`).
  - Worker-count checks for the three verify-side additions:
    `voleith_gf16_verify` accepts a proof and rejects a tampered one at 2, 4
    and all-core worker counts (`test_rlnc_gf16_circuit`); the GF(2)
    `voleith_verify_reconstruct` gives the same blob with two workers and
    `voleith_verify_respond` gives the same verdicts (`test_fs_hash_inputs`);
    `voleith_rs_retriever_offer` accepts a genuine chunk and rejects a
    corrupted one with two workers (`test_erasure_rs_retriever`).
  - `test_fs_hash_inputs`: `H_3` and `H_2^1` recomputed with raw SHAKE from
    their documented input lists and compared with the prover and verifier;
    the root seed changes with `fs_seed` and with the instance; two-phase
    commits of equal inputs differ when `rho` differs, repeat when it
    repeats, and are rejected without it. For the one-shot seed rule it also
    checks (GF(2)) that a proof made with a seed absorbs it as `rho` in `H_3`:
    the `iv_pre` matches the recomputation with `rho = seed` and differs from
    the `rho = 0` proof.
  - `test_proof`, `test_gf8_proof` and `test_rlnc_gf16_circuit` each add a
    one-shot seed-rule case: a sub-`lambda` witness with a `NULL` seed is
    rejected, with a seed proves and verifies, repeats byte-for-byte under the
    same seed, and differs under another.
  - `test_public_seed_reject` passes a seed on its small GF(2) prove (a
    sixteen-bit circuit), which falls under the new floor.
  - `test_proof_header_verify` (replaces `test_legacy_verify`): for all three
    provers, on a v2 and a v3 set, one-shot verify and the two-phase
    reconstruct reject a proof with its header removed, with `CIRCUIT_FP` or
    `PARAMS_FP` altered, and with any of the sixteen fixed header bytes
    inverted.
  - `test_rs_gf8`: the nullifier circuit tests run on a v2 and a v3 set and
    check the S-box form, the inv_in size and a pinned `T` for each; new
    sign/verify round trips with the 16-byte and the 32-byte nullifier on
    `em_128f` and `em_128f_v3`.
  - `test_rs_gf8`: the opener circuit tests build on a v3 set and check that
    the same config is refused on `em_128f` and `em_256f`; the reduced
    key-derivation tests use the degree-7 form; the opener fs_seed known
    answer is pinned at its full 64 bytes.
  - `test_rs_opener_v3_gf8` (slow): the frozen-versus-d7 comparison is
    removed; each opener signature is also checked to be refused at verify,
    and its inputs at sign, on the v2 set of the same level.
  - The erasure tests run the default node hash on both provers:
    `test_erasure_rs_chunk_cert_circuit` builds every case for a v2 and a v3
    set and checks the form built; `test_erasure_rs_chunk_cert` and
    `test_erasure_rs_retriever` pass `NULL` on `em_128f` and `em_128f_v3`;
    `test_erasure_rs_chunk_cert` also checks that a default certificate is
    byte-for-byte the one proved with the matching form named, and that the
    other form is rejected at prove and at verify;
    `test_erasure_rs_chunk_cert_norm_gf8` checks what the resolver returns
    for a v2 set, a v3 set and no set.
  - The ring-signature, opener and secrecy tests use norm node hashes and
    circuits on v2 sets and degree-7 ones on v3 sets; none of them uses the
    frozen family: `test_root_seed_secrecy`, `test_ring_sig_secrecy`,
    `test_ring_sig_v1_gf8`, `test_ring_sig_v1_norm_gf8`, `test_rs_gf8`,
    `test_rs_norm_gf8`, and (slow) `test_rs_epoch_gf8`,
    `test_rs_opener_compose_gf8`, `test_rs_opener_e2e_gf8`,
    `test_rs_opener_oracle_gf8`, `test_rs_opener_sign_gf8`. Nine known
    answers that absorb a node-hash name were re-pinned (the RSv1 config
    fingerprint and fs_seed; the composable combined, epoch and opener
    config fingerprints, the all-modules, epoch and opener fs_seeds, and the
    `VRSC` envelope digest); the fingerprint and fs_seed encodings did not
    change. Known answers that
    are hash or cipher outputs (nullifier `T`, epoch keys and roots, the
    opener seal digest) are unchanged. The two `_norm_` companion tests
    compare a norm config's fingerprint with its d7 twin's instead of the
    frozen one's.
  - `test_fs_hash_inputs` also checks the v3 derived prefix (S8): `H_3`
    squeezes `lambda` more bits after `root_seed || iv_pre`, and that tail is
    deterministic, changes with `rho` and with `fs_seed` for a fixed witness,
    and differs from both `root_seed` and `iv_pre`.
  - `test_fs_hash_inputs` also checks the v3 `iv` binding (S9): `mu` (H_2^0)
    and `iv = H_4(iv_pre || mu)` are recomputed with raw SHAKE against the
    `voleith_fs_mu` / `voleith_fs_iv` helpers, the v3 `iv` differs from the v2
    `iv = H_4(iv_pre)`, `mu` changes with the instance and with `fs_seed`, and
    (GF(2)) a one-shot proof is rejected under a different instance or
    `fs_seed`.
  - `test_crt_prefix`: the S8 derived prefix on all three provers. A v3 circuit
    committing fewer than `lambda` bits is rejected one-shot without a seed and
    proves and verifies with one; two seeds give two distinct verifying proofs
    of equal length and one seed repeats byte-for-byte.
  - `test_public_seed_reject`: proofs from the real 1.13.0 prover
    (`tests/public_seed_kat.h`) are reported and rejected by one-shot and
    two-phase verification.
  - `test_vole_hash_regions`: across degrees 2, 3, 7 and 16, the VOLEHash data
    region covers the whole witness / constraint region; every data and
    blinding bit changes the digest; a witness row the old element-count
    length skipped now changes it; and the digest depends on the
    degree-scaled region. Over every GF(2) residue `ell mod 8`, the split is
    bit-exact and matches the byte-rounded split only when `ell mod 8 = 0`.

### Removed

- **The fixed-input Grostl node functions are no longer public**:
  `voleith_grostl{256,512}_{norm,d7}_gf8_node_circuit`,
  `..._node2_circuit`, `voleith_grostl256_{norm,d7}_gf8_nodeN_circuit`, and
  their `_invin_bytes` and `_build_witness` twins (30 functions). The
  twenty circuit and witness builders took the chaining value `iv` from
  the caller (the ten `_invin_bytes` are their size functions), and no
  public function of the library has an IV or chaining-value parameter
  now. The Hirose and AES-DM inner nodes have no IV at all: one child
  takes its place (`docs/CIRCUIT_DESIGN.md`, "L as IV" and the note on
  siblings). The thirty are declared in the internal
  header `circuits/grostl_gf8_node_internal.h`; their users are the
  node-hash vtables and the opener KDF, which pass fixed values. The
  public form of a Grostl node hash is a node-hash vtable
  (`circuits/node_hash_vt.h`). `docs/PUBLIC_API.md`: 561 to 531 functions.
- **`voleith_perm_gf16_route_reference`.** The variable-time reference
  router was a function of the library, declared in a public header with
  the note that it is a test oracle and must never see a secret
  permutation. Nothing in the library called it. It is now a static
  function of `tests/test_permutation_gf16_circuit.c`, the one place that
  uses it, to cross-check `voleith_perm_gf16_route`; the library has the
  constant-time router only. `docs/PUBLIC_API.md`: 531 to 530 functions.
- `voleith_rs_sig_format_t` and its constants `VOLEITH_RS_SIG_FORMAT_AUTO`,
  `_V1`, `_V2`; `VOLEITH_RS_SIG_FORMAT_VERSION_V2` and
  `VOLEITH_RS_SIG_V2_HEADER_BYTES`. The `VRSC` envelope has one layout (see
  Changed). A signer that does not want a signature to be openable leaves
  the OPENER section out, where it used to pick the version-1 format.
- `voleith_rs_sign_ex`, `voleith_rs_verify_ex`, `voleith_rs_bit_sign_ex` and
  `voleith_rs_bit_verify_ex`. `voleith_rs_sign`, `voleith_rs_verify`,
  `voleith_rs_bit_sign` and `voleith_rs_bit_verify` take the threading
  options instead. A former `_ex` call keeps its `opts` argument under the
  base name. `NULL` now means single-threaded there, as on the provers; a
  call that passed `NULL` to sign on every physical core passes
  `&(voleith_threading_opts_t){ .nthreads = 0 }`.
- The frozen-S-box circuits and node hashes of 1.x (one committed inverse
  byte per data-path S-box): from the public headers and from the tree.
  `include/voleith_gf8.h` no longer includes `aes_gf8_circuit.h`,
  `aes_cmac_gf8_circuit.h`, `kdf_ctr_cmac_gf8_circuit.h`,
  `grostl_gf8_circuit.h`, `merkle_gf8_circuit.h`,
  `indexed_merkle_gf8_circuit.h`, `merkle_grostl_gf8_circuit.h` or
  `indexed_merkle_grostl_gf8_circuit.h`, and `circuits/node_hash_vt.h` no
  longer declares the thirteen frozen node hashes: `voleith_node_hash_aes_dm`,
  `_aes_cmac128`, `_hirose`, `_hirose_fixed32`, `_hirose_fixed96`,
  `_grostl256_fixed`, `_grostl512_fixed`, `_grostl256_fixed128`,
  `_grostl512_fixed256`, and the four Merkle-Damgård Grøstl ones
  (`_grostl256`, `_grostl256_t27`, `_grostl512`, `_grostl512_t59`,
  deprecated since 1.7.0). The replacements are listed under "Changed". Three
  things have no replacement: the four Merkle-Damgård Grøstl node hashes
  (the fixed-input Grøstl node hashes are a different hash, so tree roots
  differ), the AES-256-CMAC tree of `merkle_gf8_circuit`, and the frozen
  form itself.

  The code is deleted: the sources of the eight headers above,
  `circuits/node_hash_{aes,grostl,hirose}_gf8.{c,h}`, and the encryption
  half of `circuits/aes_gf8_circuit.c`. The S-box and key schedule, which
  the norm and d7 circuits use, stay (see "Changed"). Deleted with it:
  - Examples `example_merkle_gf8`, `example_merkle_grostl_gf8`,
    `example_indexed_merkle_grostl_gf8`, `example_hirose_gf8`,
    `example_hirose_leaf_gf8`, `example_hirose_inode_gf8`,
    `example_kvac_pq_gf8`, `example_kvac_pq_gf8_depth12`,
    `example_kvac_pq_grostl_gf8`, `example_kvac_pq_grostl_gf8_depth12`. The
    other examples use norm node hashes and circuits on a v2 set or d7 ones
    on a v3 set; `example_indexed_merkle_gf8` is rewritten on
    `voleith_merkle_vt_gf8_indexed_nonmember_circuit`.
  - Tests `test_merkle_gf8_circuit`, `test_merkle_grostl_gf8_circuit`,
    `test_indexed_merkle_gf8_circuit`,
    `test_indexed_merkle_grostl_gf8_circuit` and
    `test_indexed_merkle_vt_gf8_equivalence`. The circuit tests that had a
    frozen subject (`test_aes_gf8_circuit`, `test_aes_cmac_gf8_circuit`,
    `test_kdf_ctr_cmac_gf8_circuit`, `test_grostl_gf8_circuit`,
    `test_grostl_fixed_node_circuit`, `test_node_hash_hirose_gf8`,
    `test_node_hash_fixed_multiblock_gf8`, `test_gf8_proof`,
    `test_gf8_quicksilver`) test the norm form; the comparisons against the
    frozen form compare norm with d7. `test_node_hash_vt_conformance` holds
    known-answer node outputs of all eight node hashes, taken from the 1.x
    node hashes before their removal, and the stack-bound check of the
    indexed circuit.
  - The `dudect` target `voleith_grostl256_gf8_build_witness_msg` is
    `voleith_grostl256_norm_gf8_build_witness_msg`.
  - `docs/BENCHMARKS.md` is the record of 1.12.0; its four circuits are
    removed and `example_bench_release` measures the norm and d7 forms.
- `voleith_rs_config_t.opener_otp_d7` and the frozen-S-box opener key
  derivation it selected by default: `voleith_rs_opener_dem_aesdm_gf8`,
  `voleith_rs_opener_dem_grostl256_gf8`,
  `voleith_rs_opener_kdf_aesdm_invin_bytes` / `_build_witness` and
  `voleith_rs_opener_kdf_grostl256_invin_bytes` / `_build_witness`. The
  `_d7` functions of the same names remain and are the only form.
- The following prove/verify entry points are removed; each is replaced by the
  merged base name carrying the widest signature. Callers must move to the
  base name and supply explicit lengths / threading options / the new trailing
  arguments:
  - `voleith_prove_ex`, `voleith_prove_v2`, `voleith_prove_v2_ex` ->
    `voleith_prove`
  - `voleith_verify_ex`, `voleith_verify_v2`, `voleith_verify_v2_ex` ->
    `voleith_verify`
  - `voleith_prove_commit_ex` -> `voleith_prove_commit`
  - `voleith_gf8_prove_ex`, `voleith_gf8_prove_v2`, `voleith_gf8_prove_v2_ex`
    -> `voleith_gf8_prove`
  - `voleith_gf8_verify_v2`, `voleith_gf8_verify_v2_ex` -> `voleith_gf8_verify`
  - `voleith_gf8_prove_commit_ex` -> `voleith_gf8_prove_commit`
  - `voleith_gf8_verify_reconstruct_ex` -> `voleith_gf8_verify_reconstruct`
  - `voleith_gf8_verify_respond_ex` -> `voleith_gf8_verify_respond` (now takes
    a trailing `struct ichor_pool *pool`)
  - `voleith_gf16_prove_ex`, `voleith_gf16_prove_v2`,
    `voleith_gf16_prove_v2_ex` -> `voleith_gf16_prove`
  - `voleith_gf16_verify_v2` -> `voleith_gf16_verify`
  - `voleith_gf16_prove_commit_ex` -> `voleith_gf16_prove_commit`
  - `voleith_gf16_verify_reconstruct_ex` -> `voleith_gf16_verify_reconstruct`
- The `VOLEITH_LEGACY_VERIFY` CMake option and the header-less verify path it
  enabled in `voleith_verify` and `voleith_gf8_verify`. A proof without the
  48-byte header is rejected as malformed. Header-less proofs came only from
  releases before 1.3.0, were made with a public root seed, and were already
  rejected. A build that passes `-DVOLEITH_LEGACY_VERIFY=...` should drop the
  flag. `tests/test_legacy_verify.c` is replaced by
  `tests/test_proof_header_verify.c`.
- The fixed-key AES-CMAC tree hash, in every public form (see "Security"):
  `voleith_node_hash_aes_cmac128_norm` and `voleith_node_hash_aes_cmac128_d7`.
  No replacement under that name; use `voleith_node_hash_aes_dm_*` for a
  16-byte node (2⁶⁴ collision resistance), or a Hirose or Grøstl node hash
  for 2¹²⁸ and above. Tree roots differ.
- The fixed bit-level AES tree circuits: `merkle_leaf_hash_circuit`,
  `merkle_path_circuit`, `indexed_merkle_nonmember_circuit` and
  `voleith_merkle_hash_t` (`circuits/merkle_circuit.h`,
  `circuits/indexed_merkle_circuit.h`), with `examples/example_merkle.c` and
  `examples/example_indexed_merkle.c`. Two of their three hash choices were
  the CMAC tree hash. The bit-level tree circuits are
  `voleith_merkle_bit_vt_path_circuit` and `voleith_indexed_merkle_bit_vt_nonmember_circuit`
  with a SHAKE or SHA-3 node hash; there is no bit-level AES-DM node hash in
  2.0.0. On the GF(2⁸) circuit, AES-DM trees are
  `voleith_merkle_vt_gf8_path_circuit` with `voleith_node_hash_aes_dm_norm` / `_d7`.
- `docs/specs/PQ_Hybrid_KVAC_Protocol_Specification.md` and
  `examples/example_kvac_pq.c`. The specification is withdrawn.
- `docs/dudect-runs/`, the four recorded runs of the timing harness (May and
  July 2026, x86_64 and Apple M1). A dudect result holds for the machine,
  compiler and flags it ran on, so a recorded run says nothing about another
  build; and these four measured 1.x code, among it a witness builder that
  this release removes. The harness and its targets stay (`tools/dudect/`,
  `-DVOLEITH_BUILD_DUDECT=ON`): run it on the build you use. No result of
  it is published with the library; `docs/DESIGN.md`, "What is claimed
  constant-time", lists the targets.

## [1.13.0] [2026-12-03]

FAEST v3: CRT masks + KOS 4-output check + degree-7 AES/Grøstl + degree-16
Keccak (FIPS 202). Strictly additive and opt-in via a `vole_kind` byte in the
48-byte proof header; v2 proofs and fingerprints are byte-identical. v3 is
selected by the `em_*_v3` parameter sets.

### Added

- FAEST v3 prover/verifier (CRT masks + KOS check), opt-in via the `em_*_v3`
  param globals (`voleith_params_em_{128,192,256}{s,f}_v3`) and dispatched on
  `params->vole_kind`; the v2 path is byte-identical and unchanged. Clean-room
  CRT table engine (`crt/`) generated at build time by `tools/crt_emit`,
  self-verified and byte-exact against the reference.
- Degree-generic QuickSilver high-degree constraint plumbing, degrees up to
  `VOLEITH_QS_D_MAX`.
- Degree-7 (`_d7`, meet-in-the-middle) S-box circuits `aes{128,256}_d7_gf8` and
  `grostl{256,512}_d7`: smallest witness of the frozen/norm/d7 family; under v3
  the smaller witness yields a smaller proof.
- Keccak-f[1600] GF(2) degree-16 permutation circuit and the FIPS 202 sponge
  (SHAKE128/256, SHA3-224/256/384/512) as GF(2) circuits.
- `_d7` node-hash vt twins of the AES and Grøstl node hashes (9 vts): byte-
  identical node output, smaller witness, drop-in for any `merkle_vt` /
  `indexed_merkle_vt`.
- Base-GF(2) SHAKE/SHA-3 Merkle tree set: a `node_hash_bit_vt` type and FIPS 202
  node hashes (SHAKE128-256b, SHAKE256-512b, SHA3-256, SHA3-512) on the Keccak
  sponge; a width-generic membership walk (public and secret direction) and
  indexed non-membership circuit; leaf/inode hash mixing (e.g. a SHA3-512 leaf
  under a single-permutation SHAKE256 inode). Standalone (does not compose into
  the GF(2^8) ring signature). New example `example_membership_bit_vt_fips202`.
- Base-GF(2) designated-opener ring signature (V5): a SHAKE-XOF DEM making the
  QC-MDPC designated opener native to the base-GF(2) stack (no AES gates). The
  signer seals its identity as `tag = prim_id || s || ct` with `s = M·eᵀ` and
  `ct = id XOR SHAKE_λ(ds_iv || pack(support(e)))`, proven in circuit beside the
  base-GF(2) syndrome gadget; one XOF squeeze is both KDF and stream cipher. New
  `prim_id` rows 0x05 (SHAKE128, λ128) and 0x06 (SHAKE256, λ192/256), domain-
  separated from the AES-family rows at the same (λ, n0). `prim_id` is not a
  signed field: it is fixed by the opener set and bound by the proof (Fiat-Shamir
  absorbs opener_set, opener_pk, s and ct), so tampering it without redoing the
  proof fails verify. Opened by libtalos_syndrome ≥ 1.2.0; the cross-library
  round-trip is covered at λ128/256 by `tests/test_rs_opener_oracle_bit`. New
  example `example_rs_bit_opener_fips202`.
- GF(2^8) designated-opener (V5) OTP/KDF hash is degree-form selectable via
  `voleith_rs_config_t.opener_otp_d7`: 0 (default) keeps the frozen
  AES-DM/Grøstl-256 twin, byte-identical; 1 emits the `_d7` twin (smaller OTP
  inv_in) which under v3 cuts the opener proof a further ~16% (λ128) / ~20%
  (λ256). The selector joins the cfg-fingerprint only when set.
- Ring-signature sign/verify take a `voleith_threading_opts_t` worker pool via
  `_ex` entry points on both stacks (`voleith_rs_sign_ex` / `voleith_rs_verify_ex`,
  `voleith_rs_bit_sign_ex` / `voleith_rs_bit_verify_ex`); output and verdict are
  independent of worker count, and the non-`_ex` entry points stay single-threaded.
- Base-GF(2) v3 (CRT) prover and verifier are threaded across a pool (BAVC
  commit/reconstruct, ConvertToVOLE, and the QuickSilver accumulate, folded back
  in stream order, byte-identical to serial at any worker count) via `_ex` entry
  points `voleith_verify_ex` / `voleith_verify_v2_ex`, `voleith_qs_{prove,verify}_ex`
  / `_crt_ex`, and `voleith_vole_{commit,reconstruct}_crt_ex`. Determinism pinned
  by `tests/test_bit_qs_thread_determinism`.
- Examples showing the frozen/norm/d7 comparison: `example_aes_norm_d7_gf8`,
  `example_membership_vt_norm_d7_gf8`.

### Changed

- The GF(2^8) ring-signature family (RSv1-v6, incl. the V5 opener) proves under
  v3 when passed `em_*_v3` params, no code change needed. Measured with d7 node
  hashes the RSv5 opener proof is ~8% smaller at λ128 and ~15% at λ256 vs the
  v2/norm baseline.

### Security

- The value-form `norm` S-box family is rejected under v3 params (not converted
  to v3 zero-form opening); the public API returns an error rather than produce
  an unverifiable proof. Use `_d7` under v3; `norm` stays v2-only.
  (`tests/test_gf8_norm_v3_reject.c`)

## [1.12.0] [2026-11-14]

FAEST norm S-box circuit family, the Shipshape crypto-v3 registry, and
verifier-side threading. Measured speedups (prove ~2x, verify up to ~3.3x on a
24-core i9) and norm proof-size savings (up to ~24%) are in
`docs/BENCHMARKS.md`.

### Added

- Verifier-side VOLE-reconstruct threading: `voleith_gf8_verify_reconstruct_ex`
  and `voleith_gf16_verify_reconstruct_ex` take `voleith_threading_opts_t` and run
  the tau-rep reconstruct loop (BAVC leaf commitment + ConvertToVOLE) across a
  worker pool, mirroring the prover's commit threading. Internal
  `voleith_vole_reconstruct_ex` / `voleith_bavc_reconstruct_ex` added; the serial
  entry points are unchanged thin wrappers. Partitions on the public tau index
  only; reconstructed commitment blob is bit-identical to the serial path at any
  thread count. New examples
  `example_threading_verify_{aes,membership_vt}_gf8` measure it.
- Verifier-side QuickSilver threading: `voleith_gf8_verify_v2_ex` /
  `qs_verify_ex` thread the verify transpose, the segmented zk_hash accumulate,
  and the per-rep key reconstruction across the pool, mirroring the prover QS.
  Bit-identical accept/reject and reconstructed bytes at any worker count
  (`test_gf8_qs_thread_determinism`); the non-`_ex` paths and the Fiat-Shamir
  tail stay serial.
- Norm (FAEST paired-round) S-box variants of the AES-128/256, Grøstl-256/512,
  AES-CMAC, and KDF-CTR circuits, plus `_norm` twins of the node-hash vts
  (`aes_dm`, `aes_cmac128`, `hirose`/`_fixed32`/`_fixed96`,
  `grostl{256,512}_fixed`/`_fixed128`/`_fixed256`). Byte-identical output to the
  frozen circuits, ~25% fewer VOLE slots (0.75 for Grøstl, ~0.8 for the keyed
  primitives whose key schedule stays frozen), and lower verify-side constraint
  count. Strictly additive: frozen circuits, fingerprints, and KATs unchanged.
- `GF8_CONSTRAINT_PRODUCT3`: a QuickSilver three-way-product constraint
  (`a·b·c = d`, relation degree 3 folded to opening count 2). The fourth operand
  enters the circuit fingerprint only for this kind, so existing
  ZERO/EQUAL/PRODUCT fingerprints are byte-identical.
- Erasure chunk certificate node hash parameterized on a caller-supplied
  `voleith_node_hash_vt` (norm hashes now selectable there); the erasure module
  is promoted to the public API via `include/voleith_gf8.h`.
- Shipshape `stdlib crypto-v3` registry (SHIPSHAPE_SPEC r5 §7.8): ten norm
  standalone entries and six norm node-hash types, gated per-entry/per-type by
  introduced version. The generic Tier 1 witness generator now fills
  norm-gadget commitments, so norm circuits are witgen-able without a backend.

### Changed

- Verify path no longer scrubs its reconstruct / QuickSilver-verify scratch
  (VOLE rows, verifier keys, `Q_T`): the verifier holds no witness, so that
  memory is all public and the scrubs did no security work while costing 400+ms
  fully threaded on the i9. All prover-side and secret-bearing scrubs unchanged.

## [1.11.0] [2026-08-04]

V5 designated-opener signing and degree-d QuickSilver openings.

### Added

- Degree-d QuickSilver openings (GF(2⁸) and GF(2¹⁶)): constraints of degree `d`
  open coefficients `a_0..a_d`, generalizing the degree-2 AND/product baseline.
  `d` is derived per circuit (max constraint degree, bounded by
  `VOLEITH_QS_D_MAX`) and never transmitted; all-degree-2 circuits stay
  byte-identical.
- Designated-opener circuit gadgets: `voleith_gf8_assert_syndrome` (proves
  `s = M·eᵀ` against a committed sparse weight-`t` support via degree-`idx_bits`
  equality polynomials), a degree-`(width+1)` `voleith_gf8_assert_lt` chain
  (distinct / ascending / in-range), and the in-circuit Argus KDF (AES-DM /
  Grøstl-256) and one-time-pad DEM.
- Argus opener backend (`voleith_rs_opener_argus_*`) and the software opener
  `voleith_rs_opener_verify`: recover a traced identity from a tag by
  re-encryption (`M·e'ᵀ == s`, `wt == t`), cross-checked against the companion
  code-based KEM decap.
- Multi-block fixed-input Merkle node hashes `grostl256_fixed128`,
  `grostl512_fixed256`, and `hirose_fixed96`: full-collision-resistance leaf
  hashes with 128 / 256 / 96-byte preimage capacity (for the opener id in the
  leaf), block-count domain-separated.
- `voleith_rs_opener_seal`: derives a fresh per-signature opener error and its
  public `(support, s, tag_ct)` from caller randomness.
- Streaming ring builder (`voleith_rs_ring_build_init` / `_member_begin` /
  `_member_set` / `_member_end` / `_build_final` / `_build_free`): enroll leaf
  fields (SK/ATTRS/ID) one at a time, putting the opener id in the leaf
  preimage. One-shot `voleith_rs_ring_build` reimplemented on top,
  byte-identical for non-opener configs.
- ichor `<ichor/sample.h>` constant-time fixed-weight sampler (draw order) plus
  `ichor_sample_sort_ascending`, consumed for the opener support draw; the seal
  sorts the support ascending so the Argus KDF hashes it byte-identically to
  syndrome decap (ichor held at 1.1.0).
- VRSC serialization format_version 2 with tagged length-prefixed sections and a
  streaming builder/reader (`voleith_rs_sig_pack_init` / `_proof` / `_opener` /
  `_section` / `_len` / `_final` / `_free` and the `_unpack_*` duals). The opener
  section is the Argus tag `hash_id || s || tag_ct`, handed verbatim to
  `syndrome_argus_open`. One-shot `voleith_rs_sig_pack` emits v1 byte-identical
  to 1.8.0; `voleith_rs_sig_unpack` reads v1 and v2.

### Changed

- `voleith_rs_compute_fs_seed` absorbs an opener section (`s || tag_ct`) under
  module bit 6; bit-6-off seeds stay byte-identical.
- `voleith_rs_verify` rejects a non-canonical opener `s` (top pad bits set)
  before touching the proof.
- `voleith_rs_opener_argus_syndrome` computes `M*e^T` via the shared
  `ichor_gf2x_scatter` instead of a private per-block scatter; output
  byte-identical (blocks are canonicalized on load). Removes the duplicated
  oblivious scatter, so the opener owns no secret-dependent leaf and needs no
  voleith dudect target (covered by ichor's `gf2x_scatter`). Requires an ichor
  carrying `ichor_gf2x_scatter`.

## [1.10.1] [2026-07-23]

Patch release: no public API change. voleith's layer-0 symmetric primitives
move into libtalos_ichor, a shared first-party core, so the talos libraries
consume one vetted copy instead of duplicating primitive code per repo.

### Changed

- AES, SHAKE/SHA3, Grøstl, Hirose, CPU dispatch, and secure-zero are now
  supplied by **libtalos_ichor** (first-party, bundled as a `third_party/`
  submodule; clone with `--recursive`). `core/{aes,cpu,hash,hirose,util,
  grostl}.h` are alias shims; `field.*` and `prg.*` stay voleith-side. No
  behavior or ABI change. See `docs/DESIGN.md`.
- AES/Grøstl lean-build fallback notice is re-emitted from
  `voleith_backend_notice()` via ichor's `<ichor/backend.h>` health query
  (ichor itself does no I/O); consumer-visible stderr notice and
  `VOLEITH_QUIET` behavior unchanged.
- The `_sw` ctest software-floor profile now forces backends via ichor's
  `ICHOR_FORCE_BACKEND=aes:bitsliced,clmul:scalar` (was the now-removed
  `VOLEITH_FORCE_BACKEND`); forcing routes through the shared ichor CPU-feature
  probe.

### Removed

- Duplicated AES/Grøstl primitive tests and their dudect targets (now owned
  by ichor's own KAT / timing evidence). Field / erasure / RS tests and
  targets are unchanged.

## [1.10.0] [2026-07-16]

V6 forward-secure ring signatures: per-identity epoch key evolution so a
key captured at epoch t cannot sign for any earlier epoch. Ships as
composable module bit 5, plus a free scale-by-instance gate and the first
`.shipshape 1.1` opcode.

### Added

- `proof/rs_epoch_gf8.{c,h}`: V6 epoch key schedule (GGM cover keygen,
  forward-only advance with erasure, sk_t derivation, versioned state
  serialization) and the `voleith_rs_epoch_sign` convenience signer. Epoch
  membership leaf is the epoch-tree root; the in-circuit epoch path walks
  to it with public directions (bits of t), so one t-independent circuit
  fingerprint per cfg. Config gains `depth_e`, `epoch_hash`,
  `epoch_sk_bytes`, `leaf_salt_bytes`, `epoch_hash_preimage_ok`.
- `GF8_WIRE_SCALE_INSTANCE` gate (`proof/gf8_circuit.c`): `c = a * b` with
  `b` an instance wire; free (no VOLE slot). Backs the slot-free public-dir
  epoch walk (`voleith_gf8_add_mux_instance`).
- Shipshape format axis is now semver `MAJOR.MINOR`; a new Tier 1 opcode is
  an additive MINOR bump. `SCALE_INSTANCE` ships as the first `.shipshape
  1.1` opcode. New `ERR_OPCODE_VERSION` for an opcode newer than a file's
  declared minor. See `docs/specs/SHIPSHAPE_SPEC.md` §1.4 / §4.2.5.
- `examples/example_rs_v6_forward_secure_gf8.c`: enroll, sign at epoch 0,
  advance, sign at epoch 5, retired-epoch refusal, verifier epoch-window
  policy.
- dudect release-gate targets `voleith_rs_epoch_keygen`,
  `voleith_rs_epoch_state_advance`, `voleith_rs_epoch_derive_sk`.

## [1.9.0] 2026-07-09

Erasure coding: Reed-Solomon storage and RLNC transport codecs over a new
GF(2^16) core field, plus the native GF(2^16) prover, the in-circuit RLNC
membership and rank-certificate statements, the confidential-RLNC codec and
encoding proof, and the RS chunk membership certificates / storage use case.

### Added

GF(2^16) core field

- `core/field16.{c,h}`: GF(2^16) element arithmetic over poly `0x1100B`
  (x^16 + x^12 + x^3 + x + 1). `voleith_gf16_mul` with CLMUL / PMULL / constant-
  time software paths; `voleith_gf16_inv` via a fixed Fermat addition chain;
  2-byte little-endian byte conversions. Validated by `tests/test_field16.c`
  (exhaustive inverse sweep, distributivity, KATs).

Shared linear-algebra core and plaintext codecs

- `erasure/` module (sibling to `vole/`), `erasure/erasure.h` common types and
  field selector (`GF8` / `GF16`).
- `erasure/matrix.{c,h}`: systematic Vandermonde and Cauchy generator matrices
  over GF(2^8) and GF(2^16), submatrix select, and Gaussian-elimination solve
  (singular submatrices return an error code, not a crash).
- `erasure/rs.{c,h}`: systematic `(n, k)` Reed-Solomon encode and decode /
  repair over GF(2^8) from any k of n chunks. KATs from a Jerasure 2.0 +
  GF-Complete oracle (poly 0x11B, Cauchy), generated once and checked in, never
  linked (`tests/test_erasure_rs.c`, `tools/gen_rs_kat/`).
- `erasure/rlnc.{c,h}`: RLNC encode / recode / decode over GF(2^16); coded
  symbols carry their coefficient vector and a generation id; decode once the
  coefficient matrix reaches rank k, with rank-progress reporting. Oracle KATs
  at w=16 (`tests/test_erasure_rlnc.c`, `tools/gen_rlnc_kat/`).

Native GF(2^16) prover and in-circuit RLNC

- alpha16 subfield-embedding tables for lambda in {128, 192, 256} in
  `core/field.{c,h}`, derived clean-room by an in-repo generator
  (`tools/gen_alpha16/`) with a SageMath cross-check; homomorphism-validated
  (`tests/test_gf16_embed.c`).
- `proof/gf16_prover.c` / `gf16_verifier.c` / `gf16_circuit.c` /
  `gf16_proof.{c,h}` (+ `gf16_circuit_fingerprint.{c,h}`): native element-level
  GF(2^16) QuickSilver prover / verifier (one GF(2^16) element per VOLE slot)
  and the non-interactive Fiat-Shamir wrapper with the two-phase commit /
  respond split at chall_1, ported from the GF(2^8) stack.
- `circuits/rlnc_gf16_circuit.{c,h}`: in-circuit generation-membership statement
  `y = c . X` (public coefficients `c`, witnessed source matrix `X`) plus a
  rank / sufficiency assertion, on the native gf16 prover. Examples
  `example_rlnc_gf16` and `example_rlnc_gf16_private_vector`.

RS chunk membership certificates and storage use case

- `erasure/rs_dataset.{c,h}`: dataset metadata, its canonical serializer /
  parser (design 6.10), and the metadata-to-`R` binding
  `R = H(merkle_root || H(serialize(metadata)))` with `compute_R` / `verify_R`.
- `circuits/rs_chunk_cert_circuit.{c,h}`: FWK-blinded chunk membership circuit,
  public-index and secret-index (indexed-consistency) variants.
- `proof/rs_chunk_cert_proof.{c,h}`: non-interactive membership certificate
  (Fiat-Shamir wrapper) with the two-layer dataset check (recompute `R`, then
  verify against `merkle_root`); `prove` / `verify` and `_secret_dir` forms.
- `erasure/rs_membership.{c,h}`: plaintext leaf / tree / sibling-path / digest
  helpers for the FWK-blinded chunk tree.
- `erasure/rs_retriever.{c,h}`: retriever sufficiency flow (verify, dedup by
  recovered index, "have I `k` distinct yet", decode); index-recovery-by-trial.
- `erasure/rs_consistency.{c,h}`: capability-3 plaintext consistency check
  (re-encode and compare digests + whole-file digest).
- `erasure/rs.{c,h}`: healer decode-once / encode-specific-rows entry points
  (`voleith_rs_encode_row` / `voleith_rs_encode_indices`).
- `erasure/rs_wire.{c,h}`: dataset descriptor and per-chunk header wire
  serializers (design 6.10). Descriptor = `merkle_root || serialize(metadata)`;
  chunk header = `version || flags || R || cert_len || certificate ||
  [possession_tag]`. The certificate is length-prefixed (4-byte BE) so the
  reserved possession tail stays parseable; the reserved tail is defined and
  skipped (forward-compat). Header parse takes `cr_profile` as an input (a 32-
  vs 64-byte `R` is indistinguishable from the bytes; the descriptor pins it).
- Examples: `example_rs_chunk_membership`, `example_rs_heal`, `example_rs_wire`.

Confidential RLNC and the rank certificate

- `circuits/rlnc_gf16_cert_circuit.{c,h}`: knowledge-of-inverse rank certificate
  (`C . C^{-1} = I`, witness `C` and `C^{-1}`), the in-circuit counterpart of
  `voleith_rlnc_gf16_coeffs_full_rank`.
- `erasure/rlnc_confidential.{c,h}` (`voleith_confrlnc_*`): paper-2
  confidential-RLNC codec (secret-coefficient encode, `T` split/join, secret
  partial permutation); weak/computational security, documented as such. The
  secret-input path (matrix inverse, permutation apply, key generation) is
  constant-time, verified with the dudect timing harness (`docs/dudect-runs/`).
- `circuits/permutation_gf16_circuit.{c,h}` (`voleith_perm_gf16_circuit`):
  AS-Waksman secret-permutation gadget, one mul gate per 2x2 switch.
- `circuits/rlnc_confidential_gf16_circuit.{c,h}`: confidential-encoding
  correctness statement on the native gf16 prover. Example
  `example_rlnc_confidential`.
- `circuits/rlnc_gf16_circuit.{c,h}`: both-secret (data-blind) membership
  orientation `Y = c . X`.

## [1.8.0] 2026-07-02

Composable ring signatures (V2/V3/V4). One `voleith_rs_*` superset config
where the linkable nullifier, attribute predicates, and claimable commitment
are independently-enableable modules over the shared membership core. V1
(`voleith_rsv1_*`, `"VRS1"`) stays frozen.

### Added

- `proof/rs_gf8.{c,h}`: composable `voleith_rs_config_t` (embeds the V1
  membership config + V2 nullifier/spent-set, V3 attribute schema, V4
  commitment), module bitmap, validator, and the composable cfg-fingerprint
  (`"VOLEitH-RSc-cf"` domain tag).
- `circuits/rs_gf8_circuit.{c,h}`: `voleith_rs_build_circuit` superset builder
  emitting each enabled module in canonical wire order; `voleith_rs_layout_t`.
- `circuits/rs_leaf_gf8_circuit.{c,h}`: leaf = OWF(sk || attributes).
- V2 nullifier: in-circuit `T = AES-CMAC(sk, scope)`; optional spent-set IMT
  non-membership on `T`. V2.LINK helpers `voleith_rs_nullifier_equal` /
  `voleith_rs_nullifier`.
- V2 nullifier width tracks the tree's collision-resistance strength
  (`voleith_rs_nullifier_bytes`): 16-byte AES-CMAC for <= 128-bit-CR trees,
  32-byte SP 800-108 KDF-CTR-CMAC (L = 256) for 256-bit-CR trees, so the
  nullifier is never the weakest link (RS-3).
- V3 attributes: per-field `EQ` / `RANGE` predicates (public per-signature
  bounds) plus a `custom_predicate` escape hatch.
- V4 commitment: claimable `C = H(id || rand)`; `voleith_rs_claim_produce` /
  `voleith_rs_claim_verify`.
- Composed Fiat-Shamir seed (`voleith_rs_compute_fs_seed`, version-tagged
  module-bitmap absorb) and sign/verify (`voleith_rs_sign` / `_verify`).
- `"VRSC"` serialization envelope (`voleith_rs_sig_pack` / `_unpack`, 41-byte
  header binding cfg + params fingerprints).
- Four examples: `example_rs_{v2_linkable,v3_attribute,v4_claimable,composite}_gf8`.
- `voleith_node_hash_vt.leaf_block_bytes`: single-compression leaf-preimage
  capacity, so fixed-input OWF vts carry sk || attributes up to the block
  boundary (hirose-fixed32 = 32, grostl256_fixed = 64, grostl512_fixed = 128).
- Docs: `docs/RING_SIGNATURES_DESIGN.md` (RSv1 + composable V2/V3/V4 design).
- `tools/gen_vole_hash_kats.py`: independent VOLEHash KAT generator derived from
  FAEST v2.0 Fig 4.4; reproduces the existing faest-ref vectors plus nine new
  boundary-case vectors (ell = 8 / λ / 1000) for λ = 128/192/256.
- `test_assert_product_forgery` plus a test-only prover seam
  (`proof/gf8_prover_internal.h`, `*_unchecked`) that drives the verifier with
  an inconsistent witness, regression-pinning the `assert_product`
  `embed(val_c)` soundness invariant (S-6).
- Docs: DESIGN.md security sections expanded (constant-time compiler boundary,
  legacy-verify trade-off, vc-params bounds, GF(2^8)-verifier defense-in-depth,
  assert_product forgery test).
- `test_rs_revoked`: dedicated revocation-branch negative (non-revoked signer
  accepted; tampered revocation root, wrong adjacent record, and a revoked
  member rejected at lookup), closing a previously-optional revocation-branch
  coverage gap.
- `VOLEITH_SANITIZE` CMake option: build the library, tests, and examples with
  AddressSanitizer + UndefinedBehaviorSanitizer (GCC or Clang); see README
  "Sanitizer builds".

### Changed

- Two-phase API: `chall_1` length single-sourced through `voleith_chall1_bytes()`
  (was a hardcoded `5*nb+8` in eight call sites); the respond-function headers
  now state the exact-length / out-of-bounds-read contract (H-5).
- dudect harness: x86_64 timer now issues `_mm_lfence()` after `__rdtscp()`,
  matching the aarch64 ISB serialisation and removing a sub-cycle measurement
  bias that produced marginal `byte_combine_192/256` false positives on
  uncontrolled hosts; documented the quiesced-host requirement for
  release-quality x86_64 verdicts.

### Security

- (High): fixed-input node-hash leaves (`hirose_fixed32`,
  `grostl256_fixed`, `grostl512_fixed`; present since their respective
  releases, the last in 1.7.0) silently consumed only their single-compression
  block, dropping any higher bytes of the preimage. For an indexed-Merkle
  record (`value || next_value || next_index`, value = node_bytes) this left
  `next_value` unbound by the leaf hash, so a prover could substitute it to
  forge a non-membership proof (non-revocation / non-spent). Reachable in
  released configurations: `example_ring_sig_v1_revocable_gf8` shipped with
  `hirose_fixed32` over a revocation IMT. Fixed: `leaf_hash` /
  `leaf_build_witness` now return -1 over capacity (`hirose_fixed32` 32,
  `grostl256_fixed` 64, `grostl512_fixed` 128) instead of truncating;
  wide-record IMTs require a variable-leaf vt, and the revocable example
  switched to variable-leaf Hirose.
- (Clean-room): reimplemented `proof/vole_hash.c` (VOLEHash) from FAEST v2.0
  Figure 4.4, removing a labeled port of MIT `faest-ref/universal_hashing.c`
  that violated the clean-room-only rule. No wire-format change (S-1).
- (Hardening): the GF(2^8) QuickSilver verifier now bounds every wire /
  constraint reference and sizes its key buffers with the overflow-checked
  two-argument `calloc`, staying memory-safe on malformed circuits and 32-bit
  size overflow even if the boundary validator is bypassed (H-3).
- (Hardening): `voleith_vc_params_init` rejects `w_grind` outside `[0, λ)` and
  per-vector depth `k > VOLEITH_MAX_K`, mirroring `voleith_params_validate`, so
  direct callers cannot reach a negative shift or oversized allocation (S-3).
- (Portability): `voleith_secure_zero` uses `memset_s` on macOS (which lacks
  `explicit_bzero`) instead of degrading to the volatile-loop fallback (H-1).
- Documented `VOLEITH_LEGACY_VERIFY` as security-relevant (the legacy verify
  path skips header circuit/params identity binding) and the GCC/Clang-only
  scope of constant-time field arithmetic, in the README, DESIGN.md, and the
  CMake option help string (H-2, H-4).

## [1.7.0] 2026-06-25

### Added

- `voleith_node_hash_grostl256_fixed` / `_grostl512_fixed`: fixed-input
  single-compression Grøstl node-hash vts (32B/2^128 CR, 64B/2^256 CR). Full
  collision resistance at single-compression cost (1,920 / 5,376 inode
  S-boxes): drops Merkle-Damgård padding, with IV-based leaf/inode domain
  separation instead of a prefix byte.
- `core/grostl.{c,h}`: `voleith_grostl{256,512}_compress_node`, the single-block
  compression-plus-output-transform oracle backing the new vts.
- `circuits/grostl_gf8_circuit.{c,h}`: `grostl{256,512}_gf8_node_circuit` plus
  `*_node_invin_bytes` / `*_node_build_witness`, siblings of the full-hash
  builders (the frozen full-hash entry points are unchanged).
- Shipshape crypto-v2: registered `grostl_256_fixed` (type id 8) and
  `grostl_512_fixed` (type id 9) as node-hash types, usable as the bracket
  selector in all three parametric constructions (`merkle/path_secret`,
  `indexed_merkle/nonmember_secret`, `ring_sig/v1`). Append-only; ids 0-7
  unchanged. Regenerates the frozen `parsers/shipshape_registry_table.c`.
- `circuits/range_gf8_circuit.{c,h}`: `assert_in_range_gf8(value, low, high,
  n_bytes)`, a bounded-range primitive (`low <= value <= high`, inclusive,
  little-endian byte vectors) composed of existing Tier 1 gates. Layer 4 C
  builder, no Shipshape opcode; pre-positions ring-sig V3.

### Deprecated

- Grøstl node-hash vts `grostl256`, `grostl256_t27`, `grostl512`,
  `grostl512_t59`: superseded by `grostl*_fixed` (same-or-lower cost at full
  CR). Retained as frozen wire-format commitments, not recommended for new
  circuits.

## [1.6.0] 2026-06-18

Adds the Shipshape (`.ship`) native GF(2^8) circuit toolchain: a text format
for arithmetic circuits that lowers directly to `voleith_gf8_circuit_t`, a
generic witness generator, and the parse to witness to prove to verify
pipeline. Self-describing inputs (named WITNESS / INSTANCE / CONST wires),
Tier 1 gate set with sugar, `user/*` subcircuit inlining, and a frozen Tier
2a `stdlib/crypto/*` registry. See docs/specs/SHIPSHAPE_SPEC.md and
docs/DESIGN.md.

### Added

- `circuits/aes_gf8_circuit.{c,h}`: split AES-128 GF(2^8) builders
  `aes128_gf8_expand_key` / `aes128_gf8_encrypt_rk` (plus witness helpers and
  the `AES128_GF8_KS_INVIN_BYTES` / `AES128_GF8_ENC_INVIN_BYTES` constants),
  bringing AES-128 to parity with AES-256. `aes128_gf8_circuit` is now a thin
  wrapper; its fingerprint is unchanged (regression-pinned).
- `proof/gf8_circuit.{c,h}`: `voleith_gf8_circuit_gate_count` (produced,
  non-input wires); the Shipshape parser enforces `MAX_GATES` against it via a
  new `budget_gates` check at each gate-emission site. `voleith_gf8_circuit_set_limits`
  arms optional incremental wire/gate ceilings (0 = unlimited, default) that
  abort a bulk emitter the moment a ceiling is crossed; the parser uses it so
  Tier 2a registry bodies are bounded as they emit, not after.
- `tools/shipshape_registry_freeze`: regenerates the checked-in
  `parsers/shipshape_registry_table.c` (FQN, kind, signature, parameter
  bounds, body hashes) from the C builders; output is deterministic. A fresh
  checkout builds without running it.
- `parsers/shipshape.{c,h}`: Shipshape v1 parser. `voleith_shipshape_parse_file`
  / `voleith_shipshape_parse_buffer` / `voleith_shipshape_parsed_free`,
  returning the built circuit, a file-order declaration table, and a region
  side table. Validates the `.shipshape 1` magic on every parse; the
  filename is never trusted.
- Tier 2a registry: `stdlib/crypto/*` calls inline the hand-written C
  builders (AES, CMAC, Grostl) with byte-identical structure, gated by the
  exact `stdlib crypto-v1` header line.
- `tests/test_shipshape_parser.c`: entry / limit / lexer / header /
  declaration / gate / subcircuit / registry coverage, one malformed input
  per error code.
- `tests/test_shipshape_conformance.c`: ISA 5.5 cross-parser corpus. Every
  sugar form, literal encoding, region placement, and gate-ordering edge
  case checked against the fingerprint of the hand-built circuit, plus
  parse-then-reparse idempotence. Disagreement is a release-blocker.
- `parsers/shipshape_witness.{c,h}`: generic Tier 1 witness generator.
  `voleith_shipshape_witness_gen` completes the full witness array from the
  external input alone, evaluating the lowered circuit and filling
  gadget-internal `INV` inverses; reproduces `circuits/*_build_witness`
  byte-for-byte. See docs/specs/SHIPSHAPE_SPEC.md §2.4.
- `fuzz/`: libFuzzer harnesses for the Shipshape and Bristol parser entry
  points (`-DVOLEITH_FUZZ=ON`, Clang) with a seed corpus.
- `tests/data/shipshape/` + `examples/example_shipshape_parse_prove.c`:
  example `.ship` corpus (AES / CMAC key knowledge, public- and
  secret-direction Merkle paths) and an end-to-end parse / witness / prove /
  verify program.
- Equivalence and regression suites: adversarial corpus, registry
  equivalence (FIXED entries and the parametric grid), witness-vs-builder
  equivalence, and a prove/verify round-trip on parsed circuits.
- `stdlib crypto-v2` registry (additive over crypto-v1): adds a bracket
  node-hash-type selector and the node-hash-type registry
  (`parsers/shipshape_node_hash_types.{c,h}`), supporting `aes_dm`,
  `aes_cmac_128`, four Grostl variants, and Hirose as selector values.
- Three hash-parametric secret-direction crypto extensions:
  `stdlib/crypto/merkle/path_secret[H]`,
  `stdlib/crypto/indexed_merkle/nonmember_secret[H]`, and
  `stdlib/crypto/ring_sig/v1[H]`; each inlines the existing C vt builders
  selected by node-hash type, with the region name serving as the
  witness-backend dispatch key. See docs/specs/SHIPSHAPE_SPEC.md §7.7 and
  docs/DESIGN.md.
- Tier 2a witness dispatch: opt-in native witness backends for the crypto-v1
  AES / CMAC / Grostl entries and the three crypto-v2 constructions
  (`voleith_shipshape_witgen_register_*`), filling a region's internal
  inverses in one `circuits/*_build_witness` call instead of the per-wire
  scan. Prover-side, fail-closed, byte-identical to the generic evaluator.
- `.ship` crypto-v2 examples over `hirose_fixed_32`:
  `example_shipshape_anon_membership` (secret-dir Merkle membership),
  `example_shipshape_kvac` (membership + indexed-Merkle revocation lifecycle),
  and `example_shipshape_ring_sig` (`ring_sig/v1` with Fiat-Shamir message
  binding).

### Changed

- `.gitlab-ci.yml`: new `registry-diff` job rebuilds the freeze tool,
  regenerates the table, and fails on any divergence from the checked-in
  copy; `fuzz-short` (MR pipelines) and a scheduled `fuzz-long` run the
  parser fuzz harnesses.
- `CMakeLists.txt`: parser, registry, and witness-generator sources compiled
  into `voleith_core`; the freeze tool and fuzz harnesses build as opt-in
  targets.
- `docs/DESIGN.md`: reviews the published quantum collision attacks on
  Hirose-AES-256 (Baek/Cho/Kim 2022 full-round free-start; round-reduced ToSC
  2021/2024) and why `cr_bits = 128` holds as a classical bound. See
  "Hirose-AES-256 double-block-length hash".

## [1.5.0] 2026-06-11

Adds a Bristol Fashion circuit parser: load boolean circuits in the
standard MPC/ZK file format and prove/verify them through the existing
bit-level pipeline. New `parsers/` subdirectory; no public API or
wire-format change to the proof system. See DESIGN.md "Bristol Fashion
Circuit Parser" for the format, role model, parse algorithm, and error
codes.

### Added

- `parsers/bristol.{c,h}`: Bristol Fashion parser building a bit-level
  `voleith_circuit_t`. `voleith_bristol_parse_file` /
  `voleith_bristol_parse_buffer` / `voleith_bristol_parsed_free`, with a
  per-input-value `WITNESS`/`INSTANCE` role array and returned input/output
  wire-id arrays. Supports XOR/AND/INV/EQ/EQW; rejects MAND and the older
  pre-Fashion format.
- `tests/test_bristol_parser.c`: synthetic round-trip, per-gate sweep,
  one malformed buffer per error code, role-count mismatch, AES-128/256
  AND-gate-count and FIPS-197 evaluation parity, neg64 and mult2_64
  arithmetic circuits, and a full prove/verify on the parsed AES-128 circuit.
- `examples/example_bristol_aes128.c`: AES-128 key-knowledge proof from a
  parsed Bristol circuit under FAEST-EM-128f.
- `tests/data/bristol/`: vendored Bristol Fashion corpus (AES-128, AES-256,
  neg64, mult2_64) with attribution README for cross-validation.

### Changed

- `CMakeLists.txt`: new `VOLEITH_PARSERS_SOURCES`, `parsers/` added to the
  core include path and compiled unconditionally into `voleith_core`. No
  new build option.

## [1.4.1] 2026-06-09

Collapses the previous per-ISA library variants (`libvoleith_sw.a`,
`libvoleith_aesni.a`, `libvoleith_clmul.a`, `libvoleith_aesni_clmul.a`,
and the parallel ARMv8 set) into a single `libtalos_voleith` artefact
that detects host CPU features at first use and routes through a
function-pointer dispatch table to the highest-priority compiled-in
backend. No public API or wire-format change; existing proofs verify
unchanged. See DESIGN.md "Runtime Hardware Dispatch (Single-Binary Fat
Builds)" for the full design, lean-build opt-outs, and test profile.

### Added

- `core/cpu.{c,h}`, `core/cpu_x86.c`, `core/cpu_aarch64.c`,
  `core/cpu_generic.c`: per-architecture CPU feature probe with cached
  bitmask, exposed via `voleith_cpu_features()`. Bits are stable across
  versions. `voleith_cpu_features_override()` is provided for tests.
- `VOLEITH_FORCE_BACKEND` environment variable: comma-separated
  `domain:value` list that strips feature bits so dispatch routes to a
  specific backend. Recognised values cover all three domains. Unknown
  values abort with a diagnostic.
- `VOLEITH_QUIET=1` suppresses the lean-build mismatch notice.
- `core/aes_dispatch.h`, `core/field_dispatch.h`, `core/grostl_dispatch.h`:
  internal ops-table types and per-backend extern declarations.
- `core/aes_aesni.{c,h}`, `core/aes_armv8.{c,h}`, `core/aes_ct64_ops.c`,
  `core/field_clmul.c`, `core/field_pmull.c`, `core/field_scalar.c`,
  `core/grostl_aesni.c`, `core/grostl_armv8.c`, `core/grostl_soft.c`,
  `core/grostl_core.h`: per-backend translation units, each gated by
  `VOLEITH_HAVE_*` macros and compiled with ISA flags scoped to the
  single TU via `set_source_files_properties`.
- `voleith_aes_backend()`, `voleith_aes_backend_name()`,
  `voleith_grostl_backend_name()`: diagnostic introspection of which
  backend the dispatcher selected.
- `tests/test_cpu_dispatch.c`, `tests/test_cpu_features.c`,
  `tests/test_lean_build_warning.c`: coverage for the probe, dispatch
  tables, override parsing, and mismatch-notice path.

### Changed

- `core/aes.c`, `core/field.c`, `core/grostl.c` reduced to public
  forwarders + dispatch-init only. Per-backend implementations moved
  to their own TUs. The forwarder branch on the atomic ops-table
  pointer adds one acquire load + one indirect call per public call.
- `CMakeLists.txt`: drops the variant matrix; builds one
  `voleith_core` (static) + optional `voleith_core_shared` containing
  every compiled-in backend. Build options `VOLEITH_AES_NI`,
  `VOLEITH_CLMUL`, `VOLEITH_ARMV8_AES`, `VOLEITH_PMULL` are now
  lean-build opt-outs (omit the corresponding backend TU); the
  bitsliced AES and scalar field backends are always compiled as the
  unconditional dispatch floor.
- `tests/CMakeLists.txt`: every `voleith_add_test` registration now
  produces two ctest entries, `<NAME>` (hardware-dispatched) and
  `<NAME>_sw` (`VOLEITH_FORCE_BACKEND=aes:bitsliced,field:scalar,grostl:soft`
  in the environment). Validates both paths on every host without
  rebuilds.
- `include/voleith.h` pulls in `cpu.h` so the feature probe is part
  of the public umbrella header.
- `proof/proof_header.h` documents the AES backend selection priority
  in the `aes.h` header comment for cross-reference.

### Security

- All three compiled-in AES backends and both field backends remain
  constant-time. The dispatch decision is made on a data-independent
  feature bitmask; the function pointer selected is invariant for
  process lifetime, so secret data never influences which backend
  handles it.
- On a lean build deployed to a hardware-capable host, the dispatch
  init emits a one-shot stderr notice naming the missing backend, the
  expected slowdown, and the configure flag that re-enables it.
  Intended as a misconfiguration backstop for accidental lean-build
  releases.

## [1.4.0] 2026-06-05

Adds RSv1 ring signatures: a non-interactive, publicly verifiable ring
signature with optional revocation, parameterised over any wrapped
node-hash vt.  Built on top of the existing vt-driven Merkle / IMT
stack with one new circuit entry point and a handful of software
helpers.  Inner GF(2⁸) proof format is unchanged; existing proofs
verify unchanged.  See DESIGN.md "Ring Signatures (RSv1)" for the
full design.

### Added

- `proof/ring_sig_v1_gf8.{c,h}`: data layer.  Membership cfg, validate,
  canonical-encoding absorber (reusable across future linkable /
  claimable / threshold variants), V1 cfg fingerprint, witness packer,
  `voleith_rsv1_ring_build`, sign / verify, fs_seed construction.
- `circuits/ring_sig_v1_gf8_circuit.{c,h}`:
  `voleith_rs_membership_build_circuit`, composing the OWF circuit,
  the secret-dir vt-driven Merkle path, and (when `depth_r > 0`) the
  secret-dir vt-driven IMT non-member branch.
- `merkle_vt_gf8_path_from_leaf_node_secret_dir`: new entry point on
  the vt-driven Merkle circuit that walks the inode chain from a
  pre-computed leaf-node wire array (instead of re-hashing leaf
  data).  Used to feed the OWF output into the path.  Bit-exact
  per-vt equivalence with the existing secret-dir entry is pinned in
  `test_merkle_vt_gf8_equivalence.c`.
- Software helpers `voleith_merkle_vt_build`,
  `voleith_merkle_vt_compute_path`
  (`circuits/merkle_vt_gf8_helpers.{c,h}`) and `voleith_imt_vt_build`,
  `voleith_imt_vt_lookup_nonmember`
  (`circuits/indexed_merkle_vt_gf8_helpers.{c,h}`): library-level
  tree / IMT construction and lookup, lifting the inline tree code
  previously open-coded in KVAC fixtures.
- On-the-wire envelope: `voleith_ring_sig_pack`,
  `voleith_ring_sig_unpack`, `voleith_ring_sig_packed_len`,
  `voleith_ring_sig_free`.  41-byte header ("VRS1" magic + version
  + cfg fingerprint + params fingerprint + big-endian proof length),
  constant-time fingerprint checks on unpack.
- `include/voleith_gf8.h` now pulls in the vt-driven Merkle / IMT
  stack and the RSv1 API; a complete RSv1 program can be written
  against the single umbrella header.
- Examples `example_ring_sig_v1_gf8.c` and
  `example_ring_sig_v1_revocable_gf8.c`: full sign-pack-unpack-verify
  demos, with and without revocation.  Both are parameterised over
  the cfg struct so swapping in a different node-hash vt or depth is
  a one-field edit.
- Tests `tests/test_ring_sig_v1_gf8.c`: cfg validate + fingerprint
  KAT pin, build_circuit + witness packer, ring_build, fs_seed KAT
  pin, sign / verify roundtrip on AES-DM and Hirose, asymmetric OWF /
  tree-hash pairing, anonymity smoke (two members signing the same
  message produce distinct proofs with no leaf-node embedded under
  memcmp), revocation positive and negative, wire envelope tamper
  rejections (magic, version, both fingerprints, length).

### Changed

- `voleith_node_hash_vt` (`circuits/node_hash_vt.h`) gains two fields:
  `cr_bits` (the vt's collision-resistance bound, used by
  `voleith_rs_membership_validate` to enforce the OWF-not-weaker-than-
  tree relationship) and `fixed_leaf_bytes` (non-zero for fixed-leaf
  vts such as `hirose_fixed32`, zero for variable-leaf vts).
  Source-compatible: in-tree vts use C99 designated initializers, so
  the added fields default-zero on any consumer that does not set
  them; out-of-tree vts that want the new strength / fixed-width
  enforcement must set them explicitly.

### Security

- `voleith_imt_vt_validate_records`
  (`circuits/indexed_merkle_vt_gf8_helpers.{c,h}`): rejects record
  arrays with sort-order, wrap-around-interval, or overlap violations
  before any hashing.  Wired into `voleith_imt_vt_build` and
  `voleith_imt_vt_lookup_nonmember` at the public boundary; catches
  the "forgot to update predecessor's next_value" foot-gun that
  would otherwise let an adversarial prover forge non-membership for
  an actual revoked member.  Accepts the degenerate "max sentinel"
  padding pattern used by the revocable example.

## [1.3.0] 2026-06-03

Adds a 48-byte v1 metadata header at the start of every proof, binding
each proof to the variant choice (FS backend, BAVC construction, param
set) and to the specific circuit and params via two 16-byte SHAKE-128
fingerprints.  The header is mixed into the Fiat-Shamir transcript so
any tampering breaks the final chall_3 check.  Pre-header proofs are
still accepted via a compile-time-gated legacy fallback in the
verifier.  Resolves the circuit/params identity-binding half of the
security review.

### Added

- `proof/proof_header.{c,h}`: 48-byte header (4-byte `"TLOS"` magic +
  version + fs_kind + bavc_kind + param_set_id + flags + reserved +
  16-byte circuit_fp + 16-byte params_fp).  Parse, serialize
  (size-query API), and constant-time identity check.
- `proof/circuit_fingerprint.{c,h}` and
  `proof/gf8_circuit_fingerprint.{c,h}`: canonical SHAKE-128
  fingerprint over the bit-level and GF(2⁸) circuit structures.
  Domain tags `voleith-{,gf8-}circuit-cf-v1` pin the encoding.
- `proof/params_fingerprint.{c,h}`: canonical SHAKE-128 fingerprint
  over `voleith_params_t` (domain tag `voleith-params-cf-v1`).
- `voleith_params_build(set, fs, bavc)`: unified params constructor;
  the existing `voleith_params_em_*` named symbols are explicit-init
  copies of the corresponding `(set, SHAKE, STANDARD)` row.
- `voleith_proof_inspect(proof, header_out)`: public helper for
  routing proofs to the right verifier configuration before
  invocation.  Supports `header_out == NULL` for a fast "is this v1?"
  check.
- `VOLEITH_LEGACY_VERIFY` CMake option (default `ON`): gates the
  legacy fallback verifier.  Disabling shrinks attack surface for
  deployments that have re-minted all proofs.
- `voleith_fs_kind_t`, `voleith_bavc_kind_t`, `voleith_param_set_id_t`
  enums (currently `SHAKE`/`STANDARD` only; `GROSTL` and `HALF_TREE`
  reserved for future backend work).
- `voleith_shake128_absorb_u32_le`: small SHAKE absorb helper used by
  the canonical serializers.
- `tests/test_legacy_verify.c`: header-strip, fingerprint-corruption,
  and fixed-prefix tampering coverage of the dual-path verifier.
- `voleith_{,gf8_}prove_v2` and `voleith_{,gf8_}verify_v2`:
  length-validated entry points that reject `witness_len` /
  `instance_len` mismatches at the public API boundary. Existing
  entry points stay source-compatible and are documented as
  deprecated for removal in 2.0.0.

### Changed

- Proof wire format adds 48 bytes at the start of every proof; the
  body layout is unchanged.  `voleith_proof_byte_size` and
  `voleith_gf8_proof_byte_size` reflect the new total.
- `voleith_{,gf8_}commit_blob_size` grows by 48 bytes; the
  commitment blob is now `header ‖ hcom ‖ c ‖ iv` so a caller-driven
  `chall_1` absorption naturally binds the header without
  header-specific code in the caller (shared-transcript / two-phase
  consumers gain the binding for free).
- `voleith_params_t` gains `fs_kind` and `bavc_kind` fields;
  `voleith_params_validate` range-checks them.
- `voleith_{,gf8_}verify` now dispatches statically: leading 48 bytes
  parse as v1 header → v1 path with identity check; otherwise → legacy
  path (when `VOLEITH_LEGACY_VERIFY=ON`) or rejection.

## [1.2.0] 2026-06-01

Adds Hirose-AES-256 as a hash primitive and GF(2⁸) circuit, the
`voleith_node_hash_vt` hash-agnostic interface, and generic vt-driven
Merkle path / indexed-non-member circuits that carry Hirose and the
existing hash families uniformly.  No wire-format or proof-format
change; existing proofs verify unchanged.  Existing fixed-hash entry
points (`merkle_gf8_path_circuit`, `merkle_grostl_gf8_path_circuit`,
their secret-dir and indexed counterparts) are unchanged: the
vt-driven additions are purely additive and produce bit-exact gate
streams.  See DESIGN.md "Hirose-AES-256 double-block-length hash" and
"Generic vt-driven Merkle path and indexed-non-member circuits".

### Added

- `core/hirose.{c,h}`: Hirose DBL compression (FSE 2006) over AES-256.
  Naive two-encrypt software form serves as an independent oracle for
  the KS-shared in-circuit form.
- `circuits/node_hash_hirose_gf8.{c,h}`: Hirose iteration as a GF(2⁸)
  circuit (KS-shared, 500 S-boxes / iteration, the structural floor at
  2¹²⁸ CR), plus fixed-32-leaf / variable-leaf / inode wrappers,
  witness builders, and software helpers.  Iteration emit is
  aliasing-safe for in-place chaining.
- `circuits/node_hash_vt.h`: `voleith_node_hash_vt` interface, the
  hash-agnostic bridge consumed by the generic vt-driven Merkle / IMT
  circuits.
- Hirose vt instances `voleith_node_hash_hirose_fixed32` (32-byte
  leaves, no padding) and `voleith_node_hash_hirose` (variable-length
  leaves, `10*` always-pad, Merkle-internal only).  Both share inode
  dispatch.
- `circuits/node_hash_aes_gf8.{c,h}` and `circuits/node_hash_grostl_gf8.{c,h}`:
  vt instances wrapping the existing AES-DM, AES-128-CMAC, and four
  Grøstl variants.  Eight vts ship in total.
- `circuits/merkle_vt_gf8_circuit.{c,h}`: generic vt-driven Merkle
  path circuit, public-dir and secret-dir.  Secret-dir enforces
  per-level `assert_product(dir, dir, dir)` booleanity structurally.
- `circuits/indexed_merkle_vt_gf8_circuit.{c,h}`: generic vt-driven
  indexed Merkle non-membership circuit, public-dir and secret-dir.
- Conformance / equivalence tests: `tests/test_merkle_vt_gf8_equivalence.c`,
  `tests/test_indexed_merkle_vt_gf8_equivalence.c` (bit-exact match
  against the fixed-hash entries for every wrapped vt), and
  `tests/test_node_hash_vt_conformance.c` (per-vt invin sizing, leaf /
  inode circuit-vs-software, domain separation, depth-3 end-to-end,
  booleanity rejection), uniform across all eight vts.
- AES-256 key-schedule sharing refactor (`aes256_gf8_expand_key`,
  `aes256_gf8_encrypt_rk`, matching witness builders).
  `aes256_gf8_circuit` becomes a thin wrapper that is byte-identical
  for all existing AES-256 callers.
- Examples: `example_hirose_gf8`, `example_hirose_leaf_gf8`,
  `example_hirose_inode_gf8`: three concrete cost points for the
  iteration primitive, the fixed-32 leaf, and the inode.
- `examples/example_merkle_hirose_gf8.c`: depth-5 Merkle path proof
  through the vt-driven `merkle_vt_gf8_path_circuit` with the
  Hirose-AES-256 fixed-32 leaf vt, mirroring `example_merkle_gf8`
  (AES-DM) and `example_merkle_grostl_gf8` (Grøstl) so the three node-
  hash families can be benchmarked apples-to-apples on the same host.
- Prove / verify benchmarking helpers (`examples/bench_util.h`) and
  `taskset(1)` workflow documented in README and DESIGN.md
  "Performance Benchmarking".

### Changed

- `tests/test_aes.c` FIPS 197 Appendix A round-key inspection tests
  now also run under the ARMv8 Crypto Extension backend (gate widened
  from `VOLEITH_HAVE_AES_NI` to `VOLEITH_HAVE_AES_NI ||
  VOLEITH_HAVE_ARMV8_AES`).  ARMv8 stores `ctx->rk` in the same flat
  byte layout as AES-NI, so the existing assertions apply unchanged.
  Previously these tests were skipped on aarch64 hosts.

### Removed

- The variable-time table-lookup AES backend and the variable-time
  software field-multiplication path have been removed entirely,
  along with their CMake gates (`-DVOLEITH_ALLOW_VARIABLE_TIME_AES`,
  `-DVOLEITH_ALLOW_VARIABLE_TIME_FIELD`).  Both were already gated
  OFF by default since 1.0.1 and unused by any shipping
  configuration; they survived only as in-tree reference oracles,
  but that role is covered by NIST AES KATs and the faest-ref oracle
  for field arithmetic, so deletion is a strict reduction of the
  side-channel surface and the maintenance burden.  Affected:
  `core/aes.{c,h}` (the FIPS 197 table-lookup path,
  `VOLEITH_AES_BACKEND_VARIABLE_TIME` enum value, and dispatch
  fallbacks), `core/field.c` (the variable-time arms of
  `voleith_gf8_mul`, `clmul64_soft`, `voleith_gf{128,192,256}_mul`,
  and `voleith_byte_combine`; the orphaned `limbs_xor` /
  `limbs_test_bit` helpers), `CMakeLists.txt` (option blocks, loud
  warnings, dispatch propagation, the `sw_vartime` test variant, and
  the `FORCE_VARTIME_FIELD` parameter of `voleith_add_variant`).
  Builds previously passing `-DVOLEITH_ALLOW_VARIABLE_TIME_*=ON`
  will fail with an "unknown CMake option" warning; the gates are
  no longer recognised.  All other build options behave unchanged.

### Security

- **Bounded the per-vector tree depth `k` in `voleith_params_validate`**.
  Prevents a stack-buffer overflow on the verifier-side reconstruct
  path for custom `voleith_params_t` with tau small relative to
  lambda; all six predefined `em_*` sets are well under the bound.
- **Reject circuits with silent allocation failures at the prove /
  verify boundary**.  Added `alloc_ok` flag + `voleith_circuit_ok()`
  to `voleith_circuit_t`; prove / verify entry points (bit-level and
  GF(2⁸)) now check it.
- **Auto-check `voleith_gf8_circuit_ok()` in the GF(2⁸) prove /
  verify entry points**. Previously only tested by callers; closes
  H-N2.
- **Validate wire-id references at the prove / verify boundary**.
  Added `voleith_circuit_validate` / `voleith_gf8_circuit_validate`,
  called from the prove / verify entry points after `*_circuit_ok`.
  One-shot topological + bounds check; closes L-N2.
- **Zero verifier-side reconstructed seed and qtmp buffers before
  free** in `voleith_vole_reconstruct`. Aligns with the prover-side
  V-5 discipline; closes L-N3.
- **Document the `fs_seed` caller-binding obligation** on every
  prove / verify entry point in `proof/proof.h` and
  `proof/gf8_proof.h`. Doc-only mitigation for M-N2; structural
  auto-binding deferred to 1.3.0.

### Performance

Depth-5 Merkle path, GF(2⁸) circuit, EM-128f parameters (the proof
system's smallest fast-variant set).  Measured with the
`example_merkle_*_gf8` programs: 25 prove and 100 verify iterations
after 2 warmup runs, pinned to a single core with `taskset -c 0`.
Reported as min: the cleanest estimate of intrinsic cost since prove
variance is dominated by the grinding loop (see `examples/bench_util.h`).

x86_64 (Intel Xeon E5-2690 0 @ 2.90GHz, Sandy Bridge-EP; CLMUL + AES-NI;
`taskset -c 0`):

| Node hash         | CR    | Proof size | Prove (min) | Verify (min) |
|---|---|---|---|---|
| AES-DM (16 B)     | 2⁶⁴  | 24 KB      | 45 ms       | 13 ms        |
| Hirose-AES-256    | 2¹²⁸ | 102 KB     | 63 ms       | 58 ms        |
| Grøstl-256_T27    | 2¹⁰⁸ | 190 KB     | 139 ms      | 134 ms       |

aarch64 (Apple M1, macOS 15.7.7; ARMv8 Crypto Extension; no CPU pinning):

| Node hash         | CR    | Proof size | Prove (min) | Verify (min) |
|---|---|---|---|---|
| AES-DM (16 B)     | 2⁶⁴  | 24 KB      | 19 ms       | 17 ms        |
| Hirose-AES-256    | 2¹²⁸ | 102 KB     | 64 ms       | 59 ms        |
| Grøstl-256_T27    | 2¹⁰⁸ | 190 KB     | 124 ms      | 111 ms       |

At the 2¹²⁸ CR floor, the new Hirose-AES-256 node hash produces 1.86×
smaller proofs and is ~2× faster (x86: 2.3×, M1: 1.9×) to verify than
Grøstl-256_T27, which is at the strictly weaker 2¹⁰⁸ CR - confirming
Hirose as the 2¹²⁸ option on both hardware families.

## [1.1.0] - 2026-05-28

Adds the Grøstl hash family and wide-node Grøstl Merkle circuits. No
wire-format or API breakage; existing proofs verify unchanged.

### Added

- Grøstl-256 / Grøstl-512 hash (`core/grostl.{c,h}`), constant-time,
  with x86 AES-NI and ARMv8 AES hardware paths for SubBytes.
- `circuits/grostl_gf8_circuit.{c,h}`: Grøstl as a GF(2⁸) circuit
  (reuses the AES S-box gadget).
- `circuits/merkle_grostl_gf8_circuit.{c,h}`: wide-node Grøstl Merkle
  path, four node variants (`GROSTL_256`, `_256_T27`, `_512`, `_512_T59`),
  public-dir and secret-dir. See DESIGN.md "Grøstl wide-node Merkle
  hashing".
- `circuits/indexed_merkle_grostl_gf8_circuit.{c,h}`: Grøstl indexed
  non-membership, public-dir and secret-dir.
- `voleith_gf8_inv()` (`core/field.c`): constant-time GF(2⁸) inverse
  (Fermat); shared by every AES-S-box witness builder, ~20× faster than
  the prior scan and dudect-validatable.
- Reusable bitsliced S-box primitives in `core/aes_ct64` for Grøstl's
  SubBytes.
- NIST Grøstl KAT and Monte Carlo test harnesses; vectors vendored
  in-repo (MCT tagged slow).
- dudect timing targets for the software Grøstl path and witness
  builder.
- Examples: `example_merkle_grostl_gf8`, `example_indexed_merkle_grostl_gf8`,
  Grøstl KVAC (`example_kvac_pq_grostl_gf8`, `..._depth12`), and shared
  `bench_util.h`.

### Fixed

- Secret-dir Merkle / indexed-Merkle circuits now enforce direction-bit
  booleanity in-circuit (`assert_product(dir, dir, dir)`); an
  unconstrained mux selector was a soundness break. See DESIGN.md
  "Merkle path direction bits".

### Changed

- CMake AES-NI flags now include `-mssse3` (Grøstl `pshufb`).
- README proof-size table refreshed to byte-exact GF(2⁸) AES-128
  figures; "EM" naming clarified.
- README and `docs/DESIGN.md` document the public-dir vs secret-dir
  Merkle distinction.

## [1.0.2] - 2026-05-26

### Added

- ARMv8 AES hardware backend (`core/aes.c`): AArch64 Crypto Extension
  (`AESE` / `AESD` / `AESMC` / `AESIMC` via `<arm_neon.h>`) for
  AES-128 / AES-256 encryption, key expansion, and the
  `voleith_aes_encrypt_x4()` batched path. Dispatched alongside the
  existing x86 AES-NI and constant-time bitsliced backends.
- ARMv8 PMULL / PMULL2 hardware backend (`core/field.c`): carry-less
  GF(2^k) multiplication via `vmull_p64` / `vmull_high_p64` for
  k ∈ {64, 128, 192, 256}, the AArch64 analogue of the existing x86
  CLMUL path. Gated behind the new `VOLEITH_HAVE_PMULL` define.
- CMake now detects AArch64 AES and PMULL extensions in addition to
  the existing x86 AES-NI / CLMUL detection, and only builds the
  test variants whose required hardware extension was detected on
  the host.
- dudect-style empirical timing-validation harness under
  `tools/dudect/`, gated behind `VOLEITH_BUILD_DUDECT` (default OFF).
  Welch's two-sample t-test with symmetric percentile cropping per
  Reparaz, Balasch, Verbauwhede (NDSS 2017). RDTSCP timer on x86_64,
  inline-asm `CNTVCT_EL0` with ISB barrier on aarch64,
  `clock_gettime` fallback. CPU pinning via `sched_setaffinity` on
  Linux and `thread_policy_set` + `QOS_CLASS_USER_INTERACTIVE` on
  macOS. Ten real targets (`aes_ct64_encrypt[_x4]_key`,
  `aes_ct64_encrypt[_x4]_pt`, `voleith_gf{128,192,256}_mul`,
  `voleith_byte_combine_{128,192,256}`) plus two self-validation
  sentinels. Cross-platform evidence on Sandy Bridge, Gracemont, and
  Apple M1 under `docs/dudect-runs/`.

### Fixed

- `voleith_aes_ctx_t::rk` now declared with `_Alignas(16)`. The
  AES-NI key-expand and encrypt paths cast `rk` to `__m128i *` and
  emit `MOVDQA` (aligned-only); without an explicit annotation the
  struct's natural alignment was 4 bytes, so a stack-local context
  could land on an unaligned offset and `#GP`. Latent in v1.0.1 but
  masked on gcc-14 (which over-aligns stack locals when it sees
  `__m128i` activity); reproducible on clang-14.
- `rotl64` in `core/hash.c` no longer relies on `(64 - n) % 64` for
  the reverse shift, which is undefined behaviour when `n == 0` and
  was miscompiled on Apple Clang / Xcode 26.2. Replaced with the
  `(-n) & 63` idiom.
- `voleith_secure_zero()` on Apple targets falls back to the
  volatile-pointer loop rather than calling `explicit_bzero`, which
  is no longer exposed in recent macOS SDKs.

## [1.0.1] - 2026-05-23

Security-hardening release. Every change in this version stems from a
comprehensive internal security review of the v1.0.0 codebase. No
protocol-level or wire-format changes: v1.0.0 proofs verify under v1.0.1
and vice versa.

One behaviour change at the API level: the bit-level prover now rejects
invalid witnesses upfront rather than producing a proof the verifier
would later reject. Callers that previously inspected the return value
of `voleith_prove` only after attempting verification are unaffected;
callers that ignored the prove return value should review their flow.

### Added

- `LICENSE` file: GNU Affero General Public License v3.0 (AGPL-3.0-only).
- SPDX-License-Identifier headers on all source files.
- Constant-time bitsliced AES backend (`core/aes_ct64.c`), always built as the
  portable side-channel-resistant fallback when AES-NI hardware is absent.
- `voleith_aes_encrypt_x4()` batched-encrypt API; the AES-CTR PRG
  (`core/prg.c`) now uses it for parallel block expansion.
- Build-time AES backend reporter (`voleith_report_aes_backend()`) printing
  the active backend at CMake configure time so CI/CD pipelines can detect
  software-fallback builds before deployment.
- One-time runtime stderr warning when a software-AES binary is executed on
  a host whose CPU advertises AES-NI, so users are not silently paying the
  ~30-50x slowdown.
- `-DVOLEITH_ALLOW_VARIABLE_TIME_AES` CMake gate (default OFF). When OFF,
  the legacy variable-time table-lookup AES path is not compiled in.
- `-DVOLEITH_ALLOW_VARIABLE_TIME_FIELD` CMake gate (default OFF). When OFF,
  no variable-time GF(2^k) multiplication paths are compiled in.
- `voleith_params_validate()` at every public API entry point
  (`voleith_prove`, `voleith_verify`, `voleith_prove_commit`,
  `voleith_verify_reconstruct`, and the GF(2^8) equivalents). Rejects
  malformed parameter structs (invalid λ, τ = 0, τ > 32, w_grind ≥ λ,
  n_leafcom not in {2, 3}, T_open = 0) before any allocation or
  cryptographic work.
- `docs/DESIGN.md` - design-rationale document covering the five-layer
  architecture, the two-variant proof-system rationale, the circuit API as
  the core abstraction, VOLEitH versus interactive VOLE, two-phase
  Fiat-Shamir composition, parameter-set sizing trade-offs, the FAEST
  norm-trick analysis, the indexed-Merkle trust assumption, and the
  future-work roadmap.
- README.md trust-assumption disclosure for the indexed-Merkle
  non-membership circuit: the adjacency invariant (each leaf's `next_value`
  / `next_index` correctly identifies the next-larger leaf actually present
  in the tree) is an external assumption on the tree builder, not verified
  by the circuit.
- Shared AES KAT test runner (`tests/aes_kat_runner.{c,h}`) for re-using
  NIST AES test vectors across AES-NI and bitsliced backends in all four
  build variants (sw, clmul, aesni, clmul_aesni).
- Regression tests for the VOLE-layer bounds-check findings (V-1, V-2,
  V-12) in `tests/test_vc.c`.
- `voleith_const_memcmp()` constant-time byte-array comparison (volatile
  XOR accumulator) for use at every secret-dependent equality-check site.
- `voleith_secure_zero()` memory-clear helper (backed by `explicit_bzero`
  on POSIX, volatile pointer loop otherwise) for use on every buffer that
  holds key material, VOLE correlations, or witness bytes.

### Changed

- All software-path GF(2^k) multiplications rewritten to be constant-time.
  No secret-dependent branches remain in `core/field.c` for k ∈ {8, 64,
  128, 192, 256}. The CLMUL hardware paths were already constant-time by
  hardware definition.
- `voleith_byte_combine()` rewritten to be constant-time (C-3): no
  secret-dependent branches; uses bitmask-conditional XOR with the
  `ct_barrier_u64` inline-asm optimiser barrier to prevent the compiler
  from re-introducing a branch.
- Bit-level QuickSilver prover (`voleith_qs_prove` in `proof/prover.c`)
  now calls `voleith_circuit_eval` and returns an error upfront for any
  invalid witness, matching the GF(2^8) prover's discipline.
  Previously the prover would produce coefficients that the verifier
  would later catch via the QuickSilver `a0_tilde` check, leaving a
  buggy caller unable to distinguish "my witness is wrong" from "my
  proof was tampered with in transit."
- Indexed-Merkle and KDF-CTR-CMAC circuits now return integer error codes
  when their input would exceed the internal stack-guard limits, rather
  than silently truncating and producing an invalid circuit.
- README.md restructured for the public release: high-level overview,
  consolidated "Standards and specifications implemented" table,
  minimal-example getting-started, examples directory inventory, and a
  References section with linked spec and paper sources.

### Security

This release closes every Medium-and-above finding from the internal
security review. The findings and their resolutions:

- **Software AES was variable-time** (cache-timing side channel via S-box
  table lookups). Resolved by shipping a constant-time bitsliced backend
  as the always-built default fallback, gating the variable-time path
  behind an opt-in CMake flag (default OFF), and adding compile-time and
  runtime warnings for software-AES builds.
- **Software field multiplications used secret-dependent branches**
  (timing side channel proportional to operand bit-length). Resolved by
  rewriting all five software multiplication paths to bitmask-conditional
  XOR with optimiser barriers; CLMUL hardware paths unchanged.
- **`voleith_byte_combine` used secret-dependent branches** (C-3).
  Resolved by rewriting to constant-time form using bitmask conditional
  selection.
- **Missing bounds checks in the VOLE layer** (V-1, V-2, V-12). Resolved
  by adding range validation in `vole/vc.c` for previously unchecked
  indexes that could be driven out of range by an attacker-controlled
  proof byte. Regression tests added.
- **Missing secure-zero before free** across the prover, verifier, VOLE,
  and proof-handling code paths. Resolved by a comprehensive sweep
  applying `voleith_secure_zero()` to every buffer holding key material,
  VOLE correlations, witness data, or transient cryptographic state.
  Affected modules: `core/aes.c`, `core/hash.c`, `core/prg.c`,
  `proof/fiat_shamir.c`, `proof/prover.c`, `proof/gf8_prover.c`,
  `proof/verifier.c`, `proof/gf8_verifier.c`, `proof/proof.c`,
  `proof/gf8_proof.c`, `vole/vc.c`, `vole/voleith.c`, `vole/convert.c`.
- **`memcmp` used for secret-dependent equality checks** at multiple
  sites. Resolved by replacing every secret-dependent comparison with
  `voleith_const_memcmp()` (volatile XOR accumulator). Affected sites
  include the commitment-equality check in the VOLEitH commitment phase
  and the `chall_3` comparison in the proof-verification path.
- **Silent stack-overflow guards in indexed-Merkle and KDF circuits**
  (CIR-2). Resolved by changing these stack-guard sites to return
  integer error codes rather than silently truncating.
- **No parameter validation at the API boundary** (X-7). Resolved by
  centralising validation in `voleith_params_validate()` and calling it
  from every public entry point before any work begins.
- **Bit-level prover did not reject invalid witnesses upfront** (X-10).
  Resolved by adding a `voleith_circuit_eval` check at the top of
  `voleith_qs_prove`, bringing the bit-level discipline in line with the
  existing GF(2^8) discipline.
- **Alloc-failure and mid-prove respond gaps** (X-9). Resolved by
  cleaning up secure-zero of `d_tmp` (both heap and stack variants) in
  the prove-respond functions of both proof-system variants.

### Removed

- The variable-time GF(2^k) multiplication paths are no longer compiled
  in default builds (gated behind `-DVOLEITH_ALLOW_VARIABLE_TIME_FIELD`).
- The variable-time table-lookup AES path is no longer compiled in
  default builds (gated behind `-DVOLEITH_ALLOW_VARIABLE_TIME_AES`).

## [1.0.0] - 2026-03-22

Initial release. General-purpose VOLE-in-the-Head (VOLEitH) zero-knowledge
proof library in C, clean-room implementation from the FAEST v2.0
specification.

### Added

- Two parallel proof-system variants:
  - Bit-level (GF(2)) QuickSilver: XOR / AND / NOT gates; one VOLE slot
    per AND gate.
  - Element-level (GF(2^8)) QuickSilver: XOR / affine linear map /
    squaring / GF(2^8) multiply; one VOLE slot per multiply gate.
- Six FAEST-EM parameter sets (`em_128f`, `em_128s`, `em_192f`,
  `em_192s`, `em_256f`, `em_256s`) covering 128-, 192-, and 256-bit
  security levels with fast / small trade-offs.
- Layer 1 primitives: GF(2^k) arithmetic for k ∈ {8, 64, 128, 192, 256}
  with CLMUL acceleration and software fallback; AES-CTR PRG;
  SHAKE-128 / SHAKE-256 / SHA3-256; AES-128 / AES-256 standard encrypt
  with AES-NI dispatch.
- Layer 2-3 VOLE-in-the-Head protocol: GGM-tree vector commitment,
  ConvertToVOLE (FAEST Figure 5.2), full VOLEitH commit / open /
  reconstruct phases.
- Layer 4 QuickSilver proof system: protocol-neutral circuit definition
  API, prover, verifier, VOLEHash (FAEST Figure 4.4), and a
  non-interactive Fiat-Shamir wrapper. Two-phase split
  (`prove_commit` / `prove_respond` at `chall_1`) for hybrid protocols
  that share a Fiat-Shamir transcript with an outer classical scheme.
- Layer 5 reusable circuit building blocks:
  - `aes_circuit` / `aes_gf8_circuit`: AES-128 and AES-256 encryption
    (Canright tower-field S-box, 36 AND gates per S-box in the bit-level
    variant; one inversion witness per S-box in the GF(2^8) variant).
  - `aes_cmac_circuit` / `aes_cmac_gf8_circuit`: AES-CMAC per RFC 4493.
  - `kdf_ctr_cmac_circuit` / `kdf_ctr_cmac_gf8_circuit`: KDF-CTR(AES-CMAC)
    per NIST SP 800-108r1 Section 4.1.
  - `merkle_circuit` / `merkle_gf8_circuit`: Merkle path verification
    with two selectable internal-node-hash constructions (Davies-Meyer
    and CMAC).
  - `indexed_merkle_circuit` / `indexed_merkle_gf8_circuit`: indexed
    Merkle non-membership.
- 14 runnable example programs in `examples/` covering every circuit
  building block in both proof-system variants, including a Signal-style
  anonymous group membership credential at depth 12 (4,096 members).
- Test suite cross-validated against `faest-ref` known-answer vectors
  for the GGM tree / vector commitment, PRG, GF(2^k) field arithmetic,
  and AES circuit; plus FIPS 197 AES vectors, NIST SP 800-38A AES-ECB,
  NIST CAVP AESVS (GFSbox, KeySbox, VarKey, VarTxt), RFC 4493 AES-CMAC
  Examples 1-4, NIST CAVP CMAC vectors, and NIST CAVS 14.4 KDF-CTR
  vectors.

[1.1.0]: https://github.com/TalosLogic/libtalos_voleith/releases/tag/v1.1.0
[1.0.1]: https://github.com/TalosLogic/libtalos_voleith/releases/tag/v1.0.1
