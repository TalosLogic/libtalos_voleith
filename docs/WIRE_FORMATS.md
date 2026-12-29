# Wire formats and compatibility

Every format the library writes for another program, another machine or a
later run to read, with its version in 2.0.0 and the rules for changing it.
The layout of each format is defined in the header named in the table; this
document is the index and the policy.

## Formats

| Format | Marker | Version in 2.0.0 | 1.x versions | Defined in |
|---|---|---|---|---|
| Proof (all three provers) | magic `TLOS`, version at byte 4 | 2 | 1: rejected | `proof/proof_header.h` |
| RSv1 ring signature, GF(2⁸) | magic `VRS1`, version at byte 4 | 2 | 1: rejected | `proof/ring_sig_v1_gf8.h` |
| RSv1 ring signature, bit-level | magic `VRB1`, version at byte 4 | 2 | 1: rejected | `proof/ring_sig_v1_bit.h` |
| Composable ring signature | magic `VRSC`, version at byte 4 | 3 | 1, 2: rejected | `proof/rs_gf8.h` |
| Erasure chunk header | version at byte 0 | 0x02 | 0x01: rejected | `erasure/rs_wire.h` |
| Erasure metadata | version at byte 0 | 0x01 | 0x01: unchanged | `erasure/rs_dataset.h` |
| Erasure descriptor | none (root, then metadata) | - | unchanged | `erasure/rs_wire.h` |
| Epoch key state, GF(2⁸) | magic `VRSE`, version at byte 4 | 1 | 1: unchanged | `proof/rs_epoch_gf8.h` |
| Epoch key state, bit-level | magic `VRSB`, version at byte 4 | 1 | 1: unchanged | `proof/rs_epoch_bit.h` |
| RLNC packet | none | - | unchanged | `erasure/rlnc.h` |
| Opener tag (`hash_id \|\| s \|\| tag_ct`) | none; carried in a `VRSC` section | - | unchanged | `proof/rs_opener_argus_gf8.h` |
| Shipshape circuit file | `.shipshape 2` header line, then `stdlib crypto-v1` | 2 (minor 0) | 1, 1.1: rejected (`ERR_HEADER`) | `parsers/shipshape.h`; `docs/specs/SHIPSHAPE_SPEC.md` |

Why the versions moved in 2.0.0: a proof made by 1.13.0 or earlier does not
verify under 2.0.0 (CHANGELOG 2.0.0, Security). Every format that carries a
proof therefore has a new version number, and the 1.x number is rejected by
the parser, before any cryptographic check. Formats that carry no proof kept
their version.

Notes:

- **Composable ring signature.** 1.x had two layouts under one magic
  (version 1: proof only; version 2: tagged sections). 2.0.0 has one, the
  tagged sections, as version 3. A signature without an opener is a blob with
  one PROOF section. The reader checks the OPENER section against the
  configuration (length `1 + block_bytes + key_bytes`, first byte the opener
  set's KDF primitive id; refused under a configuration without the opener),
  because the proof binds `s` and `tag_ct` and not that byte.
- **Shipshape.** A text format for circuits, not a format that carries a
  proof; its major moved because the registry of circuit bodies changed
  (CHANGELOG 2.0.0, Changed). Within 2.x: a file valid in 2.a parses to the
  same circuit and the same fingerprint in 2.b for b > a. A 2.x release may
  add opcodes (format minor), registry entries and node-hash types (stdlib
  version) and a new format major beside major 2, and may loosen a rule. A
  security fix may refuse an unsound entry in any release.
- **Erasure.** The metadata format did not change, and chunk digests,
  leaves, Merkle roots and the dataset root `R` are the ones 1.x computes.
  A 1.x chunk header carries a 1.x certificate, which does not verify; the
  certificates must be made again.
- **Epoch key state.** The format did not change. A state carries the
  configuration fingerprint, which includes the node-hash name, and loads
  only under that configuration.
- **Parameter sets.** Only the twelve named sets are accepted. The proof
  header names the set in `PARAM_SET_ID` and `VOLE_KIND`.

Not wire formats:

- **Commitment blob** (`voleith_commit_blob_size`): the value
  `voleith_prove_commit` and `voleith_verify_reconstruct` hand to the caller
  to mix into its own transcript. Prover and verifier each compute it; it is
  not sent and has no header.
- **Fingerprints** (parameter set, circuit, ring-signature configuration)
  and the **Fiat-Shamir seed prefixes** of the signature layers: hash inputs
  with a domain tag ending in a version (`-v1` or `-v2`, or a version byte).
  The three circuit fingerprints are at `-v2` (`voleith-circuit-cf-v2`,
  `voleith-gf8-circuit-cf-v2`, `voleith-gf16-circuit-cf-v2`): 2.0.0 added the
  opening degree and every constraint table to them. Nothing parses them. `docs/FS_HASH_INPUTS.md` lists the Fiat-Shamir inputs.
- **Bristol Fashion** files: an external format, read only.

## Compatibility within 2.x

1. **A format version never changes.** The bytes and the meaning of each
   version in the table are fixed for 2.x. For the same inputs, including
   the proving seed, 2.b writes the bytes 2.a wrote.
2. **Readers keep reading.** Anything written by 2.a in a version from the
   table is accepted by 2.b for b > a, with the one exception in rule 5.
3. **Additions are allowed in a minor release:**
   - a new version of a format, read alongside the existing one;
   - a new parameter set (a new `PARAM_SET_ID` / `VOLE_KIND` pair);
   - a new section tag in the composable ring-signature envelope (a reader
     keeps the sections it does not know);
   - a new format.

   An object that uses an addition is rejected by a release that predates it.
   Reserved fields and flags accept zero only, so a release that gives one a
   meaning introduces a new format version.
4. **Not allowed before 3.0:** changing or removing an existing version,
   changing a fingerprint or a Fiat-Shamir input of an existing version, or
   writing a new version by default where a 2.x reader of the old one would
   be the normal recipient. A new version is written when the caller asks
   for the feature that needs it.
5. **Security fixes.** If a flaw can only be fixed by changing bytes, the fix
   ships as a new format version, written by default. Whether the flawed
   version is still read is decided for that fix and stated under "Security"
   in the changelog. Refusing a version that is unsound is not treated as a
   compatibility break; it can happen in a minor or patch release.
6. **Patch releases** change no format and add none, except under rule 5.

The source-level rules (headers, names, structs) are in the README under
"Public API and compatibility".
