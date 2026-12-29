# Shipshape example corpus

Hand-written `.ship` example files in format major 2 (`.shipshape 2`,
`stdlib crypto-v1`; see the Shipshape spec,
`docs/specs/SHIPSHAPE_SPEC.md`). `tests/test_shipshape_examples.c` parses
every file here and proves and verifies `merkle_path_public.ship`,
`range_check.ship` and `threshold_lt.ship`; the
`examples/example_shipshape_*.c` programs run four of the others end to end.
`tests/test_shipshape_raw_opcodes.c` proves and verifies the two `raw_*`
files.

Every registry call here names the norm S-box form of its entry or node hash,
which is the form for the v2 parameter sets, except in `threshold_lt.ship`.
The two `raw_*` files make no registry call.
The `_d7` entry or type of the same name is the form for the v3 parameter
sets.

| File | Demonstrates |
|------|--------------|
| `aes128_key_knowledge.ship` | AES-128 key-knowledge proof: a Tier 2a `stdlib/crypto/aes/encrypt_128_norm` call, with the result checked against a public ciphertext instance. |
| `cmac_tag_verify.ship` | AES-CMAC key knowledge over a public message: a PARAMETRIC registry call (`stdlib/crypto/cmac/aes_128_norm`, `n` inferred from the message vector). |
| `merkle_path_public.ship` | Depth-2 Merkle path with statically-resolved public directions, composed from `stdlib/crypto/node_hash/leaf[aes_dm_norm]` and `stdlib/crypto/node_hash/inode[aes_dm_norm]`. |
| `merkle_path_secret.ship` | Depth-2 Merkle path with secret directions written out in user space: each level's direction is a witness `bit`, and a per-byte `MUX` selects the `(left, right)` order so the path shape leaks nothing. The node compression `H(L,R) = AES_L(R)` is a `user/compress` subcircuit. |
| `anon_membership_hirose.ship` | Anonymous group membership: `stdlib/crypto/merkle/path_secret[hirose_fixed_32_norm]` at depth 8 against a public root. |
| `kvac_revocation_hirose.ship` | Non-membership in a revocation tree: `stdlib/crypto/indexed_merkle/nonmember_secret[hirose_fixed_32_norm]` at depth 8. |
| `ring_sig_v1_hirose.ship` | Ring signature statement: `stdlib/crypto/ring_sig/v1[hirose_fixed_32_norm]` at depth 5. |
| `range_check.ship` | v2 sets. A hashed 4-byte value lies between two public bounds: `ASSERT_IN_RANGE` (built from gates, opening degree 2), a `++` call argument, and one vector `ASSERT_EQUAL` for the 16-byte digest. |
| `kdf_derive.ship` | KDF key knowledge with a public result: a registry call with a selector (`stdlib/crypto/kdf/ctr_cmac_aes_128_norm[32]`, the output length in the bracket) and a vector `ASSERT_EQUAL`. |
| `raw_aes128_norm.ship` | v2 sets. AES-128 with the norm S-box from opcodes alone, the circuit of `voleith_aes128_norm_gf8_circuit` wire for wire: `NIBBLE`, `NORM_EMBED`, `ASSERT_PRODUCT3` and `ASSERT_AES_NORM_ROUNDPAIR`, with the key schedule and MixColumns as `user/*` subcircuits. The round-pair commitments are declared `WITNESS` wires, so the caller supplies them. |
| `raw_aes128_d7.ship` | v3 sets. The same statement with the degree-7 S-box, the circuit of `voleith_aes128_d7_gf8_circuit`: one `ASSERT_AES_D7_ROUNDPAIR` per round pair. |
| `threshold_lt.ship` | v3 sets. A hashed one-byte attribute is below a public limit: `BIT` extraction and one `ASSERT_LT` of width 8 (opening degree 9, no multiplication), over the `aes_dm_d7` leaf hash. |

`merkle_path_secret.ship` uses the keyed compression `H(L,R) = AES_L(R)` for
brevity; it shows the gate-level composition and is not a recommended tree
hash. The registered node hashes are reached through the bracket selector, as
in the other Merkle files.
