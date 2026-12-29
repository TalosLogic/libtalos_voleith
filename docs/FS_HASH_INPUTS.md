# Hash inputs: libtalos_voleith against the FAEST specification

For every hash in the proof system, this document lists what the FAEST
specification absorbs, what libtalos_voleith absorbs, and whether they agree.
Every difference is listed in section 4 with its status. Release 2.0.0 closed
the differences that were defects; section 4 records what changed.

Checked against release 2.0.0. Specification sources:
`docs/specs/faest-spec-v2.0.pdf` (section 3.3; figures 5.3, 5.4, 5.8, 7.2, 7.3)
and `docs/specs/faest-spec-v3.0.pdf` (section 3.3; figures 6.2, 6.3, 8.2, 8.3).

## 1. Hash definitions

Both specifications define, with SHAKE128 for lambda = 128 and SHAKE256
otherwise:

- `H_i(m) = SHAKE(m || i)` for i in {0, 1, 3, 4}
- `H_2^j(m) = SHAKE(m || 8 + j)` for j in {0, 1, 2, 3}
- `H_5(iv, e, L) = SHAKE(iv || BitDec(e, 32) || L || 5)` (v3 only)

libtalos_voleith: `voleith_transcript_*` in `proof/fiat_shamir.c` appends the
domain byte before the first squeeze. Constants `VOLEITH_FS_H0` = 0, `_H1` = 1,
`_H3` = 3, `_H4` = 4, `_H2_0` .. `_H2_3` = 8 .. 11. These match. One domain
byte is not FAEST's: `VOLEITH_FS_SYNW` = 64 (D7).

## 2. Statement terms

FAEST proves one statement: knowledge of an AES key. libtalos_voleith proves an
arbitrary circuit. The terms correspond as follows.

| FAEST | libtalos_voleith |
|---|---|
| `sk` (the OWF key, lambda bits) | The full `witness` (every witness wire of the circuit) |
| `pk` (OWF input and output) | `instance`, plus the circuit, identified by the proof header |
| `msg` | Inside `fs_seed`, composed by the caller |
| `mu = H_2^0(pk || msg)`, 2*lambda bits | v3: `mu = H_2^0(le64(instance_bytes) || instance || le64(fs_seed_bytes) || fs_seed)`, bound into `iv` (finding S9). v2: not computed; `fs_seed || instance` is absorbed directly |
| `rho` (signing randomness; zero for deterministic signing) | `rho`: for one-shot proving the caller's optional `seed`, zero without one; caller-supplied randomness for the two-phase commit |
| `iv_pre` (in the signature), `iv = H_4(..)` | `iv_pre` in the proof; `iv = H_4(iv_pre || mu)` on v3, `iv = H_4(iv_pre)` on v2 |

Proof header: 48 bytes, carrying the format version, the parameter-set
identifier, a 16-byte circuit fingerprint and a 16-byte parameter fingerprint.

## 3. Checklist

"Test" means the row is enforced by `tests/test_fs_hash_inputs.c`, which
recomputes the hash with raw SHAKE calls. "Read" means the row was checked by
reading the code in all three provers and verifiers (`proof/proof.c`,
`proof/gf8_proof.c`, `proof/gf16_proof.c`) and in `vole/`.

| Hash | FAEST input | libtalos_voleith input | Agrees | Checked |
|---|---|---|---|---|
| `H_0` | `iv` (leaf-commitment keys; non-EM leaf commitment only) | Not used. Leaf commitment is the EM variant, `com = PRG(r, iv, twk; 2*lambda)` | Yes (EM column of figure 5.3) | Read |
| `H_1` | `com_i,0 .. com_i,N-1` per vector; then `h_0 .. h_tau-1` | Same (`vole/vc.c`) | Yes | Read |
| PRG tweaks | GGM node: `alpha`. Leaf commit: `i + L - 1`. ConvertToVOLE: `i + 2^31` | Same (`vole/vc.c`, `vole/convert.c`) | Yes | Read |
| `H_2^0` | `pk || msg` -> `mu` | v3: `le64(instance_bytes) || instance || le64(fs_seed_bytes) || fs_seed` -> `mu`. v2: not used | v3: see D3; v2: D1 | Test (helper) |
| `H_3` | `sk || mu || rho` -> `r || iv_pre` | `header || le64(witness_bits) || witness || le64(instance_bytes) || instance || le64(fs_seed_bytes) || fs_seed || rho` -> `root_seed || iv_pre` (v2); `root_seed || iv_pre || prefix` (v3, `prefix` lambda more bits) | Same roles, see D2, D6 | Test |
| `H_4` | v2: `iv_pre`. v3: `iv_pre || mu`. -> `iv` | v2: `iv_pre` -> `iv`. v3: `iv_pre || mu` -> `iv` | Yes (both kinds), see D3 | Test (helper), Read |
| `H_2^1` | v2: `mu || com || c_1..c_tau-1 || iv_pre`, 5*lambda + 64 bits. v3: adds `c_mult` before `iv_pre`, 8*lambda + 64 bits | `fs_seed || instance || header || com || c_1..c_tau-1 [|| c_mult] || iv_pre`, same output lengths | Same data, see D1, D4 | Test |
| `H_2^2` | v2: `chall_1 || u~ || V~ || d`. v3: `chall_1 || ToBits(u~; lambda, 4) || ToBits(V~; lambda, 4) || d`. 3*lambda + 64 bits | Same | Yes | Read |
| `H_2^3` | v2: `chall_2 || a~_0 || a~_1 || a~_2 || ctr`. v3: `chall_2 || a~_0 .. a~_dzk-1 || BitDec(ctr, 32)`. lambda bits | `chall_2 || a~_0 || a~_1 .. a~_deg || ctr`, with the degree set by the circuit and `ctr` little-endian | Yes | Read |
| `H_5` (v3) | `iv || BitDec(e, 32) || L` | Same (`vole/vole_crt.c`) | Yes | Read |
| Syndrome weight (voleith only, domain byte 64) | none | `chall_2` (3*lambda/8 + 8 bytes) -> `sigma`, lambda bits | No FAEST counterpart, see D7 | Read |

Encodings used by `H_3` and `H_2^1`:

- GF(2): witness and instance bits packed least-significant bit first. `H_3`
  absorbs the unused bits of the last witness byte as zero.
- GF(2^8): one byte per element.
- GF(2^16): two little-endian bytes per element.

`voleith_challenge_from_commitment` in `vole/voleith.c` is SHAKE256 with no
domain byte. It is called only from `tests/test_voleith.c` and is not part of
any proof.

## 4. Differences

### D1. No `mu`; signature-layer `fs_seed` width

The proof layer absorbs the caller's `fs_seed` and the instance directly where
FAEST absorbs `mu`. The split between `fs_seed`, instance and commitment blob
is unambiguous: instance and blob lengths are fixed by the circuit and
parameters named in the header.

The message is bound only through `fs_seed`. A caller that passes a short
digest as `fs_seed` limits message binding to that digest's collision
resistance.

Before 2.0.0 the signature layers (`voleith_rsv1_*`, `voleith_rs_*`,
`voleith_rsv1_bit_*`, `voleith_rs_bit_*`, the chunk-certificate proof) squeezed
a 16-byte `fs_seed` at every security level: two messages sharing one signature
cost about 2^64 to find.

Status: closed in 2.0.0. These layers squeeze 64 bytes from SHAKE256 (2*lambda
bits at the 256-bit level, more at the others). The absorb layout is unchanged;
the old 16 bytes are the first 16 of the new 64. Callers of the generic
prove / verify functions remain responsible for the width of their own
`fs_seed`.

### D2. `H_3` inputs

Releases 1.0.0 - 1.13.0 absorbed `header || fs_seed` only, all public. 2.0.0
uses the input list in section 3.

- The witness replaces `sk`. It is a superset: for the AES statement the
  extended witness is a function of the key and the public input.
- `instance || fs_seed` replaces `mu`. A root seed is therefore never used for
  two statements.
- `rho` is lambda/8 bytes.
  - One-shot proving: the caller's optional `seed`, or zero without one, as
    FAEST permits. Without a seed proving is deterministic and secrecy rests
    on the witness being unpredictable; a witness the adversary can guess is
    confirmed by recomputing the proof. A declared witness of fewer than
    lambda bits is refused without a seed (finding S7).
  - Two-phase proving (`*_prove_commit`): supplied by the caller, who must
    draw it from a strong random source for every call; the library has no
    random source of its own. The caller supplies `chall_1` after the
    commit, so nothing the commit could absorb determines the challenge; a
    fresh root seed per commit is what prevents one commitment from being
    opened under two challenges. The commit fails if `rho` is `NULL`.

Status: closed in 2.0.0.

### D3. `H_4` binds the statement digest `mu` on v3 parameter sets (finding S9)

Before 2.0.0 there was no `H_4`: the proof carried `iv`, taken directly from
the `H_3` output, and a forger could choose it freely.

2.0.0 carries `iv_pre` in the proof and derives `iv` from it. On v2 parameter
sets `iv = H_4(iv_pre)`, which is the FAEST v2 definition. On v3 parameter sets
`iv = H_4(iv_pre || mu)`, matching FAEST v3, where

```
mu = H_2^0(le64(instance_bytes) || instance || le64(fs_seed_bytes) || fs_seed)
```

is a 2*lambda-bit digest of the statement. `instance` is the canonical instance
bytes `H_3` absorbs (bit-packed on GF(2), one byte per GF(2^8) element, two
little-endian bytes per GF(2^16) element); both sides derive the byte count
from the circuit, so prover and verifier compute the same `mu`. FAEST v3's `mu`
is `H_2^0(pk || msg)`; voleith's statement is `(instance, fs_seed)` rather than
`(pk, msg)`, and the two lengths are framed so a byte moved between the fields
changes `mu`.

FAEST v3 binds `iv` to the message because it "avoids a possible multi-target
attack on the GGM tree leaf commitments", and the v3 unforgeability proof uses
a preimage bound on `H_4(. || mu)` (spec section 10.4). The binding was blocked
before 2.0.0 because the two-phase verifier derives `iv` in
`*_verify_reconstruct` before it was given the instance and `fs_seed`; 2.0.0
adds those arguments and passes them through to `iv`. A proof made for
one statement therefore reconstructs a different seed tree under another, so it
is rejected at `iv`, not only at `chall_1`.

Only the v3 paths change. v2 stays `iv = H_4(iv_pre)`, byte-for-byte FAEST v2,
with no known weakness (the property is shared with FAEST v2).

Status: closed for both VOLE kinds. v2: FAEST v2 (no `mu`). v3: FAEST v3
(`iv = H_4(iv_pre || mu)`). Enforced by `test_fs_hash_inputs` (raw-SHAKE `mu`
and `H_4` lists; v3 `iv` differs from v2; a wrong instance or `fs_seed` is
rejected).

### D4. `H_2^1` also absorbs the proof header

The header is the first 48 bytes of the commitment blob, so `chall_1` depends
on the parameter set and circuit. FAEST fixes both per parameter set and has no
equivalent.

- Proofs in the pre-header format omit it. Every such proof from a released
  prover predates 1.3.0 and no longer verifies.
- The fingerprints are 16 bytes. Two circuits with the same fingerprint cost
  about 2^64 to find. This matters only where the adversary chooses the
  circuit.

Status: by design.

### D5. `ctr` byte order

Before 2.0.0 the grinding counter was copied in host byte order into the
`H_2^3` input and the proof. The specification uses little-endian
(`BitDec(ctr, 32)`).

Status: closed in 2.0.0. The counter is little-endian on every host. Proof
bytes on little-endian hosts are unaffected by this change.

### D6. Derived witness prefix on v3 parameter sets (finding S8)

FAEST's v3 VOLECommit (spec figure 6.2, steps 18-26) builds its mask gates with
a free-XOR trick: for gate `e` the prover forms `L0_e` and
`L1_e = L0_e XOR u[0..lambda)`, and the correction bits `cmult` are blinded by
the hash of the label the verifier does not learn. The offset `u[0..lambda)` is
the mask of the first lambda committed bits, and the proof publishes
`d[0..lambda) = w[0..lambda) XOR u[0..lambda)`, so the offset is secret only if
the first lambda committed bits are. FAEST places the uniformly random secret
key there (spec section 6.1), and its unforgeability proof treats the offset as
hidden from the adversary (Theorem 10.42, game G11). voleith proves
arbitrary circuits with no distinguished key, so whatever a circuit commits
first would play that role; a known-prefix preimage or a public constant would
not be secret (finding S8 in `docs/SECURITY_FINDINGS.md`).

2.0.0 removes the dependence on circuit layout: on v3 parameter sets `H_3`
squeezes `lambda` more bits after `root_seed || iv_pre` and the prover commits
them as the first `lambda` bits of the committed vector, ahead of and
unconstrained by the circuit's own witness (the circuit's committed slots shift
up by `lambda` bits, i.e. by `lambda`, `lambda/8` or `lambda/16` committed
elements for GF(2), GF(2^8), GF(2^16)). The free-XOR offset is then the mask of
this derived prefix, which is secret for every circuit. That is the
condition the FAEST proof step above uses; that the proof carries over to a
derived prefix is voleith's argument, not a statement in the specification.
The prefix carries bit-ness constraints like any committed row.

This prefix is **not in the FAEST specification.** It is a voleith construction.
It is as unpredictable as `root_seed` (a disjoint tail of the same squeeze; no
new random source, which voleith does not have). An earlier variant that drew
the prefix from a random source was rejected. Cost: `tau * lambda/8` bytes per
v3 proof (the prefix adds `lambda` committed bits, which `d` and each of the
`tau-1` correction columns `c` carry). v2 parameter sets are unchanged.

With the prefix, the free-XOR no longer needs the witness to be at least lambda
bits, so the old `ell < lambda` guard on the v3 provers is gone and the S7
short-witness rule is identical on v2 and v3: a one-shot proof of a circuit
whose declared witness has fewer than lambda bits is rejected unless a seed is
given. Gate outputs do not count toward the lambda bits.

Status: closed in 2.0.0. Changes v3 proof bytes.

### D7. Weight of a folded syndrome constraint (finding R2)

Not a FAEST hash. A syndrome constraint folds its `p` per-bit constraints into
one item of the constraint hash with weights `sigma^j`, where

```
sigma = SHAKE(chall_2 || 64), lambda bits
```

(`voleith_fs_syndrome_weight`, `proof/fiat_shamir.h`). Releases 1.11.0 - 1.13.0
used the powers of the hash's own key `s` as weights; a wrong syndrome bit
could then cancel against another violated item of the hash for every `s`
(finding R2). `sigma` has its own domain byte, so it does not depend on the
keys the hash derives from `chall_2`. Bound for the folded constraint: the hash
bound plus (p - 1) / 2^lambda. Only circuits with a syndrome constraint use it.

Status: closed in 2.0.0. Changes the proof bytes of circuits with a syndrome
constraint.

## 5. The public last AES round

FAEST does not commit to the state of the last AES round. The verifier derives
it from the public output and the committed round key (v2 figure 6.15: "Last
round is not committed to"). This shortens the witness.

It does not change any hash input. FAEST's `H_3` absorbs the key, not the
extended witness, and the other hashes absorb commitments, `d` and challenges.

libtalos_voleith circuits whose AES output is not public (chained blocks, CMAC,
hash compression) commit to that output as ordinary witness wires. Those wires
are masked in `d` like every other witness wire and are absorbed by `H_3` as
part of the witness. No row of the checklist depends on which wires a circuit
commits.

## 6. Tests

| Test | Covers |
|---|---|
| `test_fs_hash_inputs` | `H_3` and `H_2^1` input lists, order and encodings, all three provers, v2 and v3; root seed changes with `fs_seed` and with the instance; two-phase commits of equal inputs differ; the D6 v3 prefix is a disjoint `H_3` tail that is deterministic, changes with `rho` and with `fs_seed` for a fixed witness, and differs from `root_seed` and `iv_pre`; (D3 / S9) the `mu` and `H_4` input lists match raw SHAKE, the v3 `iv` differs from the v2 `iv`, `mu` changes with the instance and with `fs_seed`, and (GF(2)) a proof is rejected under a different instance or `fs_seed` |
| `test_crt_prefix` | D6: a v3 circuit whose witness has fewer than lambda bits is rejected one-shot without a seed and proves and verifies with one (all three provers); two seeds give two distinct verifying proofs of equal length, one seed repeats byte-for-byte |
| `test_root_seed_secrecy` | Two witnesses under identical public inputs give unrelated proofs; `H_3` framing including `rho`; `H_4` |
| `test_ring_sig_secrecy` | Two signers of one message are not distinguishable by commitment or by key difference |
| `test_public_seed_reject` | Proofs made by the 1.13.0 prover are rejected by one-shot and two-phase verification |
| `test_seed_floor` | The one-shot seed rule counts the declared witness, not gate outputs |
| `test_r2_weight_key` (`tests/test_syndrome_gf8.c`, `_gf16.c`, `_bit.c`) | D7: a prover that violates a syndrome bit and an earlier constraint so that they would cancel under weights `s^j` is rejected |

`test_fs_hash_inputs`, `test_root_seed_secrecy` and `test_ring_sig_secrecy`
were confirmed to fail on the 1.13.0 prover before the 2.0.0 format changes.
`test_public_seed_reject` uses proofs made by the 1.13.0 prover as its vectors.
