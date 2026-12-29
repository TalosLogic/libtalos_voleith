# libtalos_voleith security findings

Covers the witness leak found in releases 1.0.0 - 1.13.0, the related
defects found while fixing it, a review of the proof-system core against
the FAEST v2.0 and v3.0 specifications (findings S1 - S9 and N1 - N7), a
tree hash that is not a hash (N8, in the circuit library), and the review
of the rest of the library that followed before the 2.0.0 release
(findings R1 - R35 and four further review passes).

Companion documents: `CHANGELOG.md`, section 2.0.0 ("Security" lists the
findings by identifier; "Changed" says what a caller has to change because
of the fixes) and `docs/FS_HASH_INPUTS.md` (every hash input compared with
FAEST).

Every finding in this document is fixed in 2.0.0. File references are to
the 2.0.0 tree unless a finding says "before the fix" or "before the
removal".

## For users of 1.0.0 - 1.13.0

- **Every proof made by these releases reveals its witness** to anyone who
  can verify it (finding S1). This includes ring signatures, opener proofs,
  and every other layer built on the three provers.
- **Replace every secret** that was ever used as a witness with these
  releases: signing keys, credential secrets, private coefficients. Upgrading
  the library does not protect a secret that has already been proven.
- **Proofs made by these releases must not be trusted** as evidence that the
  prover held a secret. 2.0.0 verifiers reject them (finding S2).
- **Acceptance by a verifier of these releases is not evidence either**
  (finding R1): the constraint check accepted proofs for values that violate
  the circuit, so a proof, a signature or a ring signature could be made
  without the secret. Whatever was accepted by a 1.x verifier has to be
  proven again with 2.0.0.
- **Designated opener (1.11.0 - 1.13.0): a signature accepted by these
  releases may not open to its signer** (findings R4, R5). A signer could
  make a signature that verifies and that the opener cannot open, or opens
  to another identity. In the GF(2) ring signature of 1.13.0 with the
  identity commitment and the opener both on, the committed identity need
  not be the signer's (finding R25).
- **A Merkle tree, indexed Merkle tree or ring built with the AES-CMAC node
  hash gives no assurance** (finding N8): membership and non-membership can
  be forged for it. Rebuild it with another node hash. A ring-signature
  secret key whose public key was computed with that hash is disclosed by
  the public key alone; replace it.
- 2.0.0 changes the proof format and the public interface. Proofs do not
  carry over in either direction.
- None of the findings is a weakness in the FAEST signature scheme. Section 5
  explains which ones come from departing from FAEST and which come from
  using FAEST's construction for statements it was not designed for.

## 1. Scope, method and evidence labels

Reviewed: `vole/vc.c`, `vole/convert.c`, `vole/voleith.c`, `vole/vole_crt.c`,
`core/prg.c`, `proof/vole_hash.c`, `proof/fiat_shamir.c`, and the commit /
respond / verify flows in `proof/proof.c`, `proof/gf8_proof.c`,
`proof/gf16_proof.c`. Compared with FAEST v2.0 sections 3, 4.3, 5, 6.8, 7 and
FAEST v3.0 sections 3, 4.2, 5, 6, 8, 10.6, 10.9.

The second part of the review covered what the first part had left out:
the circuits, the accumulation in the provers and verifiers, the signature,
opener, erasure and RLNC layers, the two-phase interface, error paths,
timing, and the parsers. Section 8 lists the steps, their findings and the
limits that remain.

Each finding carries one evidence label:

- **Tested**: a test in the repository demonstrates the defect or the fix.
- **Read**: established by reading the code and the specification. No test.
- **Reasoned**: the consequence follows from the specification's security
  argument; neither a test nor an attack was built.
- **Measured** (R findings): a program outside the repository exercised the
  defect against the library before the fix: a false statement accepted, a
  witness recovered, a crash, or a difference in time or in the executed
  instructions. The numbers are in the finding.

No attack code was written for S1 - S9 and N1 - N7. N8's forgery was
computed once outside the repository (see N8).

Each finding also states its relation to FAEST, using these terms:

- **Deviation**: voleith does something FAEST does not. FAEST is not affected.
- **Extension**: voleith adds a feature FAEST does not have (general circuits,
  byte and 16-bit fields, two-phase proving, degrees other than FAEST's), and
  the defect is in the added part. FAEST is not affected.
- **Conforming**: voleith does what FAEST specifies, and the problem arises
  because voleith is used for statements FAEST was not designed for. FAEST
  itself is not affected.
- **Shared**: voleith does what FAEST specifies and FAEST has the same
  property.

## 2. Summary

Severity is for confidentiality of the witness unless noted.

| ID | Finding | Severity | Affected releases | Fixed in 2.0.0 | Relation to FAEST | Evidence |
|---|---|---|---|---|---|---|
| S1 | Root seed derived from public data only | Critical | 1.0.0 - 1.13.0 | Yes | Deviation | Tested |
| S2 | Old proofs must be rejected | (consequence of S1) | 1.0.0 - 1.13.0 | Yes | n/a | Tested |
| S3 | One two-phase commitment answerable twice | High (misuse) | 1.0.0 - 1.13.0 | Yes | Extension | Tested (fix) |
| S4 | Signature layers bind the message with 64 bits | Medium (forgery) | 1.0.0 - 1.13.0 | Yes | Deviation | Read; the 64-byte digest is pinned by a known answer |
| S5 | No `H_4`; `iv` taken from the proof | Low | 1.0.0 - 1.13.0 | Yes (v2 form) | Deviation | Tested (helper) |
| S6 | Grinding counter in host byte order | Portability | 1.0.0 - 1.13.0 | Yes | Deviation on big-endian hosts only | Read |
| S7 | Deterministic one-shot proof confirms a guessed witness | High for low-entropy witnesses | all | 2.0.0 (seed; short witness needs one) | Conforming | Tested |
| S8 | v3 secrecy depends on the first lambda witness bits | High if those bits are known | 1.13.0 (v3 sets) | 2.0.0 (derived prefix) | Conforming; fix is a voleith extension | Tested |
| S9 | `H_4` did not bind the statement digest on v3 sets | Low | 1.13.0 (v3 sets) | 2.0.0 (`mu` in `iv`, v3) | Conforming to FAEST v3 (v3); shared with FAEST v2 (v2) | Tested |
| N1 | VOLE hash given element count instead of bit count (GF(2^8), GF(2^16), v2) | High | GF(2^8): all; GF(2^16): 1.9.0+ | Yes | Deviation | Tested |
| N2 | v2 VOLE hash region does not grow with constraint degree | Medium | 1.11.0+ | Yes | Extension | Tested |
| N3 | GF(2) v2 witness length not a multiple of 8 | Low to medium | all | Yes | Extension | Tested |
| N4 | v3 used beyond the witness length its proof covers | Medium (soundness margin) | 1.13.0 (v3 sets) | 2.0.0 (length limit) | Conforming; the limit is a voleith extension | Tested |
| N5 | Parameter validation accepts unusable structs | Medium (misuse) | all | 2.0.0 (named sets only) | Extension | Tested |
| N6 | Correction to S9 (see S9) | n/a | n/a | n/a | n/a | Read |
| N7 | Key order, memory hygiene, byte order, stale comments | Low | various | 2.0.0 | Mixed | Key order and byte order: Tested; zeroing and comments: Read |
| N8 | Fixed-key AES-CMAC used as a tree hash | High (forged membership; leaf and key recovery) | 1.0.0 - 1.13.0 | Yes: removed, from the C API (SEC-13), from Shipshape (format major 2) and from the tree | Extension | Read; computed outside the repository; removal tested |

Two findings are leaks even though the code does what FAEST specifies: **S7**
and **S8**. Neither is a weakness in FAEST. Both exist because voleith lets
the caller choose the secret, and FAEST's argument relies on the secret being
a uniformly random lambda-bit key. Section 5 explains.

One finding is shared with FAEST on v2 parameter sets: **S9**'s v2 form
`iv = H_4(iv_pre)` is exactly the FAEST v2 construction, which FAEST v3 changed.
voleith 2.0.0 adopts the FAEST v3 form `iv = H_4(iv_pre || mu)` on v3 sets
(SEC-7) and keeps the v2 form on v2 sets.

Findings of the review before the release. Severity is an assessment from
the consequence and the conditions each entry states, not a score. All are
fixed in 2.0.0. Every finding listed is in code of a released version. The
numbers are those of the review's record; the ones missing from the
sequence (R10, R12, R24, R30) were defects in code written for 2.0.0
itself, found and fixed before it was released, and are not findings
against a release.

| ID | Finding | Severity | Affected releases | Evidence |
|---|---|---|---|---|
| R1 | Constraint check did not enforce constraints below the check degree | Critical (soundness: proofs without a witness) | 1.0.0 - 1.13.0 | Tested (cheating prover) |
| R2 | Syndrome constraint: two violations could cancel in the constraint hash | Medium (soundness 2^-64 per commitment in the affected circuits) | 1.11.0 - 1.13.0 | Measured; tested |
| R3 | Circuit builders could stop early and leave the circuit ok | Low | 1.0.0 - 1.13.0 | Measured; tested |
| R4 | Opener, GF(2^8): padding bits of the packed support free | High (signer cannot be opened; sets 128_2, 256_2, 256_5) | 1.11.0 - 1.13.0 | Measured; tested |
| R5 | Opener, GF(2): committed support not constrained | High (signer cannot be opened; all four sets) | 1.13.0 | Measured; tested |
| R6 | Fixed-width leaf hashes truncated a wider record | Low | 1.4.0 - 1.13.0 | Read; tested |
| R7 | GF(2) Keccak round match: failed allocation dropped a segment from the check | Medium (soundness; needs a failed allocation in the verifier) | 1.13.0 | Measured; tested |
| R8 | Opener: opening check accepted the support in any order | Low | 1.11.0 - 1.13.0 | Measured; tested |
| R9 | Opener: caller-built parameter struct, caller-chosen KDF IV | Medium (misuse) | 1.11.0 - 1.13.0, not traced | Read; tested |
| R11 | Bristol parser: header counts not bounded | Medium (availability) | 1.5.0 - 1.13.0 | Measured; tested |
| R13 | Erasure retriever: chunk store sized before R was checked | Medium (availability) | 1.9.0 - 1.13.0 | Measured; tested |
| R14 | GF(2) validator accepted malformed high-degree and syndrome entries | Low (C API only; out-of-bounds read) | 1.13.0 | Measured; tested |
| R15 | Two-phase: documented `chall_1` length was the v2 length | Medium (misuse; out-of-bounds read) | 1.13.0 (v3 sets) | Measured; tested |
| R16 | Two-phase: respond did not check the circuit | Medium (misuse; out-of-bounds read and write) | 1.0.0 - 1.13.0 | Measured; tested |
| R17 | v2: committed length narrowed to 32 bits without a bound | Low | 1.0.0 - 1.13.0 | Read |
| R18 | Failed allocation in the opening gave a second proof on one commitment | High (witness; deterministic prover that meets a failed allocation) | 1.0.0 - 1.13.0 | Measured; tested |
| R19 | Keccak round match: prover scratch freed unwiped | Low (needs a memory disclosure) | 1.13.0 | Measured; tested |
| R20 | Keccak round match: table built at first use without synchronisation | Medium (crash or a valid proof rejected, with threads) | 1.13.0 | Measured; tested |
| R21, R22, R31 | AES and Grostl witness builders: secret-dependent time, secret-indexed table | Medium (side channel; key recovery not demonstrated) | 1.12.0 - 1.13.0 | Measured (R21, R31); read (R22); tested |
| R23 | Epoch-hash preimage option accepted with the nullifier | Low (caller-supplied hash only) | 1.10.0 - 1.13.0 | Read; tested |
| R25 | GF(2) ring signature, commitment + opener: committed identity not tied to the opened one | High (the commitment does not bind the signer's identity) | 1.13.0 | Measured; tested |
| R26 | GF(2) ring signature: public syndrome with pad bits accepted | Low | 1.13.0 | Measured; tested |
| R27 | GF(2^8) layout builders returned 0 for a short circuit; packer wrote past its buffer | Medium (heap write under memory exhaustion, signer side) | not traced | Measured; tested |
| R28 | Syndrome over committed syndrome wires: no proof verifies | Low (completeness) | 1.11.0 - 1.13.0 | Measured; tested |
| R29 | Upfront syndrome evaluation branched on the secret error positions | Medium (side channel, prover side) | 1.11.0 - 1.13.0 | Measured; tested |
| R32 | Prover loops branched on secret bits | Medium (side channel; no attack built) | 1.0.0 - 1.13.0 | Measured |
| R33 | Secret buffers freed or left on the stack without a wipe | Low to medium (needs a memory disclosure) | not traced | Measured; tested |
| R34 | Witness packers: Merkle path walk selected on the signer's leaf index | Medium (side channel on the signer's position) | 1.8.0 - 1.13.0 | Measured |
| R35 | Opener tag: first byte not checked when a signature was read | Low | 1.11.0 - 1.13.0 | Measured; tested |

Section 4 also lists nine defects of released versions that were fixed in
2.0.0 without a finding number, and what four further review passes found
in released code after R35.

## 3. Background: what must stay secret

A proof is built as follows. Names follow the FAEST specification.

1. A lambda-bit **root seed** `r` and a 128-bit `iv` expand, through a tree of
   PRG calls, into leaf seeds. All but one leaf per tree are later revealed.
2. The leaf seeds expand into a random bit vector `u` (the mask) and matrix
   `V`, of `ellhat` rows.
3. The proof publishes `d = witness XOR u[0..ell)`.
4. A linear universal hash of `u` (the **VOLE consistency hash**, `u~`) is
   published so the verifier can check the commitment is well formed. Its last
   `lambda + B` input bits (v2) or last four field elements (v3) are a
   **blinding block**: random values used for nothing else, which make `u~`
   independent of the rest of `u`.
5. The constraint check publishes a few field elements, each blinded by its
   own **mask block** taken from `u` after the witness rows.

Secrecy of the witness therefore needs all of:

- (a) `r` is unpredictable to everyone but the prover;
- (b) every blinding or mask block is used once, for one purpose;
- (c) each commitment is opened under one challenge only.

S1 breaks (a). N1, N2 and N3 break (b). S3 breaks (c), and so did R18 on
an error path. S7 and S8 are cases where (a) or (b) holds only if the
caller's secret is unpredictable.

## 4. Findings

### S1. Root seed derived from public data only

**Releases:** 1.0.0 - 1.13.0. **Fixed** in 2.0.0. **Tested.**

**Where:** the commit paths of `proof/proof.c`, `proof/gf8_proof.c`,
`proof/gf16_proof.c` (both VOLE kinds), as of tag `v1.13.0`.

**Mechanism:**

- 1.3.0 - 1.13.0: `root_seed || iv = H_3(header || fs_seed)`.
- 1.0.0 - 1.2.0: `root_seed || iv = H_3(fs_seed)`.

The header is the first 48 bytes of the proof. `fs_seed` is the public context
the verifier is given. Neither is secret. Requirement (a) of section 3 fails:
whoever has the proof and `fs_seed` can recompute the root seed, expand it to
`u`, and read `witness = d XOR u`.

**What is exposed:** every committed wire (the caller's witness and every
multiplication output) of every proof, to anyone able to verify it. One proof
is enough. All three provers, v2 and v3 parameter sets, one-shot and
two-phase, every circuit and parameter set.

**When it is not exposed:** only when the attacker lacks the proof or the
`fs_seed` it was made with.

**Relation to FAEST: Deviation.** FAEST derives
`(r, iv_pre) = H_3(sk || mu || rho)`. The secret key is the first input, and
the specification models `H_3` as a pseudo-random function (as a random oracle
for deterministic signing). FAEST is not affected.

**Why voleith's is wrong:** FAEST has a named secret key. A general circuit
has none, and the generalised derivation kept only what was left over: the
public context. The comment at that line in 1.13.0 calls `root_seed` "the most
secret value in the protocol" and zeroes it after use, but its inputs were
public, so zeroing protected nothing.

**Fix (2.0.0):**
`root_seed || iv_pre = H_3(header || le64(witness_bits) || witness || le64(instance_bytes) || instance || le64(fs_seed_bytes) || fs_seed || rho)`
(`voleith_fs_root_seed_*`, `proof/fiat_shamir.h`).
The whole witness takes the place of `sk`; `instance || fs_seed` takes the
place of `mu`; `rho` is lambda/8 bytes, zero for one-shot proving.

**Evidence:** `tests/test_root_seed_secrecy.c`, `tests/test_ring_sig_secrecy.c`
(failed on the 1.13.0 prover before the format changed; pass now). Derivation
confirmed by reading tags `v1.0.0`, `v1.2.0`, `v1.3.0`, `v1.13.0`.

**Consequence for users:** any secret ever proven with 1.0.0 - 1.13.0 must be
treated as disclosed and replaced.

### S2. Old proofs must be rejected

Not a separate defect. A proof made by 1.0.0 - 1.13.0 is a disclosed
witness, so a verifier that accepts one accepts a credential anyone can
copy. Under 2.0.0 such a proof fails verification on every path because of
the format change, and the one-shot verifiers also reject it explicitly: its
`iv` field is part of the same public `H_3` output as its root seed, which
`voleith_proof_seed_is_public` recognizes
(`tests/test_public_seed_reject.c`). There is no option to accept such
proofs.

### S3. One two-phase commitment answerable twice

**Releases:** 1.0.0 - 1.13.0. **Fixed** in 2.0.0. **Tested** (the
fix).

**Where:** `*_prove_commit` / `*_prove_respond` in the three provers.

**Mechanism:** two-phase proving stops after the commitment and lets the
caller supply `chall_1`. Before 2.0.0 the commit was a deterministic function
of public data (S1); after the S1 fix alone it would be a deterministic
function of (witness, instance, `fs_seed`). Either way, two sessions with the
same inputs produce the same commitment, and the caller may then supply two
different `chall_1` values. The two responses derive different final
challenges and so open the same seed tree at two different hidden positions.
Together they reveal leaf seeds that a single opening keeps hidden, and with
them `u`. They also reuse the same blinding and mask blocks under two hash
keys. Requirement (c) fails.

**Relation to FAEST: Extension.** FAEST has no split API. Its `chall_1` is
`H_2^1(mu || com || c || iv_pre)`, a function of the commitment, so a
commitment can only ever meet one challenge. That is why FAEST may sign
deterministically. FAEST is not affected.

**Why voleith's is wrong:** it took the freedom FAEST's deterministic mode
relies on (the challenge is fixed by the commitment) away from the prover and
gave it to the caller, without adding the randomness that then becomes
necessary.

**Fix (2.0.0):** every `*_prove_commit[_ex]` takes `rho` (lambda/8 bytes of
caller randomness, `NULL` is an error), mixed into the root seed. The respond
functions already refuse a second call on one context. The library has no
random source by design; the caller must supply fresh `rho` per commit.

**Residual:** a caller who reuses `rho` with identical inputs recreates the
defect. The library cannot detect that.

### S4. Signature layers bind the message with 64 bits

**Releases:** 1.0.0 - 1.13.0. **Fixed** in 2.0.0. **Read.**

**Where:** `voleith_rsv1_*`, `voleith_rs_*`, the bit-level twins, and the
chunk-certificate proof.

**Mechanism:** these layers hashed their public inputs and the message into a
16-byte `fs_seed`. The proof binds the message only through `fs_seed`, so two
messages with the same 16-byte digest share a signature. Finding such a pair
costs about 2^64 at every security level. This is a forgery risk, not a
witness leak.

**Relation to FAEST: Deviation.** FAEST's `mu = H_2^0(pk || msg)` is 2*lambda
bits. FAEST is not affected.

**Fix (2.0.0):** the digest is 64 bytes (`VOLEITH_RSV1_FS_SEED_BYTES`,
`VOLEITH_RS_FS_SEED_BYTES`, the two bit-level constants and
`VOLEITH_RS_CHUNK_CERT_FS_SEED_BYTES`). `test_fs_seed_kat_pin` in
`tests/test_ring_sig_v1_gf8.c` pins the 64 bytes for one fixture. No test
builds the 2^64 collision.

### S5. No `H_4`; `iv` taken from the proof

**Releases:** 1.0.0 - 1.13.0. **Fixed** in 2.0.0 for the v2 form.

**Mechanism:** the proof carried `iv` itself, the second half of the `H_3`
output. A forger was free to choose the `iv` under which the seed tree is
evaluated. FAEST derives `iv = H_4(iv_pre)` so that the prover cannot choose
it directly.

**Relation to FAEST: Deviation** (from both versions). **Fix:** the proof
carries `iv_pre`; `iv = H_4(iv_pre)`. See S9 for v3.

### S6. Grinding counter in host byte order

**Releases:** 1.0.0 - 1.13.0. **Fixed** in 2.0.0. Not a security
defect: on little-endian hosts the bytes equal FAEST's `BitDec(ctr, 32)`. On
a big-endian host proofs would not have interoperated. See N7 for another
instance of the same class. No test: big-endian hosts are refused at
compile time (N7), so the difference cannot be observed on a supported
host.

### S7. Deterministic one-shot proof confirms a guessed witness

**Releases:** all through 1.13.0. **Fixed in 2.0.0 (SEC-5).
Tested.**

**Where:** `*_prove` (one-shot) in the three provers; `rho` is zero.

**Mechanism:** with `rho = 0` the proof is a deterministic function of
(circuit, parameters, witness, instance, `fs_seed`). An attacker who can
enumerate candidate witnesses recomputes the proof, or just the root seed and
`d`, for each candidate and compares. A witness with fewer than lambda bits of
entropy is therefore not hidden. The witness *length* is irrelevant in one
direction: a kilobyte-long extended witness derived from a 4-digit PIN has 13
bits of entropy.

**Relation to FAEST: Conforming.** FAEST permits `rho := 0^lambda` and then
models `H_3` as a random oracle. That is sound for FAEST because `sk` is a
uniformly random lambda-bit key produced by its own key generation. FAEST
claims unforgeability for such keys; it does not claim to hide an arbitrary
low-entropy input. FAEST is not affected.

**Why it matters for voleith:** voleith proves caller-chosen statements. Some
have short or structured secrets (for example 32- or 64-bit RLNC
coefficients). The deterministic mode silently assumes a property the caller
may not have.

**Fix (2.0.0, SEC-5):** an optional seed on every one-shot prove
function, absorbed as `rho`. A declared witness under lambda bits (8 per
GF(2^8) element, 16 per GF(2^16) element) and no seed is an error; gate
outputs do not count, being functions of the witness. Tests:
`tests/test_seed_floor.c`, `tests/test_proof.c`, `tests/test_gf8_proof.c`,
`tests/test_rlnc_gf16_circuit.c`. The library can check only length: a
long but guessable witness also needs a seed, and the seed must be random
(`proof/proof.h`, the `seed` parameter).

### S8. v3 secrecy depends on the first lambda witness bits

**Releases:** 1.13.0 (v3 parameter sets). **Fixed in 2.0.0 by the
derived prefix below. Tested.**

**Where:** `vole/vole_crt.c` (commit steps 18 - 26 of FAEST v3 figure 6.2).

**Mechanism:** v3 builds its lambda-bit mask values with a small
multiplication circuit. For each gate `e` the prover forms two labels,
`L0_e` and `L1_e = L0_e XOR u[0..lambda)`, hashes both with `H_5`, and
publishes correction bits `cmult` that are blinded by the hash of the label
the verifier does *not* learn. The verifier learns one label per gate. The
offset between the two labels is `u[0..lambda)`: the mask bits of the first
lambda witness rows. The proof publishes `d[0..lambda) = w[0..lambda) XOR
u[0..lambda)`. Anyone who knows the first lambda witness bits therefore knows
the offset, can compute the other label of every gate, and can remove the
blinding from `cmult`. The values `cmult` protects are the mask values that
blind the consistency hash and the constraint check (requirement (b)).

**Relation to FAEST: Conforming.** This is FAEST v3 as specified. The
specification states that these rows "correspond to ... the secret cipher
key" (FAEST) or "the secret input block" (FAEST-EM). In FAEST the first
lambda witness bits are always a uniformly random secret, and the
unforgeability proof treats the offset `u[0..lambda)` as hidden from the
adversary (Theorem 10.42, game G11). FAEST is not affected.

**Why it matters for voleith:** in a general circuit, whatever the circuit
commits first plays the role of FAEST's key. Nothing makes that a secret. A
hash preimage with a known prefix, a public constant committed as a witness
wire, or data the verifier already holds would each expose the offset. The
only guard today is a length check (`ell < lambda` is rejected), which says
nothing about secrecy.

**Audit (what the predefined v3 circuits committed first, before the fix):**
every predefined circuit that runs on v3 commits a caller-supplied key or input
block first - d7 AES / Grostl / Hirose, the HQC opener, Keccak / SHAKE, the
syndrome statement, and the ring signatures all place the secret key or seed in
the opening witness rows. In intended use these are secret, so no predefined
circuit was known to be exposed. But the library guaranteed only a length check
(`ell < lambda`), not secrecy, so a caller's own circuit - or a predefined one
fed a low-entropy or partly-known first block - could expose the offset. The
fix removes the dependence on circuit layout for every circuit.

**Fix (2.0.0, approved):** on v3 parameter sets `H_3` squeezes lambda more bits
after `root_seed || iv_pre`, and the prover commits them as the first lambda
bits of the committed vector, ahead of and unconstrained by the circuit's own
witness (the circuit's committed rows shift up by lambda bits). The free-XOR
offset `u[0..lambda)` is then the mask of this derived prefix, which is a
secret as unpredictable as `root_seed` for every circuit. That is the
condition the FAEST proof step (Theorem 10.42, game G11) uses; that the proof
carries over to a derived prefix is voleith's argument, not a statement in the
specification. The prefix carries bit-ness
constraints like any committed row, and the old `ell < lambda` guard is gone;
the S7 (SEC-5) short-witness rule is now identical on v2 and v3.

The prefix is **not in the FAEST specification** - it is a voleith extension
(no new random source; a disjoint `H_3` tail; an earlier random-bits variant
was rejected). It costs `tau * lambda/8` bytes per v3 proof and changes v3 proof
bytes; v2 is unchanged. See `docs/FS_HASH_INPUTS.md` D6.

**Tested:** `test_fs_hash_inputs` (the prefix is a deterministic, disjoint
`H_3` tail that changes with `rho` and `fs_seed` for a fixed witness) and
`test_crt_prefix` (a sub-lambda v3 circuit is rejected one-shot without a seed
and proves and verifies with one, all three provers; distinct seeds give
distinct verifying proofs of equal length, one seed repeats byte-for-byte).

### S9. `H_4` did not bind the statement digest on v3 parameter sets

**Releases:** 1.13.0 (v3 sets). **Fixed in 2.0.0 (SEC-7). Tested.**

**Mechanism:** before the fix voleith computed `iv = H_4(iv_pre)` for both
VOLE kinds. FAEST v3 computes `iv = H_4(iv_pre || mu)`.

**Relation to FAEST:**

- On v3 parameter sets: was a **deviation** from FAEST v3; 2.0.0 is
  **conforming** (adopts `iv = H_4(iv_pre || mu)`).
- On v2 parameter sets: **shared.** `H_4(iv_pre)` is the FAEST v2 definition.
  FAEST v2 has the same property, and FAEST v3 changed it; 2.0.0 keeps the v2
  form on v2 sets.

**Why FAEST changed it (correction, N6):** an earlier form of this finding
called this only a term in the v3 security proof. The v3 changelog gives
a reason: binding `iv` to the message "avoids a possible multi-target attack
on the GGM tree leaf commitments", and the v3 unforgeability proof uses a
preimage bound on `H_4(. || mu)` (section 10.4). No concrete attack on
voleith is known.

**Fix (implemented in 2.0.0, SEC-7).** On v3 parameter sets,

```
mu = H_2^0(le64(instance_bytes) || instance || le64(fs_seed_bytes) || fs_seed)
```

is a 2*lambda-bit digest of the statement, and `iv = H_4(iv_pre || mu)`.
`instance` is the canonical instance bytes `H_3` already absorbs, and both
prover and verifier derive the byte count from the circuit, so they compute the
same `mu`. The binding was blocked before 2.0.0 because the two-phase verifier
derived `iv` in `*_verify_reconstruct` before it was given the instance and
`fs_seed`; API-1 added those arguments and SEC-7 threads them through to `iv`.
A proof made for one statement reconstructs a different seed tree under another
and is rejected at `iv`, not only at `chall_1`.

The decision (applies to v3 only; v2 keeps FAEST v2) and the `mu` byte layout
are a maintainer choice recorded in `docs/FS_HASH_INPUTS.md` (D3). voleith's
statement is `(instance, fs_seed)` rather than FAEST's `(pk, msg)`; the two
lengths are framed so a byte moved between the fields changes `mu`.

**Tested.** `tests/test_fs_hash_inputs` recomputes `mu` (H_2^0) and
`iv = H_4(iv_pre || mu)` with raw SHAKE against the exported helpers every v3
prover and verifier routes through, checks the v3 `iv` differs from the v2
`iv = H_4(iv_pre)`, checks `mu` changes with the instance and with `fs_seed`,
and (GF(2)) checks a one-shot proof is rejected under a different instance or
`fs_seed`.

### N1. VOLE hash given element count instead of bit count

**Releases:** GF(2^8) prover since 1.0.0; GF(2^16) prover since 1.9.0,
through 1.13.0. v2 parameter sets only. **Fixed in 2.0.0 (SEC-2).
Tested.** Line references below are to the code before the fix.

**Where:**

- `proof/gf8_proof.c:1024` (`u~`), `:1040` (`V~`), `:1645` (verifier `Q~`).
- `proof/gf16_proof.c:990`, `:1007`, `:1553`.
- `proof/vole_hash.c:96`: `x0_bits = ell + 2 * lambda`.

**Mechanism:** `voleith_vole_hash(h, sd, x, ell, lambda)` treats `x` as a bit
vector whose first `ell + 2*lambda` bits are hashed and whose next
`lambda + 16` bits are the blinding block. Its header documents `ell` as a bit
count. The GF(2) prover passes bits. The GF(2^8) prover passes
`voleith_gf8_qs_ell(circuit)`, a count of byte-sized elements; the GF(2^16)
prover passes a count of 16-bit elements. The header comment of
`proof/gf16_proof.c` records this as the convention.

In those two provers the mask layout is:

- bits `[0, 8*ell)` (or `16*ell`): mask the witness and multiplication
  outputs; `d` publishes them XOR the wire values;
- the next `d_qs * lambda` bits: constraint-check mask blocks;
- the last `lambda + 16` bits: intended blinding block.

The hash instead uses bits `[0, ell + 2*lambda)` as data and bits
`[ell + 2*lambda, ell + 3*lambda + 16)` as the blinding block.

**Consequence for secrecy:** whenever `ell + 3*lambda + 16 <= 8*ell` (GF(2^8):
`ell >= 58` at lambda = 128, `>= 85` at 192, `>= 112` at 256; GF(2^16): about
half that), the blinding block lies entirely inside the witness-mask region.
Every bit the hash reads is then a mask bit whose XOR with a wire value is
published in `d`. Requirement (b) fails: `u~` is no longer independent of the
rest, and together with `d` it gives `lambda + 16` linear relations over
GF(2) on the wire values in the first `ceil((ell + 3*lambda + 16) / 8)` bytes
of the committed vector. The hash key changes with `chall_1`, so proofs over
different messages give different relations.

The caller's witness occupies the first slots, in the order the wires were
added, so the affected bytes are normally the caller's secret. Example: the
GF(2^8) AES-128 circuit has `ell = 216`; the affected region is the first 77
bytes, which begin with the 16 key bytes.

For circuits smaller than the threshold the blinding block overlaps the
witness-mask region partly and the constraint-mask region partly; the
consequence is the same in kind.

**Consequence for soundness:** the consistency check exists to establish that
all `tau` small commitments agree on one `u`. It now covers only the first
`ell + 3*lambda + 16` rows, not the `8*ell + (d_qs + 1)*lambda + 16` rows in
use. FAEST's soundness proof requires the check over every row. Whether the
gap is exploitable was not determined.

**Relation to FAEST: Deviation.** FAEST has only bits; its `ell` is the
witness length in bits and VOLEHash is applied to exactly
`ell + 2*lambda` data bits plus the blinding block. FAEST is not affected.

**Why voleith's is wrong:** the hash was written for the bit-level prover.
The element-level provers reused it and kept their own unit for `ell`. The
honest prover and verifier make the same mistake, so every round-trip test
passes; and any tampering with the proof changes `chall_1`, so tamper tests
pass as well. Nothing in the test suite checks where the blinding block sits.

**Fix (2.0.0, SEC-2):** `voleith_vole_hash` takes the data length in bits
(`x0_bits`), and the data region is `ell_bits + d_qs * lambda` (see N2), so
the blinding block is the last `lambda + 16` bits of the vector. This
changes `u~` and therefore the proof bytes of every GF(2^8) and GF(2^16) v2
proof. Test: `tests/test_vole_hash_regions.c`.

**Relation to S1:** independent. In 1.0.0 - 1.13.0 S1 already discloses
everything; after the S1 fix, N1 is what remains for these two provers on v2.

### N2. v2 VOLE hash region does not grow with constraint degree

**Releases:** 1.11.0 through 1.13.0 (degree-d support). v2 parameter
sets, all three provers. **Fixed in 2.0.0 (SEC-3). Tested.** Line
references below are to the code before the fix.

**Where:** `proof/vole_hash.c:96`; mask allocation at `proof/prover.c:380`,
`:1401` and `proof/gf8_prover.c:2397`, `:2463`.

**Mechanism:** the provers allocate `d` constraint-mask blocks at
`[ell + j*lambda)` for `j < d`, and `ellhat = ell + (d + 1)*lambda + 16`. The
hash always treats two blocks as data and the next `lambda + 16` bits as the
blinding block. For `d > 2` the blinding block is therefore mask block 2
(and part of block 3), which is also used to blind a constraint-check
coefficient, and the real blinding block at the end is never read.
Requirement (b) fails for those blocks, and the blocks beyond are outside the
consistency check.

**Naming note:** voleith's `d = 2` is FAEST v2's layout (three coefficients,
two mask blocks). FAEST calls that degree 3.

**Relation to FAEST: Extension.** FAEST v2 has exactly two mask blocks.
FAEST is not affected.

**Fix (2.0.0, SEC-3):** the hashed data region is `ell_bits + d*lambda`, so
all `d` mask blocks are hashed and the blinding block is the final
`lambda + 16` bits. Test: `tests/test_vole_hash_regions.c`. Separately, since
2.0.0 a v2 set rejects any circuit above the baseline degree at prove and at
verify (test: `tests/test_v2_degree_limit.c`), so the `d > 2` case is no
longer reachable through the provers.

### N3. GF(2) v2 witness length not a multiple of 8

**Releases:** all through 1.13.0. GF(2) prover, v2 sets. **Fixed in 2.0.0
(SEC-4). Tested.** Line references below are to the code before the fix.

**Where:** `proof/vole_hash.c:96-101`.

**Mechanism:** the blinding block starts at byte `(ell + 2*lambda) / 8`,
rounded down, and the last partial chunk is read as whole bytes. When
`ell mod 8 = r != 0`, the blinding block starts `r` bits early and so overlaps
the last `r` bits of the second constraint-mask block; the last `r` rows of
the vector are never used. The proof then publishes `r` (at most 7) more
bits than it has independent random bits to blind.

**Relation to FAEST: Extension.** Every FAEST witness length is a multiple of
8, so a byte-aligned implementation is exact for FAEST. A general GF(2)
circuit has `ell = witnesses + AND gates`, any value. FAEST is not affected.

**Fix (2.0.0, SEC-4):** the split is bit-exact: the last data chunk is
zero-padded to lambda bits and the blinding block is gathered from the bit
offset `ell + d*lambda`. Proof sizes are unchanged. Test:
`tests/test_vole_hash_regions.c`.

### N4. v3 used beyond the witness length its proof covers

**Releases:** 1.13.0 (v3 sets). **Limit enforced in 2.0.0 (SEC-8).
Tested.** Concerns soundness margin, not witness secrecy. No attack is
known.

**Mechanism:** the v3 algorithms are implemented as specified. The v3
security argument states its assumptions explicitly (Theorem 10.30, Lemma
10.40, Corollary 10.41): `ell + d_zk - 1 <= 2^12` committed bits,
`C + 1 <= 2^13` constraints, and `d_zk` in {7, 14}. voleith proves statements
outside all three.

Write `ell' = ell + d_zk - 1`, the input length of the consistency hash,
where `ell` counts every committed bit including the lambda-bit prefix (S8):

| Stack | `ell` |
|---|---|
| GF(2) | `lambda + (witness bits + AND gates)` |
| GF(2^8) | `lambda + 8 * (witness elements + MUL gates)` |
| GF(2^16) | `lambda + 16 * (witness elements + MUL gates)` |

**What the spec states and what its proofs give.** The right-hand column is
substitution into inequalities printed in the spec's proofs. The spec asserts
the result only for the left-hand column.

| Quantity | Stated (FAEST v3.0) | Printed in the proof, any size |
|---|---|---|
| Hash error `eps_v` | `2^(-4*lambda) * (1 + 2^-4)` if `ell' <= 2^12` (Lemma 4.6) | `2^(-4*lambda) * (1 + (ell' - 1)^5 / 2^64)`; 2^12 enters only in the last step |
| Round 1 | `eps_v * C(2^(lambda - w_grind), 3) < 2^-lambda` (Lemma 10.40) | the same product with the general `eps_v`: at most `2^(-lambda - 3*w_grind) / 6 * (1 + (ell' - 1)^5 / 2^64)` |
| Round 2 | `2^-lambda * (1 + 2^-38)` if `C + 1 <= 2^13` (Lemma 4.7) | `2^-lambda * (1 + C^2 / 2^64)`; below `2 * 2^-lambda` up to 2^32 constraints |
| Round 3 | `d_zk / 2^lambda`, `d_zk` in {7, 14} | `d / 2^lambda` for any `d` (Lemma 7.3; Baum et al. state the same for their degree-`d` assert) |

**Limit.** Lemma 10.40 concludes from round 1 `< 2^-lambda <= d_zk /
2^lambda`. Round 1 stays below `2^-lambda` exactly while
`(ell' - 1)^5 < (6 * 2^(3*w_grind) - 1) * 2^64`. The limit is the largest
such `ell'`. It depends on `w_grind` only, not on lambda.

| `w_grind` | Limit on `ell'` | log2 | v3 sets |
|---|---|---|---|
| 6 | 123,744 | 16.92 | em_256s_v3 |
| 7 | 187,560 | 17.52 | em_128s_v3 |
| 8 | 284,288 | 18.12 | em_128f_v3, em_192s_v3, em_192f_v3, em_256f_v3 |

Between 2^12 and the limit, the bound follows from the spec's proof but is
not a statement the spec makes. The theorem statements were checked for
further length assumptions (none); the full proof was not audited for them.

**Above the limit** (what 1.13.0 allowed). Bits lost in round 1, relative to
lambda: `5 * log2(ell' - 1) - 64 - 3*w_grind - 2.585`, when positive.

| `ell'` | `w_grind` 6 | 7 | 8 |
|---|---|---|---|
| up to 2^16 | 0 | 0 | 0 |
| 2^17 | 0.4 | 0 | 0 |
| 2^18 | 5.4 | 2.4 | 0 |
| 2^19 | 10.4 | 7.4 | 4.4 |
| 2^20 | 15.4 | 12.4 | 9.4 |
| 2^22 | 25.4 | 22.4 | 19.4 |

**Degree: not limited.** Round 3 costs `log2(d_zk)` bits at any length.
voleith uses 2 (baseline), 7 (d7 S-box), 16 (Keccak) and up to 18 (opener);
the storage bound is `VOLEITH_QS_D_MAX = 32`.

| `d_zk` | 2 | 7 | 14 | 16 | 17 | 18 | 32 |
|---|---|---|---|---|---|---|---|
| bits lost | 1.0 | 2.8 | 3.8 | 4.0 | 4.1 | 4.2 | 5.0 |

**Constraint count: not limited.** The round 2 bound holds to 2^32
constraints, which no circuit that fits in memory reaches.

**Fix (2.0.0):** a v3 proof with `ell'` above the limit is rejected at prove
and at verify. `voleith_crt_length_check` (`proof/crt_params.c`) is called by
the three v3 commit paths and the three v3 reconstruct paths
(`proof/proof.c`, `proof/gf8_proof.c`, `proof/gf16_proof.c`), before any
allocation sized by `ell`. The limit is read at the `w_grind` of the CRT
tables in force; a `w_grind` without a table entry is rejected. Public:
`voleith_v3_max_hash_rows` and `VOLEITH_V3_MAX_HASH_ROWS_W{6,7,8}`
(`proof/proof.h`). No proof bytes change. Test:
`tests/test_v3_length_limit.c`.

**Consequence.** Capacity of one v3 proof, from the limit:

| `w_grind` | GF(2^8) elements (`d_zk` 7) | Keccak-f permutations (upper bound) |
|---|---|---|
| 6 | 15,435 (lambda 256) | 19 |
| 7 | 23,428 (lambda 128) | 29 |
| 8 | 35,519 / 35,511 / 35,503 (lambda 128 / 192 / 256) | 44 |

The permutation column divides by the 6,400 bits a chained permutation
commits (`KECCAK_PERM_COMMITTED_STATES * 1600`, `circuits/keccak_circuit.h`)
and ignores message and other witness bits.

A statement above the limit must use a v2 set. Since a v2 set rejects a
degree above 3 and the opener is v3-only, that route exists for norm
AES/Grostl/Hirose, Merkle and other low-degree circuits. It does not exist
for the opener, Keccak/SHAKE and syndrome circuits: above the limit they
cannot be proven.

**Measured circuits.** Largest tree depth that fits each v3 set (columns
are `em_*_v3`), with the committed element count at depth 10. `>=64` means
the largest depth the library allows still fits. Output of
`examples/example_v3_size_report`, which builds each circuit and reads its
size; nothing in the table is derived. The values are those of the 2.0.0
tree: the degree of the GF(2) opener circuits of sets 128_5, 256_2 and
256_5 includes the less-than constraints of finding R5.

| Circuit | Elements at depth 10 | `d_zk` | 128s | 128f | 192s | 192f | 256s | 256f |
|---|---|---|---|---|---|---|---|---|
| GF(2^8) Merkle membership: AES-DM d7 (leaf + node), sk 16 B | 1,666 | 7 | >=64 | >=64 | >=64 | >=64 | >=64 | >=64 |
| GF(2^8) Merkle membership: Hirose d7 (leaf + node), sk 32 B | 7,030 | 7 | 36 | 56 | 56 | 56 | 23 | 56 |
| GF(2^8) Merkle membership: Grostl-256 d7 leaf + Hirose d7 node, sk 32 B | 7,162 | 7 | 36 | 55 | 55 | 55 | 23 | 55 |
| GF(2^8) Merkle membership: Grostl-256 d7 (leaf + node), sk 32 B | 11,242 | 7 | 21 | 33 | 33 | 33 | 14 | 33 |
| GF(2^8) Merkle membership: Grostl-512 d7 (leaf + node), sk 64 B | 30,922 | 7 | 7 | 11 | 11 | 11 | 4 | 11 |
| GF(2^8) ring signature: set 128_2, Hirose d7 tree, opener OFF | 6,738 | 7 | 37 | 56 | 56 | 56 | 24 | 56 |
| GF(2^8) ring signature: set 128_2, Hirose d7 tree, opener ON | 9,194 | 16 | 33 | 52 | 52 | 52 | 20 | 52 |
| GF(2^8) ring signature: set 128_5, Hirose d7 tree, opener ON | 8,104 | 17 | 34 | 54 | 54 | 54 | 21 | 54 |
| GF(2^8) ring signature: set 256_2, Grostl-512 d7 tree, opener OFF | 30,890 | 7 | 7 | 11 | 11 | 11 | 4 | 11 |
| GF(2^8) ring signature: set 256_2, Grostl-512 d7 tree, opener ON | 37,557 | 18 | 4 | 9 | 9 | 9 | 2 | 9 |
| GF(2^8) ring signature: set 256_5, Grostl-512 d7 tree, opener ON | 34,043 | 18 | 6 | 10 | 10 | 10 | 3 | 10 |
| GF(2) Merkle membership: SHAKE128-256b (leaf + node) | 75,792 | 16 | 26 | 40 | 40 | 40 | 16 | 40 |
| GF(2) Merkle membership: SHA3-256 (leaf + node) | 75,792 | 16 | 26 | 40 | 40 | 40 | 16 | 40 |
| GF(2) Merkle membership: SHAKE256-512b (leaf + node) | 80,912 | 16 | 24 | 37 | 37 | 37 | 15 | 37 |
| GF(2) Merkle membership: SHA3-512 (leaf + node) | 144,912 | 16 | 13 | 20 | 20 | 20 | 8 | 20 |
| GF(2) ring signature: set 128_2, SHAKE128-256b tree, opener OFF | 75,664 | 16 | 26 | 40 | 40 | 40 | 16 | 40 |
| GF(2) ring signature: set 128_2, SHAKE128-256b tree, opener ON | 90,544 | 16 | 24 | 38 | 37 | 37 | 14 | 37 |
| GF(2) ring signature: set 128_5, SHAKE128-256b tree, opener ON | 83,104 | 17 | 25 | 39 | 39 | 39 | 15 | 39 |
| GF(2) ring signature: set 256_2, SHAKE256-512b tree, opener OFF | 80,912 | 16 | 24 | 37 | 37 | 37 | 15 | 37 |
| GF(2) ring signature: set 256_2, SHAKE256-512b tree, opener ON | 117,608 | 18 | 19 | 32 | 32 | 32 | 10 | 32 |
| GF(2) ring signature: set 256_5, SHAKE256-512b tree, opener ON | 95,896 | 18 | 22 | 35 | 35 | 35 | 13 | 35 |

Largest secret message, in bytes, that fits each v3 set for a FIPS 202
preimage proof:

| Function | Committed bits at 1,024 B | `d_zk` | 128s | 128f | 192s | 192f | 256s | 256f |
|---|---|---|---|---|---|---|---|---|
| SHAKE128, 32 B output | 52,992 | 16 | 4,031 | 6,047 | 6,047 | 6,047 | 2,634 | 6,047 |
| SHAKE256, 64 B output | 59,392 | 16 | 3,399 | 5,118 | 5,110 | 5,110 | 2,175 | 5,102 |
| SHA3-256 | 59,392 | 16 | 3,399 | 5,118 | 5,110 | 5,110 | 2,175 | 5,102 |
| SHA3-512 | 104,192 | 16 | 1,871 | 2,879 | 2,879 | 2,879 | 1,223 | 2,879 |

AES key knowledge, from `examples/example_aes_norm_d7_gf8`: AES-128 d7 is
136 elements (`ell'` 1,222 at lambda 128) and AES-256 d7 is 196 elements
(`ell'` 1,702 at lambda 128, 1,830 at lambda 256). Both are inside the
spec's stated 2^12.

Reading the tables:

- em_256s_v3 (`w_grind` 6) is the tightest set in every row that reaches a
  limit.
- The 128-bit trees (Hirose, Grostl-256, SHAKE128) fit depth 20 or more on
  every set except em_256s_v3, with or without the opener.
- A Grostl-512 tree fits depth 11 at most, and 9 or 10 with the opener. The
  GF(2) SHAKE256-512b tree with the same opener sets fits depth 32 to 35 on
  the `w_grind` 8 sets.

**Relation to FAEST: Conforming.** FAEST's witnesses are at most 2208 bits,
inside the stated 2^12. FAEST is not affected.

**For comparison, v2:** the v2 lemmas assume `ellhat <= 2^13` (Lemma 4.10,
4.11). The proof of Lemma 4.10 gives `ellhat^2 / 2^(lambda + 76) +
2^(-lambda - 16)`; the first term stays at or below the second up to 2^30
bits, and the ZK hash term to about 2^30 constraints. Large v2 statements are
therefore also outside the range the v2 spec states, with more room in the
formula. v2 is not limited by this fix.

**Raising the limit.** Each unit of `w_grind` multiplies the limit by
`2^(3/5)` = 1.52 and doubles the prover's expected grinding work (`2^w_grind`
hashes of `chall_3`); proof size does not depend on it directly.

| `w_grind` | 8 | 9 | 10 | 11 | 12 |
|---|---|---|---|---|---|
| Limit on `ell'` | 284,288 | 430,900 | 653,122 | 989,948 | 1,500,480 |

Status: the formula above and Lemma 10.40 hold for any `w_grind`. FAEST v3
itself defines one set above 8: FAEST-192s (AES, not EM) with `tau` 16,
`w_grind` 12, `T_open` 162 (spec Table 3.2). No FAEST-EM set uses more than
8. voleith has CRT tables for the six EM sets only (`crt/crt_tables.c`), so a
higher `w_grind` is a new parameter set: a `(tau, w_grind, T_open)` choice
the spec does not give for EM, new CRT tables, and tests. Not implemented and
not tested.

### N5. Parameter validation accepts unusable structs

**Releases:** all. **Fixed in 2.0.0 (SEC-9): only the twelve named
sets validate. Tested.** Reachable only by a caller who
builds a `voleith_params_t` by hand; the twelve named sets were not affected.
Line references below are to the code before the fix.

**Where:** `voleith_params_validate` (`proof/proof.c:380`),
`voleith_vc_params_init` (`vole/vc.c:22`), `vole/vc.c:411`,
`crt_dims` (`proof/proof.c:553`).

**Mechanism:**

| Accepted struct | What happened |
|---|---|
| `n_leafcom = 3` | FAEST's non-EM leaf commitment, which voleith does not implement (`/* TODO */` in the commit and reconstruct loops of `vole/vc.c`). The leaf commitment buffer stayed all-zero, so the commitment hash did not depend on the seeds: the seeds were not committed. |
| `fs_kind = VOLEITH_FS_GROSTL`, `bavc_kind = VOLEITH_BAVC_HALF_TREE` | Neither selects anything; no prove or verify path reads them. They only changed the header and the fingerprint. |
| v3 struct with another `tau` or `w_grind` | The CRT layer (`vole/vole_crt.c`) took `tau`, the tree depths and `w_grind` from the precomputed table of the nearest named set (`params_to_id` matches on lambda and one `tau` value); the seed trees and the grinding check used the caller's struct. The two were never compared. Whether this reads out of bounds was not traced. |

**Relation to FAEST: Extension.** FAEST has a fixed list of parameter sets.

**Fix (decision: named sets only).** `voleith_params_validate` accepts a
struct only if every field equals that of one of the twelve named sets:

| Name | lambda | tau | `w_grind` | `T_open` | VOLE |
|---|---|---|---|---|---|
| `voleith_params_em_128s` | 128 | 11 | 7 | 103 | v2 |
| `voleith_params_em_128f` | 128 | 16 | 8 | 112 | v2 |
| `voleith_params_em_192s` | 192 | 16 | 8 | 162 | v2 |
| `voleith_params_em_192f` | 192 | 24 | 8 | 176 | v2 |
| `voleith_params_em_256s` | 256 | 22 | 6 | 218 | v2 |
| `voleith_params_em_256f` | 256 | 32 | 8 | 234 | v2 |
| `voleith_params_em_128s_v3` | 128 | 11 | 7 | 103 | v3 |
| `voleith_params_em_128f_v3` | 128 | 17 | 8 | 105 | v3 |
| `voleith_params_em_192s_v3` | 192 | 16 | 8 | 162 | v3 |
| `voleith_params_em_192f_v3` | 192 | 25 | 8 | 171 | v3 |
| `voleith_params_em_256s_v3` | 256 | 22 | 6 | 218 | v3 |
| `voleith_params_em_256f_v3` | 256 | 33 | 8 | 229 | v3 |

All twelve have `n_leafcom = 2`, `VOLEITH_FS_SHAKE`, `VOLEITH_BAVC_STANDARD`.
The values are those of the struct initializers in `proof/proof.c`.

- Custom `(tau, w_grind, T_open)` combinations are rejected on v2 as well as
  v3. Reason: the specifications give fixed rows and cover no other
  combination, nothing in the library used one, and none was tested. A new
  set is a deliberate code change: a new named row, with tests.
- The check is the first step of every prove and verify entry point of the
  three provers, so every layer above them inherits it.
- `voleith_vc_params_init` (the vector-commitment layer, below the public
  parameter check) rejects `n_leafcom != 2` and accepts only the nine
  `(lambda, tau, w_grind, T_open)` tuples of the twelve named sets;
  `voleith_bavc_commit`, `voleith_bavc_open` and
  `voleith_bavc_reconstruct_ex` refuse a struct that is not what the
  initializer makes (`voleith_vc_params_is_named`). The unit tests below
  the proof layer run on EM-128f and EM-256f. That layer does not tell a v2
  set from a v3 set (`vole/vc.h`).
- The enum values `VOLEITH_FS_GROSTL` and `VOLEITH_BAVC_HALF_TREE` remain as
  reserved identifiers. The header codec still parses kind bytes 0 and 1; a
  proof carrying 1 is rejected at the parameter check.
- No proof bytes change.

**Test:** `tests/test_params_reject.c`. The twelve sets validate and each v3
set agrees with its CRT table; every single-field change to a named set is
refused; each defect and a custom v2 set are refused at prove (no proof
emitted) and at verify on GF(2), GF(2^8) and GF(2^16).

### N7. Smaller items

- **v3 hash key order. Fixed in 2.0.0 (SEC-10). Tested.**
  `voleith_vole_hash_crt` parsed `chall_1` as
  `s0 | s1 | s2 | s3 | s4 | r0 | r1 | r2 | r3`; FAEST v3 figure 4.4 line 3
  has `r0 | r1 | r2 | r3 | s0 | s1 | s2 | s3 | t`. All parts are uniform, so
  this was security-neutral, but the hash could not be checked against FAEST
  v3 test vectors. Deviation.

  | | Before | 2.0.0 |
  |---|---|---|
  | `chall_1` parse | `s0..s3`, `t`, `r0..r3` | `r0..r3`, `s0..s3`, `t` (figure 4.4) |
  | Hash input split | figure 8.2 lines 8 - 11 | unchanged |
  | Arithmetic (Horner order, `s4 = t` zero-extended, `x1` added) | section 4.2.3 | unchanged |
  | Known-answer test | none | reference vectors at lambda 128, 192, 256 |
  | v3 proof bytes | | change (the keys of the consistency hash move) |

  The vectors are the FAEST v3 reference implementation's
  (`third_party/faest-ref/tests/universal_hashing_tvs.hpp`, v3.0.3; `ell = 5`,
  `d_zk = 7`), transcribed as data into `tests/vole_hash_crt_kat.inc`. An
  evaluation of figure 4.4 written from the specification text alone
  reproduces all three digests with the specification's order, and none with
  the old order. What this covers is the hash function. A whole voleith v3
  proof still cannot equal a FAEST v3 signature: the statement, the header,
  `fs_seed`, the root-seed derivation and the derived prefix (S8) differ by
  design. No pinned v3 proof bytes exist in the test suite, so nothing is
  re-pinned. Test: `tests/test_vole_hash_crt.c`.
- **Memory not zeroed in the v3 commit. Fixed in 2.0.0 (SEC-11).**
  `voleith_vole_commit_crt_ex` (`vole/vole_crt.c`)
  freed the `V` columns without clearing them and left labels and hash
  outputs on the stack. `V` together with a proof determines the witness. The
  v2 path clears the equivalents. Against the project rule to zero sensitive
  material.

  | Buffer | Holds | Before | 2.0.0 |
  |---|---|---|---|
  | `vcols` (heap) | the `V` columns | freed as is | zeroed before free |
  | `vtilde` (heap) | gate v-shares | freed as is | zeroed before free |
  | `ulow`, `ta`, `tb`, `prod` (stack) | the two halves of each mask `u_bar_m` | left | zeroed each iteration |
  | `l0`, `l1`, `h0`, `h1`, `um` (stack) | free-XOR labels, their `H_5` outputs, a mask value | left | zeroed each iteration |
  | `rtilde` (stack) | residues of the `V` columns | left | zeroed each iteration |
  | `dp` in `crt_lift_row` (stack) | one row of the `V` columns | left | zeroed |
  | `ui`, `sd`, `uhi` (heap) | `u` vectors, leaf seeds, mask top bits | zeroed | unchanged |
  | `rbuf` (heap) | PRG expansions | already scrubbed | unchanged |

  Correction to the finding as first written: `rbuf` was not exposed.
  `voleith_convert_to_vole` scrubs the part of the scratch buffer it used
  before it returns (`vole/convert.c`, V-4), and nothing else writes to it.
  `vtilde`, `prod`, `um`, `rtilde` and `dp` were not in the original list and
  are covered by the fix. No proof bytes change. There is no test: clearing
  freed or dead memory is not observable from a portable test.
- **Host byte order in the v2 hash. Fixed in 2.0.0 (SEC-11).
  Tested.** `voleith_vole_hash` (`proof/vole_hash.c`) loaded
  its 64-bit key `t` and 64-bit data words, and stored `h1`, with `memcpy`.
  Same class as S6: correct on little-endian hosts only. The three sites now
  load and store little-endian explicitly; output is unchanged on a
  little-endian host (the v2 hash known answers in `tests/test_proof.c` pin
  it).

  The same assumption sat in the field layer: the GF(2^128), GF(2^192) and
  GF(2^256) `*_from_bytes` / `*_to_bytes` functions in `core/field.h` (six
  functions, about 107 callers) copied bytes straight into 64-bit words. They
  now convert explicitly through `voleith_load64_le` / `voleith_store64_le`,
  which the hash shares. No format changes: the byte layout was always the
  specification's little-endian one, and on a little-endian host the new
  code compiles to the same plain loads and stores (checked on GCC 11 at
  `-O2`).

  | Byte ↔ word conversion | Before | 2.0.0 |
  |---|---|---|
  | v2 hash: key `t`, data words, `h1` | host order | explicit little-endian |
  | GF(2^128/192/256) `from_bytes` / `to_bytes` | host order | explicit little-endian |
  | GF(2^16) `from_bytes` / `to_bytes` | explicit | unchanged |
  | CRT polynomials (`crt/gf2x.c`) | explicit | unchanged |

  **Big-endian hosts are still not supported**, and `core/field.h` refuses a
  big-endian build at compile time (`#error`). What remains before that can
  be lifted: an audit for host-order assumptions a pattern search cannot see
  (one known candidate, a byte buffer read as `uint32_t` words in
  `proof/rs_opener_argus_gf8.c`); the same check of `libtalos_ichor` (AES,
  SHAKE, Grostl); SIMD backends compiled out on such hosts; and a test run on
  a big-endian target with pinned proof bytes. None of it changes a format,
  so it can follow in a later release.
- **Stale comments. Fixed in 2.0.0 (SEC-11).** `proof/proof.c`,
  `proof/gf8_proof.c`, `proof/gf16_proof.c` and `proof/fiat_shamir.h`
  described `rho` as coming "from the operating system". `rho` is supplied by
  the caller (optional seed for one-shot proving, required for the two-phase
  commit); the library has no random source. `fiat_shamir.h` also still gave
  `iv = H_4(iv_pre)` for every set and one-shot proving as always
  deterministic; both now match S9 and S7.

### N8. Fixed-key AES-CMAC used as a tree hash

**Releases:** 1.0.0 through 1.13.0. Not a defect of the provers: it is in
the Merkle circuits of the circuit library and in everything that takes one
of them as its tree. **Removed in 2.0.0: from the public C API (SEC-13),
from Shipshape and from the tree. Read; the forgery was also computed
outside the repository.** File references below are to the code before the
removal.

**Where:** `circuits/merkle_circuit.c` and `circuits/indexed_merkle_circuit.c`
with `VOLEITH_MERKLE_HASH_AES_CMAC` or `VOLEITH_MERKLE_HASH_AES256_CMAC`; the
same two choices in `circuits/merkle_gf8_circuit.c` and
`circuits/indexed_merkle_gf8_circuit.c`; the node hash
`voleith_node_hash_aes_cmac128` in its frozen, norm and d7 forms
(`circuits/node_hash_aes_gf8.c`, `circuits/node_hash_aes_norm_gf8.c`), in the
generic Merkle and indexed-Merkle circuits and as `tree_hash` or `owf_hash`
of a ring signature; the Shipshape node-hash types `aes_cmac_128` (1) and
`aes_cmac_128_norm` (11).

**Mechanism:** an inner node is `CMAC(K_node, L || R)` and a leaf is
`CMAC(K_leaf, data)` (AES-CMAC, RFC 4493). Both keys are constants in the
library (`"VOLEitH-Node"` and `"VOLEitH-Leaf"`, zero-padded), so every
verifier and every attacker has them. CMAC is a message authentication
code: its guarantees hold while the key is secret. With the key known, each
AES call in it can be inverted:

- **Forged membership.** For two complete blocks,
  `CMAC(K, L || R) = AES_K(AES_K(L) xor R xor K1)`, where `K1` is the CMAC
  subkey derived from `K`. Given a target node value `T` and any `L`, the
  sibling `R = AES_K^-1(T) xor AES_K(L) xor K1` gives exactly `T`; the same
  holds with the roles of `L` and `R` exchanged. A path from any leaf, at any
  position, can therefore be completed to any root. The circuit is satisfied
  by a leaf that is not in the tree, so a membership proof for it verifies,
  and so does a non-membership proof in an indexed tree.
- **Leaf recovery.** For a 16-byte leaf, `CMAC(K, data) = AES_K(data xor K1)`,
  so `data = AES_K^-1(leaf hash) xor K1`. A ring-signature public key
  computed as the CMAC leaf hash of a 16-byte secret key reveals that key.

**Consequence:** a tree with this node hash binds nothing. A ring signature
over such a tree can be produced by a party that is not in the ring, and a
ring member's secret key can be read from the ring's public data, without
any proof having been made. S1 is not involved.

**Relation to FAEST: Extension.** FAEST has no Merkle circuits. FAEST is not
affected. AES-CMAC itself is not affected: the defect is its use with a
public key as a hash.

**Not affected:** AES-CMAC and KDF-CTR-CMAC with a secret key
(`voleith_aes_cmac_circuit`, `voleith_kdf_ctr_cmac_circuit`, their GF(2^8)
forms), and the ring-signature nullifier `T = AES-CMAC(sk, scope)`. The other
node hashes (AES Davies-Meyer, Hirose, Groestl, SHA-3 / SHAKE) are not
message authentication codes under a public key, so this finding does not
apply to them; their collision resistance as used was not reviewed here
(section 8).

**Fix (2.0.0, SEC-13):** removal. `merkle_circuit`, `indexed_merkle_circuit`
and their examples are gone, and no public header declares a CMAC node hash
(`docs/PUBLIC_API.md`). Tests and examples that used it run on Hirose or AES
Davies-Meyer trees.

**Closed since this finding was first written:**

- The Shipshape node-hash types `aes_cmac_128` and `aes_cmac_128_norm` are
  removed with Shipshape format major 2; a file that names one does not
  load (`tests/test_shipshape_node_hash_types.c`,
  `tests/test_shipshape_crypto_v3.c`).
- The frozen circuits, `circuits/merkle_gf8_circuit.c` among them, are
  deleted with the frozen family. No source file of the library contains a
  CMAC node hash or its two key constants.

**Evidence:** the defect itself has no test in the repository, because the
code is removed rather than corrected. Outside the repository: the sibling
and the leaf were computed with an independent RFC 4493 implementation
(depth-2 tree, AES-128 keys above; the forged path gave the honest root and
the 16-byte leaf was recovered), and a membership proof for a leaf that is
not in the tree was made and accepted with the bit-level `merkle_circuit`
of the tree before the removal (`em_128f`). The AES-256 form, the GF(2^8)
forms, the indexed trees and the ring-signature layers were not exercised;
they are covered by reading: same construction, same public keys.

### Findings of the review before the release (R1 - R35)

Found in ten review steps over the areas this document first listed as not
reviewed (section 8) and in a first pass over the fixes, made without the
notes of the earlier steps. All are fixed in 2.0.0. Only defects of
released versions are listed: R10, R12, R24 and R30 were in code written
for 2.0.0 and never released. Each entry gives what was measured before the
fix, the fix and its tests.

**Relation to FAEST, for the whole group.** R1 and R2 are in voleith's
generalisation of the constraint check (Extension). Every other R finding
is in code FAEST does not have (the circuits, signature layers, opener,
two-phase interface, parsers, erasure code) or is an implementation defect
(memory handling, timing, argument checks). FAEST is not affected by any of
them.

#### R1. The constraint check did not enforce constraints below the check degree

**Releases:** 1.0.0 - 1.13.0; all three provers, v2 and v3. **Tested**
(cheating prover).

**Mechanism:** the QuickSilver check sends the hashed coefficients of the
constraint polynomials except the highest one. A constraint is checked only
if its value is that highest coefficient: degree 3 on v2 sets, the
circuit's degree on v3 sets. MUL / AND gates and `assert_product` on v2
sets, and `assert_zero` / `assert_equal` on v2 and v3 sets, were
accumulated at their own lower degree, so their values sat in coefficients
that are sent. A prover that sent the true coefficients for values
violating those constraints was accepted. On v3 sets the same held for a
MUL gate in a circuit of degree above 2 (the d7 circuits).

**Consequence:** every public output of every circuit is tied by an
`assert_zero` or `assert_equal`, so a proof, a signature or a ring
signature could be produced without the secret. Acceptance by a 1.x
verifier gives no assurance that the prover knew a witness. Independent of
S1: S1 discloses the witness of an honest proof; R1 removes the need for
one.

**Relation to FAEST: Extension.** FAEST's constraints all have the check
degree (v2.0 figure 6.23), and FAEST v3.0 raises lower ones with `DegLift`
(figure 7.3). FAEST is not affected.

**Fix:** every constraint is raised to the check degree by the matching
power of Delta, in the prover and the verifier of all three fields; MUL /
AND / PRODUCT use `key[a]*key[b] + Delta*key[c]` on v2 sets as on v3. Proof
sizes do not change; proof bytes do. **Tests:** `test_r1_cheating_prover`
(`tests/test_quicksilver.c`), `test_r1_opened_coefficient` and
`test_r1_v3_cheating_prover` (`tests/test_gf8_quicksilver.c`,
`tests/test_gf16_quicksilver.c`). `test_r1_opened_coefficient` uses the v2
entry points of those two files; `test_r1_v3_cheating_prover` is a prover
written by hand against the v3 verifier, which sends the coefficients in the
current layout and in the layout of 1.0.0 - 1.13.0.

#### R2. Syndrome constraint: two violations could cancel in the constraint hash

**Releases:** 1.11.0 - 1.13.0. **Measured; tested.**

The accumulator folds the p syndrome bits into one item of the constraint
hash, weighted by powers of a key, and used the hash's own key `s`. A wrong
syndrome bit j and a violated constraint j places earlier cancelled in the
`s`-keyed half of the hash for every `s`; where the syndrome item was not
the last hashed item, the other half vanished when the 64-bit key `t` was
zero. The proof was then accepted: probability 2^-64 per commitment, at
every security level. The syndrome item is not last in the GF(2^8) opener
circuit when a norm or d7 constraint is present, and in any circuit with
two syndrome constraints.

**Fix:** the weights are the powers of `sigma = SHAKE(chall_2 || 64)`
(`voleith_fs_syndrome_weight`, `proof/fiat_shamir.h`), independent of the
hash keys, in all three fields. Bound for the folded constraint: the hash
bound plus (p-1)/2^lambda. Proof bytes change for circuits with a syndrome
constraint; sizes do not. **Tests:** `test_r2_weight_key` in
`tests/test_syndrome_gf8.c`, `tests/test_syndrome_gf16.c`,
`tests/test_syndrome_bit.c`.

#### R3. A circuit builder could stop early and leave the circuit marked ok

**Releases:** 1.0.0 - 1.13.0 (KDF-CTR-CMAC builder), 1.9.0 - 1.13.0 (RLNC
and permutation builders), 1.13.0 (Keccak, SHAKE / SHA-3 node hashes, the
GF(2) opener DEM). **Measured; tested.**

A builder that returns `void` reports a failed build through the circuit's
ok flag (`voleith_circuit_ok`, `voleith_gf16_circuit_ok`), which prove and
verify check. The builders below returned without adding their relation, and
without clearing the flag, when a scratch allocation failed or an argument
was invalid. The caller was left with a circuit that reports ok and lacks
the relation, so a verifier whose allocation failed at that point would
check less than the statement.

| Builder | Since |
|---|---|
| `voleith_kdf_ctr_cmac_circuit` (fixed input above the builder's message limit) | 1.0.0 |
| `voleith_perm_gf16_circuit`, `voleith_rlnc_confidential_gf16_circuit`, `voleith_rlnc_gf16_cert_circuit`, `voleith_rlnc_gf16_membership_circuit`, `voleith_rlnc_gf16_coded_vector_circuit`, `voleith_rlnc_gf16_membership_secret_circuit` | 1.9.0 |
| `voleith_keccak_f1600_circuit`, `voleith_keccak_f1600_perm_circuit`, `voleith_keccak_sponge_circuit`, the SHAKE / SHA-3 node hashes, `voleith_rs_opener_dem_shake_bit` | 1.13.0 |

Measured before the fix by failing each heap allocation of one build in
turn: the circuit stayed ok for 12 of 14 allocations in
`voleith_perm_gf16_circuit` (n = 8), 14 of 17 in
`voleith_rlnc_confidential_gf16_circuit` (m = l = 2), 5 of 16 in
`voleith_keccak_sponge_circuit` (one permutation) and 7 of 19 in
`voleith_rs_opener_dem_shake_bit`. The GF(2^8) builders that can fail return
`int`; four of them returned 0 all the same (R27).

**Fix:** each of these paths clears the ok flag, and a builder that fills an
output array sets every entry to the invalid wire id. Header comments that
described the old behaviour ("no-op on a NULL argument") are corrected.
**Test:** `tests/test_builder_alloc_fail.c` (allocation failure injected
with the linker's `--wrap`, non-Apple hosts).

Five arguments built another relation than the one named, with the flag left
set (or 0 returned), and are refused the same way. No circuit the library
builds itself passes them, and the Shipshape registry entries pass 16 or 32
as the key length.

| Builder | Argument | Before | Since |
|---|---|---|---|
| `voleith_aes_cmac_circuit`, `voleith_kdf_ctr_cmac_circuit` | a message (fixed input) length that is not a multiple of 8 | the trailing bits were left out of the MAC | 1.0.0 |
| the same two | a key length other than 128 or 256 | taken as 256: 256 key wires were read | 1.0.0 |
| `voleith_aes_cmac_norm_gf8_circuit`, `voleith_aes_cmac_d7_gf8_circuit`, `voleith_kdf_ctr_cmac_norm_gf8_circuit`, `voleith_kdf_ctr_cmac_d7_gf8_circuit` and their witness builders | a key length other than 16 or 32 bytes | taken as 32: 32 key wires (key bytes) were read | 1.0.0 |
| `voleith_rs_opener_dem_shake_bit` | `msg_bytes` below `ceil(t * idx_bits / 8)` | the last support bits were not hashed | 1.13.0 |
| `voleith_rlnc_gf16_membership_circuit`, `voleith_rlnc_gf16_coded_vector_circuit`, `voleith_rlnc_gf16_membership_secret_circuit` | `elems == 0` | no constraint was added | 1.9.0 |

`voleith_kdf_ctr_cmac_circuit` compared `32 + fixed_input_bits` with its
limit; the sum is no longer formed before the comparison, so a length near
`SIZE_MAX` cannot wrap past it.

#### R4. Designated opener, GF(2^8): padding bits of the packed support were free

**Releases:** 1.11.0 - 1.13.0; sets 128_2, 256_2, 256_5 (128_5 has no
padding bits). **Measured; tested.**

The opener circuit commits the support of the error bit-packed,
`ceil(t * idx_bits / 8)` bytes. The syndrome and well-formedness constraints
read the `t * idx_bits` support bits; the KDF absorbs the bytes whole. The
padding bits of the last byte were constrained by nothing. A signer who set
one and published `tag_ct` under the key of those bytes got a signature that
`voleith_rs_verify` accepts, while the opener, who recomputes the key from
the decoded support with zero padding, recovers another identity. The signer
could not be opened.

| Set | Support bits | Padding bits | Affected |
|---|---|---|---|
| 128_2 | 1,950 of 1,952 | 2 | yes |
| 128_5 | 912 of 912 | 0 | no |
| 256_2 | 4,437 of 4,440 | 3 | yes |
| 256_5 | 1,921 of 1,928 | 7 | yes |

Measured before the fix: on each affected set, for every padding bit, the
circuit accepted the witness with the bit set and the KDF witness and
`tag_ct` rebuilt (12 cases); on 128_2 a proof made with such a witness was
accepted by `voleith_rs_verify` and `voleith_rs_opener_argus_verify`
reported an identity mismatch for the signer's own id. The GF(2) opener is
not affected: it commits the index bits and pads the sponge message with
constant wires.

**Fix:** `voleith_rs_opener_syndrome_gf8` asserts that the padding bits are
zero (one linear map, one `assert_zero`, no VOLE slot). The circuit of the
three affected sets gains one constraint, so its fingerprint and proof bytes
change; sizes do not, and 128_5 is unchanged. `voleith_rs_build_circuit` now
also fails for an opener primitive it has no gadget for, where it returned a
circuit without the KDF + DEM relation (not reachable with the four
parameter sets). Test: `tests/test_rs_opener_packing_gf8.c`.

#### R5. Designated opener, GF(2): the committed support was not constrained

**Releases:** 1.13.0; all four sets. **Measured; tested.**

The base-GF(2) ring-signature circuit (`voleith_rs_bit_*`) asserted the
syndrome `s = M * e^T` and the ciphertext
`tag_ct = id XOR SHAKE(ds_iv || pack(support))`, and nothing else about the
support. The GF(2^8) circuit also asserts that the indices are strictly
ascending and below `n`. The syndrome does not depend on the order of the
indices and ignores an index at or above `n`; the keystream hashes the
packing as committed. A signer could commit the support in another order,
with a repeated index, or with an index out of range, and publish the
`tag_ct` of that packing: `voleith_rs_bit_verify` accepted the signature,
and the opener, who packs the decoded support ascending, derived another
identity (or had no weight-`t` support to pack). The signer could not be
opened. Reachable through `voleith_rs_bit_sign`, which packed the support as
given.

Measured before the fix (set 128_5, SHAKE128-256 tree, `em_128f_v3`): a
support with two indices swapped, with a repeated index, and with the last
index at `n + 5` were each signed and verified;
`voleith_rs_opener_shake_verify` with the ascending support and the signer's
id reported an identity mismatch for the swapped one.

**Fix:** the circuit asserts `idx[k] < idx[k+1]` for the `t - 1` adjacent
pairs and `idx[t-1] < n`, as the GF(2^8) circuit does. The comparison is a
new zero-slot constraint of the GF(2) stack
(`voleith_assert_lt_highdeg_bit`, relation `VOLEITH_HIGHDEG_LT` of the
high-degree sink; internal), of degree `idx_bits + 1` and with the
polynomial of `voleith_gf8_assert_lt`; `docs/CIRCUIT_DESIGN.md` has it and
the soundness bound. It adds no committed bits. The circuit's degree becomes
17 for 128_5 and 18 for 256_2 and 256_5 (16 for 128_2, unchanged), and the
proofs of those three sets grow with it: measured at ring depth 10, +55
bytes for 128_5 (`em_128f_v3` and `em_128s_v3`) and +120 bytes for 256_2 and
256_5 (`em_256f_v3`). Circuit fingerprints and proof bytes change for all
four sets. The evaluator checks the constraint, so signing a support that is
not ascending, distinct and in range now fails. `voleith_circuit_validate`
now also range-checks the wire ids of high-degree entries. **Tests:**
`tests/test_lt_highdeg_bit.c` (every pair of every width 1 to 6 with the
library's prover and with a prover written by hand that sends the true
coefficients for any committed bits; the verifier accepts exactly `a < b`)
and three cases in `tests/test_rs_bit_opener.c`.

#### R6. Fixed-width leaf hashes truncated a wider record in the circuit

**Releases:** 1.4.0 - 1.13.0, GF(2^8). **Read; tested.** Low.

The fixed-width node hashes (`hirose_fixed32`, `hirose_fixed96`,
`grostl256_fixed`, `grostl256_fixed128`, `grostl512_fixed`,
`grostl512_fixed256`, norm and d7) hash a leaf preimage of at most
`leaf_block_bytes`. `leaf_hash` and `leaf_build_witness` return -1 for a
wider one. `leaf_circuit` returns void and hashed the first block only,
leaving the circuit ok, and `voleith_rs_membership_validate` and
`voleith_rs_config_validate` checked only the membership leaf against the
block. A configuration whose revocation record (`2 * node_bytes + 8` bytes),
spent-set record (`2 * |T| + 8`) or commitment preimage (`id || rand`) was
wider than the block of `tree_hash` validated and built a circuit over the
truncated record: revocation on `hirose_fixed32` (72 bytes in a 32-byte
block) kept `low_value` only, so `low_next` was free and the circuit did not
state non-membership; revocation on `grostl256_fixed` and `grostl512_fixed`
and the spent set on `hirose_fixed32` dropped `next_index`. No function of
the library produces a root or a commitment for these configurations (the
tree builders, `voleith_rs_commitment` and the witness packers go through
`leaf_hash` and fail), so they failed at signing; a proof for the truncated
relation needed a root built outside the library.

**Fix:** the fixed-width leaf circuits clear the circuit's ok flag for a
preimage wider than their block (`voleith_gf8_circuit_fail`, internal), so
every builder above them yields a circuit that prove and verify refuse; and
the validators reject revocation, spent set and commitment whose record does
not fit the leaf function of `tree_hash`. Use `hirose_fixed96`,
`grostl256_fixed128` or `grostl512_fixed256`, or a variable-leaf hash, for
those modules. Test: `tests/test_rs_leaf_width_gf8.c` (all sixteen node
hashes).

#### R7. GF(2) Keccak round match: a failed allocation dropped a segment from the check

**Releases:** 1.13.0. **Measured; tested.**

The round-match engine (`proof/keccak_roundmatch.c`) allocates scratch and
returns -1, with its output unwritten, when that fails. The GF(2) verifier
and prover discarded the result and hashed the zero-filled output buffer.
The verifier then returned success with the 1,600 constraints of that
6-round segment absent from its check, and a proof made without them was
accepted: measured on one Keccak-f[1600] with the output bound to the
instance, a proof for another input verified when the first engine
allocation failed on both sides. An honest proof was rejected in the same
situation. In the prover the effect was a proof that does not verify,
returned as success. Affects every GF(2) circuit with a Keccak permutation;
a forgery needs the verifier's allocation to fail at that point, which an
attacker does not normally control. The GF(2^8) and GF(2^16) provers and
verifiers were swept the same way and return an error for every failed
allocation.

**Fix:** both callers return an error when the engine does. Test:
`tests/test_qs_alloc_fail_bit.c` fails each allocation of one prove and one
verify call in turn and requires an error or the unfailed result.

#### R8. Opener: the opening check accepted the support in any order

**Releases:** 1.11.0 - 1.13.0; GF(2^8) and GF(2). **Measured; tested.** Low.

`voleith_rs_opener_argus_verify`, `voleith_rs_opener_shake_verify` and,
through the first, `voleith_rs_opener_verify` recompute the syndrome from
the support and derive the key from the support in the order given. The
syndrome does not depend on the order; the key does. The functions
documented the support as ascending and did not check it, so for an honest
tag the support in another order, with the identity `tag_ct XOR K'` of that
order, was accepted: the check did not determine the identity (measured on
128_2, 128_5, 256_5 with two indices swapped). The identity obtained is a
hash output, not a chosen value. **Fix:** the two functions return
`VOLEITH_RS_OPENER_EARGS` unless the support is strictly ascending, the
order the seal, the circuits and the opener use.

**Test:** `tests/test_rs_opener_checks.c`.

#### R9. Opener: public functions took a caller-built parameter struct, and with it a caller-chosen KDF IV

**Releases:** the opener functions of 1.11.0 - 1.13.0; not traced release by
release. **Read; tested.**

The functions that take a `const voleith_rs_opener_argus_params_t *`
(`voleith_rs_opener_argus_kdf`, `_syndrome`, `_dem_pad`, `_verify`,
`_tag_bytes`, `_tag_parse`, `voleith_rs_opener_shake_keystream`, `_verify`,
`_ds_iv`, `_prim_id`) used the struct as given. A copy of a row with another
`ds_iv` was accepted and gave another key; for the AES-DM and Grostl-256 KDF
`ds_iv` is the value the hash starts from. **Fix:** they accept only the
pointer `voleith_rs_opener_argus_params()` returns and refuse any other
struct, including a byte-identical copy (`VOLEITH_RS_OPENER_EARGS`; 0 from
`_tag_bytes` and `_prim_id`; no write from `_ds_iv`). **A caller that copied
a parameter row must pass the library's pointer instead.** This is the
named-sets-only rule of `voleith_params_t` applied to the opener sets.
**Test:** `tests/test_rs_opener_checks.c`.

#### R11. Bristol parser: the header's counts were not bounded

**Releases:** 1.5.0 - 1.13.0. **Measured; tested.** Availability only.

The parser allocated and filled a map of the declared wire count, and added
one circuit wire per declared input bit, before it read a gate; nothing
compared the counts with the input or with a limit. Measured: a 17-byte file
made it fill 1 GiB before refusing the file, and a 25-byte file was accepted
as a circuit of 16,777,216 witness wires (385 MiB). Availability only; no
out-of-bounds access. **Fix:**

- the gate count is checked against the bytes after the header (a gate line
  is at least 9 bytes), the wire count against input bits plus gate count,
  and the output-value count against its header line, all before any
  allocation. These refuse only files the parser already refused, with the
  code it already gave (`ERR_GATE_SYNTAX`, `ERR_WIRE_COUNT`, `ERR_HEADER`);
  a file with one of these defects and a malformed gate line now reports the
  header-level code first;
- **`voleith_bristol_config_t` has a new field `max_wires`** and there is a
  new code `VOLEITH_BRISTOL_ERR_LIMIT`. 0 selects
  `VOLEITH_BRISTOL_DEFAULT_MAX_WIRES` (2^28); a caller may set it lower, or
  higher up to the format's 32-bit maximum. **Initialize the whole struct**
  (`= {roles, n, 0}` or `= {0}`): a struct declared without an initializer
  leaves the new field indeterminate, and a two-field initializer draws
  `-Wmissing-field-initializers` under `-Wextra`.

No Bristol Fashion file that parsed before is refused, unless it declares
more than 2^28 wires and the caller keeps the default. Test:
`tests/test_untrusted_alloc.c`; the vendored circuits in
`tests/test_bristol_parser.c`. `fuzz_bristol` no longer caps the header
itself.

#### R13. Erasure retriever: the chunk store was sized before R was checked

**Releases:** 1.9.0 - 1.13.0. **Measured; tested.** Availability only.

`voleith_rs_retriever_init` allocated `k * chunk_size` from the metadata it
was given and checked the metadata against `R` only when the first
certificate was verified, so a 51-byte descriptor nobody committed to could
ask for gigabytes (measured: 2 GiB for `k = 2`, 1 GiB chunks). **Fix:** init
verifies `R` against `(merkle_root, metadata)` first and returns
`VOLEITH_EC_ERR_VERIFY` before allocating; `voleith_rs_retriever_free`
zeroes only the chunks stored. **A caller that passed an `R` that does not
match the root and metadata now gets the error from init instead of a
retriever that rejects every chunk.** **Test:**
`tests/test_untrusted_alloc.c`.

#### R14. `voleith_circuit_validate` accepted malformed high-degree and syndrome entries (GF(2))

**Releases:** 1.13.0, where both tables were added. **Measured; tested.**
Not reachable through the public API or from a circuit file.

The validator checked a high-degree entry's wire ids and the shape of a
less-than entry, and of a syndrome entry only the column count. The prover
and verifier trust the rest: an entry with a syndrome wire id outside the
circuit, a Keccak round-match entry with fewer than 3,200 wires, or one with
a base round outside the permutation, passed the validator and made
`voleith_prove` read out of bounds (segmentation fault, measured); an
unknown relation value was read as a monomial. No public function makes such
entries and the library's circuits make valid ones, so this was not
reachable through the public API or from a circuit file. **Fix:** the
validator checks every relation's shape (round match: 3,200 wires, degree
16, base round 0, 6, 12 or 18; monomial: degree equal to the wire count),
refuses an unknown relation, and checks a syndrome entry as
`voleith_gf8_circuit_validate` does (counts, `idx_bits` at most 31, matrix
length, pool bounds, every wire id). Test:
`tests/test_circuit_validate_bit.c`.

#### R15. Two-phase interface: the documented `chall_1` length was the v2 length for every set

**Releases:** 1.13.0 (v3 sets). **Measured; tested.**

The headers of the six respond functions and the usage pattern in
`proof/proof.h` gave `5 * lambda / 8 + 8` bytes and said the functions read
exactly that many without a length check. On a v3 set they read
`8 * lambda / 8 + 8` (136 / 200 / 264 bytes against the documented 88 / 128
/ 168), so a caller that followed the header gave a buffer 48, 72 or 96
bytes short; prover and verifier read past it, and those bytes are part of
the key of the v3 VOLE consistency check (measured: the verdict depends on
them). The one-shot entries were not affected. Fixed, with two signature
changes:

- **`voleith_chall1_bytes` takes the parameter set**
  (`voleith_chall1_bytes(params)`) and returns the length for it;
  `voleith_chall1_bytes_crt` is removed;
- **the six respond functions take `chall_1_len`** after `chall_1`
  (`voleith_prove_respond`, `voleith_verify_respond` and the `gf8_` /
  `gf16_` forms; in `voleith_gf8_verify_respond` it comes before `pool`) and
  return -1 unless it is `voleith_chall1_bytes(params)`.

**Test:** `tests/test_two_phase_misuse.c`.

#### R16. Two-phase interface: respond did not check the circuit

**Releases:** 1.0.0 - 1.13.0. **Measured; tested.**

The respond functions take the circuit again and size every table from the
context. Given a larger circuit than the one committed or reconstructed, or
the same circuit object with gates added since, they read and wrote out of
bounds (segmentation fault, measured for the GF(2) prover on `em_128f` and
`em_128f_v3` and the verifier on `em_128f_v3`). **Fix:** the respond
functions compare the circuit's fingerprint with the context's (written into
the proof header at commit; checked against the header at reconstruct) and
return -1 for another circuit. The one-shot entries do not pay for a second
fingerprint. **Test:** `tests/test_two_phase_misuse.c`, including the
committed circuit with one unused constant gate added (a circuit on which a
respond step without the comparison would compute the same values).

#### R17. v2: the committed length was narrowed to 32 bits without a bound

**Releases:** 1.0.0 - 1.13.0. **Read.** No test: the boundary needs a
statement of about 2^32 committed bits.

The v2 commit and reconstruct of all three fields passed the length of the
VOLE in bits to the VOLE layer as an `unsigned int`, while the proof layer
sized and read its own buffers with the full `size_t`; nothing refused a
statement of 2^32 bits or more. Found by reading and not measured: such a
statement needs about 68 GiB for the VOLE matrix at lambda 128, and a
`.ship` file cannot declare one. **Fix:** prove and verify return -1, and
`voleith_*_proof_byte_size` returns 0, above `VOLEITH_V2_MAX_VOLE_BITS`
(2^32 - 8). This is an implementation limit, not the security bound of the
v2 consistency hash. It leaves room for the VOLE layer's round-up of the
length to bytes (checked at compile time), and that round-up is done in
`size_t`.

#### R18. A failed allocation in the opening gave a second proof on the same commitment

**Releases:** 1.0.0 - 1.13.0. **Measured; tested.**

`voleith_bavc_open` returned -1 both when the opening needs more than
`T_open` nodes and when one of its two allocations failed, and the six
grinding loops (three fields, v2 and v3) moved to the next counter on every
-1. One failed allocation at that point made prove return 0 with a valid
proof under another counter, that is, another opening of the commitment than
the run without the failure publishes. A prover with a fixed or derived
(NULL) seed that produced both proofs for one statement revealed every seed
of each tree whose index differs, hence `u` and the witness (`d + u`).
Measured on GF(2), `em_128f` and `em_256f`: the hidden leaf differed in 15
or 16 of 16 and in 32 of 32 trees, and the whole witness was recovered from
the two proofs alone. The composable ring signature was affected the same
way (the witness holds the secret key). A prover with a fresh seed per call
was not: the commitments differ. With allocation failing persistently, prove
did not return an error but walked the 2^32 counters (extrapolated from 5 s:
2.3 to 4.4 hours). **Fix:** `voleith_bavc_open` and `voleith_open` return
`VOLEITH_BAVC_OPEN_RETRY` (1) for "more than `T_open` nodes" and -1 for an
error; the grinding loops move on only on the former and return -1 on the
latter. **Test:** `tests/test_alloc_fail_prove.c`. The two functions are
exported from internal headers (`vole/vc.h`, `vole/vole.h`) and are not in
`docs/PUBLIC_API.md`; a caller that compared their result with -1 to detect
the node bound must compare with `VOLEITH_BAVC_OPEN_RETRY`.

Two openings of one commitment break requirement (c) of section 3. In 1.x S1
discloses the witness in any case.

#### R19. Keccak round match: the prover-side engine freed its scratch unwiped

**Releases:** 1.13.0. **Measured; tested.** Reading the freed memory needs a
separate memory disclosure.

`forward_poly`, `backward_poly` and `voleith_keccak_rm_segment_poly`
allocate nine polynomial arrays per segment (870,400 or 174,080 bytes each)
holding the VOLE tags and, in the top coefficient, the clear Keccak state,
and freed them as they were; the caller in `proof/prover.c` wipes its own
arrays of the same kind. Measured on SHA3-256 of a 32-byte secret message:
one prove freed 24 blocks of 870,400 bytes with 6.8 MB of non-zero bytes,
and in two of them the top-coefficient bits were the clear state after round
4 at all 1,600 positions, which determines the message block. The data
stayed in freed heap after prove returned; reading it needs a separate
memory disclosure. **Fix:** the nine arrays are wiped before every free, on
the success exit and on the error exits. **Test:**
`tests/test_keccak_rm_zeroize.c`.

#### R20. Keccak round match: a table was built at first use without synchronisation

**Releases:** 1.13.0 (v3 sets, every statement with a Keccak permutation).
**Measured; tested.**

`proof/keccak_roundmatch.c` built a process-global 320 x 320 parity table
the first time it was needed. `voleith_keccak_rm_init` built it up front for
the workers of one call's pool, but two application threads that each made
their first Keccak prove or verify at the same time ran two builds over the
same memory: the pivot search of one ran off the work matrix the other had
cleared and the row swap wrote past both static arrays, or the table stayed
wrong for the rest of the process. Measured with a valid SHA3-256 proof
verified by N threads in a fresh process: 3 of 100 processes crashed at 2
threads, 11 of 100 at 4, 26 of 150 at 8; in 1 or 2 of each 100 the valid
proof was rejected and stayed rejected afterwards; 0 of 150 with the table
built before the threads started. Every statement with a Keccak round-match
entry was affected (v3 sets). **Fix:** the table is a compile-time constant,
`proof/keccak_theta_minv_table.inc`, generated and checked by
`tools/keccak_theta_minv/gen.py` (`--check` runs in CI) and recomputed by
the new `test_keccak_theta_minv`. The engine has no writable state;
`voleith_keccak_rm_init` (internal header) is removed. New test
`test_keccak_rm_threads` (eight threads, first use), also in the
ThreadSanitizer job; its reference result is compared with recorded digests,
so a table that stayed wrong in the process would fail it.

#### R21, R22, R31. AES and Grostl witness builders: secret-dependent time and a secret-indexed table

**Releases:** norm form since 1.12.0 (R21 AES, R31 Grostl), degree-7 AES
since 1.13.0 (R22). **Measured** (R21: timing; R31: instruction path);
**Read** (R22). Key recovery was not demonstrated.

**AES (R21, R22).** A witness builder runs AES in the clear on the prover's
secret. `circuits/aes_norm_gf8_circuit.c` inverted the S-box input with its
own loop of 254 multiplications that returned at once for a zero byte, and
found the norm nibble with a search that stopped at the match. Measured on
`voleith_aes128_norm_gf8_build_witness`, fixed public plaintext, keys with k
of the 16 first-round S-box inputs zero, 40,001 runs each: median time 3.3 %
lower at k = 4, 6.9 % at 8, 9.7 % at 12, 13.0 % at 16 (about 22,000 cycles
per zero input). `circuits/aes_d7_gf8_circuit.c` looked the S-box up in a
256-byte table indexed by the state byte; the same timing test shows nothing
for it (medians within 0.02 %), a table being a memory-access channel. The
CMAC subkey doubling selected its constant with a conditional on a
key-derived bit. Affected: every GF(2^8) construction that runs AES on a
secret (AES-DM node hash, CMAC and the nullifier, KDF-CTR-CMAC, Hirose, the
opener KDF). Key recovery was not demonstrated; the README stated that
circuit paths have no secret-dependent branches or table lookups. **Fix:**
one computed S-box (`circuits/aes_sbox_gf8_internal.h`: `voleith_gf8_inv`,
the fixed 13-multiplication chain, and eight parities) for the key schedule,
both data paths and Grostl; the norm nibble is read off by four coordinate
bits; the doubling uses a mask. No witness or proof byte changes: new test
`test_aes_witness_sbox` compares digests recorded before the change, checks
ciphertexts against the AES primitive and the witnesses against the circuits
with every byte value at an S-box input. The norm-form builder is also
faster (13 multiplications per inversion in place of 254). New dudect
targets `voleith_aes128_norm_gf8_build_witness` and
`voleith_aes128_d7_gf8_build_witness`; `docs/DESIGN.md` gains "What is
claimed constant-time".

**Grostl norm form (R31).** `circuits/grostl_norm_gf8_circuit.c` found the
4-bit norm code of every S-box input by trying the 16 codes and returning at
the first that fits, the loop of the norm AES builder in a copy of its own.
`docs/DESIGN.md` and the README listed the builder as constant-time.
Measured with `tools/ct_trace` on a 32-byte message, all-zero against
pseudo-random: 4,409,311 against 4,415,111 instructions, 847 divergences at
two sites, both in the permutation trace. **Fix:** both builders call one
function (`aes_norm_nibble_byte`, `circuits/aes_sbox_gf8_internal.h`) that
reads the code off four coordinate bits. It agrees with the search on all
256 bytes and the witness bytes are unchanged (digests over 18 message
lengths, `tests/test_grostl_gf8_circuit.c`). `tools/ct_trace` gained
whole-call workloads for witness builders: `grostl256_norm_witness`,
`aes128_norm_witness`, `aes128_d7_witness` (the two AES builders already
executed one sequence: 480,898 and 342,761 instructions) and
`rlnc_cert_witness`.

**Tests:** `test_aes_witness_sbox`, `tests/test_grostl_gf8_circuit.c`;
dudect targets for both AES builders and the Grostl norm builder;
`tools/ct_trace` workloads.

#### R23. Ring signature: the epoch-hash preimage option was accepted with the nullifier

**Releases:** 1.10.0 - 1.13.0. **Read; tested.**

With the epoch module the nullifier is keyed with the epoch key `sk_t`. One
tag per scope and epoch then needs the member to have one `sk_t` per
position under its epoch root; the member builds that tree, so a second key
at one position is a collision of the epoch hash. `epoch_hash_preimage_ok`
lets the epoch hash have half the tree hash's `cr_bits`, on the ground that
the tree is honestly built, which holds for forward unforgeability and
anonymity and not for the nullifier. Found by reading. No effect with the
library's own node hashes (one strength per node width); it concerns a
caller-supplied node hash. **Fix:** `voleith_rs_config_validate` returns -1
for `epoch_hash_preimage_ok` with `scope_bytes > 0`. Design document
(`docs/RING_SIGNATURES_DESIGN.md`): which property needs which strength; the
opener's "honest-error" bullet rewritten (the error is the signer's choice,
no failure rate is claimed for chosen errors, opening outcomes are
sensitive); what the validator does not check (tree hash against the
parameter set, ring size). Epoch state loader: documented as a check of
structure, not content.

**Test:** `tests/test_rs_gf8.c`.

#### R25. GF(2) ring signature with commitment and opener: two identities

**Releases:** 1.13.0. **Measured; tested.**

With both modules on, the circuit declared the identity twice: once inside
the commitment's `id | rand` witness and once as the opener id that enters
the ring leaf and the opener ciphertext. Nothing constrained the two to be
equal. A ring member with identity B could sign with `C = commit(A, rand)`
for any A: the signature verified, and the opener recovered B. Measured
before the fix (set 128_5, SHAKE128 tree, `em_128f_v3`), with the library's
witness for B and the commitment's regions taken from the library's witness
for A: `voleith_prove` returned 0 and `voleith_rs_bit_verify` accepted the
result against `commit(A)`; the opener's check passed for B and failed for
A. The GF(2^8) circuit holds one witness for both, which is what
`docs/RING_SIGNATURES_DESIGN.md` and the layout comment in `proof/rs_bit.h`
described. **Fix:** with the commitment on, the opener id is the first
`key_bytes` of the commitment witness
(`layout.opener_id_off == layout.commit_id_off`). **This changes the
circuit, the witness layout and the proofs of GF(2) configurations that
enable both; a configuration with one of the two, or neither, is
unchanged.** **Test:** `tests/test_rs_bit_opener.c`.

#### R26. GF(2) ring signature with opener: a public syndrome with pad bits set was accepted

**Releases:** 1.13.0. **Measured; tested.** Low: a second encoding of one
syndrome, which the opener's own check refuses.

`opener_s` is `ceil(p / 8)` bytes and only its low `p` bits are circuit
inputs, while all of it enters the Fiat-Shamir seed. Sign and verify took an
`opener_s` with a bit above `p` set: a second encoding of one syndrome,
which the opener's own verify refuses (measured on set 128_5: sign 0, verify
0, `voleith_rs_opener_shake_verify` -3). The GF(2^8) verifier already
refused it. Fixed in `voleith_rs_bit_pack_instance`, which sign and verify
both call. Test: `tests/test_rs_bit_opener.c`.

#### R27. GF(2^8) layout builders returned 0 for a circuit a failed allocation left short

**Releases:** in files that date from 1.4.0, 1.8.0 and 1.9.0; not traced
release by release. **Measured; tested.**

The builders are `voleith_rs_membership_build_circuit`,
`voleith_rs_build_circuit` and the two
`voleith_rs_chunk_cert_build_circuit*`; the witness packer then wrote past
its buffer. These builders call gadgets that return void, did not look at
the circuit's ok flag, and read the layout totals from the wire counts. When
a gadget's allocation failed, the layout came out smaller than the regions
the witness packer writes, which are sized by formula. Measured before the
fix:

| | Result |
|---|---|
| one allocation of a build failed: builder returned 0 with the circuit not ok | 18 of 23 (`voleith_rs_build_circuit`), 23 of 33 (membership, with revocation), 29 of 34 and 29 of 36 (chunk certificate) |
| `voleith_rs_sign`, every `realloc` failing from allocation k on | wrote up to 160 bytes past a heap block (`em_128f`, 23 of 26 values of k) and up to 120 bytes (`em_128f_v3`, 20 of 23), then returned an error |
| `voleith_rs_sign`, one allocation failed | no write past a block in 61 and 64 runs |
| `voleith_rs_verify` (membership only), every `realloc` failing from k on | no write past a block |

It takes an allocator that keeps failing, so memory exhaustion in the
signer's own process. The GF(2) twins did check. **Fix:** the four builders
refuse a circuit that is not ok before they compute the totals.
`tests/test_builder_alloc_fail.c` now sweeps them with one failed allocation
and with every allocation failing from the n-th on, and requires that a
build that returns 0 leaves the circuit ok.

#### R28. Syndrome constraint over committed syndrome wires: no proof of it verifies

**Releases:** 1.11.0 - 1.13.0. **Measured; tested.** A completeness defect,
not a soundness one.

The prover and the verifier take the `s` wires of a syndrome constraint as
known values, with no VOLE tag. Nothing refused an `s` that is committed.
Measured through Shipshape (`ASSERT_SYNDROME`, an honest prover, a
satisfying witness): with `s` on WITNESS wires, or the sum of a WITNESS and
an INSTANCE vector, the file parsed, the witness generator's self-check
passed, `voleith_gf8_prove` returned 0 and `voleith_gf8_verify` returned -1;
with `s` on INSTANCE wires, on constants, or on the sum of two INSTANCE
vectors, verify accepted. A completeness defect, not a soundness one.
**Fix:** the `s` wires must be public, meaning an instance wire, a constant,
or a gate with no VOLE slot whose operands are all public. The three circuit
validators refuse anything else (so prove and verify do), and the Shipshape
parser gives a type error at the statement (Shipshape specification 5.15,
rule S14). The forms measured above that verified before (instance wires,
constants, sums of instance vectors) are still accepted. Tests:
`tests/test_shipshape_adversarial.c`, `tests/test_circuit_validate_bit.c`,
`tests/test_syndrome_gf8.c`, `tests/test_syndrome_gf16.c`.

#### R29. Upfront evaluation of a syndrome constraint branched on the secret error positions

**Releases:** 1.11.0 - 1.13.0. **Measured; tested.** Prover side only.

Before it proves, the prover evaluates the circuit on the witness. For a
syndrome constraint that evaluation divided each secret index by `p`,
branched on its block and read the matrix at an offset derived from it. It
also recomputed every index for every syndrome bit, `p * t * idx_bits`
steps: measured on the loop alone, indexes already decoded, with
`t = p = 65,536` and `idx_bits = 1`, 16.7 s. The verifier was never
affected. **Fix:** one shared function (`proof/syndrome_eval.c`) for the
three evaluators. It places each index with a scan of the error vector under
a mask, then multiplies by the rows of `M` word by word, driven by the bits
of `M`, which are public; its work is about
`t * min(n0 * p, 2^idx_bits) / 64 + ones * p / 64` word operations, inside
what the Shipshape bound `MAX_SYNDROME_WORK` counts (`CHANGELOG.md`, 2.0.0,
"Added"). Measured on the function alone: the case above takes 0.0002 s, and
an opener-sized entry (`t` 134, `p` 12,323, dense `M`) 2.1 ms against 8.9
ms. It agrees with the bit-by-bit definition on the 80,000 cases of
`tests/test_syndrome_eval.c`, and two different supports execute the same
instruction sequence (gcc and clang). The evaluators can now fail on
allocation, which they report as -1 like their other errors; the self-check
of `voleith_shipshape_witness_gen` reports that as
`VOLEITH_SHIPSHAPE_WITGEN_ALLOC`. Two new `tools/ct_trace` workloads
(`bit_v3_syn`, `gf8_v3_syn`): before the change each found one diverging
site, the evaluator's loop (28 divergences); after it both witnesses execute
the same 17,014,196 and 26,669,546 instructions.

#### R32. Prover loops branched on secret bits

**Releases:** since 1.0.0 (the GF(2) transpose, multiplication by alpha and
evaluator), since 1.13.0 (the GF(2) opener packer). **Measured**
(instruction paths of two witnesses compared). No attack was built.

The prover's VOLE rows `V` are as secret as the witness: the verifier's `Q`
is `V + u * Delta` with `Delta` published, and the proof carries
`d = w + u`. These loops tested a secret bit with `if`, and the release
build (gcc 11.4, `-O3 -march=native`) compiles each test to a conditional
jump:

| Code | Secret bit |
|---|---|
| transpose of `V` (three provers) | every bit of `V` |
| multiplication by alpha in the sum of VOLE columns (three provers) | top bit of the running sum |
| AND-gate accumulation (GF(2) prover) | both input bits of every AND gate |
| syndrome factor setup (GF(2) prover) | bits of an opener support index |
| wire write (GF(2) evaluator) | the value of every wire |
| less-than check (three evaluators) | position of the first bit where the operands differ |
| opener support packer (GF(2) ring signature) | bits of the opener error positions |

Measured by running prove on two witnesses with every public input equal and
comparing the executed instruction paths. Points where the two paths part:
GF(2) on a 15-AND circuit, 10,126 in the transpose, 131 in the
multiplication by alpha, 58 in the evaluator's wire write, 31 in the AND
accumulation; GF(2^8), 10,756 and 104; GF(2^16), 10,506 and 118; the
less-than check of the GF(2) and of the GF(2^8) evaluator, 2 each for one
constraint. The only other differences are on published values: the bits of
`d`, and code that runs after `chall_3` is derived. No attack was built and
the effect on the total time of prove was not measured; a branch on a secret
is visible to an attacker who shares the machine (branch predictor, cache),
which is the case "What is claimed constant-time" in `docs/DESIGN.md` is
about, and that section stated that the control flow of prove depends on
public values only. **Fix:** a bit is merged in with a shift, or selects
through a mask (`voleith_ct_mask8`, new `core/ct_mask.h`, with the optimizer
barrier of the field code); the less-than checks read every bit pair. No
proof byte changes. The transpose is also faster on real input: 128 rows of
4,096 columns took 1.64 ms on random bits before (0.43 ms on zeros) and
takes 0.59 ms on any input now (x86_64 Sandy Bridge, same compiler, the loop
on its own). Eleven new dudect targets (`tools/dudect/targets_prover_ct.c`)
time the loops; the static ones are reached through
`proof/prover_ct_probe.h`, which only the dudect build compiles in. New tool
`tools/ct_trace` (opt-in, `-DVOLEITH_BUILD_CT_TRACE=ON`, x86_64 Linux) is
the path comparison above as a repeatable check: it records the program
counter of every instruction with the trap flag, compares two witnesses up
to the derivation of `chall_3`, and passes when the two records are equal.
On the fixed build all five workloads pass:

| Workload | Instructions, each witness | Divergences |
|---|---|---|
| GF(2), `em_128f`, 15 AND | 3,536,327 | 0 |
| GF(2), `em_128f_v3`, less-than, 11 AND | 19,176,471 | 0 |
| GF(2^8), `em_128f`, 3 MUL | 3,546,670 | 0 |
| GF(2^8), `em_128f_v3`, less-than, 1 MUL | 30,733,296 | 0 |
| GF(2^16), `em_128f`, 1 MUL | 3,548,260 | 0 |

A pass covers the path the workload takes, in that build; the tool sees
branches, not memory addresses. `docs/DESIGN.md` now claims these loops and
no longer claims prove as a whole; the syndrome check of the upfront
evaluator is listed there as not constant-time. Also written without a
branch, although the value is published: the bits of `d`.

#### R33. Secret buffers freed or left on the stack without a wipe

**Releases:** not traced release by release. **Measured; tested.** Reading
the residue needs a separate memory disclosure.

Measured on a GF(2) ring-signature sign (`em_128f_v3`, SHAKE128 tree,
nullifier and commitment): of 287 heap blocks freed during the call, 9 still
held the secret key, 4 the committed id and 4 its blinding; with the
designated opener, 5 held the key, 5 the id and 2 the packed support. Fixed,
each buffer wiped with `voleith_secure_zero` on every way out:

- the GF(2) Keccak and SHAKE witness path, which had no wipe at all
  (`circuits/keccak_circuit.c`, `keccak_sponge_circuit.c`,
  `node_hash_shake_bit.c`, `rs_opener_dem_shake_bit.c`): messages, sponge
  states, round temporaries;
- `proof/rs_bit.c`: the leaf, commitment and nullifier preimages, the
  non-membership record, the path nodes;
- `voleith_qs_compute_d` (`proof/prover.c`): the wire values of a small
  circuit, kept on the stack;
- `proof/gf16_prover.c`: the hash state and temporaries on the error exit,
  as on the success exit;
- the opener's KDF witness builders (`circuits/rs_opener_gf8_circuit.c`):
  the message blocks, which are the packed support;
- `voleith_rlnc_gf16_cert_build_witness`: the inverse of the secret matrix.
  It also inverted with the variable-time routine (identity against a
  pseudo-random 8 x 8 matrix: 21,815 against 78,039 instructions); it now
  calls `voleith_ec_matrix_invert_ct`, as the confidential builder does.

New test `tests/test_rs_bit_zeroize.c` (GNU ld hosts): it scans every block
freed during a sign for each secret, and the two builders; the sign with the
opener is `test_rs_bit_zeroize_opener`, labelled slow. The stack arrays of
the three QuickSilver provers are wiped where they were not: every array of
tags, embedded wire values or their products in the per-constraint functions
(norm and degree-7 S-box round pairs, less-than, syndrome fold, the Keccak
round-match chi steps, the block fold of the constraint hash), in
`voleith_qs_poly_mul`, and in the witness builders that had some left (AES
norm, Grostl norm and degree-7, the AES key-schedule witness, the Shipshape
norm solver). One heap buffer of the GF(2^8) prover (`gsrb`, the shifted
Grostl norm coefficients) was freed unwiped and is now wiped. Arrays of
public constants (embedded affine and MixColumns constants, round constants,
powers of the public hash keys) are not wiped.

Two things stayed on the stack after those wipes: the locals of the helpers
that do one field multiplication per call (a wipe there, 7 to 12 ns, would
be paid per multiplication, 19 ns in GF(2^128)), and copies the compiler
spills on its own, which no wipe of a named array reaches. Measured after
one serial proof, on the stack below the caller: 2.6 to 5.5 KB not zero, of
which 460 to 1,165 bytes change with the prover's seed. **Fix:** 64 KiB of
stack are wiped (`core/stack_scrub.c`, internal) below every public
`*_prove`, `*_prove_commit` and `*_prove_respond` before it returns, and
below every pool job of the prover on its worker (the VOLE commitment jobs
and the QuickSilver transpose, tag, accumulate and syndrome-fold jobs). The
deepest stack measured under a public prove function is 47.1 KiB (GF(2), a
syndrome constraint with 17 index bits on `em_256f_v3`). The size is the
compile-time macro `VOLEITH_STACK_SCRUB_BYTES`; 0 turns the wipe off. The
wipe needs `VOLEITH_SCRUB_STACK_NEED(size)` of stack (71,680 bytes with the
default), below the public function on the calling thread and below the job
on a pool worker, and touches it downward in steps of less than 2 KiB first,
so that a thread with less faults on its guard page and does not step over
it. A job that runs on the thread of a public prover function does not wipe:
its frames lie under that function's wipe. With one thread and no pool given
a prove has no pool, so all its jobs run on the calling thread and the prove
does one wipe; with a pool, each job a worker runs wipes that worker's stack
(32 jobs for the commitment of a proof on `em_128f`). Wipes per prove,
counted over all threads (GF(2) / GF(2^8) / GF(2^16)):

| Set | No options or one thread | Two threads | Eight threads | A caller's pool of one |
|---|---|---|---|---|
| `em_128f` | 1 / 1 / 1 | 35 / 39 / 37 | 41 / 45 / 43 | 33 / 33 / 33 |
| `em_256f` | 1 / 1 / 1 | 67 / 71 / 69 | 73 / 77 / 75 | 65 / 65 / 65 |
| `em_128f_v3` | 1 / 1 / 1 | 22 / 1 / 1 | 34 / 1 / 1 | 18 / 1 / 1 |
| `em_256f_v3` | 1 / 1 / 1 | 38 / 1 / 1 | 50 / 1 / 1 | 34 / 1 / 1 |

The call-used registers are cleared when a body returns and before each wipe
(`zero_call_used_regs`; x86-64 with gcc 11 or clang 15 and later, not
elsewhere). `voleith_rs_sign` and the two epoch sign functions wipe their
copy of the path, which holds the signer's leaf index, and
`voleith_vcrt_apply_wcrt` its accumulator (a lifted row of V or half of the
mask). Not covered: frames deeper than the size, and what
`core/stack_scrub.h` lists. The public witness builders and packers have a
wipe of their own ("Review passes after R35", below). New test
`tests/test_stack_scrub.c` (Linux, not under the sanitizers: it reads its
own dead stack): the nine public prover functions, the wipes of a prove
counted over all threads, the stack bound, and a control that holds for
every size from 8 KiB up.

**Tests:** `tests/test_rs_bit_zeroize.c`, `tests/test_stack_scrub.c`
(Linux).

#### R34. Ring-signature witness packers: the Merkle path walk selected on the signer's leaf index

**Releases:** since 1.8.0 (GF(2^8) membership packer), 1.13.0 (GF(2)).
**Measured.**

To build its witness the signer hashes its way from its leaf to the root; at
each level its node goes left or right of the sibling by one bit of the leaf
index, which is the signer's position in the ring. The four packers chose
the two inputs with `dir ? sib : current`. Measured with `tools/ct_trace`,
leaf index 0 against 5 and revocation leaf 1 against 2, everything else
equal: `voleith_rs_membership_pack_witness` (1.8.0) and
`voleith_rs_membership_bit_pack_witness` (1.13.0) each diverged at two
sites, a bit test and a conditional jump on the index in the membership walk
and in the revocation walk (4,334,665 against 4,334,669 and 260,984 against
260,988 instructions). In `voleith_rs_pack_witness` and
`voleith_rs_bit_pack_witness` the compiler had emitted conditional moves and
the two runs were equal, but the node hash still read its two halves from
addresses the bit chose. **Fix:** `voleith_ct_order_pair` (`core/ct_mask.h`)
writes the pair into one buffer under a mask and every walk hashes from
there; the buffer is wiped. The membership packers also wipe the running
node on their early error exits now. The witness bytes do not change. The
epoch walk of the GF(2) ring signature keeps its select: the epoch index is
public. Four new `tools/ct_trace` workloads (`rs_gf8_pack_witness`,
`rs_bit_pack_witness`, `rs_membership_gf8_pack_witness`,
`rs_membership_bit_pack_witness`).

#### R35. Designated opener: the first byte of a serialized opener tag was not checked

**Releases:** 1.11.0 - 1.13.0, GF(2^8). **Measured; tested.** Low.

A packed signature carries the opener tag `hash_id || s || tag_ct` in its
OPENER section. The proof binds `s` and `tag_ct`, and the configuration
fingerprint binds the opener set, whose KDF primitive `hash_id` names;
nothing bound the `hash_id` byte in the blob or the section's length.
Measured before the fix (set 128_5, one honest signature, the byte set to
each of its 256 values):

| Step | Accepted, of 256 |
|---|---|
| `voleith_rs_sig_unpack_init`, `_unpack_opener`, `_unpack_proof` | 256 |
| `voleith_rs_opener_argus_tag_parse` | 256 |
| `voleith_rs_verify` with `s` and `tag_ct` from the parsed tag | 256 |
| `voleith_rs_opener_verify` on the tag as received | 1 |

The signer, or anyone who relays the blob, could change the byte: the
signature still verified, and the opening check refused the tag as received
(`VOLEITH_RS_OPENER_EUNSUPPORTED`). `s` and `tag_ct` were intact, so an
opener that knows the set could restore the byte, and the library never
derives a key with a primitive other than the set's.

**Fix:** `voleith_rs_sig_unpack_init` (and `voleith_rs_sig_unpack`) reject a
blob whose OPENER section is not `1 + block_bytes + key_bytes` long, does
not start with the set's primitive id, or is present under a configuration
without the opener. `voleith_rs_opener_argus_tag_parse` returns
`VOLEITH_RS_OPENER_EUNSUPPORTED` for a tag whose first byte is not the set's
primitive id; a verifier that receives a bare tag takes `s` and `tag_ct`
through it. The format does not change: every blob the library writes reads
as before. **Tests:** `tests/test_rs_gf8.c` (`ser2` cases),
`tests/test_rs_opener_checks.c`.

### Defects of released versions fixed in 2.0.0 without a finding number

Found while the format and interface changes of 2.0.0 were made. Each is in
a released version. The table names them; the details follow it.

| Defect | Affected releases | Kind | Test |
|---|---|---|---|
| Circuit fingerprint did not cover every constraint table | before 2.0.0 | two circuits that differ only in an uncovered table had one fingerprint; no forged proof was built | `tests/test_circuit_fingerprint.c`, `tests/test_gf8_circuit_fingerprint.c`, `tests/test_gf16_circuit_fingerprint.c` |
| The circuit evaluators read past the syndrome matrix | 1.11.0 - 1.13.0 | out-of-bounds read, prover side (crash measured) | `tests/test_shipshape_raw_opcodes.c` (GF(2^8) only) |
| Circuit validation accepted two malformed side-table entries | 1.11.0 - 1.13.0; 1.12.0 - 1.13.0 | out-of-bounds index; C API only | none |
| A three-factor product was not refused on a v3 parameter set | 1.13.0 (v3 sets) | prove returned a proof that verify rejects; whether a false statement could be proved was not examined | `tests/test_gf8_norm_v3_reject.c` |
| Shipshape: no bound on calls or constraints that add no wire | 1.6.0 - 1.13.0 | availability (1,148-byte file: 25.5 s, 8,388,607 regions) | `tests/test_shipshape_adversarial.c` |
| Shipshape: the cost of name lookup grew with the square of the scope | 1.6.0 - 1.13.0 | availability, CPU only | `tests/test_shipshape_adversarial.c` |
| Shipshape: a subcircuit signature could repeat a name | 1.6.0 - 1.13.0 | a file whose second argument no statement could constrain parsed | `tests/test_shipshape_parser.c`, `tests/test_shipshape_adversarial.c` |
| Shipshape witness generation: choosing the regions to dispatch compared every pair | 1.6.0 - 1.13.0 | availability, proving side | `tests/test_shipshape_witgen_aes.c` |
| Shipshape: a `bit` subcircuit parameter accepted a `byte` wire | 1.6.0 - 1.13.0 | a missing check on files; gives a prover nothing on a file that passes a bit | `tests/test_shipshape_parser.c` |

#### Circuit fingerprint did not cover every constraint table

**Releases:** before 2.0.0.

The circuit fingerprint in the proof header absorbed the wire table and the
constraint list, and for GF(2^8) the two norm round-pair tables. It did not
absorb:

| Circuit type | Not absorbed |
|---|---|
| GF(2) | high-degree table, syndrome table |
| GF(2^8) | less-than, degree-7 S-box, AES degree-7 round-pair, Grostl degree-7 round-pair and syndrome tables |
| GF(2^16) | less-than table, syndrome table |
| all three | an opening degree declared with `*_circuit_set_max_qs_degree` |

Two circuits that differ only there had the same fingerprint, so the header
did not tell them apart. No forged proof was built, and whether another part
of a proof separates two such circuits was not examined.

**Fix:** the three fingerprints have new domain tags
(`voleith-circuit-cf-v2`, `voleith-gf8-circuit-cf-v2`,
`voleith-gf16-circuit-cf-v2`). The opening degree is absorbed, and every
constraint table is absorbed as a section with a tag byte and an entry
count, also when it is empty. The layouts are in the
`proof/*circuit_fingerprint.h` headers. Every circuit fingerprint changes,
and with it the `circuit_fp` field of every proof header and every Shipshape
registry body hash.

**Tests:** `tests/test_circuit_fingerprint.c`,
`tests/test_gf8_circuit_fingerprint.c`,
`tests/test_gf16_circuit_fingerprint.c`.

#### The circuit evaluators read past the syndrome matrix

**Releases:** 1.11.0 - 1.13.0. Prover side.

`voleith_circuit_eval`, `voleith_gf8_circuit_eval` and
`voleith_gf16_circuit_eval` evaluate a syndrome constraint
(`voleith_assert_syndrome_bit`, `voleith_gf8_assert_syndrome`,
`voleith_gf16_assert_syndrome`) by looking up, for each index `g` of the
witness, block `g / p` of the public matrix. For an index at or above
`n0 * p` there is no such block: the read ran past the circuit's copy of the
matrix, and with `n0 = 1`, where the circuit holds no matrix, it
dereferenced a null pointer. The provers run the evaluator on the witness,
so proving such a circuit with such a witness reached the read; measured on
GF(2^8) with `n0 = 1`, `p = 4`, index 6: the prover crashed. A circuit is
reached only if it holds a syndrome constraint and no constraint that fails
first for that index. The opener circuit (`voleith_rs_opener_syndrome_gf8`)
bounds every index with less-than constraints, which the evaluator checks
before the syndrome. **Fix:** an index at or above `n0 * p` adds nothing to
the syndrome, which is what the prover and verifier accumulators already
compute for it. **Test:** `tests/test_shipshape_raw_opcodes.c` (GF(2^8)
only).

#### Circuit validation accepted two malformed side-table entries

**Releases:** 1.11.0 - 1.13.0 for the first, 1.12.0 - 1.13.0 for the second.
C API only.

(1) A syndrome entry whose column count `n0 * p` does not fit in 32 bits:
the prover and the verifier compute that count in a `uint32_t` and size a
per-column table by it, then index the table by block and column, past its
end. Such a circuit holds a public matrix of about 512 MiB or more. (2) An
AES norm round-pair entry with a state shorter than 16 bytes: the circuit
evaluator indexes 16 bytes of the entry and of its stack buffers whatever
the entry says. No builder under `circuits/` and no Shipshape file makes
either entry; a caller of `voleith_*_assert_syndrome*` or
`voleith_gf8_assert_aes_norm_roundpair` could. **Fix:**
`voleith_circuit_validate`, `voleith_gf8_circuit_validate` and
`voleith_gf16_circuit_validate`, which prove and verify call first, refuse a
syndrome entry with `n0 * p` above 2^32 - 1, and
`voleith_gf8_circuit_validate` refuses an AES round-pair entry (norm or
degree-7) whose state is not 16 bytes. No test was added.

#### A three-factor product was not refused on a v3 parameter set

**Releases:** 1.13.0 (v3 sets).

The constraint of `voleith_gf8_assert_product3` is in value-form, like the
norm round pairs, and the v3 opening does not carry that form.
`voleith_gf8_prove` and `voleith_gf8_verify` refused a circuit with a norm
round pair on a v3 set, but not a circuit that holds the product without
one: prove returned a proof, and verify rejected it (measured on
`em_128f_v3`, `em_128s_v3` and `em_256f_v3`; on `em_128f` the same proof
verifies). Every circuit builder in the library emits the product together
with a round pair, so this was reachable only by calling
`voleith_gf8_assert_product3` directly. Whether a proof of a false statement
could be made this way was not examined.

**Fix:** on a v3 set, prove and verify return an error for a circuit with
any three-factor product (`proof/gf8_proof.c`).

**Test:** `tests/test_gf8_norm_v3_reject.c`.

#### Shipshape: no bound on calls or constraints that add no wire

**Releases:** 1.6.0 - 1.13.0. Availability.

The parser bounded wires, gates and inlining depth. A call to a `user/*`
subcircuit whose body adds no wire consumed none of those budgets, and each
call allocates a region record; a constraint consumed none either. So a
small file could keep the parser busy and allocating without limit: bodies
that call each other twice per level give 2^(k+1) - 1 calls at depth `k`,
and depth may be 63. Measured on the tree before the fix: a file of 1,148
bytes, depth 22, parsed for 25.5 s into 8,388,607 regions and no wire. A
vector assertion repeated in such bodies grows the constraint table the same
way. **Fix:** four new bounds, all `VOLEITH_SHIPSHAPE_ERR_LIMIT`; see
`CHANGELOG.md`, 2.0.0, "Added". `MAX_REGIONS` (2^20 call sites after
inlining) and `MAX_CONSTRAINTS` (2^28) bound the two counts above. Two more
cover what one call costs whatever its body adds. The text of a `user/*`
body is read again at each inlining (measured: 263 to 440 MiB/s), so the
region bound alone leaves 2^20 times the size of the largest body. And the
arguments of a call are held as lists of wire ids, 8 MiB for each argument
that is a whole 2^20-wire vector, with no bound on how many arguments one
line passes (measured: a file of 818 bytes with one call of 32 such
arguments, 282 MiB). `MAX_CALL_WIRES` (2^21) bounds the argument wires of
one call and `MAX_CALL_COST` (2^32) the argument wires and body bytes of all
calls. **Test:** `tests/test_shipshape_adversarial.c`.

#### Shipshape: the cost of name lookup grew with the square of the scope

**Releases:** 1.6.0 - 1.13.0. Availability, CPU time only.

The parser found a wire name by scanning the names of its scope, and a
`user/*` name by scanning the definitions, so `n` names cost about `n^2`
comparisons. CPU time only. It needed no call, so the bounds of the previous
entry did not cover it; the file size was the only bound. Measured on the
tree before the fix: a flat file of `n` constants and `n` statements, 20,000
in 6.1 s (0.8 MB), 40,000 in 27.2 s, 80,000 in 97.7 s (3.3 MB); `n` empty
definitions and `n` calls, 20,000 in 4.8 s (0.9 MB), 40,000 in 18.9 s (1.7
MB). **Fix:** each scope and the definition table have an ordered index (an
AVL tree), which takes at most about `1.44 log2(n)` comparisons per lookup
whatever names the file uses. No format rule changes. **Test:**
`tests/test_shipshape_adversarial.c`.

#### Shipshape: a subcircuit signature could repeat a name

**Releases:** 1.6.0 - 1.13.0.

The format requires every name to be defined once per scope (rule S1 of the
Shipshape specification), and the parser did not check the names of a
signature against each other. `subcircuit user/f (%x : byte, %x : byte)`
parsed, called or not; the body can name the first `%x` only, so the second
argument of every call was bound to nothing and no statement of the body
could constrain it. `-> (%y : byte, %y : byte)` parsed too, and gave both
outputs of a call the same wire. **Fix:** a name that appears twice in a
parameter list, or twice in an output list, is `VOLEITH_SHIPSHAPE_ERR_REDEF`
at the definition. This refuses files that 1.x accepted. An output may still
carry the name of a parameter (the output is then the argument); the spec
now says so (§6.1, rule S1; r11). **Tests:**
`tests/test_shipshape_parser.c`, `tests/test_shipshape_adversarial.c`.

#### Shipshape witness generation: choosing the regions to dispatch compared every pair of regions

**Releases:** 1.6.0 - 1.13.0. Availability, proving side.

With a witness backend registered (`voleith_shipshape_witgen_register*`),
the generator decided which dispatched regions lie inside another by
comparing each with every region. CPU time only, on the proving side only,
and nothing without a registered backend. Measured on the tree before the
fix, AES backends registered, a file of `n` calls of
`stdlib/crypto/aes/sbox`: 20,000 in 1.6 s, 40,000 in 6.6 s, 80,000 in 22.4
s, 160,000 in 192.1 s (6.1 MB); a file may hold 2^20 regions. **Fix:** one
pass over the regions and one over the witness slots, with the same regions
chosen. A dispatched region with no witness slot, or with a span outside the
witness array, is now left to the generic pass; the parser produces neither
for the entries that have a backend today. **Test:**
`tests/test_shipshape_witgen_aes.c`.

#### Shipshape: a `bit` subcircuit parameter accepted a `byte` wire

**Releases:** 1.6.0 - 1.13.0.

For a `user/*` call the parser checked the length of each argument and not
its type. A parameter declared `bit` was typed `bit` inside the body
whatever wire was passed, so a `MUX` in the body took a selector that
carried no booleanity constraint. The specification says a `MUX` selector is
always a constrained bit (§2.2); for a selector that reached the `MUX`
through a parameter, nothing enforced it. Only the author of a `.ship` file
can write this: it is a missing check on files, and it gives a prover
nothing on a file that passes a bit. The one file in this repository with a
`bit` parameter (`tests/data/shipshape/merkle_path_secret.ship`) passes it a
bit.

**Fix:** an argument bound to a `bit` or `bit[N]` parameter must be
`bit`-typed, `VOLEITH_SHIPSHAPE_ERR_TYPE` otherwise (Shipshape specification
§6.2, rule S5). A file that passed a `byte` there no longer parses: declare
the witness `bit`, or narrow the wire with `ASSERT_BIT` before the call.

**Test:** `tests/test_shipshape_parser.c`.

### Review passes after R35

After R35, the fixes above and the code around them were read again in four
passes made without the notes of the earlier work, and every public
function that handles a secret was classified and read (628 functions).
None of what these passes found is a way to make a verifier accept a false
statement. Listed here is what they found in code of a released version:
the table names the items and the details follow it. What they found in
code written for 2.0.0 (the stack wipe, the new tests, the new limits) was
corrected before the release and is not listed.

| Item | What, in released code | Evidence after the fix |
|---|---|---|
| Witness builders left key bytes on the stack; two path walks followed a secret index | spilled copies of keys below public witness builders; path walks of the secret-index chunk certificate (1.9.0 and later) and of three Shipshape witness backends (1.6.0 and later) selected on a bit of the secret index | `tests/test_stack_scrub.c`; `tools/ct_trace` workloads |
| Code that followed a secret position | the indexed-Merkle lookup scanned and compared on the signer's leaf (its time gave the gap of the public list that holds the leaf); sibling reads at an address the leaf index chose; the opener's verify left between its stages; the evaluators returned at the first violated constraint | `tests/test_secret_position.c`; nine `tools/ct_trace` workloads (table below) |
| Less-than and syndrome over wires that are not bits; relations the evaluators skipped; lengths and indexes without a bound | GF(2^8) and GF(2^16): the operand wires of a less-than and the index wires of a syndrome constraint must be bits by construction, which the library had left to the circuit's author; the GF(2) evaluator skipped the monomial and the round match; lengths near `SIZE_MAX`; indexes outside their tree | `tests/test_operand_bits.c`, `tests/test_length_bounds.c` |
| Arguments that were accepted and are refused now | table of thirteen below | `tests/test_argument_checks.c` |
| Two-phase verify, GF(2^8) and GF(2^16): a NULL parameter set was read before it was checked (1.12.0) | NULL dereference | `tests/test_two_phase_misuse.c` |
| GF(2) ring signature: the validator had no strength rule for the epoch hash (1.13.0) | caller-supplied hash only | `tests/test_rs_epoch_bit.c` |
| Opener syndrome: the range check of the support stopped at the first index out of range (1.11.0 - 1.13.0) | time of a refused call followed the position | `tests/test_rs_opener_checks.c` (the result is the same before and after) |
| Third review pass | lengths whose count wraps in the variable-leaf Hirose node hashes and the Grostl hash builders | `tests/test_length_bounds.c` |
| AS-Waksman router: a select on a secret bit could be compiled to a jump | on one build, the instruction path of the router followed bits derived from the secret permutation; depends on the compiler | `tools/ct_trace` workloads `perm_gf16_route`, `confrlnc_witness` |
| Fourth review pass | the GF(2^8) packer copied the key into the caller's buffer before it refused NULL records; witness sizes that do not fit a `size_t` of 32 bits | `tests/test_length_bounds.c` |

#### Witness builders left key bytes on the stack; two path walks followed a secret index

Found by a later review pass; none is a way to make a verifier accept a
false statement.

- **Public witness builders called on their own.** The builders wipe their
  named arrays, but a copy the compiler spills is no named array, and
  nothing wiped a builder's stack unless a prove followed on the same
  thread. Measured before the fix, in the 64 KiB below the caller after one
  call (8-byte windows of the key, or of the AES round keys made from it):

  | Call | Key | Round keys |
  |---|---|---|
  | `voleith_aes128_norm_gf8_build_witness` | 0 | 8 |
  | `voleith_aes128_d7_gf8_build_witness` | 1 | 0 |
  | `voleith_aes_cmac_norm_gf8_build_witness` | 0 | 9 |
  | `voleith_kdf_ctr_cmac_norm_gf8_build_witness` | 0 | 8 |
  | `voleith_keccak_sponge_build_witness` (SHAKE128, secret message) | 1 | - |

  A sign call was not affected: the prove that follows wipes the region.
  **Fix:** each public function that builds or packs a witness from a
  secret, or derives a value from one (the AES, CMAC, KDF, Grostl, Keccak
  and RLNC witness builders, among them the AES builders that take round
  keys and the `solve_pair` functions; the four ring-signature packers, the
  chunk-certificate builders, the leaf hashes, `voleith_rs_bit_nullifier`,
  `voleith_rs_bit_commitment`, `voleith_rs_claim_produce`, the two epoch key
  derivations, the opener's seal, syndrome, KDF and keystream functions,
  `voleith_shipshape_witness_gen`, and the six evaluator functions
  `*_circuit_eval` and `*_circuit_check_constraints`), now runs its body in
  a frame of its own and wipes `VOLEITH_BUILDER_SCRUB_BYTES` (16 KiB; 0
  turns it off; the wipe needs 18,432 bytes of stack) below that frame on
  the way out. When one builder calls another only the outermost wipes, so a
  packer pays once (`core/stack_scrub.h`). The deepest stack measured under
  one of them is 7.5 KiB (`voleith_rs_opener_seal`, 7,688 bytes). Helper
  arrays under five names, at seven places, that had no wipe got one
  (`circuits/grostl_gf8_internal.h`, `aes_cmac_gf8_internal.h`,
  `node_hash_aes_gf8_internal.h`). Not covered: a node-hash function called
  through its vtable by the application, the ring and tree builders, and the
  confidential-RLNC key functions (`voleith_confrlnc_permute`,
  `voleith_perm_gf16_route`, `voleith_ec_matrix_invert_ct`), where a wipe
  per call would cost more than the call. **Test:**
  `tests/test_stack_scrub.c` (the five calls above).

- **Secret-index chunk certificate (1.9.0 and later) and the Shipshape path
  backends (1.6.0 and later).**
  `voleith_rs_chunk_cert_build_witness_secret_dir` and the witness backends
  of `merkle/path_secret`, `ring_sig/v1` and
  `indexed_merkle/nonmember_secret` ordered each node pair with a select on
  a bit of the secret index, as the ring-signature packers did (R34). The
  built code read the two hash inputs from addresses that bit chose (no
  branch in the builds looked at). Now `voleith_ct_order_pair`. New workload
  `rs_chunk_cert_witness_secret`.
- **`voleith_rs_bit_pack_witness` accepted a leaf index outside the tree**
  and packed the witness of the index modulo the tree size; the other three
  packers refused. It returns -1 now. Test: `tests/test_rs_bit_opener.c`.
- `voleith_rs_pack_witness` wipes its two hash buffers on three early
  returns that skipped the wipe (a missing id, blinding or support with the
  epoch module on), and the indexed-tree helper wipes its node buffer on its
  early return.

#### Code that followed a secret position

Found by a review of every function that handles a secret (628 public
functions classified in six groups, each group with its own trace
workloads). No key, seed or witness value was found to decide a branch, a
loop count, an address or a length on a valid input. What was found concerns
a secret position, or an input that fails; none is a way to make a verifier
accept a false statement.

- **`voleith_imt_vt_lookup_nonmember` scanned and compared on its target.**
  For a revocation list the target is the signer's own leaf. The scan left
  at the first record that straddles it, and the compare returned at the
  first byte that differs, so the time of the call said which gap of the
  public list holds the signer's leaf: the anonymity set dropped from the
  ring to the members whose leaf lies in that gap. Now one pass reads every
  record in full with compares that read every byte (`voleith_ct_lsb_lt`,
  `voleith_ct_lsb_eq` in `core/ct_mask.h`) and keeps the result as masks. A
  target that is refused (a member, or one no record covers) still returns
  before the tree is hashed.
- **`voleith_merkle_vt_compute_path` and
  `voleith_merkle_bit_vt_compute_path` read each sibling at an address the
  leaf index chose.** The index is the secret of a ring signature and of a
  secret-index chunk certificate (`voleith_rs_tree_sibling_path` calls the
  first). Each sibling is now selected under a mask out of the whole level
  (`voleith_ct_select_node`). The trace does not see addresses: this one
  rests on source review.
- **`voleith_rs_opener_argus_verify` and `voleith_rs_opener_shake_verify`
  left between their stages**, so the time of a call gave the status that
  `rs_opener_gf8.h` says must not become an openability oracle. The stages
  always run now and the status is selected at the end; the statuses are the
  ones returned before (ESYNDROME when both checks fail), with one
  exception: a tag whose `hash_id` this build does not have gives
  EUNSUPPORTED also when its syndrome does not match (it gave ESYNDROME). A
  malformed argument still returns at once.
- **The three evaluators returned at the first constraint a witness
  violates** (`voleith_circuit_check_constraints`,
  `voleith_gf8_circuit_check_constraints`,
  `voleith_gf16_circuit_check_constraints`; in the GF(2^8) S-box entries
  also at the first state byte). They check every constraint and OR the
  failures; the result is unchanged.

Instructions of the whole call for the two secrets of each new
`tools/ct_trace` workload, on the build before the fix and on the fixed
build:

| Workload | Two secrets | Before the fix | Fixed |
|---|---|---|---|
| `imt_lookup_gap` | target in the gap of record 0 / record 6 of 8 | 20,898 / 21,012 | 24,077 / 24,077 |
| `imt_lookup_byte` | same gap, differs from the record in the top / the bottom byte | 20,955 / 21,255 | 24,077 / 24,077 |
| `opener_verify_argus` | right support (OK) / another support (ESYNDROME) | 1,107,557 / 1,085,305 | 1,107,571 / 1,107,571 |
| `opener_verify_shake` | the same | 1,116,949 / 1,085,219 | 1,116,962 / 1,116,962 |
| `eval_fail_bit` | first / last of 16 zero constraints violated | 711 / 921 | 937 / 937 |
| `eval_fail_gf8` | the same | 409 / 634 | 689 / 689 |
| `eval_fail_gf16` | the same | 405 / 645 | 675 / 675 |
| `merkle_path` | leaf index 0 / 7 of 8 | 4,947 / 4,947 | 5,478 / 5,478 |
| `merkle_bit_path` | the same | 144,782 / 144,782 | 145,224 / 145,224 |

The first seven differ before the fix and are equal after it, with no
divergence in the records. The two path workloads are equal before and
after, because the difference was an address, which the trace does not see;
in the fixed build the sibling is read with a scan of the level under a mask
(disassembly of `voleith_merkle_vt_compute_path`). Results of the rewritten
code against plain references: `tests/test_secret_position.c`.

- Not changed, and said in the headers instead: the secret-index retriever
  (`erasure/rs_retriever.h`) does not protect its own timing.
  `voleith_rs_recover_index` stops at the candidate that reaches the root,
  and the duplicate check and the decode depend on the indexes held. Index
  secrecy there is aimed at the network, not at the rebuilder
  (`docs/ERASURE_CODES_DESIGN.md`, section 6.8).
- `voleith_gf128_eq`, `voleith_gf192_eq` and `voleith_gf256_eq` read every
  limb (they stopped at the first that differs; only tests call them).
  `voleith_gf8_mul_matrix` no longer branches on its operand, which is
  public in every use.

#### Less-than and syndrome over wires that are not bits; relations the evaluators skipped; lengths and indexes without a bound

Found by the review before the 2.0.0 release. The first item is a soundness
condition the library left to the circuit's author; the others gave a wrong
result or a crash for arguments no in-tree caller passes.

- **GF(2^8) and GF(2^16): the operands of a less-than entry and the index
  wires of a syndrome entry must be bits by construction.** A wire of these
  circuits carries a field element, the two relations hold over 0 and 1
  only, and the builders took any wire: a circuit that passed a bare witness
  wire proved a statement about values its author did not constrain.
  `voleith_gf8_circuit_validate` and `voleith_gf16_circuit_validate`, and so
  prove and verify, now refuse an operand wire that is not a constant 0 or
  1, a linear map with row 0 only, a wire `w` with
  `assert_product(c, w, w, w)`, or the output of an XOR, MUL or SQUARE gate
  over such wires (XOR with a constant 0 or 1 included). A witness or
  instance wire is a bit only with the product constraint. The rule is a
  sufficient condition, not a decision procedure: a wire that is a bit for
  another reason is refused. Every circuit the library builds passes
  (measured: the four ring signatures with the opener, 2,736 to 13,311
  operand wires each, and the 18 Shipshape files of the tests, the examples
  and the fuzz corpus, 3 of which have such an entry); the Shipshape
  parser's bit type has the same sources as the rule. **A circuit built by
  hand with `voleith_gf8_assert_lt`, `voleith_gf16_assert_lt` or the two
  `assert_syndrome` builders over bare witness wires is refused until each
  such wire gets `assert_product(c, w, w, w)`**; that adds no VOLE slot and
  changes the circuit's fingerprint.
- **The same validators bound a less-than width** at `VOLEITH_QS_D_MAX - 1`,
  as the GF(2) validator did. Width 32 validated and prove refused it for
  its degree.
- **GF(2^8) and GF(2^16) evaluators: a value other than 0 or 1 on a
  less-than operand wire or a syndrome index wire does not hold.** They read
  bit 0 of such a wire, the prover and the verifier use the whole value. The
  check is ORed into the result without a branch on the value.
- **GF(2) evaluator: the monomial and the Keccak round match are
  evaluated.** `voleith_circuit_eval` skipped both high-degree relations, so
  a witness that violated one evaluated to 1 and `voleith_prove` returned a
  proof (measured before the fix: a proof for a monomial of three 1 bits;
  one changed bit in any of the five states of a Keccak permutation
  evaluated to 1). The round match is evaluated as six clear Keccak rounds
  from the first state; a copy of that code agrees with
  `voleith_keccak_f1600_perm_build_witness` on 12 segments and reports 408
  of 408 altered ones. The prover refuses such a witness now
  (`tests/test_qs_alloc_fail_bit.c`).
- **Lengths that wrapped.** A KDF output length near `SIZE_MAX` (GF(2): in
  bits) gave a block count of 0: nothing was built and the call reported
  success; the three builders and the two witness builders refuse it, and a
  block count above the 32-bit counter of SP 800-108 (that last refusal has
  no test). `voleith_rs_opener_dem_shake_bit` with a message of 2^(N-3)
  bytes built the hash of the prefix without the support; it, its state
  builder and its size function refuse lengths whose bit count wraps.
  `voleith_rs_bit_config_validate` and `voleith_rs_membership_bit_validate`
  had no ceiling on the key, scope and commitment widths, which the builders
  multiply by eight (the review measured `sk_bytes = 2^61 + 16`: validated,
  and a circuit of 1,649 witness bytes built): new ceilings
  `VOLEITH_RS_MEMBERSHIP_BIT_SK_MAX_BYTES` and
  `VOLEITH_RS_BIT_FIELD_MAX_BYTES`, 256 bytes each. A width between 257
  bytes and the wrap worked before and is refused now; no test, example or
  tool of the tree uses one above 64 bytes.
- **Crashes on lengths near `SIZE_MAX`**:
  `voleith_rs_opener_dem_grostl256_d7_gf8`,
  `voleith_rs_opener_kdf_grostl256_d7_build_witness`, and the leaf functions
  of the SHAKE and SHA-3 node hashes (circuit, witness, hash). Each refuses
  the length before the arithmetic.
- **The composable packers range-check every index.**
  `voleith_rs_pack_witness` and `voleith_rs_bit_pack_witness` took a
  revocation or spent-set neighbour index outside its tree and packed the
  witness of the index modulo the tree size. Such an index is refused. The
  GF(2) packer also tests the epoch index against the epoch tree, as the
  GF(2^8) one did, and its refusals of an index (the leaf index included)
  now come before the key, attributes, id and randomness are copied into the
  caller's buffer.
- **`voleith_rs_leaf_gf8_build_circuit` refuses an empty preimage**
  (`sk_bytes` and `attr_total_bytes` both 0).
- **`voleith_vc_params_init` takes the tuples of the named sets only.** It
  checked ranges, so a direct caller could commit on a tuple no parameter
  set has (the review measured lambda 256, tau 62, w_grind 8, T_open 1:
  accepted, and `voleith_commit` ran on it). It now refuses a
  `(lambda, tau, w_grind, T_open)` that is not one of the nine tuples of the
  twelve named sets, as `voleith_params_validate` does one layer up. The
  unit tests of the commitment and VOLE layers ran on two small tuples,
  `(128, 16, 120, 24)` and `(256, 4, 252, 8)`; they run on EM-128f and
  EM-256f now (`tests/test_vc.c`, `test_convert.c`, `test_voleith.c`; the
  three converter tests and the first decoding test are rewritten for
  vectors of 256 and 128 leaves). `voleith_bavc_commit`, `voleith_bavc_open`
  and `voleith_bavc_reconstruct_ex` return -1 for a struct that is not what
  the initializer makes (new `voleith_vc_params_is_named`), so a struct
  filled by hand does not pass either. All of these are in the internal
  headers of `vole/`. The layer does not know a v2 set from a v3 set
  (`vole/vc.h` says so).
- **The opener's syndrome gadget checks its index width.**
  `voleith_rs_opener_syndrome_gf8` wrote `n = n0 * p` into the circuit as
  `idx_bits` constant bits without a test: a width too small for `n` gave a
  truncated bound (an honest support could then be refused; no index outside
  the code was accepted), a product above 32 bits wrapped, and a width above
  32 shifted by more than the type allows. All three are refused. The named
  opener sets are not affected.
- **`voleith_rs_opener_kdf_aesdm_d7_build_witness` returns `int`** and
  refuses a NULL argument and an empty support, as the circuit twin and the
  Grostl form do; the packer checks it. (Internal header.)
- **The six GF(2^8) Merkle path builders refuse a NULL node hash**
  (`voleith_merkle_vt_gf8_path_circuit`, `_path_circuit_secret_dir`, the two
  `_path_from_leaf_node_*` and the two indexed non-membership builders);
  they read it first and crashed.
- **Depth 0 of a Merkle path is stated, not changed.** The path builders of
  both fields take `depth == 0` as the tree of one leaf: no inode is added,
  and the `path_from_leaf_node` entries add nothing and give the leaf wires
  back as the root. The one-chunk dataset of the erasure layer relies on it
  (`tests/test_erasure_rs_chunk_cert_circuit.c`), so it stays; the headers
  `circuits/merkle_vt_gf8_circuit.h` and `merkle_bit_vt_circuit.h` now say
  so, and that a caller for whom one leaf is no valid statement refuses it
  itself, as the ring-signature validators do.
- **Tests:** `tests/test_operand_bits.c`, `tests/test_length_bounds.c`,
  `tests/test_params_reject.c`.

#### Arguments that were accepted and are refused now

Found by the review before the 2.0.0 release; none is a way to make a
verifier accept a false statement. Test for all of them unless one is named:
`tests/test_argument_checks.c` (each refusal next to an accepted control).

| Function | Before | Now |
|---|---|---|
| `voleith_gf8_circuit_eval`, `voleith_gf16_circuit_eval` (and `*_check_constraints`) | read bit 0 of a syndrome wire: a public syndrome value `0x02` or `0x03` passed as that bit, prove returned 0, verify -1 | a syndrome wire value other than 0 or 1: the entry does not hold |
| `voleith_gf8_circuit_validate`, `voleith_gf16_circuit_validate` | no bound on a syndrome entry's index width (the GF(2) validator had it); with 34 bits the evaluators gave the opposite verdict, and prove and verify refused the degree | -1 above `VOLEITH_QS_D_MAX - 1` = 31; also -1 for an entry with matrix bytes and no matrix, and the offsets are compared without a sum that can wrap (these two have no test: the builders cannot make such an entry) |
| `voleith_rs_sign` (GF(2^8)) | signed with a public syndrome whose pad bits were set; `voleith_rs_verify` refused that syndrome, so no verifier accepted the signature | -1, as the GF(2) sign. **Test:** `tests/test_rs_opener_compose_gf8.c` |
| `voleith_rs_bit_config_validate` | attribute widths `{SIZE_MAX - 3, 4}` validated (the sum wrapped) and the circuit builder crashed; the two commitment lengths were added without a guard | -1 for both |
| `voleith_commit_blob_size`, `voleith_gf8_commit_blob_size`, `voleith_gf16_commit_blob_size` | NULL dereference on a NULL argument | 0 |
| `voleith_rs_bit_pack_witness` | returned 0 when a step after the commitment or nullifier step failed (measured: 1,713 of 4,202 witness bytes not written) | -1 |
| `voleith_kdf_ctr_cmac_norm_gf8_build_witness`, `..._d7_...` | a NULL fixed input with a length built a witness from unset memory and returned 0; a length near `SIZE_MAX` wrapped a sum and crashed | -1, with the limits of the circuit builder |
| `voleith_kdf_ctr_cmac_circuit`, `voleith_kdf_ctr_cmac_norm_gf8_circuit`, `..._d7_...` and the two witness builders | an output of 0 bytes built nothing and reported success; GF(2): an output of 4 bits built one CMAC and gave 4 of its bits | circuit failed (GF(2)) / -1 (GF(2^8)) |
| `voleith_assert_in_range_gf8`, `voleith_assert_in_range_bit` | width 0 asserted two constants and no relation | circuit failed |
| `voleith_rlnc_gf16_membership_circuit`, `voleith_rlnc_gf16_coded_vector_circuit`, `voleith_rlnc_gf16_membership_secret_circuit` | `k = 0` asserted `y = 0` and bound no source | circuit failed |
| `voleith_rs_opener_dem_aesdm_d7_gf8`, `voleith_rs_opener_dem_grostl256_d7_gf8`, `voleith_rs_opener_kdf_grostl256_d7_build_witness` | an empty support made the key the public `ds_iv` (or a hash of it). The library's own caller passes the set's length | -1 |
| `voleith_merkle_vt_gf8_indexed_nonmember_circuit`, its `_secret_dir` twin, `voleith_indexed_merkle_bit_vt_nonmember_circuit` and twin | a target width of 2^63 wrapped `2 * target + index` under the limit and the copy loops ran (crash) | -1 |
| `voleith_keccak_sponge_circuit`, `voleith_keccak_sponge_build_witness`, `voleith_keccak_sponge_perms` | any output length for a SHA-3 function, against the header: SHA3-256 with 512 bits built | see `CHANGELOG.md`, 2.0.0, "Changed" |

`voleith_rs_opener_dem_shake_bit_build_states` refuses `id_len == 0` by its
own test, as the circuit builder does (it returned 0 before). **Test:**
`tests/test_builder_alloc_fail.c`, which also covers `t == 0` and
`idx_bits == 0`.

#### Two-phase verify, GF(2^8) and GF(2^16): a NULL parameter set was read before it was checked

**Releases:** since 1.12.0.

`voleith_gf8_verify_reconstruct` and `voleith_gf16_verify_reconstruct` sized
their thread pool from `params->tau` when the options asked for more than
one thread and gave no pool, ahead of the argument checks. A NULL `params`
is now refused first. **Test:** `tests/test_two_phase_misuse.c`.

#### GF(2) ring signature: the validator had no strength rule for the epoch hash

**Releases:** 1.13.0.

`voleith_rs_bit_config_validate` checked that the epoch hash has the tree
hash's node width and not that its `cr_bits` is at least the tree hash's,
which the GF(2^8) validator does check. Every GF(2) node hash in the library
has one strength for its width, so only a caller-supplied hash could be
weaker. The rule is now enforced. **Test:** `tests/test_rs_epoch_bit.c`.

#### Opener syndrome: the range check of the support stopped at the first index out of range

**Releases:** 1.11.0 - 1.13.0.

`voleith_rs_opener_argus_syndrome` tested the `t` indexes one by one and
returned at the first one that is `n` or more, so for a support the call
refuses, its time followed the position of that index. A support made by the
library's sampler is always in range and never took the early return. All
`t` indexes are now tested and the results ORed.
`tests/test_rs_opener_checks.c` checks the refusal at the first place, the
last and every place; the result is the same before and after, so no test
shows the change itself.

#### Third review pass

It found no way to make a verifier accept a false statement, no named
configuration that is refused and no branch on a secret. Changed after it,
in code of released versions:

- **Lengths whose count wraps, in functions next to the ones fixed above.**
  The variable-leaf Hirose node hashes (`voleith_node_hash_hirose_norm`,
  `_d7`) count `(len + 16) / 16` iterations: for a leaf length above
  `SIZE_MAX - 16` the count was 0, the witness builder and the hash returned
  success and the circuit stayed valid with no wire added. The public Grostl
  hash builders (`voleith_grostl{256,512}_{norm,d7}_gf8_circuit`,
  `_build_witness`, `_witness_bytes`) count `(len + 9 + B - 1) / B` blocks
  the same way (measured by the review: `voleith_grostl256_norm_gf8_circuit`
  with `SIZE_MAX - 71` bytes added 480 witness wires, the output transform
  alone, and the circuit was valid). Such a length is refused: the circuit
  is marked failed, the witness builder returns -1 or writes nothing, the
  size function returns 0 (the Hirose one returned 0 for these lengths
  before: a count of 0 times the bytes of an iteration). No Shipshape file
  reaches it (the registry bounds the length at 1,048,576).
- **The KDF witness builders make their two allocations before the key is
  copied,** so a failed call writes nothing, as the header of the norm one
  said.
- **`voleith_rs_bit_nullifier` and `voleith_rs_bit_commitment` validate the
  configuration** and return -1 without their module, as the GF(2^8) twins
  do. They summed two widths of a configuration nobody had checked.
- **`voleith_rs_bit_pack_witness`** tests the records of the revocation and
  spent-set modules for NULL with its other arguments, before the first copy
  into the caller's buffer (the key was in the buffer of such a refused
  call).
- **The GF(2^8) indexed Merkle builders refuse a width of 0.** With both
  widths 0 the record array had no element, which C11 leaves undefined; with
  a target width of 0 the two comparisons compared nothing. An index width
  of 0 with a target built a defined record and real comparisons; it is
  refused because the header requires both widths above 0, as it did before.
- **Texts.** The epoch files said "public node" in several places; the two
  `*_epoch_path` functions say that the siblings they return identify the
  signer. `erasure/rlnc_confidential.h` no longer says "the whole secret-key
  path is constant-time" above its own paragraph on the redraw.
  `docs/CIRCUIT_DESIGN.md` has a note on siblings next to "L as IV": a
  sibling in a membership proof is a witness value that nothing opens, so at
  a level where the path node is the right child the prover chooses the
  chaining value of the Hirose inner node.

#### AS-Waksman router: a select on a secret bit could be compiled to a jump

`ct_sel_sz` in `circuits/permutation_gf16_circuit.c` made its mask from the
bit without the optimisation barrier that the other masks of the file have.
On one build the tracer found a conditional jump at the select
(`perm_gf16_route`: 26 divergences at one site; `confrlnc_witness`: 16 at
the same site): there the instruction path of `voleith_perm_gf16_route`, and
of the confidential-RLNC witness builder that calls it, followed bits
derived from the secret permutation. It depends on the compiler: on another
build (gcc 11.4) both workloads pass, and the source compiled with gcc 11.4
and clang 14 under sixteen option sets has no jump at a select. The mask
goes through the barrier now. The helper is as old as the router; the two
workloads that found it are new in 2.0.0, and no workload reached the router
before them. With the change both workloads pass on the build that had the
jump.

#### Fourth review pass

It found no way to make a verifier accept a false statement, no named
configuration that is refused and no branch on a secret. Changed after it,
in code of released versions:

- **`voleith_rs_pack_witness` tests the records of the revocation and
  spent-set modules for NULL with its other arguments,** before the first
  copy into the caller's buffer, as the GF(2) packer does (measured by the
  review: the 16 key bytes were in the buffer of such a refused call).
- **Witness sizes that do not fit a `size_t`.** The KDF size functions did
  not guard the products `n * calls` and `calls * inv_per_call`, and the
  variable-leaf Hirose size not `n_iter * stride`. With a `size_t` of 32
  bits the product wraps for lengths the builders accept (worked from the
  constants, not run on such a build: a norm AES-128 KDF output from
  6,607,633 bytes with the longest fixed input, a norm Hirose leaf from
  177,112,048 bytes); with 64 bits only the Hirose one, from about 2^59
  bytes. The size is 0 then, and
  `voleith_kdf_ctr_cmac_{norm,d7}_gf8_build_witness` and the Hirose
  `leaf_build_witness` return -1 before they write
  (`tests/test_length_bounds.c`).
- **Two masks of `perm_is_valid_ct` (`erasure/rlnc_confidential.c`) go
  through the optimisation barrier,** as every other mask of the file and as
  the router's twin of the function. They were built the way the router's
  select was. Both have the same value for every valid key, and the build
  examined has no jump at either.
- **Recorded, not changed.** `voleith_vole_commit_crt_ex` and
  `voleith_vole_reconstruct_crt_ex` compute `1 << k` from the parameter
  struct before the commitment call refuses a struct that is not the
  initializer's: for a hand-filled `k` of 64 or more that shift is
  undefined, though its value is not used.

## 5. Leaks that match the specification

This section answers two questions: does any leak exist even where voleith
does what FAEST specifies, and if so, does FAEST have it too?

| Finding | voleith matches FAEST? | Is it a leak in voleith? | Is it a leak in FAEST? |
|---|---|---|---|
| S7 deterministic proving | Yes (`rho = 0` is permitted) | Yes, for a guessable witness; 2.0.0 requires a seed below lambda bits and offers one above | No |
| S8 v3 label offset | No longer: 2.0.0 commits a derived secret prefix ahead of the witness (`docs/FS_HASH_INPUTS.md` D6), so the offset is a uniform secret for every circuit | No: closed in 2.0.0 by the prefix (was: a leak if the first lambda witness bits were known) | No |
| S9 on v2 sets | Yes (FAEST v2) | No known leak | Same property; changed in FAEST v3 |
| N4 long v3 witnesses | Yes (algorithms as written); 2.0.0 adds a length limit | Not a leak; soundness margin, closed in 2.0.0 by the limit | No |

The common cause of S7 and S8: FAEST is a signature scheme with one
statement. Its secret is a lambda-bit key that its own key generation draws
uniformly at random, and that key is the first lambda bits of the witness.
Three parts of FAEST lean on that:

1. `H_3(sk || mu || rho)` is unpredictable because `sk` is.
2. Deterministic signing is safe because `sk` has lambda bits of entropy.
3. In v3, the label offset is secret because the first lambda witness bits
   are `sk`.

voleith replaces "the key" with "whatever the caller's circuit commits".
None of the three then holds automatically. S1 was the first of these to
fail, and it failed completely because the generalised derivation dropped
the secret altogether. S7 and S8 are the same assumption failing more
quietly.

Every other finding (S1, S3, S4, S5, N1, N2, N3, N5, N8, and R1 - R35) is a
place where voleith does *not* do what FAEST specifies, adds something
FAEST does not have, or is an implementation defect. None of them is a
weakness in FAEST.

## 6. Properties inherited from FAEST

These are not findings. They are assumptions voleith takes on by following
FAEST, listed so they are not mistaken for implementation choices.

- **Leaf commitment.** voleith uses the FAEST-EM leaf commitment
  (`com = PRG(seed; 2*lambda)`) for every parameter set. The specification
  describes its binding as resting on "a slightly non-standard assumption":
  that no two lambda-bit seeds give the same 2*lambda-bit AES-CTR output.
- **Deterministic signing** models `H_3` as a random oracle.
- **v3 maturity.** The v3 specification is dated 1 September 2026. Its
  consistency check has a new security proof because the earlier one "was
  shown to be broken". v3 is less studied than v2.
- **NIST assessment** covers FAEST v2's proof of AES. voleith's other
  circuits and its v3 use are outside it.

## 7. Checked and found to match

| Component | v2 | v3 |
|---|---|---|
| Parameter sets (`tau`, `w_grind`, `T_open`) | Six EM sets match table 3.2 | Six EM sets match table 3.2 |
| Tree commit; open threshold `n_h - 2*tau + 1 > T_open`; reconstruct; trailing-zero check | Match figures 5.4, 5.5 | Same code |
| Leaf positions; PRG; tweaks (`alpha`, `i + L - 1`, `i + 2^31`) | Match | Match |
| ConvertToVOLE; corrections `c_i`; zero padding of unused columns; challenge decoding | Match figures 5.6 - 5.9 | Match, witness rows only |
| VOLE hash arithmetic | Matches figure 4.4 when given the right lengths | Matches figure 4.4 and section 4.2.3, including the key order (2.0.0, SEC-10) |
| Mask top bits (`PRG(r, iv, 2^31 - 1)`), labels, `H_5`, `cmult`, `Delta` | n/a | Match figures 6.2, 6.3 |
| ZK hash; grinding check; order of verify steps; final challenge comparison | Match figures 6.23, 7.3 | Match figure 8.3 |
| Bit constraint on every committed bit | n/a | Present in all three provers |
| Hash inputs | `docs/FS_HASH_INPUTS.md` | Same; S9 closed (v3 binds `mu` in `iv`) |

## 8. Review coverage and limits

When this document was first written the areas in the left column were
listed as not reviewed. They have been reviewed since:

| Area | Review step | Findings |
|---|---|---|
| Constraint correctness of the circuits; gate-by-gate accumulation in the three provers and verifiers; the v3 precomputed tables against FAEST v3.0 Appendix B; the GF(2^16) prover in full | REV-1 | R1 - R7 |
| Ring-signature, opener, erasure and RLNC layers; binding of the verifier's inputs; proof and circuit parsers | REV-2 | R8, R9, R11, R13, R14 |
| Two-phase contexts: reuse, another circuit or instance at respond | REV-3 | R15, R16 |
| VOLE-in-the-head core; verifiers on malformed proof bytes (a fuzz harness per field for the raw verifiers) | REV-4 | R17 |
| Error paths: allocation-failure sweeps, zeroization, threads | REV-5 | R18 - R20 |
| Secret-dependent timing above the primitives | REV-6 | R21, R22 |
| Zero-knowledge and anonymity; deterministic proving and faults | REV-7 | none; documentation |
| Hash-strength requirements per tree; epoch state; opener reaction attacks | REV-8 | R23 |
| Soundness error of the library's own constructions | REV-9 | none; documentation |
| Shipshape registry builders and the rest of the parser | REV-10 | none in released code |
| The fixes of R1 - R24, read again without the notes of the earlier work | first pass | R25 - R29, R31 - R33 |
| The later fixes, three more such passes; every public function that handles a secret (628 classified) | passes two to four | section 4, "Review passes after R35" |

Limits:

- **No independent third-party audit** has been made of this library.
- **Timing.** The claims and their limits are in `docs/DESIGN.md`, "What is
  claimed constant-time". They rest on source review and on two tools that
  the builder of the library runs on the build in use: the dudect harness
  (`tools/dudect/`) and `tools/ct_trace`, which compares the instruction
  paths of two secrets on x86_64 Linux and sees branches, not memory
  addresses. No result of either is published as evidence for the build a
  user makes: a result holds for the machine, compiler and flags it ran on.
  The instruction counts in section 4 are those of the builds examined in
  the review and show each defect and its fix there. One compiler emitted
  a conditional jump for a select that another did not (the AS-Waksman
  router, section 4). The prover code that runs only with a thread pool is
  in no tracer record.
- **Stack wipes** cover 64 KiB below the public prove functions and 16 KiB
  below the public witness builders; `core/stack_scrub.h` lists what is
  not covered. The test of the wipe runs on Linux only.
- **Allocation-failure tests** use the GNU linker's `--wrap` and do not
  build on macOS.
- **A `size_t` of 32 bits.** Size arithmetic was read for it in the fourth
  pass; the library was never built or run on such a host.
- **Big-endian hosts** are refused at compile time (N7).
- **`libtalos_ichor`** (AES, SHAKE, Grostl, the thread pool) was read only
  where voleith's secrets pass through it (`ichor_bitpack_le32`,
  `ichor_sample_fixed_weight`, and three patterns in its AES and Grostl
  code). It is otherwise outside this review.
- **Collision resistance of the node hashes as constructions** (AES
  Davies-Meyer, Hirose, Grostl, SHA-3 / SHAKE) rests on their published
  analyses. What was reviewed is which strength each tree needs and that no
  caller or file can choose a hash's initial value
  (`docs/CIRCUIT_DESIGN.md`, "L as IV" and the note on siblings).
- **Sampled checks.** The single-bit sensitivity sweeps of the GF(2^8)
  opener circuits of sets 256_2 and 256_5 were sampled, not exhaustive.
- **Recorded, not changed:** `voleith_vole_commit_crt_ex` and
  `voleith_vole_reconstruct_crt_ex` compute `1 << k` from the parameter
  struct before the commitment call refuses a struct that is not a named
  set's (internal header; the value is not used).

Evidence. For S1 - S9 and N1 - N7 no attack was run. S1 - S3, S7, S8 and S9
have tests (S7 the one-shot seed rule, S8 the derived v3 prefix, S9 the
`mu` / `H_4` input lists and statement binding). N1 - N3 have a test of the
hash regions, N4 a test of the length limit and N5 a test of the parameter
check, each added with its fix. N8's forgery was computed outside the
repository. For the R findings marked "Measured" the defect was exercised
against the library before the fix by a program outside the repository,
and the numbers are in the finding; R1 and R5 also have a prover written
by hand in the test suite.
