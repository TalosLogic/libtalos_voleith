# Shipshape 2 Specification: GF(2^8) Circuit ISA and Text Format

**Format name:** Shipshape. **File extension:** `.ship`
(RECOMMENDED; §1.1). **Format version:** `.shipshape 2`
(semver; §1.4). **Stdlib version:** `crypto-v1`.
**Spec revision:** 2026-12-22 (r11).

**Status: normative.** This document specifies Shipshape format
major 2, the format of libvoleith 2.0.0. Format major 1 (the language
of the releases before 2.0.0, through `.shipshape 1.1` and
`crypto-v4`) is superseded: a major 2 parser rejects a major 1 file at
the header (§3.4). The major 1 text is kept unchanged as a record in
`docs/specs/SHIPSHAPE_SPEC_MAJOR1.md`; nothing in it is normative for
major 2.

This is the single, self-contained normative specification of the
Shipshape circuit description language and the single source of truth
for it: the surface syntax and formal grammar (Appendix A, Appendix
B), the IR semantics, opcodes, costs, lowering, and fingerprint (§§2,
4, 5, 6, 8), the `crypto-v1` registry tables and their freeze/CI
process (§7), and the parser implementation-security invariants (§8.5) are
all consolidated here. Where any other document disagrees with this
one, this one wins.

**What changed from major 1.** Every major 1 opcode, `SCALE_INSTANCE`
included, is in major 2 at minor 0, and major 2 adds fourteen: seven
general ones (`ASSERT_PRODUCT3`, `ASSERT_LT`, `MUX_INSTANCE`, `NIBBLE`, `BIT`,
`ASSERT_LT_BYTES`, `ASSERT_IN_RANGE`), seven that write the tables of a
raw circuit (`NORM_EMBED`, `ASSERT_D7_SBOX`, the four round-pair
assertions and `ASSERT_SYNDROME`), and a vector operand on `ADD`,
`ASSERT_ZERO` and `ASSERT_EQUAL`; §4.6 is the list. The registry
changes: the stdlib line restarts at `crypto-v1`, the
entries built on the pre-2.0.0 ("frozen") S-box arithmetization are
removed, and every remaining cipher or hash entry exists in a norm and
a degree-7 form (§7.2). The node-hash type set is renumbered and
holds 16 types (§7.4). Three hash-parametric entries are added
(§7.5). A registry call may carry a list of selectors in the bracket
after its name (§6.5); the four KDF entries use it (§7.2). The removed
names and
their replacements are listed in §7.8.

**Implementation status.** The parser (`parsers/shipshape.c`)
implements this document: the surface syntax, lexical rules, gate set
with sugar, `user/*` subcircuit inlining, the resource bounds (§3.7),
the `crypto-v1` registry (§7) and the canonical fingerprint (§8). It
lowers a file to a `voleith_gf8_circuit_t`. The generic witness
generator (`parsers/shipshape_witness.h`) completes the full witness
array from the external input, including the commitments of the norm
and degree-7 registry bodies. A file that writes a round pair itself
(§5.11 - §5.14) declares those commitments as `WITNESS` wires; they
are then external input (§2.4).

---

## 1. Introduction

### 1.1 What a Shipshape file is

**Name and lineage.** The format is named **Shipshape**, completing
the idiom that named its ancestor: the Bristol Fashion MPC circuit
corpus (itself the successor to the older Bristol Format, punning
on the nautical idiom "shipshape and Bristol fashion": everything
tidy and in good order). This library ships a Bristol Fashion
parser (`parsers/bristol.c`); Shipshape is its strongly-typed,
canonically-fingerprinted successor format.

**File naming.** Shipshape files conventionally use the `.ship`
extension. The convention is RECOMMENDED but non-normative: format
identification is the `.shipshape` header line (§3.4), which a
parser MUST validate in all cases. A parser MUST NOT condition any
behavior on the file name.

A Shipshape file describes a deterministic computation over a finite
field as a directed acyclic graph of gates, together with input
declarations and assertions. It is a circuit description language,
not a proof-system encoding: the file commits to a statement ("there
exists a witness such that every assertion holds"), not to a proving
strategy.

A conformant parser consumes a Shipshape file (untrusted input) and
produces:

1. a lowered in-memory circuit (`voleith_gf8_circuit_t`, the Tier 1
   wire and constraint tables),
2. its 16-byte canonical fingerprint (§8), and
3. advisory side-table metadata (region markers for witness-backend
   dispatch, external-witness wire flags; §6.4, §2.4).

The reference proof-system binding is QuickSilver over VOLEitH via
`proof/gf8_circuit.h` and `proof/gf8_proof.h`. Other bindings may
consume the same IR; every cost in this document is quoted in
circuit-intrinsic units (nonlinear multiplications, witness slots,
assertions), not in binding units such as VOLE slots or proof bytes.

### 1.2 Audience

Two audiences, with different obligations:

- **Circuit authors** write Shipshape files. They need §§2-7 and the
  examples in §9. Sections 8 and the appendices are reference
  material for them.
- **Parser implementers** build conformant parsers. For them every
  section is normative, including Appendix A (grammar), Appendix B
  (static semantics), §3.6 (error policy), §3.7 (resource bounds),
  and §8 (lowering and fingerprint conformance).

### 1.3 Conformance language

The key words MUST, MUST NOT, REQUIRED, SHALL, SHALL NOT, SHOULD,
SHOULD NOT, RECOMMENDED, MAY, and OPTIONAL are to be interpreted as
described in RFC 2119 and RFC 8174 when, and only when, they appear
in all capitals.

A Shipshape file is **well-formed** iff it matches the Appendix A
grammar AND satisfies every rule in Appendix B AND respects the §3.7
resource bounds. A parser is **conformant** iff it accepts exactly
the well-formed files, rejects everything else with a defined error
(§3.6), and meets the determinism requirements of §8.5.

### 1.4 Versioning

Three version identifiers move independently:

- The **format version** (`.shipshape MAJOR[.MINOR]` header line) names
  the language this document defines. It is semver on `(MAJOR, MINOR)`.
  A bare `MAJOR` means `MAJOR.0`, so `.shipshape 2` == `.shipshape 2.0`.
  This document defines major 2 at minor 0. A new Tier 1 opcode
  (§§4-5) that leaves every prior-minor file valid and
  fingerprint-identical is an additive MINOR bump; such a change is a
  delta section in this same document. Removing or renaming an opcode,
  changing any lowering, cost, or semantics, or tightening a rule is a
  MAJOR bump, which gets a successor specification. A parser advertises,
  per supported MAJOR, the highest MINOR it accepts; it accepts a file
  iff the MAJOR is supported and the file's MINOR does not exceed that
  highest MINOR, and it dispatches solely to that MAJOR's opcode table
  (no cross-major substitution, mirroring the stdlib rule). An opcode
  whose introduced-minor exceeds the file's declared MINOR is rejected
  (`ERR_OPCODE_VERSION`), distinct from an unknown opcode (`ERR_GATE`).
  The declared version is the minimum required; under-declaring a
  newer opcode is an error, over-declaring is legal. Every opcode of
  this document has introduced-minor 0.
- The **stdlib version** (`stdlib crypto-v1` header line) names the
  Tier 2a registry the file calls into (§7). The numbering is per
  format major: `crypto-v1` of major 2 is the registry of §7 and
  shares no entry table with the `crypto-v1` of major 1. Registry
  changes are always a new version, never an in-place edit. Each
  version is ADDITIVE over the previous one: every entry of an earlier
  version remains callable under a later one, with the same body. A
  parser that supports a given version MUST also bundle the complete
  tables of every earlier version of the same major. There is no
  cross-version substitution in either direction: a file is parsed
  solely against the table of the version it declares, and an entry or
  node-hash type whose introduced version exceeds the file's declared
  stdlib version is rejected (§3.4).
- The **spec revision** (top of this document) tracks editorial
  changes to this text. A spec revision MUST NOT change which files
  parse or what they parse to; any such change is a new format or
  stdlib version.

### 1.5 Compatibility within libvoleith 2.x

A file that is valid under libvoleith release 2.a parses to the same
circuit and the same fingerprint (§8) under release 2.b for every
b > a.

A 2.x release MAY:

- add opcodes (a format MINOR bump, §1.4);
- add registry entries and node-hash types (a new stdlib version,
  §1.4);
- add a new format major beside major 2;
- loosen a rule, so that a file rejected before is accepted.

One exception: a security fix MAY refuse an unsound entry or node-hash
type in any release. A file that calls it then fails to parse
(`ERR_REGISTRY`); it does not parse to a different circuit.

---

## 2. Concepts

### 2.1 Circuit model

The IR is SSA over a single flat DAG: every wire is defined exactly
once, there is no mutation, no control flow, and no forward
reference. Every statement falls into exactly one of five classes:

1. **DECL.** Introduces a fresh input wire: witness (private),
   instance (public), or constant.
2. **LINEAR.** Linear in the field values it consumes. Zero
   nonlinear cost, zero witness slots.
3. **NONLINEAR.** Multiplication of two already-defined wires
   producing a third. One nonlinear-mul, one witness slot for the
   output. Exactly two opcodes: `MUL` and `MUX`.
4. **NONLINEAR-GADGET.** A fixed soundness-bearing pattern consuming
   witness slots and assertions without consuming a nonlinear-mul.
   `INV` is the only member (§4.5).
5. **ASSERT.** Predicate over already-defined wires. Verifier-side
   only; zero prover cost. Three assertions are the
   exceptions, and each states its cost in its entry: `ASSERT_LT_BYTES`
   and `ASSERT_IN_RANGE` (§5.8, §5.9) are sugar whose expansion
   contains LINEAR and NONLINEAR gates, and `ASSERT_LT` (§5.7) adds no
   gate but raises the circuit's QuickSilver degree, as do four of the
   six raw-circuit assertions (§5.10 - §5.15).

Nothing else is admissible. The following are rejected at parse, by
grammar or by static semantics: lookup tables indexed by witness
values, witness-dependent vector indexing, arbitrary-arity field
multiplication, witness-dependent control flow, and operations over
any field other than the declared one.

### 2.2 Types

A small refinement-type system over one base type:

| Type | Meaning |
| --- | --- |
| `byte` | Arbitrary element of the declared field. |
| `bit` | Refinement of `byte` provably in `{0, 1}`. |
| `byte[N]` | Vector of `N` byte wires. Pure syntactic grouping; no runtime cost. `N = 0` is legal. |
| `bit[N]` | Vector of `N` bit wires. |

A wire is `bit`-typed iff it is (a) a `CONST_BIT` constant, (b) the
output of an explicit `ASSERT_BIT` narrowing, (c) declared
`WITNESS ... : bit` (which emits the booleanity constraint at parse;
§4.1), or (d) the output of a `BIT` extraction (§4.3.4),
which is 0 or 1 for every input. Across a `user/*` call the type is
carried, never created: a `bit` or `bit[N]` parameter is bound to
`bit`-typed argument wires only (§6.2), and a `bit` output is bound to
a `bit`-typed wire of the body.

Two rules complete the system:

- **Subtyping.** `bit <: byte`: a `bit` wire is usable anywhere a
  `byte` is expected. The refinement is parse-time metadata only; it
  is erased at lowering and never hashed (§8.3 Step 6).
- **Flow-sensitive narrowing.** The type of a wire at a use site is
  determined solely by statements strictly preceding that use in the
  post-inline statement stream. `ASSERT_BIT %a -> %a2 : bit` refines
  from its binding onward, under the new name only; a later
  `ASSERT_BIT` cannot retroactively legalize an earlier use. Typing
  is a single forward pass, so two conformant parsers agree on
  accept/reject by construction.

The refinement exists for one critical case: the `MUX` selector MUST
be typed `bit` (§4.4). A `MUX` over an unconstrained `byte` selector
is a parse error, not a documented invariant. This makes the silent
soundness break (an unbooleanized secret-direction selector erasing
the carried chain value in a Merkle path) statically impossible.

There is a second case: every operand wire of `ASSERT_LT`
MUST be typed `bit` (§5.7). The less-than constraint is a statement
about integers only when each of its wires holds 0 or 1, and the
constraint itself does not check that. The index wires of
`ASSERT_SYNDROME` (§5.15) are under the same rule for the same
reason.

### 2.3 Cost model

Costs are circuit-intrinsic and additive:

- **nonlinear-muls:** count of `MUL` plus `MUX` operations after
  sugar expansion. Every binding's proof-size formula is monotone in
  this count. The expansions of `ASSERT_LT_BYTES` and `ASSERT_IN_RANGE`
  contain `MUL` operations (24 and 48 per byte; §5.8, §5.9).
- **witness slots:** one per `WITNESS` wire, one per `MUL`/`MUX`
  output, one per `INV` output.
- **assertions:** one per `ASSERT_*` statement (two per `INV`).

LINEAR operations and DECLs are free in this accounting. "Free" is
exact for proof size and prover time; a free wire still occupies a
wire-table entry and is still walked by the verifier.

`INV` is accounted separately (as `invs`) because it consumes a
witness slot and two assertions but no nonlinear-mul. Stdlib costs
in §7 are quoted in witness slots, measured on the C builders.

A circuit also has a **QuickSilver degree**, which is not a count: it
is the maximum over the circuit's statements, and it decides which
parameter sets prove the circuit (§7.3). Every Tier 1 statement has
degree 2 except `ASSERT_LT`, whose degree is its width plus one
(§5.7), the three degree-7 assertions (§5.10, §5.12, §5.14) and
`ASSERT_SYNDROME`, whose degree is its index width (§5.15). A d7
registry body has degree 7. The degree is part of the
lowered circuit and of its fingerprint (§8.4).

### 2.4 Witness and instance layout

The mapping from a circuit to its witness and instance byte arrays
is IR semantics; any two conformant implementations MUST agree on
what "a witness for this circuit" means.

- **Witness array.** One byte per `WITNESS` wire, in the order the
  `WITNESS` declarations appear in the canonical (post-inline,
  post-desugar) gate stream. Gadget-internal witness wires are
  included: the `INV` output occupies the position of its defining
  gate. A `WITNESS : bit` wire contributes one byte like any other.
- **Instance array.** One byte per `INSTANCE` wire, in canonical
  declaration order.
- **Nothing else is in either array.** `MUL` and `MUX` outputs are
  not witness-array entries; their values are derived by evaluating
  the circuit and are committed separately by the binding.

Subcircuit inlining preserves the rule with no special casing: an
inlined body's `WITNESS` declarations land at the call site, in body
order. This is the layout the hand-written
`circuits/*_gf8_build_witness` helpers already implement:
externally-declared wires (keys, messages, tree nodes) precede the
builders' internal inverse witnesses.

Two views of the same array, at two trust levels:

- The **full witness array** (every `WITNESS` wire, canonical order)
  is what the proof-system binding consumes. It is a property of the
  lowered circuit and is covered by the §8 identity: same
  fingerprint, same layout.
- The **external witness input** (only the `WITNESS` declarations
  written in the file, excluding wires introduced by gadget
  lowering) is what a witness generator consumes. Every
  gadget-internal witness is a deterministic function of
  earlier-defined wires (the `INV` output is the field inverse of
  its input), so a generic evaluator completes the full array from
  the external input. Which wires are external is parse-level
  side-table metadata, not part of the circuit identity.

The commitments of a round pair (the packed norm bytes and the reset
state) are internal wires in a registry body, and the reference
generator computes them. In a file that writes the round pair with the
assertions of §5.11 - §5.14 they are `WITNESS` declarations of the
file, hence external input: the caller computes them. The reference
generator's self-check evaluates every constraint table against the
completed array, so a wrong value is reported there.

### 2.5 Namespaces and tiers

Subcircuit names are fully-qualified `/`-separated paths in three
namespaces, tracking the security boundary:

| Namespace | Tier | Bodies | Hash-pinned | Witness-backend dispatch |
| --- | --- | --- | --- | --- |
| `stdlib/crypto/*` | 2a | Bundled with the parser; MUST NOT be defined in a file | Yes | Safe-by-default on `(name, body-hash)` |
| `stdlib/structural/*` | 2b | Bundled; **empty set**, so every use is a parse error | No | Advisory only |
| `user/*` | 2b | Defined in the file | No | Advisory only |

Tier 1 is the primitive opcode set of §§4-5. It is closed within a
format major: a new primitive enters only by an additive MINOR bump
(§1.4). Tier 2a is the
hash-pinned cryptographic registry (§7): names are by-reference
only, and the parser substitutes the registry-canonical body
verbatim, so two parsers agree byte-for-byte on what a Tier 2a call
means. Tier 2b is ordinary subcircuit territory; a wrong Merkle
domain byte there is a parameter choice, not malformation.

The split tracks the threat model: a wrong constant inside an AES
body is not-AES, and a counterparty's application would silently
accept proofs of the wrong statement; hash-pinning closes that
channel.

The same threat-model argument applies to the crypto CONSTRUCTIONS,
not just the kernels: a wrong Merkle node hash, a missing leaf/inode
domain separation, or a botched indexed-Merkle comparator is a silent
soundness compromise, not a parameter choice. The structural crypto
constructions (node hash, Merkle path, indexed-Merkle non-membership,
ring-signature membership) are therefore Tier 2a hash-pinned entries,
inlined by reference from the C builders exactly like
`aes`/`cmac`/`grostl`. They are hash-parametric: the node-hash TYPE is
a parameter, supplied by the bracketed selector described in §7.5.
Tier 1 (the §§4-5 opcode set) stays closed; nothing here adds an
opcode.

### 2.6 Regions

Subcircuit calls are inlined at parse time (§6.4). Each inlined call
site is recorded as a named **region** in the parser's side-table
output, covering exactly the gates the body expanded to. Regions are
implicit (there is no region syntax) and semantically transparent:
they are never represented in the lowered circuit and never hashed.
Their only consumers are witness-backend dispatch (Tier 2a, keyed on
`(canonical-name, canonical-body-hash)` and authenticated against the
backend's own bundled registry) and the certified-primitive
attestation digest, which is bound to the fingerprint but never
folded into it. The region of a call written with a bracket is named
with the bracket: the node-hash type (§7.5.4) or the selector values
(§6.5). The number of regions is bounded (`MAX_REGIONS`, §3.7).

Tier 2a dispatch is fail-closed by construction: it is prover-side
only, so a wrong or malicious backend can at worst produce a wrong
witness, yielding an invalid proof. It can never cause a verifier to
accept a proof of a wrong statement.

### 2.7 Trust boundary

A Shipshape file is untrusted input. A conformant parser consumes
attacker-controlled bytes and produces a trusted Tier 1 IR plus a
canonical fingerprint. Downstream consumers (witness interpreter,
prover, verifier, region-dispatching backends) trust the parser's
output; nothing downstream re-validates structural or type
invariants the parser is responsible for. Parser-implementation
security invariants (incremental bound enforcement, allocation
discipline, fuzzing requirements) are specified in §8.5.

---

## 3. File structure

### 3.1 Character set, lines, comments

- Allowed bytes: 0x20-0x7E (printable ASCII), tab (0x09), and the
  newline bytes 0x0A / 0x0D. Any other byte anywhere in the file,
  including inside comments, is a parse error. ASCII-only is a
  security rule, not a style rule: subcircuit namespace strings feed
  Tier 2a dispatch, and Unicode-confusable identifiers are an attack
  channel.
- Newlines: `\n`, `\r`, and `\r\n` each count as exactly one
  newline. A `\r` immediately followed by `\n` is one newline; any
  other adjacency is two. The final line MAY omit its newline.
- One statement per line; the newline terminates it. No semicolons,
  no continuation lines.
- Spaces and tabs are interchangeable between tokens. Leading and
  trailing whitespace is ignored. Blank lines are ignored.
- `#` begins a comment running to end of line. No block comments.
  Comments and blank lines may appear anywhere, including before and
  between header lines.

### 3.2 Identifiers

- Wire names are sigil identifiers: `%` followed by
  `[A-Za-z_][A-Za-z0-9_]*`. The sigil makes wires lexically distinct
  from opcode mnemonics and subcircuit paths, so there are no
  reserved-word conflicts.
- Subcircuit paths: `[A-Za-z_][A-Za-z0-9_]*` segments joined by `/`,
  at least two segments (e.g. `stdlib/crypto/aes/encrypt_128_norm`,
  `user/myapp/foo`). `user/*` permits sub-namespacing to any depth
  within `MAX_IDENT_LEN`.
- Everything is case-sensitive. Identifier length, including the
  sigil or path separators, is bounded by `MAX_IDENT_LEN` (§3.7).
- Opcode mnemonics are uppercase and form a closed set.

### 3.3 Literals

- **Byte literal:** `0x` followed by exactly two hex digits; upper
  and lower case digits both accepted. No decimal, octal, or binary
  byte forms: banning alternate bases removes the literal-encoding
  aliasing channel at the source level outright.
- **Byte string:** `0x` followed by four or more hex digits, an even
  number: two or more bytes, the first two digits being byte 0. Upper
  and lower case digits both accepted. It is written in two places: as
  a selector of a registry call (§6.5) and as the matrix of
  `ASSERT_SYNDROME` (§5.15). In both, a byte literal is the byte
  string of one byte. Everywhere else a byte string is a malformed
  literal (`ERR_LITERAL`), in particular where a byte literal is
  required. An odd number of digits is `ERR_LITERAL`. A byte string
  has no length bound of its own; it is inside one line
  (`MAX_LINE_BYTES`, §3.7), and each of the two places states the
  lengths it accepts. No `crypto-v1` entry declares a byte-string
  selector, so a byte string in the bracket of a `crypto-v1` call is
  `ERR_REGISTRY`.
- **Integer literal** (vector lengths and indexes, `FROBENIUS_K` k,
  the `NIBBLE` and `BIT` selectors, registry selectors, the
  parameters of the raw-circuit assertions): decimal
  only, no sign, no leading zeros (zero itself is `0`). The value
  MUST fit the relevant §3.7 bound, checked while lexing.

### 3.4 Header

Three mandatory lines, in this order, before any other statement:

```
.shipshape 2
field GF(2^8) irreducible 0x11B
stdlib crypto-v1
```

Token spellings are exact and case-sensitive: `GF(2^8)`,
`irreducible`, `0x11B`, `crypto-v1`. Each supported field and stdlib
version has exactly one accepted token sequence. A duplicated header
keyword is a parse error (enforced structurally by the grammar).

- `.shipshape <version>` declares the format version (§1.4). The
  `<version>` token is `MAJOR` or `MAJOR.MINOR`: non-negative decimal
  components with no leading zeros (bare `0` excepted). A bare `MAJOR`
  is `MAJOR.0`. This parser accepts major 2 with minor 0 (`2` and
  `2.0`). Any other major, and any higher minor, is `ERR_HEADER`: a
  `.shipshape 1`, `1.0` or `1.1` file is rejected here, before any
  statement is read.
- `field <F> irreducible <poly>` declares the working field. The
  parser rejects any opcode whose semantics are not defined over the
  declared field, and the proof-system binding refuses to verify a
  proof whose committed field does not match. This document
  specifies only the GF(2^8) instance; the IR is field-parametric.
- `stdlib <id>` declares the Tier 2a registry version (§7). One value
  is defined: `crypto-v1`. Any other value, including the major 1
  names `crypto-v2`, `crypto-v3` and `crypto-v4`, is `ERR_HEADER`. The
  parser MUST have the declared registry bundled or reject the file.
  There is no cross-version substitution (§1.4): a call to an entry, or
  a bracket selecting a node-hash type, whose introduced version
  exceeds the declared stdlib version is a parse error.

### 3.5 Statements

After the header, a file is a sequence of top-level statements and
subcircuit definitions. The statement kinds and where each is legal:

| Statement | Top level | Subcircuit body |
| --- | --- | --- |
| `WITNESS`, `CONST`, `CONST_BIT` declarations | yes | yes |
| `INSTANCE` declarations | yes | **no** (parse error) |
| Gates (§4) and assertions (§5) | yes | yes |
| Subcircuit calls (§6.2) | yes | yes |
| Subcircuit definitions (§6.1) | yes | **no** (no nesting) |

`INSTANCE` is top-level only because inlining one body at two call
sites would mint duplicate public inputs; public values reach bodies
via parameters.

**Scalarity.** A gate or assertion operand is scalar unless its entry
in §§4-5 gives it as a vector operand: an unindexed vector name in a
scalar operand position is a type error. Twelve statements take vector
operands: `ADD`, `ASSERT_ZERO`, `ASSERT_EQUAL`, `ASSERT_LT`,
`ASSERT_LT_BYTES`, `ASSERT_IN_RANGE` and the six raw-circuit
assertions of §5.10 - §5.15. A **vector operand** is written like a call
argument: a scalar operand, a whole vector, or a `++` chain (below).
Its length is the number of wires it names, a scalar counting as 1.
Every other element-wise pattern is written as a subcircuit or
unrolled.

**Vector access.** A vector element is `%name[i]` with `i` a decimal
integer literal in `0..N-1`. Anything that is not a literal in the
index position is a syntax error: witness-dependent indexing is
inadmissible at the IR level and the grammar rejects it
syntactically, not just semantically.

**Whole vectors and concatenation.** A vector name may be passed
whole where a `byte[N]` parameter of matching length is expected;
length mismatch is a type error. `++` is infix concatenation,
allowed in subcircuit-call arguments and in the
vector operands named above: `f(%H ++ %M)` passes a
`byte[a+b]`. A scalar wire is usable as a `byte[1]` operand of `++`
(e.g. a domain-separation constant: `%dom ++ %L ++ %R`). No other
expression context accepts `++`. There is no slicing. A `++` result
is a vector and is bounded by `MAX_VECTOR_LEN` like one (§3.7). It is
`bit`-typed iff every one of its operands is.

### 3.6 Error policy

The first error stops the parse: a conformant parser frees every
partial allocation (including the partially built circuit), zeroes
the caller's out-struct, and returns a defined negative error code.
There is no error recovery and no resynchronization: the format is
machine-consumed, and recovery logic on attacker-controlled input is
added attack surface for zero benefit. Error-code enum and
out-struct conventions mirror `parsers/bristol.h`.

### 3.7 Resource bounds

Every parser enforces the same upper bounds on the post-inline IR.
These bounds are part of this specification, not implementation
choices: a parser that accepts an input violating them is
non-conformant.

| Bound | Symbol | Value |
| --- | --- | --- |
| Maximum wire count | `MAX_WIRES` | `2^28` |
| Maximum gate count (post-inline) | `MAX_GATES` | `2^28` |
| Maximum constraint count (post-inline) | `MAX_CONSTRAINTS` | `2^28` |
| Maximum region count (call sites, post-inline) | `MAX_REGIONS` | `2^20` |
| Maximum wires in the arguments of one call | `MAX_CALL_WIRES` | `2^21` |
| Maximum call cost (post-inline) | `MAX_CALL_COST` | `2^32` |
| Maximum subcircuit inlining depth | `MAX_INLINE_DEPTH` | `64` |
| Maximum identifier length (bytes) | `MAX_IDENT_LEN` | `256` |
| Maximum `LINEAR_MAP` matrix size (bytes) | `MAX_MATRIX_BYTES` | `8` |
| Maximum vector length | `MAX_VECTOR_LEN` | `2^20` |
| Maximum `ASSERT_LT` width (bits) | `MAX_LT_WIDTH` | `31` |
| Maximum `ASSERT_SYNDROME` index width (bits) | `MAX_SYNDROME_INDEX_BITS` | `31` |
| Maximum `ASSERT_SYNDROME` matrix columns (`n0 . p`) | `MAX_SYNDROME_COLUMNS` | `2^21` |
| Maximum syndrome work (post-inline) | `MAX_SYNDROME_WORK` | `2^32` |
| Maximum selectors declared by one registry entry | `MAX_SELECTORS` | `2` |
| Maximum block count per variable-block stdlib entry | `MAX_BLOCKS_PER_OPCODE` | `2^20` |
| Maximum file size (bytes) | `MAX_FILE_BYTES` | `2^26` (64 MiB) |
| Maximum line length (bytes) | `MAX_LINE_BYTES` | `2^16` |

The **gate count** is the number of non-input wires in the canonical
post-inline wire table (§8.4): every wire whose kind is not `WITNESS`,
`INSTANCE`, or `CONST`. Equivalently,
`n_wires - n_witness - n_instance - n_const`. An `INV` gadget therefore
contributes 2 (its two `SQUARE`
wires); its inverse output is a `WITNESS` wire, counted toward witness
slots, not gates. Because the wire table is byte-identical across
conformant parsers (§8.5), the gate count, and hence the `MAX_GATES`
accept/reject decision, is identical too: a file whose post-inline gate
count exceeds `MAX_GATES` is rejected by every conformant parser, and one
within it is accepted by every parser configured with default limits.

The **constraint count** is taken on the same canonical tables. It is
the number of entries of the constraint table plus, for every entry of
a constraint side table (§8.4, sections 0x01 - 0x07), the number of
wire ids the entry holds, plus, for a syndrome entry, the number of
bytes of its matrix. It measures what the constraints cost to hold: a
ZERO, EQUAL, PRODUCT or PRODUCT3 constraint counts 1 (so a vector
`ASSERT_EQUAL` of `n` counts `n`, an `INV` 2 and a `bit` WITNESS 1), an
`ASSERT_LT` of width `w` counts `2w`, an `ASSERT_D7_SBOX` of `n`
counts `2n`, an AES round pair 64 (norm) or 48 (degree-7), a Grostl
round pair three (norm) or two (degree-7) times its state length, and
an `ASSERT_SYNDROME` `t . idx_bits + p` plus its matrix bytes. The
constraints of a registry body count like any others.

The **region count** is the number of call sites after inlining
(§2.6): every call to a `user/*` subcircuit or a registry entry, a call
written in a body counted once per inlining of that body. A call adds
a region whether or not its body adds a wire, a gate or a constraint,
so this is the bound on a file whose bodies only call each other:
without it, 64 nested bodies that each call the next one twice are
2^64 calls and no wire. Both counts are the same for every conformant
parser, for the reason given for the gate count.

A call costs a parser work that none of these counts sees: its
arguments are bound to the body's parameters, and the text of a
`user/*` body is read again at every inlining, whatever the body then
adds. Two bounds cover it. `MAX_CALL_WIRES` bounds the wires in the
arguments of one call, all arguments together, a scalar counting 1
and the same wire counting once per appearance; the widest registry
signature takes `2^20 + 32`. The **call cost** of a file is the sum,
over every call after inlining, of the wires in its arguments plus,
for a call to a `user/*` subcircuit, the number of bytes of the
body's text. The body's text is every byte after the line that opens
the definition and before the line that holds the closing `}`:
comments, blank lines and line terminators included. Unlike the
other counts the call cost depends on how the file is written, as
`MAX_FILE_BYTES` and `MAX_LINE_BYTES` do; it is still the same for
every conformant parser given the same bytes.

An `ASSERT_SYNDROME` costs the prover and the verifier work that the
constraint count does not see. The check of one entry visits every
leaf of the index tree, `2^idx_bits` of them, for each of its `t`
indexes, whatever `n0 . p` is, and makes one pass over `p` field
elements for each bit set in its matrix. The **syndrome work** of one
`ASSERT_SYNDROME` is

```
t . 2^idx_bits + ones . p
```

where `ones` is the number of bits equal to 1 among the
`(n0 - 1) . p` matrix bits `m_0 .. m_(n0-2)` (§5.15); the unused high
bits of each block's last byte are not counted. The syndrome work of
a file is the sum over every `ASSERT_SYNDROME` after inlining, one
written in a body counted once per inlining of that body, and it MUST
NOT exceed `MAX_SYNDROME_WORK`. It is taken on the canonical syndrome
table and is the same for every conformant parser.

These are hard ceilings, not working sizes. The parse API takes
caller-supplied limits for gate count, wire count, constraint count,
region count, call cost, syndrome work and input size, clamped to the ceilings; applications that know their circuits are
small SHOULD pass small limits. Enforcement is incremental:
header-declared sizes are checked on sight, running counts are
checked during parsing and inlining before each allocation growth
step, and no allocation is ever sized by an attacker-declared count
that has not been validated against the active limit. The region
count and the call cost are checked before each call, and
`MAX_CALL_WIRES` as each argument of a call is read. The syndrome
work is checked at each `ASSERT_SYNDROME`, before its entry is added. The constraint count is checked
after each statement, top-level or inlined; one statement adds a
bounded number (a vector operand is at most `MAX_VECTOR_LEN` wires, a
syndrome matrix is inside one line, a registry body is under the wire
budget), so the tables pass the limit by at most that before the file
is rejected.
`MAX_FILE_BYTES` is checked at the entry point before any of the
file is buffered; `MAX_LINE_BYTES` is enforced during lexing against
a single fixed-size line buffer. The file bound is sized for
pre-inline text: the sanctioned path to the `MAX_GATES` ceiling is
subcircuit inlining and vector expansion, not flat text.

A future format revision MAY raise these bounds; raising them
changes which files parse, never the fingerprint of any circuit that
already parses. The bounds are conformance requirements on parsers,
not inputs to the fingerprint.

---

## 4. Instruction reference

Each entry uses a fixed template. **Class** is one of the §2.1
classes. **Cost** is quoted as (nonlinear-muls, witness slots,
assertions). **Lowered form** names the wire/constraint entries the
statement contributes to the canonical tables (§8.3), in terms of
the `proof/gf8_circuit.h` builder calls. **Errors** lists
statement-specific rejection conditions beyond the universal rules
(SSA, define-before-use, scalarity, bounds; Appendix B).

### 4.1 Declarations (class: DECL)

#### 4.1.1 WITNESS

```
WITNESS -> %w : byte
WITNESS -> %w : bit
WITNESS -> %v : byte[16]
```

- **Semantics.** Declares a private input wire (or, with a vector
  type, `N` wires under one name). The prover supplies one byte per
  wire in the witness array (§2.4).
- **Cost.** (0, 1 per wire, 0); the `bit` form adds 1 assertion.
- **Lowered form.** `voleith_gf8_add_witness` per wire. The `bit`
  form lowers to `WITNESS ... : byte` followed by
  `ASSERT_PRODUCT(%w, %w, %w)`, so booleanity is enforced at
  declaration.
- **Errors.** Type annotation REQUIRED (it is FORBIDDEN on all
  outputs except `ASSERT_BIT`).

#### 4.1.2 INSTANCE

```
INSTANCE -> %x : byte
INSTANCE -> %root : byte[32]
```

- **Semantics.** Declares a public input wire (or `N` wires). The
  verifier supplies one byte per wire in the instance array (§2.4).
- **Cost.** (0, 0, 0).
- **Lowered form.** `voleith_gf8_add_instance` per wire.
- **Errors.** Top level only; `INSTANCE` inside a subcircuit body is
  a parse error. Type annotation REQUIRED.

#### 4.1.3 CONST

```
CONST 0x63 -> %c
```

- **Semantics.** Declares a literal field element.
- **Cost.** (0, 0, 0).
- **Lowered form.** `voleith_gf8_add_const`; the byte lands in the
  wire entry's `const_val`.
- **Errors.** Byte literal MUST be `0x` plus exactly two hex digits.

#### 4.1.4 CONST_BIT

```
CONST_BIT 1 -> %one
```

- **Semantics.** Declares a literal `{0, 1}` constant with `bit`
  type. Sugar: booleanity follows from the literal, so no constraint
  is emitted.
- **Cost.** (0, 0, 0).
- **Lowered form.** `CONST 0x00` or `CONST 0x01`; the `bit` typing
  is parse-time metadata, erased at lowering.
- **Errors.** Literal MUST be `0` or `1`.

### 4.2 Linear opcodes (class: LINEAR)

#### 4.2.1 ADD

```
ADD %a %b -> %c
```

- **Semantics.** `c = a + b` in GF(2^8) (bytewise XOR).
- **Cost.** (0, 0, 0).
- **Lowered form.** `voleith_gf8_add_xor` (XOR wire kind).
- **Vector form.** `ADD %a %b -> %c` with vector
  operands (§3.5). When either operand is a whole vector or a `++`
  chain, both MUST have the same length `N`, and the output binds a
  `byte[N]` vector with `c[i] = a[i] + b[i]`. `N = 0` is legal. It
  lowers to `N` XOR wires in element order: the wires of `N` scalar
  `ADD` statements over the elements. Two scalar operands give a
  scalar output.
- **Errors.** A length mismatch in the vector form is a type error.

#### 4.2.2 ADD_CONST

```
ADD_CONST %a 0x1B -> %c
```

- **Semantics.** `c = a + k` for the literal `k`.
- **Cost.** (0, 0, 0).
- **Lowered form.** `voleith_gf8_add_xor_const` (XOR_CONST wire
  kind; the byte lands in `const_val`).

#### 4.2.3 LINEAR_MAP

```
LINEAR_MAP [0x51 0xD0 0x22 0xF0 0x94 0x60 0x28 0xC0] %a -> %c
```

- **Semantics.** `c = M . a` for an 8x8 GF(2) matrix. Surface
  position `i` is row `M[i]`, row-major; output bit `i` =
  `popcount(M[i] & a) mod 2`. Subsumes basis change, MixColumns
  rows, the CMAC RB-shift, Frobenius maps, and bit extraction
  (`M = {1<<i, 0, ..., 0}`).
- **Cost.** (0, 0, 0).
- **Lowered form.** `voleith_gf8_add_linear_map`, EXCEPT when the
  matrix equals the squaring matrix
  `{0x51, 0xD0, 0x22, 0xF0, 0x94, 0x60, 0x28, 0xC0}`, in which case
  it MUST lower via `voleith_gf8_add_square` to the SQUARE wire kind
  (§8.3 Step 3).
- **Errors.** Matrix MUST be exactly 8 byte literals in square
  brackets (grammar-enforced).

#### 4.2.4 SQUARE

```
SQUARE %a -> %c
```

- **Semantics.** `c = a^2`. Squaring is GF(2)-linear in GF(2^8); the
  matrix is fixed by the field declared in the header.
- **Cost.** (0, 0, 0).
- **Lowered form.** `voleith_gf8_add_square` (SQUARE wire kind). A
  parser MUST NOT rewrite `SQUARE` as a `LINEAR_MAP`.

#### 4.2.5 SCALE_INSTANCE

```
SCALE_INSTANCE %a %b -> %c
```

- **Since.** Format `2.0` (introduced-minor 0); available to every
  major 2 file. (In major 1 it was the `1.1` addition.)
- **Semantics.** `c = a . b` in GF(2^8), where `%b` MUST be an INSTANCE
  (public) wire. Because the multiplier is public, `x -> b . x` is a
  per-proof GF(2)-linear map on `a`, so the gate is free (no VOLE slot),
  unlike `MUL`.
- **Cost.** (0, 0, 0).
- **Lowered form.** `voleith_gf8_add_scale_instance` (SCALE_INSTANCE
  wire kind).
- **Errors.** `%b` not an INSTANCE wire is `ERR_TYPE` (re-checked by the
  builder and by `voleith_gf8_circuit_validate`).

### 4.3 Linear sugar

Sugar opcodes expand during lowering (§8.3 Step 2); each expansion
counts toward the incremental gate budget like hand-written gates.

#### 4.3.1 SUM

```
SUM %a %b %c -> %d        # variadic, >= 2 inputs
```

- **Semantics.** n-ary sum.
- **Cost.** (0, 0, 0).
- **Lowered form.** `n-1` chained `ADD` ops with parser-fresh
  intermediate wires.
- **Errors.** Fewer than 2 operands is a syntax error.

#### 4.3.2 FROBENIUS_K

```
FROBENIUS_K 3 %a -> %c
```

- **Semantics.** `c = a^(2^k)`.
- **Cost.** (0, 0, 0).
- **Lowered form.** `k` chained `SQUARE` ops.
- **Errors.** `k >= 1` REQUIRED: `k = 0` would make the output an
  alias of its input wire, which SSA cannot express.

#### 4.3.3 NIBBLE

```
NIBBLE 0 %a -> %lo
NIBBLE 1 %a -> %hi
```

- **Semantics.** The low (`0`) or high (`1`) four bits of `a`, as a
  byte whose top four bits are zero: `lo = a & 0x0F`, `hi = a >> 4`.
  The output is typed `byte`.
- **Cost.** (0, 0, 0).
- **Lowered form.** `voleith_gf8_add_nibble`: one LINEAR_MAP wire with
  matrix `{0x01, 0x02, 0x04, 0x08, 0, 0, 0, 0}` (low) or
  `{0x10, 0x20, 0x40, 0x80, 0, 0, 0, 0}` (high). A `LINEAR_MAP`
  statement carrying the same matrix is the same wire.
- **Errors.** The selector MUST be the integer literal `0` or `1`.

#### 4.3.4 BIT

```
BIT 3 %a -> %b
```

- **Semantics.** Bit `i` of `a`, with `i = 0` the least significant
  bit and `i = 7` the most, as a byte equal to 0x00 or 0x01. The
  output is typed `bit` (§2.2): it is 0 or 1 for every value of `a`,
  so no booleanity constraint is emitted and none is needed.
- **Cost.** (0, 0, 0).
- **Lowered form.** One LINEAR_MAP wire
  (`voleith_gf8_add_linear_map`) whose matrix has row 0 equal to
  `1 << i` and rows 1 to 7 zero. A `LINEAR_MAP` statement carrying the
  same matrix is the same wire, but its output is typed `byte`.
- **Errors.** `i` MUST be an integer literal in `0..7`. The output
  takes no type annotation.

#### 4.3.5 MUX_INSTANCE

```
MUX_INSTANCE %sel %a %b -> %c
```

- **Semantics.** `c = a + sel . (b + a)`, where `%sel` MUST be an
  INSTANCE (public) wire: `c = a` when `sel` is 0x00 and `c = b` when
  `sel` is 0x01. The operand order is that of `MUX`.
- **Cost.** (0, 0, 0). The multiplier is public, so the gate is free,
  unlike `MUX`.
- **Lowered form.** The three-wire sequence emitted by
  `voleith_gf8_add_mux_instance`: `diff = ADD(b, a)`,
  `prod = SCALE_INSTANCE(diff, sel)`, `c = ADD(a, prod)`. The same
  three statements written out give the same wires.
- **Selector type.** The selector is not required to be `bit`, and it
  cannot be: an INSTANCE wire has no `bit` type (§4.1.2). The `MUX`
  rule guards against a secret selector outside {0, 1}, which the
  verifier cannot see. A public selector is a value the verifier
  supplies itself. For a selector outside {0, 1} the statement proved
  is the algebraic one above; an application that needs a strict
  selection checks the public input before it verifies.
- **Errors.** `%sel` not an INSTANCE wire is `ERR_TYPE`. The data
  operands are scalar.

#### 4.3.6 NORM_EMBED

```
NORM_EMBED %n -> %c
```

- **Semantics.** `c = n_0 . 0x01 + n_1 . 0x50 + n_2 . 0xb0 + n_3 . 0x0c`,
  where `n_0 .. n_3` are the low four bits of `n`; the top four bits
  are ignored. The four constants are a basis of the subfield GF(2^4)
  of the field, so `c` is the subfield element whose coordinates are
  the low nibble of `n`. It is the wire the norm round pairs take as
  their `norm` operand (§5.11, §5.13), fed by `NIBBLE`. The output is
  typed `byte`.
- **Cost.** (0, 0, 0).
- **Lowered form.** `voleith_gf8_add_norm_embed`: one LINEAR_MAP wire
  with matrix `{0x01, 0x00, 0x08, 0x08, 0x06, 0x04, 0x02, 0x04}`. A
  `LINEAR_MAP` statement carrying the same matrix is the same wire.
- **Errors.** The operand is scalar.

### 4.4 Nonlinear opcodes (class: NONLINEAR)

There are exactly two. A circuit's nonlinear-mul count is the count
of `MUL` and `MUX` operations after sugar expansion, which includes
the `MUL` operations inside `ASSERT_LT_BYTES` and `ASSERT_IN_RANGE`
(§5.8, §5.9).

#### 4.4.1 MUL

```
MUL %a %b -> %c
```

- **Semantics.** `c = a . b` in GF(2^8). The only field
  multiplication primitive.
- **Cost.** (1, 1, 0).
- **Lowered form.** `voleith_gf8_add_mul` (MUL wire kind).

#### 4.4.2 MUX

```
MUX %sel %a %b -> %c
```

- **Semantics.** `c = sel ? b : a`, computed as
  `sel . (b + a) + a`.
- **Cost.** (1, 1, 0).
- **Lowered form.** The three-gate sequence emitted by
  `voleith_gf8_add_mux`: `diff = ADD(b, a)`,
  `prod = MUL(sel, diff)`, `c = ADD(a, prod)`. The expansion is
  sound gate-by-gate, which is why `MUX` may expand while `INV` must
  not (§4.5).
- **Errors.** `%sel` MUST be typed `bit` at the use site (§2.2).
  `MUX` over a `byte` selector is a type error; this check happens
  BEFORE expansion, so the canonical form never contains a MUX over
  an unrefined selector.

### 4.5 Inverse (class: NONLINEAR-GADGET)

#### 4.5.1 INV

```
INV %a -> %c
```

- **Semantics.** Field inverse: `a -> a^-1` for `a != 0`, and
  `0 -> 0`. The prover supplies `c` as a witness; two product
  assertions pin it down exactly, including the zero case.
- **Cost.** (0, 1, 2): one witness slot, two assertions, zero
  nonlinear-muls.
- **Lowered form.** Atomically, the canonical gadget from
  `proof/gf8_circuit.h`:

  ```
  c  = add_witness()
  a2 = add_square(a);   assert_product(a2, c, a)
  c2 = add_square(c);   assert_product(a, c2, c)
  ```

  There is no INV wire kind in the lowered tables; `INV` appears as
  this expansion.
- **Errors.** None beyond the universal rules.

`INV` is a primitive, not sugar, because the witness pattern is only
sound as an atomic unit. A hand-written incomplete or reordered
expansion (omitting one assertion, swapping the `SQUARE` placement,
or reusing an existing committed wire for `c`) parses but is a
different circuit that silently fails soundness; atomizing the
pattern as `INV` closes that failure mode. A user who hand-writes
the complete pattern gets the same tables and the same fingerprint,
which is correct: it is the same circuit. Bindings MUST either lower
`INV` to a gadget proven equivalent to the canonical expansion or
reject circuits containing `INV`.

### 4.6 Statements added in major 2

Format major 1 has none of the statements below. All are in major 2
at minor 0. The two right-hand columns say which parameter sets prove
a circuit that holds the statement (the v2 sets prove QuickSilver
degree 2 only, §7.3).

| Statement | Section | QuickSilver degree | v2 sets | v3 sets |
| --- | --- | --- | --- | --- |
| `ADD`, `ASSERT_ZERO`, `ASSERT_EQUAL` with a vector operand | §4.2.1, §5.1, §5.2 | 2 | yes | yes |
| `NIBBLE` | §4.3.3 | 2 | yes | yes |
| `BIT` | §4.3.4 | 2 | yes | yes |
| `MUX_INSTANCE` | §4.3.5 | 2 | yes | yes |
| `ASSERT_PRODUCT3` | §5.6 | 2 | yes | no |
| `ASSERT_LT`, width `w` | §5.7 | `w + 1` | `w = 1` only | yes |
| `ASSERT_LT_BYTES` | §5.8 | 2 | yes | yes |
| `ASSERT_IN_RANGE` | §5.9 | 2 | yes | yes |
| `NORM_EMBED` | §4.3.6 | 2 | yes | yes |
| `ASSERT_D7_SBOX` | §5.10 | 7 | no | yes |
| `ASSERT_AES_NORM_ROUNDPAIR` | §5.11 | 2 | yes | no |
| `ASSERT_AES_D7_ROUNDPAIR` | §5.12 | 7 | no | yes |
| `ASSERT_GROSTL_NORM_ROUNDPAIR` | §5.13 | 2 | yes | no |
| `ASSERT_GROSTL_D7_ROUNDPAIR` | §5.14 | 7 | no | yes |
| `ASSERT_SYNDROME`, index width `w` | §5.15 | `w`, at least 2 | `w <= 2` only | yes |

The two right-hand columns are measured on the reference binding with
`em_128f` and `em_128f_v3`; the `ASSERT_SYNDROME` row at `w` = 1, 2
and 3. A file that holds one statement with a "no" in each column (an
`ASSERT_PRODUCT3` and an `ASSERT_LT` of width 2 or more, or a norm
round pair and a degree-7 statement) parses, and no parameter set
proves it.

---

## 5. Assertions (class: ASSERT)

Assertions are verifier-side predicates over already-defined wires.
Those of §5.1 - §5.7 have zero prover cost in the §2.3 accounting
(`ASSERT_CONST` adds one linear wire). Two expand to gates (§5.8,
§5.9). The six of §5.10 - §5.15 are the raw-circuit assertions: each
writes one entry to a constraint side table of the lowered circuit
(§8.4) and adds no wire. They are the constraints the registry's norm
and degree-7 bodies and the C opener circuit are built from; with
them and `NORM_EMBED` every builder of `proof/gf8_circuit.h` has a
statement.

### 5.1 ASSERT_ZERO

```
ASSERT_ZERO %a
```

- **Semantics.** Verifier checks `a = 0`.
- **Lowered form.** `voleith_gf8_assert_zero` (ZERO constraint).
- **Vector form.** `ASSERT_ZERO %v` with a vector
  operand (§3.5) checks every element: one ZERO constraint per
  element, in element order. A zero-length operand adds nothing.

### 5.2 ASSERT_EQUAL

```
ASSERT_EQUAL %a %b
```

- **Semantics.** Verifier checks `a = b`.
- **Lowered form.** `voleith_gf8_assert_equal` (EQUAL constraint).
- **Vector form.** `ASSERT_EQUAL %x %y` with
  vector operands (§3.5). When either operand is a whole vector or a
  `++` chain, both MUST have the same length (type error otherwise),
  and the statement lowers to one EQUAL constraint per element pair,
  in element order.

### 5.3 ASSERT_PRODUCT

```
ASSERT_PRODUCT %a %b %c
```

- **Semantics.** Verifier checks `a . b = c` on three already-
  defined wires. At the IR level it is just a three-wire predicate;
  under the VOLEitH binding it is the QuickSilver
  multiplication-check entry point.
- **Lowered form.** `voleith_gf8_assert_product` (PRODUCT
  constraint).

### 5.4 ASSERT_BIT

```
ASSERT_BIT %a -> %a2 : bit
```

- **Semantics.** Narrows `%a : byte` to `bit` by constraining
  `a . a = a` (true iff `a` is 0 or 1). Binds a NEW name to the SAME
  wire: `%a2` and `%a` are one wire, with the refined type attached
  to `%a2` from this statement onward (§2.2). The `: bit` annotation
  is REQUIRED.
- **Lowered form.** `ASSERT_PRODUCT(%a, %a, %a)`; no fresh wire.

### 5.5 ASSERT_CONST

```
ASSERT_CONST %a 0x63
```

- **Semantics.** Sugar: verifier checks `a = k`.
- **Lowered form.** `ASSERT_ZERO(ADD_CONST(%a, k))`: one fresh
  XOR_CONST wire plus one ZERO constraint.

### 5.6 ASSERT_PRODUCT3

```
ASSERT_PRODUCT3 %a %b %c %d
```

- **Semantics.** Verifier checks `a . b . c = d` on four already-
  defined scalar wires.
- **Cost.** One assertion. No wire, no nonlinear-mul, no witness slot.
  QuickSilver degree 2.
- **Lowered form.** `voleith_gf8_assert_product3` (PRODUCT3
  constraint; operands `a`, `b`, `c`, `d` in that order).
- **Parameter sets.** v2 sets only. This is the constraint the norm
  bodies use, and the reference binding does not carry it on a v3
  set: prove and verify return an error there for a circuit that
  holds one (`proof/gf8_proof.c`), as they do for a norm body (§7.3).
  On a v3 set write the product with two `MUL` gates and an
  `ASSERT_EQUAL`.

### 5.7 ASSERT_LT

```
ASSERT_LT %a %b
ASSERT_LT %a2 ++ %a1 ++ %a0 %b2 ++ %b1 ++ %b0
```

- **Semantics.** Verifier checks `value(a) < value(b)`. Each operand
  is a vector of `w` bits read as an unsigned integer, **most
  significant bit first**: `value(a) = sum over i of a[i] . 2^(w-1-i)`.
- **Operands.** Two vector operands (§3.5) of the same length `w`,
  `1 <= w <= MAX_LT_WIDTH`. Every wire of both MUST be typed `bit`
  (§2.2). The underlying constraint does not force its wires into
  {0, 1}; this rule is what does. `BIT` (§4.3.4) gives the bits of a
  byte with the type attached.
- **Cost.** One assertion. No wire, no nonlinear-mul, no witness slot.
  QuickSilver degree `w + 1`: a circuit that holds an `ASSERT_LT` of
  width 2 or more has degree above 2 and is proven with a v3 parameter
  set (§7.3). `ASSERT_LT_BYTES` (§5.8) is the comparison at degree 2.
- **Lowered form.** `voleith_gf8_assert_lt(a, b, w)`: one entry of the
  less-than table (§8.4, section 0x03) holding the `2w` wire ids, `a`
  then `b`.
- **Errors.** An operand wire not typed `bit`, a length mismatch and
  `w = 0` are type errors. `w > MAX_LT_WIDTH` is `ERR_LIMIT`.

### 5.8 ASSERT_LT_BYTES

```
ASSERT_LT_BYTES %a %b
```

- **Semantics.** Verifier checks `value(a) < value(b)`. Each operand
  is a vector of `n` bytes read as an unsigned integer, **byte 0 least
  significant**: `value(a) = sum over j of a[j] . 256^j`. The byte
  order is that of the C builder; it is not the bit order of
  `ASSERT_LT`.
- **Operands.** Two vector operands (§3.5) of the same length
  `n >= 1`. Any byte wires.
- **Cost.** (24n, 24n, 1). QuickSilver degree 2, so it proves on v2
  and v3 sets.
- **Lowered form.** Sugar. The gate sequence of
  `voleith_indexed_merkle_gf8_assert_lt(a, b, n)`
  (`circuits/indexed_merkle_vt_gf8_circuit.h`):

  ```
  lt = CONST 0x00
  eq = CONST 0x01
  for j = n-1 down to 0, for k = 7 down to 0:
      x  = LINEAR_MAP [1<<k 0 0 0 0 0 0 0] a[j]     # bit k, as BIT
      y  = LINEAR_MAP [1<<k 0 0 0 0 0 0 0] b[j]
      nx = ADD_CONST x 0x01
      h  = MUL nx y
      u  = MUL eq h
      lt = ADD lt u
      d  = ADD x y
      e  = ADD_CONST d 0x01
      eq = MUL eq e
  t = ADD_CONST lt 0x01
  ASSERT_ZERO t
  ```

  That is 2 CONST wires, `72n` gate wires of which `24n` are MUL, one
  closing XOR_CONST wire and one ZERO constraint: `75 + 72(n-1)` wires
  and `73 + 72(n-1)` gates.
- **Errors.** A length mismatch and `n = 0` are type errors.

### 5.9 ASSERT_IN_RANGE

```
ASSERT_IN_RANGE %value %low %high
```

- **Semantics.** Verifier checks `low <= value <= high`, both ends
  included. The three operands are `n`-byte unsigned integers, byte 0
  least significant, as in §5.8.
- **Operands.** Three vector operands (§3.5) of the same length
  `n >= 1`, in the order value, low, high. A bound may be a WITNESS,
  an INSTANCE or a constant.
- **Cost.** (48n, 48n, 2). QuickSilver degree 2.
- **Lowered form.** Sugar. The gate sequence of
  `voleith_assert_in_range_gf8(value, low, high, n)`
  (`circuits/range_gf8_circuit.h`). With `LT(x, y)` the §5.8 sequence
  without its last two lines (the two CONST wires and the `72n` gate
  wires, ending at `lt`):

  ```
  r1 = LT(value, low)
  ASSERT_ZERO r1
  r2 = LT(high, value)
  ASSERT_ZERO r2
  ```

  That is `2 . (2 + 72n)` wires, `144n` gates of which `48n` are MUL,
  and two ZERO constraints.
- **Errors.** A length mismatch and `n = 0` are type errors.

### 5.10 ASSERT_D7_SBOX

```
ASSERT_D7_SBOX %in %out
```

- **Semantics.** Verifier checks `out[i] = S(in[i])` for every `i`,
  where `S` is the AES S-box (FIPS 197): the field inverse, with 0
  mapped to 0, then the affine map.
- **Operands.** Two vector operands (§3.5) of the same length
  `n >= 1`. Any byte wires; two scalars are a batch of one.
- **Cost.** One assertion. No wire, no nonlinear-mul, no witness slot.
  QuickSilver degree 7, so v3 sets only.
- **Lowered form.** `voleith_gf8_assert_d7_sbox(in, out, n)`: one
  entry of the degree-7 S-box table (§8.4, section 0x04).
- **Errors.** A length mismatch and `n = 0` are type errors.

### 5.11 ASSERT_AES_NORM_ROUNDPAIR

```
ASSERT_AES_NORM_ROUNDPAIR 0 %state %norm %s_tilde %k0
```

- **Semantics.** Two AES rounds in the paired-round norm form. With
  `a = state` the S-box inputs of the first round and `c = norm`, let
  `u[i] = A(a[i]^16 . c[i])`, `A` being the affine map of the S-box.
  Verifier checks

  ```
  s_tilde = ShiftRows(SubBytes(MixColumns(ShiftRows(u)) + k0))
  ```

  `u[i]` is `S(a[i])` when `c[i] = a[i]^-17`. The entry does not
  assert that: write `ASSERT_PRODUCT3 %c %a2 %a16 %a` per byte, with
  `a2` and `a16` the `SQUARE` and fourth `SQUARE` of `a` (§5.6), as
  the C builder does. `s_tilde` is the state after the second round's
  SubBytes and ShiftRows; that round's MixColumns and key addition are
  ordinary gates on `s_tilde`.
- **Parameters.** One integer literal, `0` or `1`: `1` when the
  pair's second round is the cipher's final round. It is stored in
  the table entry and is part of the fingerprint. The relation checked
  is the same for both values.
- **Operands.** Four vector operands (§3.5) of 16 bytes each: the
  state is in the AES byte order (column-major).
- **Cost.** One assertion. No wire, no nonlinear-mul, no witness slot.
  QuickSilver degree 2. v2 sets only (§4.6).
- **Lowered form.**
  `voleith_gf8_assert_aes_norm_roundpair(state, norm, s_tilde, k0, 16, last)`:
  one entry of the AES norm table (§8.4, section 0x01).
- **Errors.** A flag other than `0` or `1` is `ERR_GATE`. An operand
  whose length is not 16 is a type error.

### 5.12 ASSERT_AES_D7_ROUNDPAIR

```
ASSERT_AES_D7_ROUNDPAIR %state %s_tilde %k_odd
```

- **Semantics.** Two AES rounds in the degree-7 form. With `state`
  the S-box inputs of the first round, verifier checks

  ```
  s_tilde = ShiftRows(SubBytes(MixColumns(ShiftRows(SubBytes(state))) + k_odd))
  ```

  as a match between the first round computed forward from `state`
  and the second computed backward from `s_tilde`. No norm wires are
  involved.
- **Operands.** Three vector operands (§3.5) of 16 bytes each.
- **Cost.** One assertion. No wire, no nonlinear-mul, no witness slot.
  QuickSilver degree 7, so v3 sets only.
- **Lowered form.**
  `voleith_gf8_assert_aes_d7_roundpair(state, s_tilde, k_odd, 16)`:
  one entry of the AES degree-7 table (§8.4, section 0x05).
- **Errors.** An operand whose length is not 16 is a type error.

### 5.13 ASSERT_GROSTL_NORM_ROUNDPAIR

```
ASSERT_GROSTL_NORM_ROUNDPAIR 0 1 [0 1 2 3 4 5 6 7] %state %norm %s_tilde
```

- **Semantics.** Two rounds of a Grostl permutation in the
  paired-round norm form: §5.11 with Grostl's linear layer and a
  public round constant in place of the round key. With `u` as in
  §5.11, verifier checks

  ```
  s_tilde = ShiftBytes(SubBytes(MixBytes(ShiftBytes(u)) + RC))
  ```

  where `RC` is the AddRoundConstant of the permutation `q` at round
  `round`. `state` is the first round's S-box input, that is, the
  state with the first round's constant already added (a free
  `ADD_CONST` per byte). As in §5.11 the per-byte norm relation is
  written separately with `ASSERT_PRODUCT3`.
- **Parameters.** In order: `q`, `0` for the P permutation and `1` for
  Q; `round`, the number of the pair's second round, `0..255`; and the
  eight ShiftBytes row shifts in square brackets, each `0..255`, taken
  modulo the column count. Grostl's shifts are `[0 1 2 3 4 5 6 7]` (P)
  and `[1 3 5 7 0 2 4 6]` (Q) for the 64-byte state, and
  `[0 1 2 3 4 5 6 11]` (P) and `[1 3 5 11 0 2 4 6]` (Q) for the
  128-byte state. All ten values are part of the fingerprint.
- **Operands.** Three vector operands (§3.5) of the same length, 64
  bytes (8 columns, Grostl-256) or 128 bytes (16 columns,
  Grostl-512). Byte `r + 8 c` is row `r` of column `c`.
- **Cost.** One assertion. No wire, no nonlinear-mul, no witness slot.
  QuickSilver degree 2. v2 sets only (§4.6).
- **Lowered form.**
  `voleith_gf8_assert_grostl_norm_roundpair(state, norm, s_tilde, len, len / 8, shift, q, round)`:
  one entry of the Grostl norm table (§8.4, section 0x02).
- **Errors.** A `q` other than `0` or `1`, a `round` or a shift above
  255, and a bracket that does not hold exactly eight integer literals
  are `ERR_GATE`. A length other than 64 or 128, and operands of
  unequal length, are type errors. The C builder accepts every
  multiple of 8 up to 128; the statement accepts Grostl's two states.

### 5.14 ASSERT_GROSTL_D7_ROUNDPAIR

```
ASSERT_GROSTL_D7_ROUNDPAIR 1 3 [1 3 5 7 0 2 4 6] %state %s_tilde
```

- **Semantics.** Two rounds of a Grostl permutation in the degree-7
  form. Verifier checks

  ```
  s_tilde = ShiftBytes(SubBytes(MixBytes(ShiftBytes(SubBytes(state))) + RC))
  ```

  with `RC` and `state` as in §5.13.
- **Parameters.** As §5.13.
- **Operands.** Two vector operands (§3.5) of the same length, 64 or
  128 bytes.
- **Cost.** One assertion. No wire, no nonlinear-mul, no witness slot.
  QuickSilver degree 7, so v3 sets only.
- **Lowered form.**
  `voleith_gf8_assert_grostl_d7_roundpair(state, s_tilde, len, len / 8, shift, q, round)`:
  one entry of the Grostl degree-7 table (§8.4, section 0x06).
- **Errors.** As §5.13.

### 5.15 ASSERT_SYNDROME

```
ASSERT_SYNDROME 3 2 0x0B %i0 ++ %i1 %s
ASSERT_SYNDROME 3 1 %i0 ++ %i1 %s
```

- **Semantics.** The syndrome relation `s = H . e^T` of a quasi-cyclic
  code over GF(2), with the error vector `e` given by the positions of
  its ones. `H` has `p` rows and `n0 . p` columns: `n0 - 1` circulant
  `p x p` blocks followed by the identity. Block `b` is given by `p`
  bits `m_b`, and its entry at row `j`, column `l` is bit
  `(j - l) mod p` of `m_b`. Each index names one column, `g = b . p + l`.
  Verifier checks, for every `j` in `0..p-1`,

  ```
  s[j] = sum over the t indexes g of H[j, g]        (in GF(2))
  ```

  An index at or above `n0 . p` names no column and adds nothing. The
  relation does not bound an index and does not make two indexes
  differ; a circuit that needs either adds `ASSERT_LT` statements, as
  the C opener circuit does (`circuits/rs_opener_gf8_circuit.c`).
- **Parameters.** In order: `idx_bits`, the width of one index,
  `1..MAX_SYNDROME_INDEX_BITS`; `n0 >= 1`; and the matrix, a byte
  string (§3.3) holding `m_0 .. m_(n0-2)`, each `ceil(p / 8)` bytes,
  bit `a` of `m_b` being bit `a mod 8` of its byte `a / 8`. The matrix
  is present iff `n0 >= 2` and its length MUST be
  `(n0 - 1) . ceil(p / 8)`. Every byte of it is part of the
  fingerprint as written, the unused high bits of each block's last
  byte included.
- **Operands.** Two vector operands (§3.5). The first holds the
  indexes: `t . idx_bits` wires, index `k` at positions
  `k . idx_bits ..`, **most significant bit first**; `t >= 1` is its
  length over `idx_bits`. Every wire of it MUST be typed `bit` (§2.2):
  the constraint does not force its wires into {0, 1}. The second is
  `s`, of length `p >= 1`; it needs no `bit` type, since the relation
  fixes each `s[j]` to 0 or 1. Every wire of `s` MUST be **public**:
  an INSTANCE wire, a constant, or the output of a gate that costs no
  witness slot all of whose operands are public. The prover and the
  verifier take `s` as known values; over a WITNESS wire, or the
  output of a `MUL`, the relation has no valid proof, so the statement
  is refused.
- **Cost.** One assertion. No wire, no nonlinear-mul, no witness slot.
  QuickSilver degree `idx_bits`: above 2 the circuit is proven with a
  v3 set (§4.6). Syndrome work `t . 2^idx_bits + ones . p` (§3.7),
  counted against `MAX_SYNDROME_WORK`: an index wider than the
  columns need doubles the work with each bit.
- **Lowered form.**
  `voleith_gf8_assert_syndrome(idx, s, t, idx_bits, p, n0, M)`: one
  entry of the syndrome table (§8.4, section 0x07).
- **Errors.** `idx_bits = 0`, `n0 = 0` and a matrix of the wrong
  length (one present with `n0 = 1`, or absent with `n0 >= 2`,
  included) are `ERR_GATE`. `idx_bits > MAX_SYNDROME_INDEX_BITS`,
  `n0 . p > MAX_SYNDROME_COLUMNS` and a syndrome work of the file
  above `MAX_SYNDROME_WORK` are `ERR_LIMIT`. An index wire not
  typed `bit`, an index operand whose length is zero or not a multiple
  of `idx_bits`, `p = 0`, and a wire of `s` that is not public are
  type errors.

---

## 6. Subcircuits

### 6.1 Definitions

```
subcircuit user/aes_keystream (%key : byte[16], %nonce : byte[16]) -> (%ks : byte[16]) {
    ...
}
```

- Definitions are top-level only: no nesting, no inline-at-call-site
  bodies.
- A subcircuit MUST be defined before its first call. Together with
  define-before-use this makes recursion (direct or mutual)
  unrepresentable; the parser additionally bounds inlining depth
  against `MAX_INLINE_DEPTH`.
- The top level and each body are separate scopes with no visibility
  between them. Bodies see only their parameters; there are no
  captures of top-level wires.
- Signature parameter types are wire types only: `byte`, `bit`,
  `byte[N]`, `bit[N]`. Type parameters (the node-hash type a
  Merkle/indexed-Merkle/ring-sig construction is built over) do NOT
  appear in subcircuit signatures. A bracketed selector appears
  between the path and the argument list on the six hash-parametric
  entries only (§7.5):
  `stdlib/crypto/merkle/path_secret[grostl_256_fixed_norm](...)`. A
  bracket on any other call (a standalone entry of §7.2 or a `user/*`
  call) is a parse error. A hash-parametric entry called WITHOUT a
  bracket is also a parse error. The closed node-hash-type set is in
  §7.4 and the static rules for the selector are in §7.5.
- A name appears at most once in the parameter list and at most once
  in the output list; a second appearance is a redefinition (S1). The
  two lists are checked separately: an output MAY carry the name of a
  parameter. The body cannot define that name again, so such an
  output is the argument.
- Body statements are wire declarations except `INSTANCE` (§3.5),
  gates, assertions, and calls.
- A subcircuit MAY have zero outputs (assertion-only bodies, e.g.
  range checks), written by OMITTING the `-> ( ... )` clause in the
  definition and the `-> %out` clause at the call site. An empty
  `-> ()` is not legal syntax: one spelling per construct. A
  zero-parameter subcircuit writes `()`.

### 6.2 Calls

```
stdlib/crypto/aes/encrypt_128_norm(%key, %pt) -> %ct
stdlib/crypto/kdf/ctr_cmac_aes_128_norm[32](%key, %fixed) -> %okm
user/split_state(%s) -> %lo, %hi
user/range_check(%x)
```

- A registry call may carry a bracket between the path and the
  argument list. It holds the call's build-time values: a node-hash
  type (§7.5.1) or a selector list (§6.5). A `user/*` call takes no
  bracket.
- Arguments are parenthesized and comma-separated; each argument is
  a scalar operand, a whole vector, or a `++` concatenation chain
  (§3.5). Arguments match the signature positionally; a `++` chain's
  length is the sum of its operands' lengths, a scalar counting as
  `byte[1]`. Length mismatch is a type error.
- An argument bound to a `bit` or `bit[N]` parameter MUST be
  `bit`-typed: every operand of the argument is a `bit` wire or a
  `bit` vector (§2.2). A `byte` argument there is a type error. The
  body may use the parameter as a `MUX` selector or an `ASSERT_LT`
  operand, and a `byte` wire bound to it would carry no booleanity
  constraint. `bit <: byte`, so a `bit` argument is accepted by a
  `byte` parameter. The registry entries of §7 take `byte` inputs
  only.
- The output `wire-list` length MUST equal the definition's output
  count; each output binds one fresh name of the declared output
  type (vector outputs bind one vector name). The output clause is
  present iff the definition has outputs.
- Zero-length vectors (`byte[0]`) are legal in signatures and at
  call sites (e.g. the empty CMAC message, RFC 4493 Example 1).

### 6.3 Namespace and hash-pinning rules

- A `subcircuit stdlib/crypto/...` definition is a parse error.
- A call to a `stdlib/crypto/*` name absent from the bundled
  registry for the declared `stdlib` version is a parse error. There
  is no fallback to "treat as `user/`", no partial-support handling,
  and no cross-version substitution.
- Every `stdlib/structural/*` call or definition is a parse error
  (the bundled structural set is empty; §7.7).
- Definitions MUST be in `user/*`.

The first two rules are the hash-pinning enforcement (§2.5): no
Shipshape file can cause a conformant parser to instantiate a gate
sequence for a `stdlib/crypto/*` name that differs from the bundled
registry's canonical body for that name at the declared version.

### 6.4 Inlining semantics

Every call site is replaced at parse time by the body's gate
sequence: the registry-canonical body for Tier 2a calls, the in-file
definition for `user/*` calls. Inlined `WITNESS` declarations land
at the call site in body order (§2.4). Each call site is recorded as
an implicit region marker in the parser's side-table output (§2.6);
regions never enter the lowered circuit and never affect the
fingerprint.

### 6.5 Selectors

A selector is a build-time value of a registry call. It is written in
the bracket after the entry's name and is not a wire: it carries no
witness and no instance bytes, and the body the call lowers to is
built at it. The output length of a key derivation is a selector.

```
stdlib/crypto/kdf/ctr_cmac_aes_128_norm[32](%key, %fixed) -> %okm
```

The bracket holds a comma-separated list (Appendix A `sel-list`). A
selector is one of:

| Form | Written as | Declared with |
| --- | --- | --- |
| Integer | an integer literal (§3.3) | the least and the greatest value |
| Byte string | a byte string, or a byte literal for one byte (§3.3) | the least and the greatest length in bytes |
| Identifier | a bare identifier | a closed set of names |

The entries of `crypto-v1` declare integers (§7.2) and node-hash
types (§7.5); none declares a byte string.

Each registry entry declares its selectors: how many, and the form
and range of each, in order (§7.2, §7.5). At most
`MAX_SELECTORS` = 2 are declared by one entry. Normative rules:

- A call to an entry that declares selectors MUST carry the bracket,
  with exactly the declared number of selectors, each of the declared
  form. A missing bracket, a wrong number, a wrong form, or an
  identifier that is not in the declared set is `ERR_REGISTRY`.
- An integer outside the declared range, or a byte string whose
  length is outside the declared range, is `ERR_LIMIT`.
- A call to an entry that declares no selector MUST NOT carry a
  bracket (`ERR_REGISTRY`). A `user/*` call MUST NOT carry one.
- A token in the bracket that is none of the three forms, an empty
  bracket, and a trailing comma are syntax errors.
- Whitespace inside the bracket is permitted around a selector and
  around a comma.

The selector values are checked before the argument count and the
argument lengths. Those, the inferred length parameter and the
instantiation bounds are then checked as for any registry call
(§7.1); a length in a signature may
be the value of an integer selector (`out : byte[len]`).

**Identity.** The selector values are part of what the call lowers
to, so they are in the circuit and in its fingerprint (§8): two calls
of one entry with different selector values lower to different
circuits. The body hash of an entry is the fingerprint of its
standalone body at given selector values and length parameter (§7.1).

**Region name.** The region (§2.6) of a call with a selector list is
named EXACTLY `<fqn>[<sel>,<sel>]`: the selectors in order, separated
by one comma, no spaces; an integer in decimal without leading zeros,
a byte string as `0x` and lowercase hex digits. Two spellings of one
byte string (upper or lower case digits) are one call: the same
circuit and the same region name. The parser also records the
selector values on the region (`parsers/shipshape.h`).

The six hash-parametric entries (§7.5) declare one selector, an
identifier, which is the node-hash type; §7.5.1 has their rules.

---

## 7. Standard library: the crypto-v1 registry

This section defines the `crypto-v1` registry of format major 2: 19
standalone entries (§7.2), 16 node-hash types (§7.4) and 6
hash-parametric entries (§7.5). Everything here has introduced
version 1.

### 7.1 Registry model

Tier 2a entries come in three kinds:

- **FIXED.** Constant signature, single frozen body hash.
- **PARAMETRIC.** Takes one compile-time integer parameter (a message
  length). The body is the deterministic output of the bundled
  generator for the given parameter value; the body hash is a function
  of `(name, param)`, computed identically by any conformant
  implementation.
- **HASH-PARAMETRIC.** Takes a node-hash TYPE, supplied by a bracket
  selector at the call site, and up to three integer parameters
  (§7.5). The body hash is a function of `(name, type, params)`.

A FIXED or PARAMETRIC entry may also declare selectors (§6.5). Its
body is then built at the selector values too, and its body hash is a
function of `(name, selectors, param)`.

A length parameter is supplied only by inference from the lengths of
vector arguments at the call site (a `msg : byte[n]` parameter takes
`n` from the actual argument's length); a value that no argument
length gives is a selector. Parameter values are bounded
by `MAX_VECTOR_LEN` and derived block counts by
`MAX_BLOCKS_PER_OPCODE`, checked during instantiation before any
gates are emitted.

**Bodies and interoperability.** The normative body of every entry is
the gate sequence emitted by the C builder named in §7.2 and §7.5. A
file that consists of one call to an entry, with the entry's inputs
declared as `WITNESS` vectors in signature order, lowers to the
circuit that builder produces on the same inputs, with the same
fingerprint (§8.5). Nothing beyond that is
promised for a circuit a file composes itself: a file that builds a
construction out of several calls (for example a Merkle path out of
`node_hash/leaf` and `node_hash/inode`, §9.3) defines its own circuit,
and its fingerprint is not that of any C builder.

The freeze and CI process is:

1. The registry freeze tool (`tools/shipshape_registry_freeze`)
   builds every FIXED body, a parameter grid of every PARAMETRIC
   body, a `(selectors, param)` grid of every body with selectors,
   and a `(type, params)` grid over all 16 node-hash types for
   every HASH-PARAMETRIC body via the C builders, fingerprints each
   (§8), and emits the frozen table (FQN, kind, signature, parameter
   bounds, selector declarations and the selector values of each
   row, leaf rule, body hashes) as generated C source
   (`parsers/shipshape_registry_table.c`), checked in and
   human-reviewed at each version cut.
2. CI re-derives the table and compares it with the committed one;
   divergence is a release-blocker (§6.3, Tier 2a non-malleability).
3. Any change to a registered body is a new entry in a later stdlib
   version, never an in-place edit (§1.4, §1.5).
4. The PARAMETRIC CI grid covers at minimum the smallest legal
   instantiation, one mid-size, one at each block boundary (e.g. CMAC
   at 16 and 17 bytes), and the published test-vector sizes (RFC 4493
   Examples 1-4, NIST CAVS 14.4 lengths).

Off-grid parameter and selector values parse, prove, and verify
normally; the grid is change-detection sampling only.

### 7.2 Standalone entries

All names abbreviate `stdlib/crypto/...`. Twenty-three entries: three
helper gadgets, eight cipher or hash functions each in a norm and
a degree-7 (d7) form, and two functions with a selector, each in the
two forms.

**Helper gadgets.** These use the 8-bit S-box gadget (one `INV` per
S-box). The AES key schedule inside every `aes/*` and `cmac/*` entry
below is this same key schedule.

| FQN | Kind | Signature | Witness slots | C builder |
| --- | --- | --- | --- | --- |
| `aes/sbox` | FIXED | `(in : byte) -> (out : byte)` | 1 | `voleith_aes_gf8_sbox` |
| `aes/keyschedule_128` | FIXED | `(key : byte[16]) -> (rk : byte[176])` | 40 | `voleith_aes128_gf8_expand_key` |
| `aes/keyschedule_256` | FIXED | `(key : byte[32]) -> (rk : byte[240])` | 52 | `voleith_aes256_gf8_expand_key` |

**Norm and d7 entries.** Each row is two entries: the name with the
suffix `_norm` and the name with the suffix `_d7`. Both compute the
same function with the same signature; they differ in the S-box
arithmetization, hence in the witness they commit, in the circuit
they lower to and in the body hash.

- `_norm`: the FAEST paired-round "norm" S-box arithmetization.
- `_d7`: the FAEST v3 degree-7 S-box arithmetization. The AES d7
  bodies use meet-in-the-middle round matching (the state is committed
  on every second round).

| Name (add `_norm` or `_d7`) | Kind | Signature | Witness slots, norm | Witness slots, d7 |
| --- | --- | --- | --- | --- |
| `aes/encrypt_rounds_128` | FIXED | `(rk : byte[176], pt : byte[16]) -> (ct : byte[16])` | 120 | 80 |
| `aes/encrypt_128` | FIXED | `(key : byte[16], pt : byte[16]) -> (ct : byte[16])` | 160 | 120 |
| `aes/encrypt_rounds_256` | FIXED | `(rk : byte[240], pt : byte[16]) -> (ct : byte[16])` | 168 | 112 |
| `aes/encrypt_256` | FIXED | `(key : byte[32], pt : byte[16]) -> (ct : byte[16])` | 220 | 164 |
| `cmac/aes_128` | PARAMETRIC `n >= 0` | `(key : byte[16], msg : byte[n]) -> (tag : byte[16])` | `160 * n_aes` | `120 * n_aes` |
| `cmac/aes_256` | PARAMETRIC `n >= 0` | `(key : byte[32], msg : byte[n]) -> (tag : byte[16])` | `220 * n_aes` | `164 * n_aes` |
| `grostl/hash_256` | PARAMETRIC `n >= 0` | `(msg : byte[n]) -> (out : byte[32])` | `960 * b + 480` | `640 * b + 320` |
| `grostl/hash_512` | PARAMETRIC `n >= 0` | `(msg : byte[n]) -> (out : byte[64])` | `2688 * b + 1344` | `1792 * b + 896` |

"Witness slots" is the number of witness wires the body adds at the
call site (§2.4); the entry's inputs are not counted. No standalone
body contains a `MUL` or a `MUX` (nonlinear-mul count 0).

The numbers are measured on the C builders (2026-12-17). The FIXED
values are exact. The PARAMETRIC formulas reproduce every measured
point: `n_aes = voleith_aes_cmac_norm_gf8_n_aes_calls(n)`, measured at
`n` = 0, 16, 17, 40, 64 (`n_aes` = 2, 2, 3, 4, 5); for `grostl/hash_256`
`b = ceil((n + 9) / 64)`, measured at `n` = 0, 55, 56, 119, 120
(`b` = 1, 1, 2, 2, 3); for `grostl/hash_512` `b = ceil((n + 9) / 128)`,
measured at `n` = 0, 119, 120, 247, 248 (`b` = 1, 1, 2, 2, 3).

C builders:

| Name | `_norm` builder | `_d7` builder |
| --- | --- | --- |
| `aes/encrypt_rounds_128` | `voleith_aes128_norm_gf8_encrypt_rk` | `voleith_aes128_d7_gf8_encrypt_rk` |
| `aes/encrypt_128` | `voleith_aes128_norm_gf8_circuit` | `voleith_aes128_d7_gf8_circuit` |
| `aes/encrypt_rounds_256` | `voleith_aes256_norm_gf8_encrypt_rk` | `voleith_aes256_d7_gf8_encrypt_rk` |
| `aes/encrypt_256` | `voleith_aes256_norm_gf8_circuit` | `voleith_aes256_d7_gf8_circuit` |
| `cmac/aes_128`, `cmac/aes_256` | `voleith_aes_cmac_norm_gf8_circuit` | `voleith_aes_cmac_d7_gf8_circuit` |
| `grostl/hash_256` | `voleith_grostl256_norm_gf8_circuit` | `voleith_grostl256_d7_gf8_circuit` |
| `grostl/hash_512` | `voleith_grostl512_norm_gf8_circuit` | `voleith_grostl512_d7_gf8_circuit` |

There is no `aes/sbox_norm`, `aes/sbox_d7`, `aes/keyschedule_*_norm`
or `aes/keyschedule_*_d7`: neither arithmetization has a standalone
single-S-box body, and the key schedule is the helper gadget above in
both.

**Entries with a selector (§6.5).** Each row is again two entries,
`_norm` and `_d7`.

| Name (add `_norm` or `_d7`) | Kind | Selector | Signature | Witness slots, norm | Witness slots, d7 |
| --- | --- | --- | --- | --- | --- |
| `kdf/ctr_cmac_aes_128` | PARAMETRIC `0 <= n <= 1020` | `len`: integer, 1 .. 1,048,576 | `(key : byte[16], fixed : byte[n]) -> (out : byte[len])` | `160 * n_aes` | `120 * n_aes` |
| `kdf/ctr_cmac_aes_256` | PARAMETRIC `0 <= n <= 1020` | `len`: integer, 1 .. 1,048,576 | `(key : byte[32], fixed : byte[n]) -> (out : byte[len])` | `220 * n_aes` | `164 * n_aes` |

- **`kdf/ctr_cmac_aes_*`** is the KDF in Counter Mode of NIST SP
  800-108r1 (its Section 4.1) with AES-CMAC as the PRF and a 32-bit
  big-endian counter: `out` is the first `len` bytes of
  `K(1) || K(2) || ...`, `K(i) = CMAC(key, [i]_32be || fixed)`. `fixed`
  is the whole FixedInputData; the entry adds nothing to it, so a
  label, a separator, a context or an encoded length are the caller's
  to put there. `n_aes = ceil(len / 16) * c`, where `c` is the AES
  call count of one CMAC over `4 + n` bytes (the `n_aes` of
  `cmac/aes_*` at message length `4 + n`). The bound on `n` is the
  C builder's. `len` is also bounded by `MAX_BLOCKS_PER_OPCODE` on
  `n_aes` and by the wire budget (`ERR_LIMIT`).

The witness-slot formulas reproduce the points measured on the C
builders (2026-12-20): `(n, len)` = (0, 16), (12, 16), (13, 16),
(12, 17), (12, 32), (60, 40), where `n_aes` = 2, 2, 3, 4, 4, 15. Those
six points are the freeze grid of each KDF entry.

| Name | `_norm` builder | `_d7` builder |
| --- | --- | --- |
| `kdf/ctr_cmac_aes_128`, `kdf/ctr_cmac_aes_256` | `voleith_kdf_ctr_cmac_norm_gf8_circuit` | `voleith_kdf_ctr_cmac_d7_gf8_circuit` |


### 7.3 Usage notes for circuit authors

- **Norm or d7: the parameter set decides.** The norm bodies and the
  helper gadgets have QuickSilver degree 2 and are proven with a v2
  parameter set. The d7 bodies have QuickSilver degree 7; a v2
  parameter set proves degree 2 only (`proof/gf8_circuit.h`), so a
  circuit that contains a d7 body is proven with a v3 parameter set.
  The node-hash types of §7.4 split the same way: the leaf and inode
  circuits of every `_norm` type measure degree 2, those of every
  `_d7` type degree 7.
- **Hoist the AES key schedule.** `encrypt_128_*` / `encrypt_256_*` are
  convenience forms that re-run the key schedule on every call. Any
  circuit encrypting more than once under the same key SHOULD call
  `keyschedule_*` once and `encrypt_rounds_*` per block.
- **The CMAC bodies are monolithic.** They re-derive the AES key
  schedule and CMAC subkeys per call, exactly as the C builders do.
- **Domain separation is the caller's job** for the standalone hashes:
  `grostl/hash_*` is the raw hash. The node hashes of §7.4 carry their
  own leaf/inode separation.
- **`cmac/*` admits `n = 0`** (RFC 4493 Example 1); pass a declared
  `byte[0]` vector.

### 7.4 Node-hash types

The node-hash type is a compile-time TYPE supplied by the bracket
selector of a hash-parametric call (§7.5), not a wire. The closed set
has 16 names: eight node hashes, each as `_norm` and `_d7`. The type
id of a `_norm` type is even and that of its `_d7` twin is the next
odd number.

| Type name (add `_norm` or `_d7`) | Type id, norm / d7 | Node bytes | Fixed leaf bytes | Leaf capacity bytes |
| --- | --- | --- | --- | --- |
| `aes_dm` | 0 / 1 | 16 | none (variable) | none |
| `hirose` | 2 / 3 | 32 | none (variable) | none |
| `hirose_fixed_32` | 4 / 5 | 32 | 32 | 32 |
| `hirose_fixed_96` | 6 / 7 | 32 | 32 | 96 |
| `grostl_256_fixed` | 8 / 9 | 32 | 32 | 64 |
| `grostl_512_fixed` | 10 / 11 | 64 | 64 | 128 |
| `grostl_256_fixed_128` | 12 / 13 | 32 | 32 | 128 |
| `grostl_512_fixed_256` | 14 / 15 | 64 | 64 | 256 |

The columns are the fields of the C descriptor
(`voleith_node_hash_vt` in `circuits/node_hash_vt.h`): `node_bytes`,
`fixed_leaf_bytes`, `leaf_block_bytes`. For every type with a fixed
leaf width, that width equals the node width. A "variable" type hashes
leaf data of any length within the entry's bounds.

Each type names one C descriptor declared in
`circuits/node_hash_vt.h` (for example `hirose_fixed_32_norm` is
`voleith_node_hash_hirose_fixed32_norm`); the leaf and inode bodies of
a type are that descriptor's leaf and inode circuits.

The set is closed under `crypto-v1`. An unknown type name in a bracket
selector is `ERR_REGISTRY`, as is a type whose introduced stdlib
version exceeds the file's declared version.

### 7.5 Hash-parametric entries

Six entries take a node-hash type. They are hash-pinned (Tier 2a) for
the reason given in §2.5: the security-critical glue (leaf/inode
domain separation, the non-membership comparator, direction-bit
booleanity) lives inside the bundled body, not in the caller's
`user/*` code.

#### 7.5.1 Bracket-selector syntax and rules

A hash-parametric call carries exactly one bracket selector between
the path and the argument list:

```
stdlib/crypto/merkle/path_secret[grostl_256_fixed_norm](%leaf, %sib, %dirs) -> %root
```

Normative rules:

- The bracket selector is REQUIRED on every call to a hash-parametric
  entry. A hash-parametric entry called without a bracket is a parse
  error.
- A type name in a bracket is PERMITTED ONLY on the six entries of
  §7.5.2. The standalone entries that take a bracket take a selector
  list of integers and byte strings (§6.5, §7.2); an identifier there
  is a parse error. A bracket on a standalone entry that declares no
  selector, or on a `user/*` call, is a parse error.
- The selector contains exactly one type name from the closed set
  (§7.4): none of the six entries declares a second selector, so a
  comma-separated list is a parse error (`ERR_REGISTRY`).
- The type name is a bare identifier. Leading and trailing whitespace
  inside the brackets is permitted. The type name is case-sensitive.
- An unknown type name is a parse error (`ERR_REGISTRY`).

#### 7.5.2 Entry table

In all signatures `node` is the selected type's node-byte width
(§7.4). `depth` is `len(dirs)`. `L` (leaf-data width), `tb`
(target/low/hi field width), `ib` (index field width) and `skb`
(secret-key width) are length parameters inferred from the
corresponding argument vectors at the call site (§7.1). Every entry is
available with every one of the 16 types.

| FQN (abbreviated `stdlib/crypto/...`) | Parameters | Signature | Leaf rule (§7.5.3) |
| --- | --- | --- | --- |
| `merkle/path_secret[H]` | `depth >= 1`, `L >= 0` | `(leaf : byte[L], siblings : byte[depth*node], dirs : byte[depth]) -> (root : byte[node])` | capacity on `L` |
| `indexed_merkle/nonmember_secret[H]` | `tb >= 1`, `ib >= 1`, `depth >= 1` | `(target : byte[tb], low : byte[tb], hi : byte[tb], nidx : byte[ib], siblings : byte[depth*node], dirs : byte[depth], root : byte[node])` (assertion-only, no outputs) | indexed record on `2*tb + ib` |
| `ring_sig/v1[H]` | `skb >= 0`, `depth >= 1` | `(sk : byte[skb], dirs : byte[depth], siblings : byte[depth*node], root : byte[node])` (assertion-only, no outputs) | exact on `skb` |
| `node_hash/leaf[H]` | `L >= 0` | `(data : byte[L]) -> (node : byte[node])` | capacity on `L` |
| `node_hash/inode[H]` | none | `(left : byte[node], right : byte[node]) -> (node : byte[node])` | none |
| `merkle/path_from_leaf[H]` | `depth >= 1` | `(leaf_node : byte[node], siblings : byte[depth*node], dirs : byte[depth]) -> (root : byte[node])` | none |

`depth` is at most 2^16; `L` and `skb` are at most `MAX_VECTOR_LEN`.

Bodies:

| Entry | Body |
| --- | --- |
| `merkle/path_secret` | `voleith_merkle_vt_gf8_path_circuit_secret_dir`: leaf hash of `leaf`, then `depth` inode levels |
| `indexed_merkle/nonmember_secret` | `voleith_merkle_vt_gf8_indexed_nonmember_circuit_secret_dir`, then `node` equality assertions between the computed root and `root` |
| `ring_sig/v1` | the type's leaf circuit on `sk`, then `voleith_merkle_vt_gf8_path_from_leaf_node_secret_dir`, then `node` equality assertions between the computed root and `root` |
| `node_hash/leaf` | the type's leaf circuit |
| `node_hash/inode` | the type's inode circuit |
| `merkle/path_from_leaf` | `voleith_merkle_vt_gf8_path_from_leaf_node_secret_dir`: `depth` inode levels starting from `leaf_node`, which is not hashed |

Notes:

- **Directions.** `dirs[k]` is the direction at level `k`, level 0
  being the leaf level: 0 means the accumulated hash is the left
  child, 1 the right child; for leaf index `j`, `dirs[k]` is bit `k`
  of `j`. In `merkle/path_secret`, `merkle/path_from_leaf`,
  `indexed_merkle/nonmember_secret` and `ring_sig/v1` the directions
  are secret: each is selected with a mux per node byte, and the body
  constrains every direction wire to {0, 1}. The caller adds no
  booleanity constraint.
- **Public directions.** There is no entry with public directions. A
  path whose position is public is composed from `node_hash/leaf` and
  `node_hash/inode`, with the order of the two `inode` arguments
  written out per level (§9.3).
- **`siblings`** MUST have length `depth * node`; a mismatch is a type
  error. `siblings[k*node .. (k+1)*node - 1]` is the sibling at level
  `k`.
- **Assertion-only entries.** The call site of
  `indexed_merkle/nonmember_secret` and of `ring_sig/v1` MUST omit the
  `-> (...)` clause (§6.1). `root` is an argument (an `INSTANCE` or
  `CONST` vector at the call site for a public root).
- **`indexed_merkle/nonmember_secret`.** `low` and `hi` are the value
  and the next value of the adjacent leaf record, `nidx` its next
  index; the leaf record hashed is `low ++ hi ++ nidx`. The body
  asserts `low < target` and `target < hi` as `tb`-byte values (byte 0
  is the least significant byte) and the path from that record to
  `root`.
- **`ring_sig/v1`.** The one-way function applied to `sk` and the tree
  hash are the same type `H`.

#### 7.5.3 Leaf rule

Each hash-parametric entry carries one leaf rule, a field of its
frozen registry row. The rule is checked at the call site after the
type resolves; a violation is `ERR_TYPE`.

| Rule | Quantity `q` | Variable type | Type with a fixed leaf width |
| --- | --- | --- | --- |
| none | (no leaf data) | accepted | accepted |
| capacity | `L` | any `L` | `L <=` leaf capacity |
| indexed record | `2*tb + ib` | any | `2*tb + ib <=` leaf capacity |
| exact | `skb` | any `skb` | `skb ==` fixed leaf width |

Leaf capacity and fixed leaf width are the columns of §7.4. The
capacity rule is what the C node-hash builders accept: a fixed-input
node hash takes leaf data of any length from 0 up to its
`leaf_block_bytes` (`circuits/node_hash_vt.h`).

Examples: `merkle/path_secret[hirose_fixed_96_norm]` accepts `L` from
0 to 96 and rejects 97; `ring_sig/v1[hirose_fixed_32_norm]` accepts
`skb = 32` only; `indexed_merkle/nonmember_secret[hirose_fixed_32_norm]`
accepts `tb = 12, ib = 8` (a 32-byte record) and rejects
`tb = 13, ib = 8` (34 bytes).

#### 7.5.4 Region names

Each call site records an implicit region (§2.6) named EXACTLY:

```
stdlib/crypto/<name>[<type>]
```

For example: `stdlib/crypto/merkle/path_secret[grostl_256_fixed_norm]`.
This string is the Tier 2a witness-backend dispatch name (§2.5, §2.6).
The dispatch key is the full bracketed form; dispatch on the
unbracketed path alone is insufficient and MUST NOT be used.

#### 7.5.5 Identity and body hash

Each `(entry, node-hash type, integer params)` triple has a
deterministic body: the output of the C builder of §7.5.2 driven by
the selected type's `voleith_node_hash_vt`. Its body hash is the
fingerprint (§8) of the standalone circuit that declares the entry's
inputs in signature order and inlines the body once. The freeze tool
samples a grid over all 16 types for each entry (§7.1).

#### 7.5.6 Cost

Unlike the standalone entries, the path entries contain nonlinear
gates: the per-node-byte direction muxes, and in
`indexed_merkle/nonmember_secret` the comparator. The cost of a call
is deterministic in `(type, params)` and dominated by the inlined
node-hash calls: one leaf hash plus `depth` inode hashes for
`merkle/path_secret`, `ring_sig/v1` and
`indexed_merkle/nonmember_secret`, `depth` inode hashes for
`merkle/path_from_leaf`, one hash for `node_hash/leaf` and
`node_hash/inode`.

Witness slots of one `node_hash/inode[H]` call, measured on the C
inode circuits (2026-12-17):

| Type (add `_norm` or `_d7`) | Witness slots, norm | Witness slots, d7 |
| --- | --- | --- |
| `aes_dm` | 160 | 120 |
| `hirose`, `hirose_fixed_32`, `hirose_fixed_96` | 776 | 552 |
| `grostl_256_fixed`, `grostl_256_fixed_128` | 1440 | 960 |
| `grostl_512_fixed`, `grostl_512_fixed_256` | 4032 | 2688 |

This document tabulates no other per-call numbers; the count for a
given call is that of the lowered circuit
(`voleith_gf8_circuit_witness_count`, `voleith_gf8_circuit_mul_count`).

### 7.6 Hand composition: KDF-CTR-CMAC

The `kdf/ctr_cmac_aes_*` entries of §7.2 take the output length as a
selector (§6.5): it appears only in the output signature
(`out : byte[len]`), and no argument length can supply it.

SP 800-108 KDF-CTR is also hand-expressible from the `cmac/*` entries
because the counter is a compile-time constant: each iteration is one
CMAC call over `[i]_32be ++ fixed`, with the counter bytes as `CONST`
wires:

```
# K(1) = CMAC(key, [1]_32be || fixed); repeat per 16-byte block,
# incrementing the counter constants. Fragment: %key and %fixed
# are declared earlier.
CONST 0x00 -> %c0
CONST 0x00 -> %c1
CONST 0x00 -> %c2
CONST 0x01 -> %c3
stdlib/crypto/cmac/aes_128_norm(%key, %c0 ++ %c1 ++ %c2 ++ %c3 ++ %fixed) -> %k1
```

Two consequences of writing it by hand: there is no KDF-level region,
so witness-backend dispatch operates at CMAC granularity; and the
hand-composed KDF is a caller-level pattern with no KDF-level
hash-pinning (§7.1), while each embedded `cmac/*` call remains
hash-pinned. This document does not state that the hand-composed
file and the entry lower to one circuit.

### 7.7 Not in the registry

- **`stdlib/structural/*`** is empty. Every call or definition there
  is a parse error (§6.3).
- **A standalone Hirose compression entry.** The Hirose node hashes
  are reachable through the types of §7.4 (`node_hash/leaf[hirose_norm]`,
  `node_hash/inode[hirose_norm]`, and so on). There is no entry for
  one isolated Hirose compression call. The reason recorded in the
  major 1 text (its §7.6) is that the node-hash builders separate leaf
  from inode with a per-role constant that is a circuit constant, not
  a wire, and no call-site syntax can supply it.
- **Path entries with public directions**: composed from
  `node_hash/leaf` and `node_hash/inode` (§7.5.2, §9.3).
- **A ring signature with two hash types** (one for the one-way
  function, one for the tree): `ring_sig/v1` declares one type. The
  bracket grammar takes a list (§6.5); no entry declares two types.
- **The fixed-input Grøstl hash with a caller-chosen initial value**
  (`voleith_grostl{256,512}_{norm,d7}_gf8_node_circuit` called
  directly): no entry, by decision. The Grøstl node hashes of §7.4 are
  that function at fixed initial values, and they are reachable
  through `node_hash/leaf` and `node_hash/inode`. An initial value
  written by the author of a file is outside the free-start analysis
  the library relies on for its node hashes
  (`docs/CIRCUIT_DESIGN.md`, "Hirose vs fixed-input Grøstl"), so the
  registry does not offer it.
- **A Merkle path whose directions are a build-time index, and the
  opener circuit**: no entry. Each would be an entry with a selector
  (an integer index; a parameter-set name).

Parsers reject a call to any name not in §7.2 or §7.5 as an unknown
registry name (`ERR_REGISTRY`, §6.3).

### 7.8 Names removed from major 1

A major 1 file does not parse under major 2 (§3.4). To port one,
change the header to `.shipshape 2` / `stdlib crypto-v1` and replace
each removed name. A removed name in a major 2 file is `ERR_REGISTRY`.

A replacement computes the same function with the same signature. Its
committed witness, its circuit and its fingerprint differ, so proofs
and fingerprints from major 1 do not carry over. Use the `_norm` name
with a v2 parameter set and the `_d7` name with a v3 parameter set
(§7.3).

**Standalone entries.**

| Major 1 name | Major 2, v2 sets | Major 2, v3 sets |
| --- | --- | --- |
| `aes/encrypt_rounds_128` | `aes/encrypt_rounds_128_norm` | `aes/encrypt_rounds_128_d7` |
| `aes/encrypt_128` | `aes/encrypt_128_norm` | `aes/encrypt_128_d7` |
| `aes/encrypt_rounds_256` | `aes/encrypt_rounds_256_norm` | `aes/encrypt_rounds_256_d7` |
| `aes/encrypt_256` | `aes/encrypt_256_norm` | `aes/encrypt_256_d7` |
| `cmac/aes_128` | `cmac/aes_128_norm` | `cmac/aes_128_d7` |
| `cmac/aes_256` | `cmac/aes_256_norm` | `cmac/aes_256_d7` |
| `grostl/hash_256` | `grostl/hash_256_norm` | `grostl/hash_256_d7` |
| `grostl/hash_512` | `grostl/hash_512_norm` | `grostl/hash_512_d7` |
| `grostl/hash_256_t27`, `grostl/hash_256_t27_norm` | no replacement | no replacement |
| `grostl/hash_512_t59`, `grostl/hash_512_t59_norm` | no replacement | no replacement |

The major 1 entries with a `_norm` or `_d7` suffix other than the two
truncated ones keep their names. `aes/sbox`, `aes/keyschedule_128` and
`aes/keyschedule_256` keep their names. `grostl/hash_256_d7` and
`grostl/hash_512_d7` are new in major 2.

The major 1 text (its §7.3) defines the truncated Grøstl entries as
the gate sequence of the untruncated entry with the output narrowed to
the first 27 (of 32) or 59 (of 64) output wires. Major 2 has no entry
with a narrowed output; a file reads the elements it needs from the
output vector of `grostl/hash_256_*` or `grostl/hash_512_*`.

**Node-hash types.** Every type id changed; the ids of §7.4 are the
only ones in major 2.

| Major 1 type (major 1 id, where the major 1 text gives it) | Major 2, v2 sets | Major 2, v3 sets |
| --- | --- | --- |
| `aes_dm` | `aes_dm_norm` | `aes_dm_d7` |
| `hirose` | `hirose_norm` | `hirose_d7` |
| `hirose_fixed_32` | `hirose_fixed_32_norm` | `hirose_fixed_32_d7` |
| `grostl_256_fixed` | `grostl_256_fixed_norm` | `grostl_256_fixed_d7` |
| `grostl_512_fixed` | `grostl_512_fixed_norm` | `grostl_512_fixed_d7` |
| `aes_dm_norm` (10), `hirose_norm` (12), `hirose_fixed_32_norm` (13), `grostl_256_fixed_norm` (14), `grostl_512_fixed_norm` (15) | same name, new id | the `_d7` twin |
| `grostl_256`, `grostl_256_t27`, `grostl_512`, `grostl_512_t59` | no replacement | no replacement |
| `aes_cmac_128`, `aes_cmac_128_norm` (11) | no replacement | no replacement |

The four variable-input (Merkle-Damgård) Grøstl node-hash types have
no successor; the fixed-input Grøstl types of §7.4 are the Grøstl node
hashes of major 2. The two AES-CMAC node-hash types have no successor
for a security reason: a node hash built on AES-CMAC under a fixed
key is forgeable (finding SEC-13). The standalone `cmac/aes_*`
entries are a MAC with the key on wires and are not affected.

`hirose_fixed_96`, `grostl_256_fixed_128` and `grostl_512_fixed_256`
are new in major 2.

---

## 8. Circuit identity

### 8.1 Fingerprint definition

This format defines no new hash. The fingerprint of a Shipshape file
is the fingerprint of the circuit it parses to:

```
fingerprint(file) := voleith_gf8_circuit_fingerprint(parse(file))
```

where `voleith_gf8_circuit_fingerprint()` is the existing identity
from `proof/gf8_circuit_fingerprint.h`: a 16-byte SHAKE-128 digest
with domain tag `voleith-gf8-circuit-cf-v2` (the layout of libvoleith
2.0.0; releases before it used `-v1`, which did not cover every
constraint table), computed over the post-lowering wire table,
constraint list and constraint side tables (§8.4).
The proof metadata header (`proof/proof_header.h`) already binds
proofs to this digest, so Shipshape files get exactly the identity
proofs are verified against. A circuit built by the parser and the
same circuit built by a hand-written C builder produce the same
fingerprint.

Header strings are not hashed, and need not be: `field`, `stdlib`,
and format version select how a file is parsed; the meaning they
pin is the resulting gates, and the gates are what is hashed. Field
substitution is excluded by domain-tag disjointness across circuit
types (a bit-level `field GF(2)` parse would produce a
`voleith_circuit_t` under the separate `voleith-circuit-cf-v2` tag).

### 8.2 What changes the fingerprint (author's view)

Identical fingerprints, by construction:

- Renaming wires or subcircuits (names are discarded at lowering).
- Comment, whitespace, blank-line, and newline-style variation.
- Writing a sugar form versus its expansion (`SUM` vs chained `ADD`,
  `FROBENIUS_K` vs chained `SQUARE`, `CONST_BIT` vs `CONST`,
  `ASSERT_CONST` vs its expansion, `MUX` vs its three-gate
  expansion with the same wires, `INV` vs its complete hand-written
  gadget).
- `SQUARE` versus `LINEAR_MAP` carrying the squaring matrix.
- The other sugar forms versus their expansions: `NIBBLE`, `BIT` or
  `NORM_EMBED` vs the `LINEAR_MAP` with its matrix, `MUX_INSTANCE` vs `ADD`,
  `SCALE_INSTANCE`, `ADD`, a vector `ADD` / `ASSERT_ZERO` /
  `ASSERT_EQUAL` vs one scalar statement per element, a `++` chain vs
  the vector it spells out, `ASSERT_LT_BYTES` and `ASSERT_IN_RANGE` vs
  the gate sequences of §5.8 and §5.9.
- The two spellings of the version line, `.shipshape 2` and
  `.shipshape 2.0`.
- Literal case (`0xAB` vs `0xab`).
- Factoring gates into subcircuits differently, provided the
  post-inline gate sequence is identical (regions are transparent).
- Subcircuit definition order at top level (definitions emit no
  gates; only call sites do, in call order).

Different fingerprints, deliberately:

- Reordering independent gates. Canonical order is emission order;
  two files listing independent gates in different orders are
  different circuits. This is the safe direction: the attack the
  fingerprint excludes is two different circuits with one hash; one
  circuit with two hashes wastes an adversary's time but breaks
  nothing.
- Redundant constraints (e.g. `CONST 0x01` plus `ASSERT_BIT`
  carries an extra always-true PRODUCT constraint relative to
  `CONST_BIT 1`). Extra assertions only restrict the satisfying
  witness set; they can never widen it.
- Any Tier 2a body difference (a `stdlib` version whose registry
  changes a body changes the inlined gates, hence the hash).

### 8.3 Lowering normalization (normative)

The canonical form of a Shipshape file is the `voleith_gf8_circuit_t`
produced by lowering the parsed AST through these steps in order:

- **Step 0: no semantic rewrites.** No dead-code elimination, no
  CSE, no gate deduplication, no constant folding, no reordering.
  Gates are emitted in post-inline source appearance order and are
  never removed or merged. This is a conformance requirement: an
  "optimizing" parser produces wrong fingerprints, and eliminating
  gates can delete ASSERTs, which is a soundness break.
- **Step 1: subcircuit inlining.** Every call site is replaced by
  its body's gates (§6.4); call sites become side-table regions.
- **Step 2: sugar expansion.** `SUM`, `FROBENIUS_K`, `CONST_BIT`,
  `ASSERT_CONST`, `ASSERT_BIT`, `WITNESS : bit`, and `MUX` expand
  to their lowered forms (§§4-5). The `MUX` selector type check
  happens BEFORE expansion. The other sugar forms expand in the same
  step: `NIBBLE`, `BIT`, `NORM_EMBED`, `MUX_INSTANCE`, the vector forms
  of `ADD`, `ASSERT_ZERO` and `ASSERT_EQUAL` (element order),
  `ASSERT_LT_BYTES` and `ASSERT_IN_RANGE`. The `bit` check on
  `ASSERT_LT` operands and on the index operand of `ASSERT_SYNDROME`,
  and the INSTANCE check on the `MUX_INSTANCE` selector, happen BEFORE
  lowering.
- **Step 3: distinguished special case.** A `LINEAR_MAP` whose
  matrix equals the squaring matrix lowers to the SQUARE wire kind.
  The direction is fixed by the C builders, which call
  `voleith_gf8_add_square`; a parser that emits a LINEAR_MAP-kind
  entry carrying the squaring matrix is non-conformant. One raw
  circuit is therefore out of reach: a circuit built in C with
  `voleith_gf8_add_linear_map` and the squaring matrix holds a
  LINEAR_MAP-kind wire, and no file has its fingerprint (the file's
  wire is SQUARE, with the same value). The builders under `circuits/`
  square with `voleith_gf8_add_square`; the squaring matrix is written
  nowhere in that directory. Removing the limit means removing this
  step, which changes the fingerprint of every file that writes the
  squaring matrix in a `LINEAR_MAP`.
- **Step 4: INV lowering.** Atomic expansion to the §4.5 gadget; no
  INV wire kind exists in the tables.
- **Step 5: wire numbering and gate order.** Wire IDs are assigned
  in definition order during lowering; source names are discarded.
  Gates and constraints land in emission order, which Steps 0-4
  make deterministic. A parser MUST NOT re-sort gates by any
  criterion.
- **Step 6: type erasure.** The `bit`/`byte` refinement is enforced
  at parse time and then erased; the tables carry no type tags and
  none are hashed.
- **Step 7: regions stay outside.** Region markers and Tier 2a
  `(name, body-hash)` pairs exist only in side-table output; they
  are not part of the circuit and not part of the fingerprint.
- **Step 8: literal canonicalization.** Source encoding of literals
  is discarded; constants land as the `const_val` byte,
  `LINEAR_MAP` matrices as the row-major `uint8_t M[8]` array with
  the §4.2.3 bit convention.

### 8.4 Fingerprint serialization (reference)

The serialization and hash are owned by
`proof/gf8_circuit_fingerprint.h`; this section reproduces them for
convenience. Any change to the layout requires a new domain tag.

```
preimage :=
    "voleith-gf8-circuit-cf-v2" || 0x00                (26 bytes)
||  u32_le(n_wires)
||  u32_le(n_witness)
||  u32_le(n_instance)
||  u32_le(n_mul)
||  u32_le(n_constraints)
||  u32_le(qs_degree)      (the circuit's opening degree, 2 or more)
||  for each wire in declaration order:
        u8     kind        (WITNESS=0, INSTANCE=1, CONST=2, XOR=3,
                            XOR_CONST=4, LINEAR_MAP=5, SQUARE=6,
                            MUL=7, SCALE_INSTANCE=8)
        u32_le a           (0 if the kind has no first input)
        u32_le b           (0 if the kind has no second input)
        u8     const_val   (0 unless kind is CONST or XOR_CONST)
        u8[8]  matrix      (zero-filled unless kind is LINEAR_MAP)
||  for each constraint in declaration order:
        u8     kind        (ZERO=0, EQUAL=1, PRODUCT=2, PRODUCT3=3)
        u32_le a
        u32_le b           (0 if the kind has no second operand)
        u32_le c           (0 unless kind is PRODUCT or PRODUCT3)
        u32_le d           (only when kind is PRODUCT3)
||  seven sections, one per constraint side table, in this order.
    Every section is present; an empty table has n_entries = 0.
        u8     section tag
        u32_le n_entries
        the entries in declaration order

    0x01  AES norm round-pair, per entry:
        u32_le nst
        u8     last_pair         (0 or 1)
        u32_le wire[4*nst]       (state_in, norm, s_tilde, k0)
    0x02  Grostl norm round-pair, per entry:
        u32_le nst
        u32_le cols
        u8     is_q              (0 or 1)
        u8     odd_round
        u8     shift[8]
        u32_le wire[3*nst]       (state_in, norm, s_tilde)
    0x03  less-than, per entry:
        u32_le width
        u32_le wire[2*width]     (A bits then B bits, MSB first)
    0x04  degree-7 S-box, per entry:
        u32_le nst
        u32_le wire[2*nst]       (in, out)
    0x05  AES degree-7 round-pair, per entry:
        u32_le nst
        u32_le wire[3*nst]       (state_in, s_tilde, k_odd)
    0x06  Grostl degree-7 round-pair, per entry:
        u32_le nst
        u32_le cols
        u8     is_q              (0 or 1)
        u8     odd_round
        u8     shift[8]
        u32_le wire[2*nst]       (state_in, s_tilde)
    0x07  syndrome, per entry:
        u32_le t
        u32_le idx_bits
        u32_le p
        u32_le n0
        u64_le m_bytes
        u8     M[m_bytes]        (the public matrix)
        u32_le wire[t*idx_bits]  (index bits, MSB first per index)
        u32_le wire[p]           (syndrome bits)

fingerprint := SHAKE-128(preimage, 16 bytes)
```

The wire ids of a section are hashed as stored. Each section has one
statement that adds an entry to it: `ASSERT_AES_NORM_ROUNDPAIR`
(0x01, §5.11), `ASSERT_GROSTL_NORM_ROUNDPAIR` (0x02, §5.13),
`ASSERT_LT` (0x03, §5.7), `ASSERT_D7_SBOX` (0x04, §5.10),
`ASSERT_AES_D7_ROUNDPAIR` (0x05, §5.12), `ASSERT_GROSTL_D7_ROUNDPAIR`
(0x06, §5.14) and `ASSERT_SYNDROME` (0x07, §5.15). The registry
bodies add entries to sections 0x01, 0x02, 0x05 and 0x06 through the
same builders.

`VOLEITH_GF8_WIRE_ID_INVALID` in an unused operand position of a wire or of
a constraint is normalized to 0 before hashing. Note what the table does NOT contain: no MUX or INV
kinds (lowered away), no type tags, no region or Tier 2a
information, no header strings, no bounds. Wire IDs fit in `u32`
because `MAX_WIRES = 2^28`.

### 8.5 Parser conformance

Any two conformant major 2 parsers, given the same well-formed major 2
Shipshape file, MUST produce byte-identical wire and constraint
tables under
the §8.4 serialization, and hence the identical 16-byte fingerprint.
For every Tier 2a registry entry, those tables MUST additionally be
byte-identical to the hand-written C builder's output; the
per-entry equivalence test doubles as the fingerprint-conformance
test. A hand-curated cross-parser corpus exercising every sugar
form, literal encoding, and gate-ordering edge case is part of the
parser's CI gates; disagreement on any input is a release-blocker.

A conformant parser also binds to the following
implementation-security invariants:

- **Defined rejection.** Every malformed or pathological input is
  rejected with a defined error and no undefined behaviour, OOB
  read/write, or silent acceptance of a different circuit than the
  bytes describe (§3.6).
- **Incremental bound enforcement.** The §3.7 resource limits are
  enforced incrementally: no allocation is ever sized by an
  attacker-declared count that has not been validated against the
  active limit. Header-declared sizes are checked on sight; running
  gate and wire counts are checked before each allocation-growth
  step, aborting the moment a limit is crossed. A tiny file can
  legally expand toward `MAX_GATES` through inlining and vector
  sugar, so limits are enforced as the expansion runs, not after.
  The constraint count is checked after every statement, the region
  count and the call cost before every call, and the argument wires
  of a call as they are read (§3.7).
- **Allocation discipline.** Every count-times-element-size
  allocation uses the two-argument `calloc(n, size)` form; the bound
  check plus the language-level overflow guard together close the
  parser-side surface for that bug class.
- **No `assert()` on file-byte paths.** The project builds with
  `-DNDEBUG`, so every check on a path that processes file bytes is a
  runtime `if (...) return error;`, never an `assert()`.
- **Fail-closed on first error.** The parser stops at the first parse
  error, frees every partial allocation (including the partially
  built circuit), zeroes the caller's out-struct, and returns a
  defined error code. There is no error recovery or
  resynchronization: recovery logic on attacker-controlled input is
  added attack surface for no benefit in a machine-consumed format.
- **No forward references.** Every operand wire ID is validated
  against the in-progress wire table at the point of use;
  wire-use-before-define is a parse error.
- **Bounded inlining.** Subcircuit inlining depth is bounded against
  `MAX_INLINE_DEPTH` (§3.7), with the incremental gate/wire discipline
  applied while expanding, so the post-inline gate array never grows
  past the active limit before a violation is detected. The number of
  inlined calls is bounded against `MAX_REGIONS`, and the body text
  read again and the arguments bound against `MAX_CALL_COST`; both
  hold also when the bodies add no wire.
- **Single pass or no TOCTOU gap.** The parser either validates in a
  single pass over the inlined gate stream, or specifies which
  validations happen at which pass and proves no TOCTOU gap can open
  between them.
- **Mandatory fuzz harness.** The parser ships with a libFuzzer (or
  equivalent) harness exercising its entry point on attacker-shaped
  inputs, run in CI on every commit that touches parser code.

---

## 9. Worked examples

Examples 9.1 and 9.2 are complete files; 9.3 is a fragment. The
shipped corpus `tests/data/shipshape/` holds complete files of the
same kinds: `aes128_key_knowledge.ship` is the statement of 9.2 and
`merkle_path_public.ship` is the full file of 9.3. Two more show the
comparisons: `range_check.ship` (`ASSERT_IN_RANGE`, a vector
`ASSERT_EQUAL`; v2 sets) and `threshold_lt.ship` (`BIT`, `ASSERT_LT`;
v3 sets).

### 9.1 Knowledge of two private factors

```
.shipshape 2
field GF(2^8) irreducible 0x11B
stdlib crypto-v1

# Prove knowledge of bytes a, b with a * b = c for public c.
WITNESS -> %a : byte
WITNESS -> %b : byte
INSTANCE -> %c : byte
MUL %a %b -> %p
ASSERT_EQUAL %p %c
```

Witness array: 2 bytes (`a`, `b`). Instance array: 1 byte (`c`).
Cost: 1 nonlinear-mul, 3 witness slots total under the binding
(2 declared + 1 for the `MUL` output), 1 assertion.

### 9.2 Knowledge of an AES-128 key (the FAEST statement)

```
.shipshape 2
field GF(2^8) irreducible 0x11B
stdlib crypto-v1

# Prove knowledge of an AES-128 key mapping a public plaintext to a
# public ciphertext.

subcircuit user/assert_eq16 (%x : byte[16], %y : byte[16]) {
    ASSERT_EQUAL %x[0] %y[0]
    ASSERT_EQUAL %x[1] %y[1]
    ASSERT_EQUAL %x[2] %y[2]
    ASSERT_EQUAL %x[3] %y[3]
    ASSERT_EQUAL %x[4] %y[4]
    ASSERT_EQUAL %x[5] %y[5]
    ASSERT_EQUAL %x[6] %y[6]
    ASSERT_EQUAL %x[7] %y[7]
    ASSERT_EQUAL %x[8] %y[8]
    ASSERT_EQUAL %x[9] %y[9]
    ASSERT_EQUAL %x[10] %y[10]
    ASSERT_EQUAL %x[11] %y[11]
    ASSERT_EQUAL %x[12] %y[12]
    ASSERT_EQUAL %x[13] %y[13]
    ASSERT_EQUAL %x[14] %y[14]
    ASSERT_EQUAL %x[15] %y[15]
}

WITNESS -> %key : byte[16]
INSTANCE -> %pt : byte[16]
INSTANCE -> %ct : byte[16]

stdlib/crypto/aes/encrypt_128_norm(%key, %pt) -> %out
user/assert_eq16(%out, %ct)
```

This demonstrates: an assertion-only `user/*` subcircuit (no output
clause at definition or call), a Tier 2a call, and the witness
layout rule. The witness array is 176 bytes: the 16 declared key
bytes, then the 160 bytes the inlined `encrypt_128_norm` body commits
at the call site (§7.2), in gate order. The instance array is 32
bytes (`pt` then `ct`). The body contains no nonlinear-mul. Calling
`encrypt_128_d7` instead gives a 136-byte witness (16 + 120) and a
circuit that needs a v3 parameter set (§7.3).

The comparison can also be written without the subcircuit: with the
last line as `ASSERT_EQUAL %out %ct` (§5.2) the file lowers to the
same 16 constraints and so to the same fingerprint.

### 9.3 Merkle path with public directions (fragment)

```
# Leaf index 2 of a 4-leaf tree: direction 0 at level 0 (the current
# node is the left child), direction 1 at level 1 (the current node
# is the right child). The directions are known when the file is
# written, so the argument order of each inode call encodes them.
stdlib/crypto/node_hash/leaf[aes_dm_norm](%leaf) -> %n0
stdlib/crypto/node_hash/inode[aes_dm_norm](%n0, %sib0) -> %n1
stdlib/crypto/node_hash/inode[aes_dm_norm](%sib1, %n1) -> %n2
ASSERT_EQUAL %n2[0] %root[0]
# ... ASSERT_EQUAL for bytes 1..15
```

Here `%leaf`, `%sib0` and `%sib1` are `byte[16]` `WITNESS` vectors and
`%root` is a `byte[16]` `INSTANCE` vector declared earlier. The leaf
and inode domain separation is inside the two entries; the file adds
none. There is no mux and no direction wire: each `node_hash/inode`
call adds 160 witness slots (§7.5.6).

When the position must stay secret, the path is one call, with the
directions as witness bytes that the body constrains to {0, 1}:

```
WITNESS -> %dirs : byte[2]
stdlib/crypto/merkle/path_secret[aes_dm_norm](%leaf, %sibs, %dirs) -> %r
```

with `%sibs` a `byte[32]` vector (`depth * node` = 2 * 16).

The first fragment is a circuit the file composes itself (§7.1): it
is hash-pinned call by call, and its fingerprint is not that of a C
Merkle builder.

---

## Appendix A. Formal grammar (normative)

Notation: RFC 5234 ABNF with RFC 7405 `%s` (case-sensitive) string
literals. Core rules `ALPHA`, `DIGIT`, `SP`, `HTAB`, `CR`, `LF` are
RFC 5234 Appendix B.

The grammar is normative for token structure. The Appendix B
static-semantics rules are normative for everything a context-free
grammar cannot express; a file is well-formed iff it matches this
grammar AND satisfies every rule in Appendix B. Where this grammar
and the prose of §§3-6 disagree, the grammar wins for syntax and the
prose wins for semantics.

Whitespace convention: `ws` (required, 1 or more space/tab)
separates adjacent word-like tokens; `ows` (optional) is permitted
around punctuation (`->`, `:`, `,`, `(`, `)`, `]`, `{`, `}`, `++`,
the `[` of a matrix or of a shift list, and the `[` / `]` of a bracket
type selector).
The `[` of a vector index or vector type binds tightly: no whitespace
before it. A `CR` immediately followed by `LF` is one newline (§3.1).
The final line of a file may omit its trailing newline.

```abnf
;; File structure ------------------------------------------------

shipshape-file = *skip-line version-line
                 *skip-line field-line
                 *skip-line stdlib-line
                 *( skip-line / top-line / subckt-def )

version-line  = ows %s".shipshape" ws version trail
version       = %s"2" [ %s".0" ]
field-line    = ows %s"field" ws %s"GF(2^8)" ws %s"irreducible"
                ws %s"0x11B" trail
stdlib-line   = ows %s"stdlib" ws stdlib-ver trail
stdlib-ver    = %s"crypto-v1"

top-line      = ows top-stmt trail
top-stmt      = decl / gate / assertion / call
skip-line     = ows [ comment ] eol

;; Subcircuit definitions ----------------------------------------

subckt-def    = ows %s"subcircuit" ws path ows
                "(" ows [ param-list ows ] ")"
                [ ows arrow ows "(" ows param-list ows ")" ]
                ows "{" trail
                *body-line
                ows "}" trail

param-list    = param *( ows "," ows param )
param         = wire ows ":" ows type

body-line     = skip-line / ( ows body-stmt trail )
body-stmt     = witness-decl / const-decl / constbit-decl
              / gate / assertion / call

;; Statements ----------------------------------------------------

decl          = witness-decl / instance-decl / const-decl
              / constbit-decl
witness-decl  = %s"WITNESS" ows arrow ows wire ows ":" ows type
instance-decl = %s"INSTANCE" ows arrow ows wire ows ":" ows type
const-decl    = %s"CONST" ws byte-lit ows arrow ows wire
constbit-decl = %s"CONST_BIT" ws bit-lit ows arrow ows wire

gate          = add-g / add-const-g / linear-map-g / square-g
              / scale-inst-g / mul-g / mux-g / inv-g / sum-g
              / frobenius-g / nibble-g / bit-g / mux-inst-g
              / norm-embed-g
add-g         = %s"ADD" ws vec ws vec out
add-const-g   = %s"ADD_CONST" ws operand ws byte-lit out
linear-map-g  = %s"LINEAR_MAP" ows matrix ws operand out
square-g      = %s"SQUARE" ws operand out
scale-inst-g  = %s"SCALE_INSTANCE" ws operand ws operand out
mul-g         = %s"MUL" ws operand ws operand out
mux-g         = %s"MUX" ws operand ws operand ws operand out
inv-g         = %s"INV" ws operand out
sum-g         = %s"SUM" ws operand 1*( ws operand ) out
frobenius-g   = %s"FROBENIUS_K" ws int-lit ws operand out
nibble-g      = %s"NIBBLE" ws bit-lit ws operand out
bit-g         = %s"BIT" ws int-lit ws operand out      ; 0..7 (S12)
mux-inst-g    = %s"MUX_INSTANCE" ws operand ws operand ws operand
                out
norm-embed-g  = %s"NORM_EMBED" ws operand out

assertion     = assert-zero / assert-equal / assert-product
              / assert-bit / assert-const
              / assert-product3 / assert-lt
              / assert-lt-bytes / assert-in-range
              / assert-d7-sbox / assert-aes-norm / assert-aes-d7
              / assert-grostl-norm / assert-grostl-d7
              / assert-syndrome
assert-zero   = %s"ASSERT_ZERO" ws vec
assert-equal  = %s"ASSERT_EQUAL" ws vec ws vec
assert-product = %s"ASSERT_PRODUCT" ws operand ws operand
                 ws operand
assert-bit    = %s"ASSERT_BIT" ws operand ows arrow ows wire
                ows ":" ows %s"bit"
assert-const  = %s"ASSERT_CONST" ws operand ws byte-lit
assert-product3 = %s"ASSERT_PRODUCT3" ws operand ws operand
                  ws operand ws operand
assert-lt     = %s"ASSERT_LT" ws vec ws vec
assert-lt-bytes = %s"ASSERT_LT_BYTES" ws vec ws vec
assert-in-range = %s"ASSERT_IN_RANGE" ws vec ws vec ws vec
assert-d7-sbox = %s"ASSERT_D7_SBOX" ws vec ws vec
assert-aes-norm = %s"ASSERT_AES_NORM_ROUNDPAIR" ws bit-lit
                  ws vec ws vec ws vec ws vec
assert-aes-d7 = %s"ASSERT_AES_D7_ROUNDPAIR" ws vec ws vec ws vec
assert-grostl-norm = %s"ASSERT_GROSTL_NORM_ROUNDPAIR" ws grostl-par
                     ws vec ws vec ws vec
assert-grostl-d7 = %s"ASSERT_GROSTL_D7_ROUNDPAIR" ws grostl-par
                   ws vec ws vec
assert-syndrome = %s"ASSERT_SYNDROME" ws int-lit ws int-lit
                  [ ws ( bytes-lit / byte-lit ) ] ws vec ws vec

;; q, round, the eight row shifts; ranges in S14.
grostl-par    = bit-lit ws int-lit ows shifts
shifts        = "[" ows int-lit 7( ws int-lit ) ows "]"

;; A vector operand is a call argument (§3.5).
vec           = arg

call          = path [ ows "[" ows sel-list ows "]" ]
                ows "(" ows [ arg-list ows ] ")"
                [ ows arrow ows wire-list ]
sel-list      = sel *( ows "," ows sel )   ; checked per entry (S13)
sel           = ident / int-lit / bytes-lit / byte-lit
arg-list      = arg *( ows "," ows arg )
arg           = operand *( ows "++" ows operand )
wire-list     = wire *( ows "," ows wire )

;; Operands, types, literals -------------------------------------

out           = ows arrow ows wire
arrow         = %s"->"
operand       = wire [ "[" ows int-lit ows "]" ]
wire          = "%" ident
path          = ident 1*( "/" ident )
ident         = id-start *id-char        ; length <= MAX_IDENT_LEN
id-start      = ALPHA / "_"
id-char       = ALPHA / DIGIT / "_"

type          = scalar-type [ "[" ows int-lit ows "]" ]
scalar-type   = %s"byte" / %s"bit"

matrix        = "[" ows byte-lit 7( ws byte-lit ) ows "]"
byte-lit      = %s"0x" 2hex
bytes-lit     = %s"0x" 2hex 1*( 2hex )   ; two or more bytes (§3.3)
hex           = DIGIT / %x41-46 / %x61-66       ; 0-9 A-F a-f
bit-lit       = "0" / "1"
int-lit       = "0" / ( %x31-39 *DIGIT )  ; no sign, no leading 0

;; Lexical layer --------------------------------------------------

trail         = ows [ comment ] eol
comment       = "#" *cchar
cchar         = HTAB / %x20-7E
ws            = 1*( SP / HTAB )
ows           = *( SP / HTAB )
eol           = ( CR LF ) / CR / LF      ; may be absent at EOF
```

Notes on the grammar itself:

- A bare-identifier statement head cannot collide between gates and
  calls: opcode mnemonics contain no `/`, and `path` requires at
  least two segments, so `foo(...)` without a namespace is a syntax
  error.
- Header order and uniqueness are enforced structurally: the three
  header lines admit no alternatives and no repetition, so a
  duplicated header keyword fails as an unparseable statement.
- `LINEAR_MAP`'s matrix is exactly 8 byte literals (grammar), and
  `SUM` has at least 2 operands (grammar). The shift list of a Grostl
  round pair is exactly 8 integer literals (grammar).
- Two adjacent `vec` operands do not run together: `++` is its own
  token, so in `ASSERT_EQUAL %a ++ %b %c` the first operand is
  `%a ++ %b` and the second is `%c`.
- A statement of `add-g` binds a scalar name when both operands are
  one scalar `operand` each and a vector name otherwise (S12).

## Appendix B. Static semantics (normative)

A file matching Appendix A is well-formed iff all of the following
hold. Violations are parse errors under the §3.6 first-error-stop
policy.

- **S1 (SSA).** Every wire name is defined exactly once per scope;
  the top level and each subcircuit body are separate scopes with no
  visibility between them (§6.1). A vector declaration defines its
  name once, creating `N` element wires (`N = 0` legal). A
  definition's parameters are definitions in the body scope, and no
  two of them share a name. An output names the body-scope wire a
  call returns: a body statement defines it, or it is a parameter;
  no two outputs share a name (§6.1). `ASSERT_BIT` defines a new name
  for the same wire (§5.4).
- **S2 (define-before-use).** Every operand names a wire defined
  strictly earlier in its scope. Every call names a subcircuit
  already defined in the file (`user/*`) or present in the bundled
  registry for the declared `stdlib` version (`stdlib/crypto/*`).
  No forward references.
- **S3 (INSTANCE top-level).** Enforced by the grammar (`body-stmt`
  has no `instance-decl`); restated as a deliberate IR rule, not a
  grammar accident: public inputs enter bodies only via parameters
  (§3.5).
- **S4 (namespaces).** Definitions must be in `user/*`. A
  `subcircuit stdlib/...` definition is an error. Calls to
  `stdlib/crypto/*` names absent from the declared registry version
  are errors; calls to `stdlib/structural/*` are errors (empty
  bundled set, §7.7).
- **S5 (scalarity and types).** A gate or assertion operand that the
  grammar gives as `operand` is scalar; an unindexed vector name there
  is a type error (§3.5). `MUX` selectors must be `bit`. An argument
  bound to a `bit` or `bit[N]` parameter of a `user/*` subcircuit must
  be `bit`-typed (§6.2). `bit <: byte`; narrowing is
  flow-sensitive: the type at a use site is fixed by strictly
  preceding statements only (§2.2).
- **S6 (vector lengths).** Index literals lie in `0..N-1`. Call
  arguments match the signature positionally; a `++` chain's length
  is the sum of its operands' lengths, a scalar counting as
  `byte[1]`. Length mismatch is a type error. The `vec` operands of
  one statement have equal length, with the same counting.
- **S7 (call outputs).** The `wire-list` length equals the
  definition's output count; each output binds one fresh name of
  the declared output type (vector outputs bind one vector name).
  The output clause is present iff the definition has outputs
  (§6.1).
- **S8 (bounds).** `MAX_IDENT_LEN` per identifier, `MAX_LINE_BYTES`
  during lexing, `MAX_FILE_BYTES` at entry, `MAX_VECTOR_LEN` for
  every type bracket and `++` result, `MAX_LT_WIDTH` for the width of
  an `ASSERT_LT`, `MAX_SYNDROME_INDEX_BITS` and `MAX_SYNDROME_COLUMNS`
  for an `ASSERT_SYNDROME` and `MAX_SYNDROME_WORK` for the syndrome
  work of the file, `MAX_CONSTRAINTS` for the constraint count,
  `MAX_REGIONS` for the number of call sites, `MAX_CALL_WIRES` for the
  argument wires of one call and `MAX_CALL_COST` for the call cost
  (all five defined in §3.7), and the incremental
  `MAX_WIRES` / `MAX_GATES` / `MAX_INLINE_DEPTH` discipline of §3.7
  and §8.5. A statement that expands to several wires (`MUX`,
  `MUX_INSTANCE`, a vector `ADD`, `ASSERT_LT_BYTES`,
  `ASSERT_IN_RANGE`) is checked against the wire and gate budgets as a
  whole, before its first wire.
- **S9 (sugar arity).** `FROBENIUS_K` requires `k >= 1` (§4.3.2);
  expansion counts toward the incremental gate budget like any
  sugar.
- **S10 (witness placement).** `WITNESS` in bodies is legal; on
  inlining, its wires land at the call site in body order (§2.4).
- **S11 (bracket type selector).** The `[ sel-list ]` production in a
  `call` to one of the six hash-parametric entries (§7.5.2) is
  subject to the following rules, checked after S2
  (define-before-use on the path):
  1. A bracket selector is REQUIRED on calls to the six
     hash-parametric entries (§7.5.2). Its one selector MUST be an
     identifier. The bracket of every other call is under S13.
  2. The type name MUST be a member of the node-hash-type set (§7.4)
     available at the declared stdlib version. A name that is unknown,
     or defined only in a version later than the file declares, is a
     parse error (`ERR_REGISTRY`).
  3. Exactly one type name per bracket; a comma inside the bracket is
     a parse error.
  4. After the type name resolves, `node` is bound to the node-byte
     width from §7.4. All vector-length checks in S6 then apply with
     `node` substituted. In particular: the `siblings` argument MUST
     have length `depth * node` where `depth = len(dirs)`; a mismatch
     is a type error.
  5. The entry's leaf rule (§7.5.3) MUST hold for the selected type;
     a violation is a type error (`ERR_TYPE`).
  6. `depth` MUST be >= 1 on every entry that has a `dirs` argument. A
     zero-length `dirs` argument is a type error.
- **S12 (statements of §4.6).**
  1. `ADD` with two scalar operands binds a scalar name. Otherwise it
     binds a vector name whose length is that of its operands
     (zero is legal), typed `byte`.
  2. Both operands of `ASSERT_LT` are `bit`-typed, of equal length
     `w`, `1 <= w <= MAX_LT_WIDTH`. A `++` chain is `bit`-typed iff
     every one of its operands is.
  3. The operands of `ASSERT_LT_BYTES` and of `ASSERT_IN_RANGE` have
     equal length `n >= 1`.
  4. The first operand of `MUX_INSTANCE` names an INSTANCE wire.
  5. The integer literal of `BIT` is in `0..7`. The output of `BIT`
     is typed `bit`; the outputs of `NIBBLE`, `MUX_INSTANCE` and `ADD`
     are typed `byte`.
- **S13 (selector list).** The `[ sel-list ]` production in a `call`
  to a standalone entry (§7.2) or a `user/*` subcircuit:
  1. An entry that declares selectors (§6.5) REQUIRES the bracket; an
     entry that declares none, and every `user/*` call, MUST NOT have
     one.
  2. The list MUST hold exactly the declared number of selectors,
     each of the declared form: an `int-lit` for an integer, a
     `bytes-lit` or a `byte-lit` for a byte string. A wrong number, a
     wrong form or an `ident` is `ERR_REGISTRY`.
  3. An integer MUST be inside the declared range, and a byte string's
     length inside the declared range of lengths; otherwise
     `ERR_LIMIT`.
  4. S6 then applies with the selector values substituted: a length
     in the signature that names an integer selector is that
     selector's value.
- **S14 (raw-circuit statements, §4.3.6 and §5.10 - §5.15).**
  1. The output of `NORM_EMBED` is typed `byte`.
  2. The two operands of `ASSERT_D7_SBOX` have equal length `n >= 1`.
  3. Every operand of `ASSERT_AES_NORM_ROUNDPAIR` and of
     `ASSERT_AES_D7_ROUNDPAIR` has length 16.
  4. The operands of `ASSERT_GROSTL_NORM_ROUNDPAIR` and of
     `ASSERT_GROSTL_D7_ROUNDPAIR` have equal length, 64 or 128. The
     round number and each of the eight shifts are in `0..255`;
     otherwise `ERR_GATE`.
  5. For `ASSERT_SYNDROME`: `1 <= idx_bits <= MAX_SYNDROME_INDEX_BITS`
     and `n0 >= 1`; the first operand is `bit`-typed and its length is
     a non-zero multiple of `idx_bits`; the second has length
     `p >= 1` and every wire of it is public (§5.15);
     `n0 . p <= MAX_SYNDROME_COLUMNS`; the matrix is present
     iff `n0 >= 2` and holds `(n0 - 1) . ceil(p / 8)` bytes; the
     syndrome work of the file, this statement included, is at most
     `MAX_SYNDROME_WORK` (§3.7).
  6. A parameter outside its set of values is `ERR_GATE`, a bound
     exceeded is `ERR_LIMIT`, and an operand of the wrong length or
     type is a type error.
