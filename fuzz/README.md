# Parser fuzz harnesses

libFuzzer harnesses for the untrusted-input parsers and the composable
ring-signature entry points, per the Shipshape last-parser invariant: a parser
"ships with a libFuzzer harness exercising the parser entry point ... runs in
CI on every commit that touches parser code". The CI jobs and the
deterministic adversarial regression corpus build on it.

| Harness | Entry point | Source |
|---------|-------------|--------|
| `fuzz_shipshape` | `voleith_shipshape_parse_buffer`, then `voleith_shipshape_witness_gen` on what parsed | `fuzz_shipshape.c` |
| `fuzz_bristol` | `voleith_bristol_parse_buffer` | `fuzz_bristol.c` |
| `fuzz_rs_unpack` | `voleith_rs_sig_unpack` | `fuzz_rs_unpack.c` |
| `fuzz_rs_verify` | `voleith_rs_verify` | `fuzz_rs_verify.c` |
| `fuzz_verify` | `voleith_verify`, `voleith_gf8_verify`, `voleith_gf16_verify` | `fuzz_verify.c` |

The two `fuzz_rs_*` harnesses are the 1.8.0 security-review follow-up: fuzz the
two attacker-controlled entry points of the composable ring signature, the
`"VRSC"` envelope parser and the verifier. They share one fixed
configuration (`fuzz_rs_common.h`): a 2-member depth-1 V1 membership ring
over the AES-DM 16-byte node hash and the `em_128f` parameter set, chosen so
each verify is as cheap as possible.

Both copy the fuzzer input into a `size + 1` NUL-terminated buffer (the
invariant the file entry points guarantee via `calloc(sz + 1, 1)`) and pass
the explicit length, so the `len == 0 => strlen` path never reads past the
input.

## Build (Clang only)

libFuzzer is a Clang feature. The build is opt-in behind `-DVOLEITH_FUZZ=ON`,
which instruments the whole library with
`-fsanitize=fuzzer-no-link,address,undefined`; the harness executables add
the libFuzzer runtime at link.

```sh
CC=clang cmake -S . -B build-fuzz -DVOLEITH_FUZZ=ON
cmake --build build-fuzz --target fuzz_shipshape fuzz_bristol \
    fuzz_rs_unpack fuzz_rs_verify fuzz_rs_seedgen
```

Configuring with a non-Clang compiler and `-DVOLEITH_FUZZ=ON` is a hard
configure error.

## Run

libFuzzer uses its **first** directory argument as the corpus it both reads
and **writes** to, and any further directories as read-only seed inputs. Keep
the committed seeds read-only by pointing the first argument at a separate,
gitignored working dir:

```sh
mkdir -p fuzz/corpus-work/shipshape fuzz/corpus-work/bristol
./build-fuzz/fuzz/fuzz_shipshape fuzz/corpus-work/shipshape fuzz/corpus/shipshape
./build-fuzz/fuzz/fuzz_bristol   fuzz/corpus-work/bristol   fuzz/corpus/bristol
```

`fuzz/corpus-work/` is gitignored; the SHA1-named inputs libFuzzer discovers
go there, not into the committed seed corpus. (Do not pass `fuzz/corpus/...`
as the first argument, or the fuzzer pollutes the seed dir with hundreds of
generated files.)

A crash is written to `crash-<sha1>` in the working directory; reproduce with
`./fuzz_shipshape crash-<sha1>`. Crash artifacts are gitignored; promote a
real one to a deterministic regression test under W4.3 rather than committing
the raw artifact.

### ASLR on new kernels

On kernels that default `vm.mmap_rnd_bits` to 32 (Debian Trixie, Linux 6.x+),
an AddressSanitizer binary can die with a bare `Segmentation fault` at startup
(no sanitizer output, before any input is read): the shadow-memory mapping
collides with the high-entropy ASLR layout. Run the harness with ASLR off:

```sh
setarch -R ./build-fuzz/fuzz/fuzz_shipshape fuzz/corpus-work/shipshape \
    fuzz/corpus/shipshape
```

Or lower the host entropy once: `sudo sysctl -w vm.mmap_rnd_bits=28`. The CI
jobs already wrap the harnesses in `setarch -R`.

### Bounding resource use

The Shipshape harness passes tight `voleith_shipshape_limits_t` values, so no
single input drives a large allocation. After a successful parse it runs
`voleith_shipshape_witness_gen` on all-zero inputs with the self-check and
ignores the result; it makes and verifies no proof. The Bristol parser bounds its header
counts against the length of the input and against
`voleith_bristol_config_t.max_wires` (`parsers/bristol.h`, "Untrusted files");
the harness sets `max_wires` to 2^20 and does not inspect the header counts
itself, so an out-of-memory report from `fuzz_bristol` is a finding.
Keep `-rss_limit_mb` as defense in depth:

```sh
./build-fuzz/fuzz/fuzz_bristol -rss_limit_mb=4096 fuzz/corpus/bristol
```

A short, bounded run for CI smoke (W4.2 wires this into the pipeline):

```sh
./build-fuzz/fuzz/fuzz_shipshape -max_total_time=60 fuzz/corpus/shipshape
```

## Ring-signature harnesses

The `fuzz_rs_*` inputs are the on-the-wire signature: `fuzz_rs_unpack` takes
the packed `"VRSC"` blob, `fuzz_rs_verify` takes the raw inner proof. Both
fix the trusted side (cfg, params, public instance, message) and feed the
fuzzer bytes as the untrusted part. `fuzz_rs_verify` rebuilds the reference
ring once in `LLVMFuzzerInitialize`, so its fixed public root matches a seed
produced by the generator.

A composable ring signature is binary and cannot be hand-written like the
text seeds, so `fuzz_rs_seedgen` regenerates them from the same fixed
configuration the harnesses use. The seeds are binary and regenerable, so
they go under the gitignored `corpus-work/` tree (not the committed text seed
corpus):

```sh
mkdir -p fuzz/corpus-work/rs_unpack fuzz/corpus-work/rs_verify
./build-fuzz/fuzz/fuzz_rs_seedgen fuzz/corpus-work
setarch -R ./build-fuzz/fuzz/fuzz_rs_unpack fuzz/corpus-work/rs_unpack
setarch -R ./build-fuzz/fuzz/fuzz_rs_verify fuzz/corpus-work/rs_verify
```

Random bytes almost never clear the constant-time fingerprint check in
`unpack` or the proof-header parse in `verify`; the generated seed is what
steers the fuzzer into the deep `malloc`/copy and verifier paths. Without it
both harnesses still exercise every rejection branch (and stay memory-safe),
just with shallower coverage. A short bounded smoke run:

```sh
setarch -R ./build-fuzz/fuzz/fuzz_rs_verify -max_total_time=60 \
    fuzz/corpus-work/rs_verify
```

## CI

`.gitlab-ci.yml` runs `fuzz_shipshape` and `fuzz_verify` (jobs `fuzz-short`
on merge requests and branches when parser, proof, VOLE, CRT, core or
harness code changed; `fuzz-long` on a schedule). The runner allows one hour
for a pipeline, all jobs together, so the fuzzing time is one budget for the
job: `FUZZ_TOTAL_SECONDS` (60 for the short job, 600 for the long one) is
divided equally among the `FUZZ_HARNESSES` harnesses the script runs. A
harness added to the script takes its share from the others and does not
lengthen the job. `fuzz_bristol`, `fuzz_rs_unpack` and `fuzz_rs_verify` are
built by hand only.

## Raw-verifier harness

`fuzz_verify` feeds the fuzzer's bytes to the three raw verifiers as a
proof. The trusted side is fixed in `fuzz_verify_common.h`: a small circuit
per field, the public instance and the `fs_seed`. The first input byte
selects one of six cases (GF(2), GF(2^8), GF(2^16), each under `em_128f` and
`em_128f_v3`); the rest is the proof, header included.

A proof has one valid length per case and random bytes do not pass the
header check, so `fuzz_verify_seedgen` writes one valid proof per case. Like
the ring-signature seeds they are binary and regenerable and go under
`corpus-work/`:

```sh
mkdir -p fuzz/corpus-work/verify
./build-fuzz/fuzz/fuzz_verify_seedgen fuzz/corpus-work
setarch -R ./build-fuzz/fuzz/fuzz_verify -max_total_time=60 \
    fuzz/corpus-work/verify
```

The harness ignores the verdict: it is for memory safety and termination.
One execution is a full verification (about 2 ms on a small statement), so
it runs a few hundred inputs a second.

## Seed corpus

`corpus/shipshape/` holds valid `.ship` files (header only, a gate/sugar mix,
and a Tier 2a registry call). `corpus/bristol/` holds small valid Bristol
Fashion circuits (a single XOR and a single INV). The Bristol harness reads
the file's declared input-value count from the header and presents a matching
WITNESS/INSTANCE role array, so a well-formed seed clears the
`ROLE_MISMATCH` gate and reaches the gate parser. The ring-signature seeds
are binary and regenerated by `fuzz_rs_seedgen` into `corpus-work/` (see
above), so they are not part of the committed text corpus.
