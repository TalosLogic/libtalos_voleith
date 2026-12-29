# Copyright (c) 2026 Jason Crawford
# SPDX-License-Identifier: AGPL-3.0-only

# Test executables build into their own directory
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/tests)

# Every test with a software-profile twin, not only the backend tests.  Off by
# default: the twin of a test of a higher layer (a circuit, a parser, a
# signature) runs the software kernels on a larger input and no backend code
# that the backend tests do not run.  Turn it on for a release check or on a
# new architecture.
option(VOLEITH_TEST_SW_ALL
    "Register the software-profile (_sw) twin of every test, not only of the backend tests"
    OFF)

# Build one test executable linked against the fat library.  Additional source
# files (shared test helpers) may be supplied after the main TEST_SOURCE.
function(voleith_test_executable TEST_NAME TEST_SOURCE)
    add_executable(${TEST_NAME} ${TEST_SOURCE} ${ARGN})
    target_link_libraries(${TEST_NAME} voleith_core)

    # Let tests that read fixtures (e.g. NIST KAT files under
    # third_party/) locate the repo root at runtime.
    target_compile_definitions(${TEST_NAME} PRIVATE
        VOLEITH_TEST_SOURCE_DIR="${CMAKE_SOURCE_DIR}")

    # The core shim headers gate the test-only dispatch-reset / cpu-features-
    # override aliases (voleith_aes_dispatch_reset, voleith_cpu_features_override)
    # behind ICHOR_ENABLE_FORCE_BACKEND.  ichor exports that macro PUBLIC on the
    # ichor target, but voleith_core links ichor PRIVATE, so it does not reach a
    # test TU that includes core/aes.h or core/cpu.h.  Define it directly on the
    # test target (the variable is ON whenever tests are configured).
    if(ICHOR_ENABLE_FORCE_BACKEND)
        target_compile_definitions(${TEST_NAME} PRIVATE ICHOR_ENABLE_FORCE_BACKEND)
    endif()

    # Add intrinsics compile flags for test source files that use them directly.
    get_target_property(LIB_DEFS voleith_core INTERFACE_COMPILE_DEFINITIONS)
    if(LIB_DEFS)
        if("VOLEITH_HAVE_CLMUL" IN_LIST LIB_DEFS)
            target_compile_options(${TEST_NAME} PRIVATE -mpclmul -msse2 -msse4.1)
        endif()
        if("VOLEITH_HAVE_AES_NI" IN_LIST LIB_DEFS)
            target_compile_options(${TEST_NAME} PRIVATE -maes -msse2 -mssse3)
        endif()
    endif()
endfunction()

# Register the software-profile twin of a test: the same binary with all
# dispatch domains forced to their fallback paths, so the software backends
# are validated even on hardware-capable hosts.  All backend forcing routes
# through ichor's ICHOR_FORCE_BACKEND (its ichor_cpu_features() masks the
# probed feature word; voleith's field dispatch reads that same masked word).
# aes:bitsliced also forces Grostl soft (it rides the AES S-box backend);
# clmul:scalar forces the voleith field backend and the crt/gf2x multiply
# scalar (they ride the CLMUL/PMULL feature bits).
function(voleith_add_sw_twin TEST_NAME)
    add_test(NAME ${TEST_NAME}_sw COMMAND $<TARGET_FILE:${TEST_NAME}>)
    set_tests_properties(${TEST_NAME}_sw PROPERTIES
        ENVIRONMENT "ICHOR_FORCE_BACKEND=aes:bitsliced,clmul:scalar")
endfunction()

# A test of code above the dispatched kernels: circuits, parsers, erasure
# coding, ring signatures.  Registered once, in the hardware profile (runtime
# dispatch selects the best compiled-in backend).  It gets a _sw twin only
# with -DVOLEITH_TEST_SW_ALL=ON.
function(voleith_add_test TEST_NAME TEST_SOURCE)
    voleith_test_executable(${TEST_NAME} ${TEST_SOURCE} ${ARGN})
    add_test(NAME ${TEST_NAME} COMMAND $<TARGET_FILE:${TEST_NAME}>)
    if(VOLEITH_TEST_SW_ALL)
        voleith_add_sw_twin(${TEST_NAME})
    endif()
endfunction()

# A backend test: registered under two CTest names,
#   <TEST_NAME>     -- hardware profile
#   <TEST_NAME>_sw  -- software profile
# Use it for a test whose subject has two backends or whose expected bytes
# must agree between them:
#   - the dispatched kernels themselves (field multiply, AES, PRG, vector
#     commitment, VOLE, the crt/gf2x multiply);
#   - the VOLE hash and the QuickSilver accumulators, which are field
#     arithmetic and nothing else;
#   - the software AES / CMAC / Grostl / Hirose functions that circuits are
#     checked against;
#   - one full proof on each of the three stacks, v2 and v3.
function(voleith_add_backend_test TEST_NAME TEST_SOURCE)
    voleith_test_executable(${TEST_NAME} ${TEST_SOURCE} ${ARGN})
    add_test(NAME ${TEST_NAME} COMMAND $<TARGET_FILE:${TEST_NAME}>)
    voleith_add_sw_twin(${TEST_NAME})
endfunction()

# Apply a CTest label to a registered test, and to its _sw twin if it has one.
# Use the "slow" label for heavy tests (e.g. the Monte Carlo chains) so the
# default loop can skip them with `ctest -LE slow` and run them on demand
# with `ctest -L slow`.
function(voleith_label_test TEST_NAME)
    set_tests_properties(${TEST_NAME} PROPERTIES LABELS "${ARGN}")
    if(TEST ${TEST_NAME}_sw)
        set_tests_properties(${TEST_NAME}_sw PROPERTIES LABELS "${ARGN}")
    endif()
endfunction()

# Register tests
voleith_add_backend_test(test_field test_field.c)
voleith_add_backend_test(test_field16 test_field16.c)
voleith_add_backend_test(test_gf16_embed test_gf16_embed.c)
voleith_add_test(test_erasure_matrix test_erasure_matrix.c)
voleith_add_test(test_erasure_rs test_erasure_rs.c)
voleith_add_test(test_erasure_rlnc test_erasure_rlnc.c)
voleith_add_test(test_rlnc_confidential test_rlnc_confidential.c)
voleith_add_test(test_erasure_rs_dataset test_erasure_rs_dataset.c)
voleith_add_test(test_erasure_rs_chunk_cert_circuit
                 test_erasure_rs_chunk_cert_circuit.c)
voleith_add_test(test_erasure_rs_chunk_cert_norm_gf8
                 test_erasure_rs_chunk_cert_norm_gf8.c)
voleith_add_test(test_erasure_rs_chunk_cert test_erasure_rs_chunk_cert.c)
voleith_label_test(test_erasure_rs_chunk_cert slow)
voleith_add_test(test_erasure_rs_retriever test_erasure_rs_retriever.c)
voleith_add_test(test_rs_consistency test_rs_consistency.c)
voleith_add_test(test_rs_wire test_rs_wire.c)
voleith_add_backend_test(test_node_hash_hirose_gf8 test_node_hash_hirose_gf8.c)
voleith_add_backend_test(test_prg test_prg.c)
voleith_add_backend_test(test_vc test_vc.c)
# test_vc / test_convert's threaded-parity tests construct an ichor pool
# directly, so they need ichor's headers and symbols; voleith_core links ichor
# PRIVATE and does not propagate them, so link ichor onto these test targets.
target_link_libraries(test_vc ichor)
voleith_add_backend_test(test_convert test_convert.c)
target_link_libraries(test_convert ichor)
voleith_add_backend_test(test_voleith test_voleith.c)

# The public prover functions wipe the stack they used (core/stack_scrub.h).
# The test reads the dead stack below its own frames, which C does not define,
# so it is built on Linux only and not under the sanitizers.
if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND NOT VOLEITH_SANITIZE
        AND NOT VOLEITH_SANITIZE_THREAD AND NOT VOLEITH_FUZZ)
    voleith_add_test(test_stack_scrub test_stack_scrub.c)
endif()

# WS2 per-job-allocation gate (T2.5): counts heap allocations during a
# scratch-backed commit via the linker's --wrap mechanism, which is GNU ld only
# (macOS ld64 has no --wrap), so build it on non-Apple hosts only.  Needs ichor
# (constructs a pool directly) and the wrap flags for malloc/calloc/realloc/free.
if(NOT APPLE)
    voleith_add_test(test_threading_alloc test_threading_alloc.c)
    target_link_libraries(test_threading_alloc ichor)
    target_link_options(test_threading_alloc PRIVATE
        -Wl,--wrap=malloc -Wl,--wrap=calloc -Wl,--wrap=realloc -Wl,--wrap=free)

    # A void circuit builder that cannot add its relation must clear the
    # circuit's ok flag, and a builder that returns a layout must not return 0
    # for a circuit that is not ok.  Fails each heap allocation of a build in
    # turn, again through --wrap (malloc/calloc/realloc; free is not
    # intercepted).
    voleith_add_test(test_builder_alloc_fail test_builder_alloc_fail.c)
    target_link_options(test_builder_alloc_fail PRIVATE
        -Wl,--wrap=malloc -Wl,--wrap=calloc -Wl,--wrap=realloc)

    # A failed allocation inside the GF(2) QuickSilver prover or verifier must
    # surface as an error, never as a result computed without part of the
    # check (the Keccak round match).  Fails each allocation of a call in turn.
    voleith_add_test(test_qs_alloc_fail_bit test_qs_alloc_fail_bit.c)
    target_link_options(test_qs_alloc_fail_bit PRIVATE
        -Wl,--wrap=malloc -Wl,--wrap=calloc -Wl,--wrap=realloc)

    # A failed allocation in a prover gives an error or the proof of the
    # unfailed run, never another proof: the grinding loop moves to the next
    # counter only when the opening needs more than T_open nodes
    # (VOLEITH_BAVC_OPEN_RETRY), not when the opening's allocation fails.
    # Three fields, v2 and v3; fails each allocation of a call in turn.
    voleith_add_test(test_alloc_fail_prove test_alloc_fail_prove.c)
    target_link_options(test_alloc_fail_prove PRIVATE
        -Wl,--wrap=malloc -Wl,--wrap=calloc -Wl,--wrap=realloc)

    # The prover side of the Keccak round-match engine wipes its heap
    # scratch (VOLE tags and the clear Keccak state) before freeing it, on
    # the success exit and on every error exit.  Records the blocks of a
    # call and scans each at free, so free is wrapped too.
    voleith_add_test(test_keccak_rm_zeroize test_keccak_rm_zeroize.c)
    target_link_options(test_keccak_rm_zeroize PRIVATE
        -Wl,--wrap=malloc -Wl,--wrap=free)

    # A GF(2) ring-signature sign frees no heap block that still holds the
    # signer's key, id, blinding or opener support; the same for the opener's
    # Groestl KDF witness builder and the RLNC certificate builder.  Records
    # the size of every block and scans it at free.  The sign with the
    # designated opener is the same binary with the `opener` argument,
    # single-threaded and labelled slow.
    voleith_add_test(test_rs_bit_zeroize test_rs_bit_zeroize.c)
    target_link_options(test_rs_bit_zeroize PRIVATE
        -Wl,--wrap=malloc -Wl,--wrap=calloc -Wl,--wrap=realloc
        -Wl,--wrap=free)
    add_test(NAME test_rs_bit_zeroize_opener
        COMMAND $<TARGET_FILE:test_rs_bit_zeroize> opener)
    set_tests_properties(test_rs_bit_zeroize_opener PROPERTIES LABELS slow)

    # What untrusted bytes can make the library allocate: the Bristol header
    # counts, a refused Shipshape file leaving nothing behind, and the erasure
    # retriever checking R before it sizes its chunk store.  Counts live
    # blocks and the largest request, and refuses large requests, so free is
    # wrapped too.
    voleith_add_test(test_untrusted_alloc test_untrusted_alloc.c)
    target_link_options(test_untrusted_alloc PRIVATE
        -Wl,--wrap=malloc -Wl,--wrap=calloc -Wl,--wrap=realloc
        -Wl,--wrap=free)
endif()
voleith_add_test(test_circuit test_circuit.c)
voleith_add_test(test_keccak_circuit test_keccak_circuit.c)
voleith_add_test(test_keccak_roundmatch test_keccak_roundmatch.c)
# The theta^-1 parity table the round-match engine reads is a generated
# constant (proof/keccak_theta_minv_table.inc); recompute it and compare.
voleith_add_test(test_keccak_theta_minv test_keccak_theta_minv.c)
# The engine has no writable state: eight threads make their first call into
# it at the same time and must all get the single-thread result.
voleith_add_test(test_keccak_rm_threads test_keccak_rm_threads.c)
voleith_add_test(test_keccak_proof test_keccak_proof.c)
voleith_add_test(test_keccak_sponge test_keccak_sponge.c)
voleith_add_test(test_aes_sha3_one_proof test_aes_sha3_one_proof.c)
voleith_add_backend_test(test_qs_highdeg test_qs_highdeg.c)
voleith_add_test(test_proof_highdeg test_proof_highdeg.c)
# The zero-slot less-than constraint of the GF(2) stack: evaluator, library
# prover and verifier, and a prover written by hand against the verifier.
voleith_add_backend_test(test_lt_highdeg_bit test_lt_highdeg_bit.c)
# voleith_circuit_validate refuses a high-degree or syndrome entry whose
# shape or wire ids the GF(2) prover and verifier would read out of bounds.
voleith_add_test(test_circuit_validate_bit test_circuit_validate_bit.c)
# Arguments the builders, validators and size functions refuse: zero counts,
# sums that wrapped, a SHA-3 output length other than the function's own.
voleith_add_test(test_argument_checks test_argument_checks.c)
# Results of the code rewritten so that a secret position decides no branch,
# loop count or address (sibling paths, the indexed-Merkle lookup, the
# opener's verify, the evaluators), each against a plain reference.
voleith_add_test(test_secret_position test_secret_position.c)
# A less-than operand and a syndrome index wire are bits by construction
# (validators), a value other than 0 or 1 on one does not hold (evaluators),
# and the GF(2) evaluator checks the monomial and the Keccak round match.
voleith_add_test(test_operand_bits test_operand_bits.c)
# Lengths and indexes the builders and packers refuse: a KDF output and a
# message length that wrapped, widths without a ceiling, neighbour indexes
# outside their tree, lengths near SIZE_MAX.
voleith_add_test(test_length_bounds test_length_bounds.c)
voleith_add_test(test_syndrome_bit test_syndrome_bit.c)
voleith_add_test(test_syndrome_eval test_syndrome_eval.c)
voleith_add_test(test_rs_opener_shake test_rs_opener_shake.c)
voleith_add_test(test_rs_bit_opener test_rs_bit_opener.c)
voleith_label_test(test_rs_bit_opener slow)
voleith_add_backend_test(test_aes_circuit test_aes_circuit.c)
voleith_add_backend_test(test_quicksilver test_quicksilver.c)
voleith_add_test(test_fiat_shamir test_fiat_shamir.c)
voleith_add_test(test_root_seed_secrecy test_root_seed_secrecy.c)
voleith_add_test(test_public_seed_reject test_public_seed_reject.c)
voleith_add_test(test_fs_hash_inputs test_fs_hash_inputs.c)
# The two-phase respond functions refuse a chall_1 of the wrong length and a
# circuit other than the one committed or reconstructed, in all three fields.
voleith_add_test(test_two_phase_misuse test_two_phase_misuse.c)
voleith_add_test(test_ring_sig_secrecy test_ring_sig_secrecy.c)
voleith_add_test(test_proof_header test_proof_header.c)
voleith_add_test(test_circuit_fingerprint test_circuit_fingerprint.c)
voleith_add_test(test_gf8_circuit_fingerprint test_gf8_circuit_fingerprint.c)
voleith_add_test(test_gf16_circuit_fingerprint test_gf16_circuit_fingerprint.c)
voleith_add_test(test_params_fingerprint test_params_fingerprint.c)
voleith_add_backend_test(test_crt_wcrt test_crt_wcrt.c)
voleith_add_test(test_crt_portfolio test_crt_portfolio.c)
voleith_add_backend_test(test_crt_bilinear test_crt_bilinear.c)
voleith_add_test(test_crt_assemble test_crt_assemble.c)
voleith_add_test(test_crt_b6 test_crt_b6.c)
voleith_add_backend_test(test_crt_bytexact test_crt_bytexact.c)
voleith_add_backend_test(test_crt_paramvole test_crt_paramvole.c)
voleith_add_test(test_crt_params test_crt_params.c)
voleith_add_backend_test(test_vole_crt test_vole_crt.c)
voleith_add_backend_test(test_vole_crt_rt test_vole_crt_rt.c)
voleith_add_backend_test(test_vole_hash_crt test_vole_hash_crt.c)
voleith_add_backend_test(test_vole_hash_regions test_vole_hash_regions.c)
voleith_add_backend_test(test_vole_crt_check test_vole_crt_check.c)
voleith_add_backend_test(test_qs_bitness test_qs_bitness.c)
voleith_add_backend_test(test_gf8_qs_crt test_gf8_qs_crt.c)
voleith_add_backend_test(test_qs_crt test_qs_crt.c)
voleith_add_backend_test(test_gf16_qs_crt test_gf16_qs_crt.c)
voleith_add_backend_test(test_proof test_proof.c)
voleith_add_test(test_proof_crt test_proof_crt.c)
voleith_add_test(test_crt_prefix test_crt_prefix.c)
# The one-shot seed floor counts the declared witness, not the committed
# length: gate outputs are functions of the witness (S7 / SEC-5).
voleith_add_test(test_seed_floor test_seed_floor.c)
voleith_add_test(test_proof_dual_read test_proof_dual_read.c)
voleith_add_test(test_proof_header_verify test_proof_header_verify.c)
voleith_add_backend_test(test_aes_cmac_circuit test_aes_cmac_circuit.c)
voleith_add_backend_test(test_kdf_ctr_cmac_circuit test_kdf_ctr_cmac_circuit.c)
voleith_add_test(test_gf8_circuit test_gf8_circuit.c)
voleith_add_backend_test(test_aes_gf8_circuit test_aes_gf8_circuit.c)
voleith_add_test(test_aes_d7_gf8_circuit test_aes_d7_gf8_circuit.c)
# The AES witness builders compute the S-box (no zero-input early exit, no
# table indexed by the state): ciphertexts, circuit satisfaction with every
# byte value at an S-box input, and witness bytes unchanged by digest.
voleith_add_test(test_aes_witness_sbox test_aes_witness_sbox.c)
voleith_add_test(test_aes_cmac_kdf_d7_gf8 test_aes_cmac_kdf_d7_gf8.c)
voleith_add_backend_test(test_grostl_gf8_circuit test_grostl_gf8_circuit.c)
voleith_add_test(test_grostl_d7_gf8_circuit test_grostl_d7_gf8_circuit.c)
voleith_add_test(test_grostl_fixed_node_circuit test_grostl_fixed_node_circuit.c)
voleith_add_backend_test(test_aes_cmac_gf8_circuit test_aes_cmac_gf8_circuit.c)
voleith_add_test(test_kdf_ctr_cmac_gf8_circuit test_kdf_ctr_cmac_gf8_circuit.c)
voleith_add_test(test_range_gf8_circuit test_range_gf8_circuit.c)
voleith_add_test(test_merkle_vt_gf8_equivalence test_merkle_vt_gf8_equivalence.c)
voleith_add_test(test_merkle_vt_gf8_helpers test_merkle_vt_gf8_helpers.c)
voleith_add_test(test_indexed_merkle_vt_gf8_helpers test_indexed_merkle_vt_gf8_helpers.c)
voleith_add_backend_test(test_node_hash_vt_conformance test_node_hash_vt_conformance.c)
voleith_add_test(test_node_hash_bit_vt_conformance test_node_hash_bit_vt_conformance.c)
voleith_add_test(test_merkle_vt_gf8_norm test_merkle_vt_gf8_norm.c)
voleith_add_test(test_merkle_prove_gf8 test_merkle_prove_gf8.c)
voleith_add_test(test_node_hash_fixed_multiblock_gf8 test_node_hash_fixed_multiblock_gf8.c)
voleith_add_backend_test(test_gf8_quicksilver test_gf8_quicksilver.c)
voleith_add_test(test_product3_compat test_product3_compat.c)
voleith_add_test(test_norm_basis_compat test_norm_basis_compat.c)
voleith_add_test(test_syndrome_gf8 test_syndrome_gf8.c)
voleith_add_test(test_syndrome_opener_e2e_gf8 test_syndrome_opener_e2e_gf8.c)
voleith_label_test(test_syndrome_opener_e2e_gf8 slow)
voleith_add_backend_test(test_gf16_quicksilver test_gf16_quicksilver.c)
voleith_add_test(test_syndrome_gf16 test_syndrome_gf16.c)
voleith_add_test(test_rlnc_gf16_circuit test_rlnc_gf16_circuit.c)
voleith_add_test(test_rlnc_gf16_cert_circuit test_rlnc_gf16_cert_circuit.c)
voleith_add_test(test_permutation_gf16_circuit test_permutation_gf16_circuit.c)
voleith_add_test(test_rlnc_confidential_gf16_circuit test_rlnc_confidential_gf16_circuit.c)
voleith_add_backend_test(test_gf8_proof test_gf8_proof.c)
voleith_add_test(test_gf8_proof_crt test_gf8_proof_crt.c)
voleith_add_test(test_gf8_d7_sbox test_gf8_d7_sbox.c)
voleith_add_test(test_gf8_norm_v3_reject test_gf8_norm_v3_reject.c)
voleith_add_test(test_v2_degree_limit test_v2_degree_limit.c)
voleith_add_test(test_gf16_proof_crt test_gf16_proof_crt.c)
voleith_add_test(test_v3_length_limit test_v3_length_limit.c)
voleith_add_test(test_params_reject test_params_reject.c)
voleith_add_backend_test(test_gf8_qs_thread_determinism test_gf8_qs_thread_determinism.c)
voleith_add_backend_test(test_gf16_qs_thread_determinism test_gf16_qs_thread_determinism.c)
voleith_add_backend_test(test_bit_qs_thread_determinism test_bit_qs_thread_determinism.c)
voleith_add_test(test_ring_sig_v1_gf8 test_ring_sig_v1_gf8.c)
voleith_add_test(test_ring_sig_v1_bit test_ring_sig_v1_bit.c)
voleith_add_test(test_rs_bit test_rs_bit.c)
voleith_add_test(test_rs_epoch_bit test_rs_epoch_bit.c)
voleith_add_test(test_ring_sig_v1_norm_gf8 test_ring_sig_v1_norm_gf8.c)
voleith_add_test(test_rs_gf8 test_rs_gf8.c)
voleith_add_test(test_rs_norm_gf8 test_rs_norm_gf8.c)
voleith_add_test(test_rs_epoch_gf8 test_rs_epoch_gf8.c)
voleith_add_test(test_rs_opener_gf8 test_rs_opener_gf8.c)
voleith_add_test(test_rs_opener_e2e_gf8 test_rs_opener_e2e_gf8.c)
voleith_label_test(test_rs_opener_e2e_gf8 slow)
# The opener circuit accepts only the canonical packing of the support (zero
# padding bits).  Evaluator only, all four sets.  Needs ichor for the plain
# AES-DM / Grostl-256 KDF of a non-canonical packing.
voleith_add_test(test_rs_opener_packing_gf8 test_rs_opener_packing_gf8.c)
target_link_libraries(test_rs_opener_packing_gf8 ichor)
# A fixed-width leaf hash never hashes a truncated record: the leaf circuit
# clears the ok flag for a preimage wider than its block, and the config
# validators reject revocation, spent set and commitment that do not fit.
voleith_add_test(test_rs_leaf_width_gf8 test_rs_leaf_width_gf8.c)
# The opener's out-of-circuit functions: the opening check takes the support
# in ascending order only, and every function takes the library's parameter
# row only (no caller-built struct, hence no caller-chosen KDF IV).
voleith_add_test(test_rs_opener_checks test_rs_opener_checks.c)
voleith_add_test(test_rs_opener_sign_gf8 test_rs_opener_sign_gf8.c)
voleith_label_test(test_rs_opener_sign_gf8 slow)
voleith_add_test(test_rs_opener_v3_gf8 test_rs_opener_v3_gf8.c)
voleith_label_test(test_rs_opener_v3_gf8 slow)
# Option A: the two independent proofs run on their own worker
# threads, so wall time is the single longest (lambda256) proof, not the serial
# sum.  pthreads are wired only when VOLEITH_THREADS is on (a serial build runs
# the proofs inline, pthread-free, via the VOLEITH_TEST_THREADS guard).
# PROCESSORS 4 lets `ctest -j` account for the 4-core footprint without
# oversubscribing, and without idling the rest of the box as RUN_SERIAL would.
if(VOLEITH_THREADS)
    find_package(Threads REQUIRED)
    target_compile_definitions(test_rs_opener_v3_gf8 PRIVATE VOLEITH_TEST_THREADS)
    target_link_libraries(test_rs_opener_v3_gf8 Threads::Threads)
endif()
#set_tests_properties(test_rs_opener_v3_gf8 test_rs_opener_v3_gf8_sw
#    PROPERTIES PROCESSORS 4)
# OP.TEST: V5 composition matrix (V5+V4 shared id, V5+V2 nullifier).
voleith_add_test(test_rs_opener_compose_gf8 test_rs_opener_compose_gf8.c)
voleith_label_test(test_rs_opener_compose_gf8 slow)

# OP.ORACLE: syndrome-backed opener end-to-end. libtalos_syndrome is an OPTIONAL
# test-only dependency (design Q1): when found the e2e links it as the real decap
# oracle; otherwise the test still builds and runs as a loud SKIP. It is REQUIRED
# at the 1.11.0 release gate. Point discovery at a checkout/install with
# -DVOLEITH_SYNDROME_ROOT=<path> (its include/ and the built libtalos_syndrome.a);
# the sibling ../libtalos_syndrome is searched by default.
voleith_add_test(test_rs_opener_oracle_gf8 test_rs_opener_oracle_gf8.c)
voleith_label_test(test_rs_opener_oracle_gf8 slow)
# Option B: each level's opener proof is threaded in-library via
# voleith_rs_sign's threading options, capped at 8 workers (the prover's ~8-worker plateau,
# docs/BENCHMARKS.md); the pool rides voleith_core's ichor threads, so no extra
# link here.  PROCESSORS 8 matches that footprint for `ctest -j`.  On a serial
# (VOLEITH_THREADS=OFF) build the pool runs inline; the hint merely over-reserves.
#set_tests_properties(test_rs_opener_oracle_gf8 test_rs_opener_oracle_gf8_sw
#    PROPERTIES PROCESSORS 8)

# Base-stack (SHAKE-XOF DEM) twin of the OP.ORACLE e2e; same optional
# libtalos_syndrome dependency and SKIP-when-absent behavior.
voleith_add_test(test_rs_opener_oracle_bit test_rs_opener_oracle_bit.c)
voleith_label_test(test_rs_opener_oracle_bit slow)
# Option B, base-stack twin: the opener proof is threaded in-library via
# voleith_rs_bit_sign's threading options, capped at 8 workers (same ~8-worker prover plateau as
# the gf8 twin above); the pool rides voleith_core's ichor threads, so no extra
# link here.  PROCESSORS 8 would match that footprint for `ctest -j`; left
# commented to mirror the gf8 twin.  On a serial (VOLEITH_THREADS=OFF) build the
# pool runs inline; the hint merely over-reserves.
#set_tests_properties(test_rs_opener_oracle_bit test_rs_opener_oracle_bit_sw
#    PROPERTIES PROCESSORS 8)

set(VOLEITH_SYNDROME_ROOT "" CACHE PATH
    "Path to a libtalos_syndrome checkout/install for the OP.ORACLE e2e test")
find_path(VOLEITH_SYNDROME_INCLUDE_DIR talos_syndrome.h
    HINTS "${VOLEITH_SYNDROME_ROOT}" "${CMAKE_SOURCE_DIR}/../libtalos_syndrome"
    PATH_SUFFIXES include)
find_library(VOLEITH_SYNDROME_LIB
    NAMES talos_syndrome libtalos_syndrome
    HINTS "${VOLEITH_SYNDROME_ROOT}" "${CMAKE_SOURCE_DIR}/../libtalos_syndrome"
    PATH_SUFFIXES build lib build/lib)
if(VOLEITH_SYNDROME_INCLUDE_DIR AND VOLEITH_SYNDROME_LIB)
    # Pin the compatible range (design Q1): syndrome major version 1.
    file(STRINGS "${VOLEITH_SYNDROME_INCLUDE_DIR}/talos_syndrome.h"
        _syn_ver_lines REGEX "#define SYNDROME_VERSION_(MAJOR|MINOR|PATCH)")
    string(REGEX MATCH "SYNDROME_VERSION_MAJOR ([0-9]+)" _ "${_syn_ver_lines}")
    set(_syn_major "${CMAKE_MATCH_1}")
    string(REGEX MATCH "SYNDROME_VERSION_MINOR ([0-9]+)" _ "${_syn_ver_lines}")
    set(_syn_minor "${CMAKE_MATCH_1}")
    string(REGEX MATCH "SYNDROME_VERSION_PATCH ([0-9]+)" _ "${_syn_ver_lines}")
    set(_syn_patch "${CMAKE_MATCH_1}")
    if(_syn_major STREQUAL "1")
        # gf8 AES-family opener: any syndrome 1.x.
        target_include_directories(test_rs_opener_oracle_gf8 PRIVATE
            "${VOLEITH_SYNDROME_INCLUDE_DIR}")
        target_link_libraries(test_rs_opener_oracle_gf8
            "${VOLEITH_SYNDROME_LIB}")
        target_compile_definitions(test_rs_opener_oracle_gf8 PRIVATE
            VOLEITH_HAVE_SYNDROME)
        message(STATUS "OP.ORACLE: libtalos_syndrome "
            "${_syn_major}.${_syn_minor}.${_syn_patch} found; gf8 opener e2e ENABLED")
        # Base SHAKE-XOF opener: the SHAKE prim_id is additive in syndrome 1.2,
        # so require minor >= 2; older 1.x links but lacks the SHAKE DEM, so the
        # base e2e SKIPs loudly instead of failing on EUNSUPPORTED.
        if(_syn_minor GREATER_EQUAL 2)
            target_include_directories(test_rs_opener_oracle_bit PRIVATE
                "${VOLEITH_SYNDROME_INCLUDE_DIR}")
            target_link_libraries(test_rs_opener_oracle_bit
                "${VOLEITH_SYNDROME_LIB}")
            target_compile_definitions(test_rs_opener_oracle_bit PRIVATE
                VOLEITH_HAVE_SYNDROME)
            message(STATUS "OP.ORACLE: base SHAKE opener e2e ENABLED")
        else()
            message(WARNING "OP.ORACLE: libtalos_syndrome "
                "${_syn_major}.${_syn_minor}.${_syn_patch} predates the SHAKE prim "
                "(needs >= 1.2); base SHAKE opener e2e will SKIP")
        endif()
    else()
        message(WARNING "OP.ORACLE: libtalos_syndrome "
            "${_syn_major}.${_syn_minor}.${_syn_patch} outside supported [1.0, 2.0); "
            "opener e2e will SKIP")
    endif()
else()
    message(WARNING "OP.ORACLE: libtalos_syndrome not found; opener e2e will SKIP "
        "(set -DVOLEITH_SYNDROME_ROOT). REQUIRED for the 1.11.0 release gate.")
endif()
voleith_add_backend_test(test_lean_build_warning test_lean_build_warning.c)
voleith_add_test(test_bristol_parser test_bristol_parser.c)
target_compile_definitions(test_bristol_parser PRIVATE
    VOLEITH_BRISTOL_TEST_DATA_DIR="${CMAKE_SOURCE_DIR}/tests/data/bristol")
voleith_add_test(test_shipshape_node_hash_types test_shipshape_node_hash_types.c)
voleith_add_test(test_shipshape_registry_table test_shipshape_registry_table.c)
voleith_add_test(test_shipshape_parser test_shipshape_parser.c)
voleith_add_test(test_shipshape_conformance test_shipshape_conformance.c)
# The selector list of a registry call and the entries that declare one
# (the KDF): parse, fingerprint, witness, prove / verify.
voleith_add_test(test_shipshape_selectors test_shipshape_selectors.c)
# The raw-circuit statements (NORM_EMBED and the six side-table assertions):
# lowered form, rejections, AES-128 rebuilt from opcodes, prove / verify.
voleith_add_test(test_shipshape_raw_opcodes test_shipshape_raw_opcodes.c)
voleith_add_test(test_shipshape_adversarial test_shipshape_adversarial.c)
voleith_add_test(test_shipshape_registry_equiv test_shipshape_registry_equiv.c)
voleith_add_test(test_shipshape_witness test_shipshape_witness.c)
voleith_add_test(test_shipshape_witness_proof test_shipshape_witness_proof.c)
voleith_add_test(test_shipshape_examples test_shipshape_examples.c)
voleith_add_test(test_shipshape_all_entries_proof
    test_shipshape_all_entries_proof.c)
# All 96 (entry, node-hash type) cases proved: the same binary with the `full`
# argument, labelled slow.  The default run proves one entry per type.
add_test(NAME test_shipshape_all_entries_proof_full
    COMMAND $<TARGET_FILE:test_shipshape_all_entries_proof> full)
set_tests_properties(test_shipshape_all_entries_proof_full
    PROPERTIES LABELS slow)
voleith_add_test(test_shipshape_registry_grid test_shipshape_registry_grid.c)
# Large §3.4 grid points: same binary with the `slow` argument, labelled slow
# so the default loop skips them (`ctest -LE slow`) and runs them on demand.
add_test(NAME test_shipshape_registry_grid_slow
    COMMAND $<TARGET_FILE:test_shipshape_registry_grid> slow)
set_tests_properties(test_shipshape_registry_grid_slow PROPERTIES LABELS slow)
# NOTE: test_shipshape_reg_hash_grid will not link until
# parsers/shipshape_registry_table.c is regenerated by the freeze tool
# after the MR2 source lands (see MR2 handoff instructions).
voleith_add_test(test_shipshape_reg_hash_grid test_shipshape_reg_hash_grid.c)
# MR3: crypto-v2 parser smoke test (also extended in MR4 with Group D cases).
voleith_add_test(test_shipshape_crypto_v2_parse test_shipshape_crypto_v2_parse.c)
# crypto-v3: norm S-box registry entries and node-hash types (spec 7.8).
voleith_add_test(test_shipshape_crypto_v3 test_shipshape_crypto_v3.c)
# crypto-v3: prove/verify norm standalone entries via the generic witgen.
voleith_add_test(test_shipshape_crypto_v3_proof test_shipshape_crypto_v3_proof.c)
# MR4: crypto-v2 equivalence and prove/verify soundness tests.
voleith_add_test(test_shipshape_crypto_v2_equiv test_shipshape_crypto_v2_equiv.c)
voleith_add_test(test_shipshape_crypto_v2_proof test_shipshape_crypto_v2_proof.c)
# MR5: W8 region-name contract -- bracketed FQN asserted across all 10 types.
voleith_add_test(test_shipshape_crypto_v2_region_name test_shipshape_crypto_v2_region_name.c)
# W8.2: Tier 2a dispatch registry + dispatch loop mechanism test.
voleith_add_test(test_shipshape_witgen_dispatch test_shipshape_witgen_dispatch.c)
# W8.3b: native AES witness backends, equivalence oracle vs generic evaluator.
voleith_add_test(test_shipshape_witgen_aes test_shipshape_witgen_aes.c)
# W8.4: interleaved-skip fail-closed property (wrong backend yields invalid proof).
voleith_add_test(test_shipshape_witgen_failclosed
    test_shipshape_witgen_failclosed.c)
# W8.4: interleaved-skip performance sanity (byte-identical output, slow label).
voleith_add_test(test_shipshape_witgen_bench test_shipshape_witgen_bench.c)
voleith_label_test(test_shipshape_witgen_bench slow)
# W8.5a: crypto-v2 construction-dispatch substrate (no real handler).
voleith_add_test(test_shipshape_witgen_construction
    test_shipshape_witgen_construction.c)
# W8.5b / W8.6: native construction witness backends, equivalence oracle
# across the (entry, node-hash type, depth) grid.
voleith_add_test(test_shipshape_witgen_construction_grid
    test_shipshape_witgen_construction_grid.c)
# W8.6: construction backend fail-closed property (wrong backend yields invalid proof).
voleith_add_test(test_shipshape_witgen_construction_failclosed
    test_shipshape_witgen_construction_failclosed.c)
# W8.6: construction backend performance sanity (byte-identical output, slow label).
voleith_add_test(test_shipshape_witgen_construction_bench
    test_shipshape_witgen_construction_bench.c)
voleith_label_test(test_shipshape_witgen_construction_bench slow)

# docs/PUBLIC_API.md is generated from the umbrella headers.  This test fails
# when the document is out of date or a naming rule is broken (a public name
# without the voleith_ / VOLEITH_ prefix, an example on an internal header).
# Regenerate with: python3 tools/public_api/public_api.py --write
find_package(Python3 COMPONENTS Interpreter)
if(Python3_Interpreter_FOUND)
    add_test(NAME public_api_check
        COMMAND ${Python3_EXECUTABLE}
            ${CMAKE_CURRENT_SOURCE_DIR}/../tools/public_api/public_api.py --check)
endif()
