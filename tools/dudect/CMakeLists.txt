# Copyright (c) 2026 Jason Crawford
# SPDX-License-Identifier: AGPL-3.0-only
#
# dudect timing-validation harness.  Builds a dedicated static
# library copy of the core sources with no hardware-acceleration
# definitions, so the binary exercises the constant-time software
# paths (bitsliced AES, scalar field multiplication) that we want
# to validate.  The hardware paths (CLMUL, AES-NI, PMULL) are
# constant-time by ISA specification and do not need empirical
# validation here.

# Library copy of the core sources with zero hardware flags.
# VOLEITH_CORE_SOURCES uses paths relative to the top-level
# CMakeLists; re-anchor them to CMAKE_SOURCE_DIR so this subdirectory
# can find them.
set(_DUDECT_CORE_SOURCES "")
foreach(_src ${VOLEITH_CORE_SOURCES})
    list(APPEND _DUDECT_CORE_SOURCES "${CMAKE_SOURCE_DIR}/${_src}")
endforeach()

add_library(voleith_core_dudect STATIC ${_DUDECT_CORE_SOURCES})
# The generated FAEST v3 paramVOLE data (absolute path in the build tree, so it
# is attached per-target rather than listed in VOLEITH_CORE_SOURCES which the
# loop above re-anchors).  proof.c's v3 path references voleith_paramvole_for_id
# (crt_params.c), which needs voleith_crt_paramvole defined here.  The GENERATED
# property is directory-scoped, so mark it here; the build-order dependency on
# the codegen comes from voleith_crt_data_gen (defined in the top-level).
set_source_files_properties("${VOLEITH_CRT_DATA}" PROPERTIES GENERATED TRUE)
target_sources(voleith_core_dudect PRIVATE "${VOLEITH_CRT_DATA}")
add_dependencies(voleith_core_dudect voleith_crt_data_gen)
target_include_directories(voleith_core_dudect
    PUBLIC ${VOLEITH_CORE_INCLUDES}
)
# This dudect copy recompiles the core sources, whose headers are now shims
# over <ichor/*.h>; link ichor's software-only companion (ichor_soft) PUBLIC so
# ichor's include directory reaches both this lib's own compile and the dudect
# harness executable (its targets_*.c include core/*.h too), and so the AES /
# Grostl / SHAKE primitives measured here are the constant-time software paths
# regardless of this configure's hardware backend selection.  ichor_soft is
# built because voleith set ICHOR_BUILD_SOFT_LIB when VOLEITH_BUILD_DUDECT is on.
# This lib is never installed, so PUBLIC leaks nothing.
target_link_libraries(voleith_core_dudect PUBLIC ichor_soft)
# Expose the internal CRT mask-layer statics (crt_label / crt_residues /
# crt_combine / crt_lift_row) with external linkage so the T3.2 constant-time
# targets in targets_vole_crt_ct.c can measure them (see vole/vole_crt_probe.h).
# Production builds never define this, so those helpers stay static there.
# VOLEITH_PROVER_PROBE does the same for the static prover loops that
# targets_prover_ct.c measures (see proof/prover_ct_probe.h).
target_compile_definitions(voleith_core_dudect PRIVATE
    VOLEITH_CRT_PROBE
    VOLEITH_PROVER_PROBE
)
unset(_DUDECT_CORE_SOURCES)

# Harness executable.
set(DUDECT_SOURCES
    dudect_runner.c
    dudect_timer.c
    dudect_platform.c
    dudect_main.c
    targets_sentinel.c
    targets_field.c
    targets_byte_combine.c
    targets_grostl.c
    targets_aes_witness.c
    targets_erasure_ct.c
    targets_rs_epoch_ct.c
    targets_vole_crt_ct.c
    targets_prover_ct.c
)

add_executable(dudect ${DUDECT_SOURCES})
target_include_directories(dudect PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(dudect voleith_core_dudect)

# libm for sqrt() in the t-statistic.  Linux requires -lm explicitly;
# macOS / BSD fold it into libc but tolerate the link line.
if(NOT APPLE)
    target_link_libraries(dudect m)
endif()

# Lives outside the test pipeline.  Run manually; see
# the dudect timing-validation design.
set_target_properties(dudect PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/tools/dudect
)
