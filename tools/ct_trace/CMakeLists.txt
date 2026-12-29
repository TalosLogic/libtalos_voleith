# Copyright (c) 2026 Jason Crawford
# SPDX-License-Identifier: AGPL-3.0-only
#
# ct_trace: run prove on two witnesses with every public input equal and
# compare the executed instruction paths up to the derivation of chall_3.
# A difference is a branch that depends on the witness.  See ct_trace.c.
# Opt-in, x86_64 Linux only, run by hand like tools/dudect:
#
#   cmake -S . -B build -DVOLEITH_BUILD_CT_TRACE=ON
#   cmake --build build --target ct_trace
#   ./build/tools/ct_trace/ct_trace --all
#   ./build/tools/ct_trace/ct_trace --jobs 4 --all     (four workloads at once)
#
# It links the library as built (voleith_core), so it checks the code of
# that build: compiler, flags and backends.  Add -g to the C flags for file
# and line in the report; -g does not change the generated code.

if(NOT (CMAKE_SYSTEM_NAME STREQUAL "Linux"
        AND CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|AMD64|amd64)$"))
    message(FATAL_ERROR "VOLEITH_BUILD_CT_TRACE needs x86_64 Linux")
endif()

# ct_trace.c names the pthread lock and condition-variable functions (it does
# not record the instructions inside them), whatever VOLEITH_THREADS is.
find_package(Threads REQUIRED)

add_executable(ct_trace
    ct_trace.c
    workloads.c
    workloads_bit.c
    workloads_builders.c
    workloads_erasure.c
    workloads_field.c
    workloads_gf8.c
    workloads_rs.c
)
target_link_libraries(ct_trace PRIVATE voleith_core Threads::Threads)
target_include_directories(ct_trace PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${VOLEITH_CORE_INCLUDES}
)
set_target_properties(ct_trace PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/tools/ct_trace)
