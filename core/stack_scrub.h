/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * stack_scrub.h - wipe the dead stack below the caller.
 *
 * The provers wipe every named array of secret material before it goes out
 * of scope.  Two things stay on the stack all the same: the locals of the
 * helpers that do one field multiplication per call, where a wipe would be
 * paid per multiplication, and copies the compiler makes on its own (spilled
 * registers), which no wipe of a named array reaches.  Both lie in frames
 * that are dead once the prove function has returned to its public entry
 * point, or once a pool job has run.
 *
 * The wipe is done at that point.  A function that is never inlined holds
 * one array of VOLEITH_STACK_SCRUB_BYTES and wipes it, so its frame lies over
 * the frames its caller's callees have just left, and those bytes are zero
 * when it returns.
 *
 * Who wipes.
 *   - A public prover function (*_prove, *_prove_commit, *_prove_respond)
 *     calls voleith_prover_enter(), its body in a frame of its own, then
 *     voleith_prover_leave().  The outermost leave on a thread wipes.
 *   - A prover pool job is a body in a frame of its own followed by
 *     voleith_stack_scrub().  On a pool worker that wipes.  When the job
 *     runs on the thread of a public prover function, it does nothing: the
 *     job's frames lie below that function, whose leave wipes them.  A wipe
 *     there would reach 64 KiB below the job and not below the public
 *     function, and one prove would pay for it once per job.
 *   - With one thread and no pool given, a prove has no pool: every job
 *     runs on the calling thread and the prove does one wipe.  With a pool
 *     (two or more threads, or a pool the caller passes, of any size) each
 *     job a worker runs wipes that worker's stack: 32 jobs for the
 *     commitment of a proof on em_128f, for instance.
 *
 * What it covers and what it does not:
 *   - VOLEITH_STACK_SCRUB_BYTES below the frame of the public function or of
 *     the job.  The deepest stack measured under a public prove function is
 *     47.1 KiB (GF(2), a syndrome constraint with 17 index bits on
 *     em_256f_v3; each further index bit adds 1.3 KiB), so the default of
 *     64 KiB covers every circuit the library builds: 17 is the widest
 *     index of the named opener sets.  A frame deeper than that is not
 *     reached.  A syndrome entry an application builds itself may have up
 *     to 31 index bits, about 65 KiB by that slope (not measured): build
 *     with a larger VOLEITH_STACK_SCRUB_BYTES for such a circuit.
 *   - Not the caller's own frame, and nothing above it.  A build without
 *     optimization stores the arguments of a public function in that
 *     function's own frame, a secret passed by value included.
 *
 * Stack it needs: VOLEITH_SCRUB_STACK_NEED(VOLEITH_STACK_SCRUB_BYTES) below
 * the public prover function on the calling thread, and the same below the
 * job on a pool worker: 71,680 bytes with the default.  Before the wipe
 * frame is entered the stack is touched downward in steps of less than
 * 2 KiB, so a thread with less than that faults on its guard page in order
 * and cannot step over it (a thread whose stack has no guard page is not
 * protected by this).  Measured with the default on an x86-64 Linux build
 * (gcc 11.4, -O3): 68,446 bytes written below the caller of a public prove
 * function, the same in nine workloads over the three fields; 73,000 bytes
 * from the top of a pool worker's stack in eleven workloads at four
 * threads, of which the first 4,936 are the pool's and the job's own frames
 * above the wiped range.  Define VOLEITH_STACK_SCRUB_BYTES to a smaller
 * value for threads with small stacks, or to 0 to make the wipe do nothing.
 *
 * The witness builders, the packers and the evaluators have the same two
 * leftovers on a smaller scale (measured: part of an AES round key in a
 * slot the compiler spilled a register to), and an application calls them
 * on their own, not only under a prove.  The public ones listed below are
 * wrappers: the body, in a frame of its own, calls voleith_builder_enter()
 * first; the public function calls the body and then
 * voleith_builder_leave().  The outermost leave on a thread wipes
 * VOLEITH_BUILDER_SCRUB_BYTES below it; a builder called by another builder
 * (a packer calls a hash builder for every node of a path) only counts, so
 * one call pays for one wipe, and a builder called under a public prover
 * function leaves the wipe to that function.  The deepest stack measured
 * under one of them is 7.5 KiB (voleith_rs_opener_seal: 7,688 bytes); the
 * default is 16 KiB.  The wipe needs
 * VOLEITH_SCRUB_STACK_NEED(VOLEITH_BUILDER_SCRUB_BYTES), 18,432 bytes with
 * the default, below the outermost builder call; 0 makes it do nothing.
 *
 * The public function passes its arguments straight to the body and calls
 * nothing before it.  If it called voleith_builder_enter() itself, it would
 * have to keep its arguments across that call in registers that every
 * function called afterwards saves to the stack, the functions of the wipe
 * included, and a secret passed by value (a leaf index) would be left
 * just above the wiped range.
 *
 * Wrapped: the witness builders of AES (from a key and from round keys, the
 * key schedule, the round-pair solvers), AES-CMAC, KDF-CTR-CMAC, Grostl
 * (hash, node functions, round-pair solvers), Keccak-f and the sponge, the
 * RLNC relations, the chunk certificate and the leaf hashes; the ring
 * signature, membership and epoch packers and the epoch key derivation; the
 * opener's seal, syndrome, KDF, pad and keystream functions; the Shipshape
 * witness generator; the three evaluators (*_circuit_eval,
 * *_circuit_check_constraints).  Not wrapped, so a call of one of these on
 * its own leaves its dead frames as they are:
 * voleith_shipshape_witgen_invoke_region, the confidential-RLNC key and
 * data functions other than the witness builder, the retriever, the Keccak
 * step functions, the software node-hash functions of the vtables, and the
 * sign functions' own frames above the packer and the prove they call.
 *
 * Registers.  The bodies are marked VOLEITH_SECRET_BODY, which clears the
 * call-used registers when the body returns, and the registers are cleared
 * once more before each wipe (a body the compiler ended in a tail call
 * returns without clearing: 7 of the 86 bodies in the build measured
 * above).  Only where VOLEITH_ZERO_REGS is not empty:
 * x86-64 with gcc 11 or clang 15 and later.  Elsewhere a general or vector
 * register may still hold a key byte when a public function returns.
 *
 * Internal only: not part of the public API.
 */

#ifndef VOLEITH_STACK_SCRUB_H
#define VOLEITH_STACK_SCRUB_H

#include <stddef.h>

#ifndef VOLEITH_STACK_SCRUB_BYTES
#define VOLEITH_STACK_SCRUB_BYTES 65536
#endif

/* Keeps a function a frame of its own, so that the scrub its caller runs
 * afterwards covers it.  Empty for a compiler that is neither gcc nor clang:
 * there the wipe frame and the body functions may be inlined into their
 * callers, and what the wipe covers is not what is measured above.  Add the
 * compiler's own spelling here before relying on the wipe with it. */
#if defined(__GNUC__) || defined(__clang__)
#define VOLEITH_NOINLINE __attribute__((noinline))
#else
#define VOLEITH_NOINLINE
#endif

#ifndef VOLEITH_BUILDER_SCRUB_BYTES
#define VOLEITH_BUILDER_SCRUB_BYTES 16384
#endif

/*
 * Clears the call-used registers when the function returns, the return
 * value excepted (gcc 11, clang 15: zero_call_used_regs).  On the bodies
 * below, so that no general or vector register carries a key byte back to
 * the caller, where the next thing that saves registers (a lazily bound
 * call, a signal) would write it to the stack.  x86-64 only, and empty
 * where the compiler has not the attribute: registers are not cleared
 * there.
 */
#if defined(__x86_64__) && defined(__has_attribute)
#if __has_attribute(zero_call_used_regs)
#define VOLEITH_ZERO_REGS __attribute__((zero_call_used_regs("all")))
#define VOLEITH_HAVE_ZERO_REGS 1
#endif
#endif
#ifndef VOLEITH_ZERO_REGS
#define VOLEITH_ZERO_REGS
#define VOLEITH_HAVE_ZERO_REGS 0
#endif

/* The body of a public prover function, of a public builder or of a prover
 * pool job: a frame of its own, registers cleared on return. */
#define VOLEITH_SECRET_BODY VOLEITH_NOINLINE VOLEITH_ZERO_REGS

/*
 * The stack is touched downward before a wipe, one frame per level.  The
 * array of a level is VOLEITH_SCRUB_PROBE_STEP bytes, 128 less than
 * VOLEITH_SCRUB_PROBE_FRAME, which leaves room for what the compiler adds to
 * the frame (return address, saved registers, canary, alignment: up to 64
 * bytes measured with gcc 11 and clang 14 from -O0 to -O3), so a level
 * costs at most VOLEITH_SCRUB_PROBE_FRAME bytes: less than the smallest
 * page.  The wipe needs the stack these levels reach,
 * VOLEITH_SCRUB_STACK_NEED(bytes) below the function that wipes: 71,680
 * bytes for the default prover size, 18,432 for the default builder size.
 */
#define VOLEITH_SCRUB_PROBE_FRAME 2048u
#define VOLEITH_SCRUB_PROBE_STEP (VOLEITH_SCRUB_PROBE_FRAME - 128u)
#define VOLEITH_SCRUB_PROBE_LEVELS(bytes)                                      \
    ((unsigned int)((bytes) / VOLEITH_SCRUB_PROBE_STEP + 1u))
#define VOLEITH_SCRUB_STACK_NEED(bytes)                                        \
    ((size_t)VOLEITH_SCRUB_PROBE_LEVELS(bytes) * VOLEITH_SCRUB_PROBE_FRAME)

/* Bracket the body of a public prover function; they nest, per thread. */
void voleith_prover_enter(void);
void voleith_prover_leave(void);

/* The last statement of a prover pool job. */
void voleith_stack_scrub(void);

/* For tests: the number of prover wipes done on the calling thread, and on
 * all threads of the process. */
unsigned long voleith_stack_scrub_wipes(void);
unsigned long voleith_stack_scrub_wipes_all(void);

/* Bracket the body of a public builder; they nest, per thread. */
void voleith_builder_enter(void);
void voleith_builder_leave(void);

#endif /* VOLEITH_STACK_SCRUB_H */
