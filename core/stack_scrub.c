/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * stack_scrub.c - wipe the dead stack below the caller (see stack_scrub.h).
 */

#include "stack_scrub.h"
#include "util.h"

#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>

/* The helpers of a wipe exist only in a build that wipes: with both sizes
 * 0 they have no caller. */
#if VOLEITH_STACK_SCRUB_BYTES > 0 || VOLEITH_BUILDER_SCRUB_BYTES > 0

/*
 * Called through a volatile pointer: the compiler cannot see what the call
 * does with the array, so it has to give the array its full size in the
 * frame.  (A volatile array alone is not enough: clang 14 keeps 8 bytes of
 * one that is written at its two ends.)
 */
static void
probe_touch_fn(uint8_t *p, size_t n)
{
    p[0] = 0;
    p[n - 1u] = 0;
}

static void (*const volatile probe_touch)(uint8_t *, size_t) = probe_touch_fn;

/* One frame with an array of VOLEITH_SCRUB_PROBE_STEP bytes per level, each
 * touched on the way down.  The read after the call keeps the call from
 * being a tail call. */
VOLEITH_NOINLINE static unsigned int
stack_probe(unsigned int levels)
{
    uint8_t step[VOLEITH_SCRUB_PROBE_STEP];
    unsigned int r;

    probe_touch(step, sizeof(step));
    r = levels > 1u ? stack_probe(levels - 1u) : 0u;
    return r + step[0];
}

/*
 * Returns with every call-used register cleared (VOLEITH_ZERO_REGS; nothing
 * where the compiler has not the attribute).  Called before a wipe: a body
 * that the compiler ended in a tail call returned without clearing its
 * registers, and the wipe below may be the first call of the C library's
 * wipe function in the process, which the dynamic linker resolves by saving
 * the registers to the stack.  The volatile store keeps the call.
 *
 * The store is atomic as well: pool workers wipe at the same time, and a
 * plain store to one object from two threads is a data race, whatever the
 * value (ThreadSanitizer reported it).  A relaxed atomic store of a byte is
 * the one store instruction the plain one was; it makes no call and uses
 * no stack.  The mark is not a thread-local: the first access to one can go
 * through the dynamic linker, which is what this function is called ahead
 * of.
 */
static volatile atomic_uchar regs_clear_mark;

VOLEITH_NOINLINE VOLEITH_ZERO_REGS static void
regs_clear(void)
{
    atomic_store_explicit(&regs_clear_mark, 0, memory_order_relaxed);
}

#endif /* a wipe size above 0 */

/* Prover functions in progress on this thread, the wipes done on it, and
 * the wipes done on all threads. */
static _Thread_local unsigned int prover_depth;
static _Thread_local unsigned long prover_wipes;
static atomic_ulong prover_wipes_all;

#if VOLEITH_STACK_SCRUB_BYTES > 0
VOLEITH_NOINLINE static void
prover_wipe_frame(void)
{
    uint8_t pad[VOLEITH_STACK_SCRUB_BYTES];

    /* voleith_secure_zero takes the array's address, so the array is kept
     * in this frame and the call cannot become a tail call. */
    voleith_secure_zero(pad, sizeof(pad));
}
#endif

VOLEITH_NOINLINE static void
prover_scrub(void)
{
#if VOLEITH_STACK_SCRUB_BYTES > 0
    regs_clear();
    (void)stack_probe(VOLEITH_SCRUB_PROBE_LEVELS(VOLEITH_STACK_SCRUB_BYTES));
    prover_wipe_frame();
    prover_wipes++;
    atomic_fetch_add_explicit(&prover_wipes_all, 1ul, memory_order_relaxed);
#endif
}

void
voleith_prover_enter(void)
{
    prover_depth++;
}

VOLEITH_NOINLINE void
voleith_prover_leave(void)
{
    if (--prover_depth == 0)
        prover_scrub();
}

VOLEITH_NOINLINE void
voleith_stack_scrub(void)
{
    /* Inside a public prover function on this thread, the job runs on the
     * caller's stack and that function's leave covers it. */
    if (prover_depth == 0)
        prover_scrub();
}

unsigned long
voleith_stack_scrub_wipes(void)
{
    return prover_wipes;
}

unsigned long
voleith_stack_scrub_wipes_all(void)
{
    return atomic_load_explicit(&prover_wipes_all, memory_order_relaxed);
}

/* Builders in progress on this thread: only the outermost one wipes. */
static _Thread_local unsigned int builder_depth;

#if VOLEITH_BUILDER_SCRUB_BYTES > 0
VOLEITH_NOINLINE static void
builder_wipe_frame(void)
{
    uint8_t pad[VOLEITH_BUILDER_SCRUB_BYTES];

    voleith_secure_zero(pad, sizeof(pad));
}
#endif

VOLEITH_NOINLINE static void
builder_scrub(void)
{
#if VOLEITH_BUILDER_SCRUB_BYTES > 0
    regs_clear();
    (void)stack_probe(VOLEITH_SCRUB_PROBE_LEVELS(VOLEITH_BUILDER_SCRUB_BYTES));
    builder_wipe_frame();
#endif
}

void
voleith_builder_enter(void)
{
    builder_depth++;
}

VOLEITH_NOINLINE void
voleith_builder_leave(void)
{
    /* Inside a public prover function on this thread (the evaluator a prove
     * calls), the builder's frames lie below that function, whose leave
     * covers them. */
    if (--builder_depth == 0 && prover_depth == 0)
        builder_scrub();
}
