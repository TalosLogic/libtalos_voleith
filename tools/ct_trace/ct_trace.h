/* Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 */
#ifndef CT_TRACE_H
#define CT_TRACE_H

/*
 * One workload: a call of the library on a secret.
 *
 * setup()
 *   Builds everything public (the circuit, the instance).  Runs once in the
 *   parent, before the children are forked.
 *
 * prep(cls)
 *   Runs in the child, not traced.  Stores the secret of class 0 or 1.  The
 *   two secrets must both be valid for the same public inputs.  Anything
 *   that starts a thread belongs here: see ct_trace.c.
 *
 * run()
 *   The traced call.  Returns 0 on success.
 *
 * whole_call
 *   0 for a prove: the record stops where chall_3 is derived.  1 for a call
 *   that derives no chall_3 and has no branch on a published value, such as
 *   a witness builder: the record covers the whole call and must be equal.
 */
typedef struct ct_workload {
    const char *name;
    const char *what;
    void (*setup)(void);
    void (*prep)(int cls);
    int (*run)(void);
    int whole_call;
} ct_workload_t;

/*
 * The tables, each NULL-terminated.  ct_trace.c reads them in this order; a
 * name must be unique over all of them.
 *
 *   ct_workloads           workloads.c: the proves of each field, witness
 *                          builders, the opener's sampler, the packers
 *   ct_workloads_bit       workloads_bit.c: GF(2) prover, shared machinery
 *   ct_workloads_gf8       workloads_gf8.c: GF(2^8) prover, mixed circuits
 *   ct_workloads_field     workloads_field.c: field kernels, v3 commitment,
 *                          GF(2^16) prover
 *   ct_workloads_builders  workloads_builders.c: witness builders, node hashes
 *   ct_workloads_rs        workloads_rs.c: ring signatures, epochs, opener
 *   ct_workloads_erasure   workloads_erasure.c: erasure layer, Shipshape
 */
extern const ct_workload_t *const ct_workloads[];
extern const ct_workload_t *const ct_workloads_bit[];
extern const ct_workload_t *const ct_workloads_gf8[];
extern const ct_workload_t *const ct_workloads_field[];
extern const ct_workload_t *const ct_workloads_builders[];
extern const ct_workload_t *const ct_workloads_rs[];
extern const ct_workload_t *const ct_workloads_erasure[];

#endif /* CT_TRACE_H */
