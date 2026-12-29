/* Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * ct_trace - compare the instruction paths of prove for two secrets.
 *
 * A workload is run in two forked children on two different witnesses, with
 * every public input equal.  Each child sets the x86 trap flag, so every
 * instruction raises SIGTRAP, and the handler records the program counter.
 * The parent compares the two records.  A point where they part is a branch,
 * or a loop count, that depends on the witness or on a value derived from it.
 *
 * The record stops where the derivation of chall_3 starts: the first call of
 * voleith_transcript_init with the domain VOLEITH_FS_H2_3.  From there on
 * prove branches on published values (the grinding counter, the bits of
 * chall_3, the BAVC opening), which differ with the witness and say nothing
 * about it.  With --whole the record covers the whole call and the result is
 * a report, not a verdict.  A workload that is not a prove (a witness
 * builder) is always recorded whole and gets a verdict: it has no published
 * value to branch on.
 *
 * What a pass shows: on the path this workload takes, in this build, on this
 * machine, no branch before chall_3 depends on the witness.  What it does not
 * show:
 *   - other paths (other circuits, parameter sets, backends);
 *   - memory addresses (a secret-indexed table has the same instruction
 *     path);
 *   - a secret length inside one size class of a libc memory function: the
 *     memcpy, memset and explicit_bzero of glibc run the same instructions
 *     for 3,000 and for 3,001 bytes, so the record is the same;
 *   - work the library hands to another thread, which is not traced.
 *
 * Workloads.  workloads.c holds the first table; workloads_bit.c, _gf8.c,
 * _field.c, _builders.c, _rs.c and _erasure.c hold one each for an area of
 * the library (ct_trace.h lists them).  --list prints every name.
 *
 * Threads.  The workloads ask for one thread and pass no pool (the options
 * a caller who passes none gets).  The library then starts no thread, and
 * the jobs of the commitment (BAVC, PRG, ConvertToVOLE) run on the traced
 * thread and are recorded.  A workload must not make the library start a
 * thread inside the traced call: pthread_create blocks every signal while it
 * starts one, and a SIGTRAP raised while blocked kills the process.  A
 * workload that wants a pool creates it in prep(), before the trace starts,
 * and what its workers run is then not recorded.
 *
 * Waiting for a worker.  With such a pool the traced thread hands jobs to
 * the worker and waits for them.  Inside the lock and condition-variable
 * calls, and in the loop of ichor_pool_wait around them, the path depends on
 * which thread got there first: whether the mutex is contended, whether the
 * jobs were done before the wait began.  That is scheduling and says nothing
 * about the witness, and with the same two witnesses it differs from run to
 * run.  The instructions between the entry of one of these calls and its
 * return are therefore counted and not recorded (ct_skip_calls below); the
 * report gives the two counts when they are not zero.  None of these calls
 * takes a secret: their arguments are the pool, a mutex or a condition
 * variable.  No workload in this directory uses a pool; before 2.0.0 all
 * the proves did, with one worker.
 *
 * Speed.  A trap costs microseconds.  The two secrets of a workload are
 * traced at the same time, in two processes; --jobs N also runs N workloads
 * at the same time, each in its own process, and prints their reports in the
 * usual order: a finished report waits behind an earlier workload that is
 * still running, and is lost if the tracer is stopped before that one ends.
 * A workload keeps two cores busy, so N of about half the cores is a fair
 * start.
 *
 * Instruction counts.  The two classes of one run are compared with each
 * other, and that is all a count is for.  A count is not a constant of the
 * build: the same workload gave 19,840,971 instructions under --jobs 4 and
 * 19,841,209 alone (the dynamic loader and the allocator take paths of their
 * own).
 *
 * Record size.  A record holds --max instructions (default 2^27).  A
 * workload that executes more fails with "the record is full"; it does not
 * pass.  On an x86-64 build with AES-NI the three largest workloads fill
 * 94 %, 81 % and 76 % of the default (vole_commit_128s, bit_v3_lt_256,
 * keccak_rm_segment).  A build without hardware AES executes more
 * instructions for each block and needs a larger --max for them; how much
 * larger has not been measured.
 *
 * Build and run (x86_64 Linux only):
 *
 *   cmake -S . -B build -DVOLEITH_BUILD_CT_TRACE=ON
 *   cmake --build build --target ct_trace
 *   ./build/tools/ct_trace/ct_trace --all
 *
 * Adding -g to the C flags gives file and line for each diverging branch
 * (through addr2line) and does not change the generated code.  A run takes
 * minutes: a trap costs microseconds and a prove is millions of instructions.
 * ./build/tools/ct_trace/ct_trace --jobs 4 --all runs four workloads at once.
 *
 * Exit status: 0 if every workload passed, 1 otherwise.  With --whole a
 * divergence is reported and does not fail a prove workload; a workload
 * whose child crashed, whose call failed or whose record is full fails
 * the run with --whole as without.
 */
#define _GNU_SOURCE

#if !(defined(__x86_64__) && defined(__linux__))
#error "ct_trace needs x86_64 Linux (trap flag, ucontext register names)."
#endif

#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/wait.h>

#include <link.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ucontext.h>
#include <unistd.h>

#include <ichor/pool.h>

#include "ct_trace.h"
#include "fiat_shamir.h"

/* Default size of one record, in instructions. */
#define CT_DEFAULT_CAP ((size_t)1 << 27)

/* Every workload of every table, NULL-terminated; filled by collect(). */
#define CT_MAX_WORKLOADS 512
static const ct_workload_t *wl_all[CT_MAX_WORKLOADS + 1];
/* Equal entries in a row that count as the two paths having rejoined. */
#define CT_SYNC_RUN 6u
/* How far past a divergence the rejoin point is searched for. */
#define CT_SYNC_LOOK 20000u
#define CT_MAX_SITES 4096

/* One child's record, shared with the parent. */
typedef struct {
    size_t n;       /* entries written */
    size_t skipped; /* instructions inside a call of ct_skip_calls */
    int stopped;    /* reached the derivation of chall_3 */
    int full;       /* ran out of room */
    int rc;         /* return value of run() */
    int ran;        /* run() returned */
} ct_record_t;

static ct_record_t *g_rec;
static uint64_t *g_buf;
static size_t g_cap;
static int g_whole;  /* --whole: prove workloads are recorded to the end */
static int g_to_end; /* this workload is recorded to the end */

/*
 * Calls that are not recorded between their entry and their return: see
 * "Waiting for that thread" above.  Entry is the function's address as the
 * program counter; the return is the address the call left on the stack,
 * reached with the stack pointer one slot above where it was at entry.
 */
#define CT_NSKIP 7
static uint64_t g_skip_entry[CT_NSKIP];
static int g_skipping;
static uint64_t g_skip_sp, g_skip_ret;

static void
ct_skip_calls(void)
{
    g_skip_entry[0] = (uint64_t)(uintptr_t)pthread_mutex_lock;
    g_skip_entry[1] = (uint64_t)(uintptr_t)pthread_mutex_unlock;
    g_skip_entry[2] = (uint64_t)(uintptr_t)pthread_cond_wait;
    g_skip_entry[3] = (uint64_t)(uintptr_t)pthread_cond_timedwait;
    g_skip_entry[4] = (uint64_t)(uintptr_t)pthread_cond_signal;
    g_skip_entry[5] = (uint64_t)(uintptr_t)pthread_cond_broadcast;
    g_skip_entry[6] = (uint64_t)(uintptr_t)ichor_pool_wait;
}

#define CT_TF_ON()                                                             \
    __asm__ volatile("lea -128(%%rsp), %%rsp\n\t"                              \
                     "pushfq\n\t"                                              \
                     "orq $0x100, (%%rsp)\n\t"                                 \
                     "popfq\n\t"                                               \
                     "lea 128(%%rsp), %%rsp"                                   \
                     :                                                         \
                     :                                                         \
                     : "cc", "memory")

#define CT_TF_OFF()                                                            \
    __asm__ volatile("lea -128(%%rsp), %%rsp\n\t"                              \
                     "pushfq\n\t"                                              \
                     "andq $-257, (%%rsp)\n\t"                                 \
                     "popfq\n\t"                                               \
                     "lea 128(%%rsp), %%rsp"                                   \
                     :                                                         \
                     :                                                         \
                     : "cc", "memory")

/*
 * Runs once per traced instruction.  The kernel clears the trap flag for the
 * handler and restores it on return, so the handler is not traced.
 */
static void
on_trap(int sig, siginfo_t *si, void *ucv)
{
    ucontext_t *uc = (ucontext_t *)ucv;
    greg_t *g = uc->uc_mcontext.gregs;
    uint64_t pc = (uint64_t)g[REG_RIP];
    uint64_t sp = (uint64_t)g[REG_RSP];

    (void)sig;
    (void)si;
    if (g_skipping) {
        if (pc != g_skip_ret || sp != g_skip_sp + 8u) {
            g_rec->skipped++;
            return;
        }
        g_skipping = 0;
    }
    if (!g_to_end && pc == (uint64_t)(uintptr_t)voleith_transcript_init &&
        (uint8_t)g[REG_RDX] == VOLEITH_FS_H2_3) {
        g_rec->stopped = 1;
        g[REG_EFL] &= ~(greg_t)0x100;
        return;
    }
    /* The entry instruction itself is recorded, so is the return target. */
    for (int i = 0; i < CT_NSKIP; i++)
        if (pc == g_skip_entry[i]) {
            g_skipping = 1;
            g_skip_sp = sp;
            g_skip_ret = *(const uint64_t *)(uintptr_t)sp;
            break;
        }
    if (g_rec->n < g_cap) {
        g_buf[g_rec->n++] = pc;
    } else {
        g_rec->full = 1;
        g[REG_EFL] &= ~(greg_t)0x100;
    }
}

/*
 * A child must not outlive the process that reads its record: killed by a
 * timeout, that process would leave two traced children running for
 * minutes.  The kernel sends SIGKILL when the parent ends; if it has ended
 * already, the child ends here.
 */
static void
die_with_parent(pid_t parent)
{
    if (prctl(PR_SET_PDEATHSIG, SIGKILL) != 0 || getppid() != parent)
        _exit(4);
}

static void
child(const ct_workload_t *w, int cls, pid_t parent)
{
    struct sigaction sa;
    int rc;

    die_with_parent(parent);
    w->prep(cls);
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = on_trap;
    sa.sa_flags = SA_SIGINFO;
    if (sigaction(SIGTRAP, &sa, NULL) != 0)
        _exit(3);
    CT_TF_ON();
    rc = w->run();
    CT_TF_OFF();
    g_rec->rc = rc;
    g_rec->ran = 1;
    _exit(0);
}

/* ----- addresses to names ---------------------------------------------- */

typedef struct {
    uint64_t pc;
    uint64_t link_addr;
    char object[256];
    int found;
} ct_where_t;

static int
phdr_cb(struct dl_phdr_info *info, size_t size, void *ud)
{
    ct_where_t *wh = (ct_where_t *)ud;

    (void)size;
    for (int i = 0; i < info->dlpi_phnum; i++) {
        const ElfW(Phdr) *ph = &info->dlpi_phdr[i];
        uint64_t lo = (uint64_t)info->dlpi_addr + ph->p_vaddr;

        if (ph->p_type != PT_LOAD || wh->pc < lo || wh->pc >= lo + ph->p_memsz)
            continue;
        wh->link_addr = wh->pc - (uint64_t)info->dlpi_addr;
        snprintf(wh->object, sizeof(wh->object), "%s", info->dlpi_name);
        wh->found = 1;
        return 1;
    }
    return 0;
}

/* "function at file:line" through addr2line when it is there. */
static void
describe(uint64_t pc, char *out, size_t outlen)
{
    ct_where_t wh;
    char exe[512], cmd[1024], fn[256], loc[512];
    ssize_t n;
    FILE *p;

    memset(&wh, 0, sizeof(wh));
    wh.pc = pc;
    dl_iterate_phdr(phdr_cb, &wh);
    if (!wh.found) {
        snprintf(out, outlen, "%#llx", (unsigned long long)pc);
        return;
    }
    snprintf(out, outlen, "%s+%#llx", wh.object[0] ? wh.object : "ct_trace",
             (unsigned long long)wh.link_addr);
    if (wh.object[0] != '\0')
        return; /* a shared object: leave it at name + offset */
    n = readlink("/proc/self/exe", exe, sizeof(exe) - 1);
    if (n <= 0)
        return;
    exe[n] = '\0';
    snprintf(cmd, sizeof(cmd), "addr2line -f -e '%s' %#llx 2>/dev/null", exe,
             (unsigned long long)wh.link_addr);
    p = popen(cmd, "r");
    if (p == NULL)
        return;
    if (fgets(fn, sizeof(fn), p) != NULL &&
        fgets(loc, sizeof(loc), p) != NULL) {
        fn[strcspn(fn, "\n")] = '\0';
        loc[strcspn(loc, "\n")] = '\0';
        snprintf(out, outlen, "%s at %s (%#llx)", fn, loc,
                 (unsigned long long)wh.link_addr);
    }
    pclose(p);
}

/* ----- comparison ------------------------------------------------------- */

typedef struct {
    uint64_t at; /* last instruction the two paths share */
    unsigned long n;
} ct_site_t;

static ct_site_t g_sites[CT_MAX_SITES];
static int g_nsites;

static void
note(uint64_t at)
{
    for (int i = 0; i < g_nsites; i++)
        if (g_sites[i].at == at) {
            g_sites[i].n++;
            return;
        }
    if (g_nsites < CT_MAX_SITES) {
        g_sites[g_nsites].at = at;
        g_sites[g_nsites].n = 1;
        g_nsites++;
    }
}

/*
 * Walk the two records together.  At a difference, note the last shared
 * instruction, then skip the smallest number of entries (in total, on either
 * side) after which CT_SYNC_RUN entries agree.  Returns the number of
 * divergences, and sets *lost when no rejoin point was found.
 */
static unsigned long
compare(const uint64_t *a, size_t na, const uint64_t *b, size_t nb, int *lost)
{
    unsigned long total = 0;
    size_t i = 0, j = 0;

    g_nsites = 0;
    *lost = 0;
    while (i < na && j < nb) {
        size_t di = 0, dj = 0;
        int found = 0;

        if (a[i] == b[j]) {
            i++;
            j++;
            continue;
        }
        note(i > 0 ? a[i - 1] : 0);
        total++;
        for (size_t s = 1; s < CT_SYNC_LOOK && !found; s++)
            for (di = 0; di <= s; di++) {
                size_t k;

                dj = s - di;
                if (i + di + CT_SYNC_RUN > na || j + dj + CT_SYNC_RUN > nb)
                    continue;
                for (k = 0; k < CT_SYNC_RUN && a[i + di + k] == b[j + dj + k];
                     k++)
                    continue;
                if (k == CT_SYNC_RUN) {
                    found = 1;
                    break;
                }
            }
        if (!found) {
            *lost = 1;
            break;
        }
        i += di;
        j += dj;
    }
    return total;
}

/* ----- one workload ----------------------------------------------------- */

/* Returns 0 on a pass. */
static int
trace_workload(const ct_workload_t *w, size_t cap)
{
    ct_record_t *rec[2];
    uint64_t *buf[2];
    pid_t pid[2];
    pid_t self = getpid();
    unsigned long total;
    int lost, bad = 0, broken;
    /* A whole-call workload is judged on the whole record; a prove recorded
     * whole (--whole) is reported and not judged. */
    int verdict = w->whole_call || !g_whole;

    g_to_end = w->whole_call || g_whole;
    printf("%s: %s\n", w->name, w->what);
    fflush(stdout);
    w->setup();
    /* Both children are started before either is waited for. */
    for (int cls = 0; cls < 2; cls++) {
        rec[cls] = mmap(NULL, sizeof(ct_record_t), PROT_READ | PROT_WRITE,
                        MAP_SHARED | MAP_ANONYMOUS, -1, 0);
        buf[cls] = mmap(NULL, cap * sizeof(uint64_t), PROT_READ | PROT_WRITE,
                        MAP_SHARED | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
        if (rec[cls] == MAP_FAILED || buf[cls] == MAP_FAILED) {
            printf("  cannot map the record\n");
            if (cls == 1)
                (void)waitpid(pid[0], NULL, 0);
            return 1;
        }
        g_rec = rec[cls];
        g_buf = buf[cls];
        g_cap = cap;
        pid[cls] = fork();
        if (pid[cls] < 0) {
            printf("  fork failed\n");
            if (cls == 1)
                (void)waitpid(pid[0], NULL, 0);
            return 1;
        }
        if (pid[cls] == 0)
            child(w, cls, self);
    }
    for (int cls = 0; cls < 2; cls++) {
        int st = 0;

        if (waitpid(pid[cls], &st, 0) < 0 || !WIFEXITED(st) ||
            WEXITSTATUS(st) != 0 || !rec[cls]->ran) {
            printf("  class %d: the child did not finish (status %#x, %zu "
                   "instructions recorded)\n",
                   cls, (unsigned int)st, rec[cls]->n);
            bad = 1;
        } else if (rec[cls]->rc != 0) {
            printf("  class %d: the call failed (%d)\n", cls, rec[cls]->rc);
            bad = 1;
        } else if (rec[cls]->full) {
            printf("  class %d: the record is full (%zu instructions); "
                   "raise --max\n",
                   cls, cap);
            bad = 1;
        } else if (!g_to_end && !rec[cls]->stopped) {
            printf("  class %d: the call never derived chall_3\n", cls);
            bad = 1;
        } else if (rec[cls]->n == 0) {
            /* Two empty records would compare equal. */
            printf("  class %d: nothing was recorded\n", cls);
            bad = 1;
        }
    }
    /* The run itself did not complete: a failure with --whole as well. */
    broken = bad;
    if (!bad) {
        total = compare(buf[0], rec[0]->n, buf[1], rec[1]->n, &lost);
        printf("  %s: %zu / %zu instructions\n",
               g_to_end ? "whole call" : "up to the derivation of chall_3",
               rec[0]->n, rec[1]->n);
        if (rec[0]->skipped != 0 || rec[1]->skipped != 0)
            printf("  not recorded (waiting for the worker): %zu / %zu "
                   "instructions\n",
                   rec[0]->skipped, rec[1]->skipped);
        printf("  %lu divergences at %d sites%s\n", total, g_nsites,
               lost ? " (stopped: the paths did not rejoin)" : "");
        for (int i = 0; i < g_nsites; i++) {
            char where[1024];

            describe(g_sites[i].at, where, sizeof(where));
            printf("    %8lu  after %s\n", g_sites[i].n, where);
        }
        if (verdict && (total != 0 || rec[0]->n != rec[1]->n))
            bad = 1;
    }
    for (int cls = 0; cls < 2; cls++) {
        munmap(buf[cls], cap * sizeof(uint64_t));
        munmap(rec[cls], sizeof(ct_record_t));
    }
    if (broken)
        printf("  FAIL (the workload did not run to its end)\n");
    else if (!verdict)
        printf("  (report only: --whole includes the code after chall_3)\n");
    else
        printf("  %s\n", bad ? "FAIL" : "PASS");
    fflush(stdout);
    return broken || (verdict && bad);
}

/* ----- several workloads at once ---------------------------------------- */

/* Copy a finished workload's report to stdout. */
static void
emit(FILE *f)
{
    char line[1024];

    rewind(f);
    while (fgets(line, sizeof(line), f) != NULL)
        fputs(line, stdout);
    fclose(f);
    fflush(stdout);
}

/*
 * Run the n workloads of idx[], at most `jobs` at a time, each in a process
 * of its own that writes its report to a temporary file.  The reports are
 * printed in the order of idx[], each as soon as it and the ones before it
 * are complete.  Returns the number of workloads that did not pass.
 */
static int
run_jobs(const int *idx, int n, size_t cap, int jobs)
{
    FILE **out = calloc((size_t)n, sizeof(*out));
    pid_t *pid = calloc((size_t)n, sizeof(*pid));
    int *state =
        calloc((size_t)n, sizeof(*state)); /* 0 new, 1 running, 2 done */
    pid_t self = getpid();
    int failed = 0, started = 0, running = 0, printed = 0;

    if (out == NULL || pid == NULL || state == NULL) {
        fprintf(stderr, "ct_trace: out of memory\n");
        free(out);
        free(pid);
        free(state);
        return n;
    }
    fflush(stdout);
    while (printed < n) {
        pid_t got;
        int st = 0;

        while (started < n && running < jobs) {
            int k = started++;

            out[k] = tmpfile();
            pid[k] = (out[k] != NULL) ? fork() : -1;
            if (pid[k] == 0) {
                die_with_parent(self);
                if (dup2(fileno(out[k]), STDOUT_FILENO) < 0)
                    _exit(2);
                st = trace_workload(wl_all[idx[k]], cap);
                fflush(stdout);
                _exit(st ? 1 : 0);
            }
            if (pid[k] < 0) {
                printf("%s: cannot start the workload\n", wl_all[idx[k]]->name);
                if (out[k] != NULL)
                    fclose(out[k]);
                out[k] = NULL;
                state[k] = 2;
                failed++;
                continue;
            }
            state[k] = 1;
            running++;
        }
        if (running > 0) {
            got = waitpid(-1, &st, 0);
            if (got < 0) {
                /* No child is left to wait for: do not wait for ever. */
                for (int k = 0; k < started; k++) {
                    if (state[k] != 1)
                        continue;
                    state[k] = 2;
                    running--;
                    failed++;
                    fseek(out[k], 0, SEEK_END);
                    fprintf(out[k], "  the workload process was lost\n"
                                    "  FAIL\n");
                }
            }
            for (int k = 0; k < started; k++) {
                if (state[k] != 1 || pid[k] != got)
                    continue;
                state[k] = 2;
                running--;
                if (!WIFEXITED(st) || WEXITSTATUS(st) != 0)
                    failed++;
                if (!WIFEXITED(st) || WEXITSTATUS(st) > 1) {
                    fseek(out[k], 0, SEEK_END);
                    fprintf(out[k],
                            "  the workload process ended abnormally "
                            "(status %#x)\n  FAIL\n",
                            (unsigned int)st);
                }
            }
        }
        while (printed < n && state[printed] == 2) {
            if (out[printed] != NULL)
                emit(out[printed]);
            printed++;
        }
    }
    free(out);
    free(pid);
    free(state);
    return failed;
}

static void
usage(const char *prog)
{
    fprintf(stderr,
            "usage: %s [--whole] [--max N] [--jobs N] --all | --list | "
            "workload ...\n"
            "  --all      run every workload\n"
            "  --list     list the workloads and exit\n"
            "  --whole    record the whole call, not only up to chall_3\n"
            "             (report only: a divergence does not fail the run;\n"
            "             a workload that does not run to its end does)\n"
            "  --max N    instructions per record (default %zu)\n"
            "  --jobs N   workloads traced at the same time (default 1)\n",
            prog, CT_DEFAULT_CAP);
}

/* Returns the number of workloads, or -1 for too many or a repeated name. */
static int
collect(void)
{
    static const ct_workload_t *const *const tables[] = {
        ct_workloads,         ct_workloads_bit,      ct_workloads_gf8,
        ct_workloads_field,   ct_workloads_builders, ct_workloads_rs,
        ct_workloads_erasure,
    };
    int n = 0;

    for (size_t t = 0; t < sizeof(tables) / sizeof(tables[0]); t++)
        for (int k = 0; tables[t][k] != NULL; k++) {
            if (n == CT_MAX_WORKLOADS)
                return -1;
            for (int j = 0; j < n; j++)
                if (strcmp(wl_all[j]->name, tables[t][k]->name) == 0) {
                    fprintf(stderr, "ct_trace: workload name '%s' twice\n",
                            tables[t][k]->name);
                    return -1;
                }
            wl_all[n++] = tables[t][k];
        }
    wl_all[n] = NULL;
    return n;
}

int
main(int argc, char **argv)
{
    size_t cap = CT_DEFAULT_CAP;
    int all = 0, failed = 0, ran = 0, jobs = 1, nwl = 0, unknown = 0;
    int *idx;

    /* A parent that ignores SIGCHLD would have the kernel reap the children
     * and every waitpid() below fail. */
    (void)signal(SIGCHLD, SIG_DFL);
    nwl = collect();
    if (nwl < 0)
        return 2;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--list") == 0) {
            for (int k = 0; wl_all[k] != NULL; k++)
                printf("%-34s %s\n", wl_all[k]->name, wl_all[k]->what);
            return 0;
        } else if (strcmp(argv[i], "--all") == 0) {
            all = 1;
        } else if (strcmp(argv[i], "--whole") == 0) {
            g_whole = 1;
        } else if (strcmp(argv[i], "--max") == 0 && i + 1 < argc) {
            cap = (size_t)strtoull(argv[++i], NULL, 0);
            if (cap == 0) {
                usage(argv[0]);
                return 1;
            }
        } else if (strcmp(argv[i], "--jobs") == 0 && i + 1 < argc) {
            jobs = atoi(argv[++i]);
            if (jobs < 1) {
                usage(argv[0]);
                return 1;
            }
        } else if (argv[i][0] == '-') {
            usage(argv[0]);
            return 1;
        } else {
            /* A name that matches nothing is an error: a misspelt name
             * must not pass as a run that found nothing. */
            int known = 0;

            for (int k = 0; k < nwl && !known; k++)
                known = (strcmp(argv[i], wl_all[k]->name) == 0);
            if (!known) {
                fprintf(stderr, "%s: no workload named '%s' (see --list)\n",
                        argv[0], argv[i]);
                unknown = 1;
            }
        }
    }
    if (unknown)
        return 2;
    ct_skip_calls();
    idx = calloc((size_t)nwl + 1u, sizeof(*idx));
    if (idx == NULL)
        return 1;
    for (int k = 0; k < nwl; k++) {
        int want = all;

        /* The value of --max or --jobs is never a workload's name. */
        for (int i = 1; i < argc && !want; i++)
            want = (strcmp(argv[i], wl_all[k]->name) == 0);
        if (want)
            idx[ran++] = k;
    }
    if (ran == 0) {
        free(idx);
        usage(argv[0]);
        return 1;
    }
    if (jobs > 1 && ran > 1)
        failed = run_jobs(idx, ran, cap, jobs);
    else
        for (int k = 0; k < ran; k++)
            failed += trace_workload(wl_all[idx[k]], cap);
    free(idx);
    return failed ? 1 : 0;
}
