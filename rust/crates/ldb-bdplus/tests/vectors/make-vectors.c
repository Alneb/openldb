/* Emit reference vectors from libbdplus's own dlx.c.
 *
 * dlx.c is BD_PRIVATE (not exported by the .so), so it is COMPILED here rather
 * than linked against.  interface_trap and free_sha_ctx are the only outside
 * calls it makes, and both are stubbed: a trap stops the machine and we are
 * measuring the instruction set, not the trap set.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "dlx_internal.h"
#include "util/macro.h"

void interface_trap(VM *vm, uint32_t trap) { (void)vm; (void)trap; }
void free_sha_ctx(struct sha_s **h, VM *vm) { (void)h; (void)vm; }

/* xorshift, so the Rust side can generate the identical program */
static uint32_t st;
static uint32_t rnd(void) {
    st ^= st << 13; st ^= st >> 17; st ^= st << 5; return st;
}

int main(int argc, char **argv) {
    uint32_t seed = (uint32_t)strtoul(argv[1], 0, 0);
    int steps = atoi(argv[2]);
    VM *vm = dlx_initVM(NULL);
    st = seed;

    /* a program of pseudo-random words, and pseudo-random initial state */
    for (int i = 0; i < 4096; i += 4) {
        uint32_t w = rnd();
        /* keep the opcode inside the decoded range; TRAP and INSTF are
           exercised separately because they end or reshape the run */
        uint32_t op = (w >> 26) % 0x39;
        w = (w & 0x03FFFFFF) | (op << 26);
        STORE4(&vm->addr[0x1000 + i], w);
    }
    /* random data under the program so loads and stores have something to see */
    for (int i = 0; i < 0x2000; i += 4) STORE4(&vm->addr[0x8000 + i], rnd());
    for (int i = 1; i < 32; i++) vm->R[i] = rnd();
    dlx_setWD(vm, 0x7FFFFFFF);
    dlx_setPC(vm, 0x1000);

    for (int n = 0; n < steps; n++) {
        int32_t rc = dlx_run(vm, BD_STEP_I);
        /* FNV-1a over the register file: one line per step stays small enough
           to commit, and still says WHICH step diverged, which is the whole
           diagnostic value of a per-step vector. */
        uint32_t h = 2166136261u;
        for (int i = 0; i < 32; i++)
            for (int b = 0; b < 4; b++) {
                h ^= (vm->R[i] >> (b * 8)) & 0xFF;
                h *= 16777619u;
            }
        printf("%d %08X %08X %d %08X\n", rc, vm->PC, vm->IF, vm->WD, h);
        if (rc < 0) break;
    }
    return 0;
}

/* libbdplus's logging, stubbed: the vectors are the machine's state, not its
 * narration, and linking the real logger would drag in the whole library. */
uint32_t debug_mask = 0;
void bd_debug(const char *f, int l, uint32_t mask, const char *fmt, ...) {
    (void)f; (void)l; (void)mask; (void)fmt;
}
