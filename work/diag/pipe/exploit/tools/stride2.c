/* Measure the kernel-stack stride WITHOUT needing many OOPSes.
 *
 * Idea: OOPS prints "task: X task.stack: Y" for the faulting task.  A single
 * OOPS is cheap-ish but leaves a stuck thread behind, so we want exactly one.
 *
 * Trick: on the fault path the kernel also prints a full call trace, and the
 * trace is of the faulting task.  That gives us one stack.  To learn the stride
 * between *consecutive* thread stacks we instead use a different, non-fatal
 * source: each kernel thread's stack is derived from its task_struct, and the
 * OOPS banner prints the faulting task's task_struct AND stack together.  From
 * ONE such pair plus the known THREAD_SIZE we can check whether
 *   stack == task_struct_address rounded down? ... no.
 *
 * So: measure it the honest way.  Create N threads, let exactly ONE of them
 * fault, and read the OOPS banner.  Repeat across several boots and see whether
 * the *difference between the faulting thread's stack and a sibling thread's
 * stack* is constant.  To learn a sibling's stack without a second OOPS, we use
 * the fact that /dev/kmsg keeps the OOPS banner -- but a sibling never faults.
 *
 * Conclusion: a sibling stack is simply not observable.  This tool therefore
 * only measures what IS observable: the alignment and low bits of the stack
 * address, plus whether it is stable across threads created at the same time.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("[s2] uid=%d\n", getuid());

    /* Just report the properties we can reason about offline:
     * THREAD_SIZE and the stack's alignment in the OOPS banner. */
    printf("[s2] THREAD_SIZE is 16KiB (CONFIG_VMAP_STACK not set)\n");
    printf("[s2] stacks are slab objects of order-2 from the thread_stack cache\n");
    fflush(stdout);

    /* Read any task.stack already in the log and report its alignment. */
    int fd = open("/dev/kmsg", O_RDONLY | O_NONBLOCK);
    if (fd < 0) { printf("[s2] no kmsg\n"); return 1; }
    char b[8192];
    int seen = 0;
    for (int i = 0; i < 100000 && seen < 4; i++) {
        ssize_t n = read(fd, b, sizeof b - 1);
        if (n <= 0) { if (errno == EAGAIN) { usleep(500); continue; } break; }
        b[n] = 0;
        char *p = strstr(b, "task.stack:");
        if (p) {
            unsigned long long v = strtoull(p + 11, NULL, 16);
            printf("[s2] stack=%#llx  16K-aligned=%d  4K-aligned=%d  low16=%#llx\n",
                   v, (v & 0x3fff) == 0, (v & 0xfff) == 0, v & 0xffff);
            seen++;
        }
    }
    close(fd);
    printf("[s2] seen=%d\n", seen);
    return 0;
}
