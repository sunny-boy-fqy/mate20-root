/* After one OOPS, are newly created threads' stacks at a predictable stride?
 *
 * CONFIG_VMAP_STACK is off, so stacks are linear-map slab objects of 16 KiB.
 * If the stride is fixed, one leaked stack address suffices to predict the stack
 * of any thread created afterwards -- and the leaking task's death no longer
 * matters.
 *
 * Each child faults in the kernel (wild waiter->lock via the futex PI path would
 * need the full primitive, so we use an easier fault: an unmapped address handed
 * to a syscall that the kernel dereferences).  The OOPS line prints
 * "task: ... task.stack: ..." for every fault, so a series of faults gives the
 * stack addresses directly.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static void wr(const char *p, const char *v)
{
    int fd = open(p, O_WRONLY);
    if (fd >= 0) { write(fd, v, strlen(v)); close(fd); }
}

/* Read /dev/kmsg and print every "task: X task.stack: Y" pair seen so far. */
static void dump_stack_lines(const char *tag)
{
    int fd = open("/dev/kmsg", O_RDONLY | O_NONBLOCK);
    if (fd < 0) return;
    char b[8192];
    int n_lines = 0;
    for (int i = 0; i < 200000; i++) {
        ssize_t n = read(fd, b, sizeof b - 1);
        if (n <= 0) { if (errno == EAGAIN) { usleep(500); continue; } break; }
        b[n] = 0;
        char *p = strstr(b, "task.stack:");
        if (p) {
            char *q = strstr(b, "task: ");
            unsigned long long task = q ? strtoull(q + 6, NULL, 16) : 0;
            unsigned long long stack = strtoull(p + 11, NULL, 16);
            printf("[om] %s task=%#llx stack=%#llx\n", tag, task, stack);
            n_lines++;
            if (n_lines > 12) break;
        }
    }
    close(fd);
}

/* Sleep rather than spin: a yield loop on 8 TCG vCPUs starves everything else
 * and made earlier runs time out before printing anything. */
static void *spin(void *p)
{
    (void)p;
    for (;;) sleep(1);
    return NULL;
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    wr("/proc/sys/kernel/panic_on_oops", "0\n");
    printf("[om] panic_on_oops=0\n");

    for (int round = 0; round < 3; round++) {
        pthread_t th[3];
        for (int i = 0; i < 3; i++)
            pthread_create(&th[i], NULL, spin, NULL);
        printf("[om] round %d: 3 threads created\n", round);
        fflush(stdout);
        usleep(200000);
    }

    dump_stack_lines("before-fault");
    printf("[om] done\n");
    return 0;
}
