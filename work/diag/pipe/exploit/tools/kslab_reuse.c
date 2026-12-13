/* Does a freshly created pthread get the same kernel-stack object that a
 * just-dead forked child had?
 *
 * This decides the whole design: the leak comes from a faulting process (which
 * dies), so we can only reuse the address if pthread stacks and fork stacks come
 * from the same thread_stack cache with the same allocation order.
 *
 * Measure: fork child -> it faults -> read stack s_fork.
 *          then pthread_create -> that thread faults -> read stack s_pthread.
 *          compare.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

static uint64_t read_stack_leak(int timeout_ms)
{
    int fd = open("/dev/kmsg", O_RDONLY | O_NONBLOCK);
    if (fd < 0) return 0;
    char b[8192];
    uint64_t found = 0;
    for (int i = 0; i < 400000 && timeout_ms > 0; i++) {
        ssize_t n = read(fd, b, sizeof b - 1);
        if (n <= 0) { if (errno == EAGAIN) { usleep(1000); timeout_ms--; continue; } break; }
        b[n] = 0;
        char *p = strstr(b, "task.stack: ");
        if (p) found = strtoull(p + 12, NULL, 16);
    }
    close(fd);
    return found;
}

static uint64_t leak_fork_child(void)
{
    pid_t c = fork();
    if (c == 0) { volatile int *p = (volatile int *)0x12345000; *p = 1; _exit(0); }
    uint64_t s = 0;
    for (int i = 0; i < 200 && !s; i++) { s = read_stack_leak(100); if (!s) usleep(20000); }
    int st; waitpid(c, &st, 0);
    return s;
}

static void *faulting_thread(void *p)
{
    (void)p;
    volatile int *q = (volatile int *)0x23456000;
    *q = 1;                     /* faults; whole process dies */
    return NULL;
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    int fd = open("/proc/sys/kernel/print-fatal-signals", O_WRONLY);
    if (fd >= 0) { write(fd, "1\n", 2); close(fd); }
    printf("[kr2] uid=%d\n", getuid());

    for (int round = 0; round < 6; round++) {
        uint64_t s1 = leak_fork_child();
        printf("[kr2] %d: fork child stack = %#llx\n", round, (unsigned long long)s1);

        /* Now try to get a pthread whose stack equals s1: fork a child, and in
         * that child immediately create a thread that faults.  The child's
         * clone() for the thread happens right after the fork, so it may reuse
         * s1. */
        pid_t c = fork();
        if (c == 0) {
            pthread_t t;
            pthread_create(&t, NULL, faulting_thread, NULL);
            pthread_join(t, NULL);
            _exit(0);
        }
        uint64_t s2 = 0;
        for (int i = 0; i < 200 && !s2; i++) { s2 = read_stack_leak(100); if (!s2) usleep(20000); }
        int st; waitpid(c, &st, 0);
        printf("[kr2] %d: pthread  stack   = %#llx  %s\n", round,
               (unsigned long long)s2,
               s2 == s1 ? "<-- REUSED" : "");
        fflush(stdout);
    }
    printf("[kr2] done\n");
    return 0;
}
