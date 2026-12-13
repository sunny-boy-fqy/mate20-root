/* Does the Nth-created pthread always get the same stack object?
 *
 * Round 17's mismatch may be a SLOT problem, not a reuse problem:
 *   leak phase   : child creates 1 pthread, it faults   -> leak s1
 *   attack phase : child creates 2 pthreads (owner, T); T is the 2nd
 * If kernel stacks are handed out in creation order, then s1 corresponds to
 * slot 1 = owner, NOT to slot 2 = T.  Then A points at owner's stack and the
 * walk reads garbage -- exactly what v8/v9 showed.
 *
 * Measure three shapes and compare:
 *   A) create 1 pthread, it faults          -> the "slot 1" address
 *   B) create 2 pthreads, the 1st faults    -> also slot 1
 *   C) create 2 pthreads, the 2nd faults    -> slot 2
 * If A == B != C, slots are stable and must be aligned.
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

struct arg { int fault; };

static void *th(void *p)
{
    struct arg *a = (struct arg *)p;
    if (a->fault) {
        volatile int *q = (volatile int *)0x12345000;
        *q = 1;
    }
    for (;;) pause();
    return NULL;
}

/* nthreads pthreads; the `which`-th (0-based) faults. */
static uint64_t leak_shape(int nthreads, int which)
{
    pid_t c = fork();
    if (c == 0) {
        static struct arg a[4];
        pthread_t t[4];
        for (int i = 0; i < nthreads; i++) {
            a[i].fault = (i == which);
            pthread_create(&t[i], NULL, th, &a[i]);
            usleep(20000);          /* let it reach its sleep/fault */
        }
        for (;;) pause();
        _exit(0);
    }
    uint64_t s = 0;
    for (int i = 0; i < 200 && !s; i++) { s = read_stack_leak(100); if (!s) usleep(20000); }
    int st; kill(c, SIGKILL); waitpid(c, &st, 0);
    return s;
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    int fd = open("/proc/sys/kernel/print-fatal-signals", O_WRONLY);
    if (fd >= 0) { write(fd, "1\n", 2); close(fd); }

    uint64_t a_slot1 = 0, b_slot1 = 0, c_slot2 = 0;
    for (int r = 0; r < 5; r++) {
        uint64_t A = leak_shape(1, 0);
        uint64_t B = leak_shape(2, 0);
        uint64_t C = leak_shape(2, 1);
        printf("[sl] %d: 1p_1st=%#llx  2p_1st=%#llx  2p_2nd=%#llx  A==B:%s  B==C:%s\n",
               r, (unsigned long long)A, (unsigned long long)B, (unsigned long long)C,
               A == B ? "Y" : "n", B == C ? "Y" : "n");
        fflush(stdout);
        if (r == 0) { a_slot1 = A; b_slot1 = B; c_slot2 = C; }
    }
    printf("[sl] summary: slot1 stable=%s  slot2 differs=%s\n",
           a_slot1 == b_slot1 ? "YES" : "no",
           b_slot1 != c_slot2 ? "YES" : "no");
    return 0;
}
