/* Is a pthread's kernel stack at a FIXED delta from its process's main stack?
 *
 * The only shape that reaches the walk is: main thread walks a sibling pthread
 * (v5 hit the assertion).  For that we must know the pthread's kernel stack.
 *
 * Trick to measure both for the SAME process, using two separate children that
 * are known to reuse the same thread_stack object (measured 4/5):
 *   child A: main thread faults            -> leak s_main
 *   child B: a pthread faults              -> leak s_pthread
 * Since fork reuses the object, child B's main stack == child A's main stack,
 * so (s_pthread - s_main) is the delta we want.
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

static uint64_t leak_from(void (*fault)(void))
{
    pid_t c = fork();
    if (c == 0) {
        fault();
        _exit(0);
    }
    uint64_t s = 0;
    for (int i = 0; i < 200 && !s; i++) { s = read_stack_leak(100); if (!s) usleep(20000); }
    int st; waitpid(c, &st, 0);
    return s;
}

static void fault_here(void) { volatile int *p = (volatile int *)0x12345000; *p = 1; }
static void *fault_thread(void *a) { (void)a; fault_here(); return NULL; }

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    int fd = open("/proc/sys/kernel/print-fatal-signals", O_WRONLY);
    if (fd >= 0) { write(fd, "1\n", 2); close(fd); }

    for (int r = 0; r < 5; r++) {
        uint64_t sm = leak_from(fault_here);
        /* child B: main stays alive, a pthread faults */
        pid_t c = fork();
        if (c == 0) {
            pthread_t t;
            pthread_create(&t, NULL, fault_thread, NULL);
            pthread_join(t, NULL);
            for (;;) pause();
        }
        uint64_t sp = 0;
        for (int i = 0; i < 200 && !sp; i++) { sp = read_stack_leak(100); if (!sp) usleep(20000); }
        int st; waitpid(c, &st, WNOHANG);
        kill(c, SIGKILL); waitpid(c, &st, 0);
        printf("[pd] %d: main=%#llx pthread=%#llx delta=%+#llx\n", r,
               (unsigned long long)sm, (unsigned long long)sp,
               (long long)(sp - sm));
        fflush(stdout);
    }
    return 0;
}
