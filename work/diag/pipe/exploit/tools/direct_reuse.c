/* Minimal-interference reuse test:
 *   P forks P1; P1 creates ONE pthread which faults -> leak s1
 *   P (still alive) then creates ONE pthread which faults -> leak s2
 *   compare s1 vs s2
 *
 * Compared with inproc_reuse this removes the extra fork, so the thread_stack
 * allocation order is as close as it can get.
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

static void *fault_th(void *a) { (void)a; volatile int *p = (volatile int *)0x12345000; *p = 1; return NULL; }

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    int fd = open("/proc/sys/kernel/print-fatal-signals", O_WRONLY);
    if (fd >= 0) { write(fd, "1\n", 2); close(fd); }
    int same = 0, total = 0;

    for (int r = 0; r < 10; r++) {
        /* P1 pthread -> s1 */
        pid_t c = fork();
        if (c == 0) {
            pthread_t t;
            pthread_create(&t, NULL, fault_th, NULL);
            pthread_join(t, NULL);
            _exit(0);
        }
        uint64_t s1 = 0;
        for (int i = 0; i < 200 && !s1; i++) { s1 = read_stack_leak(100); if (!s1) usleep(20000); }
        int st; waitpid(c, &st, 0);

        /* our own pthread -> s2 (same process as the comparison) */
        pid_t me = fork();
        if (me == 0) {
            pthread_t t;
            pthread_create(&t, NULL, fault_th, NULL);
            pthread_join(t, NULL);
            _exit(0);
        }
        uint64_t s2 = 0;
        for (int i = 0; i < 200 && !s2; i++) { s2 = read_stack_leak(100); if (!s2) usleep(20000); }
        waitpid(me, &st, 0);

        total++;
        if (s1 == s2) same++;
        printf("[dr] %d: child_pthread=%#llx  self_pthread=%#llx %s\n", r,
               (unsigned long long)s1, (unsigned long long)s2,
               s1 == s2 ? "<-- MATCH" : "");
        fflush(stdout);
    }
    printf("[dr] match %d/%d\n", same, total);
    return 0;
}
