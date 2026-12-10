/* More WARN candidates reachable with unprivileged syscalls.
 *
 * The prize: a WARN prints "task: %p task.stack: %p" with plain %p (real
 * addresses) and does not kill the task when panic_on_warn==0.
 *
 * Candidates here focus on resource-exhaustion and state-confusion paths, which
 * are the usual places for WARN_ON in unprivileged code.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static void step(const char *s) { printf("[w2] %s\n", s); fflush(stdout); }

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("[w2] uid=%d\n", getuid());

    step("RLIMIT_NPROC exhaustion (fork until EAGAIN)");
    struct rlimit rl = { .rlim_cur = 64, .rlim_max = 64 };
    setrlimit(RLIMIT_NPROC, &rl);
    int made = 0;
    for (int i = 0; i < 200; i++) {
        pid_t p = fork();
        if (p < 0) { printf("[w2]   fork stopped at %d: %s\n", i, strerror(errno)); break; }
        if (p == 0) { sleep(30); _exit(0); }
        made++;
    }
    printf("[w2]   forked %d\n", made);

    step("mmap huge then touch (ENOMEM path)");
    void *p = mmap(NULL, (size_t)1 << 40, PROT_READ|PROT_WRITE,
                   MAP_PRIVATE|MAP_ANONYMOUS|MAP_NORESERVE, -1, 0);
    printf("[w2]   mmap -> %p %s\n", p, p == MAP_FAILED ? strerror(errno) : "ok");
    if (p != MAP_FAILED) munmap(p, (size_t)1 << 40);

    step("ored/pipe stress");
    int fds[2];
    if (pipe(fds) == 0) { close(fds[0]); close(fds[1]); }

    step("sched_setaffinity invalid cpu");
    cpu_set_t cs;
    CPU_ZERO(&cs);
    CPU_SET(9999, &cs);
    printf("[w2]   setaffinity -> %d %s\n",
           sched_setaffinity(0, sizeof cs, &cs), strerror(errno));

    step("prctl weird args");
    for (int op = 1; op < 70; op++)
        prctl(op, 0xdead, 0xbeef, 0xcafe, 0xf00d);

    step("done");
    return 0;
}
