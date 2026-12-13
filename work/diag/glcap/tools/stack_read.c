/* Can we read /proc/self/stack (and /proc/<pid>/stack) as this uid?
 *
 * The notes say EPERM, but kptr_restrict=0 and lock_trace() only needs ptrace
 * permission on the target -- which a process has on itself.  The output format
 * is "[<%pK>] %pB", i.e. kernel text addresses of the call stack, which is a
 * different thing from task_struct.address... but worth re-checking, because if
 * it works at all it may expose more than expected.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static void try_open(const char *path)
{
    int fd = open(path, O_RDONLY);
    printf("[sr] open(%s) = %d (%s)\n", path, fd, fd < 0 ? strerror(errno) : "ok");
    if (fd < 0) return;
    char b[2048];
    ssize_t n = read(fd, b, sizeof b - 1);
    close(fd);
    if (n <= 0) { printf("[sr]   read -> %zd\n", n); return; }
    b[n] = 0;
    printf("[sr]   --- content (%zd bytes) ---\n%s[sr]   --- end ---\n", n, b);
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("[sr] uid=%d pid=%d\n", getuid(), getpid());
    try_open("/proc/self/stack");
    try_open("/proc/self/wchan");
    try_open("/proc/self/syscall");
    try_open("/proc/self/personality");
    try_open("/proc/self/sched");
    return 0;
}
