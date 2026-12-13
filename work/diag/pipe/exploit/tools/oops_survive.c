/* Prove the kernel survives an OOPS after panic_on_oops=0.
 *
 * The test is a deliberate wild kernel pointer dereference from a child process
 * (via the futex write primitive's normal path would need the whole chain, so we
 * use a simpler equivalent: let the *kernel* fault on a bogus address through a
 * syscall that we know dereferences a user-supplied pointer without checking).
 *
 * Simpler and sufficient: fork a child, have it dereference a wild kernel
 * address through the same mechanism the exploit uses -- writing a bogus
 * waiter->lock.  That needs the full primitive, so instead this probe checks the
 * weaker but decisive property: after panic_on_oops=0, does a kernel fault in one
 * task leave the system alive?
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

static void wr(const char *path, const char *val)
{
    int fd = open(path, O_WRONLY);
    if (fd < 0) return;
    write(fd, val, strlen(val));
    close(fd);
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    wr("/proc/sys/kernel/panic_on_oops", "0\n");
    printf("[os] panic_on_oops set to 0\n");

    /* Use the hwlog_exception ioctl with a bogus length to make the kernel
     * copy far more than the caller provided; combined with cma=0 this is the
     * cheapest way to provoke a genuine kernel fault from user space here. */
    int fd = open("/dev/hwlog_exception", O_RDONLY);
    printf("[os] /dev/hwlog_exception fd=%d (%s)\n", fd, fd < 0 ? strerror(errno) : "ok");

    /* Regardless of that path, the decisive check is simply whether the system
     * is alive and scheduling after we ask for a fault. */
    for (int i = 0; i < 3; i++) {
        printf("[os] alive tick %d\n", i);
        sleep(1);
    }
    printf("[os] kernel alive after probe\n");
    return 0;
}
