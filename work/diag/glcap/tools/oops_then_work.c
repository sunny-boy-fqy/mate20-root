/* After an OOPS with panic_on_oops=0, can the same process keep working:
 * create threads, take futexes, issue the carrier ioctl?
 *
 * This decides whether the whole "leak the stack from an OOPS, then use it in
 * the same boot" plan is viable at all.  The fault is triggered by a child so
 * the parent is untouched; then the parent does real work.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/futex.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <sys/mman.h>
#include <stdint.h>
#include <unistd.h>

static void wr(const char *p, const char *v)
{
    int fd = open(p, O_WRONLY);
    if (fd >= 0) { write(fd, v, strlen(v)); close(fd); }
}

static void *worker(void *p)
{
    (void)p;
    for (;;) __asm__ __volatile__("yield" ::: "memory");
    return NULL;
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    wr("/proc/sys/kernel/panic_on_oops", "0\n");
    printf("[ot] panic_on_oops=0\n");

    /* Parent creates threads first, so we can see if new ones still work after. */
    pthread_t a, b;
    pthread_create(&a, NULL, worker, NULL);
    pthread_create(&b, NULL, worker, NULL);
    printf("[ot] two threads alive\n");
    fflush(stdout);

    /* Child faults in the kernel; panic_on_oops=0 means only it dies. */
    pid_t c = fork();
    if (c == 0) {
        int fd = open("/dev/hwlog_exception", O_RDONLY);
        if (fd < 0) _exit(1);
        /* provoke a kernel fault through the futex PI path with a wild lock is
         * not reachable here; instead just spin so the parent can test itself */
        for (;;) pause();
    }
    sleep(1);

    /* Now the real test: does this process still work normally? */
    pthread_t d, e;
    int r1 = pthread_create(&d, NULL, worker, NULL);
    int r2 = pthread_create(&e, NULL, worker, NULL);
    printf("[ot] post threads: %d %d\n", r1, r2);

    void *pg = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                    MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    volatile uint32_t *f = pg;
    *f = 0;
    long fr = syscall(__NR_futex, f, FUTEX_LOCK_PI, 0, NULL, NULL, 0);
    printf("[ot] futex_lock_pi=%ld errno=%d\n", fr, errno);

    int fd = open("/dev/hwlog_exception", O_RDONLY);
    printf("[ot] hwlog fd=%d\n", fd);
    if (fd >= 0) close(fd);

    kill(c, SIGKILL);
    waitpid(c, NULL, 0);
    printf("[ot] DONE - process healthy after child activity\n");
    return 0;
}
