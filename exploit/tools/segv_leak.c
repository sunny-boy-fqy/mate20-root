/* A plain userspace SIGSEGV may print "task: %p task.stack: %p".
 *
 * Chain found in vmlinux:
 *   __do_user_fault
 *     -> __show_regs            (when unhandled_signal && show_unhandled_signals)
 *       -> show_regs_print_info
 *         -> printk("%stask: %p task.stack: %p", regs, current->stack)
 *
 * The format uses plain %p, so the addresses are real regardless of
 * kptr_restrict.  And this needs no privileges at all -- just a process that
 * faults and has no handler for the signal.
 *
 * So: at uid 2000, deliberately dereference an unmapped pointer and see whether
 * the kernel prints our task_struct and kernel stack base.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <unistd.h>

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("[sg] uid before = %d\n", getuid());
    if (setgid(2000) || setuid(2000)) { printf("[sg] setuid failed\n"); return 1; }
    prctl(PR_SET_DUMPABLE, 1, 0, 0, 0);
    printf("[sg] uid after = %d\n", getuid());

    char b[64] = {0};
    int fd = open("/proc/sys/debug/exception-trace", O_RDONLY);
    if (fd >= 0) { read(fd, b, sizeof b - 1); close(fd); }
    printf("[sg] exception-trace = %s", b[0] ? b : "(unreadable)\n");

    pid_t c = fork();
    if (c == 0) {
        /* unmapped address, no handler -> SIGSEGV, kernel dumps regs */
        volatile int *p = (volatile int *)0x12345000;
        printf("[sg] child about to fault at %p\n", (void *)p);
        fflush(stdout);
        *p = 0x41;
        _exit(0);
    }
    int st = 0;
    waitpid(c, &st, 0);
    printf("[sg] child exited status=%#x signal=%d\n", st,
           WIFSIGNALED(st) ? WTERMSIG(st) : 0);
    printf("[sg] parent still alive, uid=%d\n", getuid());
    return 0;
}
