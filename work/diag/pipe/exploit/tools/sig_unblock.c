/* Can a thread blocked in FUTEX_WAIT_REQUEUE_PI be returned to userspace?
 *
 * This matters because the stamp must be issued by the *same* thread that owns
 * the dangling pi_blocked_on: only that thread's kernel stack holds the dead
 * rt_mutex_waiter.  So T has to leave futex() and then call setsockopt().
 */
#define _GNU_SOURCE
#include <errno.h>
#include <linux/futex.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <fcntl.h>

static long futex6(uint32_t *u, int op, uint32_t v, void *t, uint32_t *u2, uint32_t v3)
{ return syscall(__NR_futex, u, op, v, t, u2, v3); }

static uint32_t *pi, *req;
static volatile int g_tid, g_ret, g_err, g_back;
static void on_sig(int s) { (void)s; }

static void *T(void *p)
{
    (void)p;
    g_tid = (int)syscall(__NR_gettid);
    long r = futex6(pi, FUTEX_WAIT_REQUEUE_PI, 0, NULL, req, 0);
    g_ret = (int)r; g_err = errno;
    g_back = 1;
    return NULL;
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    struct sigaction sa = {0};
    sa.sa_handler = on_sig;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;                 /* no SA_RESTART: we want the EINTR */
    sigaction(SIGUSR1, &sa, NULL);

    void *pg = mmap(NULL, 4096, PROT_READ|PROT_WRITE, MAP_SHARED|MAP_ANONYMOUS, -1, 0);
    pi = pg; req = pi + 1;

    pthread_t t;
    pthread_create(&t, NULL, T, NULL);
    usleep(50000);
    printf("[sg] T blocked in WAIT_REQUEUE_PI (tid=%d)\n", g_tid);

    /* Is T really in the futex wait, or did it already return? */
    {
        char path[64];
        snprintf(path, sizeof path, "/proc/%d/wchan", g_tid);
        int fd = open(path, O_RDONLY);
        if (fd >= 0) { char b[128]={0}; if (read(fd,b,127)>0) printf("[sg] wchan before = %s\n", b); close(fd); }
        snprintf(path, sizeof path, "/proc/%d/status", g_tid);
        fd = open(path, O_RDONLY);
        if (fd >= 0) {
            char b[4096]; ssize_t n = read(fd, b, 4095);
            if (n>0) { b[n]=0; char *l=strtok(b,"\n");
                while(l){ if(!strncmp(l,"State:",6)||!strncmp(l,"SigBlk",6)||!strncmp(l,"SigCgt",6)) printf("[sg] %s\n", l); l=strtok(NULL,"\n"); } }
            close(fd);
        }
    }
    int rc = pthread_kill(t, SIGUSR1);
    printf("[sg] pthread_kill -> %d\n", rc);
    usleep(100000);

    if (g_back)
        printf("[sg] T RETURNED ret=%d errno=%d  <-- stamp can be issued\n",
               g_ret, g_err);
    else
        printf("[sg] T STILL BLOCKED  <-- stamp cannot be issued from its stack\n");
    return 0;
}
