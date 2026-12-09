/* Measure T's SP at its deepest userspace syscall entry.
 *
 * This decides whether the MCAST carrier can reach the waiter at all.  The
 * carrier needs  SP_entry - 0x1a0  to equal the waiter address; equivalence
 * holds exactly when T's entry SP is identical to the one inside
 * futex_wait_requeue_pi.  If a foreign syscall enters lower, nothing below that
 * SP survives and no payload can be stamped there.
 */
#define _GNU_SOURCE
#include <linux/futex.h>
#include <pthread.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <time.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

static long futex6(uint32_t *u, int op, uint32_t v, void *t, uint32_t *u2, uint32_t v3)
{ return syscall(__NR_futex, u, op, v, t, u2, v3); }

static uint32_t *inner, *park, *target;
static volatile int g_ready, g_back, g_release;
static volatile uint64_t g_sp1, g_sp2;

static inline uint64_t sp(void)
{
    uint64_t v;
    __asm__ __volatile__("mov %0, sp" : "=r"(v));
    return v;
}

static void *T(void *p)
{
    (void)p;
    *inner = 0;
    futex6(inner, FUTEX_LOCK_PI, 0, NULL, NULL, 0);
    g_ready = 1;
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    ts.tv_sec += 1;
    futex6(park, FUTEX_WAIT_REQUEUE_PI | FUTEX_CLOCK_REALTIME, 0, &ts, target, 0);
    g_back = 1;
    g_sp1 = sp();

    /* second syscall: where does its entry land? */
    futex6(inner, FUTEX_UNLOCK_PI, 0, NULL, NULL, 0);
    g_sp2 = sp();

    while (!g_release)
        __asm__ __volatile__("yield" ::: "memory");
    return NULL;
}

static void *owner(void *p)
{
    (void)p;
    *target = 0;
    futex6(target, FUTEX_LOCK_PI, 0, NULL, NULL, 0);
    usleep(20000);
    futex6(inner, FUTEX_LOCK_PI, 0, NULL, NULL, 0);
    return NULL;
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    void *pg = mmap(NULL, 4096, PROT_READ|PROT_WRITE, MAP_SHARED|MAP_ANONYMOUS, -1, 0);
    inner = pg; park = inner + 1; target = inner + 2;

    pthread_t t, o;
    pthread_create(&t, NULL, T, NULL);
    while (!g_ready) sched_yield();
    pthread_create(&o, NULL, owner, NULL);
    usleep(40000);
    futex6(park, FUTEX_CMP_REQUEUE_PI, 1, (void *)1, target, *park);
    for (int i = 0; i < 400 && !g_back; i++)
        usleep(5000);

    printf("[sp] T userspace SP after futex   = %#llx\n", (unsigned long long)g_sp1);
    printf("[sp] T userspace SP after 2nd call = %#llx\n", (unsigned long long)g_sp2);
    long d = (long)(g_sp2 - g_sp1);
    printf("[sp] delta = %ld (negative = 2nd syscall entered LOWER)\n", d);
    printf("[sp] entry SP = SP + 0x150 (measured stack gap)\n");
    unsigned long long e1 = g_sp1 + 0x150;
    printf("[sp] => entry1 ~ %#llx, waiter = entry1-0x2e8 = %#llx\n",
           e1, e1 - 0x2e8);
    printf("[sp] => entry2 ~ %#llx, mcast  = entry2-0x1a0 = %#llx\n",
           g_sp2 + 0x150, g_sp2 + 0x150 - 0x1a0);
    printf("[sp] mcast_reach >= waiter? %s\n",
           (g_sp2 + 0x150 - 0x1a0) <= (e1 - 0x2e8) ? "YES" : "NO");
    fflush(stdout);
    g_release = 1;
    return 0;
}
