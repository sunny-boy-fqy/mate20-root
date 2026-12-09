/* Does the MCAST stamp actually land on the parked waiter's fields?
 *
 * Method: park a waiter in FUTEX_WAIT_REQUEUE_PI, then fire the MCAST carrier
 * with a distinctive prio, then trigger the requeue and watch what the kernel
 * does with it.  A stamp that lands on waiter->prio makes the walk take the
 * "equal priority" early exit, which is visible as a different return code
 * than the plain deadlock path.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <linux/futex.h>
#include <stdlib.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "stamp.h"

static long futex6(uint32_t *u, int op, uint32_t v, void *t, uint32_t *u2, uint32_t v3)
{ return syscall(__NR_futex, u, op, v, t, u2, v3); }

static uint32_t *inner, *park, *target;

static void *waiter(void *p)
{
    (void)p;
    *inner = 0;
    futex6(inner, FUTEX_LOCK_PI, 0, NULL, NULL, 0);
    futex6(park, FUTEX_WAIT_REQUEUE_PI, 0, NULL, target, 0);
    return NULL;
}

static void *owner(void *p)
{
    (void)p;
    *target = 0;
    futex6(target, FUTEX_LOCK_PI, 0, NULL, NULL, 0);
    usleep(20000);
    futex6(inner, FUTEX_LOCK_PI, 0, NULL, NULL, 0);   /* closes the cycle */
    return NULL;
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    void *pg = mmap(NULL, 4096, PROT_READ|PROT_WRITE, MAP_SHARED|MAP_ANONYMOUS, -1, 0);
    inner = pg; park = inner + 1; target = inner + 2;

    int fd = stamp_open();
    if (fd < 0) { printf("[sr] no socket\n"); return 1; }

    /* prio_off is the calibrated payload offset of waiter->prio.
     * Default to the measured value for this build; override from argv. */
    unsigned prio_off = CAR_MCAST_PRIO_OFF;
    if (argc > 1) prio_off = (unsigned)strtoul(argv[1], NULL, 0);
    printf("[sr] carrier prio_off=%#x (build default %#x)\n",
           prio_off, CAR_MCAST_PRIO_OFF);

    pthread_t w, o;
    pthread_create(&w, NULL, waiter, NULL);
    usleep(40000);
    pthread_create(&o, NULL, owner, NULL);
    usleep(40000);
    printf("[sr] waiter parked: park=%u target=%u inner=%u\n",
           *park, *target, *inner);

    /* Baseline: requeue with no stamp -> the -EDEADLK rollback. */
    errno = 0;
    long base = futex6(park, FUTEX_CMP_REQUEUE_PI, 1, (void *)1, target, *park);
    printf("[sr] baseline requeue = %ld errno=%d\n", base, errno);

    /* Now stamp a fake waiter over the (stale) one and requeue again.  A stamp
     * that reached waiter->prio changes the walk's decision. */
    uint8_t payload[CAR_MCAST_LEN_SAFE];
    struct fake_waiter fw = { .lock = (uint64_t)(uintptr_t)target,
                              .task = 0, .prio = 1, .deadline = 0 };
    stamp_build(payload, &fw, prio_off);
    int sf = stamp_fire(fd, payload);
    printf("[sr] stamp fired rc=%d errno=%d\n", sf, errno);

    errno = 0;
    long after = futex6(park, FUTEX_CMP_REQUEUE_PI, 1, (void *)1, target, *park);
    printf("[sr] stamped requeue = %ld errno=%d\n", after, errno);

    printf("[sr] survived\n");
    return 0;
}
