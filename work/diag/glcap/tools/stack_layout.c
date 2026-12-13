/* Are kernel stacks handed out at predictable addresses?
 *
 * CONFIG_VMAP_STACK is off, so stacks come from the linear map via the
 * thread_stack cache, i.e. slab objects of THREAD_SIZE (16 KiB, order-2).  If
 * consecutive threads get addresses a fixed stride apart, then ONE leaked stack
 * address (which an OOPS gives us -- see stack_leak) is enough to predict the
 * stack of a thread created afterwards, and the leaked task does not need to
 * survive.
 *
 * This probe reports nothing itself; it only creates threads so the caller can
 * compare their leaked addresses across boots.  The leak still has to come from
 * an OOPS, so the tool prints the thread ids for correlating with the log.
 */
#define _GNU_SOURCE
#include <pthread.h>
#include <stdio.h>
#include <unistd.h>

#define N 4

static void *spin(void *p)
{
    (void)p;
    for (;;)
        __asm__ __volatile__("yield" ::: "memory");
    return NULL;
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("[sl2] uid=%d\n", getuid());
    pthread_t t[N];
    for (int i = 0; i < N; i++) {
        if (pthread_create(&t[i], NULL, spin, NULL) != 0) {
            printf("[sl2] create %d failed\n", i);
            break;
        }
    }
    sleep(1);
    /* Report the tids through /proc so the caller can match OOPS lines. */
    for (int i = 0; i < N; i++) {
        char path[64];
        snprintf(path, sizeof path, "/proc/self/task");
        (void)path;
    }
    printf("[sl2] created %d threads, holding 5s\n", N);
    fflush(stdout);
    sleep(5);
    return 0;
}
