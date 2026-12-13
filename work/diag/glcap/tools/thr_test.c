/* Minimal: does pthread_create work at all in this initramfs?
 * ksnitch already creates 1024 threads successfully, so it should -- but that
 * runs as uid 2000 after a setuid, while these probes run as root.  Check.
 */
#define _GNU_SOURCE
#include <pthread.h>
#include <stdio.h>
#include <unistd.h>

static void *fn(void *p) { (void)p; printf("[th] thread running\n"); fflush(stdout); return NULL; }

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("[th] uid=%d\n", getuid());
    pthread_t t;
    int r = pthread_create(&t, NULL, fn, NULL);
    printf("[th] pthread_create=%d\n", r);
    if (r == 0) pthread_join(t, NULL);
    printf("[th] joined ok\n");
    return 0;
}
