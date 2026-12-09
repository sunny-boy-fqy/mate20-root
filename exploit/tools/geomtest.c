/* Smoke test for the geometry probe: drive geom_probe_once across a range of
 * offsets on the offline kernel and report what happens to the process.
 *
 * Run inside the QEMU initramfs.  A clean run means every payload offset the
 * probe tried was non-fatal -- which is the property the device needs.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "geom.h"

int main(int argc, char **argv)
{
    struct geom_probe_ctx ctx;
    setvbuf(stdout, NULL, _IONBF, 0);

    printf("[geom] uid=%d euid=%d\n", getuid(), geteuid());
    if (geom_open(&ctx) != 0) {
        printf("[geom] open failed\n");
        return 1;
    }
    printf("[geom] probe channel ready\n");

    unsigned lo = 0, hi = 240, step = 8;
    if (argc > 1) lo = (unsigned)strtoul(argv[1], NULL, 0);
    if (argc > 2) hi = (unsigned)strtoul(argv[2], NULL, 0);
    if (argc > 3) step = (unsigned)strtoul(argv[3], NULL, 0);

    int hits = 0, misses = 0, aborts = 0;
    for (unsigned off = lo; off <= hi; off += step) {
        enum geom_outcome r = geom_probe_once(&ctx, off, 120);
        switch (r) {
        case GEOM_HIT:     hits++;  break;
        case GEOM_MISS:    misses++; break;
        case GEOM_ABORTED: aborts++; break;
        }
        printf("[geom] off=%#04x -> %s\n", off,
               r == GEOM_HIT ? "HIT" : r == GEOM_MISS ? "MISS" : "ABORT");
    }
    printf("[geom] SUMMARY hits=%d misses=%d aborts=%d  (process survived)\n",
           hits, misses, aborts);

    geom_close(&ctx);
    return 0;
}
/* (diagnostics appended below the real main via a weak hook is not possible in
 * C; instead the probe itself prints under GEOM_DEBUG to stderr, which PID 1
 * already forwards.) */
