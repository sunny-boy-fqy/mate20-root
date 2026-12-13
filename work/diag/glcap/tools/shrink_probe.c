/* Does /sys/kernel/slab/mm_struct/shrink exist and what does it do to the slab
 * count?  Shrinking returns empty slabs to the buddy allocator, which changes
 * what the next fresh slab allocation receives -- potentially turning a
 * higher-half (bit15=1) target into a lower-half one.
 */
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static long slabs(const char *name)
{
    FILE *f = fopen("/proc/slabinfo", "r");
    if (!f) return -1;
    char line[1024], n[64];
    long a, t, r = -1;
    while (fgets(line, sizeof line, f))
        if (sscanf(line, "%63s %ld %ld", n, &a, &t) == 3 && !strcmp(n, name)) { r = t; break; }
    fclose(f);
    return r;
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("[sk] uid=%d\n", getuid());

    const char *path = "/sys/kernel/slab/mm_struct/shrink";
    if (access(path, W_OK) != 0) {
        printf("[sk] %s not writable\n", path);
        return 1;
    }
    long before = slabs("mm_struct");
    int fd = open(path, O_WRONLY);
    if (fd < 0) { printf("[sk] open failed\n"); return 1; }
    ssize_t n = write(fd, "1", 1);
    close(fd);
    long after = slabs("mm_struct");
    printf("[sk] shrink wrote %zd, slabs %ld -> %ld\n", n, before, after);

    /* Also report what other tunables are exposed. */
    const char *names[] = {"/sys/kernel/slab/mm_struct/objects",
                           "/sys/kernel/slab/mm_struct/slabs",
                           "/sys/kernel/slab/mm_struct/object_size",
                           "/sys/kernel/slab/mm_struct/objs_per_slab",
                           "/sys/kernel/slab/mm_struct/order",
                           "/sys/kernel/slab/mm_struct/cpu_partial",
                           "/sys/kernel/slab/mm_struct/partial"};
    for (unsigned i = 0; i < sizeof names / sizeof *names; i++) {
        int f = open(names[i], O_RDONLY);
        if (f < 0) continue;
        char buf[64] = {0};
        ssize_t r = read(f, buf, sizeof buf - 1);
        close(f);
        if (r > 0) { buf[strcspn(buf, "\n")] = 0; printf("[sk] %s = %s\n", names[i], buf); }
    }
    return 0;
}
