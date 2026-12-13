#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <errno.h>
#include <stdlib.h>
#include <sys/syscall.h>
#include <linux/bpf.h>

static int bpf(int cmd, union bpf_attr *attr) { return syscall(__NR_bpf, cmd, attr, sizeof *attr); }

static long slab_attr(const char *cache, const char *attr) {
    char p[128], b[64];
    snprintf(p, sizeof p, "/sys/kernel/slab/%s/%s", cache, attr);
    FILE *f = fopen(p, "r");
    if (!f) return -1;
    if (!fgets(b, sizeof b, f)) { fclose(f); return -1; }
    fclose(f);
    return atol(b);
}

int main(void) {
    long before = slab_attr("kmalloc-32k", "objects");
    long slabs_before = slab_attr("kmalloc-32k", "slabs");
    printf("kmalloc-32k before: objects=%ld slabs=%ld\n", before, slabs_before);

    union bpf_attr a;
    memset(&a, 0, sizeof a);
    a.map_type = BPF_MAP_TYPE_ARRAY;
    a.key_size = 4;
    a.value_size = 32704;          /* 8 (key pad) + 32704 + hdr <= 32768 => kmalloc-32k */
    a.max_entries = 1;
    errno = 0;
    int fd = bpf(BPF_MAP_CREATE, &a);
    printf("BPF_MAP_CREATE -> %d errno=%d (%s)\n", fd, errno, strerror(errno));
    if (fd < 0) return 1;

    long after = slab_attr("kmalloc-32k", "objects");
    long slabs_after = slab_attr("kmalloc-32k", "slabs");
    printf("kmalloc-32k after : objects=%ld slabs=%ld  (delta objects=%ld)\n",
           after, slabs_after, after - before);

    uint32_t key = 0;
    static char val[32704];
    memset(&a, 0, sizeof a);
    a.map_fd = fd; a.key = (uint64_t)(unsigned long)&key; a.value = (uint64_t)(unsigned long)val;
    errno = 0;
    int r = bpf(BPF_MAP_LOOKUP_ELEM, &a);
    printf("BPF_MAP_LOOKUP_ELEM -> %d errno=%d  val[0..7]=%02x %02x %02x %02x %02x %02x %02x %02x\n",
           r, errno, (unsigned char)val[0], (unsigned char)val[1], (unsigned char)val[2],
           (unsigned char)val[3], (unsigned char)val[4], (unsigned char)val[5],
           (unsigned char)val[6], (unsigned char)val[7]);
    close(fd);
    printf("BPF-READBACK-CHANNEL %s\n", (fd >= 0 && r == 0) ? "AVAILABLE" : "UNAVAILABLE");
    return 0;
}
