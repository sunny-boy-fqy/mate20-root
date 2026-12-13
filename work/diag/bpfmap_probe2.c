#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <stdlib.h>
#include <unistd.h>
#include <errno.h>
#include <sys/syscall.h>
#include <linux/bpf.h>

static int bpf(int cmd, union bpf_attr *attr) { return syscall(__NR_bpf, cmd, attr, sizeof *attr); }

/* dump active_objs/num_slabs per cache, then diff */
static void slabinfo(long *act, long *slabs, char names[][32], int *n) {
    FILE *f = fopen("/proc/slabinfo", "r");
    char line[256];
    if (!f) { *n = 0; return; }
    if (!fgets(line, sizeof line, f)) { fclose(f); *n = 0; return; }
    *n = 0;
    while (fgets(line, sizeof line, f) && *n < 200) {
        char nm[64]; long a, s;
        if (sscanf(line, "%63s %ld %ld", nm, &a, &s) == 3) {
            snprintf(names[*n], 32, "%s", nm);
            act[*n] = a; slabs[*n] = s; (*n)++;
        }
    }
    fclose(f);
}

static int mkmap(unsigned vsz) {
    union bpf_attr a; memset(&a, 0, sizeof a);
    a.map_type = BPF_MAP_TYPE_ARRAY; a.key_size = 4;
    a.value_size = vsz; a.max_entries = 1;
    errno = 0;
    return bpf(BPF_MAP_CREATE, &a);
}

int main(void) {
    static char n1[200][32], n2[200][32];
    static long a1[200], s1[200], a2[200], s2[200];
    int c1 = 0, c2 = 0;

    slabinfo(a1, s1, n1, &c1);
    int fd = mkmap(32576);
    printf("root BPF_MAP_CREATE(32576) -> %d errno=%d\n", fd, errno);
    slabinfo(a2, s2, n2, &c2);
    for (int i = 0; i < c2; i++) {
        for (int j = 0; j < c1; j++) {
            if (!strcmp(n2[i], n1[j])) {
                long da = a2[i] - a1[j], ds = s2[i] - s1[j];
                if (da || ds) printf("  SLAB %-20s active %+ld slabs %+ld\n", n2[i], da, ds);
                break;
            }
        }
    }
    if (fd >= 0) close(fd);

    /* unprivileged attempt: what the phone would do */
    if (setgid(2000) || setuid(2000)) printf("  (setuid failed: %d)\n", errno);
    printf("uid now=%d\n", (int)getuid());
    errno = 0;
    int fd2 = mkmap(32576);
    printf("unpriv BPF_MAP_CREATE(32576) -> %d errno=%d (%s)\n", fd2, errno, strerror(errno));
    if (fd2 >= 0) {
        uint32_t k = 0; static char v[32704]; union bpf_attr a; memset(&a, 0, sizeof a);
        a.map_fd = fd2; a.key = (uint64_t)(unsigned long)&k; a.value = (uint64_t)(unsigned long)v;
        errno = 0;
        int r = bpf(BPF_MAP_LOOKUP_ELEM, &a);
        printf("unpriv LOOKUP -> %d errno=%d\n", r, errno);
        printf("UNPRIV-BPF-MAP %s\n", r == 0 ? "AVAILABLE" : "LOOKUP-FAIL");
        close(fd2);
    } else {
        printf("UNPRIV-BPF-MAP UNAVAILABLE\n");
    }
    return 0;
}
