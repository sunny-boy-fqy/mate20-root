#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>
#include <linux/perf_event.h>
#include <linux/futex.h>

int main(void) {
    FILE *f = fopen("/proc/sys/kernel/perf_event_paranoid", "r");
    char b[64] = "?";
    if (f) { if (fgets(b, sizeof b, f)) b[strcspn(b, "\n")] = 0; fclose(f); }
    printf("perf_event_paranoid=%s\n", b);

    struct perf_event_attr a;
    memset(&a, 0, sizeof a);
    a.type = PERF_TYPE_SOFTWARE;
    a.size = sizeof a;
    a.config = PERF_COUNT_SW_CPU_CLOCK;
    a.sample_period = 1000;
    a.sample_type = PERF_SAMPLE_IP;
    a.disabled = 1;
    a.exclude_user = 1;
    a.exclude_kernel = 0;
    errno = 0;
    int fd = (int)syscall(SYS_perf_event_open, &a, 0, -1, -1, PERF_FLAG_FD_CLOEXEC);
    printf("perf_event_open(kernel sampling) -> %d errno=%d (%s)\n", fd, errno, strerror(errno));
    if (fd < 0) {
        struct perf_event_attr b2 = a;
        b2.exclude_kernel = 1;
        b2.exclude_user = 0;
        errno = 0;
        int fd2 = (int)syscall(SYS_perf_event_open, &b2, 0, -1, -1, PERF_FLAG_FD_CLOEXEC);
        printf("perf_event_open(user only) -> %d errno=%d\n", fd2, errno);
        if (fd2 >= 0) close(fd2);
        return 1;
    }

    long page = sysconf(_SC_PAGESIZE);
    size_t len = (size_t)page * 9;
    struct perf_event_mmap_page *meta = mmap(NULL, len, PROT_READ|PROT_WRITE, MAP_SHARED, fd, 0);
    if (meta == MAP_FAILED) { printf("mmap errno=%d\n", errno); close(fd); return 1; }
    char *data = (char *)meta + page;
    size_t data_sz = (size_t)page * 8;
    printf("rings: meta=%p data=%p\n", (void*)meta, (void*)data);

    ioctl(fd, PERF_EVENT_IOC_RESET, 0);
    ioctl(fd, PERF_EVENT_IOC_ENABLE, 0);
    int fut = 0;
    for (int i = 0; i < 20000; i++)
        syscall(SYS_futex, &fut, FUTEX_WAKE_PRIVATE, 1, NULL, NULL, 0);
    ioctl(fd, PERF_EVENT_IOC_DISABLE, 0);

    uint64_t head = meta->data_head, tail = meta->data_tail;
    __sync_synchronize();
    size_t used = (size_t)(head - tail);
    if (used > data_sz) used = data_sz;
    printf("data_head=%llu used=%zu\n", (unsigned long long)head, used);

    int shown = 0;
    size_t off = 0;
    while (off + 8 <= used && shown < 8) {
        struct perf_event_header h;
        memcpy(&h, data + (off % data_sz), sizeof h);
        if (h.size < sizeof h || h.size > used - off) break;
        if (h.type == PERF_RECORD_SAMPLE) {
            uint64_t ip;
            memcpy(&ip, data + (off % data_sz) + sizeof h, 8);
            printf("sample ip=%#llx\n", (unsigned long long)ip);
            shown++;
        }
        off += h.size;
    }
    if (!shown) printf("no samples decoded\n");
    munmap(meta, len);
    close(fd);
    return 0;
}
