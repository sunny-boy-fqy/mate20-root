/* Is the pagemap PFN really always zero for us, or only after setuid?
 *
 * Round 38 measured pfn=0 at uid 2000 with dumpable restored.  But
 * file_ns_capable(file, &init_user_ns, CAP_SYS_ADMIN) is evaluated against the
 * FILE's opener credentials... actually against ns_capable of the opener.  If
 * the fd is opened BEFORE setuid and passed along, the check might pass.
 *
 * So: open /proc/self/pagemap as root, drop to uid 2000, then pread from the
 * already-open fd.  The capability check happens at open() time, so this could
 * keep PFN visibility while operating at uid 2000.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <unistd.h>

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("[pf] uid before = %d\n", getuid());

    void *p = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) { perror("mmap"); return 1; }
    *(volatile char *)p = 0x5a;

    /* (a) open as root, read as root */
    int fd_root = open("/proc/self/pagemap", O_RDONLY);
    uint64_t e1 = 0;
    if (fd_root >= 0)
        pread(fd_root, &e1, sizeof e1, (off_t)((uintptr_t)p / 4096) * sizeof e1);
    printf("[pf] as root:      entry=%#llx pfn=%#llx\n",
           (unsigned long long)e1,
           (unsigned long long)(e1 & ((1ull << 55) - 1)));

    /* (b) drop to uid 2000, keep the fd, read again */
    if (setgid(2000) || setuid(2000)) { printf("[pf] setuid failed\n"); return 1; }
    prctl(PR_SET_DUMPABLE, 1, 0, 0, 0);
    printf("[pf] uid after = %d (fd kept from root)\n", getuid());

    uint64_t e2 = 0;
    if (fd_root >= 0) {
        ssize_t n = pread(fd_root, &e2, sizeof e2, (off_t)((uintptr_t)p / 4096) * sizeof e2);
        printf("[pf] via kept fd:  entry=%#llx pfn=%#llx (n=%zd)\n",
               (unsigned long long)e2,
               (unsigned long long)(e2 & ((1ull << 55) - 1)), n);
    }

    /* (c) open fresh at uid 2000 */
    int fd_new = open("/proc/self/pagemap", O_RDONLY);
    uint64_t e3 = 0;
    if (fd_new >= 0) {
        pread(fd_new, &e3, sizeof e3, (off_t)((uintptr_t)p / 4096) * sizeof e3);
        printf("[pf] fresh fd:     entry=%#llx pfn=%#llx\n",
               (unsigned long long)e3,
               (unsigned long long)(e3 & ((1ull << 55) - 1)));
    } else {
        printf("[pf] fresh open: %s\n", strerror(errno));
    }
    printf("[pf] done\n");
    return 0;
}
