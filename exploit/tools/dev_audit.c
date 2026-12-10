/* Which /dev nodes can uid 2000 open read-write?
 *
 * The exploit already relies on /dev/hwlog_exception being writable by uid 2000
 * (measured: open OK, ioctl(0xad01) OK).  Other writable device nodes could give
 * additional content-controlled kernel memory, possibly with a cache we can
 * reason about (unlike the stack, whose address we cannot get).
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    if (setgid(2000) || setuid(2000)) { printf("[da] setuid failed\n"); return 1; }
    printf("[da] uid = %d\n", getuid());

    DIR *d = opendir("/dev");
    if (!d) { perror("/dev"); return 1; }
    struct dirent *e;
    int n = 0;
    while ((e = readdir(d))) {
        if (e->d_name[0] == '.') continue;
        char p[256];
        snprintf(p, sizeof p, "/dev/%s", e->d_name);
        struct stat st;
        if (stat(p, &st) != 0 || !S_ISCHR(st.st_mode)) continue;
        int fd = open(p, O_RDWR);
        if (fd >= 0) {
            printf("[da] RW %s (major %u minor %u)\n", p,
                   (unsigned)major(st.st_rdev), (unsigned)minor(st.st_rdev));
            close(fd);
            n++;
        }
    }
    closedir(d);
    printf("[da] total RW char devices: %d\n", n);
    return 0;
}
