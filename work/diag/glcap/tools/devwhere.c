/* Where does the EACCES come from?  Compare creating the same 0666 misc node
 * under /dev (devtmpfs) versus /tmp (tmpfs), then opening at uid 2000.
 * If /dev works and /tmp fails, it is a filesystem/device-node restriction,
 * not a device-number whitelist.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>

static void probe(const char *dir, int minor)
{
    char path[96];
    snprintf(path, sizeof path, "%s/mc_%d", dir, minor);
    unlink(path);
    if (mknod(path, S_IFCHR | 0666, makedev(10, minor)) != 0) {
        printf("[dq] %-8s mknod %d: %s\n", dir, minor, strerror(errno));
        return;
    }
    struct stat st;
    if (stat(path, &st) == 0)
        printf("[dq] %-8s minor %-4d mode=%o\n", dir, minor, st.st_mode & 07777);
    if (setgid(2000) || setuid(2000)) { printf("[dq] setuid failed\n"); return; }
    int fd = open(path, O_RDWR);
    printf("[dq] %-8s minor %-4d open -> %d (%s)\n", dir, minor, fd,
           fd < 0 ? strerror(errno) : "OK");
    if (fd >= 0) close(fd);
    setuid(0);
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    probe("/dev", 110);
    probe("/tmp", 110);
    probe("/dev", 108);
    probe("/dev", 112);
    printf("[dq] done\n");
    return 0;
}
