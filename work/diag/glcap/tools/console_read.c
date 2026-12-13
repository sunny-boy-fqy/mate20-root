/* Can uid 2000 read the kernel OOPS banner from the console device?
 *
 * This is the missing link for turning the crash into a read primitive:
 * rb_erase_cached faults at  *(P) + small_offset, so the fault ADDRESS encodes
 * the 8 bytes we are probing.  Reading that address back would give a real
 * kernel memory read -- but /dev/kmsg is EPERM for uid 2000.
 *
 * The console (/dev/console, /dev/ttyAMA0) is writable by uid 2000 per the
 * earlier audit.  If console output can also be READ back, the banner is
 * available.  Note that in this initramfs the console is the same PL011 UART
 * that carries kernel messages, so this is worth testing directly.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static void try_read(const char *path)
{
    int fd = open(path, O_RDONLY | O_NONBLOCK);
    printf("[cr] open(%s, O_RDONLY) = %d (%s)\n", path, fd,
           fd < 0 ? strerror(errno) : "ok");
    if (fd < 0) return;

    struct pollfd p = { .fd = fd, .events = POLLIN };
    int pr = poll(&p, 1, 500);
    printf("[cr]   poll -> %d revents=%#x\n", pr, p.revents);

    char b[512];
    ssize_t n = read(fd, b, sizeof b - 1);
    printf("[cr]   read -> %zd (%s)\n", n, n < 0 ? strerror(errno) : "ok");
    if (n > 0) { b[n] = 0; printf("[cr]   content: %.200s\n", b); }
    close(fd);
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    if (setgid(2000) || setuid(2000)) { printf("[cr] setuid failed\n"); return 1; }
    printf("[cr] uid=%d\n", getuid());
    try_read("/dev/console");
    try_read("/dev/ttyAMA0");
    try_read("/dev/kmsg");
    printf("[cr] done\n");
    return 0;
}
