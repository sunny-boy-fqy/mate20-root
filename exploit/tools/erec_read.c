/* Probe ERECOVERY_READ_EVENT (ioctl 0xad02) as uid 2000.
 *
 * The driver has both a write and a read path:
 *   ERECOVERY_WRITE_EVENT _IO(0xAD,1) -> erecovery_write_event_user()
 *   ERECOVERY_READ_EVENT  _IO(0xAD,2) -> erecovery_read_event()
 *
 * read_event copies ERECOVERY_EVENT_SIZE (=1288) bytes out of a vmalloc'd ring
 * buffer into user space.  If the ring buffer is not fully overwritten before a
 * read, whatever the vmalloc'd heap last held would be disclosed -- that would be
 * a real kernel-memory read primitive, which is exactly what the exploit lacks.
 *
 * This tool: (a) checks the device is usable at uid 2000, (b) issues a read with
 * no prior write, (c) writes a recognisable pattern and reads it back, so we can
 * tell a genuine leak from a plain echo.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

#define EREC_WRITE 0xad01
#define EREC_READ  0xad02
#define EV_SIZE    1288

static unsigned char buf[EV_SIZE];

static void dump(const char *tag, const unsigned char *p, int n)
{
    printf("[er] %s (%d bytes):\n", tag, n);
    for (int i = 0; i < n && i < 96; i += 16) {
        printf("[er]  %04x:", i);
        for (int j = 0; j < 16 && i + j < n; j++)
            printf(" %02x", p[i + j]);
        printf("\n");
    }
    fflush(stdout);
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    if (setgid(2000) || setuid(2000)) { printf("[er] setuid failed\n"); return 1; }
    printf("[er] uid=%d\n", getuid());

    int fd = open("/dev/hwlog_exception", O_RDWR);
    if (fd < 0) { printf("[er] open: %s\n", strerror(errno)); return 1; }
    printf("[er] fd=%d\n", fd);

    /* NOTE: reading an EMPTY ring blocks in wait_event_interruptible() forever
     * (measured: the probe hung right here).  So write first, then read. */

    /* (c) write a pattern, then read it back */
    for (int i = 0; i < EV_SIZE; i++) buf[i] = (unsigned char)(i & 0xff);
    memcpy(buf, "PATTERN0", 8);
    errno = 0;
    long w = ioctl(fd, EREC_WRITE, buf);
    printf("[er] WRITE -> %ld errno=%d (%s)\n", w, errno, strerror(errno));

    memset(buf, 0xcc, sizeof buf);
    errno = 0;
    long r = ioctl(fd, EREC_READ, buf);
    printf("[er] READ(after write) -> %ld errno=%d (%s)\n",
           r, errno, strerror(errno));
    if (r == 0) dump("read back", buf, 64);

    close(fd);
    printf("[er] done\n");
    return 0;
}
