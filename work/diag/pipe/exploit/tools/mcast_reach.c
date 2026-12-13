/* Verify the MCAST_MSFILTER carrier can reach rt_waiter on THIS build.
 *
 *   chain frames : SyS_setsockopt 0x50 + udp_setsockopt 0x10 + ip_setsockopt 0x30
 *                  + do_ip_setsockopt 0x180 = 0x210
 *   copy dest    : do_ip sp+0x70, plus ip_setsockopt's 0x30 frame
 *                  -> payload occupies E-0x170 .. E-0x278
 *   rt_waiter    : E-0x200, prio at E-0x250  -> inside that window
 *
 * So a 264-byte MCAST_MSFILTER option lands exactly on the waiter.  This tool
 * proves the syscall reaches the copy with the size we expect, and that it is
 * non-fatal when the waiter is not there.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include <stdint.h>

#ifndef MCAST_MSFILTER
#define MCAST_MSFILTER 48
#endif
#ifndef MCAST_BLOCK_SOURCE
#define MCAST_BLOCK_SOURCE 43
#endif

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) { perror("socket"); return 1; }

    static uint8_t buf[0x400];
    memset(buf, 0, sizeof buf);
    /* struct group_filter: gf_interface(4) gf_group(128) gf_fmode(4) gf_numsrc(4) */
    *(uint32_t *)(buf + 0) = 0;
    *(uint32_t *)(buf + 132) = 0;   /* gf_fmode */
    *(uint32_t *)(buf + 136) = 0;   /* gf_numsrc */
    /* sin_family must be AF_INET for the group address */
    *(uint16_t *)(buf + 4) = AF_INET;

    for (unsigned len = 0x108; len <= 0x108; len += 8) {
        errno = 0;
        int r = setsockopt(fd, 0 /*SOL_IP*/, MCAST_MSFILTER, buf, len);
        printf("[mc] MCAST_MSFILTER len=%#x -> %d errno=%d (%s)\n",
               len, r, errno, strerror(errno));
    }

    /* MCAST_BLOCK_SOURCE/copy of group_source_req, for comparison */
    errno = 0;
    int r2 = setsockopt(fd, 0, MCAST_BLOCK_SOURCE, buf, 0x108);
    printf("[mc] MCAST_BLOCK_SOURCE  len=%#x -> %d errno=%d (%s)\n",
           0x108, r2, errno, strerror(errno));

    printf("[mc] survived\n");
    return 0;
}
