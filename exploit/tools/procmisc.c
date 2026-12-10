/* Is hisi_perf_ctrl registered in /proc/misc even though no node exists?
 *
 * If the driver registered but devtmpfs was never mounted in this initramfs,
 * the device exists in the kernel with a dynamic minor and only lacks a node.
 * /proc/misc lists every misc device with its minor. If hisi_perf_ctrl is there,
 * we can mknod it ourselves (as root) and actually exercise the no-permission
 * ioctl surface -- turning an unverifiable finding into a tested one.
 */
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    int fd = open("/proc/misc", O_RDONLY);
    if (fd < 0) { perror("/proc/misc"); return 1; }
    char b[4096];
    ssize_t n = read(fd, b, sizeof b - 1);
    close(fd);
    if (n <= 0) { printf("[pm] read failed\n"); return 1; }
    b[n] = 0;
    printf("[pm] /proc/misc:\n%s", b);
    printf("[pm] has hisi_perf_ctrl: %s\n", strstr(b, "hisi_perf_ctrl") ? "YES" : "no");
    return 0;
}
