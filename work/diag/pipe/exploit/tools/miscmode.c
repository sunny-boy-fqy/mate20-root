/* What mode do misc devices get when their driver never sets .mode?
 *
 * The claim in ROUND47 is that a misc_register() with no .mode lands on the
 * default 0666 (from drivers/base/core.c default_devnode()).  Test that
 * empirically: enumerate /dev, list char devices that are misc-registered
 * (major 10 is the misc major in this kernel), and print their modes.
 * If any of them is 0666 while its driver never set .mode, the claim holds.
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    DIR *d = opendir("/dev");
    if (!d) { perror("/dev"); return 1; }
    struct dirent *e;
    int misc = 0, world = 0;
    printf("[mm] scanning /dev for misc (major 10) char devices\n");
    while ((e = readdir(d))) {
        if (e->d_name[0] == '.') continue;
        char p[256];
        snprintf(p, sizeof p, "/dev/%s", e->d_name);
        struct stat st;
        if (stat(p, &st) != 0) continue;
        if (!S_ISCHR(st.st_mode)) continue;
        if (major(st.st_rdev) != 10) continue;
        misc++;
        printf("[mm] %-24s mode=%o (%s)\n", p, st.st_mode & 07777,
               ((st.st_mode & 0666) == 0666) ? "WORLD RW" : "-");
        if ((st.st_mode & 0666) == 0666) world++;
    }
    closedir(d);
    printf("[mm] misc devices: %d, world-RW: %d\n", misc, world);
    return 0;
}
