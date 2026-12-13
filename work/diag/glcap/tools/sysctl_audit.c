/* Which /proc/sys files can uid 2000 write?
 *
 * This is potentially decisive.  Every capability so far needs EITHER
 *   - a known kernel address (kallsyms gives these), OR
 *   - content we control (the carrier gives this, but only on the stack).
 *
 * A sysctl that uid 2000 may write gives BOTH at once: the backing variable's
 * address is in /proc/kallsyms (kptr_restrict=0), and its contents are ours.
 * That would be exactly the "address known AND content controlled" object the
 * whole exploit has been missing -- without needing pagemap or /dev/kmsg.
 *
 * So: enumerate /proc/sys, try opening each for writing, and report the ones
 * that succeed together with how many bytes we may write.
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int writable_count;

static void scan(const char *dir, int depth)
{
    if (depth > 3) return;
    DIR *d = opendir(dir);
    if (!d) return;
    struct dirent *e;
    while ((e = readdir(d))) {
        if (e->d_name[0] == '.') continue;
        char path[512];
        snprintf(path, sizeof path, "%s/%s", dir, e->d_name);
        struct stat st;
        if (stat(path, &st) != 0) continue;
        if (S_ISDIR(st.st_mode)) { scan(path, depth + 1); continue; }
        int fd = open(path, O_WRONLY);
        if (fd >= 0) {
            printf("[sa] WRITABLE %s\n", path);
            writable_count++;
            close(fd);
        }
    }
    closedir(d);
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("[sa] uid before = %d\n", getuid());
    if (setgid(2000) || setuid(2000)) { printf("[sa] setuid failed\n"); return 1; }
    printf("[sa] uid after  = %d\n", getuid());

    scan("/proc/sys", 0);
    printf("[sa] total writable entries: %d\n", writable_count);
    return 0;
}
