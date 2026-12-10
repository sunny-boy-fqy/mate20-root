/* Which /proc/self/* and /proc/<pid>/* files can uid 2000 write?
 *
 * These matter because their backing store lives inside our own task_struct /
 * mm_struct, whose contents we can then influence.  If any of them is writable
 * AND we can locate the task, we get content-controlled kernel memory again.
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static void scan(const char *dir)
{
    DIR *d = opendir(dir);
    if (!d) return;
    struct dirent *e;
    while ((e = readdir(d))) {
        if (e->d_name[0] == '.') continue;
        char path[512];
        snprintf(path, sizeof path, "%s/%s", dir, e->d_name);
        struct stat st;
        if (stat(path, &st) != 0 || S_ISDIR(st.st_mode)) continue;
        int fd = open(path, O_WRONLY);
        if (fd >= 0) {
            printf("[wa] WRITABLE %s\n", path);
            close(fd);
        }
    }
    closedir(d);
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    if (setgid(2000) || setuid(2000)) { printf("[wa] setuid failed\n"); return 1; }
    printf("[wa] uid = %d\n", getuid());
    scan("/proc/self");
    printf("[wa] --- done ---\n");
    return 0;
}
