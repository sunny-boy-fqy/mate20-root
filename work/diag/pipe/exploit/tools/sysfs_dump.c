#define _GNU_SOURCE
#include <dirent.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    const char *d = "/sys/kernel/slab/mm_struct";
    DIR *dp = opendir(d);
    if (!dp) { perror(d); return 1; }
    struct dirent *e;
    while ((e = readdir(dp))) {
        if (e->d_name[0] == '.') continue;
        char p[256];
        snprintf(p, sizeof p, "%s/%s", d, e->d_name);
        int fd = open(p, O_RDONLY);
        if (fd < 0) continue;
        char b[128] = {0};
        ssize_t n = read(fd, b, sizeof b - 1);
        close(fd);
        if (n > 0) {
            b[strcspn(b, "\n")] = 0;
            printf("[sd] %-22s = %s\n", e->d_name, b);
        }
    }
    closedir(dp);
    return 0;
}
