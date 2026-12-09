/* How much free memory is available at each order?  The reclaim needs an
 * order-4 (64 KiB) allocation to take a merged target block, so this decides
 * whether that is even possible on this boot.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <unistd.h>
int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    FILE *f = fopen("/proc/buddyinfo", "r");
    if (!f) { perror("buddyinfo"); return 1; }
    char line[512];
    while (fgets(line, sizeof line, f))
        printf("[bd] %s", line);
    fclose(f);
    /* Also show how many 64 KiB-aligned contiguous chunks we can get via mmap. */
    return 0;
}
