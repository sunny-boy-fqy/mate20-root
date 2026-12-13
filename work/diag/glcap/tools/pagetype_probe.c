/* Does the discarded 32 KiB block merge with a neighbour into a higher order?
 *
 * /proc/pagetypeinfo reports free blocks per order per migratetype.  If the
 * order-3 count does not rise after the discard but the order-4 count does, the
 * block merged upward and an order-3 kmalloc-8k request would come from
 * elsewhere -- which would explain why the spray never lands on it.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <unistd.h>
int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    FILE *f = fopen("/proc/pagetypeinfo", "r");
    if (!f) { perror("pagetypeinfo"); return 1; }
    char line[512];
    while (fgets(line, sizeof line, f)) {
        /* keep the Free pages count table and the order header */
        if (line[0] == 'F' || line[0] == 'T' || line[0] == 'N' ||
            (line[0] == ' ' && line[1] == ' ' && line[2] >= '0' && line[2] <= '9'))
            printf("[pt] %s", line);
    }
    fclose(f);
    return 0;
}
