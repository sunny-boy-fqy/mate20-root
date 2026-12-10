/* Verify which symbol names /proc/kallsyms actually exposes to this uid, and
 * whether reading values of exported variables works. */
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("[kc] uid=%d\n", getuid());
    const char *want[] = {"init_task", "panic_timeout", "linux_banner",
                          "_stext", "init_cred", "init_nsproxy"};
    FILE *f = fopen("/proc/kallsyms", "r");
    if (!f) { perror("kallsyms"); return 1; }
    char line[512], type, sym[256];
    unsigned long long addr;
    int n = 0;
    while (fgets(line, sizeof line, f) && n < 40) {
        if (sscanf(line, "%llx %c %255s", &addr, &type, sym) != 3) continue;
        for (unsigned i = 0; i < sizeof want / sizeof *want; i++) {
            if (!strcmp(sym, want[i])) {
                printf("[kc] %-16s %c %#llx\n", sym, type, addr);
                n++;
            }
        }
    }
    fclose(f);
    printf("[kc] matched %d of %u wanted\n", n, (unsigned)(sizeof want / sizeof *want));
    return 0;
}
