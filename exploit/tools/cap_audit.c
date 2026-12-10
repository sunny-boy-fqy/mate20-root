/* What capabilities does uid 2000 actually hold in this environment?
 *
 * Several ideas hinge on this: mounting a filesystem (CAP_SYS_ADMIN), mknod
 * (CAP_MKNOD), writing sysctls (CAP_SYS_ADMIN / CAP_NET_ADMIN depending), etc.
 * /proc/self/status exposes CapEff/CapPrm as hex masks, so read them directly
 * and decode the ones that matter.
 */
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("[ca] uid before = %d\n", getuid());
    if (setgid(2000) || setuid(2000)) { printf("[ca] setuid failed\n"); return 1; }
    printf("[ca] uid after  = %d euid=%d gid=%d\n", getuid(), geteuid(), getgid());

    FILE *f = fopen("/proc/self/status", "r");
    if (!f) { perror("status"); return 1; }
    char line[512];
    unsigned long long eff = 0, prm = 0, inh = 0;
    while (fgets(line, sizeof line, f)) {
        if (!strncmp(line, "CapEff:", 7)) sscanf(line + 7, "%llx", &eff);
        else if (!strncmp(line, "CapPrm:", 7)) sscanf(line + 7, "%llx", &prm);
        else if (!strncmp(line, "CapInh:", 7)) sscanf(line + 7, "%llx", &inh);
        else if (!strncmp(line, "NoNewPrivs:", 11)) printf("[ca] %s", line);
        else if (!strncmp(line, "Seccomp:", 8)) printf("[ca] %s", line);
    }
    fclose(f);
    printf("[ca] CapInh=%#llx CapPrm=%#llx CapEff=%#llx\n", inh, prm, eff);

    static const struct { int bit; const char *name; } caps[] = {
        {0,  "CAP_CHOWN"},        {1,  "CAP_DAC_OVERRIDE"},
        {2,  "CAP_DAC_READ_SEARCH"}, {3, "CAP_FOWNER"},
        {6,  "CAP_SETGID"},       {7,  "CAP_SETUID"},
        {16, "CAP_SYS_MODULE"},   {19, "CAP_SYS_PTRACE"},
        {21, "CAP_SYS_ADMIN"},    {22, "CAP_SYS_BOOT"},
        {23, "CAP_SYS_NICE"},     {24, "CAP_SYS_RESOURCE"},
        {27, "CAP_MKNOD"},        {34, "CAP_SYS_CHROOT"},
    };
    for (unsigned i = 0; i < sizeof caps / sizeof *caps; i++)
        printf("[ca] %-22s %s\n", caps[i].name,
               (eff >> caps[i].bit) & 1 ? "YES" : "no");
    return 0;
}
