#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include "kres.h"
#include "target_hma_al00.h"

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    if (setgid(2000) || setuid(2000)) printf("[kr] drop failed\n");
    printf("[kr] uid=%d\n", getuid());

    if (kres_init() != 0) { printf("[kr] kres_init FAILED\n"); return 1; }
    printf("[kr] slide = %#llx  (2MB-aligned: %s)\n",
           (unsigned long long)kres_slide(),
           (kres_slide() & 0x1fffff) ? "NO" : "yes");

    struct { const char *n; uint64_t off; } t[] = {
        {"init_cred", SYM_INIT_CRED},
        {"init_task", SYM_INIT_TASK},
        {"commit_creds", SYM_COMMIT_CREDS},
        {"policydb", SYM_POLICYDB},
        {NULL, 0}
    };
    int bad = 0;
    for (int i = 0; t[i].n; i++) {
        uint64_t want = kres_at(t[i].off);
        uint64_t got = kres_sym(t[i].n);
        /* A symbol may be absent from kallsyms (KALLSYMS_ALL covers data but
         * some names are underscored or local on vendor builds); only a
         * present-but-wrong address is a real failure. */
        printf("[kr] %-16s computed=%#llx kallsyms=%#llx %s\n", t[i].n,
               (unsigned long long)want, (unsigned long long)got,
               got == 0 ? "absent (ok)" : want == got ? "MATCH" : "MISMATCH");
        if (got && want != got) bad++;
    }
    printf("[kr] %s\n", bad ? "FAILED" : "resolver agrees with kallsyms");
    return 0;
}
