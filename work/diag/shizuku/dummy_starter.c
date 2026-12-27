/*
 * QEMU stand-in for Shizuku's libshizuku.so starter.
 *
 * It mirrors the parts of the real starter that Route A depends on:
 *   - uid must be 0 or 2000 (real: exit 6 otherwise)
 *   - --apk=<path> must be present and readable (real: exit 7 otherwise)
 *   - root branch prints "info: starter begin", "info: starting server...",
 *     forks, the parent prints "info: shizuku_server pid is %d" and
 *     "info: shizuku_starter exit with 0" and exits 0
 *   - the child does setsid()/chdir("/")/stdio -> /dev/null and stays alive
 *     (real: execs /system/bin/app_process ... ShizukuService)
 *
 * Differences are QEMU-only diagnostics: it prints its own credentials and
 * HKIP-triggering opens, and the server child writes a proof file plus a
 * /dev/console line so the host harness can verify it survived HKIP with a
 * non-zero pid.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/types.h>

static void dump_status(const char *who, const char *path)
{
    int fd = open(path, O_RDONLY);
    if (fd < 0) {
        printf("%s: open(%s) failed errno=%d\n", who, path, errno);
        return;
    }
    char buf[4096];
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0)
        return;
    buf[n] = 0;
    static const char *keys[] = {
        "Uid:", "Gid:", "Groups:", "CapInh:", "CapPrm:", "CapEff:",
        "CapBnd:", "CapAmb:", "NoNewPrivs:", "Seccomp:", "SigBlk:",
        "SigIgn:", "SigCgt:"
    };
    for (unsigned i = 0; i < sizeof(keys) / sizeof(keys[0]); i++) {
        char *p = strstr(buf, keys[i]);
        if (!p)
            continue;
        char *nl = strchr(p, '\n');
        int len = nl ? (int)(nl - p + 1) : (int)strlen(p);
        printf("%s: %.*s", who, len, p);
    }
    fflush(stdout);
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    /* QEMU harness only: report where fd1 points before switching stdout to
     * the serial console so the host log can see the starter's info lines. */
    char fd1path[256];
    ssize_t fdl = readlink("/proc/self/fd/1", fd1path, sizeof(fd1path) - 1);
    if (fdl < 0) {
        snprintf(fd1path, sizeof(fd1path), "(readlink errno=%d)", errno);
    } else {
        fd1path[fdl] = 0;
    }
    int con = open("/dev/console", O_WRONLY);
    if (con >= 0) {
        dup2(con, 1);
        dup2(con, 2);
        if (con > 2)
            close(con);
    }
    printf("info: inherited fd1=%s\n", fd1path);
    const char *apk = NULL;
    for (int i = 1; i < argc; i++) {
        if (strncmp(argv[i], "--apk=", 6) == 0) {
            apk = argv[i] + 6;
            printf("info: use apk path from argv\n");
            break;
        }
    }
    int uid = (int)getuid();
    if (uid != 0 && uid != 2000) {
        printf("fatal: run Shizuku from non root nor adb user (uid=%d).\n",
               uid);
        return 6;
    }
    if (!apk || !*apk) {
        printf("fatal: can't get path of manager\n");
        return 7;
    }
    printf("info: apk path is %s\n", apk);
    if (access(apk, R_OK) != 0) {
        printf("fatal: can't access manager %s errno=%d\n", apk, errno);
        return 7;
    }
    printf("info: starter begin\n");
    printf("info: uid=%d euid=%d gid=%d egid=%d pid=%d\n",
           (int)getuid(), (int)geteuid(), (int)getgid(), (int)getegid(),
           (int)getpid());
    {
        uid_t r = 0, e = 0, s = 0;
        gid_t gr = 0, ge = 0, gs = 0;
        if (getresuid(&r, &e, &s) == 0)
            printf("info: getresuid=%d,%d,%d\n", (int)r, (int)e, (int)s);
        if (getresgid(&gr, &ge, &gs) == 0)
            printf("info: getresgid=%d,%d,%d\n", (int)gr, (int)ge, (int)gs);
    }
    dump_status("info", "/proc/self/status");
    {
        int fd = open("/exploit", O_RDONLY);
        int e1 = errno;
        printf("info: hkip-open /exploit -> %d errno=%d\n", fd, e1);
        if (fd >= 0)
            close(fd);
        fd = open("/proc/self/stat", O_RDONLY);
        e1 = errno;
        printf("info: hkip-open /proc/self/stat -> %d errno=%d\n", fd, e1);
        if (fd >= 0)
            close(fd);
    }
    printf("info: starting server...\n");
    fflush(stdout);
    pid_t pid = fork();
    if (pid < 0) {
        printf("fatal: can't fork\n");
        return 4;
    }
    if (pid > 0) {
        printf("info: shizuku_server pid is %d\n", (int)pid);
        printf("info: shizuku_starter exit with 0\n");
        fflush(stdout);
        return 0;
    }
    /* server child: same stdio redirection as the real starter's child */
    setsid();
    if (chdir("/") != 0) { /* ignore */ }
    int dn = open("/dev/null", O_RDWR);
    if (dn >= 0) {
        dup2(dn, 0);
        dup2(dn, 1);
        dup2(dn, 2);
        if (dn > 2)
            close(dn);
    }
    /* From here on stdout is /dev/null: report through a proof file and
     * /dev/console so the host harness can see the server survived. */
    char report[8192];
    int rn = 0;
    rn += snprintf(report + rn, sizeof(report) - (size_t)rn,
                   "SERVER: pid=%d ppid=%d uid=%d euid=%d gid=%d egid=%d\n",
                   (int)getpid(), (int)getppid(), (int)getuid(),
                   (int)geteuid(), (int)getgid(), (int)getegid());
    {
        uid_t r = 0, e = 0, s = 0;
        gid_t gr = 0, ge = 0, gs = 0;
        if (getresuid(&r, &e, &s) == 0)
            rn += snprintf(report + rn, sizeof(report) - (size_t)rn,
                           "SERVER: getresuid=%d,%d,%d\n", (int)r, (int)e,
                           (int)s);
        if (getresgid(&gr, &ge, &gs) == 0)
            rn += snprintf(report + rn, sizeof(report) - (size_t)rn,
                           "SERVER: getresgid=%d,%d,%d\n", (int)gr, (int)ge,
                           (int)gs);
    }
    {
        int fd = open("/proc/self/status", O_RDONLY);
        if (fd >= 0) {
            char sb[4096];
            ssize_t n = read(fd, sb, sizeof(sb) - 1);
            close(fd);
            if (n > 0) {
                sb[n] = 0;
                static const char *keys[] = {
                    "Uid:", "Gid:", "CapInh:", "CapPrm:", "CapEff:",
                    "CapBnd:", "SigBlk:", "SigCgt:"
                };
                for (unsigned i = 0; i < sizeof(keys) / sizeof(keys[0]); i++) {
                    char *p = strstr(sb, keys[i]);
                    if (!p)
                        continue;
                    char *nl = strchr(p, '\n');
                    int len = nl ? (int)(nl - p + 1) : (int)strlen(p);
                    rn += snprintf(report + rn, sizeof(report) - (size_t)rn,
                                   "SERVER: %.*s", len, p);
                }
            }
        }
    }
    {
        int fd = open("/init", O_RDONLY);   /* root-owned: HKIP check */
        int e1 = errno;
        rn += snprintf(report + rn, sizeof(report) - (size_t)rn,
                       "SERVER: hkip-open /init -> %d errno=%d\n", fd, e1);
        if (fd >= 0)
            close(fd);
        fd = open("/proc/self/stat", O_RDONLY);
        e1 = errno;
        rn += snprintf(report + rn, sizeof(report) - (size_t)rn,
                       "SERVER: hkip-open /proc/self/stat -> %d errno=%d\n",
                       fd, e1);
        if (fd >= 0)
            close(fd);
    }
    rn += snprintf(report + rn, sizeof(report) - (size_t)rn,
                   "SERVER: alive after HKIP checks\n");
    {
        int fd = open("/tmp/shizuku-server-proof",
                      O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (fd >= 0) {
            ssize_t w = write(fd, report, (size_t)rn);
            close(fd);
            (void)w;
        }
    }
    {
        int fd = open("/dev/console", O_WRONLY);
        if (fd >= 0) {
            ssize_t w = write(fd, report, (size_t)rn);
            close(fd);
            (void)w;
        }
    }
    for (;;)
        pause();
    return 0;
}
