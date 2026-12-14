/*
 * Minimal PID 1 for booting the HMA-AL00 vendor kernel under QEMU.
 *
 * The target kernel has no CONFIG_DEVTMPFS and no VIRTIO, so this initramfs
 * carries a static /dev and this binary does its own mounts.  Everything is
 * written to the PL011 console so a host-side harness can scrape it.
 *
 * Build: aarch64-linux-gcc -static -O2 -o init init.c
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>

static void banner(const char *s)
{
    printf("\n===== %s =====\n", s);
    fflush(stdout);
}

/* Read a whole (small) file and print it. */
static void cat(const char *path)
{
    char buf[4096];
    int fd = open(path, O_RDONLY);
    if (fd < 0) {
        printf("  <%s>: %s\n", path, strerror(errno));
        return;
    }
    ssize_t n;
    while ((n = read(fd, buf, sizeof(buf) - 1)) > 0) {
        buf[n] = 0;
        fputs(buf, stdout);
    }
    close(fd);
}

/* Print only lines starting with `prefix` from a file. */
static void grep_prefixed(const char *path, const char *prefix)
{
    FILE *f = fopen(path, "r");
    if (!f) {
        printf("  <%s>: %s\n", path, strerror(errno));
        return;
    }
    char line[512];
    size_t plen = strlen(prefix);
    while (fgets(line, sizeof(line), f)) {
        if (strncmp(line, prefix, plen) == 0)
            fputs(line, stdout);
    }
    fclose(f);
}

/*
 * PID 1 output.  The vendor kernel prints "unable to open an initial console"
 * and leaves fds 0/1/2 closed (there is no VT and no devtmpfs here), so any
 * printf() from PID 1 goes nowhere.  Attach the PL011 tty ourselves before the
 * first line of output.  Note: a raw MMIO poke from EL0 faults, so this must
 * go through the device node, not the UART registers.
 */
static void attach_console(void)
{
    int fd = open("/dev/ttyAMA0", O_RDWR | O_NOCTTY);
    if (fd < 0)
        fd = open("/dev/console", O_RDWR | O_NOCTTY);
    if (fd < 0)
        return;
    dup2(fd, 0);
    dup2(fd, 1);
    dup2(fd, 2);
    if (fd > 2)
        close(fd);
    setvbuf(stdout, NULL, _IONBF, 0);
}


/*
 * Harness control from the kernel command line, so the exploit can be driven
 * without rebuilding the initramfs:
 *   glargs=a,b,c   -> argv[1..] for /exploit
 *   gldebug=1      -> export GEOM_DEBUG=1
 */
static int cmdline_has(const char *key)
{
    int fd = open("/proc/cmdline", O_RDONLY);
    if (fd < 0)
        return 0;
    char buf[1024];
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0)
        return 0;
    buf[n] = 0;
    return strstr(buf, key) != NULL;
}

/* Copy the glargs= value into `out`, NUL-separating fields; returns count. */
static int glargs_split(char **argv, int max)
{
    int fd = open("/proc/cmdline", O_RDONLY);
    if (fd < 0)
        return 0;
    /* static: the argv[] we hand to execve() points into this buffer, so it
     * must outlive this function.  A stack buffer here silently passes garbage
     * arguments (the pointers dangle the moment we return). */
    static char buf[1024];
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0)
        return 0;
    buf[n] = 0;

    char *p = strstr(buf, "glargs=");
    if (!p)
        return 0;
    p += 7;
    int argc = 0;
    while (*p && *p != ' ' && *p != '\n' && argc < max) {
        /* stop at a following "name=value" kernel parameter, which glargs
         * must not swallow (e.g. "glargs=trigger gldebug=1") */
        char *save = NULL;
        for (char *q = p; *q && *q != ' ' && *q != '\n' && *q != ','; q++) {
            if (*q == '=' && q != p) { save = q; break; }
        }
        (void)save;
        argv[argc++] = p;
        while (*p && *p != ',' && *p != ' ' && *p != '\n')
            p++;
        if (*p == ',') {
            *p++ = 0;
        } else if (*p == ' ') {
            *p = 0;
            break;
        } else if (*p == '\n' || *p == '\r') {
            /* glargs is usually the LAST kernel parameter, so the final token
             * ends at the newline.  Without this the last argv entry keeps the
             * trailing "\n" (argv[3] == "--s2\n") and strcmp() silently fails. */
            *p = 0;
            break;
        } else if (*p) {
            break;
        }
        /* stop if the next token looks like another kernel parameter */
        {
            char *q = p;
            while (*q && *q != ' ' && *q != ',') {
                if (*q == '=') { p = q; goto done; }
                q++;
            }
        }
    }
done:
    return argc;
}

int main(void)
{
    attach_console();
    printf("\n[[qemu-init] PID 1 alive]\n");

    /* ---- basic filesystems ---- */
    mkdir("/proc", 0555);
    mkdir("/sys", 0555);
    mkdir("/tmp", 0666);
    mkdir("/dev", 0755);

    mount("proc", "/proc", "proc", 0, NULL);
    mount("sysfs", "/sys", "sysfs", 0, NULL);
    /* Stand-in for the device's external symbol source: /proc/kallsyms is
     * readable here (root, kptr_restrict=0) but NOT on the device, so the
     * harness exports exactly the five symbols the device build needs, and the
     * device build is compiled with -DGL_NO_KALLSYMS to prove it reads nothing
     * else. */
    {
        static const char *want[] = {
            "random_table", "empty_zero_page", "init_cred",
            "hkip_uid_root_bits", "hkip_gid_root_bits", NULL
        };
        FILE *in = fopen("/proc/kallsyms", "r");
        if (in) {
            FILE *out = fopen("/syms.txt", "w");
            char line[256];
            if (out) {
                while (fgets(line, sizeof(line), in)) {
                    char sym[160], type;
                    unsigned long long addr;
                    int i;
                    if (sscanf(line, "%llx %c %159s", &addr, &type, sym) != 3)
                        continue;
                    for (i = 0; want[i]; i++)
                        if (!strcmp(sym, want[i]))
                            fputs(line, out);
                }
                fclose(out);
                chmod("/syms.txt", 0644);
            }
            fclose(in);
        }
    }
    mount("tmpfs", "/tmp", "tmpfs", 0, NULL);

    printf("\n\n");
    banner("HMA-AL00 vendor kernel under QEMU");
    cat("/proc/version");
    printf("\n--- cmdline ---\n");
    cat("/proc/cmdline");

    printf("\n--- cpu count ---\n");
    grep_prefixed("/proc/cpuinfo", "processor");

    printf("\n--- GhostLock prerequisites (from built-in config) ---\n");
    /* /proc/config.gz is a gzip blob; dumping it into the serial log floods
     * the log with binary noise (the kernel config is already extracted to
     * work/dev/device-info/config.txt).  Only note its presence. */
    printf("[init] /proc/config.gz present=%d\n", access("/proc/config.gz", R_OK) == 0);

    printf("\n--- hw_futex_pi_enabled ---\n");
    cat("/proc/sys/kernel/hw_futex_pi_enabled");

    printf("\n--- identity / creds ---\n");
    printf("  uid=%d euid=%d gid=%d\n", getuid(), geteuid(), getgid());

    banner("READY - entering exploit harness");

    /*
     * Run the exploit binary if it is present.  It prints its own progress and
     * exits non-zero on failure; we report the status either way so the host
     * harness can distinguish "kernel panic" from "exploit said no".
     */
    if (access("/exploit", X_OK) == 0) {
        pid_t p = fork();
        if (p == 0) {
            {
                extern char **environ;
                char *av[16];
                int ac = 0;
                av[ac++] = "/exploit";
                ac += glargs_split(&av[ac], (int)(sizeof(av) / sizeof(av[0])) - 2);
                av[ac] = NULL;
                if (cmdline_has("gldebug=1"))
                    setenv("GEOM_DEBUG", "1", 1);
                printf("  exec /exploit argc=%d args:", ac);
                for (int i = 0; i < ac; i++)
                    printf(" [%s]", av[i]);
                printf("\n");
                execve("/exploit", av, environ);
            }
            printf("  exec /exploit failed: %s\n", strerror(errno));
            _exit(127);
        }
        int st = 0;
        waitpid(p, &st, 0);
        printf("\n===== exploit exited: status=%d %s =====\n", st,
               WIFEXITED(st) ? "exited" : (WIFSIGNALED(st) ? "signaled" : "?"));
        if (WIFSIGNALED(st))
            printf("  signal=%d\n", WTERMSIG(st));
        printf("  after-exploit uid=%d euid=%d\n", getuid(), geteuid());
    } else {
        printf("  /exploit not present in this initramfs\n");
    }

    banner("DONE - halting");
    sync();
    reboot(RB_POWER_OFF);
    for (;;)
        pause();
    return 0;
}