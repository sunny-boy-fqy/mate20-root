#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#ifndef SCHED_FLAG_RESET_ON_FORK
#define SCHED_FLAG_RESET_ON_FORK 0x01
#endif

struct sched_attr {
	uint32_t size;
	uint32_t sched_policy;
	uint64_t sched_flags;
	int32_t sched_nice;
	uint32_t sched_priority;
	uint64_t sched_runtime;
	uint64_t sched_deadline;
	uint64_t sched_period;
};

struct st_info {
	char state;
	uint64_t sigpnd, shdpnd, vol, nv;
};

static int parse_status(const char *buf, struct st_info *si)
{
	unsigned got = 0;
	struct st_info t;
	memset(&t, 0, sizeof(t));
	t.state = '?';
	const char *p = buf;
	while (p && *p) {
		if (!strncmp(p, "State:", 6)) {
			const char *q = p + 6;
			while (*q == ' ' || *q == '\t')
				q++;
			t.state = *q;
			got |= 1u;
		} else if (!strncmp(p, "SigPnd:", 7)) {
			t.sigpnd = strtoull(p + 7, NULL, 16);
			got |= 2u;
		} else if (!strncmp(p, "ShdPnd:", 7)) {
			t.shdpnd = strtoull(p + 7, NULL, 16);
			got |= 4u;
		} else if (!strncmp(p, "voluntary_ctxt_switches:", 24)) {
			t.vol = strtoull(p + 24, NULL, 10);
			got |= 8u;
		} else if (!strncmp(p, "nonvoluntary_ctxt_switches:", 27)) {
			t.nv = strtoull(p + 27, NULL, 10);
			got |= 16u;
		}
		const char *nl = strchr(p, '\n');
		if (!nl)
			break;
		p = nl + 1;
	}
	if (got != 31u)
		return -1;
	*si = t;
	return 0;
}

static int read_status_fd(int fd, struct st_info *si, int mode)
{
	char buf[4096];
	ssize_t n;
	if (mode == 0) {
		n = pread(fd, buf, sizeof(buf) - 1, 0);
	} else {
		if (lseek(fd, 0, SEEK_SET) < 0)
			return -1;
		n = read(fd, buf, sizeof(buf) - 1);
	}
	if (n <= 0)
		return -1;
	buf[n] = 0;
	return parse_status(buf, si);
}

static int open_status(int tid)
{
	char path[128];
	snprintf(path, sizeof(path), "/proc/self/task/%d/status", tid);
	return open(path, O_RDONLY | O_CLOEXEC);
}

static int get_attr(int tid, struct sched_attr *a)
{
	memset(a, 0, sizeof(*a));
	a->size = sizeof(*a);
	return (int)syscall(SYS_sched_getattr, tid, a, sizeof(*a), 0);
}

static int set_attr(int tid, uint32_t policy, int32_t nice, uint64_t flags)
{
	struct sched_attr a;
	memset(&a, 0, sizeof(a));
	a.size = sizeof(a);
	a.sched_policy = policy;
	a.sched_flags = flags;
	a.sched_nice = nice;
	a.sched_priority = 0;
	return (int)syscall(SYS_sched_setattr, tid, &a, 0);
}

static uint64_t mono_ms(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000ull + (uint64_t)ts.tv_nsec / 1000000ull;
}

static int wait_flag(volatile int *v, int want, uint64_t timeout_ms)
{
	uint64_t dl = mono_ms() + timeout_ms;
	while (__atomic_load_n(v, __ATOMIC_ACQUIRE) != want) {
		if (mono_ms() >= dl)
			return -1;
		usleep(1000);
	}
	return 0;
}

/* ---- sleeping sibling ---- */
static volatile int sl_ready, sl_stop, sl_tid;
static void *sleep_thread(void *arg)
{
	(void)arg;
	sigset_t all;
	sigfillset(&all);
	if (pthread_sigmask(SIG_BLOCK, &all, NULL) != 0)
		return NULL;
	sl_tid = (int)syscall(SYS_gettid);
	__atomic_store_n(&sl_ready, 1, __ATOMIC_RELEASE);
	while (!__atomic_load_n(&sl_stop, __ATOMIC_ACQUIRE))
		usleep(20000);
	return NULL;
}

/* ---- running spinner sibling ---- */
static volatile int rs_ready, rs_stop, rs_tid, rs_cpu;
static void *spin_thread(void *arg)
{
	(void)arg;
	sigset_t all;
	sigfillset(&all);
	if (pthread_sigmask(SIG_BLOCK, &all, NULL) != 0)
		return NULL;
	cpu_set_t one;
	CPU_ZERO(&one);
	CPU_SET(rs_cpu, &one);
	if (sched_setaffinity(0, sizeof(one), &one) != 0)
		return NULL;
	rs_tid = (int)syscall(SYS_gettid);
	__atomic_store_n(&rs_ready, 1, __ATOMIC_RELEASE);
	while (!__atomic_load_n(&rs_stop, __ATOMIC_ACQUIRE))
		__asm__ __volatile__("yield" ::: "memory");
	return NULL;
}

static int affinity_exact_singleton(int tid, int cpu)
{
	cpu_set_t one, back;
	CPU_ZERO(&one);
	CPU_ZERO(&back);
	CPU_SET(cpu, &one);
	if (sched_setaffinity(tid, sizeof(one), &one) != 0)
		return -1;
	if (syscall(SYS_sched_getaffinity, tid, sizeof(back), &back) < 0)
		return -1;
	if (CPU_COUNT(&back) != 1 || !CPU_ISSET(cpu, &back))
		return -1;
	return 0;
}

int main(void)
{
	setvbuf(stdout, NULL, _IONBF, 0);
	struct rlimit nl;
	if (getrlimit(RLIMIT_NICE, &nl) != 0) {
		printf("WAITERPRECHECK ok=0 reason=getrlimit_nice errno=%d\n", errno);
		return 1;
	}
	unsigned long long nice_cur = (unsigned long long)(nl.rlim_cur == RLIM_INFINITY ? ~0ull : nl.rlim_cur);
	unsigned long long nice_max = (unsigned long long)(nl.rlim_max == RLIM_INFINITY ? ~0ull : nl.rlim_max);
	if (nl.rlim_cur != RLIM_INFINITY && nl.rlim_cur < 40) {
		printf("WAITERPRECHECK ok=0 reason=rlimit_nice_cur_%llu_lt_40 cur=%llu max=%llu\n",
		       nice_cur, nice_cur, nice_max);
		return 1;
	}

	cpu_set_t orig;
	CPU_ZERO(&orig);
	if (sched_getaffinity(0, sizeof(orig), &orig) != 0) {
		printf("WAITERPRECHECK ok=0 reason=sched_getaffinity_orig errno=%d\n", errno);
		return 1;
	}
	int ncpu = CPU_COUNT(&orig);
	if (ncpu < 3) {
		printf("WAITERPRECHECK ok=0 reason=only_%d_cpus (need >=3)\n", ncpu);
		return 1;
	}

	/* Mirror the real path: cache original mask, then pin main to CPU2. */
	int main_cpu = 2;
	if (main_cpu >= CPU_SETSIZE || !CPU_ISSET(main_cpu, &orig))
		main_cpu = sched_getcpu();
	cpu_set_t one;
	CPU_ZERO(&one);
	CPU_SET(main_cpu, &one);
	if (sched_setaffinity(0, sizeof(one), &one) != 0) {
		printf("WAITERPRECHECK ok=0 reason=pin_main_cpu%d errno=%d\n", main_cpu, errno);
		return 1;
	}
	if (sched_getcpu() != main_cpu || affinity_exact_singleton(0, main_cpu) != 0) {
		cpu_set_t dbg;
		CPU_ZERO(&dbg);
		long dr = syscall(SYS_sched_getaffinity, 0, sizeof(dbg), &dbg);
		int de = errno;
		char bits[256]; int bp = 0;
		for (int c = 0; c < 32 && bp < (int)sizeof(bits) - 8; c++)
			if (CPU_ISSET(c, &dbg))
				bp += snprintf(bits + bp, sizeof(bits) - (size_t)bp, "%d,", c);
		bits[bp] = 0;
		printf("WAITERPRECHECK ok=0 reason=main_cpu_readback want=%d got=%d dr=%ld de=%d count=%d bits=%s\n",
		       main_cpu, sched_getcpu(), dr, de, CPU_COUNT(&dbg), bits);
		return 1;
	}
	int waiter_cpu = -1, park_cpu = -1;

	/* --- sleeping sibling: status/affinity/nice/policy/counters --- */
	pthread_t sl;
	if (pthread_create(&sl, NULL, sleep_thread, NULL) != 0 ||
	    wait_flag(&sl_ready, 1, 2000) != 0 || sl_tid <= 0) {
		printf("WAITERPRECHECK ok=0 reason=sleep_thread_start\n");
		return 1;
	}
	int sfd = open_status(sl_tid);
	if (sfd < 0) {
		printf("WAITERPRECHECK ok=0 reason=status_open errno=%d\n", errno);
		return 1;
	}
	struct st_info st;
	uint64_t dl = mono_ms() + 1000;
	int got_s = 0;
	while (mono_ms() < dl) {
		if (read_status_fd(sfd, &st, 0) == 0 && st.state == 'S') {
			got_s = 1;
			break;
		}
		usleep(1000);
	}
	if (!got_s || st.sigpnd != 0 || st.shdpnd != 0) {
		printf("WAITERPRECHECK ok=0 reason=sleep_baseline state=%c sigpnd=%#llx shdpnd=%#llx\n",
		       st.state, (unsigned long long)st.sigpnd,
		       (unsigned long long)st.shdpnd);
		return 1;
	}
	struct st_info st2;
	if (read_status_fd(sfd, &st2, 1) != 0 || st2.state != 'S') {
		printf("WAITERPRECHECK ok=0 reason=status_lseek_read\n");
		return 1;
	}
	unsigned long long sl_vol0 = st.vol, sl_nv0 = st.nv;

	/* Select two exact-singleton CPUs (skip core_ctl-expanded 6/7). */
	for (int c = CPU_SETSIZE - 1; c >= 0; --c) {
		if (c == main_cpu || !CPU_ISSET(c, &orig))
			continue;
		if (affinity_exact_singleton(sl_tid, c) != 0)
			continue;
		if (waiter_cpu < 0)
			waiter_cpu = c;
		else {
			park_cpu = c;
			break;
		}
	}
	if (waiter_cpu < 0 || park_cpu < 0 ||
	    affinity_exact_singleton(sl_tid, waiter_cpu) != 0) {
		printf("WAITERPRECHECK ok=0 reason=select_exact_singleton_cpus main_cpu=%d waiter=%d park=%d\n",
		       main_cpu, waiter_cpu, park_cpu);
		return 1;
	}
	printf("WAITERPRECHECK affinity_sel: main_cpu=%d main_mask=exact waiter_cpu=%d park_cpu=%d waiter_mask=exact park_mask=exact\n",
	       main_cpu, waiter_cpu, park_cpu);
	if (setpriority(PRIO_PROCESS, (id_t)sl_tid, -20) != 0) {
		printf("WAITERPRECHECK ok=0 reason=setpriority_-20 errno=%d\n", errno);
		return 1;
	}
	struct sched_attr a0, a1;
	if (get_attr(sl_tid, &a0) != 0) {
		printf("WAITERPRECHECK ok=0 reason=sched_getattr_sleep errno=%d\n", errno);
		return 1;
	}
	if (a0.sched_nice != -20 ||
	    (a0.sched_policy != SCHED_OTHER && a0.sched_policy != SCHED_BATCH)) {
		printf("WAITERPRECHECK ok=0 reason=sleep_attr_bad policy=%u nice=%d\n",
		       a0.sched_policy, a0.sched_nice);
		return 1;
	}
	uint32_t p0 = a0.sched_policy;
	uint32_t p1 = (p0 == SCHED_OTHER) ? SCHED_BATCH : SCHED_OTHER;
	if (set_attr(sl_tid, p1, -20, a0.sched_flags & 1) != 0 ||
	    get_attr(sl_tid, &a1) != 0 ||
	    a1.sched_policy != p1 || a1.sched_nice != -20) {
		printf("WAITERPRECHECK ok=0 reason=sleep_policy_%u_to_%u errno=%d got_policy=%u got_nice=%d\n",
		       p0, p1, errno, a1.sched_policy, a1.sched_nice);
		return 1;
	}
	if (set_attr(sl_tid, p0, -20, a1.sched_flags & 1) != 0 ||
	    get_attr(sl_tid, &a1) != 0 ||
	    a1.sched_policy != p0 || a1.sched_nice != -20) {
		printf("WAITERPRECHECK ok=0 reason=sleep_policy_%u_to_%u errno=%d got_policy=%u got_nice=%d\n",
		       p1, p0, errno, a1.sched_policy, a1.sched_nice);
		return 1;
	}
	if (read_status_fd(sfd, &st2, 0) != 0 || st2.state != 'S' ||
	    st2.sigpnd != 0 || st2.shdpnd != 0 ||
	    st2.vol != sl_vol0 || st2.nv != sl_nv0) {
		printf("WAITERPRECHECK ok=0 reason=sleep_post_status state=%c vol=%llu->%llu nv=%llu->%llu\n",
		       st2.state, sl_vol0, (unsigned long long)st2.vol,
		       sl_nv0, (unsigned long long)st2.nv);
		return 1;
	}
	printf("WAITERPRECHECK sleep: state=S sigpnd=0 shdpnd=0 vol=%llu nv=%llu "
	       "policy=%u->%u->%u nice=-20 affinity=ok status_pread=ok status_seek=ok\n",
	       (unsigned long long)st.vol, (unsigned long long)st.nv,
	       p0, p1, p0);
	(void)setpriority(PRIO_PROCESS, (id_t)sl_tid, 0);
	__atomic_store_n(&sl_stop, 1, __ATOMIC_RELEASE);
	(void)sfd;

	/* --- running spinner sibling on another allowed CPU: remote fair policy
	 * toggle OTHER<->BATCH with same nice 0, no walk (pi_blocked_on=NULL) --- */
	rs_cpu = park_cpu;
	rs_ready = rs_stop = rs_tid = 0;
	pthread_t rs;
	if (pthread_create(&rs, NULL, spin_thread, NULL) != 0 ||
	    wait_flag(&rs_ready, 1, 2000) != 0 || rs_tid <= 0) {
		printf("WAITERPRECHECK ok=0 reason=spin_thread_start (cpu=%d)\n", rs_cpu);
		return 1;
	}
	if (affinity_exact_singleton(rs_tid, rs_cpu) != 0) {
		cpu_set_t dbg; CPU_ZERO(&dbg);
		long dr = syscall(SYS_sched_getaffinity, rs_tid, sizeof(dbg), &dbg);
		int de = errno;
		char bits[256]; int bp = 0;
		for (int c = 0; c < 32 && bp < (int)sizeof(bits) - 8; c++)
			if (CPU_ISSET(c, &dbg))
				bp += snprintf(bits + bp, sizeof(bits) - (size_t)bp, "%d,", c);
		bits[bp] = 0;
		cpu_set_t one2; CPU_ZERO(&one2); CPU_SET(rs_cpu, &one2);
		errno = 0; int sr2 = sched_setaffinity(rs_tid, sizeof(one2), &one2);
		int se2 = errno;
		printf("WAITERPRECHECK ok=0 reason=spin_affinity cpu=%d tid=%d sr2=%d se2=%d dr=%ld de=%d count=%d bits=%s\n",
		       rs_cpu, rs_tid, sr2, se2, dr, de, CPU_COUNT(&dbg), bits);
		return 1;
	}
	struct sched_attr r0, r1;
	if (get_attr(rs_tid, &r0) != 0) {
		printf("WAITERPRECHECK ok=0 reason=spin_getattr errno=%d\n", errno);
		return 1;
	}
	if (r0.sched_nice != 0 ||
	    (r0.sched_policy != SCHED_OTHER && r0.sched_policy != SCHED_BATCH)) {
		printf("WAITERPRECHECK ok=0 reason=spin_attr_bad policy=%u nice=%d\n",
		       r0.sched_policy, r0.sched_nice);
		return 1;
	}
	uint32_t rp0 = r0.sched_policy;
	uint32_t rp1 = (rp0 == SCHED_OTHER) ? SCHED_BATCH : SCHED_OTHER;
	if (set_attr(rs_tid, rp1, 0, r0.sched_flags & 1) != 0 ||
	    get_attr(rs_tid, &r1) != 0 ||
	    r1.sched_policy != rp1 || r1.sched_nice != 0) {
		printf("WAITERPRECHECK ok=0 reason=spin_policy_%u_to_%u errno=%d got_policy=%u got_nice=%d\n",
		       rp0, rp1, errno, r1.sched_policy, r1.sched_nice);
		return 1;
	}
	if (set_attr(rs_tid, rp0, 0, r1.sched_flags & 1) != 0 ||
	    get_attr(rs_tid, &r1) != 0 ||
	    r1.sched_policy != rp0 || r1.sched_nice != 0) {
		printf("WAITERPRECHECK ok=0 reason=spin_policy_%u_to_%u errno=%d got_policy=%u got_nice=%d\n",
		       rp1, rp0, errno, r1.sched_policy, r1.sched_nice);
		return 1;
	}
	__atomic_store_n(&rs_stop, 1, __ATOMIC_RELEASE);
	printf("WAITERPRECHECK running: cpu=%d policy=%u->%u->%u nice=0 remote_ok=1\n",
	       rs_cpu, rp0, rp1, rp0);
	pthread_join(rs, NULL);
	pthread_join(sl, NULL);
	printf("WAITERPRECHECK ok=1 rlimit_nice=%llu/%llu cpus=%d main_cpu=%d "
	       "waiter_cpu=%d park_cpu=%d sleep_policy=%u->%u->%u sleep_nice=-20 "
	       "running_policy=%u->%u->%u status=stateS,sig0,pending0,pread,seek "
	       "affinity=ok masks=main:exact,waiter:exact,park:exact\n",
	       nice_cur, nice_max, ncpu, main_cpu, waiter_cpu, park_cpu,
	       p0, p1, p0, rp0, rp1, rp0);
	return 0;
}
