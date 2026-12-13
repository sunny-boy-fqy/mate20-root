/* groom_probe -- can the mm_struct cache discard an empty slab WITHOUT the
 * root-only /sys/kernel/slab/CACHE/shrink lever?
 *
 * The device goal forbids that lever (mode 0200), so the reclaim has to come
 * from SLUB's own free path.
 *
 * Reading mm/slub.c of this build, the numbers that matter are:
 *
 *   set_cpu_partial(): size 896 (mm_struct) -> s->cpu_partial = 13
 *   put_cpu_partial(): page->pobjects accumulates page->objects - page->inuse,
 *                      i.e. ONE per slab that goes full -> partial
 *                      (inuse 36 -> 35), and the chain drains only when
 *                      "pobjects > s->cpu_partial" while a NEW slab is added.
 *
 * So a drain needs at least cpu_partial+1 = 14 slabs going full -> empty on the
 * SAME cpu.  thawing is what calls unfreeze_partials(), and that is where an
 * empty slab gets discard_slab()ed without consulting min_partial.
 *
 * Hence: allocate enough mms to fill >14 slabs, keep them all alive so every
 * slab is full, then free them all from one cpu.  Fork/exit is all it takes,
 * so this is unprivileged.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>

struct mi {
	long active, total, objper;
	long objs_partial, cpu_slabs;
};

static long read_sys(const char *name)
{
	char path[128], buf[64];
	int fd;
	ssize_t n;
	snprintf(path, sizeof(path), "/sys/kernel/slab/mm_struct/%s", name);
	fd = open(path, 0);
	if (fd < 0)
		return -1;
	n = read(fd, buf, sizeof(buf) - 1);
	close(fd);
	if (n <= 0)
		return -1;
	buf[n] = 0;
	return strtol(buf, NULL, 10);
}

static int read_mm(struct mi *o)
{
	FILE *f = fopen("/proc/slabinfo", "r");
	char line[512];
	if (!f)
		return -1;
	while (fgets(line, sizeof(line), f)) {
		if (strncmp(line, "mm_struct ", 10) == 0) {
			char name[64];
			long act, tot;
			int sz, op, pp;
			if (sscanf(line, "%63s %ld %ld %d %d %d", name, &act, &tot,
				   &sz, &op, &pp) >= 6) {
				o->active = act;
				o->total = tot;
				o->objper = op;
				o->objs_partial = read_sys("objects_partial");
				o->cpu_slabs = read_sys("cpu_slabs");
				fclose(f);
				return 0;
			}
		}
	}
	fclose(f);
	return -1;
}

static void show(const char *tag)
{
	struct mi m;
	if (read_mm(&m) != 0) {
		printf("[gp] %-26s <slabinfo unreadable>\n", tag);
		return;
	}
	printf("[gp] %-26s slabs=%-3ld active=%-5ld partial_objs=%-5ld cpu_slabs=%ld\n",
	       tag, m.objper ? m.total / m.objper : -1, m.active, m.objs_partial,
	       m.cpu_slabs);
	fflush(stdout);
}

#define MAXKIDS 2048
static pid_t kids[MAXKIDS];
static int nkids;

static int spawn(int n)
{
	int made = 0;
	for (int i = 0; i < n && nkids < MAXKIDS; i++) {
		pid_t p = fork();
		if (p == 0) {
			prctl(PR_SET_PDEATHSIG, SIGKILL);
			pause();
			_exit(0);
		}
		if (p > 0) {
			kids[nkids++] = p;
			made++;
		}
	}
	return made;
}

static void reap_all(void)
{
	for (int i = 0; i < nkids; i++)
		kill(kids[i], SIGKILL);
	for (int i = 0; i < nkids; i++) {
		int st;
		waitpid(kids[i], &st, 0);
	}
	nkids = 0;
}

int main(void)
{
	setvbuf(stdout, NULL, _IONBF, 0);
	printf("[gp] start pid=%d uid=%d\n", (int)getpid(), (int)getuid());

	/* Every fork inherits this mask, so both the allocation and the exit run
	 * on cpu 2 -- the per-CPU partial chain is per cpu. */
	cpu_set_t set;
	CPU_ZERO(&set);
	CPU_SET(2, &set);
	if (sched_setaffinity(0, sizeof(set), &set) == 0)
		printf("[gp] pinned to cpu 2 (inherited by every child)\n");

	struct rlimit rl = { 4096, 4096 };
	setrlimit(RLIMIT_NPROC, &rl);

	show("baseline");

	/* 36 objects per slab; >14 full slabs means >504 live mms. */
	printf("[gp] fork 800\n");
	int made = spawn(800);
	printf("[gp] forked %d\n", made);
	usleep(600000);
	show("after fork 800");
	reap_all();
	usleep(400000);
	show("after kill 800 (NO shrink)");

	/* A second wave, in case the first only just reached the threshold. */
	printf("[gp] fork 800 again\n");
	spawn(800);
	usleep(600000);
	show("after fork 800 #2");
	reap_all();
	usleep(400000);
	show("after kill 800 #2");

	/* Then keep the chain turning: small batches so a new slab keeps being
	 * pushed onto the (now empty) per-cpu chain. */
	for (int r = 0; r < 5; r++) {
		char tag[64];
		spawn(300);
		usleep(200000);
		reap_all();
		usleep(250000);
		snprintf(tag, sizeof(tag), "wave %d", r);
		show(tag);
	}

	show("final");
	printf("[gp] done\n");
	return 0;
}
