/* Minimal, self-contained probe of the fdleak stack-trace ioctl.
 * Enables the PIPE watchpoint for our own pid, allocates one pipe, reads the
 * saved kernel stack trace, then disables the watchpoint.  Writes nothing. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

#define FDLEAK_MAGIC 0x5366FEFA
#define FDLEAK_ENABLE_WATCH  _IO(0xAC, 1)
#define FDLEAK_DISABLE_WATCH _IO(0xAC, 2)
#define FDLEAK_GET_STACK     _IO(0xAC, 3)
#define MAX_PROBE_COUNT 3
#define MAX_STACK_TRACE_COUNT 20
#define DEPTH 64
#define NAMELEN 256

struct fdleak_op { int magic, pid, wp_mask; };
struct stack_item { unsigned long long stack[DEPTH]; };
struct fdleak_stackinfo {
	int magic, pid, wpid, is_32bit, probe_cnt;
	char wp_name[NAMELEN];
	int hit_cnt[MAX_PROBE_COUNT][MAX_STACK_TRACE_COUNT];
	int diff_cnt[MAX_PROBE_COUNT];
	struct stack_item list[MAX_PROBE_COUNT][MAX_STACK_TRACE_COUNT];
};

int main(void)
{
	setvbuf(stdout, NULL, _IONBF, 0);
	int fd = open("/dev/hwlog_exception", O_WRONLY | O_CLOEXEC);
	printf("[fd] open=%d errno=%d uid=%d\n", fd, errno, (int)getuid());
	if (fd < 0) return 1;

	struct fdleak_op op = { FDLEAK_MAGIC, (int)getpid(), 1 << 5 };
	int r = ioctl(fd, FDLEAK_ENABLE_WATCH, &op);
	printf("[fd] enable=%d errno=%d\n", r, errno);

	int p[2];
	if (pipe(p) == 0) { close(p[0]); close(p[1]); }

	struct fdleak_stackinfo *info = calloc(1, sizeof(*info));
	if (!info) return 1;
	info->magic = FDLEAK_MAGIC;
	info->pid = op.pid;
	info->wpid = 5;			/* FDLEAK_WP_PIPE */
	r = ioctl(fd, FDLEAK_GET_STACK, info);
	printf("[fd] get=%d errno=%d probes=%d name='%s'\n", r, errno,
	       info->probe_cnt, info->wp_name);

	int total = 0;
	for (int pr = 0; pr < info->probe_cnt && pr < MAX_PROBE_COUNT; pr++) {
		printf("[fd] probe %d: distinct=%d\n", pr, info->diff_cnt[pr]);
		for (int t = 0; t < info->diff_cnt[pr] && t < MAX_STACK_TRACE_COUNT; t++)
			for (int d = 0; d < DEPTH; d++) {
				unsigned long long a = info->list[pr][t].stack[d];
				if (!a) break;
				printf("[fd]   p%d t%d d%d %#llx\n", pr, t, d, a);
				total++;
			}
	}
	printf("[fd] done addresses=%d\n", total);
	ioctl(fd, FDLEAK_DISABLE_WATCH, &op);
	close(fd);
	return 0;
}
