/* Read-only geometry probe: print the slab geometry of the caches the
 * cross-cache plan depends on, plus the linear-map base if the kernel
 * announces it (QEMU only; the device denies /dev/kmsg).
 *
 * Run as PID 1 in the QEMU guest (guest is root), so /proc/slabinfo is
 * readable and gives ground truth for:
 *   - :A-0000896 (mm_struct, SLAB_ACCOUNT) : order / objects per slab
 *   - :A-0001024 (kmalloc-1k, GFP_KERNEL_ACCOUNT) : same order? how many slots?
 * A pipe's ->bufs is kcalloc(16, 40) = 640 B allocated with GFP_KERNEL_ACCOUNT,
 * so it lands in the account-1k cache.  If both caches are order-3, the 32 KiB
 * page freed by discard_slab() is directly reusable by the 1k cache, and one
 * such page holds exactly 32 pipe->bufs arrays (one per 1024-byte slot).
 */
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int main(void)
{
	setvbuf(stdout, NULL, _IONBF, 0);
	const char *want[] = { "mm_struct", ":A-0000896", "kmalloc-1k",
			       ":A-0001024", ":a-0001024", "kmalloc-2k",
			       "kmalloc-4k", "kmalloc-8k" };
	FILE *f = fopen("/proc/slabinfo", "r");
	if (!f) { printf("[geom] no slabinfo\n"); return 1; }
	char line[512];
	int hdr = 0;
	while (fgets(line, sizeof line, f)) {
		if (!hdr) { printf("[geom] hdr: %s", line); hdr = 1; continue; }
		char name[128];
		unsigned active, total, objsize, objperslab, pagesperslab;
		if (sscanf(line, "%127s %u %u %u %u %u", name, &active, &total,
			   &objsize, &objperslab, &pagesperslab) != 6)
			continue;
		for (unsigned i = 0; i < sizeof want / sizeof want[0]; i++) {
			if (!strcmp(name, want[i])) {
				printf("[geom] %-14s objsize=%u objs/slab=%u "
				       "pages/slab=%u -> order=%u slots=%u active=%u\n",
				       name, objsize, objperslab, pagesperslab,
				       pagesperslab > 1 ? 31 - __builtin_clz(pagesperslab) : 0,
				       objperslab, active);
			}
		}
	}
	fclose(f);

	/* QEMU-only cross-check of the linear map base (device denies this). */
	int k = open("/dev/kmsg", O_RDONLY | O_NONBLOCK);
	if (k >= 0) {
		char buf[4096];
		ssize_t n;
		while ((n = read(k, buf, sizeof buf - 1)) > 0) {
			buf[n] = 0;
			if (strstr(buf, "memory") && strstr(buf, "0x"))
				printf("[geom] kmsg: %s", buf);
		}
		close(k);
	} else {
		printf("[geom] /dev/kmsg not readable (expected on device)\n");
	}
	return 0;
}
