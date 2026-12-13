/*
 * layout_probe.c -- read-only guest-side probe of the arm64 kernel's virtual
 * memory layout, for identifying which mapping a leaked "mm" pointer lives in.
 *
 * Runs as root (PID 1's child) inside the QEMU guest.  It reads:
 *   /proc/iomem            physical System RAM + Kernel code/data/bss ranges
 *   /proc/zoneinfo         each zone's start_pfn / spanned / present / managed
 *   /proc/kallsyms         actual (KASLR'd) kernel symbol addresses
 *   /proc/kcore            ELF PT_LOAD map of kernel virtual space (if enabled)
 *   /dev/kmsg              the kernel's own boot-time "Virtual kernel memory
 *                          layout" printout, including the per-boot randomized
 *                          direct-map ("memory  :") base
 *   /proc/vmallocinfo      sample vmalloc virtual addresses
 *   /proc/meminfo, /proc/cmdline, kptr_restrict, dmesg_restrict
 *
 * Nothing is written to the kernel; all openings are O_RDONLY.
 *
 * Build:
 *   toolchain/aarch64--glibc--stable-2020.02-2/bin/aarch64-linux-gcc \
 *       -O2 -static -o work/diag/layout_probe work/diag/layout_probe.c
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <elf.h>
#include <sys/stat.h>
#include <sys/mman.h>

typedef unsigned long long u64;
typedef long long s64;

/* Hard-coded constants from arch/arm64/include/asm/memory.h + .config:
 *   PAGE_OFFSET = 0xffffffffffffffff - (1 << (VA_BITS-1)) + 1, VA_BITS=39
 *   VMEMMAP_SIZE = 1 << (VA_BITS - PAGE_SHIFT - 1 + STRUCT_PAGE_MAX_SHIFT)
 *                = 1 << (39 - 12 - 1 + 6) = 1 << 32
 *   VMEMMAP_START = PAGE_OFFSET - VMEMMAP_SIZE
 *   sizeof(struct page) <= 1 << STRUCT_PAGE_MAX_SHIFT = 64
 */
#define PAGE_OFFSET	0xffffffc000000000ULL
#define VMEMMAP_SIZE	(1ULL << 32)
#define VMEMMAP_START	(PAGE_OFFSET - VMEMMAP_SIZE)
#define STRUCT_PAGE_SZ	64ULL

struct interval {
	const char *name;
	u64 start, end;
	int have;
};

static struct interval iv[] = {
	{ "modules",        0, 0, 0 },
	{ "vmalloc",        0, 0, 0 },
	{ "prmem",          0, 0, 0 },
	{ "fixed",          0, 0, 0 },
	{ "pci-io",         0, 0, 0 },
	{ "vmemmap",        0, 0, 0 },
	{ "direct-map",     0, 0, 0 },
	{ ".text",          0, 0, 0 },
	{ ".rodata",        0, 0, 0 },
	{ ".init",          0, 0, 0 },
	{ ".data",          0, 0, 0 },
	{ ".bss",           0, 0, 0 },
};
#define NIV (int)(sizeof(iv) / sizeof(iv[0]))

static int iv_set(const char *name, u64 a, u64 b)
{
	int i;
	for (i = 0; i < NIV; i++) {
		if (!strcmp(iv[i].name, name)) {
			iv[i].start = a;
			iv[i].end = b;
			iv[i].have = 1;
			return 1;
		}
	}
	return 0;
}

static struct interval *iv_get(const char *name)
{
	int i;
	for (i = 0; i < NIV; i++)
		if (!strcmp(iv[i].name, name))
			return &iv[i];
	return NULL;
}

/* "   vmalloc : 0x11000000 - 0x22000000  ( 249 GB)" -> two numbers */
static int parse_range_after(const char *text, const char *key, u64 *a, u64 *b)
{
	const char *p = strstr(text, key);
	if (!p)
		return 0;
	p += strlen(key);
	while (*p == ' ')
		p++;
	if (p[0] == '0' && p[1] == 'x')
		return sscanf(p, "0x%llx - 0x%llx", a, b) == 2;
	return 0;
}

static void hdr(const char *s)
{
	printf("\n[lp] ===== %s =====\n", s);
	fflush(stdout);
}

/* ------------------------------------------------------------------ */
/* 1. /proc/iomem                                                      */
/* ------------------------------------------------------------------ */
static u64 ram_start, ram_end, ram_end_excl, kcode_start, kcode_end,
	   kdata_start, kdata_end, kbss_start, kbss_end;
static int ram_segs, have_kcode;

static void probe_iomem(void)
{
	FILE *f;
	char line[512];
	int n = 0, nline = 0;
	u64 a, b;

	hdr("/proc/iomem");
	ram_start = ram_end = ram_end_excl = kcode_start = kcode_end = 0;
	kdata_start = kdata_end = kbss_start = kbss_end = 0;
	ram_segs = have_kcode = 0;

	f = fopen("/proc/iomem", "r");
	if (!f) {
		printf("[lp] iomem: open failed: %s\n", strerror(errno));
		return;
	}
	while (fgets(line, sizeof(line), f)) {
		nline++;
		if (n < 40) {
			printf("[lp] iomem| %s", line);
			n++;
		}
		{
			int off = 0;
			if (sscanf(line, "%llx-%llx : %n", &a, &b, &off) < 2 ||
			    off <= 0)
				continue;
			{
				char *nm = line + off;
				char *nl = strchr(nm, '\n');
				u64 *ps, *pe;
				if (nl)
					*nl = 0;
				if (!strncmp(nm, "System RAM", 10)) {
					ram_segs++;
					if (ram_segs == 1 || a < ram_start)
						ram_start = a;
					if (b > ram_end) {
						ram_end = b;
						ram_end_excl = b + 1;
					}
				} else if (!strncmp(nm, "Kernel code", 11)) {
					ps = &kcode_start; pe = &kcode_end;
					*ps = a; *pe = b; have_kcode = 1;
				} else if (!strncmp(nm, "Kernel data", 11)) {
					kdata_start = a; kdata_end = b;
				} else if (!strncmp(nm, "Kernel bss", 10)) {
					kbss_start = a; kbss_end = b;
				}
			}
		}
	}
	fclose(f);
	printf("[lp] iomem_summary: lines=%d ram_segs=%d ram_start=0x%llx "
	       "ram_end=0x%llx(inclusive) ram_end_excl=0x%llx "
	       "ram_size_mb=%llu\n",
	       nline, ram_segs, ram_start, ram_end, ram_end_excl,
	       ram_end_excl > ram_start ? (ram_end_excl - ram_start) >> 20 : 0);
	printf("[lp] iomem_kernel: kcode=0x%llx-0x%llx(%s) "
	       "kdata=0x%llx-0x%llx kbss=0x%llx-0x%llx\n",
	       kcode_start, kcode_end, have_kcode ? "present" : "MISSING",
	       kdata_start, kdata_end, kbss_start, kbss_end);
}

/* ------------------------------------------------------------------ */
/* 2. /proc/zoneinfo                                                   */
/* ------------------------------------------------------------------ */
static void probe_zoneinfo(void)
{
	FILE *f;
	char line[512], zone[64] = "";
	u64 start_pfn = 0, spanned = 0, present = 0, managed = 0;
	int have = 0;

	hdr("/proc/zoneinfo");
	f = fopen("/proc/zoneinfo", "r");
	if (!f) {
		printf("[lp] zoneinfo: open failed: %s\n", strerror(errno));
		return;
	}
	while (fgets(line, sizeof(line), f)) {
		char key[64];
		u64 val;
		if (!strncmp(line, "Node", 4)) {
			if (have)
				printf("[lp] zone %-8s start_pfn=%-8llu "
				       "start_phys=0x%llx spanned=%-8llu "
				       "present=%-8llu managed=%llu\n",
				       zone, start_pfn, start_pfn << 12,
				       spanned, present, managed);
			if (sscanf(line, "Node %*d, zone %63s", zone) != 1)
				zone[0] = 0;
			start_pfn = spanned = present = managed = 0;
			have = 1;
			continue;
		}
		if (sscanf(line, " %63s %llu", key, &val) == 2) {
			if (!strcmp(key, "start_pfn:"))
				start_pfn = val;
			else if (!strcmp(key, "spanned"))
				spanned = val;
			else if (!strcmp(key, "present"))
				present = val;
			else if (!strcmp(key, "managed"))
				managed = val;
		}
	}
	if (have)
		printf("[lp] zone %-8s start_pfn=%-8llu start_phys=0x%llx "
		       "spanned=%-8llu present=%-8llu managed=%llu\n",
		       zone, start_pfn, start_pfn << 12, spanned, present,
		       managed);
	fclose(f);
}

/* ------------------------------------------------------------------ */
/* 3. /proc/kallsyms                                                   */
/* ------------------------------------------------------------------ */
static const char *want_syms[] = {
	"_text", "_stext", "_etext", "_sdata", "_end",
	"__init_begin", "__init_end",
	"memstart_addr", "phystart_addr", "kimage_vaddr", "kimage_voffset",
	"swapper_pg_dir", "init_top_pgt", "tramp_pg_dir",
	"init_mm", "high_memory", "vmemmap", "page_offset_base", "phys_base",
	NULL
};

static void probe_kallsyms(void)
{
	FILE *f;
	char line[512], sym[160], type;
	u64 addr;
	int i, nhit = 0;

	hdr("/proc/kallsyms");
	f = fopen("/proc/kallsyms", "r");
	if (!f) {
		printf("[lp] kallsyms: open failed: %s\n", strerror(errno));
		return;
	}
	while (fgets(line, sizeof(line), f)) {
		if (sscanf(line, "%llx %c %159s", &addr, &type, sym) != 3)
			continue;
		for (i = 0; want_syms[i]; i++) {
			if (!strcmp(sym, want_syms[i])) {
				printf("[lp] ksym %-16s = 0x%llx (%c)\n",
				       sym, addr, type);
				nhit++;
			}
		}
	}
	fclose(f);
	printf("[lp] kallsyms: matched=%d\n", nhit);
}

/* ------------------------------------------------------------------ */
/* 4. /proc/kcore (ELF program headers)                                */
/* ------------------------------------------------------------------ */
static void probe_kcore(void)
{
	Elf64_Ehdr eh;
	Elf64_Phdr ph;
	int fd, i, nload = 0;

	hdr("/proc/kcore");
	fd = open("/proc/kcore", O_RDONLY);
	if (fd < 0) {
		printf("[lp] kcore: ABSENT: open(/proc/kcore) failed: %s\n",
		       strerror(errno));
		printf("[lp] kcore: note CONFIG_PROC_KCORE is not set in this "
		       "kernel (build/kout-arm64/.config)\n");
		return;
	}
	if (read(fd, &eh, sizeof(eh)) != (ssize_t)sizeof(eh)) {
		printf("[lp] kcore: header read failed: %s\n", strerror(errno));
		close(fd);
		return;
	}
	printf("[lp] kcore: e_phoff=0x%llx e_phentsize=%u e_phnum=%u "
	       "e_type=%u e_machine=%u\n",
	       (u64)eh.e_phoff, (unsigned)eh.e_phentsize,
	       (unsigned)eh.e_phnum, (unsigned)eh.e_type,
	       (unsigned)eh.e_machine);
	for (i = 0; i < (int)eh.e_phnum && i < 256; i++) {
		if (pread(fd, &ph, sizeof(ph),
			  (off_t)(eh.e_phoff + (u64)i * eh.e_phentsize)) !=
		    (ssize_t)sizeof(ph))
			break;
		if (ph.p_type != PT_LOAD)
			continue;
		nload++;
		if (nload <= 48)
			printf("[lp] kcore PT_LOAD[%d]: vaddr=0x%llx "
			       "memsz=0x%llx filesz=0x%llx off=0x%llx\n",
			       i, (u64)ph.p_vaddr, (u64)ph.p_memsz,
			       (u64)ph.p_filesz, (u64)ph.p_offset);
	}
	printf("[lp] kcore: PT_LOAD count=%d\n", nload);
	close(fd);
}

/* ------------------------------------------------------------------ */
/* 5. /dev/kmsg: the kernel's own boot layout printout                 */
/* ------------------------------------------------------------------ */
static u64 mem_base, mem_end, vmalloc_start, vmalloc_end;
static u64 prmem_start, prmem_end, fixed_start, fixed_end;
static u64 pci_start, pci_end, mod_start, mod_end;
static u64 vmem_actual_start, vmem_actual_end;
static int have_mem, have_vmem_actual;

static void take_layout_line(const char *t)
{
	u64 a, b;

	if (parse_range_after(t, "modules :", &a, &b)) {
		mod_start = a; mod_end = b; iv_set("modules", a, b);
	}
	if (parse_range_after(t, "vmalloc :", &a, &b)) {
		vmalloc_start = a; vmalloc_end = b; iv_set("vmalloc", a, b);
	}
	if (parse_range_after(t, "prmem   :", &a, &b)) {
		prmem_start = a; prmem_end = b; iv_set("prmem", a, b);
	}
	if (parse_range_after(t, "fixed   :", &a, &b)) {
		fixed_start = a; fixed_end = b; iv_set("fixed", a, b);
	}
	if (parse_range_after(t, "PCI I/O :", &a, &b)) {
		pci_start = a; pci_end = b; iv_set("pci-io", a, b);
	}
	if (parse_range_after(t, "memory  :", &a, &b)) {
		mem_base = a; mem_end = b; have_mem = 1;
		iv_set("direct-map", a, b);
	}
	if (parse_range_after(t, ".text :", &a, &b))
		iv_set(".text", a, b);
	if (parse_range_after(t, ".rodata :", &a, &b))
		iv_set(".rodata", a, b);
	if (parse_range_after(t, ".init :", &a, &b))
		iv_set(".init", a, b);
	if (parse_range_after(t, ".data :", &a, &b))
		iv_set(".data", a, b);
	if (parse_range_after(t, ".bss :", &a, &b))
		iv_set(".bss", a, b);
	if (strstr(t, "actual)")) {
		const char *p = strstr(t, "0x");
		if (p && sscanf(p, "0x%llx - 0x%llx", &a, &b) == 2) {
			vmem_actual_start = a;
			vmem_actual_end = b;
			have_vmem_actual = 1;
		}
	}
}

static void probe_kmsg(void)
{
	int fd, rec = 0;
	char buf[4096];
	ssize_t n;

	hdr("/dev/kmsg (kernel boot layout)");
	fd = open("/dev/kmsg", O_RDONLY | O_NONBLOCK);
	if (fd < 0) {
		printf("[lp] kmsg: /dev/kmsg open failed: %s; trying "
		       "/proc/kmsg\n", strerror(errno));
		fd = open("/proc/kmsg", O_RDONLY | O_NONBLOCK);
	}
	if (fd < 0) {
		printf("[lp] kmsg: unavailable: %s\n", strerror(errno));
		return;
	}
	while (rec < 200000 && (n = read(fd, buf, sizeof(buf) - 1)) > 0) {
		char *semi, *t, *nl;
		rec++;
		buf[n] = 0;
		semi = strchr(buf, ';');
		t = semi ? semi + 1 : buf;
		nl = strchr(t, '\n');
		if (nl)
			*nl = 0;
		take_layout_line(t);
		if (strstr(t, "Virtual kernel memory layout") ||
		    strstr(t, "memory  :") || strstr(t, "vmalloc :") ||
		    strstr(t, "modules :") || strstr(t, "prmem   :") ||
		    strstr(t, "vmemmap :") || strstr(t, "actual)") ||
		    strstr(t, "fixed   :") || strstr(t, "PCI I/O :") ||
		    strstr(t, "Memory:") || strstr(t, "Booting Linux") ||
		    strstr(t, "Linux version") || strstr(t, "Kernel code"))
			printf("[lp] kmsg| %s\n", t);
	}
	close(fd);
	printf("[lp] kmsg: records_read=%d\n", rec);
}

/* ------------------------------------------------------------------ */
/* 6. misc: meminfo, cmdline, restrict knobs, vmallocinfo              */
/* ------------------------------------------------------------------ */
static void print_file(const char *path)
{
	char buf[1024];
	int fd = open(path, O_RDONLY);
	ssize_t n;

	if (fd < 0) {
		printf("[lp] %s: open failed: %s\n", path, strerror(errno));
		return;
	}
	while ((n = read(fd, buf, sizeof(buf) - 1)) > 0) {
		buf[n] = 0;
		printf("[lp] %s| %s", path, buf);
	}
	close(fd);
}

static void probe_misc(void)
{
	FILE *f;
	char line[512];
	int nl = 0, bad = 0, hi = 0;
	u64 max_start = 0, a, b;

	hdr("misc");
	f = fopen("/proc/meminfo", "r");
	if (f) {
		while (fgets(line, sizeof(line), f)) {
			if (!strncmp(line, "MemTotal:", 9) ||
			    !strncmp(line, "MemFree:", 8) ||
			    !strncmp(line, "MemAvailable:", 13))
				printf("[lp] meminfo| %s", line);
		}
		fclose(f);
	} else {
		printf("[lp] meminfo: open failed: %s\n", strerror(errno));
	}
	print_file("/proc/cmdline");
	print_file("/proc/sys/kernel/kptr_restrict");
	print_file("/proc/sys/kernel/dmesg_restrict");

	/* /proc/vmallocinfo: show that vmalloc addresses live below PAGE_OFFSET */
	f = fopen("/proc/vmallocinfo", "r");
	if (f) {
		while (fgets(line, sizeof(line), f)) {
			nl++;
			if (sscanf(line, "0x%llx-0x%llx", &a, &b) == 2) {
				if (a > max_start)
					max_start = a;
				if (a >= PAGE_OFFSET)
					hi++;
				if (nl <= 3)
					printf("[lp] vmallocinfo| %.120s", line);
			}
		}
		fclose(f);
		printf("[lp] vmallocinfo: lines=%d max_start=0x%llx "
		       "entries_at_or_above_PAGE_OFFSET=%d\n",
		       nl, max_start, hi);
	} else {
		printf("[lp] vmallocinfo: open failed: %s\n", strerror(errno));
	}
	(void)bad;
}

/* ------------------------------------------------------------------ */
/* 7. live page: PFN -> linear-map address (independent cross-check)   */
/* ------------------------------------------------------------------ */
static void probe_livepage(void)
{
	void *p;
	u64 entry = 0, pfn;
	int fd;
	off_t off;

	hdr("live page -> direct map");
	p = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
		 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (p == MAP_FAILED) {
		printf("[lp] livepage: mmap failed: %s\n", strerror(errno));
		return;
	}
	*(volatile char *)p = 1;
	fd = open("/proc/self/pagemap", O_RDONLY);
	if (fd < 0) {
		printf("[lp] livepage: pagemap open failed: %s\n",
		       strerror(errno));
		munmap(p, 4096);
		return;
	}
	off = (off_t)(((uintptr_t)p >> 12) * 8);
	if (pread(fd, &entry, 8, off) != 8) {
		printf("[lp] livepage: pagemap pread failed: %s\n",
		       strerror(errno));
		close(fd);
		munmap(p, 4096);
		return;
	}
	close(fd);
	pfn = entry & ((1ULL << 55) - 1);
	printf("[lp] livepage: va=%p pagemap=0x%llx present=%d pfn=0x%llx "
	       "phys=0x%llx\n", p, entry, (int)(entry >> 63), pfn,
	       pfn << 12);
	if (have_mem && ram_start && pfn) {
		u64 phys = pfn << 12;
		if (phys >= ram_start && phys < ram_end_excl)
			printf("[lp] livepage: linear_va=0x%llx "
			       "region=direct-map (phys=0x%llx)\n",
			       mem_base + (phys - ram_start), phys);
		else
			printf("[lp] livepage: phys outside System RAM "
			       "[0x%llx,0x%llx)\n", ram_start,
			       ram_end_excl);
	}
	munmap(p, 4096);
}

/* ------------------------------------------------------------------ */
/* 8. derived numbers                                                  */
/* ------------------------------------------------------------------ */
static void region_of(u64 c, char *out, size_t outlen)
{
	int i;
	out[0] = 0;
	for (i = 0; i < NIV; i++) {
		if (!iv[i].have)
			continue;
		if (c >= iv[i].start && c < iv[i].end) {
			if (out[0])
				strncat(out, ",", outlen - strlen(out) - 1);
			strncat(out, iv[i].name, outlen - strlen(out) - 1);
		}
	}
	if (!out[0])
		snprintf(out, outlen, "NONE-OF-LISTED");
}

int main(int argc, char **argv)
{
	u64 cand[16];
	int nc = 0, i, have_delta = 0;
	u64 delta = 0, delta_vmem = 0, memstart = 0;

	setvbuf(stdout, NULL, _IONBF, 0);
	printf("\n[lp] layout_probe start: pid=%d argc=%d\n", (int)getpid(),
	       argc);

	probe_iomem();
	probe_zoneinfo();
	probe_kallsyms();
	probe_kcore();
	probe_kmsg();
	probe_misc();
	probe_livepage();

	hdr("derived");
	for (i = 1; i < argc && nc < 16; i++) {
		char *e = NULL;
		u64 v = strtoull(argv[i], &e, 0);
		while (e && (*e == '\n' || *e == ' ' || *e == '\t'))
			e++;
		if (e && *e == 0)
			cand[nc++] = v;
	}
	if (nc == 0) {
		/* the leaked-mm values named in the task */
		cand[nc++] = 0xffffffc5f77b8e00ULL;
		cand[nc++] = 0xffffffc6adb58000ULL;
		cand[nc++] = 0xffffffc96dacde80ULL;
	}
	printf("[lp] candidates: n=%d\n", nc);

	if (have_mem) {
		delta = mem_base - PAGE_OFFSET;
		have_delta = 1;
		printf("[lp] derived: direct_map_base=0x%llx "
		       "direct_map_end=0x%llx span_mb=%llu\n",
		       mem_base, mem_end, (mem_end - mem_base) >> 20);
		printf("[lp] derived: PAGE_OFFSET(formula)=0x%llx delta="
		       "base-PAGE_OFFSET=0x%llx (%llu MiB, %llu GiB, "
		       "%llu x 1GiB)\n",
		       PAGE_OFFSET, delta, delta >> 20, delta >> 30,
		       delta >> 30);
		if (ram_start && ram_end) {
			memstart = ram_start - delta;
			printf("[lp] derived: ram=[0x%llx,0x%llx) "
			       "memstart_addr(ram_start-delta)=0x%llx "
			       "(signed %lld)\n",
			       ram_start, ram_end, memstart,
			       (s64)memstart);
			printf("[lp] derived: span check: "
			       "direct_map_span=0x%llx ram_span=0x%llx %s\n",
			       mem_end - mem_base,
			       ram_end_excl - ram_start,
			       (mem_end - mem_base) == (ram_end_excl - ram_start)
				       ? "MATCH" : "MISMATCH");
		}
	}
	if (have_vmem_actual) {
		/* vmemmap = VMEMMAP_START - (memstart_addr>>PAGE_SHIFT) struct
		 * page pointers; the printed "actual" start is therefore
		 * VMEMMAP_START + (delta>>PAGE_SHIFT)*64 = VMEMMAP_START +
		 * (delta>>6).  Invert it: delta = (start-VMEMMAP_START)<<6. */
		delta_vmem = (vmem_actual_start - VMEMMAP_START) << 6;
		printf("[lp] derived: vmemmap_actual=[0x%llx,0x%llx) "
		       "span_mb=%llu; delta_from_vmemmap=0x%llx %s\n",
		       vmem_actual_start, vmem_actual_end,
		       (vmem_actual_end - vmem_actual_start) >> 20,
		       delta_vmem,
		       have_delta ? (delta_vmem == delta ? "MATCHES-delta"
							 : "MISMATCH-vs-delta")
				  : "");
	}

	/* the three candidate leaks */
	for (i = 0; i < nc; i++) {
		char reg[256];
		u64 c = cand[i];
		u64 naive = c - PAGE_OFFSET;
		int in_dm = have_mem && c >= mem_base && c < mem_end;
		u64 phys = in_dm ? ram_start + (c - mem_base) : 0;
		region_of(c, reg, sizeof(reg));
		printf("[lp] cand[%d] 0x%llx: region(s)=%s\n", i, c, reg);
		printf("[lp] cand[%d] naive_phys(c-PAGE_OFFSET)=0x%llx "
		       "(%llu MiB)\n", i, naive, naive >> 20);
		if (in_dm)
			printf("[lp] cand[%d] in-this-boot-direct-map: "
			       "phys=__pa(c)=0x%llx (ram_offset=0x%llx)\n",
			       i, phys, c - mem_base);
		else
			printf("[lp] cand[%d] not in this boot's direct map\n",
			       i);
	}

	/* formula check: alias(x) = PAGE_OFFSET | (KERNEL_PHYS_LOAD -
	 * PHYS_OFFSET + (x - _text)) */
	if (have_kcode && have_mem && ram_start) {
		u64 koff = kcode_start - ram_start;   /* phys offset in DRAM */
		u64 alias_correct = mem_base + koff;
		u64 alias_formula = PAGE_OFFSET + koff;
		u64 alias_formula_or = PAGE_OFFSET | koff;
		printf("[lp] formula: KERNEL_PHYS_LOAD=0x%llx PHYS_OFFSET"
		       "(ram_start)=0x%llx koff=0x%llx\n",
		       kcode_start, ram_start, koff);
		printf("[lp] formula: alias(_text): correct(=base+koff)=0x%llx "
		       "PAGE_OFFSET|(koff)=0x%llx(+)=0x%llx diff=0x%llx\n",
		       alias_correct, alias_formula_or, alias_formula,
		       alias_correct - alias_formula_or);
	}
	printf("[lp] layout_probe done\n");
	fflush(stdout);
	return 0;
}
