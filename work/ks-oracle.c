/* Independent oracle for the KernelSnitch hash model.
 *
 * This is deliberately a *separate* implementation from exploit/tools/ksnitch.c:
 * it exists to check that program's maths, so sharing code with it would
 * defeat the purpose.  Build and run on the host (any arch):
 *
 *   gcc -O2 -o /tmp/ksoracle work/ks-oracle.c && /tmp/ksoracle
 *
 * The model under test is the one hash_futex() implements on this kernel:
 *
 *   key  = { mm, page_aligned_address, offset }   (private futex)
 *   hash = jhash2((u32*)key, offsetof(both.offset)/4, key->both.offset)
 *          & (futex_hashsize - 1)
 *
 * with jhash2 straight out of include/linux/jhash.h.
 *
 * Usage:
 *   ksoracle selftest
 *   ksoracle agree <pile> <mask> <addr>[,<addr>...]
 *       -> histogram of "how many of the addresses collide with <pile>"
 *          over every 896-byte slot in the 2GB linear map.
 *   ksoracle buckets <mm> <mask> <addr>[,<addr>...]
 *       -> the bucket each address maps to under <mm>.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#define KS_PAGE 4096u
#define JHASH_INITVAL 0xdeadbeefu
#define MM_STRIDE 896ull
#define MM_SLAB_BYTES 32768ull   /* order-3 slab: /proc/slabinfo pages/slab=8 */
#define MM_PER_SLAB 36ull        /* /proc/slabinfo objs/slab */
#define LINEAR_START 0xffffffc000000000ull
#define LINEAR_SPAN  0x80000000ull      /* 2 GiB of RAM in the QEMU target */

static unsigned g_mask = 0x3ff;

static inline uint32_t rol32(uint32_t w, int c)
{
    return (w << c) | (w >> (32 - c));
}

/* Implementation note: this is written as an explicit copy of __jhash_mix /
 * __jhash_final rather than a macro so it cannot silently diverge through
 * macro hygiene, which is exactly the bug class this oracle is meant to catch. */
static void mix(uint32_t *pa, uint32_t *pb, uint32_t *pc)
{
    uint32_t a = *pa, b = *pb, c = *pc;

    a -= c; a ^= rol32(c, 4);  c += b;
    b -= a; b ^= rol32(a, 6);  a += c;
    c -= b; c ^= rol32(b, 8);  b += a;
    a -= c; a ^= rol32(c, 16); c += b;
    b -= a; b ^= rol32(a, 19); a += c;
    c -= b; c ^= rol32(b, 4);  b += a;

    *pa = a; *pb = b; *pc = c;
}

static uint32_t final(uint32_t a, uint32_t b, uint32_t c)
{
    c ^= b; c -= rol32(b, 14);
    a ^= c; a -= rol32(c, 11);
    b ^= a; b -= rol32(a, 25);
    c ^= b; c -= rol32(b, 16);
    a ^= c; a -= rol32(c, 4);
    b ^= a; b -= rol32(a, 14);
    c ^= b; c -= rol32(b, 24);
    return c;
}

static uint32_t jhash2_4(uint32_t w0, uint32_t w1, uint32_t w2, uint32_t w3,
                         uint32_t init)
{
    uint32_t a = JHASH_INITVAL + (4u << 2) + init, b = a, c = a;

    a += w0; b += w1; c += w2;
    mix(&a, &b, &c);
    a += w3;
    return final(a, b, c);
}

static uint32_t ks_hash(uint64_t mm, uint64_t addr)
{
    uint32_t off = (uint32_t)(addr & (KS_PAGE - 1));
    uint64_t page = addr - off;

    return jhash2_4((uint32_t)mm, (uint32_t)(mm >> 32),
                    (uint32_t)page, (uint32_t)(page >> 32), off) & g_mask;
}

static int selftest(void)
{
    int bad = 0;

    /* Vector 1: gdb ground truth recorded in notes/KERNELSNITCH-WORKS.md.
     * hash_futex() was observed returning bucket 630 for this exact key. */
    g_mask = 0x3ff;
    uint32_t v = ks_hash(0xffffffc075ba0e00ull, 0x4859eaull);
    printf("[1] gdb vector           bucket=%u expect=630 : %s\n",
           v, v == 630 ? "PASS" : "FAIL");
    if (v != 630) bad++;

    /* Vector 2: the 8 candidates confirmed in
     * work/logs/ksnitch-qemu-mm-verified.log must all share one bucket under
     * the mm that run reported. */
    g_mask = 0x7ff;
    uint64_t a[8] = { 0x7fab8902b0ull, 0x7faa1bbc08ull, 0x7fa8edf528ull,
                      0x7fa8e66160ull, 0x7faac60130ull, 0x7fa8fc0c30ull,
                      0x7faca22f40ull, 0x7fac73f828ull };
    uint64_t mm = 0xffffffc075660e00ull;
    uint32_t b0 = ks_hash(mm, a[0]);
    int same = 1;
    for (int i = 1; i < 8; i++)
        if (ks_hash(mm, a[i]) != b0) same = 0;
    printf("[2] 8 verified addrs     bucket=%u all-same : %s\n",
           b0, same ? "PASS" : "FAIL");
    if (!same) bad++;

    /* Vector 3: the 15 constraints from the rejected run
     * (work/logs/reclaim-r27g.log) must NOT be simultaneously satisfiable --
     * that is what justified rejecting that mm. */
    uint64_t r[15] = { 0x7f934f1fb8ull, 0x7f934ea244ull, 0x7f934ee580ull,
                       0x7f934f06c0ull, 0x7f934ea720ull, 0x7f934e9ad4ull,
                       0x7f934f08f4ull, 0x7f934f1308ull, 0x7f934f4594ull,
                       0x7f934f5d14ull, 0x7f934ed7b0ull, 0x7f934f011cull,
                       0x7f934ec498ull, 0x7f934ec988ull, 0x7f934ed3dcull };
    int best = 0;
    /* Walk slab by slab, exactly as ksnitch does.  A flat +896 stride is a
     * different lattice: 32768 is not a multiple of 896 (36 objects only
     * occupy 32256 of the 32768 bytes), so a flat walk visits positions no
     * mm_struct can occupy and misses most that can. */
    for (uint64_t slab = LINEAR_START; slab + MM_SLAB_BYTES <= LINEAR_START + LINEAR_SPAN;
         slab += MM_SLAB_BYTES) {
        for (uint64_t k = 0; k < MM_PER_SLAB; k++) {
            uint64_t m = slab + k * MM_STRIDE;
            uint32_t h0 = ks_hash(m, r[0]);
            int cnt = 0;
            for (int i = 0; i < 15; i++)
                if (ks_hash(m, r[i]) == h0) cnt++;
            if (cnt > best) best = cnt;
        }
    }
    printf("[3] rejected run         max-consistent=%d/15 : %s\n",
           best, best < 15 ? "PASS" : "FAIL");
    if (best >= 15) bad++;

    printf("%s\n", bad ? "SELFTEST FAILED" : "SELFTEST PASSED");
    return bad;
}

static int parse_addrs(const char *s, uint64_t *out, int max)
{
    int n = 0;
    char *copy = strdup(s);
    if (!copy) return -1;
    for (char *tok = strtok(copy, ","); tok && n < max;
         tok = strtok(NULL, ",")) {
        out[n++] = strtoull(tok, NULL, 0);
    }
    free(copy);
    return n;
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        fprintf(stderr, "usage: %s selftest | agree <pile> <mask> <addrs> "
                        "| buckets <mm> <mask> <addrs>\n", argv[0]);
        return 2;
    }
    if (strcmp(argv[1], "selftest") == 0)
        return selftest() ? 1 : 0;

    if (argc < 5) {
        fprintf(stderr, "need 3 more arguments\n");
        return 2;
    }
    uint64_t first = strtoull(argv[2], NULL, 0);
    g_mask = (unsigned)strtoul(argv[3], NULL, 0);
    uint64_t a[64];
    int n = parse_addrs(argv[4], a, 64);
    if (n <= 0) { fprintf(stderr, "no addresses\n"); return 2; }

    if (strcmp(argv[1], "buckets") == 0) {
        for (int i = 0; i < n; i++)
            printf("  %#llx -> %u\n", (unsigned long long)a[i],
                   ks_hash(first, a[i]));
        return 0;
    }

    if (strcmp(argv[1], "agree") == 0) {
        /* Optional 5th argument: the linear-map base to scan from.  Without it
         * we use the compile-time PAGE_OFFSET, which is only correct on a boot
         * that did not relocate the linear map (i.e. with nokaslr).  Pass the
         * base the kernel printed on its "memory  :" line to check a real
         * KASLR boot. */
        uint64_t scan_base = (argc >= 6) ? strtoull(argv[5], NULL, 0)
                                         : LINEAR_START;
        int *hist = calloc((size_t)n + 1, sizeof(int));
        if (!hist) return 1;
        /* Same slab-by-slab lattice as ksnitch (see the note in selftest). */
        for (uint64_t slab = scan_base; slab + MM_SLAB_BYTES <= scan_base + LINEAR_SPAN;
             slab += MM_SLAB_BYTES) {
            for (uint64_t k = 0; k < MM_PER_SLAB; k++) {
                uint64_t mm = slab + k * MM_STRIDE;
                uint32_t h0 = ks_hash(mm, first);
                int cnt = 0;
                for (int i = 0; i < n; i++)
                    if (ks_hash(mm, a[i]) == h0) cnt++;
                hist[cnt]++;
            }
        }
        printf("agreement histogram vs pile %#llx over %#llx..%#llx:\n",
               (unsigned long long)first, (unsigned long long)scan_base,
               (unsigned long long)(scan_base + LINEAR_SPAN));
        for (int c = 0; c <= n; c++)
            if (hist[c]) printf("  %d/%d: %d mm's\n", c, n, hist[c]);
        free(hist);
        return 0;
    }

    fprintf(stderr, "unknown command %s\n", argv[1]);
    return 2;
}
