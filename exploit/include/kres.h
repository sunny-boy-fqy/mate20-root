/* Kernel resource resolution.
 *
 * The usual GhostLock chain needs a separate KASLR-slide leak (fake
 * sched_class read-back).  That is unnecessary on this device: the shipped
 * HarmonyOS 4.0.0 kernel has kptr_restrict=0, and /proc/kallsyms stays
 * world-readable even at uid 2000.  Measured:
 *
 *   [ky] uid=2000
 *   [ky] _text                      ffffff95b1280000 T _text
 *   [ky] init_cred                 ffffff95b36030c0 D init_cred
 *   [ky] scanned 164864 symbols, matched 10
 *
 * so the slide is simply (text - KIMAGE_TEXT_BASE), and every symbol is exact.
 * That turns the device phase into "read kallsyms, subtract", with no guessing
 * and no 2 MiB-alignment search.  If a future build closes that hole,
 * kres_resolve() falls back to reporting failure so the caller can use the
 * read-back leak instead.
 */
#ifndef GL_KRES_H
#define GL_KRES_H

#include <stdint.h>

/* Resolve the runtime text base and slide.
 * Returns 0 on success. */
int kres_init(void);

uint64_t kres_slide(void);

/* Address of a symbol by name (kallsyms exact match).
 * Returns 0 if the name is unknown. */
uint64_t kres_sym(const char *name);

/* Convenience: KIMAGE_TEXT_BASE + offset + slide. */
uint64_t kres_at(uint64_t image_offset);

#endif /* GL_KRES_H */
