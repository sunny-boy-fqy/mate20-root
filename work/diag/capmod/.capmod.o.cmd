cmd_/home/fangqiyu/projects/mate20-root/work/diag/capmod/capmod.o := /home/fangqiyu/projects/mate20-root/toolchain/aarch64--glibc--stable-2020.02-2/bin/aarch64-linux-gcc -Wp,-MD,/home/fangqiyu/projects/mate20-root/work/diag/capmod/.capmod.o.d -nostdinc -isystem /home/fangqiyu/projects/mate20-root/toolchain/aarch64--glibc--stable-2020.02-2/bin/../lib/gcc/aarch64-buildroot-linux-gnu/8.4.0/include -I/home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/arch/arm64/include -I/home/fangqiyu/projects/mate20-root/build/kout-arm64/arch/arm64/include/generated  -I/home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include -I/home/fangqiyu/projects/mate20-root/build/kout-arm64/include -I/home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/arch/arm64/include/uapi -I/home/fangqiyu/projects/mate20-root/build/kout-arm64/arch/arm64/include/generated/uapi -I/home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/uapi -I/home/fangqiyu/projects/mate20-root/build/kout-arm64/include/generated/uapi -include /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/kconfig.h -I/home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/mm -I/home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include -I/home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/hisi -I/home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/drivers -I/home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/drivers/huawei_platform -I/home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/drivers/huawei_armpc_platform -I/home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/fs/proc -I/home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/lib/libc_sec/securec_v2/include -I/home/fangqiyu/projects/mate20-root/build/kout-arm64/drivers/devkit/lcdkit/lcdkit1.0 -I/home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/drivers/hisi/ap/platform/kirin980  -I/home/fangqiyu/projects/mate20-root/work/diag/capmod -I/home/fangqiyu/projects/mate20-root/work/diag/capmod -D__KERNEL__ -mlittle-endian -Wall -Wundef -Wstrict-prototypes -Wno-trigraphs -fno-strict-aliasing -fno-common -fshort-wchar -Werror-implicit-function-declaration -Wno-format-security -std=gnu89 -fno-PIE -mgeneral-regs-only -DCONFIG_AS_LSE=1 -fno-asynchronous-unwind-tables -mpc-relative-literal-loads -fno-pic -mabi=lp64 -fno-delete-null-pointer-checks -Wno-frame-address -Wno-format-truncation -Wno-format-overflow -Wno-int-in-bool-context -Wno-attribute-alias -O2 --param=allow-store-data-races=0 -DCC_HAVE_ASM_GOTO -Wframe-larger-than=2048 -fstack-protector-strong -Wno-unused-but-set-variable -Wno-unused-const-variable -fno-omit-frame-pointer -fno-optimize-sibling-calls -fno-var-tracking-assignments -g -Wdeclaration-after-statement -Wno-pointer-sign -fno-strict-overflow -fno-merge-all-constants -fmerge-constants -fno-stack-check -fconserve-stack -fmacro-prefix-map=/home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/=  -DMODULE -mcmodel=large  -DKBUILD_BASENAME='"capmod"'  -DKBUILD_MODNAME='"capmod"' -c -o /home/fangqiyu/projects/mate20-root/work/diag/capmod/capmod.o /home/fangqiyu/projects/mate20-root/work/diag/capmod/capmod.c

source_/home/fangqiyu/projects/mate20-root/work/diag/capmod/capmod.o := /home/fangqiyu/projects/mate20-root/work/diag/capmod/capmod.c

deps_/home/fangqiyu/projects/mate20-root/work/diag/capmod/capmod.o := \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/compiler_types.h \
    $(wildcard include/config/have/arch/compiler/h.h) \
    $(wildcard include/config/enable/must/check.h) \
    $(wildcard include/config/enable/warn/deprecated.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/compiler-gcc.h \
    $(wildcard include/config/arch/supports/optimized/inlining.h) \
    $(wildcard include/config/optimize/inlining.h) \
    $(wildcard include/config/gcov/kernel.h) \
    $(wildcard include/config/arch/use/builtin/bswap.h) \
    $(wildcard include/config/kasan.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/module.h \
    $(wildcard include/config/modules.h) \
    $(wildcard include/config/sysfs.h) \
    $(wildcard include/config/modules/tree/lookup.h) \
    $(wildcard include/config/livepatch.h) \
    $(wildcard include/config/cfi/clang.h) \
    $(wildcard include/config/hkip/cfi/harden.h) \
    $(wildcard include/config/unused/symbols.h) \
    $(wildcard include/config/module/sig.h) \
    $(wildcard include/config/generic/bug.h) \
    $(wildcard include/config/kallsyms.h) \
    $(wildcard include/config/smp.h) \
    $(wildcard include/config/tracepoints.h) \
    $(wildcard include/config/tracing.h) \
    $(wildcard include/config/event/tracing.h) \
    $(wildcard include/config/ftrace/mcount/record.h) \
    $(wildcard include/config/module/unload.h) \
    $(wildcard include/config/constructors.h) \
    $(wildcard include/config/strict/module/rwx.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/list.h \
    $(wildcard include/config/debug/list.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/types.h \
    $(wildcard include/config/have/uid16.h) \
    $(wildcard include/config/uid16.h) \
    $(wildcard include/config/lbdaf.h) \
    $(wildcard include/config/arch/dma/addr/t/64bit.h) \
    $(wildcard include/config/phys/addr/t/64bit.h) \
    $(wildcard include/config/64bit.h) \
    $(wildcard include/config/hw/qos/thread.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/uapi/linux/types.h \
  /home/fangqiyu/projects/mate20-root/build/kout-arm64/arch/arm64/include/generated/uapi/asm/types.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/uapi/asm-generic/types.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/asm-generic/int-ll64.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/uapi/asm-generic/int-ll64.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/arch/arm64/include/uapi/asm/bitsperlong.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/asm-generic/bitsperlong.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/uapi/asm-generic/bitsperlong.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/uapi/linux/posix_types.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/stddef.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/uapi/linux/stddef.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/arch/arm64/include/uapi/asm/posix_types.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/uapi/asm-generic/posix_types.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/poison.h \
    $(wildcard include/config/illegal/pointer/value.h) \
    $(wildcard include/config/page/poisoning/zero.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/uapi/linux/const.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/kernel.h \
    $(wildcard include/config/blk/dev/throttling.h) \
    $(wildcard include/config/preempt/voluntary.h) \
    $(wildcard include/config/debug/atomic/sleep.h) \
    $(wildcard include/config/mmu.h) \
    $(wildcard include/config/prove/locking.h) \
    $(wildcard include/config/arch/has/refcount.h) \
    $(wildcard include/config/panic/timeout.h) \
  /home/fangqiyu/projects/mate20-root/toolchain/aarch64--glibc--stable-2020.02-2/lib/gcc/aarch64-buildroot-linux-gnu/8.4.0/include/stdarg.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/linkage.h \
    $(wildcard include/config/huawei/cfi.h) \
    $(wildcard include/config/huawei/cfi/tag.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/stringify.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/export.h \
    $(wildcard include/config/have/underscore/symbol/prefix.h) \
    $(wildcard include/config/modversions.h) \
    $(wildcard include/config/module/rel/crcs.h) \
    $(wildcard include/config/trim/unused/ksyms.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/arch/arm64/include/asm/linkage.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/compiler.h \
    $(wildcard include/config/trace/branch/profiling.h) \
    $(wildcard include/config/profile/all/branches.h) \
    $(wildcard include/config/stack/validation.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/arch/arm64/include/asm/barrier.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/asm-generic/barrier.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/kasan-checks.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/bitops.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/bits.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/arch/arm64/include/asm/bitops.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/asm-generic/bitops/builtin-__ffs.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/asm-generic/bitops/builtin-ffs.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/asm-generic/bitops/builtin-__fls.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/asm-generic/bitops/builtin-fls.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/asm-generic/bitops/ffz.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/asm-generic/bitops/fls64.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/asm-generic/bitops/find.h \
    $(wildcard include/config/generic/find/first/bit.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/asm-generic/bitops/sched.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/asm-generic/bitops/hweight.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/asm-generic/bitops/arch_hweight.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/asm-generic/bitops/const_hweight.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/asm-generic/bitops/lock.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/asm-generic/bitops/non-atomic.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/asm-generic/bitops/le.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/arch/arm64/include/uapi/asm/byteorder.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/byteorder/little_endian.h \
    $(wildcard include/config/cpu/big/endian.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/uapi/linux/byteorder/little_endian.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/swab.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/uapi/linux/swab.h \
  /home/fangqiyu/projects/mate20-root/build/kout-arm64/arch/arm64/include/generated/uapi/asm/swab.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/uapi/asm-generic/swab.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/byteorder/generic.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/log2.h \
    $(wildcard include/config/arch/has/ilog2/u32.h) \
    $(wildcard include/config/arch/has/ilog2/u64.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/typecheck.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/printk.h \
    $(wildcard include/config/huawei/printk/ctrl.h) \
    $(wildcard include/config/message/loglevel/default.h) \
    $(wildcard include/config/console/loglevel/default.h) \
    $(wildcard include/config/early/printk.h) \
    $(wildcard include/config/printk/nmi.h) \
    $(wildcard include/config/printk.h) \
    $(wildcard include/config/dynamic/debug.h) \
    $(wildcard include/config/hisi/time.h) \
    $(wildcard include/config/have/efficient/unaligned/access.h) \
    $(wildcard include/config/hisi/bb.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/init.h \
    $(wildcard include/config/strict/kernel/rwx.h) \
    $(wildcard include/config/lto/clang.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/kern_levels.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/cache.h \
    $(wildcard include/config/hkip/prmem.h) \
    $(wildcard include/config/arch/has/cache/line/size.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/uapi/linux/kernel.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/uapi/linux/sysinfo.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/arch/arm64/include/asm/cache.h \
    $(wildcard include/config/kasan/sw/tags.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/arch/arm64/include/asm/cputype.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/arch/arm64/include/asm/sysreg.h \
    $(wildcard include/config/broken/gas/inst.h) \
    $(wildcard include/config/arm64/4k/pages.h) \
    $(wildcard include/config/arm64/16k/pages.h) \
    $(wildcard include/config/arm64/64k/pages.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/arch/arm64/include/asm/compiler.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/build_bug.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/stat.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/arch/arm64/include/asm/stat.h \
    $(wildcard include/config/compat.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/arch/arm64/include/uapi/asm/stat.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/uapi/asm-generic/stat.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/arch/arm64/include/asm/compat.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/sched.h \
    $(wildcard include/config/hw/async/binder/trans.h) \
    $(wildcard include/config/hw/reclaim/acct.h) \
    $(wildcard include/config/harmony/performance/aq.h) \
    $(wildcard include/config/hw/cgroup/pids.h) \
    $(wildcard include/config/hw/vip/thread.h) \
    $(wildcard include/config/huawei/sched/vip.h) \
    $(wildcard include/config/sched/hisi/task/min/util.h) \
    $(wildcard include/config/cmfup/devfreq.h) \
    $(wildcard include/config/cpu/isolation/opt.h) \
    $(wildcard include/config/virt/cpu/accounting/native.h) \
    $(wildcard include/config/sched/info.h) \
    $(wildcard include/config/sched/hwstatus.h) \
    $(wildcard include/config/schedstats.h) \
    $(wildcard include/config/fair/group/sched.h) \
    $(wildcard include/config/sched/walt.h) \
    $(wildcard include/config/sched/pred/load.h) \
    $(wildcard include/config/task/ravg/sum.h) \
    $(wildcard include/config/sched/migrate/spread/load.h) \
    $(wildcard include/config/sched/top/task.h) \
    $(wildcard include/config/sched/rtg.h) \
    $(wildcard include/config/rt/group/sched.h) \
    $(wildcard include/config/sched/deadline/disable.h) \
    $(wildcard include/config/hisi/swap/zdata.h) \
    $(wildcard include/config/ed/task.h) \
    $(wildcard include/config/sched/hisi/util/clamp.h) \
    $(wildcard include/config/thread/info/in/task.h) \
    $(wildcard include/config/hw/cgroup/workingset.h) \
    $(wildcard include/config/hw/futex/pi.h) \
    $(wildcard include/config/hw/rtg/sched.h) \
    $(wildcard include/config/hisi/eas/sched.h) \
    $(wildcard include/config/sched/stat/yield.h) \
    $(wildcard include/config/sched/running/avg.h) \
    $(wildcard include/config/l3cache/partition/ctrl.h) \
    $(wildcard include/config/cgroup/sched.h) \
    $(wildcard include/config/preempt/notifiers.h) \
    $(wildcard include/config/blk/dev/io/trace.h) \
    $(wildcard include/config/preempt/rcu.h) \
    $(wildcard include/config/tasks/rcu.h) \
    $(wildcard include/config/detect/mmap/sem/aq.h) \
    $(wildcard include/config/psi.h) \
    $(wildcard include/config/memcg.h) \
    $(wildcard include/config/slob.h) \
    $(wildcard include/config/compat/brk.h) \
    $(wildcard include/config/cgroups.h) \
    $(wildcard include/config/cc/stackprotector.h) \
    $(wildcard include/config/arch/has/scaled/cputime.h) \
    $(wildcard include/config/cpu/freq/times.h) \
    $(wildcard include/config/cpu/freq/power/stat.h) \
    $(wildcard include/config/virt/cpu/accounting/gen.h) \
    $(wildcard include/config/no/hz/full.h) \
    $(wildcard include/config/posix/timers.h) \
    $(wildcard include/config/sysvipc.h) \
    $(wildcard include/config/detect/hung/task.h) \
    $(wildcard include/config/optimize/mm/aq.h) \
    $(wildcard include/config/detect/huawei/hung/task.h) \
    $(wildcard include/config/auditsyscall.h) \
    $(wildcard include/config/rt/mutexes.h) \
    $(wildcard include/config/debug/mutexes.h) \
    $(wildcard include/config/trace/irqflags.h) \
    $(wildcard include/config/lockdep.h) \
    $(wildcard include/config/lockdep/crossrelease.h) \
    $(wildcard include/config/ubsan.h) \
    $(wildcard include/config/block.h) \
    $(wildcard include/config/compaction.h) \
    $(wildcard include/config/task/xacct.h) \
    $(wildcard include/config/cpusets.h) \
    $(wildcard include/config/intel/rdt.h) \
    $(wildcard include/config/futex.h) \
    $(wildcard include/config/perf/events.h) \
    $(wildcard include/config/debug/preempt.h) \
    $(wildcard include/config/numa.h) \
    $(wildcard include/config/numa/balancing.h) \
    $(wildcard include/config/task/delay/acct.h) \
    $(wildcard include/config/fault/injection.h) \
    $(wildcard include/config/latencytop.h) \
    $(wildcard include/config/function/graph/tracer.h) \
    $(wildcard include/config/kcov.h) \
    $(wildcard include/config/uprobes.h) \
    $(wildcard include/config/bcache.h) \
    $(wildcard include/config/vmap/stack.h) \
    $(wildcard include/config/security.h) \
    $(wildcard include/config/security/kshield.h) \
    $(wildcard include/config/hw/task/mem/stat.h) \
    $(wildcard include/config/hp/core.h) \
    $(wildcard include/config/preempt.h) \
    $(wildcard include/config/arch/hisi.h) \
    $(wildcard include/config/32bit/compat.h) \
    $(wildcard include/config/hisi/cpu/freq/lock/detect.h) \
    $(wildcard include/config/sched/cfs/workaround.h) \
    $(wildcard include/config/cpuset/tasks/crowded/workaround.h) \
    $(wildcard include/config/adjust/swappiness.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/uapi/linux/sched.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/uapi/linux/sched/types.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/arch/arm64/include/asm/current.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/pid.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/rculist.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/rcupdate.h \
    $(wildcard include/config/rcu/stall/common.h) \
    $(wildcard include/config/rcu/nocb/cpu.h) \
    $(wildcard include/config/tree/rcu.h) \
    $(wildcard include/config/tiny/rcu.h) \
    $(wildcard include/config/debug/objects/rcu/head.h) \
    $(wildcard include/config/hotplug/cpu.h) \
    $(wildcard include/config/prove/rcu.h) \
    $(wildcard include/config/debug/lock/alloc.h) \
    $(wildcard include/config/rcu/boost.h) \
    $(wildcard include/config/arch/weak/release/acquire.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/atomic.h \
    $(wildcard include/config/generic/atomic64.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/arch/arm64/include/asm/atomic.h \
    $(wildcard include/config/arm64/lse/atomics.h) \
    $(wildcard include/config/as/lse.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/arch/arm64/include/asm/lse.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/arch/arm64/include/asm/atomic_ll_sc.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/arch/arm64/include/asm/cmpxchg.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/bug.h \
    $(wildcard include/config/bug/on/data/corruption.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/arch/arm64/include/asm/bug.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/arch/arm64/include/asm/asm-bug.h \
    $(wildcard include/config/debug/bugverbose.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/arch/arm64/include/asm/brk-imm.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/asm-generic/bug.h \
    $(wildcard include/config/bug.h) \
    $(wildcard include/config/generic/bug/relative/pointers.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/asm-generic/atomic-long.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/irqflags.h \
    $(wildcard include/config/irqsoff/tracer.h) \
    $(wildcard include/config/preempt/tracer.h) \
    $(wildcard include/config/trace/irqflags/support.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/arch/arm64/include/asm/irqflags.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/arch/arm64/include/asm/ptrace.h \
    $(wildcard include/config/hkip/addr/limit/protection.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/arch/arm64/include/uapi/asm/ptrace.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/arch/arm64/include/asm/hwcap.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/arch/arm64/include/uapi/asm/hwcap.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/asm-generic/ptrace.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/preempt.h \
    $(wildcard include/config/preempt/count.h) \
  /home/fangqiyu/projects/mate20-root/build/kout-arm64/arch/arm64/include/generated/asm/preempt.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/asm-generic/preempt.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/thread_info.h \
    $(wildcard include/config/have/arch/within/stack/frames.h) \
    $(wildcard include/config/hardened/usercopy.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/restart_block.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/arch/arm64/include/asm/thread_info.h \
    $(wildcard include/config/arm64/sw/ttbr0/pan.h) \
    $(wildcard include/config/shadow/call/stack.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/arch/arm64/include/asm/memory.h \
    $(wildcard include/config/arm64/va/bits.h) \
    $(wildcard include/config/debug/align/rodata.h) \
    $(wildcard include/config/blk/dev/initrd.h) \
    $(wildcard include/config/hisi/mem/offline.h) \
    $(wildcard include/config/debug/virtual.h) \
    $(wildcard include/config/hisi/lb/debug.h) \
    $(wildcard include/config/sparsemem/vmemmap.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/arch/arm64/include/asm/page-def.h \
    $(wildcard include/config/arm64/page/shift.h) \
    $(wildcard include/config/arm64/cont/shift.h) \
  /home/fangqiyu/projects/mate20-root/build/kout-arm64/arch/arm64/include/generated/asm/sizes.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/asm-generic/sizes.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/sizes.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/hisi/prmem_defs.h \
    $(wildcard include/config/prmem/max/memory.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/mmdebug.h \
    $(wildcard include/config/debug/vm.h) \
    $(wildcard include/config/debug/vm/pgflags.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/asm-generic/memory_model.h \
    $(wildcard include/config/flatmem.h) \
    $(wildcard include/config/discontigmem.h) \
    $(wildcard include/config/sparsemem.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/pfn.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/arch/arm64/include/asm/stack_pointer.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/bottom_half.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/lockdep.h \
    $(wildcard include/config/lock/stat.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/arch/arm64/include/asm/processor.h \
    $(wildcard include/config/have/hw/breakpoint.h) \
    $(wildcard include/config/hisi/bypass/ssbs.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/string.h \
    $(wildcard include/config/binary/printf.h) \
    $(wildcard include/config/fortify/source.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/uapi/linux/string.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/arch/arm64/include/asm/string.h \
    $(wildcard include/config/arch/has/uaccess/flushcache.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/arch/arm64/include/asm/alternative.h \
    $(wildcard include/config/arm64/uao.h) \
    $(wildcard include/config/foo.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/arch/arm64/include/asm/cpucaps.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/arch/arm64/include/asm/insn.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/arch/arm64/include/asm/fpsimd.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/arch/arm64/include/asm/hw_breakpoint.h \
    $(wildcard include/config/have/hw/breakpoint/addr/mask.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/arch/arm64/include/asm/cpufeature.h \
    $(wildcard include/config/arm64/ssbd.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/jump_label.h \
    $(wildcard include/config/jump/label.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/arch/arm64/include/asm/virt.h \
    $(wildcard include/config/arm64/vhe.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/arch/arm64/include/asm/sections.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/asm-generic/sections.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/arch/arm64/include/asm/pgtable-hwdef.h \
    $(wildcard include/config/pgtable/levels.h) \
    $(wildcard include/config/hisi/lb.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/cpumask.h \
    $(wildcard include/config/cpumask/offstack.h) \
    $(wildcard include/config/debug/per/cpu/maps.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/threads.h \
    $(wildcard include/config/nr/cpus.h) \
    $(wildcard include/config/base/small.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/bitmap.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/rcutree.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/sem.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/time64.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/uapi/linux/time.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/math64.h \
    $(wildcard include/config/arch/supports/int128.h) \
  /home/fangqiyu/projects/mate20-root/build/kout-arm64/arch/arm64/include/generated/asm/div64.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/asm-generic/div64.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/uapi/linux/sem.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/ipc.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/spinlock.h \
    $(wildcard include/config/debug/spinlock.h) \
    $(wildcard include/config/generic/lockbreak.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/spinlock_types.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/arch/arm64/include/asm/spinlock_types.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/rwlock_types.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/arch/arm64/include/asm/spinlock.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/rwlock.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/spinlock_api_smp.h \
    $(wildcard include/config/inline/spin/lock.h) \
    $(wildcard include/config/inline/spin/lock/bh.h) \
    $(wildcard include/config/inline/spin/lock/irq.h) \
    $(wildcard include/config/inline/spin/lock/irqsave.h) \
    $(wildcard include/config/inline/spin/trylock.h) \
    $(wildcard include/config/inline/spin/trylock/bh.h) \
    $(wildcard include/config/uninline/spin/unlock.h) \
    $(wildcard include/config/inline/spin/unlock/bh.h) \
    $(wildcard include/config/inline/spin/unlock/irq.h) \
    $(wildcard include/config/inline/spin/unlock/irqrestore.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/rwlock_api_smp.h \
    $(wildcard include/config/inline/read/lock.h) \
    $(wildcard include/config/inline/write/lock.h) \
    $(wildcard include/config/inline/read/lock/bh.h) \
    $(wildcard include/config/inline/write/lock/bh.h) \
    $(wildcard include/config/inline/read/lock/irq.h) \
    $(wildcard include/config/inline/write/lock/irq.h) \
    $(wildcard include/config/inline/read/lock/irqsave.h) \
    $(wildcard include/config/inline/write/lock/irqsave.h) \
    $(wildcard include/config/inline/read/trylock.h) \
    $(wildcard include/config/inline/write/trylock.h) \
    $(wildcard include/config/inline/read/unlock.h) \
    $(wildcard include/config/inline/write/unlock.h) \
    $(wildcard include/config/inline/read/unlock/bh.h) \
    $(wildcard include/config/inline/write/unlock/bh.h) \
    $(wildcard include/config/inline/read/unlock/irq.h) \
    $(wildcard include/config/inline/write/unlock/irq.h) \
    $(wildcard include/config/inline/read/unlock/irqrestore.h) \
    $(wildcard include/config/inline/write/unlock/irqrestore.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/uidgid.h \
    $(wildcard include/config/multiuser.h) \
    $(wildcard include/config/user/ns.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/highuid.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/rhashtable.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/err.h \
  /home/fangqiyu/projects/mate20-root/build/kout-arm64/arch/arm64/include/generated/uapi/asm/errno.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/uapi/asm-generic/errno.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/uapi/asm-generic/errno-base.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/errno.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/uapi/linux/errno.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/jhash.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/unaligned/packed_struct.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/list_nulls.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/workqueue.h \
    $(wildcard include/config/debug/objects/work.h) \
    $(wildcard include/config/freezer.h) \
    $(wildcard include/config/wq/watchdog.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/timer.h \
    $(wildcard include/config/debug/objects/timers.h) \
    $(wildcard include/config/no/hz/common.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/ktime.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/time.h \
    $(wildcard include/config/arch/uses/gettimeoffset.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/seqlock.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/jiffies.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/timex.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/uapi/linux/timex.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/uapi/linux/param.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/arch/arm64/include/uapi/asm/param.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/asm-generic/param.h \
    $(wildcard include/config/hz.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/uapi/asm-generic/param.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/arch/arm64/include/asm/timex.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/arch/arm64/include/asm/arch_timer.h \
    $(wildcard include/config/arm/arch/timer/ool/workaround.h) \
    $(wildcard include/config/arm64/erratum/858921.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/smp.h \
    $(wildcard include/config/up/late/init.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/llist.h \
    $(wildcard include/config/arch/have/nmi/safe/cmpxchg.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/arch/arm64/include/asm/smp.h \
    $(wildcard include/config/arm64/acpi/parking/protocol.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/arch/arm64/include/asm/percpu.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/asm-generic/percpu.h \
    $(wildcard include/config/have/setup/per/cpu/area.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/percpu-defs.h \
    $(wildcard include/config/debug/force/weak/per/cpu.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/clocksource/arm_arch_timer.h \
    $(wildcard include/config/arm/arch/timer.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/timecounter.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/asm-generic/timex.h \
  /home/fangqiyu/projects/mate20-root/build/kout-arm64/include/generated/timeconst.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/timekeeping.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/debugobjects.h \
    $(wildcard include/config/debug/objects.h) \
    $(wildcard include/config/debug/objects/free.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/mutex.h \
    $(wildcard include/config/mutex/spin/on/owner.h) \
    $(wildcard include/config/dfx/lock/trace.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/osq_lock.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/debug_locks.h \
    $(wildcard include/config/debug/locking/api/selftests.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/uapi/linux/ipc.h \
  /home/fangqiyu/projects/mate20-root/build/kout-arm64/arch/arm64/include/generated/uapi/asm/ipcbuf.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/uapi/asm-generic/ipcbuf.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/refcount.h \
    $(wildcard include/config/refcount/full.h) \
  /home/fangqiyu/projects/mate20-root/build/kout-arm64/arch/arm64/include/generated/uapi/asm/sembuf.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/uapi/asm-generic/sembuf.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/shm.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/arch/arm64/include/asm/page.h \
    $(wildcard include/config/have/arch/pfn/valid.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/personality.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/uapi/linux/personality.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/arch/arm64/include/asm/pgtable-types.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/asm-generic/pgtable-nopud.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/asm-generic/pgtable-nop4d-hack.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/asm-generic/5level-fixup.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/asm-generic/getorder.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/uapi/linux/shm.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/uapi/asm-generic/hugetlb_encode.h \
  /home/fangqiyu/projects/mate20-root/build/kout-arm64/arch/arm64/include/generated/uapi/asm/shmbuf.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/uapi/asm-generic/shmbuf.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/arch/arm64/include/asm/shmparam.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/uapi/asm-generic/shmparam.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/kcov.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/uapi/linux/kcov.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/plist.h \
    $(wildcard include/config/debug/pi/list.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/hrtimer.h \
    $(wildcard include/config/huawei/dubai.h) \
    $(wildcard include/config/timer/stats.h) \
    $(wildcard include/config/high/res/timers.h) \
    $(wildcard include/config/time/low/res.h) \
    $(wildcard include/config/timerfd.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/rbtree.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/percpu.h \
    $(wildcard include/config/need/per/cpu/embed/first/chunk.h) \
    $(wildcard include/config/need/per/cpu/page/first/chunk.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/timerqueue.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/seccomp.h \
    $(wildcard include/config/seccomp.h) \
    $(wildcard include/config/have/arch/seccomp/filter.h) \
    $(wildcard include/config/seccomp/filter.h) \
    $(wildcard include/config/checkpoint/restore.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/uapi/linux/seccomp.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/arch/arm64/include/asm/seccomp.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/arch/arm64/include/asm/unistd.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/arch/arm64/include/uapi/asm/unistd.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/asm-generic/unistd.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/uapi/asm-generic/unistd.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/asm-generic/seccomp.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/uapi/linux/unistd.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/nodemask.h \
    $(wildcard include/config/highmem.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/numa.h \
    $(wildcard include/config/nodes/shift.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/resource.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/uapi/linux/resource.h \
  /home/fangqiyu/projects/mate20-root/build/kout-arm64/arch/arm64/include/generated/uapi/asm/resource.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/asm-generic/resource.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/uapi/asm-generic/resource.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/latencytop.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/sched/prio.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/signal_types.h \
    $(wildcard include/config/old/sigaction.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/uapi/linux/signal.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/arch/arm64/include/uapi/asm/signal.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/asm-generic/signal.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/uapi/asm-generic/signal.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/uapi/asm-generic/signal-defs.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/arch/arm64/include/uapi/asm/sigcontext.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/arch/arm64/include/uapi/asm/siginfo.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/uapi/asm-generic/siginfo.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/mm_types_task.h \
    $(wildcard include/config/arch/want/batched/unmap/tlb/flush.h) \
    $(wildcard include/config/split/ptlock/cpus.h) \
    $(wildcard include/config/arch/enable/split/pmd/ptlock.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/task_io_accounting.h \
    $(wildcard include/config/task/io/accounting.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/sched/task_stack.h \
    $(wildcard include/config/stack/growsup.h) \
    $(wildcard include/config/debug/stack/usage.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/uapi/linux/magic.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/uapi/linux/stat.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/kmod.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/umh.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/gfp.h \
    $(wildcard include/config/cma.h) \
    $(wildcard include/config/zone/dma.h) \
    $(wildcard include/config/zone/dma32.h) \
    $(wildcard include/config/zone/device.h) \
    $(wildcard include/config/zone/media.h) \
    $(wildcard include/config/memory/affinity.h) \
    $(wildcard include/config/ion/hisi/support/4gplus.h) \
    $(wildcard include/config/kzerod.h) \
    $(wildcard include/config/pm/sleep.h) \
    $(wildcard include/config/memory/isolation.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/mmzone.h \
    $(wildcard include/config/task/protect/lru.h) \
    $(wildcard include/config/force/max/zoneorder.h) \
    $(wildcard include/config/isolate/count.h) \
    $(wildcard include/config/zsmalloc.h) \
    $(wildcard include/config/hisi/page/trace.h) \
    $(wildcard include/config/refault/io/vmscan.h) \
    $(wildcard include/config/hyperhold/file/lru.h) \
    $(wildcard include/config/protect/lru/enhanced.h) \
    $(wildcard include/config/memcg/protect/lru.h) \
    $(wildcard include/config/memory/hotplug.h) \
    $(wildcard include/config/flat/node/mem/map.h) \
    $(wildcard include/config/page/extension.h) \
    $(wildcard include/config/hisi/page/tracker.h) \
    $(wildcard include/config/no/bootmem.h) \
    $(wildcard include/config/hyperhold/zswapd.h) \
    $(wildcard include/config/compaction/proactive.h) \
    $(wildcard include/config/hw/proactive/compact.h) \
    $(wildcard include/config/deferred/struct/page/init.h) \
    $(wildcard include/config/transparent/hugepage.h) \
    $(wildcard include/config/have/memory/present.h) \
    $(wildcard include/config/have/memoryless/nodes.h) \
    $(wildcard include/config/need/node/memmap/size.h) \
    $(wildcard include/config/have/memblock/node/map.h) \
    $(wildcard include/config/need/multiple/nodes.h) \
    $(wildcard include/config/have/arch/early/pfn/to/nid.h) \
    $(wildcard include/config/sparsemem/extreme.h) \
    $(wildcard include/config/memory/hotremove.h) \
    $(wildcard include/config/holes/in/zone.h) \
    $(wildcard include/config/arch/has/holes/memorymodel.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/wait.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/uapi/linux/wait.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/pageblock-flags.h \
    $(wildcard include/config/hugetlb/page.h) \
    $(wildcard include/config/hugetlb/page/size/variable.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/page-flags-layout.h \
  /home/fangqiyu/projects/mate20-root/build/kout-arm64/include/generated/bounds.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/arch/arm64/include/asm/sparsemem.h \
    $(wildcard include/config/hisi/lb/l3/extension.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/memory_hotplug.h \
    $(wildcard include/config/arch/has/add/pages.h) \
    $(wildcard include/config/have/arch/nodedata/extension.h) \
    $(wildcard include/config/have/bootmem/info/node.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/notifier.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/rwsem.h \
    $(wildcard include/config/rwsem/spin/on/owner.h) \
    $(wildcard include/config/rwsem/generic/spinlock.h) \
    $(wildcard include/config/hw/vip/semaphore.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/chipset_common/hwcfs/hwcfs_rwsem.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/chipset_common/hwqos/hwqos_rwsem.h \
  /home/fangqiyu/projects/mate20-root/build/kout-arm64/arch/arm64/include/generated/asm/rwsem.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/asm-generic/rwsem.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/srcu.h \
    $(wildcard include/config/tiny/srcu.h) \
    $(wildcard include/config/tree/srcu.h) \
    $(wildcard include/config/srcu.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/rcu_segcblist.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/srcutree.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/rcu_node_tree.h \
    $(wildcard include/config/rcu/fanout.h) \
    $(wildcard include/config/rcu/fanout/leaf.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/completion.h \
    $(wildcard include/config/lockdep/completions.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/topology.h \
    $(wildcard include/config/use/percpu/numa/node/id.h) \
    $(wildcard include/config/sched/smt.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/arch/arm64/include/asm/topology.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/arch_topology.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/asm-generic/topology.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/sysctl.h \
    $(wildcard include/config/hkip/protect/poweroff/cmd.h) \
    $(wildcard include/config/sysctl.h) \
    $(wildcard include/config/hw/dss/boost.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/uapi/linux/sysctl.h \
    $(wildcard include/config/mm/pagecache/debug.h) \
    $(wildcard include/config/huawei/bastet.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/elf.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/arch/arm64/include/asm/elf.h \
  /home/fangqiyu/projects/mate20-root/build/kout-arm64/arch/arm64/include/generated/asm/user.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/asm-generic/user.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/uapi/linux/elf.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/uapi/linux/elf-em.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/kobject.h \
    $(wildcard include/config/uevent/helper.h) \
    $(wildcard include/config/debug/kobject/release.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/sysfs.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/kernfs.h \
    $(wildcard include/config/kernfs.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/idr.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/radix-tree.h \
    $(wildcard include/config/radix/tree/multiorder.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/kobject_ns.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/kref.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/moduleparam.h \
    $(wildcard include/config/alpha.h) \
    $(wildcard include/config/ia64.h) \
    $(wildcard include/config/ppc64.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/rbtree_latch.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/cfi.h \
    $(wildcard include/config/cfi/clang/shadow.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/arch/arm64/include/asm/module.h \
    $(wildcard include/config/arm64/module/plts.h) \
    $(wildcard include/config/dynamic/ftrace.h) \
    $(wildcard include/config/randomize/base.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/asm-generic/module.h \
    $(wildcard include/config/have/mod/arch/specific.h) \
    $(wildcard include/config/modules/use/elf/rel.h) \
    $(wildcard include/config/modules/use/elf/rela.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/kallsyms.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/sched/rt.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/slab.h \
    $(wildcard include/config/debug/slab.h) \
    $(wildcard include/config/slub/debug/waste/eng/aq.h) \
    $(wildcard include/config/hw/slub/sanitize.h) \
    $(wildcard include/config/hw/slub/df.h) \
    $(wildcard include/config/failslab.h) \
    $(wildcard include/config/have/hardened/usercopy/allocator.h) \
    $(wildcard include/config/slab.h) \
    $(wildcard include/config/slub.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/mm.h \
    $(wildcard include/config/have/arch/mmap/rnd/bits.h) \
    $(wildcard include/config/have/arch/mmap/rnd/compat/bits.h) \
    $(wildcard include/config/optimize/mm/aq/hm4.h) \
    $(wildcard include/config/topn/meminfo/dump.h) \
    $(wildcard include/config/mem/soft/dirty.h) \
    $(wildcard include/config/vm/copy.h) \
    $(wildcard include/config/arch/uses/high/vma/flags.h) \
    $(wildcard include/config/x86.h) \
    $(wildcard include/config/x86/intel/memory/protection/keys.h) \
    $(wildcard include/config/ppc.h) \
    $(wildcard include/config/parisc.h) \
    $(wildcard include/config/metag.h) \
    $(wildcard include/config/x86/intel/mpx.h) \
    $(wildcard include/config/speculative/page/fault.h) \
    $(wildcard include/config/device/private.h) \
    $(wildcard include/config/device/public.h) \
    $(wildcard include/config/fs/dax.h) \
    $(wildcard include/config/shmem.h) \
    $(wildcard include/config/pm/peak.h) \
    $(wildcard include/config/debug/vm/rb.h) \
    $(wildcard include/config/hisi/buffered/readahead.h) \
    $(wildcard include/config/page/poisoning.h) \
    $(wildcard include/config/debug/pagealloc.h) \
    $(wildcard include/config/hibernation.h) \
    $(wildcard include/config/ion/hisi/cpa.h) \
    $(wildcard include/config/hugetlbfs.h) \
    $(wildcard include/config/process/reclaim.h) \
    $(wildcard include/config/fsck/boost.h) \
    $(wildcard include/config/overwrite/fault/around/bytes.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/mm_types.h \
    $(wildcard include/config/have/cmpxchg/double.h) \
    $(wildcard include/config/have/aligned/struct/page.h) \
    $(wildcard include/config/userfaultfd.h) \
    $(wildcard include/config/have/arch/compat/mmap/bases.h) \
    $(wildcard include/config/membarrier.h) \
    $(wildcard include/config/aio.h) \
    $(wildcard include/config/mmu/notifier.h) \
    $(wildcard include/config/hw/xreclaimer.h) \
    $(wildcard include/config/hmm.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/auxvec.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/uapi/linux/auxvec.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/arch/arm64/include/uapi/asm/auxvec.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/uprobes.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/xreclaimer_types.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/arch/arm64/include/asm/mmu.h \
    $(wildcard include/config/unmap/kernel/at/el0.h) \
    $(wildcard include/config/harden/branch/predictor.h) \
    $(wildcard include/config/hisi/harden/branch/predictor.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/range.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/percpu-refcount.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/bit_spinlock.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/shrinker.h \
    $(wildcard include/config/split/shrinker.h) \
    $(wildcard include/config/split/shrinker/debug.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/page_ext.h \
    $(wildcard include/config/idle/page/tracking.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/stacktrace.h \
    $(wildcard include/config/stacktrace.h) \
    $(wildcard include/config/user/stacktrace/support.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/stackdepot.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/hisi/page_tracker.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/page_ref.h \
    $(wildcard include/config/hisi/cma/debug.h) \
    $(wildcard include/config/debug/page/ref.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/page-flags.h \
    $(wildcard include/config/hisi/kerneldump.h) \
    $(wildcard include/config/arch/uses/pg/uncached.h) \
    $(wildcard include/config/memory/failure.h) \
    $(wildcard include/config/stop/page/ref.h) \
    $(wildcard include/config/zram/non/compress.h) \
    $(wildcard include/config/hmfs/fs.h) \
    $(wildcard include/config/mas/unistore/preserve.h) \
    $(wildcard include/config/swap.h) \
    $(wildcard include/config/thp/swap.h) \
    $(wildcard include/config/ksm.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/tracepoint-defs.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/static_key.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/memremap.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/ioport.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/arch/arm64/include/asm/pgtable.h \
    $(wildcard include/config/arm64/strict/break/before/make.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/arch/arm64/include/asm/proc-fns.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/arch/arm64/include/asm/pgtable-prot.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/arch/arm64/include/asm/fixmap.h \
    $(wildcard include/config/acpi/apei/ghes.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/arch/arm64/include/asm/boot.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/asm-generic/fixmap.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/asm-generic/pgtable.h \
    $(wildcard include/config/have/arch/transparent/hugepage/pud.h) \
    $(wildcard include/config/have/arch/soft/dirty.h) \
    $(wildcard include/config/arch/enable/thp/migration.h) \
    $(wildcard include/config/have/arch/huge/vmap.h) \
    $(wildcard include/config/x86/espfix64.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/huge_mm.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/sched/coredump.h \
    $(wildcard include/config/core/dump/default/elf/headers.h) \
    $(wildcard include/config/hisi/svm.h) \
    $(wildcard include/config/arm/smmu/v3.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/fs.h \
    $(wildcard include/config/rmap/trylock.h) \
    $(wildcard include/config/fs/posix/acl.h) \
    $(wildcard include/config/cgroup/writeback.h) \
    $(wildcard include/config/ima.h) \
    $(wildcard include/config/fsnotify.h) \
    $(wildcard include/config/fs/encryption.h) \
    $(wildcard include/config/file/map.h) \
    $(wildcard include/config/protect/lru/debug.h) \
    $(wildcard include/config/epoll.h) \
    $(wildcard include/config/mas/order/preserve.h) \
    $(wildcard include/config/file/locking.h) \
    $(wildcard include/config/unicode.h) \
    $(wildcard include/config/quota.h) \
    $(wildcard include/config/f2fs/journal/append.h) \
    $(wildcard include/config/mandatory/file/locking.h) \
    $(wildcard include/config/blk/wbt.h) \
    $(wildcard include/config/migration.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/wait_bit.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/kdev_t.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/uapi/linux/kdev_t.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/dcache.h \
    $(wildcard include/config/kswapd/protect/dcache.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/rculist_bl.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/list_bl.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/lockref.h \
    $(wildcard include/config/arch/use/cmpxchg/lockref.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/stringhash.h \
    $(wildcard include/config/dcache/word/access.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/hash.h \
    $(wildcard include/config/have/arch/hash.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/path.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/list_lru.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/capability.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/uapi/linux/capability.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/semaphore.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/fcntl.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/uapi/linux/fcntl.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/arch/arm64/include/uapi/asm/fcntl.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/uapi/asm-generic/fcntl.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/uapi/linux/fiemap.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/migrate_mode.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/percpu-rwsem.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/rcuwait.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/rcu_sync.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/delayed_call.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/uuid.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/uapi/linux/uuid.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/errseq.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/uapi/linux/fs.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/uapi/linux/limits.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/uapi/linux/ioctl.h \
  /home/fangqiyu/projects/mate20-root/build/kout-arm64/arch/arm64/include/generated/uapi/asm/ioctl.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/asm-generic/ioctl.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/uapi/asm-generic/ioctl.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/hisi/pagecache_debug.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/quota.h \
    $(wildcard include/config/quota/netlink/interface.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/percpu_counter.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/uapi/linux/dqblk_xfs.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/dqblk_v1.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/dqblk_v2.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/dqblk_qtree.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/projid.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/uapi/linux/quota.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/nfs_fs_i.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/vmstat.h \
    $(wildcard include/config/vm/event/counters.h) \
    $(wildcard include/config/debug/tlbflush.h) \
    $(wildcard include/config/debug/vm/vmacache.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/vm_event_item.h \
    $(wildcard include/config/kswapd/debug.h) \
    $(wildcard include/config/memory/balloon.h) \
    $(wildcard include/config/balloon/compaction.h) \
    $(wildcard include/config/hyperhold.h) \
    $(wildcard include/config/hw/vip/dr.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/hisi/mem_trace.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/kmemleak.h \
    $(wildcard include/config/debug/kmemleak.h) \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/vmalloc.h \
  /home/fangqiyu/projects/mate20-root/build/Code_Opensource/kernel/include/linux/kasan.h \

/home/fangqiyu/projects/mate20-root/work/diag/capmod/capmod.o: $(deps_/home/fangqiyu/projects/mate20-root/work/diag/capmod/capmod.o)

$(deps_/home/fangqiyu/projects/mate20-root/work/diag/capmod/capmod.o):
