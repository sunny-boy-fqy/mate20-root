#!/usr/bin/env python3
"""Break inside rt_mutex_adjust_prio_chain and dump the waiter it is walking.

Boots with nokaslr so vmlinux symbols are valid, then attaches gdb, sets the
breakpoint, and lets the machine run.  When the exploit triggers the walk we
stop and print exactly which waiter pointer the kernel is using -- the direct
observation that crash-address inference could not provide.
"""
import os, signal, subprocess, sys, tempfile, time

ROOT = "/home/fangqiyu/projects/mate20-root"
QEMU = os.path.expanduser("~/qemu-arm64/root/usr/bin/qemu-system-aarch64")
GDB  = f"{ROOT}/toolchain/aarch64--glibc--stable-2020.02-2/bin/aarch64-linux-gdb"
VMLINUX = f"{ROOT}/build/kout-arm64/vmlinux"

def main():
    binary = sys.argv[1]
    if not binary.startswith("/"):
        binary = os.path.join(ROOT, binary)
    wait_s = float(sys.argv[2]) if len(sys.argv) > 2 else 35.0

    subprocess.run(["fakeroot", "--", "bash", f"{ROOT}/scripts/mk-initramfs.sh", binary],
                   cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)

    # boot paused, attach gdb, then continue -- so the breakpoint is set before
    # the kernel ever reaches the walk
    q = subprocess.Popen(
        [QEMU, "-machine", "virt", "-cpu", "cortex-a76", "-smp", "8", "-m", "2048",
         "-kernel", f"{ROOT}/build/kout-arm64/arch/arm64/boot/Image",
         "-initrd", f"{ROOT}/build/initramfs.cpio.gz",
         "-append", "console=ttyAMA0 earlycon=pl011,0x9000000 panic=1 hhee_enable=false nokaslr",
         "-nographic", "-no-reboot", "-s", "-S"],
        cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(2)

    script = os.path.join(tempfile.gettempdir(), "gl_watch.gdb")
    with open(script, "w") as f:
        f.write(f"""
set pagination off
set confirm off
set remotetimeout 30
file {VMLINUX}
target remote :1234
break rt_mutex_adjust_prio_chain
continue
echo ==== STOPPED ====
printf "x0 (task) = %p\\n", $x0
set $w = ((struct task_struct*)$x0)->pi_blocked_on
printf "pi_blocked_on = %p\\n", $w
x/12gx $w
printf "lock = %p\\n", ((struct rt_mutex_waiter*)$w)->lock
printf "prio = %d\\n", ((struct rt_mutex_waiter*)$w)->prio
printf "task = %p\\n", ((struct rt_mutex_waiter*)$w)->task
detach
quit
""")
    try:
        out = subprocess.run([GDB, "-batch", "-x", script],
                             capture_output=True, text=True, timeout=150)
        print(out.stdout[-6000:])
        if out.stderr.strip():
            print("--stderr--", out.stderr[-1200:], file=sys.stderr)
    except subprocess.TimeoutExpired:
        print("TIMEOUT: breakpoint never hit within the window")
    finally:
        q.send_signal(signal.SIGKILL)
        q.wait(timeout=10)

if __name__ == "__main__":
    main()
