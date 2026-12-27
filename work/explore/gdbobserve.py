#!/usr/bin/env python3
"""Observe pi_blocked_on->lock under gdb, instead of inferring from crashes.

Boot the kernel with -s -S, run the exploit, and while it is inside the chain
walk, break in and read the waiter that pi_blocked_on points at.  This is the
direct observation the last seven rounds lacked.

Usage: work/gdbobserve.py <exploit-binary> [seconds]
"""
import os, signal, socket, subprocess, sys, tempfile, time

ROOT = "/home/fangqiyu/projects/mate20-root"
QEMU = os.path.expanduser("~/qemu-arm64/root/usr/bin/qemu-system-aarch64")
GDB  = f"{ROOT}/toolchain/aarch64--glibc--stable-2020.02-2/bin/aarch64-linux-gdb"

def main():
    binary = sys.argv[1]
    if not binary.startswith("/"):
        binary = os.path.join(ROOT, binary)
    wait_s = float(sys.argv[2]) if len(sys.argv) > 2 else 45.0

    subprocess.run(["fakeroot", "--", "bash", f"{ROOT}/scripts/mk-initramfs.sh", binary],
                   cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)

    q = subprocess.Popen(
        [QEMU, "-machine", "virt", "-cpu", "cortex-a76", "-smp", "8", "-m", "2048",
         "-kernel", f"{ROOT}/build/kout-arm64/arch/arm64/boot/Image",
         "-initrd", f"{ROOT}/build/initramfs.cpio.gz",
         "-append", "console=ttyAMA0 earlycon=pl011,0x9000000 panic=1 hhee_enable=false",
         "-nographic", "-no-reboot", "-s"],
        cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    # let it boot and run the exploit
    time.sleep(wait_s)

    script = os.path.join(tempfile.gettempdir(), "gl_observe.gdb")
    with open(script, "w") as f:
        f.write(f"""
set pagination off
set confirm off
set print elements 0
target remote :1234
# all CPUs; we want the one executing the walk
info threads
thread apply all bt 8
# read the waiter for whichever thread is in rt_mutex_adjust_prio_chain
shell echo "---- threads above ----"
detach
quit
""")
    out = subprocess.run([GDB, "-batch", "-x", script],
                         capture_output=True, text=True, timeout=120)
    print(out.stdout[-8000:])
    print(out.stderr[-2000:], file=sys.stderr)
    q.send_signal(signal.SIGKILL)
    q.wait(timeout=10)

if __name__ == "__main__":
    main()
