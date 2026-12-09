#!/usr/bin/env python3
"""Single-process gdb observation: qemu + gdb driven from one Python call.

Round 8 failed because qemu was started as a background shell job and got
reaped.  Here both processes are children of this script for its whole
lifetime, and gdb is given a bounded async run so `continue` cannot block
forever.
"""
import os, signal, socket, subprocess, sys, tempfile, time

ROOT = "/home/fangqiyu/projects/mate20-root"
QEMU = os.path.expanduser("~/qemu-arm64/root/usr/bin/qemu-system-aarch64")
GDB  = f"{ROOT}/toolchain/aarch64--glibc--stable-2020.02-2/bin/aarch64-linux-gdb"
VMLINUX = f"{ROOT}/build/kout-arm64/vmlinux"

def main():
    binary = sys.argv[1]
    if not binary.startswith("/"):
        binary = os.path.join(ROOT, binary)
    settle = float(sys.argv[2]) if len(sys.argv) > 2 else 30.0

    subprocess.run(["fakeroot", "--", "bash", f"{ROOT}/scripts/mk-initramfs.sh", binary],
                   cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)

    q = subprocess.Popen(
        [QEMU, "-machine", "virt", "-cpu", "cortex-a76", "-smp", "8", "-m", "2048",
         "-kernel", f"{ROOT}/build/kout-arm64/arch/arm64/boot/Image",
         "-initrd", f"{ROOT}/build/initramfs.cpio.gz",
         "-append", "console=ttyAMA0 earlycon=pl011,0x9000000 panic=1 hhee_enable=false nokaslr",
         "-nographic", "-no-reboot", "-s"],
        cwd=ROOT, stdout=open("/tmp/qemu_obs.log", "wb"), stderr=subprocess.STDOUT)
    try:
        # wait for the stub
        for _ in range(40):
            try:
                socket.create_connection(("127.0.0.1", 1234), timeout=1).close()
                break
            except OSError:
                time.sleep(0.5)

        script = os.path.join(tempfile.gettempdir(), "gl2.gdb")
        with open(script, "w") as f:
            f.write(f"""
set pagination off
set confirm off
set remotetimeout 10
file {VMLINUX}
target remote :1234
hbreak rt_mutex_adjust_prio_chain
continue
echo ==== HIT ====
printf "task=%p chwalk=%d next_lock=%p\\n", $x0, $x1, $x4
set $w = ((struct task_struct*)$x0)->pi_blocked_on
printf "pi_blocked_on=%p\\n", $w
x/12gx $w
printf "lock=%p prio=%d task=%p\\n", ((struct rt_mutex_waiter*)$w)->lock, ((struct rt_mutex_waiter*)$w)->prio, ((struct rt_mutex_waiter*)$w)->task
detach
quit
""")
        g = subprocess.Popen([GDB, "-batch", "-x", script],
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        # give the exploit time to reach the walk
        time.sleep(settle)
        try:
            out, _ = g.communicate(timeout=25)
        except subprocess.TimeoutExpired:
            g.kill()
            out, _ = g.communicate()
            out = (out or "") + "\n[gdb timed out waiting for the breakpoint]"
        print(out[-5000:])
    finally:
        q.send_signal(signal.SIGKILL)
        try: q.wait(timeout=10)
        except Exception: pass
        try:
            print("=== qemu serial tail ===")
            print(open("/tmp/qemu_obs.log", errors="replace").read()[-1500:])
        except Exception: pass

if __name__ == "__main__":
    main()
