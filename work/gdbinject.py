#!/usr/bin/env python3
"""Prove causality by writing memory at the breakpoint.

If we can make the walk behave differently purely by writing to
`task->pi_blocked_on` at the breakpoint, we have a controlled experiment that
does not depend on any userspace carrier.  That isolates "what the walk reads"
from "how we got bytes there".
"""
import os, signal, socket, subprocess, sys, tempfile, time

ROOT = "/home/fangqiyu/projects/mate20-root"
QEMU = os.path.expanduser("~/qemu-arm64/root/usr/bin/qemu-system-aarch64")
GDB  = f"{ROOT}/toolchain/aarch64--glibc--stable-2020.02-2/bin/aarch64-linux-gdb"
VMLINUX = f"{ROOT}/build/kout-arm64/vmlinux"

def main():
    binary = sys.argv[1]
    mode = sys.argv[2] if len(sys.argv) > 2 else "noop"
    settle = float(sys.argv[3]) if len(sys.argv) > 3 else 25.0
    if not binary.startswith("/"):
        binary = os.path.join(ROOT, binary)

    subprocess.run(["fakeroot", "--", "bash", f"{ROOT}/scripts/mk-initramfs.sh", binary],
                   cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)

    q = subprocess.Popen(
        [QEMU, "-machine", "virt", "-cpu", "cortex-a76", "-smp", "8", "-m", "2048",
         "-kernel", f"{ROOT}/build/kout-arm64/arch/arm64/boot/Image",
         "-initrd", f"{ROOT}/build/initramfs.cpio.gz",
         "-append", "console=ttyAMA0 earlycon=pl011,0x9000000 panic=1 hhee_enable=false nokaslr",
         "-nographic", "-no-reboot", "-s"],
        cwd=ROOT, stdout=open("/tmp/qemu_inj.log", "wb"), stderr=subprocess.STDOUT)
    try:
        for _ in range(40):
            try:
                socket.create_connection(("127.0.0.1", 1234), timeout=1).close()
                break
            except OSError:
                time.sleep(0.5)

        inject = ""
        if mode == "lockzero":
            # make waiter->lock NULL; if the walk consumes it we should fault at 0x0+off
            inject = 'set ((struct rt_mutex_waiter*)$w)->lock = 0\n'
        elif mode == "lockdead":
            inject = 'set ((struct rt_mutex_waiter*)$w)->lock = 0xdead0000dead0000\n'
        elif mode == "prio":
            inject = 'set ((struct rt_mutex_waiter*)$w)->prio = 1\n'
        elif mode == "whoami":
            # Which task owns the stack that pi_blocked_on points into?
            inject = """
printf "task->stack  = %p\n", ((struct task_struct*)$x0)->stack
printf "task->pid    = %d  comm=%s\n", ((struct task_struct*)$x0)->pid, ((struct task_struct*)$x0)->comm
set $st = ((struct task_struct*)$x0)->stack
printf "pi_blocked_on - task->stack = %ld\n", (long)$w - (long)$st
printf "inside own stack? %d\n", ((long)$w >= (long)$st && (long)$w < (long)$st + 0x4000)
""",

        script = os.path.join(tempfile.gettempdir(), "gl3.gdb")
        with open(script, "w") as f:
            f.write(f"""
set pagination off
set confirm off
set remotetimeout 10
file {VMLINUX}
target remote :1234
hbreak rt_mutex_adjust_prio_chain
continue
set $w = ((struct task_struct*)$x0)->pi_blocked_on
echo ==== AT BREAKPOINT, mode={mode} ====
printf "waiter=%p lock=%p prio=%d\\n", $w, ((struct rt_mutex_waiter*)$w)->lock, ((struct rt_mutex_waiter*)$w)->prio
{inject}printf "after inject: lock=%p prio=%d\\n", ((struct rt_mutex_waiter*)$w)->lock, ((struct rt_mutex_waiter*)$w)->prio
continue
echo ==== RETURNED / STOPPED AGAIN ====
info registers pc
detach
quit
""")
        g = subprocess.Popen([GDB, "-batch", "-x", script],
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        time.sleep(settle)
        try:
            out, _ = g.communicate(timeout=25)
        except subprocess.TimeoutExpired:
            g.kill(); out, _ = g.communicate()
            out = (out or "") + "\n[gdb timed out]"
        print(out[-4000:])
    finally:
        q.send_signal(signal.SIGKILL)
        try: q.wait(timeout=10)
        except Exception: pass
        try:
            tail = open("/tmp/qemu_inj.log", errors="replace").read()[-1200:]
            if tail.strip():
                print("=== qemu tail ===")
                print(tail)
        except Exception: pass

if __name__ == "__main__":
    main()
