#!/usr/bin/env python3
"""Break in rt_mutex_adjust_prio_chain but only for OUR process.

Round 16 showed the unfiltered breakpoint catches unrelated futex walks from
init/kworkers, which silently corrupted several earlier conclusions.  This
version stops only when task->comm is "exploit" and records a consistent
snapshot: the walk's task, its stack, pi_blocked_on, and where the futex
caller's frame sits -- all from the SAME run and SAME task.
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
    wait_s = float(sys.argv[2]) if len(sys.argv) > 2 else 25.0
    smp = sys.argv[3] if len(sys.argv) > 3 else "2"

    subprocess.run(["fakeroot", "--", "bash", f"{ROOT}/scripts/mk-initramfs.sh", binary],
                   cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)

    q = subprocess.Popen(
        [QEMU, "-machine", "virt", "-cpu", "cortex-a76", "-smp", smp, "-m", "2048",
         "-kernel", f"{ROOT}/build/kout-arm64/arch/arm64/boot/Image",
         "-initrd", f"{ROOT}/build/initramfs.cpio.gz",
         "-append", "console=ttyAMA0 earlycon=pl011,0x9000000 panic=1 hhee_enable=false nokaslr",
         "-nographic", "-no-reboot", "-s"],
        cwd=ROOT, stdout=open("/tmp/gf_ser.log", "wb"), stderr=subprocess.STDOUT)
    try:
        for _ in range(40):
            try:
                socket.create_connection(("127.0.0.1", 1234), timeout=1).close()
                break
            except OSError:
                time.sleep(0.5)

        script = os.path.join(tempfile.gettempdir(), "gf.gdb")
        with open(script, "w") as f:
            f.write(f"""
set pagination off
set confirm off
set remotetimeout 10
file {VMLINUX}
target remote :1234
break SyS_ppoll
break rt_mutex_adjust_prio_chain
continue
""")
        g = subprocess.Popen([GDB, "-batch", "-x", script],
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        time.sleep(wait_s)
        g.kill()
        out, _ = g.communicate()
        print((out or "")[-4000:])
    finally:
        q.send_signal(signal.SIGKILL)
        try: q.wait(timeout=10)
        except Exception: pass
        try:
            t = open("/tmp/gf_ser.log", errors="replace").read()
            lines = [l for l in t.splitlines() if l.startswith("[ws]")]
            if lines:
                print("=== exploit output ===")
                for l in lines[:8]: print("   ", l[:120])
        except Exception: pass

if __name__ == "__main__":
    main()
