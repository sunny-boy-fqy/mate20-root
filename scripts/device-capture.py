#!/usr/bin/env python3
"""Stream a device-side log file to the host in real time.

Usage:
    python3 scripts/device-capture.py <serial> <remote-log> <raw-out> <ts-out> [--timeout S]

The capture runs `adb -s SERIAL exec-out "tail -n +1 -f <remote-log>"`, reads the
pipe with select() and writes:
  - <raw-out>: the exact bytes received (flushed per chunk, fsynced on end)
  - <ts-out>:  one line per received newline, prefixed with host epoch + elapsed
`--timeout` is a whole-capture deadline only; an idle select() timeout never ends
the capture.  The capture ends on adb EOF (device reboot/USB loss) or the deadline.
Both output files are overwritten at start; for a reattach after a capture death use
new output file names (then merge by device-file byte offset).
Run it as a managed background job (no short harness timeout).
"""
import argparse
import errno
import os
import select
import signal
import subprocess
import sys
import time


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("serial")
    ap.add_argument("remote")
    ap.add_argument("raw")
    ap.add_argument("ts")
    ap.add_argument("--timeout", type=float, default=14400.0,
                    help="whole-capture deadline in seconds (default 4h)")
    ap.add_argument("--heartbeat", type=float, default=60.0,
                    help="write an idle marker to the ts file every N s")
    args = ap.parse_args()

    raw_path = os.path.abspath(args.raw)
    ts_path = os.path.abspath(args.ts)
    os.makedirs(os.path.dirname(raw_path), exist_ok=True)
    os.makedirs(os.path.dirname(ts_path), exist_ok=True)

    raw = open(raw_path, "wb", buffering=0)
    ts = open(ts_path, "w", buffering=1)
    errpath = ts_path + ".adb-stderr"
    err = open(errpath, "ab", buffering=0)

    cmd = ["adb", "-s", args.serial, "exec-out",
           f"tail -n +1 -f {args.remote}"]
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=err, bufsize=0)
    fd = proc.stdout.fileno()
    os.set_blocking(fd, False)

    interrupted = False

    def on_signal(_signum, _frame):
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, on_signal)
    signal.signal(signal.SIGINT, on_signal)

    start = time.time()
    last_data = start
    last_hb = start
    buf = b""
    nbytes = 0
    nlines = 0
    eof = False
    timed_out = False

    ts.write(f"# capture start {time.strftime('%Y-%m-%dT%H:%M:%S%z')} "
             f"adb_pid={proc.pid} remote={args.remote}\n")

    def sync_all():
        raw.flush()
        ts.flush()
        try:
            os.fsync(raw.fileno())
            os.fsync(ts.fileno())
        except OSError:
            pass

    try:
        while True:
            now = time.time()
            if now - start > args.timeout:
                timed_out = True
                break
            r, _, _ = select.select([fd], [], [], 0.2)
            if r:
                try:
                    data = os.read(fd, 65536)
                except BlockingIOError:
                    data = b""
                except OSError as e:
                    if e.errno == errno.EINTR:
                        continue
                    raise
                if not data:
                    eof = True
                    break
                t = time.time()
                last_data = t
                raw.write(data)
                raw.flush()
                nbytes += len(data)
                buf += data
                while b"\n" in buf:
                    line, buf = buf.split(b"\n", 1)
                    ts.write(f"{t:.3f} +{t-start:.3f} "
                             f"{line.decode('utf-8', 'replace')}\n")
                    nlines += 1
                ts.flush()
            else:
                if proc.poll() is not None:
                    eof = True
                    break
                if now - last_hb >= args.heartbeat:
                    ts.write(f"# idle +{now-start:.1f}s "
                             f"silent={now-last_data:.1f}s "
                             f"bytes={nbytes} lines={nlines}\n")
                    ts.flush()
                    last_hb = now
    except KeyboardInterrupt:
        interrupted = True
    finally:
        if buf:
            ts.write(f"# partial_at_end +{time.time()-start:.3f} "
                     f"{buf.decode('utf-8', 'replace')}\n")
        if timed_out:
            ts.write(f"# total timeout {args.timeout}s reached; "
                     f"terminating adb\n")
        if interrupted:
            ts.write("# interrupted; terminating adb\n")
        if timed_out or interrupted:
            try:
                proc.terminate()
            except Exception:
                pass
        try:
            proc.wait(timeout=5)
        except Exception:
            try:
                proc.terminate()
                proc.wait(timeout=2)
            except Exception:
                proc.kill()
        rc = proc.poll()
        ts.write(f"# capture end {time.strftime('%Y-%m-%dT%H:%M:%S%z')} "
                 f"+{time.time()-start:.3f}s eof={eof} timeout={timed_out} "
                 f"interrupted={interrupted} rc={rc} "
                 f"bytes={nbytes} lines={nlines}\n")
        sync_all()
        raw.close()
        ts.close()
        err.close()

    print(f"capture end: eof={eof} timeout={timed_out} "
          f"interrupted={interrupted} rc={rc} "
          f"bytes={nbytes} lines={nlines} "
          f"elapsed={time.time()-start:.1f}s")
    if timed_out:
        return 2
    if interrupted:
        return 3
    return 0 if eof else 1


if __name__ == "__main__":
    sys.exit(main())
