"""Time cached PrepareQC verification against the stock release Iroha/blst worker on macOS.

Pass --capture <iroha>/dist/makoto-cached-vs-rust-bls-20261204. Build this
directory with kamotsu build for the current worker, or use --retained-makoto
to reproduce the baseline with the checked executable bundled with the capture.
Prints the raw samples, medians, load averages and input identities as JSON.
"""

import argparse
from contextlib import ExitStack, contextmanager
import ctypes
import hashlib
import json
import os
from pathlib import Path
import platform
import statistics
import subprocess
import sys
import time


class Usage(ctypes.Structure):
    # Darwin rusage_info_v0 from sys/resource.h.
    _fields_ = [
        ("uuid", ctypes.c_ubyte * 16),
        ("user", ctypes.c_uint64),
        ("system", ctypes.c_uint64),
        ("counters", ctypes.c_uint64 * 8),
    ]


def cpu_clock():
    proc = ctypes.CDLL("/usr/lib/libproc.dylib", use_errno=True)
    system = ctypes.CDLL("/usr/lib/libSystem.B.dylib")
    timebase = (ctypes.c_uint32 * 2)()
    if system.mach_timebase_info(ctypes.byref(timebase)):
        raise RuntimeError("could not read Mach timebase")

    def ticks(pid):
        value = Usage()
        if proc.proc_pid_rusage(pid, 0, ctypes.byref(value)):
            raise OSError(ctypes.get_errno(), "could not read child CPU usage")
        return value.user + value.system

    # Check whether this system reports absolute-time units or nanoseconds.
    pid = os.getpid()
    start_ticks = ticks(pid)
    start_ns = time.process_time_ns()
    while time.process_time_ns() - start_ns < 100_000_000:
        pass
    elapsed_ns = time.process_time_ns() - start_ns
    elapsed_ticks = ticks(pid) - start_ticks
    unit = min((1.0, timebase[0] / timebase[1]),
               key=lambda ratio: abs(elapsed_ticks * ratio / elapsed_ns - 1))
    if abs(elapsed_ticks * unit / elapsed_ns - 1) >= 0.04:
        raise RuntimeError("process CPU clock calibration failed")
    return ticks, unit


def file_hash(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def setup_packet(fixtures, seats):
    def read(name):
        return (fixtures / f"{name}-{seats}.bin").read_bytes()

    roster = read("roster")
    if roster[:4] != seats.to_bytes(4, "big") or len(roster) != 4 + 50 * seats:
        raise ValueError("invalid roster framing")
    keys = bytearray()
    for start in range(4, len(roster), 50):
        if roster[start:start + 2] != b"\x00\x30":
            raise ValueError("invalid public-key length")
        keys.extend(roster[start + 2:start + 50])

    # Check the known canonical suffix. The stock worker decodes and checks
    # the entire certificate, admits every proof of possession and derives
    # both digests before announcing readiness.
    selected = seats - (seats - 1) // 3
    width = (seats + 7) // 8
    bitmap = (((1 << selected) - 1) << (seats - selected)).to_bytes(width, "little")
    frame = read("prepare")
    suffix = width.to_bytes(8, "little") + bitmap + b"\x61\x60"
    if not frame[:-96].endswith(suffix):
        raise ValueError("unexpected bitmap or signature framing in stock QC")

    def vote_digest(view):
        return hashlib.sha256(
            b"sumeragi/sig\x02" + bytes([1]) * 32 + (3).to_bytes(8, "big")
            + bytes([2]) * 32 + (67).to_bytes(8, "big") + view.to_bytes(8, "big")
            + bytes([3]) * 32 + bytes([4]) * 32
        ).digest()

    view = 2**64 - 4
    digest = vote_digest(view)
    if read("digest") != digest:
        raise ValueError("unexpected PrepareQC vote digest")
    return bytes([seats]) + keys + bitmap.ljust(4, b"\0") + digest + vote_digest(view - 1) + frame[-96:]


@contextmanager
def worker(command, setup):
    child = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                             env={**os.environ, "PATH": ""})
    try:
        child.stdin.write(setup)
        child.stdin.flush()
        if child.stdout.readline() != b"ready\n":
            raise RuntimeError(f"{command[0]} failed fixture admission")
        yield child
    finally:
        child.stdin.close()
        child.stdout.close()
        status = child.wait()
        if status:
            raise RuntimeError(f"{command[0]} exited with status {status}")


def batch(child, selectors, ticks, unit):
    cpu_start = ticks(child.pid)
    start = time.monotonic_ns()
    child.stdin.write(bytes([len(selectors)]) + selectors)
    child.stdin.flush()
    result = child.stdout.readline()
    elapsed = time.monotonic_ns() - start
    cpu = (ticks(child.pid) - cpu_start) * unit
    if result != f"{selectors.count(0)}\n".encode():
        raise ValueError(f"incorrect number of valid signatures: {result!r}")
    per_check = 1_000_000 * len(selectors)
    return {"cpu_ms": cpu / per_check, "wall_ms": elapsed / per_check}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--capture", type=Path, required=True)
    parser.add_argument("--makoto", type=Path, default=Path(__file__).parent / "target/debug/cached_bls_bench")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--retained-makoto", action="store_true")
    group.add_argument("--with-baseline", action="store_true",
                       help="interleave the retained and current Makoto workers with Rust")
    args = parser.parse_args()
    if sys.platform != "darwin":
        parser.error("the cached probe capture and process CPU clock require macOS")
    capture = args.capture.resolve()
    fixtures = capture / "fixtures"
    rust = capture / "rust_probe"
    baseline = capture / "makoto/target/debug/quorum_bench"
    makoto = baseline if args.retained_makoto else args.makoto.resolve()
    ticks, unit = cpu_clock()
    report = {
        "machine": platform.platform(), "cpu_ns_per_tick": unit,
        "load_before": os.getloadavg(), "batch_size": 16, "rounds": 30,
        "executables": {"Makoto": file_hash(makoto), "Rust": file_hash(rust)},
        "fixtures": {p.name: file_hash(p) for p in sorted(fixtures.glob("*.bin"))},
        "sizes": [],
    }
    if args.with_baseline:
        report["executables"]["Baseline"] = file_hash(baseline)
    for seats in (4, 7, 10, 31):
        packet = setup_packet(fixtures, seats)
        with ExitStack() as stack:
            workers = {
                "Makoto": stack.enter_context(worker([makoto], bytes([seats]) if args.retained_makoto else packet)),
                "Rust": stack.enter_context(worker([rust, str(seats), fixtures], b"")),
            }
            if args.with_baseline:
                workers["Baseline"] = stack.enter_context(worker([baseline], bytes([seats])))
            for child in workers.values():
                for selectors in (b"\x00", b"\x01", b"\x00\x01\x00\x01"):
                    batch(child, selectors, ticks, unit)
            samples = {name: [] for name in workers}
            for _ in range(report["rounds"]):
                for name, child in workers.items():
                    samples[name].append(batch(child, bytes(report["batch_size"]), ticks, unit))
            medians = {name: {key: statistics.median(s[key] for s in rows) for key in rows[0]}
                       for name, rows in samples.items()}
            report["sizes"].append({"seats": seats, "load": os.getloadavg(), "medians": medians,
                                    "samples": samples})
    print(json.dumps(report))


if __name__ == "__main__":
    main()
