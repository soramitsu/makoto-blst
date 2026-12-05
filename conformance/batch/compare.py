"""Compare complete ordered decisions and benchmark distinct stock-signed Prepare/Commit digests."""
import argparse
from contextlib import ExitStack
import importlib.util
import json
import os
from pathlib import Path
import statistics
import subprocess
import sys
import time
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("cached_bench", HERE.parent / "cached/bench.py")
cached = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cached)


def decisions(child, selectors):
    child.stdin.write(bytes([len(selectors)]) + bytes(selectors))
    child.stdin.flush()
    result = child.stdout.readline()
    if not result.endswith(b"\n") or len(result) != len(selectors) + 1:
        raise ValueError(f"worker returned an incomplete decision vector {result!r}")
    return result[:-1]


def cases(all_positions=False):
    yield []
    for size in (1, 2, 8, 32, 128):
        yield [0] * size
    for n in (1, 2, 8):
        for j in range(n):
            for change in range(1, 8):
                case = [0] * n
                case[j] = change
                yield case
            case = [0] * n
            case[j] = 1
            case[(j + 2) % n] = 2
            yield case
    # A pair of transposed signatures preserves an unweighted aggregate equation.
    for j in range(0, 8, 2):
        case = [0] * 8
        case[j:j + 2] = [5, 5]
        yield case
    yield [0, 1, 2, 3, 4, 5, 0, 0] * 16
    # Every slot of a full batch is valid in one mask and invalid in the other.
    yield [0, 6] * 64
    yield [7, 0] * 64
    if all_positions:
        # A well-encoded signature on the wrong digest forces a completed
        # product check and individual fallback, even in the last slot.
        for position in range(128):
            case = [0] * 128
            case[position] = 1
            yield case


def regroup_pairs(makoto, rust, fixture):
    roster_size, row_size = 4 * 48, 1 + 32 + 96
    if len(fixture) != roster_size + 128 * row_size:
        raise ValueError("unexpected stock roster or signed row count")
    rows = [fixture[pos:pos + row_size] for pos in range(roster_size, len(fixture), row_size)]
    with cached.worker([rust], b"") as worker:
        # These mutations leave the digest and selected keys of each row intact.
        stock = {change: decisions(worker, [change] * 128) for change in (0, 2, 6, 7)}
    yes = no = batches = 0
    for index in range(32):
        first = (53 * index + 1) % 128
        second = first if index % 4 == 0 else (97 * index + 44) % 128
        packet = fixture[:roster_size] + rows[first] + rows[second] + b"".join(rows[2:])
        with cached.worker([makoto], packet) as worker:
            for left, right in ((0, 0), (2, 0), (0, 6), (7, 2)):
                expected = bytes([stock[left][first], stock[right][second]])
                if decisions(worker, (left, right)) != expected:
                    raise ValueError(f"regrouped pair {first}, {second} differs from Rust")
                yes += expected.count(b"1")
                no += expected.count(b"0")
                batches += 1
    return dict(batches=batches, accepted=yes, rejected=no, equal_signature_pairs=8)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--makoto", type=Path, required=True)
    parser.add_argument("--rust", type=Path, required=True)
    parser.add_argument("--benchmark", action="store_true")
    parser.add_argument("--all-positions", action="store_true",
                        help="check a lone wrong digest at each of the 128 positions")
    parser.add_argument("--regroup-pairs", action="store_true",
                        help="vary both public weights using 32 pairs of stock-signed rows")
    parser.add_argument("--with-sequential", action="store_true",
                        help="also run the same Makoto worker with MAKOTO_PARALLEL=0")
    args = parser.parse_args()
    rust, makoto = args.rust.resolve(), args.makoto.resolve()
    fixture = subprocess.check_output([rust, "--emit"])
    report = dict(rounds=30, load_before=os.getloadavg(), implementations={
        "Rust": cached.file_hash(rust), "Makoto": cached.file_hash(makoto)}, sizes=[])
    with ExitStack() as stack:
        workers = {"Makoto": stack.enter_context(cached.worker([makoto], fixture)),
                   "Rust": stack.enter_context(cached.worker([rust], b""))}
        if args.with_sequential:
            with patch.dict(os.environ, {"MAKOTO_PARALLEL": "0"}):
                workers["MakotoSequential"] = stack.enter_context(cached.worker([makoto], fixture))
        batches = yes = no = 0
        for case in cases(args.all_positions):
            observed = decisions(workers["Makoto"], case)
            expected = decisions(workers["Rust"], case)
            if args.with_sequential and decisions(workers["MakotoSequential"], case) != expected:
                raise ValueError(f"sequential worker differs on {case}")
            if observed != expected or expected != bytes(48 if c else 49 for c in case):
                raise ValueError(f"case {case} gave {observed!r}, Rust {expected!r}")
            yes += expected.count(b"1")
            no += expected.count(b"0")
            batches += 1
            if args.all_positions and batches % 32 == 0:
                print(f"Matched {batches} batches ({yes} accepted, {no} rejected)",
                      file=sys.stderr, flush=True)
        report.update(compared_batches=batches, accepted=yes, rejected=no)
        if args.benchmark:
            ticks, unit = cached.cpu_clock()
            for size in (1, 2, 8, 32, 128):
                timings = {name: [] for name in workers}
                for round_idx in range(30):
                    order = list(workers)
                    offset = round_idx % len(order)
                    for name in order[offset:] + order[:offset]:
                        child = workers[name]
                        cpu = ticks(child.pid)
                        wall = time.monotonic_ns()
                        result = decisions(child, bytes(size))
                        elapsed = time.monotonic_ns() - wall
                        used = (ticks(child.pid) - cpu) * unit
                        if result != b"1" * size:
                            raise ValueError(f"{name} rejected a timed certificate")
                        timings[name].append({"cpu_ms": used / 1e6, "wall_ms": elapsed / 1e6})
                medians = {name: {k: statistics.median(i[k] for i in rows) for k in rows[0]}
                           for name, rows in timings.items()}
                report["sizes"].append(dict(count=size, load=os.getloadavg(), medians=medians,
                                            samples=timings))
    if args.regroup_pairs:
        report["regrouped_pairs"] = regroup_pairs(makoto, rust, fixture)
        if args.with_sequential:
            with patch.dict(os.environ, {"MAKOTO_PARALLEL": "0"}):
                report["regrouped_pairs_sequential"] = regroup_pairs(makoto, rust, fixture)
    report["load_after"] = os.getloadavg()
    print(json.dumps(report))


if __name__ == "__main__":
    main()
