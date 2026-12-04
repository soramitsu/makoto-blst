"""Compare checked native Makoto and optimized Rust on the same three-signer vector."""
import argparse
import resource
import statistics
import subprocess
import time
from pathlib import Path

from compare import cases


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--makoto", type=Path, required=True)
    parser.add_argument("--rust", type=Path, required=True)
    parser.add_argument("--previous", type=Path)
    parser.add_argument("--count", type=int, default=8)
    parser.add_argument("--rounds", type=int, default=5)
    args = parser.parse_args()
    if args.count < 1 or args.rounds < 1:
        parser.error("count and rounds must be positive")
    name, keys, msg, sig, _ = next(row for row in cases() if len(row[1]) == 3 and row[-1])
    packet = (bytes([len(keys)]) + b"".join(keys) + msg + sig) * args.count
    expected = b"1\n" * args.count
    binaries = {"Makoto": args.makoto, "Rust": args.rust}
    if args.previous:
        binaries["Previous Makoto"] = args.previous
    samples = {label: [] for label in binaries}
    labels = list(binaries)
    print(f"{name}, {args.count} aggregate verifications per process", flush=True)
    for i in range(args.rounds):
        for label in labels[i % len(labels):] + labels[:i % len(labels)]:
            before = resource.getrusage(resource.RUSAGE_CHILDREN)
            start = time.monotonic()
            out = subprocess.check_output([binaries[label].resolve()], input=packet)
            elapsed = time.monotonic() - start
            after = resource.getrusage(resource.RUSAGE_CHILDREN)
            if out != expected:
                raise ValueError(f"{label} returned an unexpected decision")
            cpu = after.ru_utime + after.ru_stime - before.ru_utime - before.ru_stime
            result = (cpu * 1000 / args.count, elapsed * 1000 / args.count)
            samples[label].append(result)
            print(f"{label} round {i + 1} CPU {result[0]:.3f} ms, wall {result[1]:.3f} ms", flush=True)
    for label, pairs in samples.items():
        cpu, wall = zip(*pairs)
        print(f"{label} median CPU {statistics.median(cpu):.3f} ms, wall {statistics.median(wall):.3f} ms")


if __name__ == "__main__":
    main()
