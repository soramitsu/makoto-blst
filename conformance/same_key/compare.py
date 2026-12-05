#!/usr/bin/env python3
"""Compare the Makoto same-key batch with Rust blst on valid and invalid batches.

`--rust` is conformance/same_key/reference.rs built with the blst crate (its decision is
every row verified on its own); `--makoto` is this directory built with kamotsu. For every
case the batch entry point and the separate Makoto verification must both equal Rust.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--makoto", type=Path, required=True)
    parser.add_argument("--rust", type=Path, required=True)
    args = parser.parse_args()
    stream = subprocess.check_output([args.rust, "--emit"])
    expected, sizes, at = [], [], 0
    while True:
        (count,) = struct.unpack_from("<H", stream, at)
        if count == 0:
            break
        expected.append(stream[at + 2])
        sizes.append(count)
        at += 2 + 1 + 48 + 128 * count
    done = subprocess.run([args.makoto], input=stream, capture_output=True, timeout=3600)
    lines = done.stdout.decode().split()
    if done.returncode != 0 or len(lines) != len(expected):
        raise SystemExit(f"worker exit {done.returncode} after {len(lines)} of {len(expected)} cases")
    differing = [i for i, (line, want) in enumerate(zip(lines, expected)) if line != f"{want}{want}"]
    report = dict(cases=len(expected), accepted=sum(expected), rejected=len(expected) - sum(expected),
                  largest=max(sizes), differing=differing, load=os.getloadavg(),
                  rust=hashlib.sha256(args.rust.read_bytes()).hexdigest(),
                  makoto=hashlib.sha256(args.makoto.read_bytes()).hexdigest())
    print(json.dumps(report))
    return 1 if differing else 0


if __name__ == "__main__":
    sys.exit(main())
