#!/usr/bin/env python3
"""Compare the Makoto certified-rows decision with Rust blst, and show the weakened transcript.

`--rust` is conformance/certified_rows/reference.rs built with the blst crate (each signature
and the certificate decided on its own); `--makoto` is this directory built with kamotsu. For
every case the folded entry point and the separate Makoto verification must both equal Rust.
With `--weakened 1`, the worker was built against a blst whose transcript stops before the
certificate: it must then accept every kind-1 case (a row offset cancelled against the
certificate signature under that transcript's weight) that Rust and the separate decision
refuse, and agree elsewhere. With `--weakened 2` the worker uses unit weights and must accept
every kind-2 case (the same offset cancelled with weight one). Each case also carries the
decision of the cross-block batch of its group (bls_min_pk::decide_certified), which must equal
Rust's; with `--weakened 3` the batch reuses each block's own weights and must accept every kind-3
case (a row offset in one block cancelled against another block's certificate) while the single
decisions refuse it.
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
    parser.add_argument("--weakened", type=int, choices=(1, 2, 3))
    args = parser.parse_args()
    stream = subprocess.check_output([args.rust, "--emit"])
    expected, kinds, at = [], [], 0
    while True:
        (count,) = struct.unpack_from("<H", stream, at)
        if count == 0:
            break
        decision, kind, seats = stream[at + 2], stream[at + 3], stream[at + 5]
        expected.append(decision)
        kinds.append(kind)
        at += 6 + 48 * seats + 134 + 128 * count
    done = subprocess.run([args.makoto], input=stream, capture_output=True, timeout=3600)
    lines = done.stdout.decode().split()
    if done.returncode != 0 or len(lines) != len(expected):
        raise SystemExit(f"worker exit {done.returncode} after {len(lines)} of {len(expected)} cases")
    differing, weakened_accepts = [], []
    for i, (line, want, kind) in enumerate(zip(lines, expected, kinds)):
        if args.weakened and kind == args.weakened:
            accepted = "001" if args.weakened == 3 else "100"
            if line == accepted and want == 0:
                weakened_accepts.append(i)
            else:
                differing.append(i)
        elif line != f"{want}{want}{want}":
            differing.append(i)
    report = dict(cases=len(expected), accepted=sum(expected), rejected=len(expected) - sum(expected),
                  cancelling=kinds.count(1), unit_cancelling=kinds.count(2),
                  cross_block_cancelling=kinds.count(3),
                  weakened=args.weakened or 0, weakened_accepts=len(weakened_accepts),
                  differing=differing, load=os.getloadavg(),
                  rust=hashlib.sha256(args.rust.read_bytes()).hexdigest(),
                  makoto=hashlib.sha256(args.makoto.read_bytes()).hexdigest())
    print(json.dumps(report))
    return 1 if differing else 0


if __name__ == "__main__":
    sys.exit(main())
