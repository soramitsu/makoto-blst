"""Compare native aggregate decisions with iroha_crypto::bls::consensus on identical inputs."""
from pathlib import Path
import argparse
import os
import subprocess

HERE = Path(__file__).resolve().parent


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kamotsu", type=Path, required=True)
    parser.add_argument("--rust-reference", type=Path, required=True)
    args = parser.parse_args()
    rust = subprocess.run([args.rust_reference.resolve()], check=True, capture_output=True)
    expected = rust.stderr.splitlines()
    assert len(expected) >= 40 and {b"0", b"1"} == set(expected)
    subprocess.run([args.kamotsu.resolve(), "--package", HERE, "build"], check=True)
    native = subprocess.run([HERE / "target/debug/bls_group_vectors"], input=rust.stdout,
                            env={**os.environ, "PATH": ""}, capture_output=True, check=True)
    decisions = native.stdout.splitlines()
    if decisions != expected:
        mismatch = next((i for i,(a,b) in enumerate(zip(decisions,expected)) if a!=b), len(decisions))
        raise ValueError(f"group decision differs at case {mismatch}")
    print(f"{len(expected)} native decisions agreed with Rust, including {expected.count(b'1')} valid aggregates")


if __name__ == "__main__":
    main()
