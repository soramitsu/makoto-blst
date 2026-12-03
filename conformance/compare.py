"""Check native Makoto against the pinned Rust verifier and CC0 consensus vectors."""
import argparse
import json
from pathlib import Path
import shutil
import subprocess

HERE = Path(__file__).resolve().parent


def cases():
    def raw(s):
        return bytes.fromhex(s.removeprefix("0x"))
    positive = None
    for file in sorted((HERE / "vectors").glob("*/*.json")):
        doc = json.loads(file.read_text())
        row = doc["input"]
        keys = list(map(raw, row["pubkeys"] if "pubkeys" in row else [row["pubkey"]]))
        msg, sig = raw(row["message"]), raw(row["signature"])
        assert all(len(key) == 48 for key in keys) and len(msg) == 32 and len(sig) == 96
        if doc["output"] and len(keys) == 1:
            positive = keys[0], msg, sig
        yield file.stem, keys, msg, sig, doc["output"]
    key, msg, sig = positive
    opposite = bytes([key[0] ^ 32]) + key[1:]
    yield "duplicate", [key, key], msg, sig, False
    yield "cancelling keys", [key, opposite], msg, sig, False
    yield "changed digest", [key], bytes([msg[0] ^ 1]) + msg[1:], sig, False
    yield "G1 off subgroup", [bytes([128]) + bytes(47)], msg, sig, False
    modulus = int("1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab", 16)
    noncanonical = ((1 << 383) | modulus).to_bytes(48, "big")
    yield "noncanonical G1 x", [noncanonical], msg, sig, False
    yield "noncanonical G2 x", [key], msg, noncanonical + sig[48:], False


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kamotsu", default="kamotsu")
    parser.add_argument("--reference", type=Path, help="already compiled reference.rs")
    args = parser.parse_args()
    compiler = Path(shutil.which(args.kamotsu)).resolve()
    subprocess.run([compiler, "build"], cwd=HERE, check=True)
    vectors = list(cases())
    data = b"".join(bytes([len(ks)]) + b"".join(ks) + msg + sig for _, ks, msg, sig, _ in vectors)
    rust = [args.reference.resolve()] if args.reference else ["cargo", "run", "--quiet", "--locked"]
    for name, command in [("Makoto", [HERE / "target/debug/bls_vectors"]), ("Rust", rust)]:
        result = subprocess.check_output(command, cwd=HERE, input=data).splitlines()
        if len(result) != len(vectors):
            raise ValueError(f"{name} returned {len(result)} decisions for {len(vectors)} vectors")
        for row, decision in zip(vectors, result, strict=True):
            if decision != (b"1" if row[-1] else b"0"):
                raise ValueError(f"{name} disagreed with {row[0]}")
    print(f"Makoto and Rust blst 0.3.17 matched all {len(vectors)} expected decisions.")


if __name__ == "__main__":
    main()
