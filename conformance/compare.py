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


def generated_cases(command):
    wire = subprocess.check_output(command, cwd=HERE)
    pos = 0
    for count in [1, 3, 5, 7, 9, 11, 13, 15, 17, 19, 21, 31]:
        if wire[pos:pos + 1] != bytes([count]):
            raise ValueError("incorrect Rust-generated roster size")
        pos += 1
        keys = [wire[pos + 48*i:pos + 48*(i+1)] for i in range(count + 1)]
        pos += 48 * len(keys)
        digest, signature = wire[pos:pos + 32], wire[pos + 32:pos + 128]
        pos += 128
        if len(signature) != 96:
            raise ValueError("truncated Rust-generated aggregate")
        yield f"{count} signers", keys[:-1], digest, signature, True
        yield f"{count} changed digest", keys[:-1], bytes([digest[0] ^ 1]) + digest[1:], signature, False
        yield f"{count} different signer", keys[1:], digest, signature, False
    if pos != len(wire):
        raise ValueError("trailing aggregate fixture bytes")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kamotsu", default="kamotsu")
    parser.add_argument("--reference", type=Path, help="already compiled reference.rs")
    args = parser.parse_args()
    compiler = Path(shutil.which(args.kamotsu)).resolve()
    subprocess.run([compiler, "build"], cwd=HERE, check=True)
    rust = [args.reference.resolve()] if args.reference else ["cargo", "run", "--quiet", "--locked"]
    generate = [*rust, "--generate"] if args.reference else [*rust, "--", "--generate"]
    vectors = [*cases(), *generated_cases(generate)]
    data = b"".join(bytes([len(ks)]) + b"".join(ks) + msg + sig for _, ks, msg, sig, _ in vectors)
    for name, command in [("Makoto", [HERE / "target/debug/bls_vectors"]), ("Rust", rust)]:
        result = subprocess.check_output(command, cwd=HERE, input=data).splitlines()
        if len(result) != len(vectors):
            raise ValueError(f"{name} returned {len(result)} decisions for {len(vectors)} vectors")
        for row, decision in zip(vectors, result, strict=True):
            if decision != (b"1" if row[-1] else b"0"):
                raise ValueError(f"{name} disagreed with {row[0]}")
    keys = sorted({key for _, row, _, _, _ in vectors for key in row}
                  | {bytes(48), bytes([192]) + bytes(47), bytes([128]) + bytes(47), bytes([255])*48})
    key_cases = b"".join(b"\xff" + key for key in keys)
    mk = subprocess.check_output([HERE / "target/debug/bls_vectors"], cwd=HERE, input=key_cases).splitlines()
    stock = subprocess.check_output(rust, cwd=HERE, input=key_cases).splitlines()
    if len(mk) != len(keys) or mk != stock or not {b"0", b"1"} <= set(mk):
        raise ValueError("compressed public key admission disagreed with Rust key_validate")
    print(f"Makoto and Rust blst 0.3.17 matched {len(vectors)} signatures and {len(keys)} compressed public keys.")
    g2_generate = [*rust, "--generate-g2"] if args.reference else [*rust, "--", "--generate-g2"]
    raw = subprocess.check_output(g2_generate, cwd=HERE, stdin=subprocess.DEVNULL)
    if len(raw) != 51 * 97:
        raise ValueError("expected 51 G2 admission cases; rebuild the pinned Rust reference")
    # The first byte of each case is the Rust blst decision, independently
    # checked against scalar multiplication by r on each decoded point.
    expected = [str(raw[i]).encode() for i in range(0, len(raw), 97)]
    if expected.count(b"1") != 16 or expected.count(b"0") != 35:
        raise ValueError("unexpected Rust G2 point classifications")
    stream = b"".join(b"\xfe" + raw[i + 1:i + 97] for i in range(0, len(raw), 97))
    actual = subprocess.check_output([HERE / "target/debug/bls_vectors"], input=stream).splitlines()
    if actual != expected:
        raise ValueError("compressed G2 point admission disagreed with Rust blst")
    print("G2 point admission matched Rust on 16 accepted and 35 rejected encodings.")


if __name__ == "__main__":
    main()
