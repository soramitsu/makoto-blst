"""Compare independent Makoto signature decisions with Rust blst 0.3.17."""
import argparse
import os
from pathlib import Path
import subprocess

HERE = Path(__file__).resolve().parent
LIB = HERE.parent.parent


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kamotsu", type=Path, required=True)
    parser.add_argument("--reference", type=Path, required=True, help="compiled pair-reference")
    args = parser.parse_args()
    rows = subprocess.check_output([args.reference.resolve()], text=True).splitlines()
    package = HERE / "target/pair_cases"
    (package / "src").mkdir(parents=True, exist_ok=True)
    dependency = os.path.relpath(LIB, package)
    (package / "Kamotsu.toml").write_text(
        '[package]\nname = "pair_cases"\nversion = "0.1.0"\nedition = "2027"\n'
        '[toolchain]\nmakoto = "0.1.0"\n[dependencies]\n'
        f'blst = {{ path = "{dependency}" }}\n[capabilities]\nio = true\n'
    )
    source = ["fn main() uses io {"]
    expected = []
    names = ("key1", "msg1", "sig1", "aug1", "key2", "msg2", "sig2", "aug2", "dst")
    for row in rows:
        *fields, decision = row.split()
        source.append("{")
        for name, raw in zip(names, fields, strict=True):
            value = bytes.fromhex(raw) if raw != "-" else b""
            words = ",".join(str(v) for v in value)
            literal = f"[{words}]" if value else "[0u8; 0]"
            source.append(f"let {name}: [u8; {len(value)}] = {literal};")
        args_text = ", ".join(f"&{name}" for name in names)
        source.append(f"let decisions = bls_min_pk::verify_pair({args_text});")
        source.append("print_uint(if decisions[0] { 1 } else { 0 });")
        source.append("print_uint(if decisions[1] { 1 } else { 0 }); println(); }")
        expected.append(decision)
    if set(expected) != {"00", "01", "10", "11"}:
        raise ValueError("the Rust oracle must exercise all four ordered results")
    source.append("}")
    (package / "src/main.mkt").write_text("\n".join(source) + "\n")
    subprocess.run([args.kamotsu.resolve(), "--package", package, "build"], check=True)
    actual = subprocess.check_output([package / "target/debug/pair_cases"], text=True).splitlines()
    if actual != expected:
        raise ValueError(f"ordered decisions differ: {actual} vs Rust {expected}")
    print(f"{len(expected)} independent signature pairs matched Rust, including all ordered results")


if __name__ == "__main__":
    main()
