"""Recompute the Makoto pairing constants from the BLS12-381 curve parameter."""
from pathlib import Path
import re


SOURCE = Path(__file__).resolve().parents[1] / "src/bls_min_pk.mkt"


def digits(source, name):
    array = re.search(rf"const {name}: [^=]+ = \[(.*?)\];", source, re.S)
    if not array:
        raise ValueError(f"missing constant {name}")
    return [int(x.strip(), 0) for x in array[1].split(",") if x.strip()]


def fp2_power(value, exponent, prime):
    def multiply(x, y):
        return ((x[0] * y[0] - x[1] * y[1]) % prime,
                (x[0] * y[1] + x[1] * y[0]) % prime)

    result = (1, 0)
    while exponent:
        if exponent & 1:
            result = multiply(result, value)
        value = multiply(value, value)
        exponent //= 2
    return result


def verify():
    x = -0xd201000000010000
    order = x**4 - x**2 + 1
    prime = (x - 1)**2 * order // 3 + x
    source = SOURCE.read_text()
    hard = int.from_bytes(bytes(digits(source, "HARD_EXP")), "big")
    assert hard * order == prime**4 - prime**2 + 1
    assert hard * (prime**2 + 1) * (prime**6 - 1) * order == prime**12 - 1
    omega, imag = fp2_power((1, 1), (prime**2 - 1) // 6, prime)
    assert imag == 0 and pow(omega, 3, prime) == prime - 1
    for name, canonical in [("FROB_W", omega), ("FROB_V", omega**2)]:
        words = digits(source, name)
        assert len(words) == 12 and all(0 <= w < 2**32 for w in words)
        actual = sum(w << (32*i) for i, w in enumerate(words))
        assert actual == (canonical << 384) % prime
    print(f"BLS12-381 final exponent factors and Montgomery Frobenius roots agree ({hard.bit_length()} hard bits).")


if __name__ == "__main__":
    verify()
