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
    assert 8 * prime < 1 << 384
    assert sum(w << (64*i) for i, w in enumerate(digits(source, "TWICE_MODULUS"))) == 2 * prime
    hard = (prime**4 - prime**2 + 1) // order
    assert order % 3 != 0
    assert 3 * hard == 3 + (x - 1)**2 * (prime + x) * (prime**2 + x**2 - 1)
    assert hard * order == prime**4 - prime**2 + 1
    assert hard * (prime**2 + 1) * (prime**6 - 1) * order == prime**12 - 1
    omega, imag = fp2_power((1, 1), (prime**2 - 1) // 6, prime)
    assert imag == 0 and pow(omega, 3, prime) == prime - 1
    re, im = fp2_power((1, 1), (prime - 1) // 6, prime)
    built = 13
    for window in digits(source, "ROOT_WINDOWS"):
        built = (built << (window >> 3)) + 2 * (window & 7) + 1
    assert built * 2 == (prime - 3) // 4
    # RFC 9380 G.3. Negative exponents reduce modulo the order of Fp2*.
    px = fp2_power((1, 1), (-(prime - 1) // 3) % (prime**2 - 1), prime)
    py = fp2_power((1, 1), (-(prime - 1) // 2) % (prime**2 - 1), prime)
    assert px[0] == 0
    # The second SSWU x candidate has norm scaled by Norm(Z)^3 * Norm(u)^6.
    # When the first norm is a nonsquare its exponentiation squares to -norm.
    words = digits(source, "SQRT_MINUS_125")
    assert len(words) == 6
    root = sum(w << (64*i) for i, w in enumerate(words)) * pow(1 << 384, -1, prime) % prime
    assert root * root % prime == (-125) % prime
    for name, canonical in [("WIDE_HIGH", 1 << 640), ("FROB_W", omega), ("FROB_V", omega**2),
                            ("FROB_P_W_RE", re), ("FROB_P_W_IM", im),
                            ("PSI_X_IM", px[1]), ("PSI_Y_RE", py[0]), ("PSI_Y_IM", py[1])]:
        words = digits(source, name)
        assert len(words) == 6 and all(0 <= w < 2**64 for w in words)
        actual = sum(w << (64*i) for i, w in enumerate(words))
        assert actual == (canonical << 384) % prime
    print(f"BLS12-381 final exponent factors and Montgomery Frobenius roots agree ({hard.bit_length()} hard bits).")


if __name__ == "__main__":
    verify()
