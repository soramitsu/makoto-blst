# BLS12-381 verification for Makoto

This Kamotsu package implements public verification for the minimal-public-key
variant of BLS12-381. The native executable compiles from Makoto source. Its
only runtime library dependency is the Makoto SHA-256 implementation.

- `bls_min_pk::verify_aggregate(keys, key_bytes, digest, signature)` checks
  a common 32-byte message under the IETF proof-of-possession signature domain
  `BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_`. Supply independently
  authenticated, proof-of-possession-admitted keys in consecutive 48-byte
  compressed G1 encodings. The verifier checks the used prefix for distinct
  keys, enforces canonical point and subgroup checks, rejects identity
  inputs and cancelling aggregates, and verifies the G2 signature.
- `bls_min_pk::verify(key, message, signature, dst, augmentation)` verifies a
  single signature under the supplied hash-to-curve parameters. The RFC 9380
  message input is the augmentation followed by the message. Iroha's
  `iroha_crypto` library selects the separate transcript for validator proofs
  of possession.

- `bls_min_pk::verify_prefix(key, buffer, used, signature, dst, augmentation)` verifies the supplied signature over the initialized prefix of a bounded input buffer. It rejects a prefix beyond the buffer.

The [implementation](src/bls_min_pk.mkt) uses 32-bit Montgomery digits for
the base field, the quadratic/sextic/dodecic field tower, Jacobian point
arithmetic, RFC 9380 SHA-256 XMD with simplified SWU and the G2 isogeny, and
a two-pair optimal Ate Miller loop. For the final identity test it applies the squared Frobenius map and the 1,268-bit hard exponent, then checks membership in the nonzero sextic subfield. Execution
time depends on public inputs. Signing, secret operations and multi-message
aggregate verification are outside the implemented surface.

## Reproduce

From a directory for sibling source checkouts, with Kamotsu on your path:

```sh
git clone https://github.com/soramitsu/makoto-sha2.git sha2
git clone https://github.com/soramitsu/makoto-blst.git blst
cd blst
kamotsu check
kamotsu test --native
python3 conformance/final_exponent.py
python3 conformance/compare.py
```

The conformance runner executes checked native Makoto and Rust `blst` 0.3.17,
checks every vendored v0.1.2 single-signature and fast aggregate vector, and
adds rejection cases for altered digests, repeated and cancelling keys, and
invalid encodings. It also tests generated aggregates for every Iroha quorum
from three through 21 signers, plus one and 31 signers. The separate arithmetic
check derives the exponent and Frobenius constants from the BLS curve parameter. Full pairings exceed the bootstrap interpreter step budget.

## Attribution and assurance

This library is licensed under [Apache 2.0](LICENSE). The Miller line formulas
and isogeny constants follow zkcrypto/bls12_381, with its
[upstream attribution](UPSTREAM-COPYRIGHT). The distributed
[public vectors](conformance/vectors/NOTICE) are CC0. The scalar implementation
runs on the checked native backend. TODO: prove field bounds and point/pairing
correctness, obtain independent review and measure portable SIMD improvements
against the same vectors as the toolchain adds vector operations.
