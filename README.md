# BLS12-381 verification for Makoto

This Kamotsu package implements public verification for the minimal-public-key
variant of BLS12-381. The native executable compiles from Makoto source. Its
only runtime library dependency is the Makoto SHA-256 implementation.

- `bls_min_pk::valid_key(key)` checks the compressed 48-byte G1 public key for canonical encoding, nonidentity and prime-subgroup membership.
- `bls_min_pk::valid_signature_point(signature)` checks the corresponding properties of a compressed 96-byte G2 point. The membership check compares the twist Frobenius image with multiplication by the signed BLS parameter.
- `bls_min_pk::verify_aggregate(keys, key_bytes, digest, signature)` checks
  a common 32-byte message under the IETF proof-of-possession signature domain
  `BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_`. Supply independently
  authenticated, proof-of-possession-admitted keys in consecutive 48-byte
  compressed G1 encodings. The verifier checks the used prefix for distinct
  keys, enforces canonical point and subgroup checks, rejects identity
  inputs and cancelling aggregates, and verifies the G2 signature.
- `bls_min_pk::empty_roster()` and `push_key(&mut roster, key)` build a process-local roster of up to 31 distinct canonical G1 keys. `verify_selected(&roster, bitmap, used, digest, signature)` uses the decoded points to verify the chosen signers over a common message. It validates bitmap width, spare bits, the aggregate point and signature. The caller authenticates PoPs, committee identity and quorum.
- `bls_min_pk::verify(key, message, signature, dst, augmentation)` verifies a
  single signature under the supplied hash-to-curve parameters. The RFC 9380
  message input is the augmentation followed by the message. Iroha's
  `iroha_crypto` library selects the separate transcript for validator proofs
  of possession.

- `bls_min_pk::verify_prefix(key, buffer, used, signature, dst, augmentation)` verifies the supplied signature over the initialized prefix of a bounded input buffer. It rejects a prefix beyond the buffer.

The [implementation](src/bls_min_pk.mkt) uses six 64-bit Montgomery limbs for
the base field, the quadratic/sextic/dodecic field tower, Jacobian point
arithmetic, RFC 9380 SHA-256 XMD with simplified SWU and the G2 isogeny, and
a two-pair optimal Ate Miller loop. The Miller loop multiplies by the three nonzero line coefficients. After the easy exponent places the product in the cyclotomic subgroup, the verifier uses Granger–Scott squaring and the factored hard exponent. Cubing preserves the identity decision in the prime-order target group. Execution time depends on public inputs. The package operates on public keys, messages and signatures.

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
from three through 21 signers, plus one and 31 signers. Direct G2 point checks
cover both signs of valid signatures, on-curve inputs outside the subgroup,
pure cofactor torsion, infinity and invalid encodings. The Rust oracle also
multiplies each decoded point by the prime group order. The separate arithmetic
check derives the exponent and Frobenius constants from the BLS curve parameter. Full pairings exceed the bootstrap interpreter step budget.

## Attribution and assurance

This library is licensed under [Apache 2.0](LICENSE). The Miller line formulas
and isogeny constants follow zkcrypto/bls12_381, with its
[upstream attribution](UPSTREAM-COPYRIGHT). The distributed
[public vectors](conformance/vectors/NOTICE) are CC0. The scalar implementation
runs on the checked native backend. TODO: prove field bounds and point/pairing
correctness, obtain independent review and measure portable SIMD improvements
against the same vectors as the toolchain adds vector operations.

### Aggregates over grouped digests

`bls_min_pk::verify_groups` verifies an aggregate signature over one or more distinct 32-byte digests. `lengths` gives the number of consecutive 48-byte compressed keys for each digest. Each group must contain distinct valid keys with a non-identity sum. The same admitted key may sign different digests. The verifier accumulates the Miller products for all message groups and the signature, then checks the final exponent once.

The Rust reference in `conformance/groups/reference.rs` uses Iroha's production verifier on timeout-signing digests. Compile it with the `iroha_crypto` and `iroha_sumeragi` crates of the Iroha revision being tested. Run `python3 conformance/groups/compare.py --kamotsu "$KAMOTSU" --rust-reference "$REFERENCE"` for valid and invalid certificates, including a key signing two digests and 21 distinct timeout groups.

### Votes of a quorum

`bls_min_pk::VoteBatch` decides up to 32 votes together. `push_vote` queues the signature of one seat of a roster that `push_key` decoded, over a 32-byte digest; the batch decodes and subgroup-checks the signature once and hashes each distinct digest once. `decide_votes` gives every queued vote the decision of its own verification. It checks all admitted votes in one pairing product, `prod_s e(sum r_i PK_i, H_s) = e(g1, sum r_i s_i)` over the distinct digests `s`, under 128-bit weights that are SHA-256 outputs over a transcript of every position's roster commitment, seat, digest and signature. When the product does not hold it halves the failing range until one vote is refused, tests the votes after it once more and verifies each remaining vote on its own if that fails too. A refusal is exact; a product accepts an invalid vote with probability at most 2^-128 in the random-oracle model. `sum_votes` returns the sum of chosen admitted signatures, from which a caller forms an aggregate without decoding them again. Sumeragi uses it for the votes and timeouts of one certificate.

`conformance/votes` compares every decision with the Rust reference `conformance/reference.rs` (the `blst` crate) on the CC0 vectors and, with `--corpus`, on Sumeragi's formation corpus: real votes with flipped bytes, well-formed wrong signatures, seats outside the roster and repeated seats, decided from the start and from a later position. Rust must also accept each compressed sum of accepted votes as the aggregate of their signers. Build `conformance/votes` with Kamotsu and run `python3 conformance/votes/compare.py --makoto "$WORKER" --reference "$REFERENCE" --corpus "$CORPUS"`.

### Several signatures by one key

`bls_min_pk::verify_same_key` decides `count` signatures by one admitted key over 32-byte digests as if each were verified on its own: every signature must be a canonical, nonidentity point of the prime-order subgroup and satisfy the pairing relation for its digest. Two or more rows are first checked with one pairing product, `e(key, sum r_i H(m_i)) = e(g1, sum r_i s_i)`. The 128-bit weights are SHA-256 outputs over a transcript of the count, the key and every digest and signature, so the decision is the same on every node and signatures that cancel in a plain sum are rejected (probability at most 2^-128 per transcript in the random-oracle model). A failed product, a zero weight or a single row is decided by the separate verifications. Sumeragi uses it for the proposer's signatures over the availability manifest and its rows.

The Rust reference in `conformance/same_key/reference.rs` uses the `blst` crate and records the row-by-row decision for 268 batches: valid batches of 1 to 300 rows, eight single-row faults at every position, cancelling pairs and triples, exchanged and repeated rows, and inadmissible keys. Build it with `cargo build --release --bin same-key-reference` in `conformance`, build `conformance/same_key` with Kamotsu, and run `python3 conformance/same_key/compare.py --makoto "$WORKER" --rust "$REFERENCE"`; the batch decision and the separate Makoto decision must both equal Rust for every case. `same-key-reference --plain-sum` shows that the unweighted `aggregate_verify` of the summed signatures accepts the cancelling forgeries that every row-by-row verification rejects.
