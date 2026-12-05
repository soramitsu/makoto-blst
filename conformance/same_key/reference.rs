//! Reference decisions for several signatures by one min-pk key over 32-byte digests.
//!
//! Each case is a key, rows of (digest, signature) and the decision Rust blst reaches by
//! verifying every row on its own, as `iroha_crypto::bls::consensus::verify` does for the
//! Sumeragi availability statements: a canonical compressed non-identity signature in the
//! prime-order subgroup, then `e(pk, H(digest)) = e(g1, signature)` under the POP suite.
//! `--emit` writes the cases as: u16 LE row count, expected decision (0 or 1), 48-byte key,
//! rows of 32 + 96 bytes; a zero count ends the stream. `--vector` prints the forged pair
//! used by the library's native test. `--plain-sum` shows what the weights are for: every
//! cancelling forgery is rejected row by row and accepted by the stock unweighted
//! `aggregate_verify` of the summed signatures.
use blst::{
    BLST_ERROR, blst_p2, blst_p2_add_or_double, blst_p2_affine, blst_p2_cneg, blst_p2_compress,
    blst_p2_from_affine, blst_p2_uncompress,
    min_pk::{AggregateSignature, PublicKey, SecretKey, Signature},
};
use std::io::{self, Write};

const DST: &[u8] = b"BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_";

type Row = ([u8; 32], [u8; 96]);

fn secret(seed: u8) -> SecretKey {
    SecretKey::key_gen(&[seed; 32], b"Makoto same-key batch").unwrap()
}

fn digest(i: usize) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (j, byte) in out.iter_mut().enumerate() {
        *byte = (i * 131 + j * 29 + (i >> 8) * 7 + 1) as u8;
    }
    out
}

fn rows(key: &SecretKey, count: usize) -> Vec<Row> {
    (0..count)
        .map(|i| (digest(i), key.sign(&digest(i), DST, &[]).to_bytes()))
        .collect()
}

fn verify(key: &[u8; 48], row: &Row) -> bool {
    let Ok(key) = PublicKey::key_validate(key) else {
        return false;
    };
    let Ok(sig) = Signature::sig_validate(&row.1, true) else {
        return false;
    };
    sig.verify(false, &row.0, DST, &[], &key, false) == BLST_ERROR::BLST_SUCCESS
}

fn point(bytes: &[u8; 96]) -> blst_p2 {
    let mut affine = blst_p2_affine::default();
    let mut out = blst_p2::default();
    // SAFETY: fixed-size inputs and outputs; the encoding was produced by blst.
    unsafe {
        assert_eq!(
            blst_p2_uncompress(&mut affine, bytes.as_ptr()),
            BLST_ERROR::BLST_SUCCESS
        );
        blst_p2_from_affine(&mut out, &affine);
    }
    out
}

/// a + b, or a - b.
fn combine(a: &[u8; 96], b: &[u8; 96], subtract: bool) -> [u8; 96] {
    let left = point(a);
    let mut right = point(b);
    let mut sum = blst_p2::default();
    let mut out = [0u8; 96];
    // SAFETY: all arguments are initialized fixed-size points.
    unsafe {
        blst_p2_cneg(&mut right, subtract);
        blst_p2_add_or_double(&mut sum, &left, &right);
        blst_p2_compress(out.as_mut_ptr(), &sum);
    }
    out
}

struct Case {
    key: [u8; 48],
    rows: Vec<Row>,
    /// Signatures moved by offsets that sum to zero.
    cancelling: bool,
}

/// The unweighted relation e(pk, sum H(m_i)) = e(g1, sum s_i), with every point admitted.
fn plain_sum(case: &Case) -> bool {
    let Ok(key) = PublicKey::key_validate(&case.key) else {
        return false;
    };
    let mut signatures = Vec::new();
    for row in &case.rows {
        let Ok(signature) = Signature::sig_validate(&row.1, true) else {
            return false;
        };
        signatures.push(signature);
    }
    let refs: Vec<&Signature> = signatures.iter().collect();
    let Ok(sum) = AggregateSignature::aggregate(&refs, false) else {
        return false;
    };
    let messages: Vec<&[u8]> = case.rows.iter().map(|row| row.0.as_slice()).collect();
    let keys = vec![&key; case.rows.len()];
    sum.to_signature()
        .aggregate_verify(false, &messages, DST, &keys, false)
        == BLST_ERROR::BLST_SUCCESS
}

fn cases() -> Vec<Case> {
    let signer = secret(0x51);
    let other = secret(0x52);
    let key = signer.sk_to_pk().to_bytes();
    let mut out = Vec::new();
    let mut add = |key: [u8; 48], rows: Vec<Row>, cancelling: bool| {
        out.push(Case {
            key,
            rows,
            cancelling,
        })
    };
    for count in [1, 2, 3, 4, 5, 6, 7, 8, 15, 16, 17, 33, 64, 300] {
        add(key, rows(&signer, count), false);
    }
    let foreign = rows(&other, 8);
    for count in [1, 2, 7, 17] {
        let valid = rows(&signer, count);
        for at in 0..count {
            let next = (at + 1) % count;
            // A wrong digest, the identity, the first curve point outside the subgroup
            // (conformance/g2_cases.rs), a non-canonical field element, one flipped bit, the
            // neighbour's signature, another key's signature and a subgroup point that is no signature.
            for change in 0..8 {
                let mut rows = valid.clone();
                match change {
                    0 => rows[at].0 = digest(1000 + at),
                    1 => {
                        rows[at].1 = [0; 96];
                        rows[at].1[0] = 0xc0;
                    }
                    2 => {
                        rows[at].1 = [0; 96];
                        rows[at].1[0] = 0x80;
                        rows[at].1[95] = 2;
                    }
                    3 => rows[at].1 = [0xff; 96],
                    4 => rows[at].1[95] ^= 1,
                    5 => rows[at].1 = valid[next].1,
                    6 => rows[at].1 = foreign[at % 8].1,
                    _ => rows[at].1 = combine(&foreign[0].1, &valid[at].1, true),
                }
                if change == 5 && count == 1 {
                    continue;
                }
                add(key, rows, false);
            }
        }
    }
    // Cancelling forgeries: every plain sum of signatures is unchanged.
    for count in [2, 3, 7, 16, 17, 33] {
        let valid = rows(&signer, count);
        for (a, b, c) in [
            (0, 1, 0),
            (1, 0, 1),
            (0, count - 1, 1),
            (count / 2, count - 1, 0),
        ] {
            if a == b {
                continue;
            }
            let delta = if c == 0 {
                foreign[3].1
            } else {
                valid[c % count].1
            };
            let mut rows = valid.clone();
            rows[a].1 = combine(&valid[a].1, &delta, false);
            rows[b].1 = combine(&valid[b].1, &delta, true);
            add(key, rows, true);
        }
        if count >= 3 {
            // Three rows moved by d, e and -(d + e).
            let mut rows = valid.clone();
            rows[0].1 = combine(&valid[0].1, &foreign[1].1, false);
            rows[1].1 = combine(&valid[1].1, &foreign[2].1, false);
            let both = combine(&foreign[1].1, &foreign[2].1, false);
            rows[count - 1].1 = combine(&valid[count - 1].1, &both, true);
            add(key, rows, true);
            // Two signatures exchanged.
            let mut rows = valid.clone();
            rows.swap(0, 2);
            let (first, third) = (rows[0].0, rows[2].0);
            rows[0].0 = third;
            rows[2].0 = first;
            add(key, rows, false);
        }
    }
    // The same digest signed twice is valid; so are equal rows.
    let mut repeated = rows(&signer, 5);
    repeated[3] = repeated[1];
    add(key, repeated, false);
    // Another admitted key, and encodings that are not keys.
    add(other.sk_to_pk().to_bytes(), rows(&signer, 7), false);
    add(other.sk_to_pk().to_bytes(), rows(&other, 7), false);
    let mut infinity = [0u8; 48];
    infinity[0] = 0xc0;
    add(infinity, rows(&signer, 3), false);
    add([0xff; 48], rows(&signer, 3), false);
    add([0; 48], rows(&signer, 3), false);
    out
}

fn literal(name: &str, bytes: &[u8]) {
    let body: Vec<String> = bytes.iter().map(|b| format!("{b}")).collect();
    println!(
        "    let {name}: [u8; {}] = [{}];",
        bytes.len(),
        body.join(", ")
    );
}

fn main() -> io::Result<()> {
    let mode = std::env::args().nth(1);
    if mode.as_deref() == Some("--vector") {
        let signer = secret(0x51);
        let valid = rows(&signer, 3);
        literal("key", &signer.sk_to_pk().to_bytes());
        let digests: Vec<u8> = valid.iter().flat_map(|r| r.0).collect();
        let signatures: Vec<u8> = valid.iter().flat_map(|r| r.1).collect();
        literal("digests", &digests);
        literal("signatures", &signatures);
        let delta = rows(&secret(0x52), 1)[0].1;
        let mut forged = valid.clone();
        forged[0].1 = combine(&valid[0].1, &delta, false);
        forged[2].1 = combine(&valid[2].1, &delta, true);
        let forged: Vec<u8> = forged.iter().flat_map(|r| r.1).collect();
        literal("forged", &forged);
        return Ok(());
    }
    let mut out = io::BufWriter::new(io::stdout().lock());
    if mode.as_deref() == Some("--plain-sum") {
        let (mut forged, mut separate, mut plain) = (0, 0, 0);
        for case in cases().iter().filter(|case| case.cancelling) {
            forged += 1;
            separate += usize::from(case.rows.iter().all(|row| verify(&case.key, row)));
            plain += usize::from(plain_sum(case));
        }
        writeln!(
            out,
            "{forged} cancelling forgeries: {separate} accepted row by row, {plain} accepted by the plain sum"
        )?;
        return out.flush();
    }
    let (mut accepted, mut rejected) = (0, 0);
    for case in cases() {
        let decision = case.rows.iter().all(|row| verify(&case.key, row));
        if decision {
            accepted += 1;
        } else {
            rejected += 1;
        }
        if mode.as_deref() == Some("--emit") {
            out.write_all(&(case.rows.len() as u16).to_le_bytes())?;
            out.write_all(&[u8::from(decision)])?;
            out.write_all(&case.key)?;
            for row in &case.rows {
                out.write_all(&row.0)?;
                out.write_all(&row.1)?;
            }
        }
    }
    if mode.as_deref() == Some("--emit") {
        out.write_all(&[0, 0])?;
    } else {
        writeln!(out, "{accepted} accepted, {rejected} rejected")?;
    }
    out.flush()
}
