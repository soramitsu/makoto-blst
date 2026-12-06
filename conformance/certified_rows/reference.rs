//! Reference decisions for a commit certificate decided together with signatures by one seat.
//!
//! Each case is a roster of admitted min-pk keys, a seat, signature rows by that seat over
//! 32-byte digests, and a certificate: a signer bitmap (little-bit-order, exact width, zero
//! spare bits) and an aggregate signature over one digest. Rust blst 0.3.17 decides every part
//! on its own, as Iroha does for the commit certificate and the availability statements: each
//! signature canonical, nonidentity and in the prime-order subgroup, every row
//! `e(pk_seat, H(m)) = e(g1, s)`, and the certificate `e(sum of the selected keys, H(d)) =
//! e(g1, s_c)` under the POP suite. The decision is the conjunction.
//!
//! `--emit` writes: u16 LE row count (0 ends the stream), expected decision, case kind (0
//! ordinary, 1 a row offset cancelled against the certificate under the transcript without the
//! certificate, 2 the same offset cancelled with unit weight, 3 a row offset in one block
//! cancelled against the certificate of another block of the same batch under the first block's
//! own weight), batch group, seats, 48-byte keys, seat, bitmap width, 4 bitmap bytes,
//! certificate digest and signature, then rows of 32 + 96 bytes. Kind 1 is what a transcript that
//! omits the certificate accepts; a verifier whose transcript covers the certificate must refuse
//! it. Consecutive cases with the same group byte share a roster and form one cross-block batch;
//! kind 3 is what a batch that reuses each block's own weights (certificate weight one) accepts.
use blst::{
    BLST_ERROR, blst_p2, blst_p2_add_or_double, blst_p2_affine, blst_p2_cneg, blst_p2_compress,
    blst_p2_from_affine, blst_p2_mult, blst_p2_uncompress,
    min_pk::{AggregateSignature, PublicKey, SecretKey, Signature},
};
use std::io::{self, Write};

const DST: &[u8] = b"BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_";

type Row = ([u8; 32], [u8; 96]);

// FIPS 180-4 SHA-256, enough for the transcript of the weakened verifier.
fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let mut message = data.to_vec();
    message.push(0x80);
    while message.len() % 64 != 56 {
        message.push(0);
    }
    message.extend_from_slice(&((data.len() as u64) * 8).to_be_bytes());
    for block in message.chunks(64) {
        let mut w = [0u32; 64];
        for t in 0..16 {
            w[t] = u32::from_be_bytes([block[4 * t], block[4 * t + 1], block[4 * t + 2], block[4 * t + 3]]);
        }
        for t in 16..64 {
            let s0 = w[t - 15].rotate_right(7) ^ w[t - 15].rotate_right(18) ^ (w[t - 15] >> 3);
            let s1 = w[t - 2].rotate_right(17) ^ w[t - 2].rotate_right(19) ^ (w[t - 2] >> 10);
            w[t] = w[t - 16].wrapping_add(s0).wrapping_add(w[t - 7]).wrapping_add(s1);
        }
        let mut v = h;
        for t in 0..64 {
            let s1 = v[4].rotate_right(6) ^ v[4].rotate_right(11) ^ v[4].rotate_right(25);
            let ch = (v[4] & v[5]) ^ (!v[4] & v[6]);
            let t1 = v[7].wrapping_add(s1).wrapping_add(ch).wrapping_add(K[t]).wrapping_add(w[t]);
            let s0 = v[0].rotate_right(2) ^ v[0].rotate_right(13) ^ v[0].rotate_right(22);
            let maj = (v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]);
            let t2 = s0.wrapping_add(maj);
            v = [t1.wrapping_add(t2), v[0], v[1], v[2], v[3].wrapping_add(t1), v[4], v[5], v[6]];
        }
        for i in 0..8 {
            h[i] = h[i].wrapping_add(v[i]);
        }
    }
    let mut out = [0u8; 32];
    for i in 0..8 {
        out[4 * i..4 * i + 4].copy_from_slice(&h[i].to_be_bytes());
    }
    out
}

fn secret(seed: u8) -> SecretKey {
    SecretKey::key_gen(&[seed; 32], b"Makoto certified rows").unwrap()
}

fn digest(i: usize) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (j, byte) in out.iter_mut().enumerate() {
        *byte = (i * 89 + j * 41 + (i >> 8) * 3 + 5) as u8;
    }
    out
}

fn point(bytes: &[u8; 96]) -> blst_p2 {
    let mut affine = blst_p2_affine::default();
    let mut out = blst_p2::default();
    // SAFETY: fixed-size inputs and outputs; the encoding was produced by blst.
    unsafe {
        assert_eq!(blst_p2_uncompress(&mut affine, bytes.as_ptr()), BLST_ERROR::BLST_SUCCESS);
        blst_p2_from_affine(&mut out, &affine);
    }
    out
}

/// a + [k]b or a - [k]b for a big-endian 128-bit k (k = 1 when None).
fn combine(a: &[u8; 96], b: &[u8; 96], weight: Option<[u8; 16]>, subtract: bool) -> [u8; 96] {
    let left = point(a);
    let mut right = point(b);
    let mut sum = blst_p2::default();
    let mut out = [0u8; 96];
    // SAFETY: all arguments are initialized fixed-size points and scalars.
    unsafe {
        if let Some(w) = weight {
            let mut little = w;
            little.reverse();
            let base = right;
            blst_p2_mult(&mut right, &base, little.as_ptr(), 128);
        }
        blst_p2_cneg(&mut right, subtract);
        blst_p2_add_or_double(&mut sum, &left, &right);
        blst_p2_compress(out.as_mut_ptr(), &sum);
    }
    out
}

struct Case {
    keys: Vec<[u8; 48]>,
    seat: usize,
    used: usize,
    bitmap: [u8; 4],
    digest: [u8; 32],
    signature: [u8; 96],
    rows: Vec<Row>,
    kind: u8,
    group: u8,
}

fn commitment(keys: &[[u8; 48]]) -> [u8; 32] {
    let mut c = [0u8; 32];
    for key in keys {
        let mut input = c.to_vec();
        input.extend_from_slice(key);
        c = sha256(&input);
    }
    c
}

/// The weight of row `index` under the transcript that stops before the certificate, which is
/// what a verifier that does not cover the certificate would draw.
fn weakened_weight(case: &Case, index: usize) -> [u8; 16] {
    let mut t = b"iroha/bls/certified-rows/v1".to_vec();
    t.extend_from_slice(&commitment(&case.keys));
    t.extend_from_slice(&(case.keys.len() as u32).to_be_bytes());
    t.extend_from_slice(&(case.seat as u32).to_be_bytes());
    t.extend_from_slice(&(case.rows.len() as u32).to_be_bytes());
    for row in &case.rows {
        t.extend_from_slice(&row.0);
        t.extend_from_slice(&row.1);
    }
    let root = sha256(&t);
    let mut w = b"iroha/bls/certified-rows-weight/v1".to_vec();
    w.extend_from_slice(&root);
    w.extend_from_slice(&(index as u32).to_be_bytes());
    let mut out = [0u8; 16];
    out.copy_from_slice(&sha256(&w)[..16]);
    out
}

/// The weight of row `index` under the complete single-block transcript (certified_root), which
/// a batch that reuses each block's own weights would apply to that row.
fn own_weight(case: &Case, index: usize) -> [u8; 16] {
    let mut t = b"iroha/bls/certified-rows/v1".to_vec();
    t.extend_from_slice(&commitment(&case.keys));
    t.extend_from_slice(&(case.keys.len() as u32).to_be_bytes());
    t.extend_from_slice(&(case.seat as u32).to_be_bytes());
    t.extend_from_slice(&(case.rows.len() as u32).to_be_bytes());
    for row in &case.rows {
        t.extend_from_slice(&row.0);
        t.extend_from_slice(&row.1);
    }
    t.extend_from_slice(&(case.used as u32).to_be_bytes());
    t.extend_from_slice(&case.bitmap);
    t.extend_from_slice(&case.digest);
    t.extend_from_slice(&case.signature);
    let root = sha256(&t);
    let mut w = b"iroha/bls/certified-rows-weight/v1".to_vec();
    w.extend_from_slice(&root);
    w.extend_from_slice(&(index as u32).to_be_bytes());
    let mut out = [0u8; 16];
    out.copy_from_slice(&sha256(&w)[..16]);
    out
}

fn valid_signature(bytes: &[u8; 96]) -> Option<Signature> {
    Signature::sig_validate(bytes, true).ok()
}

fn decide(case: &Case) -> bool {
    let n = case.keys.len();
    if case.seat >= n || case.rows.is_empty() || case.used != n.div_ceil(8) {
        return false;
    }
    if n % 8 != 0 && case.bitmap[case.used - 1] >> (n % 8) != 0 {
        return false;
    }
    if case.bitmap[case.used..].iter().any(|b| *b != 0) {
        return false;
    }
    let mut keys = Vec::new();
    for key in &case.keys {
        let Ok(key) = PublicKey::key_validate(key) else {
            return false;
        };
        keys.push(key);
    }
    let selected: Vec<&PublicKey> = (0..n)
        .filter(|i| case.bitmap[i / 8] & (1 << (i % 8)) != 0)
        .map(|i| &keys[i])
        .collect();
    if selected.is_empty() {
        return false;
    }
    let Some(certificate) = valid_signature(&case.signature) else {
        return false;
    };
    if certificate.fast_aggregate_verify(false, &case.digest, DST, &selected)
        != BLST_ERROR::BLST_SUCCESS
    {
        return false;
    }
    case.rows.iter().all(|row| {
        valid_signature(&row.1).is_some_and(|s| {
            s.verify(false, &row.0, DST, &[], &keys[case.seat], false) == BLST_ERROR::BLST_SUCCESS
        })
    })
}

fn certificate(secrets: &[SecretKey], bitmap: [u8; 4], message: &[u8; 32]) -> [u8; 96] {
    let parts: Vec<Signature> = (0..secrets.len())
        .filter(|i| bitmap[i / 8] & (1 << (i % 8)) != 0)
        .map(|i| secrets[i].sign(message, DST, &[]))
        .collect();
    let refs: Vec<&Signature> = parts.iter().collect();
    AggregateSignature::aggregate(&refs, false).unwrap().to_signature().to_bytes()
}

fn bitmap_of(seats: &[usize]) -> [u8; 4] {
    let mut out = [0u8; 4];
    for s in seats {
        out[s / 8] |= 1 << (s % 8);
    }
    out
}

fn build(secrets: &[SecretKey], seat: usize, count: usize, signers: &[usize], salt: usize) -> Case {
    let keys: Vec<[u8; 48]> = secrets.iter().map(|s| s.sk_to_pk().to_bytes()).collect();
    let bitmap = bitmap_of(signers);
    let message = digest(5000 + salt);
    Case {
        used: keys.len().div_ceil(8),
        keys,
        seat,
        bitmap,
        digest: message,
        signature: certificate(secrets, bitmap, &message),
        rows: (0..count)
            .map(|i| {
                let m = digest(salt * 64 + i);
                (m, secrets[seat].sign(&m, DST, &[]).to_bytes())
            })
            .collect(),
        kind: 0,
        group: 0,
    }
}

fn cases() -> Vec<Case> {
    let roster = |n: usize| -> Vec<SecretKey> { (0..n).map(|i| secret(0x61 + i as u8)).collect() };
    let foreign = secret(0x5a);
    let delta = foreign.sign(&digest(9999), DST, &[]).to_bytes();
    let mut out = Vec::new();
    // Valid cases: committee sizes, seats, quorum and full bitmaps, row counts.
    for (n, signers) in [
        (4usize, vec![0usize, 1, 2]),
        (4, vec![1, 2, 3]),
        (4, vec![0, 1, 2, 3]),
        (7, vec![0, 1, 2, 4, 6]),
        (10, vec![0, 2, 3, 4, 5, 7, 9]),
        (31, (0..21).collect()),
    ] {
        let secrets = roster(n);
        for (count, seat) in [(1usize, 0usize), (2, n - 1), (3, 1), (7, 2), (17, n / 2)] {
            let mut c = build(&secrets, seat, count, &signers, out.len());
            c.group = n as u8;
            out.push(c);
        }
    }
    let secrets = roster(4);
    let mut base = build(&secrets, 2, 7, &[0, 1, 3], 77);
    // The faults below form one batch of 49 blocks with a valid block at each end.
    base.group = 100;
    out.push(Case { rows: base.rows.clone(), keys: base.keys.clone(), ..base });
    let wrong = foreign.sign(&base.digest, DST, &[]).to_bytes();
    // Certificate faults.
    for change in 0..10 {
        let mut c = Case { rows: base.rows.clone(), keys: base.keys.clone(), ..base };
        match change {
            0 => c.digest = digest(4242),
            1 => c.signature[95] ^= 1,
            2 => {
                c.signature = [0; 96];
                c.signature[0] = 0xc0;
            }
            3 => {
                c.signature = [0; 96];
                c.signature[0] = 0x80;
                c.signature[95] = 2;
            }
            4 => c.signature = [0xff; 96],
            5 => c.bitmap = bitmap_of(&[0, 1, 2]),
            6 => c.bitmap = bitmap_of(&[0, 1, 3, 4]),
            7 => c.bitmap = [0; 4],
            8 => c.used = 2,
            _ => c.signature = wrong,
        }
        out.push(c);
    }
    // Row faults at every position: wrong digest, flipped bit, identity, another key's signature,
    // the certificate's signature in a row, and a seat outside the roster.
    for at in 0..7 {
        for change in 0..5 {
            let mut c = Case { rows: base.rows.clone(), keys: base.keys.clone(), ..base };
            match change {
                0 => c.rows[at].0 = digest(7000 + at),
                1 => c.rows[at].1[95] ^= 1,
                2 => {
                    c.rows[at].1 = [0; 96];
                    c.rows[at].1[0] = 0xc0;
                }
                3 => c.rows[at].1 = foreign.sign(&c.rows[at].0, DST, &[]).to_bytes(),
                _ => c.rows[at].1 = base.signature,
            }
            out.push(c);
        }
    }
    let mut outside = Case { rows: base.rows.clone(), keys: base.keys.clone(), ..base };
    outside.seat = 4;
    out.push(outside);
    let mut other_seat = Case { rows: base.rows.clone(), keys: base.keys.clone(), ..base };
    other_seat.seat = 1;
    out.push(other_seat);
    out.push(Case { rows: base.rows.clone(), keys: base.keys.clone(), ..base });
    // Batches of nine valid blocks by different seats with one fault in the middle: a row
    // signature bit, the certificate digest, a seat outside the roster, another signer bitmap.
    let seven = roster(7);
    for change in 0..4u8 {
        for k in 0..9usize {
            let signers: &[usize] = if change == 3 && k == 4 { &[0, 1, 2, 3, 5] } else { &[0, 1, 2, 4, 6] };
            let mut c = build(&seven, k % 7, 1 + (k % 4) * 2, signers, 400 + out.len());
            c.group = 110 + change;
            if k == 4 {
                match change {
                    0 => c.rows[0].1[95] ^= 1,
                    1 => c.digest = digest(4343),
                    2 => c.seat = 7,
                    _ => {}
                }
            }
            out.push(c);
        }
    }
    // A row offset cancelled against the certificate signature: with the weight a transcript
    // without the certificate gives that row (kind 1), and with unit weight (kind 2).
    for (n, signers, seat, count) in [
        (4usize, vec![0usize, 1, 3], 2usize, 7usize),
        (4, vec![0, 1, 2, 3], 0, 3),
        (7, vec![0, 1, 2, 4, 6], 6, 7),
        (31, (0..21).collect::<Vec<usize>>(), 20, 17),
    ] {
        let secrets = roster(n);
        for at in [0, count / 2, count - 1] {
            for kind in [1u8, 2] {
                let mut c = build(&secrets, seat, count, &signers, 300 + out.len());
                c.rows[at].1 = combine(&c.rows[at].1, &delta, None, false);
                let weight = if kind == 1 { Some(weakened_weight(&c, at)) } else { None };
                c.signature = combine(&c.signature, &delta, weight, true);
                c.kind = kind;
                // Each its own batch.
                c.group = 120 + (out.len() % 2) as u8;
                out.push(c);
            }
        }
    }
    // A row offset in block A cancelled against the certificate of block B of the same batch,
    // under A's own single-block weight for that row; a valid block between them.
    for (n, signers, seats) in [
        (4usize, vec![0usize, 1, 3], [2usize, 0, 3]),
        (7, vec![0, 1, 2, 4, 6], [6, 3, 1]),
        (31, (0..21).collect::<Vec<usize>>(), [20, 5, 30]),
    ] {
        let secrets = roster(n);
        for at in [0usize, 6] {
            let group = 130 + (out.len() % 2) as u8;
            let mut a = build(&secrets, seats[0], 7, &signers, 500 + out.len());
            a.rows[at].1 = combine(&a.rows[at].1, &delta, None, false);
            let weight = own_weight(&a, at);
            let mut m = build(&secrets, seats[1], 3, &signers, 501 + out.len());
            let mut b = build(&secrets, seats[2], 5, &signers, 502 + out.len());
            b.signature = combine(&b.signature, &delta, Some(weight), true);
            for c in [&mut a, &mut m, &mut b] {
                c.kind = 3;
                c.group = group;
            }
            m.kind = 0;
            out.push(a);
            out.push(m);
            out.push(b);
        }
    }
    out
}

fn main() -> io::Result<()> {
    let mode = std::env::args().nth(1);
    let mut out = io::BufWriter::new(io::stdout().lock());
    if mode.as_deref() == Some("--sha256") {
        // Self-check of the transcript hash against FIPS 180-4 vectors.
        let empty = sha256(b"");
        let abc = sha256(b"abc");
        let long = sha256(&[0x61u8; 1000]);
        for d in [empty, abc, long] {
            for b in d {
                write!(out, "{b:02x}")?;
            }
            writeln!(out)?;
        }
        return out.flush();
    }
    let (mut accepted, mut rejected) = (0, 0);
    for case in cases() {
        let decision = decide(&case);
        if decision {
            accepted += 1;
        } else {
            rejected += 1;
        }
        if mode.as_deref() == Some("--emit") {
            out.write_all(&(case.rows.len() as u16).to_le_bytes())?;
            out.write_all(&[u8::from(decision), case.kind, case.group, case.keys.len() as u8])?;
            for key in &case.keys {
                out.write_all(key)?;
            }
            out.write_all(&[case.seat as u8, case.used as u8])?;
            out.write_all(&case.bitmap)?;
            out.write_all(&case.digest)?;
            out.write_all(&case.signature)?;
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
