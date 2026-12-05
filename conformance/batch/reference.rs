//! Retained stock PrepareQC inputs, extended with distinct signed views and signer sets.
use iroha_crypto::{
    Algorithm, BlsNormalPopVerifiedKey, KeyPair, bls::consensus, bls_normal_pop_prove,
};
use iroha_sumeragi::{
    message::{Qc, VoteKind},
    types::{AggregateSignature, Bitmap, EpochId, Hash32},
};
use std::io::{self, Read, Write};

fn main() -> io::Result<()> {
    let mut keys = (0u8..4)
        .map(|i| KeyPair::from_seed(vec![0x61, 4, i], Algorithm::BlsNormal))
        .collect::<Vec<_>>();
    keys.sort_by(|a, b| a.public_key().to_bytes().1.cmp(b.public_key().to_bytes().1));
    let admitted = keys
        .iter()
        .map(|k| {
            BlsNormalPopVerifiedKey::new(
                k.public_key(),
                &bls_normal_pop_prove(k.private_key()).unwrap(),
            )
            .unwrap()
        })
        .collect::<Vec<_>>();
    let mut rows = Vec::new();
    let mut file = Vec::new();
    for k in &keys {
        file.extend_from_slice(k.public_key().to_bytes().1);
    }
    for i in 0u8..128 {
        let excluded = i % 4;
        let qc = Qc {
            kind: if i % 2 == 0 {
                VoteKind::Prepare
            } else {
                VoteKind::Commit
            },
            instance: Hash32([1; 32]),
            epoch: EpochId {
                epoch: 3,
                context: Hash32([2; 32]),
            },
            height: 67,
            view: u64::MAX - 3 - u64::from(i),
            block_hash: Hash32([3; 32]),
            result: Hash32([4; 32]),
            signers: Bitmap::from_indices(4, (0u32..4).filter(|&x| x != u32::from(excluded)))
                .unwrap(),
            agg_sig: AggregateSignature([0; 96]),
        };
        let digest = consensus::ConsensusDigest::from_preimage(&qc.preimage()).unwrap();
        let sig = consensus::aggregate(
            keys.iter()
                .enumerate()
                .filter(|(j, _)| *j != usize::from(excluded))
                .map(|(_, k)| consensus::sign(k.private_key(), &digest).unwrap()),
        )
        .unwrap();
        let bits = qc.signers.as_bytes()[0];
        file.push(bits);
        file.extend_from_slice(digest.as_bytes());
        file.extend_from_slice(&sig);
        rows.push((bits, digest, sig));
    }
    let mut out = io::BufWriter::new(io::stdout().lock());
    if std::env::args().nth(1).as_deref() == Some("--emit") {
        return out.write_all(&file);
    }
    writeln!(out, "ready")?;
    out.flush()?;
    let mut rd = io::stdin().lock();
    let mut n = [0u8; 1];
    while rd.read_exact(&mut n).is_ok() {
        let mut selectors = vec![0u8; usize::from(n[0])];
        rd.read_exact(&mut selectors)?;
        for (i, selector) in selectors.iter().enumerate() {
            let (bits, digest, sig) = &rows[i];
            let chosen_bits = match selector {
                3 => 0,
                4 => bits.rotate_left(1) & 15,
                _ => *bits,
            };
            let chosen = admitted
                .iter()
                .enumerate()
                .filter(|(j, _)| (chosen_bits >> j) & 1 == 1)
                .map(|(_, k)| k)
                .collect::<Vec<_>>();
            let msg = if *selector == 1 {
                &rows[(i + 1) % 128].1
            } else {
                digest
            };
            let mut signature = if *selector == 5 { rows[i ^ 1].2 } else { *sig };
            if *selector == 2 {
                signature[0] = 0xc0;
                signature[1..].fill(0);
            } else if *selector == 6 {
                // First on-curve non-subgroup point in g2_cases.rs.
                signature = [0; 96];
                signature[0] = 0x80;
                signature[95] = 2;
            } else if *selector == 7 {
                signature = [0xff; 96];
            }
            let verdict = consensus::verify_fast_aggregate(&chosen, msg, &signature);
            out.write_all(if verdict { b"1" } else { b"0" })?;
        }
        writeln!(out)?;
        out.flush()?;
    }
    Ok(())
}
