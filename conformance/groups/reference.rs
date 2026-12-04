//! Produce PoP-admitted Sumeragi timeout digest groups and compare their production decisions.
use iroha_crypto::{
    Algorithm, BlsNormalPopVerifiedKey, KeyPair, bls::consensus, bls_normal_pop_prove,
};
use iroha_sumeragi::{
    preimage::tmo_preimage,
    types::{EpochId, Hash32},
};
use std::io::{self, Write};

fn emit(
    out: &mut impl Write,
    keys: &[KeyPair],
    verified: &[BlsNormalPopVerifiedKey],
    groups: &[Vec<usize>],
    digests: &[consensus::ConsensusDigest],
    sig: [u8; 96],
) -> io::Result<()> {
    let group_keys = groups
        .iter()
        .map(|ids| ids.iter().map(|&i| &verified[i]).collect::<Vec<_>>())
        .collect::<Vec<_>>();
    let input = group_keys
        .iter()
        .zip(digests)
        .map(|(keys, digest)| (keys.as_slice(), *digest))
        .collect::<Vec<_>>();
    let accepted = consensus::verify_aggregate_multi(&input, &sig);
    out.write_all(&[groups.len() as u8])?;
    for g in groups {
        out.write_all(&[g.len() as u8])?;
    }
    for &idx in groups.iter().flatten() {
        out.write_all(keys[idx].public_key().to_bytes().1)?;
    }
    for digest in digests {
        out.write_all(digest.as_bytes())?;
    }
    out.write_all(&sig)?;
    eprintln!("{}", u8::from(accepted));
    Ok(())
}

fn main() -> io::Result<()> {
    let keys = (0..31)
        .map(|i| KeyPair::from_seed(vec![0x76, i], Algorithm::BlsNormal))
        .collect::<Vec<_>>();
    let verified = keys
        .iter()
        .map(|key| {
            BlsNormalPopVerifiedKey::new(
                key.public_key(),
                &bls_normal_pop_prove(key.private_key()).unwrap(),
            )
            .unwrap()
        })
        .collect::<Vec<_>>();
    let epoch = EpochId {
        epoch: 3,
        context: Hash32([2; 32]),
    };
    let digest_for = |i| {
        consensus::ConsensusDigest::from_preimage(&tmo_preimage(
            &Hash32([1; 32]),
            &epoch,
            65,
            50,
            i,
        ))
        .unwrap()
    };
    let mut out = io::stdout().lock();
    for groups in [
        vec![vec![0]],
        vec![vec![0, 1, 2]],
        vec![vec![0, 1], vec![2]],
        vec![vec![0, 1], vec![0, 2]],
        vec![vec![0, 4], vec![1], vec![2, 3]],
        vec![(0..11).collect(), (11..21).collect()],
        (0..21).map(|i| vec![i]).collect(),
        vec![(0..31).collect()],
    ] {
        let digests = (0..groups.len())
            .map(|i| digest_for(i.checked_sub(1).map(|n| n as u64)))
            .collect::<Vec<_>>();
        let shares = groups
            .iter()
            .zip(&digests)
            .flat_map(|(group, digest)| {
                group
                    .iter()
                    .map(|&i| consensus::sign(keys[i].private_key(), digest).unwrap())
            })
            .collect::<Vec<_>>();
        let sig = consensus::aggregate(shares).unwrap();
        emit(&mut out, &keys, &verified, &groups, &digests, sig)?;
        let mut altered = sig;
        altered[5] ^= 1;
        emit(&mut out, &keys, &verified, &groups, &digests, altered)?;
        let mut changed = digests.clone();
        changed[0] = digest_for(Some(50));
        emit(&mut out, &keys, &verified, &groups, &changed, sig)?;
        let mut changed = groups.clone();
        changed[0].clear();
        emit(&mut out, &keys, &verified, &changed, &digests, sig)?;
        if groups[0].len() > 1 {
            let mut duplicate = groups.clone();
            duplicate[0][1] = duplicate[0][0];
            emit(&mut out, &keys, &verified, &duplicate, &digests, sig)?;
        }
        if groups.len() > 1 {
            let mut duplicate = digests.clone();
            duplicate[1] = duplicate[0];
            emit(&mut out, &keys, &verified, &groups, &duplicate, sig)?;
        }
    }
    Ok(())
}
