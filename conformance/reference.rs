//! Verify the public conformance stream with the pinned Rust implementation.
mod g2_cases;

use blst::{
    BLST_ERROR,
    min_pk::{AggregateSignature, PublicKey, SecretKey, Signature},
};
use std::io::{self, Read, Write};

const DST: &[u8] = b"BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_";

fn verify(keys: &[u8], digest: &[u8], signature: &[u8]) -> bool {
    let Some(signature) = Signature::sig_validate(signature, true).ok() else {
        return false;
    };
    let mut parsed = Vec::new();
    for raw in keys.chunks_exact(48) {
        let Ok(key) = PublicKey::key_validate(raw) else {
            return false;
        };
        if parsed.contains(&key) {
            return false;
        }
        parsed.push(key);
    }
    let refs: Vec<_> = parsed.iter().collect();
    !refs.is_empty()
        && signature.fast_aggregate_verify(true, digest, DST, &refs) == BLST_ERROR::BLST_SUCCESS
}

// Public, deterministic test scalars. Include every supported committee quorum,
// one signer and the largest input the observer's conformance reader accepts.
fn emit_aggregates() -> io::Result<()> {
    let mut out = io::stdout().lock();
    for count in [1u8, 3, 5, 7, 9, 11, 13, 15, 17, 19, 21, 31] {
        let digest = [count; 32];
        let mut keys = Vec::new();
        let mut signatures = Vec::new();
        for index in 0..=count {
            let mut seed = [0x42; 32];
            seed[0] = count;
            seed[1] = index;
            let secret = SecretKey::key_gen(&seed, b"Makoto BLS public conformance").unwrap();
            keys.push(secret.sk_to_pk().to_bytes());
            if index < count {
                signatures.push(secret.sign(&digest, DST, b""));
            }
        }
        let refs: Vec<_> = signatures.iter().collect();
        let signature = AggregateSignature::aggregate(&refs, true)
            .unwrap()
            .to_signature();
        out.write_all(&[count])?;
        for key in &keys {
            out.write_all(key)?;
        }
        out.write_all(&digest)?;
        out.write_all(&signature.to_bytes())?;
    }
    Ok(())
}

fn main() {
    if std::env::args().nth(1).as_deref() == Some("--generate-g2") {
        g2_cases::emit().unwrap();
        return;
    }
    if std::env::args().nth(1).as_deref() == Some("--generate") {
        emit_aggregates().unwrap();
        return;
    }
    let mut input = io::stdin().lock();
    let mut count = [0u8];
    while input.read(&mut count).unwrap() == 1 {
        if count[0] == 255 {
            let mut key = [0; 48];
            input.read_exact(&mut key).unwrap();
            println!("{}", u8::from(PublicKey::key_validate(&key).is_ok()));
            continue;
        }
        let mut keys = vec![0; usize::from(count[0]) * 48];
        let mut digest = [0; 32];
        let mut signature = [0; 96];
        input.read_exact(&mut keys).unwrap();
        input.read_exact(&mut digest).unwrap();
        input.read_exact(&mut signature).unwrap();
        println!("{}", u8::from(verify(&keys, &digest, &signature)));
    }
}
