//! Verify the public conformance stream with the pinned Rust implementation.
use blst::{
    BLST_ERROR,
    min_pk::{PublicKey, Signature},
};
use std::io::{self, Read};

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

fn main() {
    let mut input = io::stdin().lock();
    let mut count = [0u8];
    while input.read(&mut count).unwrap() == 1 {
        let mut keys = vec![0; usize::from(count[0]) * 48];
        let mut digest = [0; 32];
        let mut signature = [0; 96];
        input.read_exact(&mut keys).unwrap();
        input.read_exact(&mut digest).unwrap();
        input.read_exact(&mut signature).unwrap();
        println!("{}", u8::from(verify(&keys, &digest, &signature)));
    }
}
