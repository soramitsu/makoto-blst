//! Generate independent min-pk signatures and verify each one with Rust blst.
use blst::{
    BLST_ERROR,
    min_pk::{PublicKey, SecretKey, Signature},
};

#[derive(Clone)]
struct Input {
    key: [u8; 48],
    message: Vec<u8>,
    signature: [u8; 96],
    augmentation: Vec<u8>,
}

fn signed(seed: u8, message: &[u8], aug: &[u8], dst: &[u8]) -> Input {
    let key = SecretKey::key_gen(&[seed; 32], b"Makoto independent verification").unwrap();
    Input {
        key: key.sk_to_pk().to_bytes(),
        message: message.to_vec(),
        signature: key.sign(message, dst, aug).to_bytes(),
        augmentation: aug.to_vec(),
    }
}

fn verify(input: &Input, dst: &[u8]) -> bool {
    let Ok(key) = PublicKey::key_validate(&input.key) else {
        return false;
    };
    let Ok(sig) = Signature::sig_validate(&input.signature, true) else {
        return false;
    };
    sig.verify(true, &input.message, dst, &input.augmentation, &key, false)
        == BLST_ERROR::BLST_SUCCESS
}

fn hex(input: &[u8]) -> String {
    if input.is_empty() {
        return "-".into();
    }
    input.iter().map(|b| format!("{b:02x}")).collect()
}

fn emit(a: &Input, b: &Input, dst: &[u8]) {
    for input in [a, b] {
        for bytes in [
            input.key.as_slice(),
            &input.message,
            &input.signature,
            &input.augmentation,
        ] {
            print!("{} ", hex(bytes));
        }
    }
    println!(
        "{} {}{}",
        hex(dst),
        u8::from(verify(a, dst)),
        u8::from(verify(b, dst))
    );
}

fn main() {
    let dst = b"BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_AUG_";
    let first = signed(0x39, b"first message", b"left augmentation", dst);
    let second = signed(0x72, b"second", b"right", dst);
    let mut wrong_first = first.clone();
    wrong_first.message.push(1);
    let mut wrong_second = second.clone();
    wrong_second.augmentation = first.augmentation.clone();
    for a in [&first, &wrong_first] {
        for b in [&second, &wrong_second] {
            emit(a, b, dst);
            emit(b, a, dst);
        }
    }
    let mut malformed = first.clone();
    malformed.key = [0; 48];
    emit(&malformed, &second, dst);
    emit(&second, &malformed, dst);
    emit(&first, &second, b"separate domain");
    let empty = signed(0x72, b"", b"", dst);
    emit(&empty, &first, dst);
}
