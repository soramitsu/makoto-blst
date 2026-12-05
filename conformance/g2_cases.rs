//! Compressed G2 admission cases, independent of the message and pairing.
use blst::{
    blst_p2, blst_p2_affine, blst_p2_affine_on_curve, blst_p2_compress, blst_p2_from_affine,
    blst_p2_is_inf, blst_p2_unchecked_mult,
    min_pk::{SecretKey, Signature},
};
use std::io::{self, Write};

// Prime subgroup order in blst's little-endian scalar encoding.
const ORDER: [u8; 32] = [
    0x01, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xfe, 0x5b, 0xfe, 0xff, 0x02, 0xa4, 0xbd, 0x53,
    0x05, 0xd8, 0xa1, 0x09, 0x08, 0xd8, 0x39, 0x33, 0x48, 0x7d, 0x9d, 0x29, 0x53, 0xa7, 0xed, 0x73,
];

fn times_order(sig: Signature) -> blst_p2 {
    let affine: blst_p2_affine = sig.into();
    let mut point = blst_p2::default();
    let mut result = blst_p2::default();
    // The unchecked window multiplier also works outside the prime subgroup.
    unsafe {
        assert!(blst_p2_affine_on_curve(&affine));
        blst_p2_from_affine(&mut point, &affine);
        blst_p2_unchecked_mult(&mut result, &point, ORDER.as_ptr(), 255);
    }
    result
}

fn row(out: &mut impl Write, bytes: &[u8; 96], expected: bool) -> io::Result<()> {
    assert_eq!(Signature::sig_validate(bytes, true).is_ok(), expected);
    if let Ok(sig) = Signature::from_bytes(bytes) {
        // Infinity has its own compressed encoding and is never admitted.
        let nonidentity = bytes[0] & 0x40 == 0;
        let multiple = times_order(sig);
        assert_eq!(
            nonidentity && unsafe { blst_p2_is_inf(&multiple) },
            expected
        );
    }
    out.write_all(&[u8::from(expected)])?;
    out.write_all(bytes)
}

pub fn emit() -> io::Result<()> {
    let mut out = io::stdout().lock();
    let mut count = 0u8;
    for x in 1..=255u8 {
        let mut candidate = [0u8; 96];
        candidate[0] = 0x80;
        candidate[95] = x;
        let Ok(point) = Signature::from_bytes(&candidate) else {
            continue;
        };
        let torsion = times_order(point);
        if unsafe { blst_p2_is_inf(&torsion) } {
            continue;
        }
        // P is on the twist and [r]P is nonzero and purely cofactor torsion.
        let mut pure_torsion = [0u8; 96];
        unsafe { blst_p2_compress(pure_torsion.as_mut_ptr(), &torsion) };
        let secret = SecretKey::key_gen(&[x; 32], b"public G2 conformance").unwrap();
        let signature = secret.sign(&[x], super::DST, &[]).to_bytes();
        for (mut encoded, accepted) in
            [(candidate, false), (pure_torsion, false), (signature, true)]
        {
            row(&mut out, &encoded, accepted)?;
            encoded[0] ^= 0x20;
            row(&mut out, &encoded, accepted)?;
        }
        count += 1;
        if count == 8 {
            break;
        }
    }
    assert_eq!(count, 8);
    let mut infinity = [0u8; 96];
    infinity[0] = 0xc0;
    row(&mut out, &infinity, false)?;
    row(&mut out, &[0; 96], false)?;
    row(&mut out, &[0xff; 96], false)
}
