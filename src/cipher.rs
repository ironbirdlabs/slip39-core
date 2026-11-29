//! The master secret cipher: a four-round Feistel network whose round function is
//! PBKDF2-HMAC-SHA256 keyed by the passphrase.

use sha2::Sha256;
use zeroize::Zeroizing;

use crate::Secret;

const BASE_ITERATIONS: u32 = 10_000;
const ROUNDS: u8 = 4;

/// Encrypt `data`, or decrypt it when `decrypt` is set.
///
/// `data` must have an even length. Callers check this first, and the assertion catches a
/// caller that does not.
pub(crate) fn feistel(
    data: &[u8],
    passphrase: &[u8],
    exponent: u8,
    identifier: u16,
    extendable: bool,
    decrypt: bool,
) -> Secret {
    assert!(
        data.len().is_multiple_of(2),
        "cipher input must have an even length"
    );
    let salt: Vec<u8> = if extendable {
        Vec::new()
    } else {
        [b"shamir".as_slice(), &identifier.to_be_bytes()].concat()
    };
    let iterations = (BASE_ITERATIONS << exponent) / ROUNDS as u32;
    let (l, r) = data.split_at(data.len() / 2);
    let (mut l, mut r) = (Zeroizing::new(l.to_vec()), Zeroizing::new(r.to_vec()));
    let order: Vec<u8> = if decrypt {
        (0..ROUNDS).rev().collect()
    } else {
        (0..ROUNDS).collect()
    };
    for i in order {
        let password = Zeroizing::new([&[i][..], passphrase].concat());
        let salted = Zeroizing::new([&salt[..], &r[..]].concat());
        let mut f = Zeroizing::new(vec![0u8; r.len()]);
        pbkdf2::pbkdf2_hmac::<Sha256>(&password, &salted, iterations, &mut f);
        let next = Zeroizing::new(l.iter().zip(f.iter()).map(|(a, b)| a ^ b).collect());
        l = r;
        r = next;
    }
    let mut out = Zeroizing::new(Vec::with_capacity(data.len()));
    out.extend_from_slice(&r);
    out.extend_from_slice(&l);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[should_panic(expected = "cipher input must have an even length")]
    fn an_odd_length_input_is_refused() {
        let _ = feistel(&[0u8; 17], b"", 0, 0, true, false);
    }
}
