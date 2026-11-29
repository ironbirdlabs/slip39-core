//! A minimal implementation of SLIP-39, Shamir's Secret Sharing for mnemonic codes.
//!
//! The crate is written from the specification and tested against the reference
//! implementation (trezor/python-shamir-mnemonic 0.3.0) and its published test vectors. It
//! supports groups of shares, an optional passphrase and the extendable backup flag.
//!
//! The API has three layers:
//!
//! - [`generate_mnemonics`] and [`combine_mnemonics`] do everything in one call.
//! - [`EncryptedSecret`] runs the passphrase step and the sharing step separately.
//! - [`Share`] encodes and decodes single mnemonics.
//!
//! Randomness comes from the operating system through [`OsRandom`], which needs the
//! `getrandom` feature (on by default), or from a [`RandomSource`] that you supply.
//!
//! Buffers holding secrets are wrapped in [`Zeroizing`], which attempts to overwrite them when
//! dropped. This is best effort. It does not cover copies made by the compiler, allocator or
//! operating system, or the mnemonic strings returned to the caller.
//!
//! # Example
//!
//! ```
//! # #[cfg(feature = "getrandom")] {
//! use slip39_core::{combine_mnemonics, generate_mnemonics, GroupSpec};
//!
//! let secret = [0x42u8; 32];
//!
//! // One group of five shares with a threshold of three.
//! let groups = generate_mnemonics(1, &[GroupSpec::new(3, 5)], &secret, b"", true, 1)?;
//! let shares: Vec<&str> = groups[0].iter().map(String::as_str).collect();
//!
//! // Later, with three of them, in any order.
//! let recovered = combine_mnemonics(&shares[1..4], b"")?;
//! assert_eq!(*recovered, secret);
//! # }
//! # Ok::<(), slip39_core::Error>(())
//! ```

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod cipher;
mod error;
mod gf256;
mod random;
mod rs1024;
mod secret;
mod shamir;
mod share;

pub use error::Error;
#[cfg(feature = "getrandom")]
pub use random::OsRandom;
pub use random::RandomSource;
pub use secret::{EncryptedSecret, GroupSpec};
pub use share::{wordlist, Share, ShareHeader};
pub use zeroize::Zeroizing;

/// A byte buffer that `Zeroizing` attempts to overwrite when dropped.
///
/// Allocate these buffers at their final size. A `Vec` that grows moves to a new allocation,
/// and `Zeroizing` does not overwrite the old one.
pub(crate) type Secret = Zeroizing<Vec<u8>>;

/// Split `master_secret` into groups of mnemonics using randomness from the operating system.
/// See [`generate_mnemonics_with_rng`] for the parameters.
#[cfg(feature = "getrandom")]
pub fn generate_mnemonics(
    group_threshold: u8,
    groups: &[GroupSpec],
    master_secret: &[u8],
    passphrase: &[u8],
    extendable: bool,
    iteration_exponent: u8,
) -> Result<Vec<Vec<String>>, Error> {
    generate_mnemonics_with_rng(
        group_threshold,
        groups,
        master_secret,
        passphrase,
        extendable,
        iteration_exponent,
        &mut OsRandom,
    )
}

/// Split `master_secret` into groups of mnemonics.
///
/// - `group_threshold` is how many of the `groups` are needed to recover the secret.
/// - `master_secret` must be at least 16 bytes long, with an even number of bytes. The
///   specification requires every implementation to support 16 and 32 bytes; other software
///   or devices may reject other sizes.
/// - `passphrase` must be printable ASCII. It may be empty.
/// - `extendable` sets the extendable backup flag, which the specification recommends for new
///   shares.
/// - `iteration_exponent` sets the PBKDF2 cost to `10000 << iteration_exponent` iterations.
///   It can be at most 15.
/// - `rng` supplies the random bytes.
pub fn generate_mnemonics_with_rng<R: RandomSource + ?Sized>(
    group_threshold: u8,
    groups: &[GroupSpec],
    master_secret: &[u8],
    passphrase: &[u8],
    extendable: bool,
    iteration_exponent: u8,
    rng: &mut R,
) -> Result<Vec<Vec<String>>, Error> {
    // Check the cheap parameters before paying for the key derivation.
    secret::validate_groups(group_threshold, groups)?;
    let encrypted = EncryptedSecret::encrypt(
        master_secret,
        passphrase,
        extendable,
        iteration_exponent,
        rng,
    )?;
    let groups = encrypted.split(group_threshold, groups, rng)?;
    Ok(groups
        .iter()
        .map(|g| g.iter().map(Share::to_mnemonic).collect())
        .collect())
}

/// Recover the master secret from mnemonics.
///
/// Pass exactly as many groups as the group threshold, and from each group exactly as many
/// mnemonics as its member threshold. More or fewer is an error. The order of the mnemonics
/// and the case of the words do not matter, and exact duplicates are ignored. The secret is
/// returned in a [`Zeroizing`] wrapper.
///
/// A wrong passphrase does not produce an error. It produces a different secret, as the
/// specification defines it. Any bytes are accepted as a passphrase here, although generating
/// shares requires printable ASCII; [`EncryptedSecret::decrypt`] explains why.
///
/// The shares set the cost of this call. The passphrase cipher runs PBKDF2 for `10000 << e`
/// iterations, where `e` is the iteration exponent stored in the shares. At the maximum
/// exponent of 15 that is over three hundred million iterations, so shares from an untrusted
/// source can demand minutes of work. To set a limit, decode and combine the shares first,
/// which runs no key derivation. Then check the exponent, and decrypt only if it is
/// acceptable:
///
/// ```
/// use slip39_core::{EncryptedSecret, Error, Share, Zeroizing};
///
/// fn combine_bounded(
///     mnemonics: &[&str],
///     passphrase: &[u8],
///     max_exponent: u8,
/// ) -> Result<Zeroizing<Vec<u8>>, Error> {
///     let shares = mnemonics
///         .iter()
///         .map(|m| Share::from_mnemonic(m))
///         .collect::<Result<Vec<Share>, Error>>()?;
///     let encrypted = EncryptedSecret::recover(&shares)?;
///     if encrypted.iteration_exponent() > max_exponent {
///         return Err(Error::InvalidExponent);
///     }
///     Ok(encrypted.decrypt(passphrase))
/// }
/// # #[cfg(feature = "getrandom")] {
/// # use slip39_core::{generate_mnemonics, GroupSpec};
/// # let groups = generate_mnemonics(1, &[GroupSpec::new(2, 3)], &[7u8; 16], b"", true, 2)?;
/// # let shares: Vec<&str> = groups[0].iter().map(String::as_str).collect();
/// # assert_eq!(*combine_bounded(&shares[..2], b"", 2)?, [7u8; 16]);
/// # assert_eq!(combine_bounded(&shares[..2], b"", 1), Err(Error::InvalidExponent));
/// # }
/// # Ok::<(), Error>(())
/// ```
pub fn combine_mnemonics<S: AsRef<str>>(
    mnemonics: &[S],
    passphrase: &[u8],
) -> Result<Zeroizing<Vec<u8>>, Error> {
    let shares = mnemonics
        .iter()
        .map(|m| Share::from_mnemonic(m.as_ref()))
        .collect::<Result<Vec<Share>, Error>>()?;
    Ok(EncryptedSecret::recover(&shares)?.decrypt(passphrase))
}

/// Hooks for the fuzz harnesses, compiled only under `cargo fuzz`, which sets `--cfg fuzzing`.
#[cfg(fuzzing)]
pub mod fuzz_hooks {
    /// The RS1024 checksum words for `data`, so a harness can get past the checksum gate.
    pub fn checksum(data: &[u16], extendable: bool) -> [u16; 3] {
        crate::rs1024::checksum(data, crate::share::customization(extendable))
    }
}

/// Includes README.md as documentation so its code example is compiled and run by `cargo test`.
/// The example draws from the operating system, so it needs the `getrandom` feature.
#[cfg(all(doctest, feature = "getrandom"))]
#[doc = include_str!("../README.md")]
mod readme {}
