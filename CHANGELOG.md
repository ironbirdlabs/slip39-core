# Changelog

Notable changes, by release, in the [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
format. Version numbers follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.1.5] - 2026-11-29

Documentation only; no change to the code.

- README and doc comments reworded for clarity.
- README: a new opening that explains shares and thresholds with an example.
- README: the size is stated as under 1,000 lines of source code.

## [0.1.4] - 2026-11-25

Follow-ups from a third review. No change to the share format or the public API.

- Equality on `Share` and `EncryptedSecret` compares the secret bytes with the `subtle` crate's
  comparison, which is intended not to stop at the first difference. The public fields are
  compared as before.
- The documentation of `EncryptedSecret::decrypt` and `combine_mnemonics` says that the
  passphrase is checked for printable ASCII when encrypting but not when decrypting, so that a
  passphrase other software accepted is not refused on recovery.
- Two internal preconditions, the range of the sharing parameters and the even length of the
  cipher's input, are checked in release builds too. No caller in the crate is known to violate
  either.
- README: a new opening that says what SLIP-39 is for, the stated size brought up to date, and
  the remark about Trezor firmware dropped.

## [0.1.3] - 2026-11-11

Follow-ups from a second review. No change to the share format or the public API.

- Fixed: a word followed by zero bytes, such as `"acid\0"`, was accepted as the word itself,
  because the lookup table pads short words with zero bytes. Words must now consist of ASCII
  letters, so such input is rejected, as it is by the reference implementation. The share
  decoded from such input was the one the words spelled; the change is to what is accepted.
- The RS1024 checksum is computed with masks rather than branches that depend on the share
  value.
- `Share::new` wraps the value before it checks the header, so that the attempt to overwrite it
  is also made for a value passed as a plain `Vec<u8>` when the header is rejected.
- `cargo test --no-default-features` builds and passes, and CI runs it in place of
  `cargo check`: the tests take their randomness from a fixed source, the documentation
  examples that draw from the operating system are compiled only with the `getrandom` feature,
  and the CLI example requires that feature.
- A second randomized differential test against the reference implementation,
  `tests/interop/rejection_rounds.py`, run by `tests/interop/run.sh`: it compares which
  malformed mnemonics and which selections of shares each of the two rejects. The CLI example
  gains a `decode` command for it.
- Fuzzing: `decode_raw` checks that an accepted mnemonic is its own encoding, and CI seeds its
  corpus from the reference vectors; `combine` no longer runs the passphrase cipher, and takes
  its randomness from the input so that a failure can be replayed.
- The release workflow runs its checks in a job given read-only access. The permissions to
  request a crates.io token and to write to the repository are granted only to a second job,
  which publishes, tags and releases.
- `fuzz/Cargo.lock` is current again, and CI checks that it stays so.
- Documentation: the reference implementation tested against is 0.3.0, not 0.3.1, and the
  dependency count in `CONTRIBUTING.md` is six.

## [0.1.2] - 2026-10-28

Follow-ups from an outside review. No change to the share format or the public API.

- `combine_mnemonics` documents that the shares decide the key-derivation cost, up to
  `10000 << 15` iterations, with an example that checks the exponent through
  `EncryptedSecret` before decrypting.
- Word lookup during decoding compares every list entry with a constant-time comparison rather
  than stopping at the first match, encoding selects each word the same way, and the digest
  check uses a constant-time comparison.
- `Share::new` records why a group index is not checked against the group count: the
  reference implementation accepts such shares, and this crate follows it on input.
- A randomized differential test against the reference implementation, run by
  `tests/interop/run.sh` and so on every CI build: random secret sizes, group structures,
  passphrases, flags and exponents, in both directions.
- The CLI example takes `--exponent`.
- CI actions pinned to commit hashes, as the release workflow's already were.

## [0.1.1] - 2026-10-27

Documentation only; no change to the code.

- A complete example on the crate's front page, and examples of implementing `RandomSource`
  and matching on `Error`, all run as tests.
- A "Choosing parameters" section in the README, and a link to keyshard as a worked
  application.

## [0.1.0] - 2026-10-27

First release.

- SLIP-39 generation and recovery with the two-level group scheme, the passphrase cipher and
  the extendable backup flag.
- `EncryptedSecret` for the passphrase and sharing layers separately; `Share` for single
  mnemonics; `GroupSpec` for group parameters.
- `RandomSource` for caller-supplied randomness, with `OsRandom` behind the default `getrandom`
  feature.
- An `Error` enum with a variant per rejection reason.
- Tests: the 45 reference vectors with expected error variants, black-box API tests, a two-way
  interoperability check against the reference Python implementation, and three fuzz targets.

[Unreleased]: https://github.com/ironbirdlabs/slip39-core/compare/v0.1.5...HEAD
[0.1.5]: https://github.com/ironbirdlabs/slip39-core/compare/v0.1.4...v0.1.5
[0.1.4]: https://github.com/ironbirdlabs/slip39-core/compare/v0.1.3...v0.1.4
[0.1.3]: https://github.com/ironbirdlabs/slip39-core/compare/v0.1.2...v0.1.3
[0.1.2]: https://github.com/ironbirdlabs/slip39-core/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/ironbirdlabs/slip39-core/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/ironbirdlabs/slip39-core/releases/tag/v0.1.0
