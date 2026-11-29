# slip39-core

[![CI](https://github.com/ironbirdlabs/slip39-core/actions/workflows/ci.yml/badge.svg)](https://github.com/ironbirdlabs/slip39-core/actions/workflows/ci.yml)
[![crates.io](https://img.shields.io/crates/v/slip39-core.svg)](https://crates.io/crates/slip39-core)
[![docs.rs](https://docs.rs/slip39-core/badge.svg)](https://docs.rs/slip39-core)

`slip39-core` turns a secret, such as an encryption key, into several separate pieces. Each
piece is a list of ordinary words that can be written down. The pieces can be kept in different
places or given to different people, and the secret is put back together from enough of them.

For example, you can make five pieces and require three. The scheme is designed so that:

- any three of the five pieces recover the secret, so one or two can be lost;
- one or two pieces on their own reveal nothing about the secret.

Each piece is called a **share**, and the number required is the **threshold**. The method is
known as Shamir's Secret Sharing.
[SLIP-39](https://github.com/satoshilabs/slips/blob/master/slip-0039.md) is the published
standard that defines how shares are made and written as words, and this crate is a small Rust
implementation of it. A share is 20 words for a 16-byte secret and 33 words for a 32-byte
secret, for example:

```text
duckling enlarge academic academic agency result length solution fridge kidney ...
```

The crate also supports groups of shares, an optional passphrase and the extendable backup
flag; see "Choosing parameters".

The crate is under 1,000 lines of source code and has six dependencies. It is written from the
specification published by SatoshiLabs and tested against the reference implementation. It is
experimental; "Status" below says what the tests cover.

```toml
[dependencies]
slip39-core = "0.1"
```

## Status

Experimental. On every push, CI tests the crate against the reference implementation, Trezor's
Python package:

- It runs the 45 test vectors published with the reference implementation, and checks that
  accepted vectors encode back to the same words.
- It exchanges shares with the reference implementation in both directions.
- It generates malformed mnemonics and selections of shares at random, and checks that both
  implementations accept and reject the same ones (see `tests/interop`).

Passing these tests does not show that the crate is free of defects.

Keep an independent backup of any secret you use with this software, and test recovery before
relying on it.

## Library

```rust
use slip39_core::GroupSpec;

let secret = [0x42u8; 32];

// Two groups, a 1-of-1 and a 3-of-5. The group threshold of 2 means both are needed.
let groups = [GroupSpec::new(1, 1), GroupSpec::new(3, 5)];
let groups = slip39_core::generate_mnemonics(2, &groups, &secret, b"", true, 1)
    .expect("parameters accepted");
assert_eq!(groups[0].len(), 1);
assert_eq!(groups[1].len(), 5);

// Recover from the single share of group 0 plus three of group 1.
let picked: Vec<&str> = groups[0].iter().chain(&groups[1][..3]).map(String::as_str).collect();
let recovered = slip39_core::combine_mnemonics(&picked, b"").expect("shares combined");
assert_eq!(*recovered, secret);
```

`generate_mnemonics(group_threshold, groups, secret, passphrase, extendable, iteration_exponent)`
takes one `GroupSpec { threshold, count }` per group and gets its randomness from the operating
system. It returns one list of mnemonics per group.

`combine_mnemonics` needs exactly as many groups as the group threshold, and from each group
exactly as many shares as that group's threshold. More or fewer is an error. The order of the
shares and the case of the words do not matter, and exact duplicates are ignored. The secret is
returned in a `Zeroizing<Vec<u8>>`, which attempts to overwrite its contents when dropped.

The crate also exposes:

- `Error`, an enum you can match on. Its variants say what went wrong: which word was invalid,
  a failed checksum, shares from different sets, how many groups or shares are missing, and so
  on.
- `generate_mnemonics_with_rng`, which takes any `RandomSource` you implement, for devices and
  hosts that supply their own randomness. The `getrandom` feature, on by default, provides
  `OsRandom`.
- `EncryptedSecret`, which runs the passphrase step and the sharing step separately, through
  `encrypt`, `split`, `recover` and `decrypt`. It holds the encrypted secret together with the
  identifier, extendable flag and iteration exponent that go into every share.
- `Share::from_mnemonic` and `Share::to_mnemonic`, which decode and encode single shares, and
  `wordlist()`, which returns the 1024 words.

For a worked application, see [keyshard](https://github.com/ironbirdlabs/keyshard), a small
tool built on this crate that backs up a key file as shares.

## Choosing parameters

- **Layout.** A single group, such as 2-of-3 or 3-of-5, is the simplest arrangement. Use several
  groups when different sets of people hold shares. The specification's example needs 2 of 4
  groups: two 1-of-1 groups, a 3-of-5 and a 2-of-6. A group with a threshold of 1 can contain
  only one share. The specification forbids more, because each would be a full copy of the
  group's part of the secret.
- **Extendable.** The specification says new shares should set this flag. Clear it only to make
  shares in the pre-2024 format, for software that predates the flag.
- **Iteration exponent.** The passphrase cipher runs PBKDF2 for `10000 << e` iterations, where
  `e` is the exponent. The reference implementation's default is 1, which is 20,000 iterations
  and takes a fraction of a second on a laptop. Each step up doubles the work needed to guess a
  passphrase, and doubles the time recovery takes. The exponent is stored in the shares, so
  shares from a source you do not trust can make recovery very slow. The `combine_mnemonics`
  documentation shows how to check the exponent first.
- **Passphrase.** Optional. With an empty passphrase, the shares alone recover the secret. A
  wrong passphrase does not produce an error; see "Things to know" below.
- **Secret size.** Use 32 bytes for a key, or 16 bytes if a 128-bit secret is enough. These are
  the two sizes the specification requires every implementation to support.

## Command line

The crate includes a small example program for scripting and interoperability checks. It does
not take a secret or a passphrase as a command-line argument, because arguments can be recorded
in shell history and are visible in the process list.

```sh
# Split: the hex secret comes in on stdin, one mnemonic per line goes out.
openssl rand -hex 32 | cargo run -q --example cli -- split 2 1of1 3of5 > shares.txt

# Combine: mnemonics in on stdin, hex secret out.
sed -n '1p;2,4p' shares.txt | cargo run -q --example cli -- combine
```

Options:

- `--passphrase-file PATH`, for `split` and `combine`, reads the passphrase from a file.
  Restrict the file's permissions first, for example with `chmod 600`.
- `--no-ext`, for `split`, makes shares in the pre-2024 format.
- `--exponent E`, for `split`, sets the iteration exponent. The default is 0.

A third command, `decode`, reads mnemonics on stdin. For each one it prints the share's fields,
including its value, or the reason it was rejected.

## Testing

```sh
cargo test                                   # unit tests, doc examples, 45 reference vectors
tests/interop/run.sh                         # needs `pip install shamir-mnemonic`
ROUNDS=500 tests/interop/run.sh              # more randomized rounds against the reference
cargo +nightly fuzz run decode_words         # needs cargo-fuzz; see fuzz/ for three targets
```

## Versioning

Version numbers follow semantic versioning. While the version is 0.x, a breaking API change
bumps the minor version, with the change noted in `CHANGELOG.md`. The share format is defined
by SLIP-39, not by this crate, so it is not expected to change with the crate version.

## Things to know

- A wrong passphrase does not produce an error. It produces a different secret, and nothing
  marks that secret as wrong. SLIP-39 specifies this behaviour. If you use a passphrase, back it
  up separately from the shares.
- The secret must be at least 16 bytes long, with an even number of bytes. The specification
  requires every implementation to support 16 and 32 bytes; other software or devices may reject
  other sizes. For anything larger than 32 bytes, encrypt it with a 32-byte key and split the
  key instead.
- Buffers holding secrets are wrapped in `Zeroizing`, which attempts to overwrite them when
  dropped. This is best effort. It does not cover copies made by the compiler, allocator or
  operating system, memory written to swap or core dumps, or the mnemonic strings returned to
  you.
- The code takes some precautions against side channels. It does not guarantee constant-time
  behaviour, because compilers may transform the code. Multiplication in GF(256) and the
  checksum use no lookup tables and no branches that depend on the data. The digest check and
  `==` on `Share` and `EncryptedSecret` compare secret bytes with the `subtle` crate. Word
  lookup compares the word against every entry in the list instead of stopping at a match.
- By default, randomness comes from the operating system through the `getrandom` crate.
- Requires Rust 1.87 or newer.

## License

Apache-2.0. The word list and test vectors are copied from Trezor's MIT-licensed reference
implementation, as noted in `NOTICE`.
