<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/assets/banner-dark.svg">
  <img alt="hight-kcmvp: HIGHT-128 lightweight block cipher" src=".github/assets/banner-light.svg" width="100%">
</picture>

A pure-Rust implementation of the HIGHT-128 block cipher (ISO/IEC 18033-3, TTAS.KO-12.0040,
draft-kisa-hight-00) with ECB, CBC, CTR, OFB and CFB modes. It uses the byte order of KCAVP, the
algorithm-validation toolkit of Korea's KCMVP scheme. It is for code that needs HIGHT to work with
Korean standards. HIGHT has a 64-bit block and the crate has no authenticated mode, so new designs
that can choose any cipher should use something else.

> [!WARNING]
> Not independently audited. No third-party security review has been done.
>
> Passed KCAVP, the algorithm-validation toolkit of Korea's KCMVP scheme. This module clears the
> HIGHT portion of the KCAVP test suite distributed by Korea's National Security Research Institute
> (NSR) — 24 categories spanning KAT, MMT, and MCT. The certificate image will be added at
> `docs/kcavp-certificate.png`.
>
> Every mode is unauthenticated, and the 64-bit block limits how much data one key can safely
> encrypt. Read [Security](#security) before you use it.

## Algorithms

| Algorithm | Standard | Block | Key | Rounds |
|---|---|---|---|---|
| HIGHT-128 | ISO/IEC 18033-3, TTAS.KO-12.0040, draft-kisa-hight-00 | 64 bits | 128 bits | 32 (generalized Feistel, ARX) |

| Mode | `HightKey128` methods | Input rules |
|---|---|---|
| Single block | `encrypt_block`, `decrypt_block` | 8-byte array |
| ECB | `ecb_encrypt`, `ecb_decrypt` | multiple of 8 bytes |
| CBC, PKCS#7 padding | `cbc_encrypt`, `cbc_decrypt` | any length; ciphertext a non-empty multiple of 8 bytes |
| CBC, no padding | `cbc_encrypt_nopad`, `cbc_decrypt_nopad` | multiple of 8 bytes |
| CTR | `ctr_crypt` | any length; the whole 8-byte block is a big-endian 64-bit counter |
| OFB | `ofb_crypt` | any length |
| CFB8, CFB32, CFB64 | `cfb_encrypt`, `cfb_decrypt` with `segment_bits` 8, 32 or 64 | multiple of the segment size |
| CFB1 | `cfb1_encrypt`, `cfb1_decrypt` | bits packed MSB first, length given by `bit_count` |

The same modes are also exposed as free functions in `hight_kcmvp::hight` (for example
`hight_cbc_encrypt_pkcs7`).

There is no GCM: SP 800-38D §5.1 requires a block cipher with a 128-bit block. There is no CFB128
for the same reason.

Key and block indexing: `K[0]` is the first byte of the key array and `P[0]` the first byte of the
block, with no byte reversal (hex `00 11 ... FF` gives `K[0] = 0x00`, `K[15] = 0xFF`). This is the
KCAVP convention. The test vectors printed in draft-kisa-hight-00 assume reversed byte order, so the
same hex input gives a different ciphertext here.

## Install

The crate is not on crates.io. Add it as a git dependency pinned to a commit:

```toml
[dependencies]
hight-kcmvp = { git = "https://github.com/jimbo111/hight-kcmvp", rev = "<commit>" }
```

The crate uses edition 2021 and does not declare `rust-version`. The library calls
`core::hint::black_box`, which needs Rust 1.66 or newer; the test suite uses `usize::div_ceil`,
which needs Rust 1.73 or newer. The only dependency is `zeroize`.

## Usage

The key, counter block and IV below are all-zero placeholders so that the example is
self-contained. Never use fixed values in real code.

```rust
use hight_kcmvp::HightKey128;

fn main() {
    // Placeholders only. Take the key from a CSPRNG or a KDF, never a constant.
    let key = [0u8; 16]; // placeholder key
    let ctr = [0u8; 8]; // placeholder: unique initial counter block per message under this key
    let iv = [0u8; 8]; // placeholder: fresh unpredictable IV per CBC message

    let cipher = HightKey128::new(&key);
    let pt = b"hello hight cipher";

    // CTR: no padding. Unauthenticated, so add a MAC over the ciphertext.
    let ct = cipher.ctr_crypt(pt, &ctr);
    assert_eq!(cipher.ctr_crypt(&ct, &ctr), pt);

    // CBC with PKCS#7 padding. Unauthenticated; verify a MAC before decrypting.
    let ct = cipher.cbc_encrypt(pt, &iv);
    let recovered = cipher.cbc_decrypt(&ct, &iv).expect("padding check failed");
    assert_eq!(recovered, pt);

    // Single 64-bit block.
    let block = cipher.encrypt_block(&[0u8; 8]);
    assert_eq!(cipher.decrypt_block(&block), [0u8; 8]);

    println!("ok");
}
```

## Security

| Property | Status |
|---|---|
| Constant time | HIGHT uses only 8-bit additions, rotations and XORs, with no table lookups. PKCS#7 unpadding scans the whole last block, folds every failure into one value and returns one error for all of them. CFB1 writes output bits without branching on their value. No timing measurements have been made. |
| Zeroization | Best effort. `HightKey128` derives `ZeroizeOnDrop`, so the whitening keys and round keys are wiped when it is dropped. The key-schedule temporaries and the working buffers of the mode functions are wiped, and `cbc_decrypt` wipes the decrypted data when padding is rejected. Not covered: the caller's key array, the returned output vectors, and copies the compiler makes (moves, spills). |
| Randomness | n/a: the crate generates no randomness. The caller supplies keys, IVs and counter blocks. Take keys from a CSPRNG or a KDF, use a fresh unpredictable IV for every CBC and CFB message, never repeat an OFB IV under one key, and never reuse a CTR counter block under one key. |
| Authentication | None. There is no AEAD mode (GCM needs a 128-bit block). ECB, CBC, CTR, OFB and CFB give no integrity: authenticate the ciphertext (encrypt-then-MAC). Do not expose whether `cbc_decrypt` accepted the padding to an attacker; that is a padding oracle. |
| Unsafe code | The crate contains no `unsafe` code. `#![forbid(unsafe_code)]` is not set. |
| no_std | No. The crate uses `std` (`Vec`) and has no `#![no_std]` attribute. |
| Audit | Not independently audited. |

Known limitations:

- 64-bit block: collisions become likely after about 2^32 blocks (32 GiB) under one key (Sweet32),
  in every mode. Rekey long before that.
- The 64-bit CTR counter wraps without an error.
- No nonce management: the caller must keep every IV and counter block unique per key.
- Error values are `&'static str`; most error strings and source comments are in Korean.

Report vulnerabilities as described in [SECURITY.md](SECURITY.md).

## Testing

```bash
cargo test
```

The suite has 23 unit tests in `src/hight.rs`; all 23 pass. They cover:

- the first eight δ constants from the key-schedule LFSR, and the first four subkeys for key
  `00112233445566778899aabbccddeeff`;
- three single-block known-answer vectors in the KCAVP byte order (two encrypt and decrypt pairs,
  one Variable Plaintext record), with expected values computed by an independent implementation
  that uses the same byte order;
- round trips for ECB, CBC (padded and unpadded), CTR, OFB, CFB1, CFB8, CFB32 and CFB64, and
  rejection of misaligned input and unsupported CFB segment sizes;
- PKCS#7 unpadding: every failure cause returns the same error, and every valid pad length round-trips;
- CFB1 output checked bit by bit against a straightforward reference.

The KCAVP request and response files are not in the repository.

## Related crates

| Crate | What it is | Builds on |
|---|---|---|
| [sha2-kcmvp](https://github.com/jimbo111/sha2-kcmvp) | SHA-224, SHA-256, SHA-384 and SHA-512 | Standalone |
| **hight-kcmvp** (this repository) | HIGHT-128 lightweight block cipher | Standalone |
| [aes-kcmvp](https://github.com/jimbo111/aes-kcmvp) | AES with the SP 800-38A modes and GCM | Standalone |
| [kor-block-ciphers](https://github.com/jimbo111/kor-block-ciphers) | AES, ARIA, LEA, SEED and HIGHT block ciphers | Standalone |
| [ctr-drbg-kcmvp](https://github.com/jimbo111/ctr-drbg-kcmvp) | SP 800-90A CTR_DRBG over five block ciphers | kor-block-ciphers |
| [crypto-module-kcmvp](https://github.com/jimbo111/crypto-module-kcmvp) | Cryptographic module targeting KCMVP | Standalone (uses RustCrypto ml-kem, p224, crypto-bigint) |
| [pqc-he-rust](https://github.com/jimbo111/pqc-he-rust) | SLH-DSA signatures and BFV homomorphic encryption | Standalone |

## License

`MIT`. See [LICENSE](LICENSE).
