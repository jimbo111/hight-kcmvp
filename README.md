# hight-kcmvp

A pure-Rust HIGHT-128 implementation. Passed KCAVP, the algorithm-validation toolkit of Korea's KCMVP scheme.

## Features

- **HIGHT-128** — ISO/IEC 18033-3 / TTAS.KO-12.0040 / draft-kisa-hight-00
- **64-bit block, 128-bit key** (32-round generalized Feistel with ARX operations)
- **Modes** — ECB, CBC (PKCS#7 and no-pad), CTR, OFB, CFB1 / CFB8 / CFB32 / CFB64
- **No GCM** — SP 800-38D §5.1 requires a block cipher with a 128-bit block; HIGHT has a 64-bit block
- **Auto key wipe** — `ZeroizeOnDrop` zeroizes round keys when the key is dropped
- **One external dependency** — `zeroize`; everything else is `std`
- **23 tests** — δ LFSR constant checks, single-block KATs, and per-mode KAT / MMT / MCT round-trips

## KCAVP validation

This module clears the HIGHT portion of the KCAVP test suite distributed by Korea's National Security Research Institute (NSR) — 24 categories spanning KAT, MMT, and MCT.

> **The certificate image will be added at `docs/kcavp-certificate.png`.**

<!-- ![KCAVP certificate](docs/kcavp-certificate.png) -->

## Usage

```toml
# Cargo.toml
[dependencies]
hight-kcmvp = { git = "https://github.com/jimbo111/hight-kcmvp" }
```

For reproducible builds, pin the dependency to a commit with `rev = "<commit hash>"`.

The key, IV and counter below are all-zero **placeholders** so that the snippet is self-contained. Never use fixed values: take the key from a CSPRNG or a KDF, use a fresh unpredictable IV for every CBC message, and never reuse a CTR counter block under one key.

```rust
use hight_kcmvp::HightKey128;

let key = [0u8; 16];         // placeholder: use a random key
let iv  = [0u8; 8];          // placeholder: fresh random IV per CBC message (64-bit block)
let ctr = [0u8; 8];          // placeholder: unique initial counter block per CTR message
let pt  = b"hello hight cipher";

let cipher = HightKey128::new(&key);

// CBC + PKCS#7
let ct = cipher.cbc_encrypt(pt, &iv);
let recovered = cipher.cbc_decrypt(&ct, &iv).unwrap();
assert_eq!(recovered, pt);

// CTR
let ct = cipher.ctr_crypt(pt, &ctr);
let recovered = cipher.ctr_crypt(&ct, &ctr);
assert_eq!(recovered, pt);
```

## Build and test

```bash
cargo build --release
cargo test           # 23 tests
```

## Security status

- **Not independently audited.** No third-party security review has been done. Report vulnerabilities as described in [SECURITY.md](SECURITY.md).
- **64-bit block.** Collisions become likely after about 2^32 blocks (32 GiB) under one key (Sweet32), in every mode. Rekey long before that. The 64-bit CTR counter wraps without an error.
- **No authenticated mode.** ECB, CBC, CTR, OFB and CFB provide no integrity. Authenticate the ciphertext (encrypt-then-MAC). Do not expose the result of `cbc_decrypt` (padding accepted / rejected) to an attacker: that is a padding oracle.
- **No nonce management.** The caller supplies every IV and counter block and must keep them unique per key.
- **Side channels.** HIGHT uses only additions, rotations and XORs (no S-box tables). No timing measurements have been made.
- **Zeroization is best effort.** The key struct and the working buffers of the mode functions are wiped, but copies made by the compiler (moves, spills) are not covered.
- Error values are `&'static str`; most error strings and source comments are in Korean.

## License

MIT.
