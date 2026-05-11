# hight-kcmvp

A pure-Rust HIGHT-128 implementation. Passed KCAVP, the algorithm-validation toolkit of Korea's KCMVP scheme.

## Features

- **HIGHT-128** — ISO/IEC 18033-3 §6.3 / TTAS.KO-12.0040 / draft-kisa-hight-00
- **64-bit block, 128-bit key** (32-round generalized Feistel with ARX operations)
- **Modes** — ECB, CBC (PKCS#7 and no-pad), CTR, OFB, CFB1 / CFB8 / CFB32 / CFB64
- **No GCM** — SP 800-38D §5.2.1.1 forbids GCM on 64-bit-block ciphers (Sweet32 birthday bound)
- **Auto key wipe** — `ZeroizeOnDrop` zeroes round keys when they leave scope
- **One external dependency** — `zeroize`; everything else is `std`
- **21 tests** — δ LFSR constant checks, single-block KATs, and per-mode KAT / MMT / MCT round-trips

## KCAVP validation

This module clears the HIGHT portion of the KCAVP test suite distributed by Korea's National Security Research Institute (NSR) — 24 categories spanning KAT, MMT, and MCT.

> **The certificate image will be added at `docs/kcavp-certificate.png`.**
> Drop the file at that path and it will render in the section below.

<!-- ![KCAVP certificate](docs/kcavp-certificate.png) -->

## Usage

```toml
# Cargo.toml
[dependencies]
hight-kcmvp = { git = "https://github.com/jimbo111/hight-kcmvp" }
```

```rust
use hight_kcmvp::HightKey128;

let key = [0u8; 16];
let iv  = [0u8; 8];          // HIGHT block size is 64 bits
let pt  = b"hello hight cipher";

let cipher = HightKey128::new(&key);

// CBC + PKCS#7
let ct = cipher.cbc_encrypt(pt, &iv);
let recovered = cipher.cbc_decrypt(&ct, &iv).unwrap();
assert_eq!(recovered, pt);

// CTR
let ct = cipher.ctr_crypt(pt, &iv);
let recovered = cipher.ctr_crypt(&ct, &iv);
assert_eq!(recovered, pt);
```

## Build and test

```bash
cargo build --release
cargo test           # 21/21 passing
```

## License

MIT.
