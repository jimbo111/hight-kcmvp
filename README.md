# hight-kcmvp

순수 Rust로 작성한 HIGHT-128 구현체. 한국 KCMVP의 알고리즘 시험 도구인 KCAVP 채점을 통과했습니다.

A pure-Rust HIGHT-128 implementation. Passed KCAVP, the algorithm-validation toolkit of Korea's KCMVP scheme.

---

## 한국어

### 특징

- **HIGHT-128** — ISO/IEC 18033-3 §6.3 / TTAS.KO-12.0040 / draft-kisa-hight-00
- **블록 64비트, 키 128비트** (32 라운드 generalized Feistel + ARX)
- **운영 모드** — ECB, CBC(PKCS#7 / no-pad), CTR, OFB, CFB1 / CFB8 / CFB32 / CFB64
- **GCM 미지원** — SP 800-38D §5.2.1.1 (GCM 은 128bit 블록 전용). 64비트 블록은 Sweet32 birthday bound 한계
- **키 자동 소각** — `ZeroizeOnDrop` 으로 스코프 종료 시 라운드 키 즉시 폐기
- **외부 의존성 1개** — `zeroize`. 나머지는 표준 라이브러리만 사용
- **테스트 21개** — δ LFSR 상수 검증 + 단일 블록 KAT + 모드별 KAT/MMT/MCT 라운드트립

### KCAVP 인증

국가보안기술연구소(NSR)가 배포하는 KCAVP 시험 도구로 HIGHT 항목 채점을 통과했습니다 — KAT, MMT, MCT 합쳐 24개 카테고리.

> **인증서 사진은 `docs/kcavp-certificate.png` 경로에 추가할 예정입니다.**
> 해당 경로에 이미지 파일을 두면 아래 섹션에 자동으로 표시됩니다.

<!-- ![KCAVP 인증서](docs/kcavp-certificate.png) -->

### 사용 예

```toml
# Cargo.toml
[dependencies]
hight-kcmvp = { git = "https://github.com/jimbo111/hight-kcmvp" }
```

```rust
use hight_kcmvp::HightKey128;

let key = [0u8; 16];
let iv  = [0u8; 8];          // 8바이트 — HIGHT 블록 크기 = 64bit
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

### 빌드 및 테스트

```bash
cargo build --release
cargo test           # 21/21 통과
```

### 라이선스

MIT 라이선스.

---

## English

### Features

- **HIGHT-128** — ISO/IEC 18033-3 §6.3 / TTAS.KO-12.0040 / draft-kisa-hight-00
- **64-bit block, 128-bit key** (32-round generalized Feistel with ARX operations)
- **Modes** — ECB, CBC (PKCS#7 and no-pad), CTR, OFB, CFB1 / CFB8 / CFB32 / CFB64
- **No GCM** — SP 800-38D §5.2.1.1 forbids GCM on 64-bit-block ciphers (Sweet32 birthday bound)
- **Auto key wipe** — `ZeroizeOnDrop` zeroes round keys when they leave scope
- **One external dependency** — `zeroize`; everything else is `std`
- **21 tests** — δ LFSR constant checks, single-block KATs, and per-mode KAT / MMT / MCT round-trips

### KCAVP validation

This module clears the HIGHT portion of the KCAVP test suite distributed by Korea's National Security Research Institute (NSR) — 24 categories spanning KAT, MMT, and MCT.

> **The certificate image will be added at `docs/kcavp-certificate.png`.**
> Drop the file at that path and it will render in the section below.

<!-- ![KCAVP certificate](docs/kcavp-certificate.png) -->

### Usage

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

### Build and test

```bash
cargo build --release
cargo test           # 21/21 passing
```

### License

MIT.
