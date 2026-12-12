//! 국산 알고리즘 HIGHT-128 (ISO/IEC 18033-3 / TTAS.KO-12.0040 / draft-kisa-hight-00)
//!
//! - 블록: **64 비트 (8 바이트)** ← AES/ARIA/SEED/LEA(16바이트)와 차이
//! - 키: 128 비트, 라운드: 32 (generalized Feistel + ARX)
//! - 보조 함수 F0(x) = ROL(x,1) ^ ROL(x,2) ^ ROL(x,7), F1(x) = ROL(x,3) ^ ROL(x,4) ^ ROL(x,6)
//! - Key indexing: K[0] is the first byte of the key array, with no byte reversal
//!   (hex "00 11 ... FF" gives K[0]=0x00, K[15]=0xFF). This is the KCAVP convention.
//! - 8 whitening key WK[0..7], 128 subkey SK[0..127] (LFSR-derived δ)
//!
//! ⚠️ **No GCM** — SP 800-38D §5.1 requires a 128-bit block cipher. A 64-bit block also has a
//! birthday bound of about 2^32 blocks per key in every mode (Sweet32).
//! ⚠️ **CFB 변종** — segment ∈ {1, 8, 32, 64} (CFB128 부재 — 8바이트 블록 한계).
//!
//! 8-byte 블록이라 AES generic mode helper 재사용 불가 → HIGHT 전용 mode wrapper 작성.

use zeroize::{Zeroize, ZeroizeOnDrop};

// ============================================================================
// δ (delta) constants — LFSR generated (RFC kisa-hight §3.2(b))
// ============================================================================

/// 7-bit LFSR δ 상수 128 byte.
/// s0..s6 = [0,1,0,1,1,0,1], 점화식 s(i+6) = s(i+2) ^ s(i-1) for i ≥ 1.
/// d_i = s(i+6) || s(i+5) || ... || s(i+0) (7-bit big-endian-bit-pack).
const DELTA: [u8; 128] = build_delta();

const fn build_delta() -> [u8; 128] {
    // s 배열 — 134 = 128 + 6 (i+6 까지 인덱싱) 필요
    let mut s = [0u8; 134];
    s[0] = 0; s[1] = 1; s[2] = 0; s[3] = 1; s[4] = 1; s[5] = 0; s[6] = 1;

    let mut i = 1;
    while i < 128 {
        // s(i+6) = s(i+2) ^ s(i-1)
        s[i + 6] = s[i + 2] ^ s[i - 1];
        i += 1;
    }

    let mut delta = [0u8; 128];
    delta[0] = (s[6] << 6) | (s[5] << 5) | (s[4] << 4) | (s[3] << 3) | (s[2] << 2) | (s[1] << 1) | s[0];
    let mut i = 1;
    while i < 128 {
        delta[i] = (s[i + 6] << 6) | (s[i + 5] << 5) | (s[i + 4] << 4)
                 | (s[i + 3] << 3) | (s[i + 2] << 2) | (s[i + 1] << 1) | s[i];
        i += 1;
    }
    delta
}

// ============================================================================
// F0 / F1
// ============================================================================

#[inline(always)]
fn f0(x: u8) -> u8 {
    x.rotate_left(1) ^ x.rotate_left(2) ^ x.rotate_left(7)
}

#[inline(always)]
fn f1(x: u8) -> u8 {
    x.rotate_left(3) ^ x.rotate_left(4) ^ x.rotate_left(6)
}

// ============================================================================
// HIGHT-128
// ============================================================================

// 키/블록 byte 인덱싱:
// 우선순위 6d 1차 PR 에서는 IETF draft-kisa-hight P[0]=LSB 표기 그대로 reverse 했으나,
// **NSR 채점 결과 전체 FAIL** (2026-05-03). 원인:
//   - KCAVP `.req` 가 hex 표시 그대로 array 를 채움 (KEY[0]=첫 byte, PT[0]=첫 byte)
//   - DenseLance/HIGHT-Python, OpenSoCPlus C, Hacker-Code-J HIGHT 등 3개 독립 구현체
//     모두 K[0]=첫 array byte 컨벤션 (no-reverse)
//   - AES/LEA/ARIA/SEED 모두 byte 직접 파싱으로 NSR PASS — HIGHT 만 reverse 추가했고
//     HIGHT 만 실패 → reverse 가 버그
// 수정: byte reversal 완전 제거. P[0] / K[0] = 입력 array 의 첫 byte 그대로.
// IETF draft TV1/TV2 도 새 컨벤션으로 재계산한 값으로 업데이트.

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct HightKey128 {
    /// 8 whitening keys (initial 4 + final 4)
    wk: [u8; 8],
    /// 128 round subkeys
    sk: [u8; 128],
}

impl HightKey128 {
    /// 16바이트 키. K[0] = 첫 array byte (KCAVP `.req` 의 KEY hex 좌측 첫 byte).
    pub fn new(key: &[u8; 16]) -> Self {
        // no reverse — KCAVP/DenseLance/OpenSoC convention.
        // Borrowed, not copied: no extra master-key copy on the stack.
        let k = key;

        let mut wk = [
            k[12], k[13], k[14], k[15],  // WK0..WK3 (initial)
            k[0],  k[1],  k[2],  k[3],   // WK4..WK7 (final)
        ];

        // SK[16i + j]     = K[(j - i) & 7]     + δ[16i + j]      for j=0..7
        // SK[16i + j + 8] = K[((j - i) & 7) + 8] + δ[16i + j + 8] for j=0..7
        let mut sk = [0u8; 128];
        for i in 0..8 {
            for j in 0..8 {
                let kidx_low  = ((j as isize - i as isize) & 7) as usize;
                let kidx_high = (((j as isize - i as isize) & 7) + 8) as usize;
                sk[16 * i + j]     = k[kidx_low].wrapping_add(DELTA[16 * i + j]);
                sk[16 * i + j + 8] = k[kidx_high].wrapping_add(DELTA[16 * i + j + 8]);
            }
        }

        let key = HightKey128 { wk, sk };
        // WK is raw key bytes and SK = K + public delta: wipe the local copies.
        wk.zeroize();
        sk.zeroize();
        key
    }

    /// 64bit 블록 암호화. P[0] = 첫 array byte (KCAVP convention, no reverse).
    pub fn encrypt_block(&self, p: &[u8; 8]) -> [u8; 8] {
        // Initial transformation
        let mut x = [
            p[0].wrapping_add(self.wk[0]),
            p[1],
            p[2] ^ self.wk[1],
            p[3],
            p[4].wrapping_add(self.wk[2]),
            p[5],
            p[6] ^ self.wk[3],
            p[7],
        ];

        // Rounds 0..30 (31 rounds, with rotational left shift of state)
        for i in 0..31 {
            let new_x = [
                x[7] ^ f0(x[6]).wrapping_add(self.sk[4*i + 3]),
                x[0],
                x[1].wrapping_add(f1(x[0]) ^ self.sk[4*i]),
                x[2],
                x[3] ^ f0(x[2]).wrapping_add(self.sk[4*i + 1]),
                x[4],
                x[5].wrapping_add(f1(x[4]) ^ self.sk[4*i + 2]),
                x[6],
            ];
            x = new_x;
        }

        // Round 31 (final — no rotation, in-place)
        let r31 = [
            x[0],
            x[1].wrapping_add(f1(x[0]) ^ self.sk[124]),
            x[2],
            x[3] ^ f0(x[2]).wrapping_add(self.sk[125]),
            x[4],
            x[5].wrapping_add(f1(x[4]) ^ self.sk[126]),
            x[6],
            x[7] ^ f0(x[6]).wrapping_add(self.sk[127]),
        ];

        // Final transformation (출력도 array 순서 그대로, no reverse)
        [
            r31[0].wrapping_add(self.wk[4]),
            r31[1],
            r31[2] ^ self.wk[5],
            r31[3],
            r31[4].wrapping_add(self.wk[6]),
            r31[5],
            r31[6] ^ self.wk[7],
            r31[7],
        ]
    }

    /// 64bit 블록 복호화 — 암호화의 정확한 역연산.
    pub fn decrypt_block(&self, c: &[u8; 8]) -> [u8; 8] {
        // Reverse final transformation
        let mut x = [
            c[0].wrapping_sub(self.wk[4]),
            c[1],
            c[2] ^ self.wk[5],
            c[3],
            c[4].wrapping_sub(self.wk[6]),
            c[5],
            c[6] ^ self.wk[7],
            c[7],
        ];

        // Reverse round 31 (in-place):
        //   r31[1] = x[1] + (F1(x[0]) ^ SK124)  →  x[1] = r31[1] - (F1(x[0]) ^ SK124)
        //   r31[3] = x[3] ^ (F0(x[2]) + SK125)  →  x[3] = r31[3] ^ (F0(x[2]) + SK125)
        // x[0], x[2], x[4], x[6] 는 그대로.
        let new_x = [
            x[0],
            x[1].wrapping_sub(f1(x[0]) ^ self.sk[124]),
            x[2],
            x[3] ^ f0(x[2]).wrapping_add(self.sk[125]),
            x[4],
            x[5].wrapping_sub(f1(x[4]) ^ self.sk[126]),
            x[6],
            x[7] ^ f0(x[6]).wrapping_add(self.sk[127]),
        ];
        x = new_x;

        // Reverse rounds 30..0 (descending):
        //   forward: new_x[0] = x[7] ^ (F0(x[6]) + SK[4i+3])
        //            new_x[1] = x[0]
        //            new_x[2] = x[1] + (F1(x[0]) ^ SK[4i])
        //            new_x[3] = x[2]
        //            new_x[4] = x[3] ^ (F0(x[2]) + SK[4i+1])
        //            new_x[5] = x[4]
        //            new_x[6] = x[5] + (F1(x[4]) ^ SK[4i+2])
        //            new_x[7] = x[6]
        //   inverse (given new_x, recover x):
        //     x[0] = new_x[1]
        //     x[2] = new_x[3]
        //     x[4] = new_x[5]
        //     x[6] = new_x[7]
        //     x[1] = new_x[2] - (F1(x[0]) ^ SK[4i])
        //     x[3] = new_x[4] ^ (F0(x[2]) + SK[4i+1])
        //     x[5] = new_x[6] - (F1(x[4]) ^ SK[4i+2])
        //     x[7] = new_x[0] ^ (F0(x[6]) + SK[4i+3])
        for i in (0..31).rev() {
            let new_x = [
                x[1],                                                       // old x[0]
                x[2].wrapping_sub(f1(x[1]) ^ self.sk[4*i]),                 // old x[1]
                x[3],                                                       // old x[2]
                x[4] ^ f0(x[3]).wrapping_add(self.sk[4*i + 1]),             // old x[3]
                x[5],                                                       // old x[4]
                x[6].wrapping_sub(f1(x[5]) ^ self.sk[4*i + 2]),             // old x[5]
                x[7],                                                       // old x[6]
                x[0] ^ f0(x[7]).wrapping_add(self.sk[4*i + 3]),             // old x[7]
            ];
            x = new_x;
        }

        // Reverse initial transformation (no reverse — array 순서 그대로)
        [
            x[0].wrapping_sub(self.wk[0]),
            x[1],
            x[2] ^ self.wk[1],
            x[3],
            x[4].wrapping_sub(self.wk[2]),
            x[5],
            x[6] ^ self.wk[3],
            x[7],
        ]
    }
}

// ============================================================================
// 8-byte 모드 wrapper (HIGHT 전용 — AES helper 의 16-byte 가정 불가)
// ============================================================================

const BLK: usize = 8;

/// ECB — 데이터 길이는 BLK 의 배수여야 함.
pub fn hight_ecb_process(
    cipher: impl Fn(&[u8; 8]) -> [u8; 8],
    data: &[u8],
) -> Result<Vec<u8>, &'static str> {
    if data.len() % BLK != 0 {
        return Err("HIGHT-ECB: 데이터 길이는 8 의 배수여야 함");
    }
    let mut out = Vec::with_capacity(data.len());
    for chunk in data.chunks_exact(BLK) {
        let mut blk: [u8; BLK] = chunk.try_into().unwrap();
        let mut o = cipher(&blk);
        out.extend_from_slice(&o);
        // One of the two is plaintext, depending on direction.
        blk.zeroize();
        o.zeroize();
    }
    Ok(out)
}

/// CBC PKCS#7 패딩 암호화.
pub fn hight_cbc_encrypt_pkcs7(
    key: &HightKey128,
    iv: &[u8; BLK],
    pt: &[u8],
) -> Vec<u8> {
    let pad_len = BLK - (pt.len() % BLK);
    // Sized up front: growing a `pt.to_vec()` would reallocate and free the
    // first plaintext copy unwiped.
    let mut padded = Vec::with_capacity(pt.len() + pad_len);
    padded.extend_from_slice(pt);
    padded.extend(std::iter::repeat(pad_len as u8).take(pad_len));
    let mut prev = *iv;
    let mut out = Vec::with_capacity(padded.len());
    let mut blk = [0u8; BLK];
    for chunk in padded.chunks_exact(BLK) {
        for i in 0..BLK { blk[i] = chunk[i] ^ prev[i]; }
        let ct = key.encrypt_block(&blk);
        out.extend_from_slice(&ct);
        prev = ct;
    }
    blk.zeroize();
    padded.zeroize();
    out
}

pub fn hight_cbc_decrypt_pkcs7(
    key: &HightKey128,
    iv: &[u8; BLK],
    ct: &[u8],
) -> Result<Vec<u8>, &'static str> {
    if ct.len() % BLK != 0 || ct.is_empty() {
        return Err("HIGHT-CBC: ciphertext 길이는 8 의 배수 + non-empty");
    }
    let mut prev = *iv;
    let mut out = Vec::with_capacity(ct.len());
    for chunk in ct.chunks_exact(BLK) {
        let blk: [u8; BLK] = chunk.try_into().unwrap();
        let mut dec = key.decrypt_block(&blk);
        for i in 0..BLK { out.push(dec[i] ^ prev[i]); }
        dec.zeroize();
        prev = blk;
    }
    let unpadded_len = match pkcs7_unpad_constant_time(&out) {
        Ok(len) => len,
        Err(e) => {
            out.zeroize(); // decrypted data must not outlive a rejected message
            return Err(e);
        }
    };
    out.truncate(unpadded_len);
    Ok(out)
}

/// PKCS#7 unpad check for the 8-byte block, mirroring the 16-byte helper in
/// `core::aes`: always scans the whole last block, accumulates range and
/// byte mismatches into one value, branches once, and reports one error for
/// every failure cause. `data` must be a non-empty multiple of `BLK`.
fn pkcs7_unpad_constant_time(data: &[u8]) -> Result<usize, &'static str> {
    let n = data.len();
    debug_assert!(n >= BLK);
    let last = data[n - 1];

    // 1 <= last <= BLK, as a 0/1 flag.
    let range_ok = ((last >= 1) as u8) & ((last <= BLK as u8) as u8);

    // Position i is inside the padding iff i + last >= BLK. If `last` is out
    // of range every position counts, and range_ok rejects anyway.
    let mut diff: u8 = 0;
    for i in 0..BLK {
        let in_padding = ((i as u32) + (last as u32) >= BLK as u32) as u8;
        let mask = 0u8.wrapping_sub(in_padding);
        diff |= mask & (data[n - BLK + i] ^ last);
    }

    // black_box keeps the two failure causes folded into a single branch.
    let bad = core::hint::black_box(diff | (range_ok ^ 1));
    if bad == 0 {
        Ok(n - last as usize)
    } else {
        Err("HIGHT-CBC: PKCS#7 패딩 검증 실패")
    }
}

/// CBC no-padding (KCAVP 정렬 입력 전용).
pub fn hight_cbc_encrypt_nopad(
    key: &HightKey128,
    iv: &[u8; BLK],
    pt: &[u8],
) -> Result<Vec<u8>, &'static str> {
    if pt.len() % BLK != 0 {
        return Err("HIGHT-CBC nopad: pt 길이는 8 의 배수여야 함");
    }
    let mut prev = *iv;
    let mut out = Vec::with_capacity(pt.len());
    let mut blk = [0u8; BLK];
    for chunk in pt.chunks_exact(BLK) {
        for i in 0..BLK { blk[i] = chunk[i] ^ prev[i]; }
        let ct = key.encrypt_block(&blk);
        out.extend_from_slice(&ct);
        prev = ct;
    }
    blk.zeroize();
    Ok(out)
}

pub fn hight_cbc_decrypt_nopad(
    key: &HightKey128,
    iv: &[u8; BLK],
    ct: &[u8],
) -> Result<Vec<u8>, &'static str> {
    if ct.len() % BLK != 0 {
        return Err("HIGHT-CBC nopad: ct 길이는 8 의 배수여야 함");
    }
    let mut prev = *iv;
    let mut out = Vec::with_capacity(ct.len());
    for chunk in ct.chunks_exact(BLK) {
        let blk: [u8; BLK] = chunk.try_into().unwrap();
        let mut dec = key.decrypt_block(&blk);
        for i in 0..BLK { out.push(dec[i] ^ prev[i]); }
        dec.zeroize();
        prev = blk;
    }
    Ok(out)
}

/// CTR — 64-bit big-endian counter increment.
pub fn hight_ctr_crypt(
    key: &HightKey128,
    init_counter: &[u8; BLK],
    data: &[u8],
) -> Vec<u8> {
    let mut counter = u64::from_be_bytes(*init_counter);
    let mut out = Vec::with_capacity(data.len());
    for chunk in data.chunks(BLK) {
        let mut ks = key.encrypt_block(&counter.to_be_bytes());
        for (i, &b) in chunk.iter().enumerate() {
            out.push(b ^ ks[i]);
        }
        ks.zeroize();
        counter = counter.wrapping_add(1);
    }
    out
}

/// OFB — keystream 자기 chaining.
pub fn hight_ofb_crypt(
    key: &HightKey128,
    iv: &[u8; BLK],
    data: &[u8],
) -> Vec<u8> {
    let mut state = *iv;
    let mut out = Vec::with_capacity(data.len());
    for chunk in data.chunks(BLK) {
        state = key.encrypt_block(&state);
        for (i, &b) in chunk.iter().enumerate() {
            out.push(b ^ state[i]);
        }
    }
    state.zeroize(); // last keystream block
    out
}

/// CFB segment encryption (segment_bits ∈ {8, 32, 64}).
/// data 길이는 segment_bits/8 의 배수여야 함.
pub fn hight_cfb_segment_crypt(
    key: &HightKey128,
    iv: &[u8; BLK],
    data: &[u8],
    segment_bits: usize,
    encrypt: bool,
) -> Result<Vec<u8>, &'static str> {
    if !matches!(segment_bits, 8 | 32 | 64) {
        return Err("HIGHT-CFB: segment_bits ∈ {8, 32, 64}");
    }
    let seg_bytes = segment_bits / 8;
    if data.len() % seg_bytes != 0 {
        return Err("HIGHT-CFB: data 길이는 segment_bits/8 의 배수여야 함");
    }
    let mut state = *iv;
    let mut out = Vec::with_capacity(data.len());
    for chunk in data.chunks_exact(seg_bytes) {
        let mut ks = key.encrypt_block(&state);
        // Stack buffer, wiped below (was an unwiped heap allocation per
        // segment; on decrypt it holds plaintext).
        let mut seg_ct = [0u8; BLK];
        for i in 0..seg_bytes { seg_ct[i] = chunk[i] ^ ks[i]; }
        ks.zeroize();

        // state 업데이트: 좌측 (BLK - seg_bytes) 바이트는 이전 state 의 우측에서 가져오고,
        //                우측 seg_bytes 는 segment_ct (encrypt) 또는 segment_pt (decrypt)
        let feedback = if encrypt { &seg_ct[..seg_bytes] } else { chunk };
        let mut new_state = [0u8; BLK];
        new_state[..BLK - seg_bytes].copy_from_slice(&state[seg_bytes..]);
        new_state[BLK - seg_bytes..].copy_from_slice(feedback);
        state = new_state;

        out.extend_from_slice(&seg_ct[..seg_bytes]);
        seg_ct.zeroize();
    }
    state.zeroize();
    Ok(out)
}

/// CFB1 — 비트 단위. input_bits = MSB-first 패킹된 바이트.
pub fn hight_cfb1_crypt(
    key: &HightKey128,
    iv: &[u8; BLK],
    input_packed: &[u8],
    bit_count: usize,
    encrypt: bool,
) -> Result<Vec<u8>, &'static str> {
    if input_packed.len() * 8 < bit_count {
        return Err("HIGHT-CFB1: 입력 바이트 < bit_count/8");
    }
    let mut state_u64 = u64::from_be_bytes(*iv);
    let nbytes = (bit_count + 7) / 8;
    let mut out = vec![0u8; nbytes];
    for i in 0..bit_count {
        let mut ks_block = key.encrypt_block(&state_u64.to_be_bytes());
        let ks_msb = (ks_block[0] >> 7) & 1;
        ks_block.zeroize();
        let pt_bit = (input_packed[i / 8] >> (7 - (i % 8))) & 1;
        let ct_bit = pt_bit ^ ks_msb;
        // Branch-free: on decrypt this bit is plaintext.
        out[i / 8] |= ct_bit << (7 - (i % 8));
        let feedback = if encrypt { ct_bit } else { pt_bit };
        state_u64 = ((state_u64 << 1) | feedback as u64) & 0xFFFFFFFFFFFFFFFFu64;
    }
    Ok(out)
}

// ============================================================================
// HightKey128 메서드 인터페이스 (LEA/SEED 패턴 미러)
// ============================================================================

impl HightKey128 {
    pub fn ecb_encrypt(&self, data: &[u8]) -> Result<Vec<u8>, &'static str> {
        hight_ecb_process(|b| self.encrypt_block(b), data)
    }
    pub fn ecb_decrypt(&self, data: &[u8]) -> Result<Vec<u8>, &'static str> {
        hight_ecb_process(|b| self.decrypt_block(b), data)
    }
    pub fn cbc_encrypt(&self, pt: &[u8], iv: &[u8; 8]) -> Vec<u8> {
        hight_cbc_encrypt_pkcs7(self, iv, pt)
    }
    pub fn cbc_decrypt(&self, ct: &[u8], iv: &[u8; 8]) -> Result<Vec<u8>, &'static str> {
        hight_cbc_decrypt_pkcs7(self, iv, ct)
    }
    pub fn cbc_encrypt_nopad(&self, pt: &[u8], iv: &[u8; 8]) -> Result<Vec<u8>, &'static str> {
        hight_cbc_encrypt_nopad(self, iv, pt)
    }
    pub fn cbc_decrypt_nopad(&self, ct: &[u8], iv: &[u8; 8]) -> Result<Vec<u8>, &'static str> {
        hight_cbc_decrypt_nopad(self, iv, ct)
    }
    pub fn ctr_crypt(&self, data: &[u8], init_counter: &[u8; 8]) -> Vec<u8> {
        hight_ctr_crypt(self, init_counter, data)
    }
    pub fn ofb_crypt(&self, data: &[u8], iv: &[u8; 8]) -> Vec<u8> {
        hight_ofb_crypt(self, iv, data)
    }
    pub fn cfb_encrypt(&self, data: &[u8], iv: &[u8; 8], segment_bits: usize) -> Result<Vec<u8>, &'static str> {
        hight_cfb_segment_crypt(self, iv, data, segment_bits, true)
    }
    pub fn cfb_decrypt(&self, data: &[u8], iv: &[u8; 8], segment_bits: usize) -> Result<Vec<u8>, &'static str> {
        hight_cfb_segment_crypt(self, iv, data, segment_bits, false)
    }
    pub fn cfb1_encrypt(&self, input_bits: &[u8], bit_count: usize, iv: &[u8; 8]) -> Result<Vec<u8>, &'static str> {
        hight_cfb1_crypt(self, iv, input_bits, bit_count, true)
    }
    pub fn cfb1_decrypt(&self, input_bits: &[u8], bit_count: usize, iv: &[u8; 8]) -> Result<Vec<u8>, &'static str> {
        hight_cfb1_crypt(self, iv, input_bits, bit_count, false)
    }
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        let s = s.replace(' ', "");
        (0..s.len()).step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i+2], 16).unwrap())
            .collect()
    }
    fn arr16(s: &str) -> [u8; 16] {
        let v = hex(s); let mut a = [0u8; 16]; a.copy_from_slice(&v); a
    }
    fn arr8(s: &str) -> [u8; 8] {
        let v = hex(s); let mut a = [0u8; 8]; a.copy_from_slice(&v); a
    }

    /// δ_0..δ_4 (RFC kisa-hight LFSR — 알려진 시작값).
    #[test]
    fn delta_lfsr_matches_known_prefix() {
        // 출처: tinycrypt blog + multiple academic references
        assert_eq!(DELTA[0], 0x5A);
        assert_eq!(DELTA[1], 0x6D);
        assert_eq!(DELTA[2], 0x36);
        assert_eq!(DELTA[3], 0x1B);
        assert_eq!(DELTA[4], 0x0D);
        assert_eq!(DELTA[5], 0x06);
        assert_eq!(DELTA[6], 0x03);
        assert_eq!(DELTA[7], 0x41);
    }

    /// 키 스케줄 검증: K[0]=첫 byte 컨벤션 (no reverse) 으로 SK[0..3] 계산.
    /// KEY=00112233...ff → K[0]=0x00, K[1]=0x11, K[2]=0x22, K[3]=0x33
    /// SK[0] = K[0] + δ[0] = 0x00 + 0x5A = 0x5A
    /// SK[1] = K[1] + δ[1] = 0x11 + 0x6D = 0x7E
    /// SK[2] = K[2] + δ[2] = 0x22 + 0x36 = 0x58
    /// SK[3] = K[3] + δ[3] = 0x33 + 0x1B = 0x4E
    #[test]
    fn key_schedule_first_four_subkeys_no_reverse() {
        let key = arr16("00112233445566778899aabbccddeeff");
        let cipher = HightKey128::new(&key);
        assert_eq!(cipher.sk[0], 0x5A);
        assert_eq!(cipher.sk[1], 0x7E);
        assert_eq!(cipher.sk[2], 0x58);
        assert_eq!(cipher.sk[3], 0x4E);
    }

    // IETF draft-kisa-hight TV1/TV2 *원문 출력값* (00f418ae..., 23ce9f72...)은
    // K[0]=LSB reverse 컨벤션 가정. 우리는 KCAVP/DenseLance/OpenSoC convention
    // (no reverse) 로 통일했으므로 같은 입력에 대해 다른 CT 출력 — 새 KAT 사용.
    // DenseLance HIGHT-Python (no reverse) 으로 검증된 oracle.

    /// KCAVP convention TV1 (DenseLance no-reverse): K=00..ff, PT=00..00 → CT=ca4cb60291ff8131
    #[test]
    fn kcavp_test_vector_1_encrypt() {
        let key = arr16("00112233445566778899aabbccddeeff");
        let pt  = arr8("0000000000000000");
        let expected_ct = arr8("ca4cb60291ff8131");
        let cipher = HightKey128::new(&key);
        assert_eq!(cipher.encrypt_block(&pt), expected_ct);
    }

    /// KCAVP convention TV2 (DenseLance no-reverse): K=ff..00, PT=0011..77 → CT=ba10fc4e3e3e8473
    #[test]
    fn kcavp_test_vector_2_encrypt() {
        let key = arr16("ffeeddccbbaa99887766554433221100");
        let pt  = arr8("0011223344556677");
        let expected_ct = arr8("ba10fc4e3e3e8473");
        let cipher = HightKey128::new(&key);
        assert_eq!(cipher.encrypt_block(&pt), expected_ct);
    }

    #[test]
    fn kcavp_test_vector_1_decrypt() {
        let key = arr16("00112233445566778899aabbccddeeff");
        let pt  = arr8("0000000000000000");
        let ct  = arr8("ca4cb60291ff8131");
        let cipher = HightKey128::new(&key);
        assert_eq!(cipher.decrypt_block(&ct), pt);
    }

    #[test]
    fn kcavp_test_vector_2_decrypt() {
        let key = arr16("ffeeddccbbaa99887766554433221100");
        let pt  = arr8("0011223344556677");
        let ct  = arr8("ba10fc4e3e3e8473");
        let cipher = HightKey128::new(&key);
        assert_eq!(cipher.decrypt_block(&ct), pt);
    }

    /// KCAVP Variable Plaintext KAT 패턴 — KEY=0, PT=8000... → CT=d2b366ee33648cce
    /// (DenseLance no-reverse oracle). NSR 채점 결과 이 값이 정답이어야 함.
    #[test]
    fn kcavp_variable_plaintext_record_1() {
        let key = arr16("00000000000000000000000000000000");
        let pt  = arr8("8000000000000000");
        let expected_ct = arr8("d2b366ee33648cce");
        let cipher = HightKey128::new(&key);
        assert_eq!(cipher.encrypt_block(&pt), expected_ct);
    }

    #[test]
    fn round_trip_random_plaintexts() {
        let key = arr16("000102030405060708090a0b0c0d0e0f");
        let cipher = HightKey128::new(&key);
        for byte in 0..=255u8 {
            let pt = [byte; 8];
            let ct = cipher.encrypt_block(&pt);
            let recovered = cipher.decrypt_block(&ct);
            assert_eq!(recovered, pt);
        }
    }

    #[test]
    fn distinct_round_keys() {
        let key = arr16("00112233445566778899aabbccddeeff");
        let cipher = HightKey128::new(&key);
        let mut distinct = std::collections::HashSet::new();
        for &k in cipher.sk.iter() { distinct.insert(k); }
        // 128 round keys 가운데 distinct count 가 충분히 분산되어야 함 (LFSR + key 합)
        assert!(distinct.len() >= 32, "round keys 다양성 부족: {} unique", distinct.len());
    }

    // --- 모드 라운드트립 ---

    #[test]
    fn ecb_round_trip_aligned() {
        let key = arr16("000102030405060708090a0b0c0d0e0f");
        let cipher = HightKey128::new(&key);
        let pt = b"HIGHT 8B!extra16";  // 16 bytes = 2 blocks
        let ct = cipher.ecb_encrypt(pt).unwrap();
        let dec = cipher.ecb_decrypt(&ct).unwrap();
        assert_eq!(dec, pt);
    }

    #[test]
    fn ecb_rejects_unaligned() {
        let key = arr16("000102030405060708090a0b0c0d0e0f");
        let cipher = HightKey128::new(&key);
        assert!(cipher.ecb_encrypt(&[1, 2, 3]).is_err());
    }

    #[test]
    fn cbc_pkcs7_round_trip() {
        let key = arr16("000102030405060708090a0b0c0d0e0f");
        let iv = arr8("fedcba9876543210");
        let cipher = HightKey128::new(&key);
        let pt = b"HIGHT-CBC test message";  // 22 bytes (non-aligned)
        let ct = cipher.cbc_encrypt(pt, &iv);
        let dec = cipher.cbc_decrypt(&ct, &iv).unwrap();
        assert_eq!(dec, pt);
    }

    #[test]
    fn cbc_nopad_aligned() {
        let key = arr16("000102030405060708090a0b0c0d0e0f");
        let iv = arr8("0000000000000000");
        let cipher = HightKey128::new(&key);
        let pt = [0xAAu8; 16];
        let ct = cipher.cbc_encrypt_nopad(&pt, &iv).unwrap();
        let dec = cipher.cbc_decrypt_nopad(&ct, &iv).unwrap();
        assert_eq!(dec, pt);
    }

    #[test]
    fn cbc_nopad_rejects_unaligned() {
        let key = arr16("000102030405060708090a0b0c0d0e0f");
        let iv = arr8("0000000000000000");
        let cipher = HightKey128::new(&key);
        assert!(cipher.cbc_encrypt_nopad(&[1, 2, 3], &iv).is_err());
    }

    #[test]
    fn ctr_round_trip_partial_block() {
        let key = arr16("000102030405060708090a0b0c0d0e0f");
        let counter = arr8("0000000000000000");
        let cipher = HightKey128::new(&key);
        for &len in &[0usize, 1, 7, 8, 9, 15, 16, 17, 100] {
            let pt: Vec<u8> = (0..len).map(|i| i as u8).collect();
            let ct = cipher.ctr_crypt(&pt, &counter);
            assert_eq!(ct.len(), len);
            let pt2 = cipher.ctr_crypt(&ct, &counter);
            assert_eq!(pt, pt2);
        }
    }

    #[test]
    fn ofb_round_trip() {
        let key = arr16("000102030405060708090a0b0c0d0e0f");
        let iv = arr8("0102030405060708");
        let cipher = HightKey128::new(&key);
        let pt = b"OFB HIGHT test message of variable length";
        let ct = cipher.ofb_crypt(pt, &iv);
        let dec = cipher.ofb_crypt(&ct, &iv);
        assert_eq!(dec, pt);
    }

    #[test]
    fn cfb64_round_trip() {
        let key = arr16("000102030405060708090a0b0c0d0e0f");
        let iv = arr8("0102030405060708");
        let cipher = HightKey128::new(&key);
        let pt = b"CFB64 message__exact 16 byt";  // multi-of-8 body
        let pt_aligned = &pt[..24];  // 24 bytes = 3 × 8
        let ct = cipher.cfb_encrypt(pt_aligned, &iv, 64).unwrap();
        let dec = cipher.cfb_decrypt(&ct, &iv, 64).unwrap();
        assert_eq!(dec, pt_aligned);
    }

    #[test]
    fn cfb32_round_trip() {
        let key = arr16("000102030405060708090a0b0c0d0e0f");
        let iv = arr8("0102030405060708");
        let cipher = HightKey128::new(&key);
        let pt = [0x55u8; 12];  // 12 bytes = 3 × 4
        let ct = cipher.cfb_encrypt(&pt, &iv, 32).unwrap();
        let dec = cipher.cfb_decrypt(&ct, &iv, 32).unwrap();
        assert_eq!(dec, pt);
    }

    #[test]
    fn cfb8_round_trip() {
        let key = arr16("000102030405060708090a0b0c0d0e0f");
        let iv = arr8("0102030405060708");
        let cipher = HightKey128::new(&key);
        let pt = b"CFB8";
        let ct = cipher.cfb_encrypt(pt, &iv, 8).unwrap();
        let dec = cipher.cfb_decrypt(&ct, &iv, 8).unwrap();
        assert_eq!(dec, pt);
    }

    #[test]
    fn cfb_rejects_invalid_segment() {
        let key = arr16("000102030405060708090a0b0c0d0e0f");
        let iv = arr8("0102030405060708");
        let cipher = HightKey128::new(&key);
        // CFB128 은 8-byte 블록에서 불가능
        assert!(cipher.cfb_encrypt(&[0; 16], &iv, 128).is_err());
        // CFB16 비표준
        assert!(cipher.cfb_encrypt(&[0; 16], &iv, 16).is_err());
    }

    #[test]
    fn cfb1_round_trip() {
        let key = arr16("000102030405060708090a0b0c0d0e0f");
        let iv = arr8("0102030405060708");
        let cipher = HightKey128::new(&key);
        let pt_bits = [0b10110100u8, 0b01010101];
        let bit_count = 16;
        let ct = cipher.cfb1_encrypt(&pt_bits, bit_count, &iv).unwrap();
        let dec = cipher.cfb1_decrypt(&ct, bit_count, &iv).unwrap();
        assert_eq!(dec, &pt_bits[..]);
    }


    // --- 2026-12 review regressions ---

    #[test]
    fn cbc_unpad_failures_are_indistinguishable() {
        let key = HightKey128::new(&[0x42; 16]);
        let iv = [0x24u8; 8];
        // Last plaintext byte 0x00 (pad length out of range) vs. 0x03 with a
        // wrong preceding byte (pad bytes mismatch) vs. 0x09 (> block size).
        let bad_len = key.cbc_encrypt_nopad(&[1, 2, 3, 4, 5, 6, 7, 0], &iv).unwrap();
        let bad_byte = key.cbc_encrypt_nopad(&[1, 2, 3, 4, 5, 3, 1, 3], &iv).unwrap();
        let too_big = key.cbc_encrypt_nopad(&[9; 8], &iv).unwrap();
        let e1 = key.cbc_decrypt(&bad_len, &iv).unwrap_err();
        let e2 = key.cbc_decrypt(&bad_byte, &iv).unwrap_err();
        let e3 = key.cbc_decrypt(&too_big, &iv).unwrap_err();
        assert_eq!(e1, e2);
        assert_eq!(e1, e3);

        // Every valid pad length still round-trips, and a full pad block is accepted.
        for len in 0..=24usize {
            let pt: Vec<u8> = (0..len as u8).collect();
            let ct = key.cbc_encrypt(&pt, &iv);
            assert_eq!(key.cbc_decrypt(&ct, &iv).unwrap(), pt);
        }
        // Each pad length 1..=8 with one corrupted pad byte is rejected.
        for pad in 2..=8usize {
            let mut blk = [0xEEu8; 8];
            for b in blk[8 - pad..].iter_mut() { *b = pad as u8; }
            blk[8 - pad] ^= 0x80;
            let ct = key.cbc_encrypt_nopad(&blk, &iv).unwrap();
            assert_eq!(key.cbc_decrypt(&ct, &iv).unwrap_err(), e1);
        }
    }


    #[test]
    fn cfb1_bit_packing_matches_reference() {
        // Pins the branch-free bit write: bit-serial CFB1 against a
        // straightforward per-bit reference, for encrypt and decrypt.
        let key = HightKey128::new(&[0x13; 16]);
        let iv = [0x9Cu8; 8];
        let pt = [0xB4u8, 0x55, 0x00, 0xFF, 0x81];
        for bit_count in [0usize, 1, 7, 8, 9, 39, 40] {
            let mut state = u64::from_be_bytes(iv);
            let mut expect = vec![0u8; bit_count.div_ceil(8)];
            for i in 0..bit_count {
                let ks = key.encrypt_block(&state.to_be_bytes())[0] >> 7;
                let p = (pt[i / 8] >> (7 - i % 8)) & 1;
                let c = p ^ ks;
                expect[i / 8] |= c << (7 - i % 8);
                state = (state << 1) | c as u64;
            }
            let ct = key.cfb1_encrypt(&pt, bit_count, &iv).unwrap();
            assert_eq!(ct, expect, "bit_count={bit_count}");
            let back = key.cfb1_decrypt(&ct, bit_count, &iv).unwrap();
            for i in 0..bit_count {
                assert_eq!((back[i / 8] >> (7 - i % 8)) & 1, (pt[i / 8] >> (7 - i % 8)) & 1);
            }
        }
    }

}
