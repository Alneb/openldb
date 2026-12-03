//! SHA-1, with the mid-hash state **exposed**.
//!
//! Why not the `sha1` crate: `TRAP_Sha`'s UPDATE writes a "reference view" of
//! the running context into VM memory -- the 20-byte state, the buffered input
//! bytes, and the byte/bit counts at fixed offsets -- and no published crate
//! exposes its internal state. This is the public-domain algorithm with the
//! state public. Cross-checked against `sha1` in `tests/crypto_traps.rs`.

/// One streaming SHA-1 context: exactly `SHA1_CTX` from the reference's
/// `sha1.h` -- five 32-bit words, a byte count, a 64-byte buffer.
///
/// Invariant after every [`Sha1::update`]: `buffered == total % 64`.
#[derive(Clone)]
pub struct Sha1 {
    state: [u32; 5],
    total: u64,
    buffer: [u8; 64],
    buffered: usize,
}

impl Sha1 {
    /// A fresh context: the standard IV, no bytes absorbed.
    pub fn new() -> Sha1 {
        Sha1 {
            state: [
                0x6745_2301,
                0xEFCD_AB89,
                0x98BA_DCFE,
                0x1032_5476,
                0xC3D2_E1F0,
            ],
            total: 0,
            buffer: [0; 64],
            buffered: 0,
        }
    }

    /// Feed bytes and advance the byte count — the streaming `TRAP_Sha` UPDATE.
    pub fn update(&mut self, data: &[u8]) {
        self.total = self.total.wrapping_add(data.len() as u64);
        self.absorb(data);
    }

    /// Feed bytes without moving the byte count -- the padding's job.
    fn absorb(&mut self, mut data: &[u8]) {
        if self.buffered > 0 {
            let take = (64 - self.buffered).min(data.len());
            self.buffer[self.buffered..self.buffered + take].copy_from_slice(&data[..take]);
            self.buffered += take;
            data = &data[take..];
            if self.buffered == 64 {
                let block = self.buffer;
                self.compress(&block);
                self.buffered = 0;
            }
        }
        while data.len() >= 64 {
            let (block, rest) = data.split_at(64);
            self.compress(block.try_into().expect("64 bytes"));
            data = rest;
        }
        if !data.is_empty() {
            self.buffer[..data.len()].copy_from_slice(data);
            self.buffered = data.len();
        }
    }

    /// The 20-byte digest. Does not consume the context.
    pub fn finalize(&self) -> [u8; 20] {
        let mut copy = self.clone();
        let bit_len = copy.total.wrapping_mul(8);
        copy.absorb(&[0x80]);
        while copy.buffered != 56 {
            copy.absorb(&[0]);
        }
        copy.buffer[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let block = copy.buffer;
        copy.compress(&block);

        let mut out = [0u8; 20];
        for (i, word) in copy.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    /// The five state words, big-endian -- what the reference view's first
    /// 20 bytes are.
    pub fn state_be(&self) -> [u8; 20] {
        let mut out = [0u8; 20];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    /// The bytes the context is holding but has not compressed -- the
    /// reference view's bytes at `dst + 20`,
    /// `memcpy(dst + 20, sha->buffer, count/8 & 63)`.
    pub fn buffered_bytes(&self) -> &[u8] {
        &self.buffer[..self.buffered]
    }

    /// Total bytes fed so far -- `(sha->count[0] >> 3)`, the reference's
    /// low word of its bit count.
    pub fn total_len(&self) -> u64 {
        self.total
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 80];
        for (i, chunk) in block.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes(chunk.try_into().expect("4 bytes"));
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = self.state;
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                _ => (b ^ c ^ d, 0xCA62_C1D6),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
        self.state[4] = self.state[4].wrapping_add(e);
    }
}

impl Default for Sha1 {
    fn default() -> Sha1 {
        Sha1::new()
    }
}

/// One-shot SHA-1.
/// A SHA-1 digest is 20 bytes, and MediaCheck spaces them out on the wire.
pub const DIGEST_LEN: usize = 20;

/// One-shot SHA-1 over `data`, the form `TRAP_MediaCheck` and the tests use.
pub fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h = Sha1::new();
    h.update(data);
    h.finalize()
}
