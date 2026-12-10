//! The part of leanVM's `keccak256` crate that leanXMSS verification and the `lean-xmss` crate call, for the SP1
//! guest.
//!
//! leanVM's crate needs a newer Rust than the SP1 toolchain, and it permutes with RISC-V instructions inside SP1.
//! This crate keeps its interface and its digests, and runs every Keccak-f\[1600\] permutation in SP1's Keccak
//! precompile, as leanVM runs it in its own Keccak table. The guest workspace patches leanVM's crate with this one.

#![no_std]

/// Digest length in bytes.
pub const OUT_LEN: usize = 32;
/// A digest.
pub type Hash = [u8; OUT_LEN];
/// Sponge rate in bytes: `1600 - 2·256` bits.
pub const RATE: usize = 136;
/// Lanes in the state.
pub const STATE_LANES: usize = 25;

/// The first bit of Keccak's `10*1` padding, as the byte XOR-ed in right after the message.
const PAD_FIRST: u8 = 0x01;
/// The last bit of the `10*1` padding, XOR-ed into the rate's last byte.
const PAD_LAST: u8 = 0x80;

/// Permutations Keccak-256 spends on an input of `len` bytes: one per block, the last holding the padding.
#[must_use]
pub const fn permutations(len: usize) -> usize {
    len / RATE + 1
}

/// The Keccak-f\[1600\] permutation, in place, in SP1's precompile.
#[inline]
pub fn keccak_f(state: &mut [u64; STATE_LANES]) {
    sp1_zkvm::syscalls::syscall_keccak_permute(state);
}

/// XORs the rate block `bytes` into `state` as little-endian lanes. `bytes` holds at most [`RATE`] bytes.
fn xor_block(state: &mut [u64; STATE_LANES], bytes: &[u8]) {
    for (lane, chunk) in state.iter_mut().zip(bytes.chunks(8)) {
        let mut word = [0; 8];
        for (slot, byte) in word.iter_mut().zip(chunk) {
            *slot = *byte;
        }
        *lane ^= u64::from_le_bytes(word);
    }
}

/// XORs the final block into `state`: the last `tail.len() < RATE` message bytes, then the padding.
fn xor_final_block(state: &mut [u64; STATE_LANES], tail: &[u8]) {
    let mut block = [0; RATE];
    for (slot, byte) in block.iter_mut().zip(tail) {
        *slot = *byte;
    }
    if let Some(byte) = block.get_mut(tail.len()) {
        *byte ^= PAD_FIRST;
    }
    if let Some(byte) = block.last_mut() {
        *byte ^= PAD_LAST;
    }
    xor_block(state, &block);
}

/// The digest: the first [`OUT_LEN`] bytes of the state.
#[must_use]
pub fn digest_of(state: &[u64; STATE_LANES]) -> [u8; OUT_LEN] {
    let mut out = [0; OUT_LEN];
    for (chunk, lane) in out.as_chunks_mut::<8>().0.iter_mut().zip(state) {
        *chunk = lane.to_le_bytes();
    }
    out
}

/// Streaming [`hash`].
#[derive(Clone)]
pub struct Hasher {
    state: [u64; STATE_LANES],
    buffer: [u8; RATE],
    /// Bytes in `buffer`, in `0..RATE`.
    buffered: usize,
}

impl Hasher {
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: [0; STATE_LANES],
            buffer: [0; RATE],
            buffered: 0,
        }
    }

    pub fn update(&mut self, mut data: &[u8]) -> &mut Self {
        while !data.is_empty() {
            let free = self.buffer.get_mut(self.buffered..).unwrap_or_default();
            let take = free.len().min(data.len());
            let (head, rest) = data.split_at(take);
            for (slot, byte) in free.iter_mut().zip(head) {
                *slot = *byte;
            }
            self.buffered += take;
            data = rest;
            if self.buffered == RATE {
                xor_block(&mut self.state, &self.buffer);
                keccak_f(&mut self.state);
                self.buffered = 0;
            }
        }
        self
    }

    #[must_use]
    pub fn finalize(&self) -> [u8; OUT_LEN] {
        let mut state = self.state;
        xor_final_block(&mut state, self.buffer.get(..self.buffered).unwrap_or_default());
        keccak_f(&mut state);
        digest_of(&state)
    }
}

impl Default for Hasher {
    fn default() -> Self {
        Self::new()
    }
}

/// A hasher that has absorbed `prefix | address`: the start of leanXMSS's tweakable hash.
#[must_use]
pub fn prefixed_hasher<const N: usize>(prefix: &[u8; N], address: &[u8]) -> Hasher {
    let mut hasher = Hasher::new();
    hasher.update(prefix).update(address);
    hasher
}

/// `Truncate_N`: an `N`-byte hash value from a Keccak-256 output. `N` is at most [`OUT_LEN`].
#[must_use]
pub fn truncate<const N: usize>(output: [u8; OUT_LEN]) -> [u8; N] {
    let mut truncated = [0; N];
    for (slot, byte) in truncated.iter_mut().zip(output) {
        *slot = byte;
    }
    truncated
}

/// The root that `leaf`, at index `index`, and its authentication `path` reach, showing `visit` the two children of
/// every node on the way up, `node(height, position, children)` hashing a node.
pub fn path_fold<const N: usize>(
    leaf: [u8; N],
    index: usize,
    path: &[[u8; N]],
    mut visit: impl FnMut(&[[u8; N]; 2]),
    node: impl Fn(usize, usize, &[[u8; N]; 2]) -> [u8; N],
) -> [u8; N] {
    path.iter().enumerate().fold(leaf, |current, (height, &sibling)| {
        // Bit `height` of `index` says whether the node is the right child.
        let children = if (index >> height) & 1 == 0 { [current, sibling] } else { [sibling, current] };
        visit(&children);
        // Two shifts: `height + 1` can be the width of `index`.
        node(height + 1, (index >> height) >> 1, &children)
    })
}

/// Keccak-256 of `data`, Ethereum's `keccak256`.
#[must_use]
pub fn hash(data: &[u8]) -> [u8; OUT_LEN] {
    let mut state = final_state(data);
    keccak_f(&mut state);
    digest_of(&state)
}

/// The state [`hash`] of `data` permutes last: every whole block absorbed and the padded final block XOR-ed in, not
/// yet permuted, so `keccak_f` of it then [`digest_of`] is `hash(data)`.
#[must_use]
pub fn final_state(data: &[u8]) -> [u64; STATE_LANES] {
    let mut state = [0; STATE_LANES];
    let (blocks, tail) = data.as_chunks::<RATE>();
    for block in blocks {
        xor_block(&mut state, block);
        keccak_f(&mut state);
    }
    xor_final_block(&mut state, tail);
    state
}

/// Keccak-256 of `data` split into `len`-byte inputs, one 32-byte digest per input into `out`.
pub fn hash_many(data: &[u8], len: usize, out: &mut [u8]) {
    if len == 0 {
        return;
    }
    for (input, digest) in data.chunks_exact(len).zip(out.as_chunks_mut::<OUT_LEN>().0) {
        *digest = hash(input);
    }
}

/// The first 128 bits of the digest, little endian, of `template`'s input with `values[i]` XOR-ed into its lanes
/// `first_lane` and `first_lane + 1`, into `out[i]`. `template` is that input's [`final_state`] with those 16 bytes
/// zero.
pub fn digest_halves_from(template: &[u64; STATE_LANES], first_lane: usize, values: &[u128], out: &mut [u128]) {
    for (&value, digest) in values.iter().zip(out.iter_mut()) {
        let mut state = *template;
        let [low, high] = [value, value >> 64].map(|half| u64::try_from(half & u128::from(u64::MAX)).unwrap_or_default());
        if let Some(lane) = state.get_mut(first_lane) {
            *lane ^= low;
        }
        if let Some(lane) = state.get_mut(first_lane + 1) {
            *lane ^= high;
        }
        keccak_f(&mut state);
        let [first, second, ..] = state;
        *digest = u128::from(first) | (u128::from(second) << 64);
    }
}
