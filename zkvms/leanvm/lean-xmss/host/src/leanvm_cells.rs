//! Field-element encodings of the program's cells, as leanVM's `aggregation` crate makes them
//! (`crates/aggregation/src/cells.rs` at commit 7ae421fbc928e4e561daef4afee31d809a3e180d).

use verifier::E;

/// A 16-byte native value as one cell, little-endian: its low 8 bytes the cell's `c0`, its high 8 bytes `c1`.
pub(crate) fn cell(bytes: &[u8; 16]) -> E {
    let (low, high) = bytes.split_at(8);
    let limb = |half: &[u8]| half.try_into().map(u64::from_le_bytes).unwrap_or_default();
    E::new(limb(low), limb(high))
}

/// A 16-byte prefix of `bytes` as one cell, or `None` if `bytes` is shorter.
pub(crate) fn cell_of_prefix(bytes: &[u8]) -> Option<E> {
    bytes.first_chunk::<16>().map(cell)
}

/// A count as the program carries it: in the exponent, `g^n`.
pub(crate) fn count(exponent: usize) -> Option<E> {
    u32::try_from(exponent).ok().map(|exponent_u32| E::new(isa::g_pow(exponent_u32), 0))
}
