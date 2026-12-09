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

/// `x^8`, which moves each 8-byte half of a cell up one byte, the byte it pushes past `x^63` folding back in.
#[cfg(test)]
const BYTE_SHIFT: E = E::new(1 << 8, 0);
/// `x^64` in `K`, `x^4 + x^3 + x + 1`: where a byte pushed past `x^63` folds back in.
#[cfg(test)]
const OVERFLOW_FOLD: E = E::new(0x1B, 0);
/// `y`, the cell's high half.
#[cfg(test)]
const HIGH_HALF: E = E::new(0, 1);

/// A byte as the low byte of a cell.
#[cfg(test)]
pub(crate) fn byte_cell(byte: u8) -> E {
    E::new(u64::from(byte), 0)
}

/// The cell of `first ‖ bytes[0..15]`, from the cell of `bytes` and its bytes 7 and 15, each a byte cell: what the
/// program computes, `value · x^8 + (byte7 + byte15 · y) · (x^4 + x^3 + x + 1) + byte7 · y + first`. Multiplying by
/// `x^8` moves both halves up a byte; byte 7 then crosses into the high half, and byte 15 leaves the cell.
#[cfg(test)]
pub(crate) fn shifted_in(value: E, first: E, byte7: E, byte15: E) -> E {
    value * BYTE_SHIFT + (byte7 + byte15 * HIGH_HALF) * OVERFLOW_FOLD + byte7 * HIGH_HALF + first
}

#[cfg(test)]
mod tests {
    use super::{byte_cell, cell, shifted_in};
    use std::error::Error;

    /// A cell's bytes moved up one place, `first` in the freed low byte: as the GRANDPA payload holds a hash one byte
    /// in. The program builds it in the field from the cell and three hinted bytes, and must get these bytes.
    #[test]
    fn shifting_a_cell_up_a_byte_gives_the_shifted_bytes() -> Result<(), Box<dyn Error>> {
        for seed in 0_u8..=255 {
            let bytes: [u8; 16] = *lean_xmss::header_hash(&[seed]).first_chunk().ok_or("short hash")?;
            let first = seed.wrapping_mul(37);
            let mut shifted = [0; 16];
            for (slot, byte) in shifted.iter_mut().zip(core::iter::once(first).chain(bytes)) {
                *slot = byte;
            }
            let byte_at = |position: usize| bytes.get(position).copied().map(byte_cell).ok_or("no byte");
            assert_eq!(
                shifted_in(cell(&bytes), byte_cell(first), byte_at(7)?, byte_at(15)?),
                cell(&shifted),
                "seed {seed}"
            );
        }
        Ok(())
    }
}
