use crate::leanvm_host_error::LeanVmHostError;
use crate::vectorx_program::{compile_source, lean_xmss_placeholders};
use isa::Program;

const PROGRAM_SOURCE: &str = include_str!("../../guest/babe_header_range.py");

/// The bytes of a header the program takes, before its extension: parent hash, four-byte compact number, state and
/// extrinsics roots, the digest count, a BABE pre-runtime item of 1037 bytes and a BABE seal of 1556 bytes.
pub(crate) const FIXED_HEADER_BYTES: usize = 2708;
/// The bytes of the seal item, which the pre-hash leaves out.
pub(crate) const SEAL_ITEM_BYTES: usize = 1563;
/// The longest header extension the program hashes.
pub const MAX_EXTENSION_BYTES: usize = 1 << 16;
const MAX_HEADER_BYTES: usize = FIXED_HEADER_BYTES + MAX_EXTENSION_BYTES;
/// The lowest block number the program takes: the first whose compact encoding is four bytes.
pub const MIN_BLOCK_NUMBER: u32 = 1 << 14;
/// One past the highest block number the program takes: the four-byte compact mode's bound.
pub const BLOCK_NUMBER_BOUND: u32 = 1 << 30;

/// The numbers of authorities and of headers a compiled BABE header range program is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BabeRangeShape {
    authority_count: usize,
    header_count: usize,
}

impl BabeRangeShape {
    /// A shape of `header_count` headers under `authority_count` authorities: neither may be zero.
    pub fn new(authority_count: usize, header_count: usize) -> Result<Self, LeanVmHostError> {
        if authority_count == 0 || header_count == 0 {
            return Err(LeanVmHostError::ProgramCompilation {
                reason: format!("a BABE range of {header_count} headers under {authority_count} authorities"),
            });
        }
        Ok(Self { authority_count, header_count })
    }

    #[must_use]
    pub fn authority_count(&self) -> usize {
        self.authority_count
    }

    #[must_use]
    pub fn header_count(&self) -> usize {
        self.header_count
    }
}

/// Compiles the BABE header range program for `shape`.
pub(crate) fn compile_program(shape: &BabeRangeShape) -> Result<Program, LeanVmHostError> {
    let mut placeholders = vec![
        ("AUTHORITY_COUNT", shape.authority_count.to_string()),
        ("HEADER_COUNT", shape.header_count.to_string()),
        ("MAX_EXTENSION_BYTES", (MAX_EXTENSION_BYTES + 1).to_string()),
        ("MAX_HEADER_CELLS", (MAX_HEADER_BYTES / 16 + 2).to_string()),
        ("MAX_PAIRS", (MAX_HEADER_BYTES / crate::vectorx_program::BLOCK_PAIR_BYTES + 1).to_string()),
    ];
    placeholders.extend(lean_xmss_placeholders()?);
    compile_source(PROGRAM_SOURCE, placeholders)
}

#[cfg(test)]
mod tests {
    use super::{BabeRangeShape, compile_program};
    use std::error::Error;

    #[test]
    fn program_compiles_for_four_authorities_and_two_headers() -> Result<(), Box<dyn Error>> {
        compile_program(&BabeRangeShape::new(4, 2)?)?;
        Ok(())
    }

    #[test]
    fn shape_refuses_an_empty_range() {
        assert!(BabeRangeShape::new(4, 0).is_err());
        assert!(BabeRangeShape::new(0, 1).is_err());
    }
}
