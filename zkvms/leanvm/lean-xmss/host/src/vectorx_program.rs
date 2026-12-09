use crate::leanvm_cells::cell;
use crate::leanvm_host_error::LeanVmHostError;
use isa::Program;
use lean_xmss::is_supermajority;
use leanvm_lean_xmss::internals as lean_xmss_internals;
use std::collections::BTreeMap;
use std::panic::{self, AssertUnwindSafe};

const PROGRAM_SOURCE: &str = include_str!("../../guest/vectorx_justification.py");

/// leanVM's `LX_DIGIT_GROUP`: codeword digits a dispatch covers (`crates/aggregation/src/hints.rs`).
pub(crate) const LX_DIGIT_GROUP: usize = 4;
/// leanVM's `LX_WINDOW`: leaf index bits a path dispatch covers (`crates/aggregation/src/hints.rs`).
pub(crate) const LX_WINDOW: usize = 8;

/// The bytes a Keccak hash continued across calls absorbs at a time: two 136-byte blocks, 17 cells.
pub(crate) const BLOCK_PAIR_BYTES: usize = 272;
/// The most ancestry headers a justification the program proves may carry.
pub const MAX_ANCESTRY_HEADERS: usize = 64;
/// The most whole block pairs an ancestry header may hold, before its last part.
const MAX_HEADER_BLOCK_PAIRS: usize = 128;
/// The longest ancestry header the program hashes: 128 block pairs and 271 bytes, 35,087 bytes.
pub const MAX_HEADER_BYTE_LENGTH: usize = BLOCK_PAIR_BYTES * (MAX_HEADER_BLOCK_PAIRS + 1) - 1;

/// The numbers of authorities and of signers a compiled GRANDPA justification program is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct JustificationShape {
    authority_count: usize,
    signer_count: usize,
}

impl JustificationShape {
    /// A shape of `signer_count` signers of `authority_count` authorities, which must be more than two thirds of them.
    pub fn new(authority_count: usize, signer_count: usize) -> Result<Self, LeanVmHostError> {
        if is_supermajority(signer_count, authority_count) {
            Ok(Self { authority_count, signer_count })
        } else {
            Err(LeanVmHostError::NotSupermajority { authority_count, signer_count })
        }
    }

    /// The shape with the fewest signers that are more than two thirds of `authority_count`.
    pub fn smallest(authority_count: usize) -> Result<Self, LeanVmHostError> {
        Self::new(authority_count, authority_count.saturating_mul(2) / 3 + 1)
    }

    #[must_use]
    pub fn authority_count(&self) -> usize {
        self.authority_count
    }

    #[must_use]
    pub fn signer_count(&self) -> usize {
        self.signer_count
    }
}

/// The leanXMSS verifier's placeholders, as leanVM's `aggregation` crate fills them
/// (`crates/aggregation/src/placeholders.rs` at commit 7ae421fbc928e4e561daef4afee31d809a3e180d).
pub(crate) fn lean_xmss_placeholders() -> Result<Vec<(&'static str, String)>, LeanVmHostError> {
    let digit_group = u32::try_from(LX_DIGIT_GROUP).map_err(|source| LeanVmHostError::ProgramCompilation { reason: source.to_string() })?;
    let digit_sums: Vec<String> = (0..lean_xmss_internals::CHAIN_LEN.pow(digit_group))
        .map(|group| {
            core::iter::successors(Some(group), |rest| Some(rest / lean_xmss_internals::CHAIN_LEN))
                .take(LX_DIGIT_GROUP)
                .map(|rest| rest % lean_xmss_internals::CHAIN_LEN)
                .sum::<usize>()
                .to_string()
        })
        .collect();
    let tweak_cell = |tag| zkdsl_compiler::f128_literal(cell(&lean_xmss_internals::address(&lean_xmss_internals::tweak(tag, 0, 0))));
    Ok(vec![
        ("W", lean_xmss_internals::W.to_string()),
        ("DIGIT_SUMS", format!("[{}]", digit_sums.join(", "))),
        ("TW_CHAIN", tweak_cell(lean_xmss_internals::TWEAK_CHAIN)),
        ("TW_LEAF", tweak_cell(lean_xmss_internals::TWEAK_LEAF)),
        ("TW_NODE", tweak_cell(lean_xmss_internals::TWEAK_NODE)),
        ("TW_MSG", tweak_cell(lean_xmss_internals::TWEAK_MSG)),
        ("LX_V", lean_xmss_internals::V.to_string()),
        ("LX_TARGET_SUM", lean_xmss_internals::TARGET_SUM.to_string()),
        ("LX_HEIGHT", leanvm_lean_xmss::LOG_LIFETIME.to_string()),
        ("LX_WINDOW", LX_WINDOW.to_string()),
        ("LX_DIGIT_GROUP", LX_DIGIT_GROUP.to_string()),
    ])
}

/// The program's placeholders for `shape`.
fn placeholders(shape: &JustificationShape) -> Result<Vec<(&'static str, String)>, LeanVmHostError> {
    let mut values = vec![
        ("AUTHORITY_COUNT", shape.authority_count.to_string()),
        ("SIGNER_COUNT", shape.signer_count.to_string()),
        ("MAX_ANCESTRY", MAX_ANCESTRY_HEADERS.to_string()),
        ("MAX_HEADER_PAIRS", MAX_HEADER_BLOCK_PAIRS.to_string()),
    ];
    values.extend(lean_xmss_placeholders()?);
    Ok(values)
}

/// Compiles the GRANDPA justification program for `shape`.
pub(crate) fn compile_program(shape: &JustificationShape) -> Result<Program, LeanVmHostError> {
    compile_source(PROGRAM_SOURCE, placeholders(shape)?)
}

/// Compiles a program's source with `placeholders`, each `NAME` filling `NAME_PLACEHOLDER`.
pub(crate) fn compile_source(source: &str, placeholders: Vec<(&'static str, String)>) -> Result<Program, LeanVmHostError> {
    let replacements: BTreeMap<String, String> = placeholders.into_iter().map(|(name, value)| (format!("{name}_PLACEHOLDER"), value)).collect();
    let ast = zkdsl_compiler::parse_with_replacements(source, &replacements).map_err(|reason| LeanVmHostError::ProgramCompilation { reason })?;
    // The compiler reports some errors by panicking: turn those into an error too.
    let compiled = panic::catch_unwind(AssertUnwindSafe(|| zkdsl_compiler::compile(&ast))).map_err(|payload| LeanVmHostError::ProgramCompilation {
        reason: payload
            .downcast_ref::<String>()
            .cloned()
            .or_else(|| payload.downcast_ref::<&str>().map(|message| (*message).to_owned()))
            .unwrap_or_default(),
    })?;
    Ok(Program::from(compiled))
}

#[cfg(test)]
mod tests {
    use super::{JustificationShape, compile_program};
    use crate::LeanVmHostError;
    use std::error::Error;

    #[test]
    fn shape_refuses_two_of_three() {
        assert!(matches!(
            JustificationShape::new(3, 2),
            Err(LeanVmHostError::NotSupermajority {
                authority_count: 3,
                signer_count: 2
            })
        ));
    }

    #[test]
    fn shape_refuses_more_signers_than_authorities() {
        assert!(matches!(JustificationShape::new(4, 5), Err(LeanVmHostError::NotSupermajority { .. })));
    }

    #[test]
    fn smallest_shapes_match_the_benchmark() -> Result<(), Box<dyn Error>> {
        assert_eq!(JustificationShape::smallest(100)?.signer_count(), 67);
        assert_eq!(JustificationShape::smallest(600)?.signer_count(), 401);
        assert_eq!(JustificationShape::smallest(1200)?.signer_count(), 801);
        Ok(())
    }

    #[test]
    fn program_compiles_for_four_authorities_and_three_signers() -> Result<(), Box<dyn Error>> {
        compile_program(&JustificationShape::new(4, 3)?)?;
        Ok(())
    }
}
