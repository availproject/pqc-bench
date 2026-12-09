//! The hint streams of the GRANDPA justification program.

use crate::leanvm_cells::{cell, cell_of_prefix, count};
use crate::leanvm_host_error::LeanVmHostError;
use crate::vectorx_program::{BLOCK_PAIR_BYTES, LX_DIGIT_GROUP, LX_WINDOW};
use lean_xmss::{
    AuthoritySet, GRANDPA_PRECOMMIT_PAYLOAD_BYTE_LENGTH, GrandpaJustification, Message, PARENT_HASH_BYTE_LENGTH, PUBLIC_KEY_BYTE_LENGTH, PublicKey, Signature,
};
use leanvm_lean_xmss::internals as lean_xmss_internals;
use std::collections::BTreeMap;
use verifier::E;

/// The cells the program reads the 53-byte payload from: four, zero-padded.
const PAYLOAD_CELLS: usize = 4;
const _: () = assert!(GRANDPA_PRECOMMIT_PAYLOAD_BYTE_LENGTH <= 16 * PAYLOAD_CELLS);

/// Hint streams by name, each a list of entries in the order the program pops them.
#[derive(Debug, Default)]
pub(crate) struct HintStreams(BTreeMap<&'static str, Vec<Vec<E>>>);

impl HintStreams {
    pub(crate) fn push(&mut self, name: &'static str, entry: Vec<E>) {
        self.0.entry(name).or_default().push(entry);
    }

    /// Replaces entry `position` of stream `name`: a dishonest prover's edit, for the tests.
    #[cfg(test)]
    pub(crate) fn replace(&mut self, name: &'static str, position: usize, entry: Vec<E>) -> bool {
        self.0
            .get_mut(name)
            .and_then(|entries| entries.get_mut(position))
            .map(|slot| *slot = entry)
            .is_some()
    }

    /// The streams as a prover takes them.
    pub(crate) fn witness(&self) -> Vec<(String, Vec<Vec<E>>)> {
        self.0.iter().map(|(name, entries)| ((*name).to_owned(), entries.clone())).collect()
    }
}

pub(crate) fn hint_error(reason: &str) -> LeanVmHostError {
    LeanVmHostError::Proving { reason: reason.to_owned() }
}

pub(crate) fn count_cell(exponent: usize) -> Result<E, LeanVmHostError> {
    count(exponent).ok_or_else(|| hint_error("count past the exponent range"))
}

/// The program's streams for `justification` over `authorities`.
///
/// It checks nothing: a justification the host would refuse makes streams the program must refuse, which is what the
/// prover's tests feed it. Each signer's gap is `g^{i_j} / g^{i_{j-1} + 1}`, a field element whatever the indices are;
/// a vote the ancestry does not link to the target gets an empty path, which ends away from the target; and a header
/// shorter than its parent hash gets a zero slack, which is no g-power.
pub(crate) fn justification_hints(authorities: &AuthoritySet, justification: &GrandpaJustification) -> Result<HintStreams, LeanVmHostError> {
    let mut streams = HintStreams::default();
    for public_key in authorities.public_keys() {
        let bytes = public_key.to_bytes();
        let (root_bytes, public_param_bytes) = bytes.split_at(16);
        let cells = [root_bytes, public_param_bytes].map(cell_of_prefix);
        let [Some(root), Some(public_param)] = cells else {
            return Err(hint_error("public key shorter than two cells"));
        };
        streams.push("authorities", vec![root, public_param]);
    }

    let commit = justification.precommit();
    let mut payload = [0; 16 * PAYLOAD_CELLS];
    for (slot, byte) in payload.iter_mut().zip(commit.localized_payload()) {
        *slot = byte;
    }
    streams.push("payload", payload.as_chunks::<16>().0.iter().map(cell).collect());
    streams.push("commit_target", hash_cells(&commit.target_hash()));
    payload_byte_hints(&mut streams, &commit.target_hash(), commit.target_number())?;

    streams.push("header_count", vec![count_cell(justification.ancestry().len())?]);
    for header in justification.ancestry() {
        header_hints(&mut streams, header)?;
    }

    let mut previous_index: Option<E> = None;
    for vote in justification.votes() {
        let authority_index = vote.authority_index();
        let index = count_cell(usize::try_from(authority_index).map_err(|_| hint_error("authority index past usize"))?)?;
        match previous_index {
            None => streams.push("signer_first", vec![index]),
            Some(previous) => streams.push("signer_gaps", vec![index * (previous * E::GEN).inv()]),
        }
        previous_index = Some(index);

        let precommit = vote.precommit(commit);
        if precommit == *commit {
            streams.push("signer_kind", vec![count_cell(0)?]);
        } else {
            streams.push("signer_kind", vec![count_cell(1)?]);
            let path = justification.ancestry_path(&vote.target_hash()).unwrap_or_default();
            streams.push("vote_steps", vec![count_cell(path.len())?]);
            streams.push("vote_target", hash_cells(&vote.target_hash()));
            for position in path {
                streams.push("vote_path", vec![count_cell(position)?]);
            }
            payload_byte_hints(&mut streams, &vote.target_hash(), vote.target_number())?;
        }

        let public_key = usize::try_from(authority_index)
            .ok()
            .and_then(|position| authorities.public_key(position))
            .copied()
            // A signer outside the set has no key there: its signature's hints are derived under a stand-in key, which
            // only changes the codeword digits, and the program refuses its index before it reads any of them.
            .map_or_else(|| PublicKey::from_bytes(&[0; PUBLIC_KEY_BYTE_LENGTH]), Ok)
            .map_err(|_| hint_error("no stand-in public key"))?;
        lean_xmss_hints(&mut streams, &public_key, vote.signature(), &precommit.message())?;
    }
    Ok(streams)
}

/// A 32-byte hash as two cells.
fn hash_cells(hash: &[u8; 32]) -> Vec<E> {
    hash.as_chunks::<16>().0.iter().map(cell).collect()
}

/// The bytes the program needs to build a precommit's payload from its target hash's cells: bytes 7 and 15 of each
/// cell, which a one-byte shift moves across a half or out of the cell, then the target number's four bytes. Each in
/// the exponent, `g^byte`, which the program range-checks and looks up.
fn payload_byte_hints(streams: &mut HintStreams, target_hash: &[u8; 32], target_number: u32) -> Result<(), LeanVmHostError> {
    let crossing = [7, 15, 23, 31].map(|position| target_hash.get(position).copied().unwrap_or_default());
    for byte in crossing.into_iter().chain(target_number.to_le_bytes()) {
        streams.push("payload_bytes", vec![count_cell(usize::from(byte))?]);
    }
    Ok(())
}

/// One ancestry header's streams: its length as `272 · pairs + rest` and as `32 + slack`, each in the exponent, then
/// its bytes, a block pair of 17 cells an entry and the rest zero-padded to whole cells in one last entry.
fn header_hints(streams: &mut HintStreams, header: &[u8]) -> Result<(), LeanVmHostError> {
    streams.push("header_pairs", vec![count_cell(header.len() / BLOCK_PAIR_BYTES)?]);
    streams.push("header_rest", vec![count_cell(header.len() % BLOCK_PAIR_BYTES)?]);
    let slack = match header.len().checked_sub(PARENT_HASH_BYTE_LENGTH) {
        Some(slack) => count_cell(slack)?,
        None => E::ZERO,
    };
    streams.push("header_slack", vec![slack]);
    for chunk in header.chunks(BLOCK_PAIR_BYTES) {
        let cells = chunk
            .chunks(16)
            .map(|bytes| {
                let mut padded = [0; 16];
                for (slot, byte) in padded.iter_mut().zip(bytes) {
                    *slot = *byte;
                }
                cell(&padded)
            })
            .collect();
        streams.push("headers", cells);
    }
    Ok(())
}

/// One leanXMSS signature's streams, as leanVM's `aggregation` crate makes them (`lean_xmss_hints` and `digit_hints`
/// in `crates/aggregation/src/hints.rs` at commit 7ae421fbc928e4e561daef4afee31d809a3e180d): the leaf index shifted by
/// each multiple of `LX_WINDOW` and those windows in the exponent, the path's siblings, the randomizer, the codeword's
/// digits a group at a time, and the chain values.
fn lean_xmss_hints(streams: &mut HintStreams, public_key: &PublicKey, signature: &Signature, message: &Message) -> Result<(), LeanVmHostError> {
    let sig = signature.as_lean_xmss();
    let windows = lean_xmss_index_and_digit_hints(streams, public_key, signature, message)?;
    let window_mask = (1_u64 << LX_WINDOW) - 1;
    streams.push(
        "lx_windows",
        windows
            .iter()
            .map(|&shifted| {
                usize::try_from(shifted & window_mask)
                    .map_err(|_| hint_error("leaf index window past usize"))
                    .and_then(count_cell)
            })
            .collect::<Result<_, _>>()?,
    );
    for sibling in lean_xmss_internals::sig_path(sig) {
        streams.push("lx_path", vec![cell(sibling)]);
    }
    streams.push("randomizer", vec![cell(lean_xmss_internals::sig_randomizer(sig))]);
    for value in lean_xmss_internals::sig_chain_values(sig) {
        streams.push("chain_starts", vec![cell(value)]);
    }
    Ok(())
}

/// The leaf index's shifts and the codeword's digit groups: the streams of a leanXMSS signature that a program reading
/// the signature's bytes still takes. Returns the index's shifts.
pub(crate) fn lean_xmss_index_and_digit_hints(
    streams: &mut HintStreams,
    public_key: &PublicKey,
    signature: &Signature,
    message: &Message,
) -> Result<Vec<u64>, LeanVmHostError> {
    let key = public_key.as_lean_xmss();
    let sig = signature.as_lean_xmss();
    let index = u64::from(sig.leaf_index());
    let windows: Vec<u64> = (0..leanvm_lean_xmss::LOG_LIFETIME).step_by(LX_WINDOW).map(|shift| index >> shift).collect();
    streams.push("lx_index", windows.iter().map(|&shifted| E::new(shifted, 0)).collect());
    let digest = lean_xmss_internals::message_digest(
        lean_xmss_internals::pk_public_param(key),
        sig.leaf_index(),
        lean_xmss_internals::sig_randomizer(sig),
        message,
    );
    // A codeword only fails for a digest no valid signature has: hint zero digits, which the program refuses.
    let codeword = lean_xmss_internals::codeword(&digest).unwrap_or([0; lean_xmss_internals::V]);
    let digit_groups = codeword
        .chunks(LX_DIGIT_GROUP)
        .map(|group| {
            count_cell(
                group
                    .iter()
                    .rev()
                    .fold(0, |group_index, &digit| group_index * lean_xmss_internals::CHAIN_LEN + usize::from(digit)),
            )
        })
        .collect::<Result<_, _>>()?;
    streams.push("lx_digits", digit_groups);
    Ok(windows)
}
