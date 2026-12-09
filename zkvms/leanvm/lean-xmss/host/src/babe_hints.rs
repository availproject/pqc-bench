//! The hint streams of the BABE header range program.

use crate::babe_program::{FIXED_HEADER_BYTES, SEAL_ITEM_BYTES};
use crate::leanvm_cells::cell;
use crate::leanvm_host_error::LeanVmHostError;
use crate::vectorx_hints::{HintStreams, count_cell, hint_error, lean_xmss_index_and_digit_hints};
use crate::vectorx_program::BLOCK_PAIR_BYTES;
use lean_xmss::{
    AvailHeader, BABE_ENGINE_ID, BabeEpoch, BabeHeaderRange, BabePreDigest, DigestItem, PUBLIC_KEY_BYTE_LENGTH, PublicKey, SIGNATURE_BYTE_LENGTH, Signature,
    SlotClaim, primary_score,
};
use verifier::E;

/// The program's streams for `range` under `epoch`.
///
/// It checks nothing: a range the host would refuse makes streams the program must refuse, which is what the prover's
/// tests feed it.
pub(crate) fn babe_hints(epoch: &BabeEpoch, range: &BabeHeaderRange) -> Result<HintStreams, LeanVmHostError> {
    let mut streams = HintStreams::default();
    let mut first = [0; 16];
    let (index_half, start_half) = first.split_at_mut(8);
    index_half.copy_from_slice(&epoch.epoch_index().to_le_bytes());
    start_half.copy_from_slice(&epoch.start_slot().to_le_bytes());
    let randomness = hash_cells(&epoch.randomness());
    let threshold = epoch.primary_threshold().to_le_bytes();
    streams.push("epoch", [vec![cell(&first)], randomness, vec![cell(&threshold)]].concat());
    for authority in epoch.authorities() {
        let key = authority.public_key().to_bytes();
        let (root, public_param) = key
            .as_chunks::<16>()
            .0
            .split_first()
            .ok_or_else(|| hint_error("public key shorter than a cell"))?;
        let public_param = public_param.first().ok_or_else(|| hint_error("public key shorter than two cells"))?;
        streams.push(
            "authorities",
            [vec![cell(root), cell(public_param)], hash_cells(&authority.vrf_root())].concat(),
        );
    }
    streams.push("epoch_words", vec![E::new(epoch.epoch_index(), 0), E::new(epoch.start_slot(), 0)]);
    streams.push("start_slot_bytes", byte_cells(&epoch.start_slot().to_le_bytes())?);
    streams.push("threshold_bytes", byte_cells(&threshold)?);
    streams.push("first_parent", hash_cells(&range.first_parent_hash()));
    let first_number = range.headers().first().map(AvailHeader::number).unwrap_or_default();
    streams.push("first_number_bytes", byte_cells(&first_number.to_le_bytes())?);
    let first_number = usize::try_from(first_number).map_err(|_| hint_error("block number past usize"))?;
    streams.push("first_number_low", vec![count_cell(first_number % (1 << 14))?]);
    // A number below 2^14 gets a zero, which is no g-power.
    streams.push(
        "first_number_high",
        vec![match (first_number >> 14).checked_sub(1) {
            Some(high) => count_cell(high)?,
            None => E::ZERO,
        }],
    );
    for header in range.headers() {
        header_hints(&mut streams, epoch, header)?;
    }
    Ok(streams)
}

fn hash_cells(hash: &[u8; 32]) -> Vec<E> {
    hash.as_chunks::<16>().0.iter().map(cell).collect()
}

/// Bytes in the exponent, `g^byte` each.
fn byte_cells(bytes: &[u8]) -> Result<Vec<E>, LeanVmHostError> {
    bytes.iter().map(|&byte| count_cell(usize::from(byte))).collect()
}

/// A message of `length` bytes as the program reads its length: in 16-byte cells, the last holding bytes `0..=last`,
/// and in 272-byte block pairs and a rest.
fn length_hints(streams: &mut HintStreams, length: usize, names: [&'static str; 4]) -> Result<(), LeanVmHostError> {
    let [cells, last, pairs, rest] = names;
    streams.push(cells, vec![count_cell(length.div_ceil(16))?]);
    streams.push(last, vec![count_cell(length.saturating_sub(1) % 16)?]);
    streams.push(pairs, vec![count_cell(length / BLOCK_PAIR_BYTES)?]);
    streams.push(rest, vec![count_cell(length % BLOCK_PAIR_BYTES)?]);
    Ok(())
}

fn header_hints(streams: &mut HintStreams, epoch: &BabeEpoch, header: &AvailHeader) -> Result<(), LeanVmHostError> {
    let bytes = header.encode();
    let length = bytes.len();
    streams.push("extension_bytes", vec![count_cell(length.saturating_sub(FIXED_HEADER_BYTES))?]);
    length_hints(streams, length, ["header_cells", "header_last", "header_pairs", "header_rest"])?;
    length_hints(
        streams,
        length.saturating_sub(SEAL_ITEM_BYTES),
        ["unsealed_cells", "unsealed_last", "unsealed_pairs", "unsealed_rest"],
    )?;
    for chunk in bytes.chunks(16) {
        let mut padded = [0; 16];
        for (slot, byte) in padded.iter_mut().zip(chunk) {
            *slot = *byte;
        }
        streams.push("header_bytes", byte_cells(&padded)?);
    }

    let pre_digest = header
        .digest()
        .iter()
        .find_map(|item| match item {
            DigestItem::PreRuntime(engine, data) if *engine == BABE_ENGINE_ID => BabePreDigest::decode(data).ok(),
            DigestItem::PreRuntime(..) | DigestItem::Consensus(..) | DigestItem::Seal(..) | DigestItem::Other(_) | DigestItem::RuntimeEnvironmentUpdated => {
                None
            }
        })
        .ok_or_else(|| hint_error("header without a BABE pre-digest"))?;
    match pre_digest.claim() {
        SlotClaim::Primary => {
            streams.push("claim", vec![count_cell(0)?]);
            primary_hints(streams, epoch, &pre_digest)?;
        }
        SlotClaim::SecondaryVrf => {
            streams.push("claim", vec![count_cell(1)?]);
            secondary_hints(streams, epoch, pre_digest.slot())?;
        }
    }

    let author = usize::try_from(pre_digest.authority_index())
        .ok()
        .and_then(|index| epoch.authorities().get(index));
    // An author outside the epoch has no key: its signature's hints are derived under a stand-in key, which only
    // changes the codeword digits, and the program refuses its index before it reads any of them.
    let public_key = author
        .map(|authority| *authority.public_key())
        .map_or_else(|| PublicKey::from_bytes(&[0; PUBLIC_KEY_BYTE_LENGTH]), Ok)
        .map_err(|_| hint_error("no stand-in public key"))?;
    let seal = header.seal().map(|(_, data)| data).unwrap_or_default();
    let signature = <&[u8; SIGNATURE_BYTE_LENGTH]>::try_from(seal)
        .ok()
        .and_then(|seal_bytes| Signature::from_bytes(seal_bytes).ok())
        .ok_or_else(|| hint_error("seal is not a leanXMSS signature"))?;
    lean_xmss_index_and_digit_hints(streams, &public_key, &signature, &header.pre_hash())?;
    Ok(())
}

/// The score's bytes, the highest byte where it differs from the threshold, and the gap there,
/// `threshold byte - score byte - 1`. A score not below the threshold gets a zero gap, which is no g-power.
fn primary_hints(streams: &mut HintStreams, epoch: &BabeEpoch, pre_digest: &BabePreDigest) -> Result<(), LeanVmHostError> {
    let score = primary_score(&pre_digest.vrf_secret(), &epoch.randomness(), pre_digest.slot(), epoch.epoch_index()).to_le_bytes();
    let threshold = epoch.primary_threshold().to_le_bytes();
    streams.push("score_bytes", byte_cells(&score)?);
    let split = score
        .iter()
        .zip(&threshold)
        .rposition(|(score_byte, threshold_byte)| score_byte != threshold_byte)
        .unwrap_or_default();
    let gap = score
        .get(split)
        .zip(threshold.get(split))
        .and_then(|(&score_byte, &threshold_byte)| threshold_byte.checked_sub(score_byte)?.checked_sub(1))
        .map_or(Ok(E::ZERO), |gap| count_cell(usize::from(gap)))?;
    streams.push("score_split", vec![count_cell(split)?]);
    streams.push("score_gap", vec![gap]);
    Ok(())
}

/// The bytes of `keccak256(randomness ‖ slot)`, then, a byte at a time from the most significant, the quotient and
/// remainder of `256 · remainder + byte` by the number of authorities.
fn secondary_hints(streams: &mut HintStreams, epoch: &BabeEpoch, slot: u64) -> Result<(), LeanVmHostError> {
    let digest = leanvm_keccak256::Hasher::new()
        .update(&epoch.randomness())
        .update(&slot.to_le_bytes())
        .finalize();
    streams.push("author_bytes", byte_cells(&digest)?);
    let modulus = epoch.authorities().len().max(1);
    let mut remainder = 0;
    for &byte in &digest {
        let value = remainder * 256 + usize::from(byte);
        streams.push("author_quotients", vec![count_cell(value / modulus)?]);
        remainder = value % modulus;
        streams.push("author_remainders", vec![count_cell(remainder)?]);
    }
    Ok(())
}
