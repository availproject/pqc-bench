use crate::input_error::InputError;
use alloc::vec::Vec;
use lean_xmss::{AvailHeader, BabeAuthority, BabeEpoch, BabeHeaderRange, DigestItem, PublicKey};
use parity_scale_codec::{DecodeAll, Encode};

/// An authority's public key and VRF root.
type AuthorityTuple = (Vec<u8>, [u8; 32]);
/// Epoch index, start slot, randomness, authorities and primary threshold.
type EpochTuple = (u64, u64, [u8; 32], Vec<AuthorityTuple>, u128);
/// A digest item's `sp_runtime` type byte, engine id (zero where it has none) and data (empty where it has none).
type DigestItemTuple = (u8, [u8; 4], Vec<u8>);
/// Parent hash, number, state root, extrinsics root, digest and extension.
type HeaderTuple = ([u8; 32], u32, [u8; 32], [u8; 32], Vec<DigestItemTuple>, Vec<u8>);
/// The epoch, the range's first parent hash and its headers.
type BabeRangeTuple = (EpochTuple, [u8; 32], Vec<HeaderTuple>);

/// A range of Avail headers and the BABE epoch it is checked against.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BabeRangeInput {
    epoch: BabeEpoch,
    range: BabeHeaderRange,
}

fn digest_item_tuple(item: &DigestItem) -> DigestItemTuple {
    match item {
        DigestItem::PreRuntime(engine, data) | DigestItem::Consensus(engine, data) | DigestItem::Seal(engine, data) => {
            (item.type_byte(), *engine, data.clone())
        }
        DigestItem::Other(data) => (item.type_byte(), [0; 4], data.clone()),
        DigestItem::RuntimeEnvironmentUpdated => (item.type_byte(), [0; 4], Vec::new()),
    }
}

/// The digest item of `tuple`. One tuple for each item: an engine or data where the item has none does not decode.
fn digest_item((type_byte, engine, data): DigestItemTuple) -> Result<DigestItem, InputError> {
    match type_byte {
        0 if engine == [0; 4] => Ok(DigestItem::Other(data)),
        4 => Ok(DigestItem::Consensus(engine, data)),
        5 => Ok(DigestItem::Seal(engine, data)),
        6 => Ok(DigestItem::PreRuntime(engine, data)),
        8 if engine == [0; 4] && data.is_empty() => Ok(DigestItem::RuntimeEnvironmentUpdated),
        _ => Err(InputError::DigestItem { type_byte }),
    }
}

impl BabeRangeInput {
    #[must_use]
    pub fn new(epoch: BabeEpoch, range: BabeHeaderRange) -> Self {
        Self { epoch, range }
    }

    #[must_use]
    pub fn epoch(&self) -> &BabeEpoch {
        &self.epoch
    }

    #[must_use]
    pub fn range(&self) -> &BabeHeaderRange {
        &self.range
    }

    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let epoch = &self.epoch;
        let tuple: BabeRangeTuple = (
            (
                epoch.epoch_index(),
                epoch.start_slot(),
                epoch.randomness(),
                epoch
                    .authorities()
                    .iter()
                    .map(|authority| (authority.public_key().to_bytes().to_vec(), authority.vrf_root()))
                    .collect(),
                epoch.primary_threshold(),
            ),
            self.range.first_parent_hash(),
            self.range
                .headers()
                .iter()
                .map(|header| {
                    (
                        header.parent_hash(),
                        header.number(),
                        header.state_root(),
                        header.extrinsics_root(),
                        header.digest().iter().map(digest_item_tuple).collect(),
                        header.extension().to_vec(),
                    )
                })
                .collect(),
        );
        tuple.encode()
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, InputError> {
        let (epoch, first_parent_hash, headers) = BabeRangeTuple::decode_all(&mut &*bytes).map_err(|_| InputError::Encoding)?;
        let (epoch_index, start_slot, randomness, authorities, primary_threshold) = epoch;
        let authorities = authorities
            .into_iter()
            .map(|(public_key, vrf_root)| {
                Ok(BabeAuthority::new(
                    PublicKey::from_bytes(&public_key).map_err(|_| InputError::PublicKey)?,
                    vrf_root,
                ))
            })
            .collect::<Result<Vec<_>, InputError>>()?;
        let headers = headers
            .into_iter()
            .map(|(parent_hash, number, state_root, extrinsics_root, digest, extension)| {
                let digest = digest.into_iter().map(digest_item).collect::<Result<Vec<_>, _>>()?;
                Ok(AvailHeader::new(parent_hash, number, state_root, extrinsics_root, digest, extension))
            })
            .collect::<Result<Vec<_>, InputError>>()?;
        Ok(Self::new(
            BabeEpoch::new(epoch_index, start_slot, randomness, authorities, primary_threshold),
            BabeHeaderRange::new(first_parent_hash, headers),
        ))
    }

    /// The range's statement digest if every header verifies against the epoch, and `None` if one does not.
    #[must_use]
    pub fn statement_digest(&self) -> Option<[u8; 32]> {
        self.range.verify(&self.epoch).ok().map(|()| self.range.statement_digest(&self.epoch))
    }
}

#[cfg(test)]
mod tests {
    use super::{BabeRangeInput, digest_item, digest_item_tuple};
    use crate::input_error::InputError;
    use alloc::boxed::Box;
    use alloc::vec::Vec;
    use core::error::Error;
    use lean_xmss::{BabeAuthorityKeys, BabeEpoch, BabeHeaderRange, DigestItem, KEY_SEED_BYTE_LENGTH, build_range};

    const START_SLOT: u32 = 3_600;

    fn input(first_parent_hash: [u8; 32]) -> Result<BabeRangeInput, Box<dyn Error>> {
        let keys = (0_u8..4)
            .map(|index| BabeAuthorityKeys::generate(&[index; KEY_SEED_BYTE_LENGTH], 0..=3, START_SLOT..START_SLOT + 720))
            .collect::<Result<Vec<_>, _>>()?;
        let epoch = BabeEpoch::new(
            5,
            u64::from(START_SLOT),
            [0x42; 32],
            keys.iter().map(BabeAuthorityKeys::authority).collect(),
            u128::MAX / 4,
        );
        let slots: Vec<u64> = (1..=3).map(|offset| u64::from(START_SLOT) + 2 * offset).collect();
        let leading = [DigestItem::Other(alloc::vec![7]), DigestItem::RuntimeEnvironmentUpdated];
        let range = build_range(&epoch, &keys, [0x11; 32], 2_000_000, &slots, &leading, &[2, 0, 4, 0, 0])?;
        Ok(BabeRangeInput::new(epoch, BabeHeaderRange::new(first_parent_hash, range.headers().to_vec())))
    }

    #[test]
    fn bytes_decode_to_the_same_input_and_statement() -> Result<(), Box<dyn Error>> {
        let input = input([0x11; 32])?;
        let decoded = BabeRangeInput::from_bytes(&input.to_bytes())?;
        assert_eq!(decoded, input);
        assert_eq!(decoded.statement_digest(), Some(input.range().statement_digest(input.epoch())));
        Ok(())
    }

    #[test]
    fn range_off_its_parent_gives_no_statement() -> Result<(), Box<dyn Error>> {
        assert_eq!(input([0x12; 32])?.statement_digest(), None);
        Ok(())
    }

    #[test]
    fn every_digest_item_comes_back_from_its_tuple() {
        let items = [
            DigestItem::PreRuntime(*b"BABE", alloc::vec![1]),
            DigestItem::Consensus(*b"FRNK", alloc::vec![2]),
            DigestItem::Seal(*b"BABE", alloc::vec![3]),
            DigestItem::Other(alloc::vec![4]),
            DigestItem::RuntimeEnvironmentUpdated,
        ];
        for item in items {
            assert_eq!(digest_item(digest_item_tuple(&item)), Ok(item));
        }
    }

    #[test]
    fn unknown_type_or_unused_fields_do_not_decode() {
        assert_eq!(digest_item((3, [0; 4], Vec::new())), Err(InputError::DigestItem { type_byte: 3 }));
        assert_eq!(digest_item((0, *b"BABE", Vec::new())), Err(InputError::DigestItem { type_byte: 0 }));
        assert_eq!(digest_item((8, [0; 4], alloc::vec![1])), Err(InputError::DigestItem { type_byte: 8 }));
    }
}
