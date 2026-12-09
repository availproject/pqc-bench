#![no_std]

extern crate alloc;
#[cfg(test)]
extern crate std;

mod avail_header;
mod babe;
#[cfg(feature = "signing")]
mod babe_builder;
mod grandpa_justification;
mod grandpa_precommit;
mod public_key;
mod signature;
mod signed_message;
#[cfg(feature = "signing")]
mod signing_key;

pub use avail_header::{AvailHeader, BABE_ENGINE_ID, DigestItem};
pub use babe::{
    BabeAuthority, BabeEpoch, BabeError, BabeHeaderRange, BabePreDigest, BabeRangeError, EPOCH_DURATION_IN_SLOTS, PRE_DIGEST_BYTE_LENGTH, SlotClaim,
    VRF_TREE_DEPTH, VrfProof, primary_score, secondary_author, verify_vrf, vrf_leaf,
};
#[cfg(feature = "signing")]
pub use babe_builder::{BabeAuthorityKeys, BabeBuildError, build_range, reseal};
pub use grandpa_justification::{
    AuthoritySet, GrandpaJustification, JustificationError, PARENT_HASH_BYTE_LENGTH, Vote, header_hash, is_supermajority, parent_hash,
};
pub use grandpa_precommit::{GRANDPA_PRECOMMIT_PAYLOAD_BYTE_LENGTH, GrandpaPrecommit};
pub use leanvm_lean_xmss::{LeafIndex, MESSAGE_LEN as MESSAGE_BYTE_LENGTH, Message};
pub use public_key::{PUBLIC_KEY_BYTE_LENGTH, PublicKey, PublicKeyLengthError};
pub use signature::{SIGNATURE_BYTE_LENGTH, Signature, SignatureLengthError};
pub use signed_message::SignedMessage;
#[cfg(feature = "signing")]
pub use signing_key::{KEY_SEED_BYTE_LENGTH, KeySeed, SigningKey, SigningKeyError};
