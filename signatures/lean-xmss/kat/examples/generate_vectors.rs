//! Prints `kats/lean-xmss-avail-grandpa-precommit.kat`.
//!
//! The keys are pruned keys of fixed seeds and `leanXMSS` signing is deterministic, so the output is reproducible.

use lean_xmss::{GrandpaPrecommit, KEY_SEED_BYTE_LENGTH, KeySeed, LeafIndex, PublicKey, Signature, SigningKey};
use lean_xmss_kat::ExpectedVerdict;
use std::error::Error;
use std::fmt::Write as _;

const VALIDATOR_COUNT: u8 = 4;
const KEY_LEAF_INDICES: core::ops::RangeInclusive<LeafIndex> = 0..=15;
const FIRST_LEAF_INDEX: LeafIndex = 8;
const SECOND_LEAF_INDEX: LeafIndex = 9;
const TARGET_HASH: [u8; 32] = [
    0x6f, 0xa3, 0xb2, 0xb0, 0xd5, 0xd6, 0xe3, 0xc4, 0x2d, 0x5e, 0x8a, 0x1c, 0x9b, 0xd4, 0xa0, 0xf1, 0xe2, 0xc3, 0xb4, 0xa5, 0x96, 0x87, 0x78, 0x69, 0x5a, 0x4b,
    0x3c, 0x2d, 0x1e, 0x0f, 0x1a, 0x2b,
];
const TARGET_NUMBER: u32 = 1_500_000;
const ROUND: u64 = 1_000;
const SET_ID: u64 = 1_500;

const LEAF_INDEX_OFFSET: usize = 0;
const RANDOMIZER_OFFSET: usize = 4;
const FIRST_CHAIN_VALUE_OFFSET: usize = 20;
const FIRST_PATH_NODE_OFFSET: usize = 1044;

struct VectorWriter {
    text: String,
    next_test_case_id: u32,
}

struct VectorRecord<'record> {
    precommit: &'record GrandpaPrecommit,
    public_key: &'record [u8],
    signature: &'record [u8],
    expected_verdict: ExpectedVerdict,
    reason: &'record str,
}

impl VectorWriter {
    fn new() -> Self {
        Self {
            text: String::from(
                "# leanXMSS signatures on Avail GRANDPA precommits, from `cargo run -p lean-xmss-kat --example generate_vectors`.\n\
                 # message = keccak256((Message::Precommit { target_hash, target_number }, round, set_id).encode())\n",
            ),
            next_test_case_id: 1,
        }
    }

    fn push(&mut self, record: &VectorRecord<'_>) -> Result<(), Box<dyn Error>> {
        let precommit = record.precommit;
        write!(
            self.text,
            "\ntest_case_id = {}\ntarget_hash = {}\ntarget_number = {}\nround = {}\nset_id = {}\npublic_key = {}\nmessage = {}\nsignature = {}\ntest_passed = {}\nreason = {}\n",
            self.next_test_case_id,
            const_hex::encode(precommit.target_hash()),
            precommit.target_number(),
            precommit.round(),
            precommit.set_id(),
            const_hex::encode(record.public_key),
            const_hex::encode(precommit.message()),
            const_hex::encode(record.signature),
            test_passed_value(record.expected_verdict),
            record.reason,
        )?;
        self.next_test_case_id += 1;
        Ok(())
    }
}

fn test_passed_value(expected_verdict: ExpectedVerdict) -> &'static str {
    match expected_verdict {
        ExpectedVerdict::Accepted => "true",
        ExpectedVerdict::Rejected => "false",
    }
}

fn validator_seed(validator_index: u8) -> KeySeed {
    let mut seed = [validator_index; KEY_SEED_BYTE_LENGTH];
    for (slot, byte) in seed.iter_mut().zip(*b"avail-grandpa") {
        *slot = byte;
    }
    seed
}

fn with_byte_flipped(bytes: &[u8], offset: usize) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut modified = bytes.to_vec();
    let byte = modified.get_mut(offset).ok_or("offset is outside the bytes")?;
    *byte ^= 1;
    Ok(modified)
}

fn main() -> Result<(), Box<dyn Error>> {
    let precommit = GrandpaPrecommit::new(TARGET_HASH, TARGET_NUMBER, ROUND, SET_ID);
    let next_round_precommit = GrandpaPrecommit::new(TARGET_HASH, TARGET_NUMBER, ROUND + 1, SET_ID);
    let keys = (0..VALIDATOR_COUNT)
        .map(|validator_index| SigningKey::pruned(&validator_seed(validator_index), KEY_LEAF_INDICES))
        .collect::<Result<Vec<_>, _>>()?;
    let public_keys: Vec<[u8; 32]> = keys.iter().map(|key| key.public_key().to_bytes()).collect();
    let signatures: Vec<Signature> = keys
        .iter()
        .map(|key| key.sign(&precommit.message(), FIRST_LEAF_INDEX))
        .collect::<Result<_, _>>()?;
    let [first_key, ..] = keys.as_slice() else {
        return Err("no validator keys".into());
    };
    let ([first_public_key, second_public_key, ..], [first_signature, ..]) = (public_keys.as_slice(), signatures.as_slice()) else {
        return Err("fewer than two validators".into());
    };
    let first_signature = first_signature.to_bytes();

    let mut writer = VectorWriter::new();
    for (public_key, signature) in public_keys.iter().zip(&signatures) {
        writer.push(&VectorRecord {
            precommit: &precommit,
            public_key,
            signature: &signature.to_bytes(),
            expected_verdict: ExpectedVerdict::Accepted,
            reason: "valid precommit signature",
        })?;
    }
    writer.push(&VectorRecord {
        precommit: &next_round_precommit,
        public_key: first_public_key,
        signature: &first_key.sign(&next_round_precommit.message(), SECOND_LEAF_INDEX)?.to_bytes(),
        expected_verdict: ExpectedVerdict::Accepted,
        reason: "valid precommit signature of the next round at the next leaf index",
    })?;

    let rejected: [(&GrandpaPrecommit, &[u8], Vec<u8>, &str); 8] = [
        (
            &next_round_precommit,
            first_public_key,
            first_signature.to_vec(),
            "modified message: the signature is on another round",
        ),
        (
            &precommit,
            second_public_key,
            first_signature.to_vec(),
            "wrong public key: the signature is of another validator",
        ),
        (
            &precommit,
            first_public_key,
            with_byte_flipped(&first_signature, LEAF_INDEX_OFFSET)?,
            "modified leaf index",
        ),
        (
            &precommit,
            first_public_key,
            with_byte_flipped(&first_signature, RANDOMIZER_OFFSET)?,
            "modified randomizer",
        ),
        (
            &precommit,
            first_public_key,
            with_byte_flipped(&first_signature, FIRST_CHAIN_VALUE_OFFSET)?,
            "modified WOTS chain value",
        ),
        (
            &precommit,
            first_public_key,
            with_byte_flipped(&first_signature, FIRST_PATH_NODE_OFFSET)?,
            "modified authentication path node",
        ),
        (
            &precommit,
            first_public_key,
            first_signature.get(1..).ok_or("empty signature")?.to_vec(),
            "signature with a wrong length",
        ),
        (
            &precommit,
            first_public_key.get(1..).ok_or("empty public key")?,
            first_signature.to_vec(),
            "public key with a wrong length",
        ),
    ];
    for (record_precommit, public_key, signature, reason) in &rejected {
        writer.push(&VectorRecord {
            precommit: record_precommit,
            public_key,
            signature,
            expected_verdict: ExpectedVerdict::Rejected,
            reason,
        })?;
    }

    let public_key_check = PublicKey::from_bytes(first_public_key)?;
    if !public_key_check.verify(&precommit.message(), &Signature::from_bytes(&first_signature)?) {
        return Err("generated signature does not verify".into());
    }
    print!("{}", writer.text);
    Ok(())
}
