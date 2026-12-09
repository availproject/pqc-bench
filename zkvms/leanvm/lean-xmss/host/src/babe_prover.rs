use crate::babe_hints::babe_hints;
use crate::babe_program::{BLOCK_NUMBER_BOUND, BabeRangeShape, MAX_EXTENSION_BYTES, MIN_BLOCK_NUMBER, compile_program};
use crate::leanvm_aggregator::{Prover, setup_leanvm};
use crate::leanvm_cells::cell;
use crate::leanvm_host_error::LeanVmHostError;
use crate::vectorx_hints::HintStreams;
use isa::{Program, Stats};
use lean_xmss::{AvailHeader, BABE_ENGINE_ID, BabeEpoch, BabeHeaderRange, DigestItem, PRE_DIGEST_BYTE_LENGTH, SIGNATURE_BYTE_LENGTH};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};

/// Proves BABE header ranges with this repository's leanVM program (`guest/babe_header_range.py`).
///
/// The proof's public input is the range's statement digest (`BabeHeaderRange::statement_digest`).
#[derive(Debug)]
pub struct LeanVmBabeProver {
    log_inv_rate: usize,
    programs: Mutex<BTreeMap<BabeRangeShape, Arc<Program>>>,
}

/// One leanVM proof of a BABE header range, its statement digest, and the cost of the execution it proves.
#[derive(Debug)]
pub struct LeanVmBabeProof {
    shape: BabeRangeShape,
    program: Arc<Program>,
    statement_digest: [u8; 32],
    proof: Vec<u8>,
    stats: Stats,
}

/// Why the program does not take `header`, which verifies natively, if it does not: the program reads a header whose
/// digest is a BABE pre-runtime item then a BABE seal, Avail's digest but at an epoch's first block or a runtime
/// upgrade, whose number is four-byte compact, and whose extension is at most [`MAX_EXTENSION_BYTES`].
fn unsupported(header: &AvailHeader) -> Option<&'static str> {
    let number = header.number();
    if !(MIN_BLOCK_NUMBER..BLOCK_NUMBER_BOUND).contains(&number) {
        return Some("its number's compact encoding is not four bytes");
    }
    let two_items = matches!(
        header.digest(),
        [DigestItem::PreRuntime(pre_engine, pre_digest), DigestItem::Seal(seal_engine, seal)]
            if *pre_engine == BABE_ENGINE_ID && *seal_engine == BABE_ENGINE_ID
                && pre_digest.len() == PRE_DIGEST_BYTE_LENGTH && seal.len() == SIGNATURE_BYTE_LENGTH
    );
    if !two_items {
        return Some("its digest is not a BABE pre-runtime item and a BABE seal alone");
    }
    if header.extension().len() > MAX_EXTENSION_BYTES {
        return Some("its extension is longer than the program hashes");
    }
    None
}

impl LeanVmBabeProver {
    pub fn new(log_inv_rate: usize) -> Result<Self, LeanVmHostError> {
        if !(lean_vm::MIN_LOG_INV_RATE..=lean_vm::MAX_LOG_INV_RATE).contains(&log_inv_rate) {
            return Err(LeanVmHostError::LogInverseRateOutOfRange { log_inv_rate });
        }
        setup_leanvm();
        Ok(Self {
            log_inv_rate,
            programs: Mutex::new(BTreeMap::new()),
        })
    }

    /// Verifies `range` natively and checks the program takes each header, then proves it. leanVM cannot prove a
    /// range that does not verify.
    pub fn prove(&self, epoch: &BabeEpoch, range: &BabeHeaderRange) -> Result<LeanVmBabeProof, LeanVmHostError> {
        range.verify(epoch).map_err(|source| LeanVmHostError::BabeRange { source })?;
        if let Some((position, reason)) = range
            .headers()
            .iter()
            .enumerate()
            .find_map(|(position, header)| Some((position, unsupported(header)?)))
        {
            return Err(LeanVmHostError::UnsupportedBabeHeader { position, reason });
        }
        let shape = BabeRangeShape::new(epoch.authorities().len(), range.headers().len())?;
        let hints = babe_hints(epoch, range)?;
        self.prove_unchecked(shape, &hints, range.statement_digest(epoch))
    }

    /// Proves the program of `shape` on `hints`, with no native check first: what a dishonest prover can do.
    pub(crate) fn prove_unchecked(&self, shape: BabeRangeShape, hints: &HintStreams, statement_digest: [u8; 32]) -> Result<LeanVmBabeProof, LeanVmHostError> {
        let program = self.program(shape)?;
        let (proof, stats) = <Prover as isa::Prover>::prove(&program, &hints.witness(), public_input(&statement_digest), self.log_inv_rate)
            .map_err(|reason| LeanVmHostError::Proving { reason })?;
        Ok(LeanVmBabeProof {
            shape,
            program,
            statement_digest,
            proof,
            stats,
        })
    }

    #[must_use]
    pub fn log_inv_rate(&self) -> usize {
        self.log_inv_rate
    }

    fn program(&self, shape: BabeRangeShape) -> Result<Arc<Program>, LeanVmHostError> {
        let mut programs = self.programs.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(program) = programs.get(&shape) {
            return Ok(Arc::clone(program));
        }
        let program = Arc::new(compile_program(&shape)?);
        programs.insert(shape, Arc::clone(&program));
        Ok(program)
    }
}

/// The statement digest as the two public-input cells, bytes 0..16 then 16..32.
fn public_input(statement_digest: &[u8; 32]) -> [verifier::E; 2] {
    let (low, high) = statement_digest.split_at(16);
    let as_cell = |half: &[u8]| half.try_into().map_or(verifier::E::ZERO, cell);
    [as_cell(low), as_cell(high)]
}

impl LeanVmBabeProof {
    /// Verifies the proof against the statement digest it was made for.
    pub fn verify(&self) -> Result<(), LeanVmHostError> {
        self.verify_statement(self.statement_digest)
    }

    /// Verifies the proof against `statement_digest`, as a verifier that computed it from the epoch and the range's ends.
    pub fn verify_statement(&self, statement_digest: [u8; 32]) -> Result<(), LeanVmHostError> {
        verifier::verify_execution(self.program.bytecode(), &statement_digest, &self.proof)
            .map(|_| ())
            .map_err(|_| LeanVmHostError::ProofVerification)
    }

    #[must_use]
    pub fn shape(&self) -> BabeRangeShape {
        self.shape
    }

    #[must_use]
    pub fn statement_digest(&self) -> [u8; 32] {
        self.statement_digest
    }

    #[must_use]
    pub fn proof_bytes(&self) -> &[u8] {
        &self.proof
    }

    #[must_use]
    pub fn cycle_count(&self) -> usize {
        self.stats.cycles
    }

    #[must_use]
    pub fn memory_cell_count(&self) -> usize {
        self.stats.memory_used
    }
}

#[cfg(test)]
mod tests {
    use super::LeanVmBabeProver;
    use crate::babe_hints::babe_hints;
    use crate::leanvm_cells::count;
    use crate::{BabeRangeShape, LeanVmHostError};
    use lean_xmss::{
        AvailHeader, BABE_ENGINE_ID, BabeAuthorityKeys, BabeEpoch, BabeHeaderRange, BabePreDigest, DigestItem, KEY_SEED_BYTE_LENGTH, KeySeed, SlotClaim,
        build_range, reseal,
    };
    use std::error::Error;
    use std::vec;
    use verifier::E;

    const LOG_INV_RATE: usize = 2;
    const START_SLOT: u64 = 3_600;
    const THRESHOLD: u128 = u128::MAX / 4;
    const AUTHORITY_COUNT: u32 = 4;

    struct Fixture {
        keys: Vec<BabeAuthorityKeys>,
        epoch: BabeEpoch,
        range: BabeHeaderRange,
    }

    fn seed(authority_index: u32) -> KeySeed {
        let mut seed = [0; KEY_SEED_BYTE_LENGTH];
        for (slot, byte) in seed.iter_mut().zip(authority_index.to_le_bytes()) {
            *slot = byte;
        }
        seed
    }

    fn epoch_from(start_slot: u64, keys: &[BabeAuthorityKeys], threshold: u128) -> BabeEpoch {
        BabeEpoch::new(5, start_slot, [0x42; 32], keys.iter().map(BabeAuthorityKeys::authority).collect(), threshold)
    }

    /// Eight headers, at least one of each claim.
    fn fixture() -> Result<Fixture, Box<dyn Error>> {
        let start = u32::try_from(START_SLOT)?;
        let keys = (0..AUTHORITY_COUNT)
            .map(|index| Ok(BabeAuthorityKeys::generate(&seed(index), 0..=15, start..start + 720)?))
            .collect::<Result<Vec<_>, Box<dyn Error>>>()?;
        let epoch = epoch_from(START_SLOT, &keys, THRESHOLD);
        let slots: Vec<u64> = (1..=8).map(|offset| START_SLOT + offset).collect();
        let range = build_range(&epoch, &keys, [0x11; 32], 2_000_000, &slots, &[], &[2, 0, 0])?;
        Ok(Fixture { keys, epoch, range })
    }

    fn pre_digest(header: &AvailHeader) -> Result<BabePreDigest, Box<dyn Error>> {
        match header.digest().first() {
            Some(DigestItem::PreRuntime(_, data)) => Ok(BabePreDigest::decode(data)?),
            _ => Err("no pre-digest first".into()),
        }
    }

    /// The fixture's first header of `claim`, alone, and its author's index.
    fn first_of(fixture: &Fixture, claim: SlotClaim) -> Result<(AvailHeader, u32), Box<dyn Error>> {
        let header = fixture
            .range
            .headers()
            .iter()
            .find(|header| pre_digest(header).is_ok_and(|digest| digest.claim() == claim))
            .ok_or("no header of the claim")?;
        Ok((header.clone(), pre_digest(header)?.authority_index()))
    }

    fn alone(header: AvailHeader) -> BabeHeaderRange {
        BabeHeaderRange::new(header.parent_hash(), vec![header])
    }

    fn keys_of(fixture: &Fixture, authority_index: u32) -> Result<&BabeAuthorityKeys, Box<dyn Error>> {
        Ok(fixture.keys.get(usize::try_from(authority_index)?).ok_or("no keys")?)
    }

    /// Proves `range` under `epoch` from its hints after `edit` changes them, with no host check.
    fn prove_edited(
        epoch: &BabeEpoch,
        range: &BabeHeaderRange,
        edit: impl FnOnce(&mut crate::vectorx_hints::HintStreams) -> bool,
    ) -> Result<(), LeanVmHostError> {
        let shape = BabeRangeShape::new(epoch.authorities().len(), range.headers().len())?;
        let mut hints = babe_hints(epoch, range)?;
        if !edit(&mut hints) {
            return Err(LeanVmHostError::ProgramCompilation {
                reason: "the edit found no entry".to_owned(),
            });
        }
        LeanVmBabeProver::new(LOG_INV_RATE)?
            .prove_unchecked(shape, &hints, range.statement_digest(epoch))
            .map(|_| ())
    }

    fn prove_without_host_checks(epoch: &BabeEpoch, range: &BabeHeaderRange) -> Result<(), LeanVmHostError> {
        prove_edited(epoch, range, |_| true)
    }

    /// Whether `result` is the prover's refusal, printing its reason, which names the program line that refuses.
    fn refused(result: &Result<(), LeanVmHostError>) -> bool {
        eprintln!("{result:?}");
        matches!(result, Err(LeanVmHostError::Proving { .. }))
    }

    fn exponent(value: usize) -> E {
        count(value).unwrap_or(E::ZERO)
    }

    #[test]
    fn honest_range_proves_without_host_checks() -> Result<(), Box<dyn Error>> {
        let fixture = fixture()?;
        prove_without_host_checks(&fixture.epoch, &fixture.range)?;
        Ok(())
    }

    #[test]
    fn prover_refuses_a_seal_by_another_authority() -> Result<(), Box<dyn Error>> {
        let fixture = fixture()?;
        let (header, author) = first_of(&fixture, SlotClaim::Primary)?;
        let forged = reseal(&header, keys_of(&fixture, (author + 1) % AUTHORITY_COUNT)?, 9, |_| {})?;
        assert!(refused(&prove_without_host_checks(&fixture.epoch, &alone(forged))));
        Ok(())
    }

    #[test]
    fn prover_refuses_a_vrf_proof_that_does_not_open_the_root() -> Result<(), Box<dyn Error>> {
        let fixture = fixture()?;
        let (header, author) = first_of(&fixture, SlotClaim::Primary)?;
        let forged = reseal(&header, keys_of(&fixture, author)?, 9, |digest| {
            if let Some(DigestItem::PreRuntime(_, data)) = digest.first_mut()
                && let Some(byte) = data.get_mut(13)
            {
                *byte ^= 1;
            }
        })?;
        assert!(refused(&prove_without_host_checks(&fixture.epoch, &alone(forged))));
        Ok(())
    }

    #[test]
    fn prover_refuses_a_primary_score_above_the_threshold() -> Result<(), Box<dyn Error>> {
        let fixture = fixture()?;
        let (header, _) = first_of(&fixture, SlotClaim::Primary)?;
        let strict = epoch_from(START_SLOT, &fixture.keys, 0);
        assert!(refused(&prove_without_host_checks(&strict, &alone(header))));
        Ok(())
    }

    #[test]
    fn prover_refuses_a_secondary_claim_by_another_authority() -> Result<(), Box<dyn Error>> {
        let fixture = fixture()?;
        let (header, author) = first_of(&fixture, SlotClaim::SecondaryVrf)?;
        let impostor = (author + 1) % AUTHORITY_COUNT;
        let impostor_keys = keys_of(&fixture, impostor)?;
        let slot = pre_digest(&header)?.slot();
        let proof = impostor_keys.vrf_proof(u32::try_from(slot)?).ok_or("no proof")?;
        let claim = BabePreDigest::new(SlotClaim::SecondaryVrf, impostor, slot, proof).encode();
        let forged = reseal(&header, impostor_keys, 9, |digest| {
            if let Some(DigestItem::PreRuntime(_, data)) = digest.first_mut() {
                data.clone_from(&claim);
            }
        })?;
        assert!(refused(&prove_without_host_checks(&fixture.epoch, &alone(forged))));
        Ok(())
    }

    #[test]
    fn prover_refuses_a_forged_secondary_remainder() -> Result<(), Box<dyn Error>> {
        let fixture = fixture()?;
        let (header, author) = first_of(&fixture, SlotClaim::SecondaryVrf)?;
        let other = usize::try_from((author + 1) % AUTHORITY_COUNT)?;
        let result = prove_edited(&fixture.epoch, &alone(header), |hints| {
            hints.replace("author_remainders", 31, vec![exponent(other)])
        });
        assert!(refused(&result));
        Ok(())
    }

    #[test]
    fn prover_refuses_a_slot_outside_the_epoch() -> Result<(), Box<dyn Error>> {
        let fixture = fixture()?;
        let later = epoch_from(START_SLOT + 2, &fixture.keys, THRESHOLD);
        let first_two = BabeHeaderRange::new([0x11; 32], fixture.range.headers().get(..1).ok_or("no header")?.to_vec());
        assert!(refused(&prove_without_host_checks(&later, &first_two)));
        Ok(())
    }

    #[test]
    fn prover_refuses_headers_that_do_not_link() -> Result<(), Box<dyn Error>> {
        let fixture = fixture()?;
        let skipping: Vec<AvailHeader> = fixture.range.headers().iter().step_by(2).take(2).cloned().collect();
        assert!(refused(&prove_without_host_checks(&fixture.epoch, &BabeHeaderRange::new([0x11; 32], skipping))));
        Ok(())
    }

    #[test]
    fn prover_refuses_a_header_byte_the_seal_does_not_sign() -> Result<(), Box<dyn Error>> {
        let fixture = fixture()?;
        let (header, _) = first_of(&fixture, SlotClaim::Primary)?;
        // Byte 48 of the header, inside its state root: cell 3's first byte.
        let mut bytes = [exponent(0); 16];
        if let Some(first) = header.encode().get(48..64) {
            for (slot, &byte) in bytes.iter_mut().zip(first) {
                *slot = exponent(usize::from(byte));
            }
        }
        if let Some(first) = bytes.first_mut() {
            *first = exponent(0x99);
        }
        let result = prove_edited(&fixture.epoch, &alone(header), |hints| hints.replace("header_bytes", 3, bytes.to_vec()));
        assert!(refused(&result));
        Ok(())
    }

    #[test]
    fn host_refuses_headers_outside_the_program_layout() -> Result<(), Box<dyn Error>> {
        let fixture = fixture()?;
        let prover = LeanVmBabeProver::new(LOG_INV_RATE)?;
        let (header, author) = first_of(&fixture, SlotClaim::Primary)?;
        let with_consensus = reseal(&header, keys_of(&fixture, author)?, 9, |digest| {
            digest.push(DigestItem::Consensus(BABE_ENGINE_ID, vec![1; 40]));
        })?;
        assert!(matches!(
            prover.prove(&fixture.epoch, &alone(with_consensus)),
            Err(LeanVmHostError::UnsupportedBabeHeader { position: 0, .. })
        ));
        let low = build_range(&fixture.epoch, &fixture.keys, [0x11; 32], 100, &[START_SLOT + 1], &[], &[])?;
        assert!(matches!(
            prover.prove(&fixture.epoch, &low),
            Err(LeanVmHostError::UnsupportedBabeHeader { position: 0, .. })
        ));
        Ok(())
    }
}
