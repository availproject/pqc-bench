use crate::grandpa_hints::{HintStreams, justification_hints};
use crate::grandpa_program::{JustificationShape, compile_program};
use crate::leanvm_aggregator::{Prover, setup_leanvm};
use crate::leanvm_cells::cell;
use crate::leanvm_host_error::LeanVmHostError;
use isa::{Program, Stats};
use lean_xmss::{AuthoritySet, GrandpaJustification};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};

/// Proves GRANDPA justifications with this repository's leanVM program (`guest/grandpa_justification.py`).
///
/// The proof's public input is the justification's statement digest, `keccak256(set_root ‖ payload)`.
#[derive(Debug)]
pub struct LeanVmGrandpaProver {
    log_inv_rate: usize,
    programs: Mutex<BTreeMap<JustificationShape, Arc<Program>>>,
}

/// One leanVM proof of a GRANDPA justification, its statement digest, and the cost of the execution it proves.
#[derive(Debug)]
pub struct LeanVmGrandpaProof {
    shape: JustificationShape,
    program: Arc<Program>,
    statement_digest: [u8; 32],
    proof: Vec<u8>,
    stats: Stats,
}

impl LeanVmGrandpaProver {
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

    /// Verifies `justification` natively, then proves it. leanVM cannot prove a justification that does not verify.
    pub fn prove(&self, authorities: &AuthoritySet, justification: &GrandpaJustification) -> Result<LeanVmGrandpaProof, LeanVmHostError> {
        justification.verify(authorities).map_err(|source| LeanVmHostError::Justification { source })?;
        let shape = JustificationShape::new(authorities.len(), justification.signers().len())?;
        let hints = justification_hints(authorities, justification)?;
        self.prove_unchecked(shape, &hints, justification.statement_digest(authorities))
    }

    /// Proves the program of `shape` on `hints`, with no native check first: what a dishonest prover can do.
    pub(crate) fn prove_unchecked(
        &self,
        shape: JustificationShape,
        hints: &HintStreams,
        statement_digest: [u8; 32],
    ) -> Result<LeanVmGrandpaProof, LeanVmHostError> {
        let program = self.program(shape)?;
        let (proof, stats) = <Prover as isa::Prover>::prove(&program, &hints.witness(), public_input(&statement_digest), self.log_inv_rate)
            .map_err(|reason| LeanVmHostError::Proving { reason })?;
        Ok(LeanVmGrandpaProof {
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

    fn program(&self, shape: JustificationShape) -> Result<Arc<Program>, LeanVmHostError> {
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
    let (low, high) = statement_digest
        .as_chunks::<16>()
        .0
        .split_first()
        .map_or(([0; 16], [0; 16]), |(low, rest)| (*low, rest.first().copied().unwrap_or_default()));
    [cell(&low), cell(&high)]
}

impl LeanVmGrandpaProof {
    /// Verifies the proof against the statement digest it was made for.
    pub fn verify(&self) -> Result<(), LeanVmHostError> {
        self.verify_statement(self.statement_digest)
    }

    /// Verifies the proof against `statement_digest`, as a verifier that computed it from the set and the precommit does.
    pub fn verify_statement(&self, statement_digest: [u8; 32]) -> Result<(), LeanVmHostError> {
        verifier::verify_execution(self.program.bytecode(), &statement_digest, &self.proof)
            .map(|_| ())
            .map_err(|_| LeanVmHostError::ProofVerification)
    }

    #[must_use]
    pub fn shape(&self) -> JustificationShape {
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
    pub fn table_heights(&self) -> Vec<(&'static str, usize)> {
        Stats::TABLES.into_iter().zip(self.stats.table_heights).collect()
    }

    #[must_use]
    pub fn memory_cell_count(&self) -> usize {
        self.stats.memory_used
    }

    #[must_use]
    pub fn committed_word_count(&self) -> usize {
        self.stats.total_committed
    }
}

#[cfg(test)]
mod tests {
    use super::LeanVmGrandpaProver;
    use crate::grandpa_hints::justification_hints;
    use crate::{JustificationShape, LeanVmHostError};
    use lean_xmss::{AuthoritySet, GrandpaJustification, GrandpaPrecommit, KEY_SEED_BYTE_LENGTH, KeySeed, LeafIndex, Signature, SigningKey};
    use std::error::Error;

    const LOG_INV_RATE: usize = 2;

    fn seed(authority_index: usize) -> Result<KeySeed, Box<dyn Error>> {
        let mut seed = [0; KEY_SEED_BYTE_LENGTH];
        for (slot, byte) in seed.iter_mut().zip(u64::try_from(authority_index)?.to_le_bytes()) {
            *slot = byte;
        }
        Ok(seed)
    }

    /// Keys over leaf indices 0 and 1, so one authority can sign twice without reusing a leaf index.
    fn keys(authority_count: usize) -> Result<Vec<SigningKey>, Box<dyn Error>> {
        (0..authority_count)
            .map(|authority_index| Ok(SigningKey::pruned(&seed(authority_index)?, 0..=1)?))
            .collect()
    }

    fn sign(keys: &[SigningKey], precommit: &GrandpaPrecommit, authority_index: u32, leaf_index: LeafIndex) -> Result<(u32, Signature), Box<dyn Error>> {
        let key = keys.get(usize::try_from(authority_index)?).ok_or("no key at authority index")?;
        Ok((authority_index, key.sign(&precommit.message(), leaf_index)?))
    }

    fn prove_without_host_checks(authorities: &AuthoritySet, justification: &GrandpaJustification) -> Result<(), LeanVmHostError> {
        let shape = JustificationShape::new(authorities.len(), justification.signers().len())?;
        let hints = justification_hints(authorities, justification)?;
        LeanVmGrandpaProver::new(LOG_INV_RATE)?
            .prove_unchecked(shape, &hints, justification.statement_digest(authorities))
            .map(|_| ())
    }

    #[test]
    fn prover_refuses_a_duplicate_signer_in_the_witness() -> Result<(), Box<dyn Error>> {
        let keys = keys(4)?;
        let authorities = AuthoritySet::new(keys.iter().map(SigningKey::public_key).collect());
        let precommit = GrandpaPrecommit::new([0x6f; 32], 1_500_000, 1_000, 1_500);
        let signers = vec![sign(&keys, &precommit, 0, 0)?, sign(&keys, &precommit, 1, 0)?, sign(&keys, &precommit, 1, 1)?];
        let justification = GrandpaJustification::new(precommit, signers);
        assert!(justification.signers().iter().all(|(authority_index, signature)| {
            authorities
                .public_key(usize::try_from(*authority_index).unwrap_or(usize::MAX))
                .is_some_and(|public_key| public_key.verify(&precommit.message(), signature))
        }));
        assert!(matches!(
            prove_without_host_checks(&authorities, &justification),
            Err(LeanVmHostError::Proving { .. })
        ));
        Ok(())
    }

    #[test]
    fn prover_refuses_a_signer_index_past_the_set() -> Result<(), Box<dyn Error>> {
        let keys = keys(5)?;
        let authorities = AuthoritySet::new(keys.iter().take(4).map(SigningKey::public_key).collect());
        let precommit = GrandpaPrecommit::new([0x6f; 32], 1_500_000, 1_000, 1_500);
        let signers = vec![sign(&keys, &precommit, 1, 0)?, sign(&keys, &precommit, 2, 0)?, sign(&keys, &precommit, 4, 0)?];
        let justification = GrandpaJustification::new(precommit, signers);
        assert!(matches!(
            prove_without_host_checks(&authorities, &justification),
            Err(LeanVmHostError::Proving { .. })
        ));
        Ok(())
    }
}
