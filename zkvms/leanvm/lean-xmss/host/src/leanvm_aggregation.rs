use crate::leanvm_host_error::LeanVmHostError;
use isa::Stats;
use lean_vm::{AggregateClaims, AggregateProof};
use lean_xmss::{Message, PublicKey};

/// One leanVM aggregate proof, its claims, and the cost of the execution it proves.
#[derive(Clone, Debug)]
pub struct LeanVmAggregation {
    claims: AggregateClaims,
    proof: AggregateProof,
    cycle_count: usize,
    table_heights: Vec<(&'static str, usize)>,
    memory_cell_count: usize,
    committed_word_count: usize,
}

impl LeanVmAggregation {
    pub(crate) fn new(claims: AggregateClaims, proof: AggregateProof, stats: &Stats) -> Self {
        Self {
            claims,
            proof,
            cycle_count: stats.cycles,
            table_heights: Stats::TABLES.into_iter().zip(stats.table_heights).collect(),
            memory_cell_count: stats.memory_used,
            committed_word_count: stats.total_committed,
        }
    }

    /// Decodes the proof from its bytes, as a receiver does, and verifies it against the claims.
    pub fn verify(&self) -> Result<(), LeanVmHostError> {
        let received = AggregateProof::from_bytes(&self.proof_bytes()).ok_or(LeanVmHostError::ProofVerification)?;
        if received.verify(&self.claims) {
            Ok(())
        } else {
            Err(LeanVmHostError::ProofVerification)
        }
    }

    /// Verifies the proof against the claims minus the last one, which a sound proof must refuse.
    #[must_use]
    pub fn verifies_without_last_claim(&self) -> bool {
        let mut fewer_claims = self.claims.clone();
        fewer_claims.lean_xmss.pop();
        self.proof.verify(&fewer_claims)
    }

    #[must_use]
    pub fn proof_bytes(&self) -> Vec<u8> {
        self.proof.to_bytes()
    }

    pub fn claims(&self) -> impl Iterator<Item = (PublicKey, Message)> + '_ {
        self.claims
            .lean_xmss
            .iter()
            .filter_map(|(public_key, message)| PublicKey::from_bytes(&public_key.to_bytes()).ok().map(|public_key| (public_key, *message)))
    }

    #[must_use]
    pub fn cycle_count(&self) -> usize {
        self.cycle_count
    }

    #[must_use]
    pub fn table_heights(&self) -> &[(&'static str, usize)] {
        &self.table_heights
    }

    #[must_use]
    pub fn memory_cell_count(&self) -> usize {
        self.memory_cell_count
    }

    #[must_use]
    pub fn committed_word_count(&self) -> usize {
        self.committed_word_count
    }
}
