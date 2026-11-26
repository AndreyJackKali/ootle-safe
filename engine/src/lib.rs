//! OotleSafe Deterministic Core State Machine (Zero External Dependencies)
//!
//! Mirrors the exact transition rules, invariants, and replay/quorum/epoch guards
//! of `template/src/lib.rs` so the core multisig logic can be exhaustively verified
//! via `cargo test` in under 2 seconds with zero external crate compilation overhead.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProposalKind {
    Transfer {
        recipient: String,
        amount: u64,
        memo: String,
    },
    SignerRotation {
        new_signers: Vec<String>,
        new_threshold: u32,
        memo: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProposalStatus {
    Pending,
    Ready,
    Executed,
    Cancelled,
    Expired,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TreasuryError {
    EmptyName,
    EmptySignerSet,
    DuplicateSigner(String),
    InvalidThreshold { threshold: u32, signer_count: usize },
    InvalidAmount,
    InvalidRecipient,
    InvalidSpendCap,
    InvalidExpiry { expiry: u64, current_epoch: u64 },
    EpochRegression { requested: u64, current: u64 },
    UnauthorizedSigner(String),
    ProposalNotFound(u64),
    DuplicateApproval(String),
    ApprovalNotFound(String),
    ProposalAlreadyExecuted(u64),
    ProposalCancelled(u64),
    ProposalExpired { id: u64, expiry_epoch: u64, current_epoch: u64 },
    QuorumNotReached { valid_approvals: usize, required: u32 },
    InsufficientBalance { balance: u64, required: u64 },
    SpendCapExceeded { epoch_spent: u64, requested: u64, cap: u64 },
    BalanceOverflow,
}

impl fmt::Display for TreasuryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}", self)
    }
}

impl std::error::Error for TreasuryError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proposal {
    pub id: u64,
    pub proposer: String,
    pub kind: ProposalKind,
    pub approvals: BTreeSet<String>,
    pub created_epoch: u64,
    pub expiry_epoch: u64,
    pub status: ProposalStatus,
    pub settled_nonce: Option<u64>,
    pub executed_epoch: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEntry {
    pub proposal_id: u64,
    pub nonce: u64,
    pub epoch: u64,
    pub summary: String,
    pub approvers: Vec<String>,
    pub amount: u64,
    pub recipient: Option<String>,
}

#[derive(Debug, Clone)]
pub struct OotleSafeEngine {
    pub name: String,
    pub resource_address: String,
    pub active_signers: BTreeSet<String>,
    pub threshold: u32,
    pub vault_balance: u64,
    pub current_epoch: u64,
    pub nonce: u64,
    pub next_proposal_id: u64,
    pub epoch_spend_cap: Option<u64>,
    pub epoch_spent: u64,
    pub proposals: BTreeMap<u64, Proposal>,
    pub audit_log: Vec<AuditEntry>,
}

impl OotleSafeEngine {
    pub fn new(
        name: impl Into<String>,
        resource_address: impl Into<String>,
        signers: Vec<String>,
        threshold: u32,
        initial_deposit: u64,
        current_epoch: u64,
        epoch_spend_cap: Option<u64>,
    ) -> Result<Self, TreasuryError> {
        let name = name.into();
        if name.trim().is_empty() {
            return Err(TreasuryError::EmptyName);
        }
        let active_signers = validate_signer_set(&signers, threshold)?;
        if let Some(cap) = epoch_spend_cap {
            if cap == 0 {
                return Err(TreasuryError::InvalidSpendCap);
            }
        }

        Ok(Self {
            name,
            resource_address: resource_address.into(),
            active_signers,
            threshold,
            vault_balance: initial_deposit,
            current_epoch,
            nonce: 0,
            next_proposal_id: 1,
            epoch_spend_cap,
            epoch_spent: 0,
            proposals: BTreeMap::new(),
            audit_log: Vec::new(),
        })
    }

    pub fn deposit(&mut self, amount: u64) -> Result<u64, TreasuryError> {
        if amount == 0 {
            return Err(TreasuryError::InvalidAmount);
        }
        self.vault_balance = self
            .vault_balance
            .checked_add(amount)
            .ok_or(TreasuryError::BalanceOverflow)?;
        Ok(self.vault_balance)
    }

    pub fn advance_epoch(&mut self, new_epoch: u64) -> Result<usize, TreasuryError> {
        if new_epoch < self.current_epoch {
            return Err(TreasuryError::EpochRegression {
                requested: new_epoch,
                current: self.current_epoch,
            });
        }
        if new_epoch > self.current_epoch {
            self.current_epoch = new_epoch;
            self.epoch_spent = 0;
        }
        let mut newly_expired = 0;
        for proposal in self.proposals.values_mut() {
            if matches!(proposal.status, ProposalStatus::Pending | ProposalStatus::Ready)
                && proposal.expiry_epoch < self.current_epoch
            {
                proposal.status = ProposalStatus::Expired;
                newly_expired += 1;
            }
        }
        Ok(newly_expired)
    }

    pub fn propose_transfer(
        &mut self,
        proposer: &str,
        recipient: &str,
        amount: u64,
        memo: &str,
        expiry_epoch: u64,
    ) -> Result<u64, TreasuryError> {
        self.ensure_active_signer(proposer)?;
        if recipient.trim().is_empty() {
            return Err(TreasuryError::InvalidRecipient);
        }
        if amount == 0 {
            return Err(TreasuryError::InvalidAmount);
        }
        if expiry_epoch < self.current_epoch {
            return Err(TreasuryError::InvalidExpiry {
                expiry: expiry_epoch,
                current_epoch: self.current_epoch,
            });
        }

        let kind = ProposalKind::Transfer {
            recipient: recipient.to_string(),
            amount,
            memo: memo.to_string(),
        };
        Ok(self.insert_proposal(proposer, kind, expiry_epoch))
    }

    pub fn propose_signer_change(
        &mut self,
        proposer: &str,
        new_signers: Vec<String>,
        new_threshold: u32,
        memo: &str,
        expiry_epoch: u64,
    ) -> Result<u64, TreasuryError> {
        self.ensure_active_signer(proposer)?;
        let _ = validate_signer_set(&new_signers, new_threshold)?;
        if expiry_epoch < self.current_epoch {
            return Err(TreasuryError::InvalidExpiry {
                expiry: expiry_epoch,
                current_epoch: self.current_epoch,
            });
        }

        let kind = ProposalKind::SignerRotation {
            new_signers,
            new_threshold,
            memo: memo.to_string(),
        };
        Ok(self.insert_proposal(proposer, kind, expiry_epoch))
    }

    pub fn approve_proposal(
        &mut self,
        proposal_id: u64,
        signer: &str,
    ) -> Result<ProposalStatus, TreasuryError> {
        self.ensure_active_signer(signer)?;
        let current_epoch = self.current_epoch;
        let threshold = self.threshold as usize;
        let active_signers = self.active_signers.clone();

        let proposal = self
            .proposals
            .get_mut(&proposal_id)
            .ok_or(TreasuryError::ProposalNotFound(proposal_id))?;

        match proposal.status {
            ProposalStatus::Executed => {
                return Err(TreasuryError::ProposalAlreadyExecuted(proposal_id))
            }
            ProposalStatus::Cancelled => return Err(TreasuryError::ProposalCancelled(proposal_id)),
            ProposalStatus::Expired => {
                return Err(TreasuryError::ProposalExpired {
                    id: proposal_id,
                    expiry_epoch: proposal.expiry_epoch,
                    current_epoch,
                })
            }
            ProposalStatus::Pending | ProposalStatus::Ready => {}
        }

        if current_epoch > proposal.expiry_epoch {
            proposal.status = ProposalStatus::Expired;
            return Err(TreasuryError::ProposalExpired {
                id: proposal_id,
                expiry_epoch: proposal.expiry_epoch,
                current_epoch,
            });
        }

        if !proposal.approvals.insert(signer.to_string()) {
            return Err(TreasuryError::DuplicateApproval(signer.to_string()));
        }

        let valid = count_valid_approvals(&proposal.approvals, &active_signers);
        proposal.status = if valid >= threshold {
            ProposalStatus::Ready
        } else {
            ProposalStatus::Pending
        };
        Ok(proposal.status)
    }

    pub fn revoke_approval(
        &mut self,
        proposal_id: u64,
        signer: &str,
    ) -> Result<ProposalStatus, TreasuryError> {
        self.ensure_active_signer(signer)?;
        let current_epoch = self.current_epoch;
        let threshold = self.threshold as usize;
        let active_signers = self.active_signers.clone();

        let proposal = self
            .proposals
            .get_mut(&proposal_id)
            .ok_or(TreasuryError::ProposalNotFound(proposal_id))?;

        match proposal.status {
            ProposalStatus::Executed => {
                return Err(TreasuryError::ProposalAlreadyExecuted(proposal_id))
            }
            ProposalStatus::Cancelled => return Err(TreasuryError::ProposalCancelled(proposal_id)),
            ProposalStatus::Expired => {
                return Err(TreasuryError::ProposalExpired {
                    id: proposal_id,
                    expiry_epoch: proposal.expiry_epoch,
                    current_epoch,
                })
            }
            ProposalStatus::Pending | ProposalStatus::Ready => {}
        }

        if current_epoch > proposal.expiry_epoch {
            proposal.status = ProposalStatus::Expired;
            return Err(TreasuryError::ProposalExpired {
                id: proposal_id,
                expiry_epoch: proposal.expiry_epoch,
                current_epoch,
            });
        }

        if !proposal.approvals.remove(signer) {
            return Err(TreasuryError::ApprovalNotFound(signer.to_string()));
        }

        let valid = count_valid_approvals(&proposal.approvals, &active_signers);
        proposal.status = if valid >= threshold {
            ProposalStatus::Ready
        } else {
            ProposalStatus::Pending
        };
        Ok(proposal.status)
    }

    pub fn cancel_proposal(&mut self, proposal_id: u64, caller: &str) -> Result<(), TreasuryError> {
        self.ensure_active_signer(caller)?;
        let proposal = self
            .proposals
            .get_mut(&proposal_id)
            .ok_or(TreasuryError::ProposalNotFound(proposal_id))?;

        match proposal.status {
            ProposalStatus::Executed => Err(TreasuryError::ProposalAlreadyExecuted(proposal_id)),
            ProposalStatus::Cancelled => Err(TreasuryError::ProposalCancelled(proposal_id)),
            ProposalStatus::Expired => Err(TreasuryError::ProposalExpired {
                id: proposal_id,
                expiry_epoch: proposal.expiry_epoch,
                current_epoch: self.current_epoch,
            }),
            ProposalStatus::Pending | ProposalStatus::Ready => {
                proposal.status = ProposalStatus::Cancelled;
                Ok(())
            }
        }
    }

    pub fn execute_proposal(
        &mut self,
        proposal_id: u64,
        caller: &str,
    ) -> Result<AuditEntry, TreasuryError> {
        self.ensure_active_signer(caller)?;

        let proposal_snapshot = self
            .proposals
            .get(&proposal_id)
            .ok_or(TreasuryError::ProposalNotFound(proposal_id))?
            .clone();

        match proposal_snapshot.status {
            ProposalStatus::Executed => {
                return Err(TreasuryError::ProposalAlreadyExecuted(proposal_id))
            }
            ProposalStatus::Cancelled => return Err(TreasuryError::ProposalCancelled(proposal_id)),
            ProposalStatus::Expired => {
                return Err(TreasuryError::ProposalExpired {
                    id: proposal_id,
                    expiry_epoch: proposal_snapshot.expiry_epoch,
                    current_epoch: self.current_epoch,
                })
            }
            ProposalStatus::Pending | ProposalStatus::Ready => {}
        }

        if self.current_epoch > proposal_snapshot.expiry_epoch {
            if let Some(p) = self.proposals.get_mut(&proposal_id) {
                p.status = ProposalStatus::Expired;
            }
            return Err(TreasuryError::ProposalExpired {
                id: proposal_id,
                expiry_epoch: proposal_snapshot.expiry_epoch,
                current_epoch: self.current_epoch,
            });
        }

        let valid_approvers: Vec<String> = proposal_snapshot
            .approvals
            .iter()
            .filter(|s| self.active_signers.contains(*s))
            .cloned()
            .collect();

        if valid_approvers.len() < self.threshold as usize {
            return Err(TreasuryError::QuorumNotReached {
                valid_approvals: valid_approvers.len(),
                required: self.threshold,
            });
        }

        let (summary, amount, recipient) = match &proposal_snapshot.kind {
            ProposalKind::Transfer {
                recipient,
                amount,
                memo,
            } => {
                if self.vault_balance < *amount {
                    return Err(TreasuryError::InsufficientBalance {
                        balance: self.vault_balance,
                        required: *amount,
                    });
                }
                if let Some(cap) = self.epoch_spend_cap {
                    let next_spent = self
                        .epoch_spent
                        .checked_add(*amount)
                        .ok_or(TreasuryError::BalanceOverflow)?;
                    if next_spent > cap {
                        return Err(TreasuryError::SpendCapExceeded {
                            epoch_spent: self.epoch_spent,
                            requested: *amount,
                            cap,
                        });
                    }
                    self.epoch_spent = next_spent;
                }
                self.vault_balance -= *amount;
                (
                    format!("Transfer {} XTM to {} ({})", amount, recipient, memo),
                    *amount,
                    Some(recipient.clone()),
                )
            }
            ProposalKind::SignerRotation {
                new_signers,
                new_threshold,
                memo,
            } => {
                let validated = validate_signer_set(new_signers, *new_threshold)?;
                self.active_signers = validated;
                self.threshold = *new_threshold;
                // Re-evaluate active proposals after quorum/signer rotation
                let active = self.active_signers.clone();
                let req = self.threshold as usize;
                for (id, prop) in self.proposals.iter_mut() {
                    if *id != proposal_id
                        && matches!(prop.status, ProposalStatus::Pending | ProposalStatus::Ready)
                    {
                        let count = count_valid_approvals(&prop.approvals, &active);
                        prop.status = if count >= req {
                            ProposalStatus::Ready
                        } else {
                            ProposalStatus::Pending
                        };
                    }
                }
                (
                    format!(
                        "Rotate signers to {}-of-{} ({})",
                        new_threshold,
                        new_signers.len(),
                        memo
                    ),
                    0,
                    None,
                )
            }
        };

        self.nonce += 1;
        let settled_nonce = self.nonce;

        if let Some(p) = self.proposals.get_mut(&proposal_id) {
            p.status = ProposalStatus::Executed;
            p.settled_nonce = Some(settled_nonce);
            p.executed_epoch = Some(self.current_epoch);
        }

        let entry = AuditEntry {
            proposal_id,
            nonce: settled_nonce,
            epoch: self.current_epoch,
            summary,
            approvers: valid_approvers,
            amount,
            recipient,
        };
        self.audit_log.push(entry.clone());
        Ok(entry)
    }

    pub fn effective_approvals(&self, proposal_id: u64) -> Result<usize, TreasuryError> {
        let proposal = self
            .proposals
            .get(&proposal_id)
            .ok_or(TreasuryError::ProposalNotFound(proposal_id))?;
        Ok(count_valid_approvals(&proposal.approvals, &self.active_signers))
    }

    pub fn canonical_payload(&self, proposal_id: u64) -> Result<String, TreasuryError> {
        let proposal = self
            .proposals
            .get(&proposal_id)
            .ok_or(TreasuryError::ProposalNotFound(proposal_id))?;
        let action_str = match &proposal.kind {
            ProposalKind::Transfer {
                recipient,
                amount,
                memo,
            } => format!("TRANSFER|to={}|amount={}|memo={}", recipient, amount, memo),
            ProposalKind::SignerRotation {
                new_signers,
                new_threshold,
                memo,
            } => format!(
                "ROTATE|threshold={}|signers={}|memo={}",
                new_threshold,
                new_signers.join(","),
                memo
            ),
        };
        Ok(format!(
            "OOTLE_SAFE_V1|treasury={}|resource={}|proposal_id={}|created_epoch={}|expiry_epoch={}|{}",
            self.name,
            self.resource_address,
            proposal.id,
            proposal.created_epoch,
            proposal.expiry_epoch,
            action_str
        ))
    }

    fn ensure_active_signer(&self, signer: &str) -> Result<(), TreasuryError> {
        if self.active_signers.contains(signer) {
            Ok(())
        } else {
            Err(TreasuryError::UnauthorizedSigner(signer.to_string()))
        }
    }

    fn insert_proposal(&mut self, proposer: &str, kind: ProposalKind, expiry_epoch: u64) -> u64 {
        let id = self.next_proposal_id;
        self.next_proposal_id += 1;

        let mut approvals = BTreeSet::new();
        approvals.insert(proposer.to_string());
        let status = if self.threshold == 1 {
            ProposalStatus::Ready
        } else {
            ProposalStatus::Pending
        };

        self.proposals.insert(
            id,
            Proposal {
                id,
                proposer: proposer.to_string(),
                kind,
                approvals,
                created_epoch: self.current_epoch,
                expiry_epoch,
                status,
                settled_nonce: None,
                executed_epoch: None,
            },
        );
        id
    }
}

fn validate_signer_set(
    signers: &[String],
    threshold: u32,
) -> Result<BTreeSet<String>, TreasuryError> {
    if signers.is_empty() {
        return Err(TreasuryError::EmptySignerSet);
    }
    let mut unique = BTreeSet::new();
    for s in signers {
        if s.trim().is_empty() {
            return Err(TreasuryError::UnauthorizedSigner(s.clone()));
        }
        if !unique.insert(s.clone()) {
            return Err(TreasuryError::DuplicateSigner(s.clone()));
        }
    }
    if threshold == 0 || (threshold as usize) > unique.len() {
        return Err(TreasuryError::InvalidThreshold {
            threshold,
            signer_count: unique.len(),
        });
    }
    Ok(unique)
}

fn count_valid_approvals(approvals: &BTreeSet<String>, active: &BTreeSet<String>) -> usize {
    approvals.iter().filter(|s| active.contains(*s)).count()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_signers() -> Vec<String> {
        vec![
            "signer_alice".to_string(),
            "signer_bob".to_string(),
            "signer_carol".to_string(),
        ]
    }

    fn make_treasury(threshold: u32, balance: u64, cap: Option<u64>) -> OotleSafeEngine {
        OotleSafeEngine::new(
            "Tari Core Grants",
            "resource_01010101_xtm",
            sample_signers(),
            threshold,
            balance,
            100,
            cap,
        )
        .expect("valid treasury")
    }

    #[test]
    fn rejects_zero_threshold() {
        let err = OotleSafeEngine::new(
            "Zero",
            "resource_xtm",
            sample_signers(),
            0,
            10_000,
            100,
            None,
        )
        .unwrap_err();
        assert_eq!(
            err,
            TreasuryError::InvalidThreshold {
                threshold: 0,
                signer_count: 3
            }
        );
    }

    #[test]
    fn rejects_threshold_exceeding_signers() {
        let err = OotleSafeEngine::new(
            "TooHigh",
            "resource_xtm",
            sample_signers(),
            4,
            10_000,
            100,
            None,
        )
        .unwrap_err();
        assert_eq!(
            err,
            TreasuryError::InvalidThreshold {
                threshold: 4,
                signer_count: 3
            }
        );
    }

    #[test]
    fn rejects_duplicate_signers_on_creation() {
        let err = OotleSafeEngine::new(
            "Dup",
            "resource_xtm",
            vec!["alice".into(), "bob".into(), "alice".into()],
            2,
            5_000,
            100,
            None,
        )
        .unwrap_err();
        assert_eq!(err, TreasuryError::DuplicateSigner("alice".into()));
    }

    #[test]
    fn rejects_unauthorized_proposer_and_approver() {
        let mut t = make_treasury(2, 100_000, None);
        assert_eq!(
            t.propose_transfer("mallory", "tari_dest", 500, "hack", 110)
                .unwrap_err(),
            TreasuryError::UnauthorizedSigner("mallory".into())
        );
        let id = t
            .propose_transfer("signer_alice", "tari_dest", 500, "grant", 110)
            .unwrap();
        assert_eq!(
            t.approve_proposal(id, "mallory").unwrap_err(),
            TreasuryError::UnauthorizedSigner("mallory".into())
        );
    }

    #[test]
    fn rejects_duplicate_approval_from_same_signer() {
        let mut t = make_treasury(2, 100_000, None);
        let id = t
            .propose_transfer("signer_alice", "tari_dest", 1_000, "audit", 120)
            .unwrap();
        assert_eq!(
            t.approve_proposal(id, "signer_alice").unwrap_err(),
            TreasuryError::DuplicateApproval("signer_alice".into())
        );
    }

    #[test]
    fn revoke_approval_drops_ready_back_to_pending() {
        let mut t = make_treasury(2, 100_000, None);
        let id = t
            .propose_transfer("signer_alice", "tari_dest", 2_500, "bounty", 120)
            .unwrap();
        assert_eq!(t.approve_proposal(id, "signer_bob").unwrap(), ProposalStatus::Ready);
        assert_eq!(
            t.revoke_approval(id, "signer_bob").unwrap(),
            ProposalStatus::Pending
        );
        assert_eq!(t.effective_approvals(id).unwrap(), 1);
    }

    #[test]
    fn execution_fails_below_quorum() {
        let mut t = make_treasury(2, 100_000, None);
        let id = t
            .propose_transfer("signer_alice", "tari_dest", 5_000, "ops", 120)
            .unwrap();
        assert_eq!(
            t.execute_proposal(id, "signer_alice").unwrap_err(),
            TreasuryError::QuorumNotReached {
                valid_approvals: 1,
                required: 2
            }
        );
        assert_eq!(t.vault_balance, 100_000);
        assert_eq!(t.nonce, 0);
    }

    #[test]
    fn exact_quorum_atomic_transfer_succeeds_and_updates_nonce() {
        let mut t = make_treasury(2, 250_000, None);
        let id = t
            .propose_transfer("signer_alice", "component_dev_guild", 35_000, "Q4 grant", 120)
            .unwrap();
        assert_eq!(t.approve_proposal(id, "signer_carol").unwrap(), ProposalStatus::Ready);
        let receipt = t.execute_proposal(id, "signer_bob").unwrap();
        assert_eq!(receipt.nonce, 1);
        assert_eq!(receipt.amount, 35_000);
        assert_eq!(t.vault_balance, 215_000);
        assert_eq!(t.nonce, 1);
        assert_eq!(t.proposals[&id].status, ProposalStatus::Executed);
        assert_eq!(t.audit_log.len(), 1);
    }

    #[test]
    fn replay_execution_fails_after_settlement() {
        let mut t = make_treasury(2, 100_000, None);
        let id = t
            .propose_transfer("signer_alice", "tari_dest", 10_000, "payout", 120)
            .unwrap();
        t.approve_proposal(id, "signer_bob").unwrap();
        t.execute_proposal(id, "signer_alice").unwrap();
        assert_eq!(
            t.execute_proposal(id, "signer_bob").unwrap_err(),
            TreasuryError::ProposalAlreadyExecuted(id)
        );
        assert_eq!(t.vault_balance, 90_000);
        assert_eq!(t.nonce, 1);
    }

    #[test]
    fn expired_proposal_cannot_be_approved_or_executed() {
        let mut t = make_treasury(2, 100_000, None);
        let id = t
            .propose_transfer("signer_alice", "tari_dest", 4_000, "short window", 105)
            .unwrap();
        let expired = t.advance_epoch(106).unwrap();
        assert_eq!(expired, 1);
        assert_eq!(t.proposals[&id].status, ProposalStatus::Expired);
        assert!(matches!(
            t.approve_proposal(id, "signer_bob"),
            Err(TreasuryError::ProposalExpired { .. })
        ));
        assert!(matches!(
            t.execute_proposal(id, "signer_alice"),
            Err(TreasuryError::ProposalExpired { .. })
        ));
    }

    #[test]
    fn insufficient_vault_balance_prevents_execution_without_mutating_state() {
        let mut t = make_treasury(2, 10_000, None);
        let id = t
            .propose_transfer("signer_alice", "tari_dest", 25_000, "too large", 120)
            .unwrap();
        t.approve_proposal(id, "signer_bob").unwrap();
        assert_eq!(
            t.execute_proposal(id, "signer_alice").unwrap_err(),
            TreasuryError::InsufficientBalance {
                balance: 10_000,
                required: 25_000
            }
        );
        assert_eq!(t.vault_balance, 10_000);
        assert_eq!(t.nonce, 0);
        assert_eq!(t.proposals[&id].status, ProposalStatus::Ready);
    }

    #[test]
    fn epoch_spend_cap_enforced_and_resets_on_new_epoch() {
        let mut t = make_treasury(2, 200_000, Some(50_000));
        let p1 = t
            .propose_transfer("signer_alice", "dest_1", 30_000, "first", 120)
            .unwrap();
        t.approve_proposal(p1, "signer_bob").unwrap();
        t.execute_proposal(p1, "signer_alice").unwrap();

        let p2 = t
            .propose_transfer("signer_alice", "dest_2", 25_000, "exceeds cap", 120)
            .unwrap();
        t.approve_proposal(p2, "signer_bob").unwrap();
        assert_eq!(
            t.execute_proposal(p2, "signer_alice").unwrap_err(),
            TreasuryError::SpendCapExceeded {
                epoch_spent: 30_000,
                requested: 25_000,
                cap: 50_000
            }
        );

        t.advance_epoch(101).unwrap();
        let receipt = t.execute_proposal(p2, "signer_alice").unwrap();
        assert_eq!(receipt.nonce, 2);
        assert_eq!(t.vault_balance, 145_000);
    }

    #[test]
    fn signer_rotation_updates_quorum_and_invalidates_removed_signer_approvals() {
        let mut t = make_treasury(2, 100_000, None);
        // Spend proposal approved by alice + carol
        let spend_id = t
            .propose_transfer("signer_alice", "dest_a", 15_000, "pending grant", 120)
            .unwrap();
        t.approve_proposal(spend_id, "signer_carol").unwrap();
        assert_eq!(t.proposals[&spend_id].status, ProposalStatus::Ready);

        // Rotate carol out and replace with dave (still 2-of-3)
        let rot_id = t
            .propose_signer_change(
                "signer_alice",
                vec![
                    "signer_alice".into(),
                    "signer_bob".into(),
                    "signer_dave".into(),
                ],
                2,
                "Rotate Carol -> Dave",
                120,
            )
            .unwrap();
        t.approve_proposal(rot_id, "signer_bob").unwrap();
        t.execute_proposal(rot_id, "signer_alice").unwrap();

        // Carol's approval on spend_id no longer counts toward active quorum!
        assert_eq!(t.proposals[&spend_id].status, ProposalStatus::Pending);
        assert_eq!(t.effective_approvals(spend_id).unwrap(), 1);
        assert!(matches!(
            t.execute_proposal(spend_id, "signer_alice"),
            Err(TreasuryError::QuorumNotReached {
                valid_approvals: 1,
                required: 2
            })
        ));
        // Dave can now co-sign and settle it
        t.approve_proposal(spend_id, "signer_dave").unwrap();
        let settled = t.execute_proposal(spend_id, "signer_dave").unwrap();
        assert_eq!(settled.nonce, 2);
        assert_eq!(t.vault_balance, 85_000);
    }

    #[test]
    fn cancel_proposal_prevents_approval_and_execution() {
        let mut t = make_treasury(2, 100_000, None);
        let id = t
            .propose_transfer("signer_alice", "dest_x", 5_000, "mistake", 120)
            .unwrap();
        t.cancel_proposal(id, "signer_bob").unwrap();
        assert_eq!(
            t.approve_proposal(id, "signer_carol").unwrap_err(),
            TreasuryError::ProposalCancelled(id)
        );
        assert_eq!(
            t.execute_proposal(id, "signer_alice").unwrap_err(),
            TreasuryError::ProposalCancelled(id)
        );
    }

    #[test]
    fn concurrent_proposals_settle_independently_with_monotonic_nonces() {
        let mut t = make_treasury(2, 100_000, None);
        let p1 = t
            .propose_transfer("signer_alice", "dest_1", 10_000, "first", 120)
            .unwrap();
        let p2 = t
            .propose_transfer("signer_bob", "dest_2", 20_000, "second", 120)
            .unwrap();
        t.approve_proposal(p2, "signer_carol").unwrap();
        t.approve_proposal(p1, "signer_bob").unwrap();

        let r2 = t.execute_proposal(p2, "signer_carol").unwrap();
        let r1 = t.execute_proposal(p1, "signer_alice").unwrap();
        assert_eq!(r2.nonce, 1);
        assert_eq!(r1.nonce, 2);
        assert_eq!(t.vault_balance, 70_000);
    }

    #[test]
    fn deposit_increases_balance_and_rejects_zero() {
        let mut t = make_treasury(2, 1_000, None);
        assert_eq!(t.deposit(0).unwrap_err(), TreasuryError::InvalidAmount);
        assert_eq!(t.deposit(9_000).unwrap(), 10_000);
    }

    #[test]
    fn one_of_n_threshold_is_immediately_ready() {
        let mut t = make_treasury(1, 50_000, None);
        let id = t
            .propose_transfer("signer_alice", "dest_fast", 2_000, "hot ops", 120)
            .unwrap();
        assert_eq!(t.proposals[&id].status, ProposalStatus::Ready);
        let receipt = t.execute_proposal(id, "signer_alice").unwrap();
        assert_eq!(receipt.nonce, 1);
        assert_eq!(t.vault_balance, 48_000);
    }

    #[test]
    fn canonical_payload_is_deterministic() {
        let mut t = make_treasury(2, 50_000, None);
        let id = t
            .propose_transfer("signer_alice", "component_alpha", 7_500, "audit", 130)
            .unwrap();
        let p1 = t.canonical_payload(id).unwrap();
        let p2 = t.canonical_payload(id).unwrap();
        assert_eq!(p1, p2);
        assert!(p1.contains("OOTLE_SAFE_V1|treasury=Tari Core Grants|"));
        assert!(p1.contains("TRANSFER|to=component_alpha|amount=7500|memo=audit"));
    }
}
