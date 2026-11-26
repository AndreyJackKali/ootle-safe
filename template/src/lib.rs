//! OotleSafe — Trustless M-of-N Multisig Treasury Template for Tari Ootle
//!
//! Enables DAOs, Tari mining co-ops, grant councils, and dev teams to custody XTM
//! (or any fungible Tari Ootle resource) inside a component Vault governed by
//! M-of-N threshold badge-proof approvals, epoch-based proposal expiration,
//! optional per-epoch spend caps, and replay-proof monotonic nonces.

use std::collections::{BTreeMap, BTreeSet};
use tari_template_lib::prelude::*;

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub enum ProposalAction {
    Transfer {
        recipient_component: ComponentAddress,
        amount: Amount,
        memo: String,
    },
    RotateSigners {
        new_signers: Vec<NonFungibleId>,
        new_threshold: u32,
        memo: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum ProposalStatus {
    Pending,
    Ready,
    Executed,
    Cancelled,
    Expired,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct Proposal {
    pub id: u64,
    pub proposer: NonFungibleId,
    pub action: ProposalAction,
    pub approvals: BTreeSet<NonFungibleId>,
    pub created_epoch: u64,
    pub expiry_epoch: u64,
    pub status: ProposalStatus,
    pub settled_nonce: Option<u64>,
    pub executed_epoch: Option<u64>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct TreasuryStateSummary {
    pub name: String,
    pub vault_balance: Amount,
    pub threshold: u32,
    pub signer_count: u32,
    pub active_signers: Vec<NonFungibleId>,
    pub nonce: u64,
    pub current_epoch: u64,
    pub epoch_spend_cap: Option<Amount>,
    pub epoch_spent: Amount,
    pub total_proposals: u64,
}

#[template]
mod ootle_safe {
    use super::*;

    pub struct OotleSafe {
        name: String,
        vault: Vault,
        signer_badge_resource: ResourceAddress,
        active_signers: BTreeSet<NonFungibleId>,
        threshold: u32,
        nonce: u64,
        next_proposal_id: u64,
        epoch_spend_cap: Option<Amount>,
        last_spend_epoch: u64,
        epoch_spent: Amount,
        proposals: BTreeMap<u64, Proposal>,
    }

    impl OotleSafe {
        /// Instantiate a new M-of-N multisig treasury component funded with `initial_funds`.
        ///
        /// Each authorized co-signer holds a unique NFT badge from `signer_badge_resource`.
        pub fn create_treasury(
            name: String,
            initial_funds: Bucket,
            signer_badge_resource: ResourceAddress,
            signers: Vec<NonFungibleId>,
            threshold: u32,
            epoch_spend_cap: Option<Amount>,
        ) -> Component<Self> {
            assert!(!name.trim().is_empty(), "Treasury name must not be empty");
            assert!(!signers.is_empty(), "Treasury requires at least one signer");

            let mut unique_signers = BTreeSet::new();
            for signer in signers {
                assert!(
                    unique_signers.insert(signer),
                    "Duplicate signer badge detected in initial signer set"
                );
            }

            assert!(
                threshold >= 1 && (threshold as usize) <= unique_signers.len(),
                "Threshold M must satisfy 1 <= M <= N"
            );

            if let Some(cap) = epoch_spend_cap {
                assert!(cap > Amount::zero(), "Epoch spend cap must be positive");
            }

            let now_epoch = Consensus::current_epoch();
            let vault = Vault::from_bucket(initial_funds);

            Component::new(Self {
                name,
                vault,
                signer_badge_resource,
                active_signers: unique_signers,
                threshold,
                nonce: 0,
                next_proposal_id: 1,
                epoch_spend_cap,
                last_spend_epoch: now_epoch,
                epoch_spent: Amount::zero(),
                proposals: BTreeMap::new(),
            })
            .with_access_rules(ComponentAccessRules::allow_all())
            .create()
        }

        /// Deposit additional funds into the treasury vault.
        pub fn deposit(&mut self, funds: Bucket) {
            assert!(funds.amount() > Amount::zero(), "Deposit must be positive");
            self.vault.deposit(funds);
        }

        /// Submit a new XTM / resource transfer proposal.
        /// The proposing signer automatically casts the 1st approval.
        pub fn propose_transfer(
            &mut self,
            signer_proof: Proof,
            recipient_component: ComponentAddress,
            amount: Amount,
            memo: String,
            expiry_epoch: u64,
        ) -> u64 {
            let signer_id = self.verify_signer_proof(&signer_proof);
            assert!(amount > Amount::zero(), "Transfer amount must be positive");

            let now_epoch = Consensus::current_epoch();
            assert!(
                expiry_epoch >= now_epoch,
                "Proposal expiry epoch must be >= current epoch"
            );

            self.insert_proposal(
                signer_id,
                ProposalAction::Transfer {
                    recipient_component,
                    amount,
                    memo,
                },
                now_epoch,
                expiry_epoch,
            )
        }

        /// Submit a governance proposal to rotate authorized signers and/or threshold M.
        pub fn propose_signer_change(
            &mut self,
            signer_proof: Proof,
            new_signers: Vec<NonFungibleId>,
            new_threshold: u32,
            memo: String,
            expiry_epoch: u64,
        ) -> u64 {
            let signer_id = self.verify_signer_proof(&signer_proof);
            assert!(!new_signers.is_empty(), "Signer set must not be empty");

            let mut dedup = BTreeSet::new();
            for s in &new_signers {
                assert!(dedup.insert(s.clone()), "Duplicate signer in rotation set");
            }
            assert!(
                new_threshold >= 1 && (new_threshold as usize) <= dedup.len(),
                "New threshold M must satisfy 1 <= M <= N"
            );

            let now_epoch = Consensus::current_epoch();
            assert!(
                expiry_epoch >= now_epoch,
                "Proposal expiry epoch must be >= current epoch"
            );

            self.insert_proposal(
                signer_id,
                ProposalAction::RotateSigners {
                    new_signers,
                    new_threshold,
                    memo,
                },
                now_epoch,
                expiry_epoch,
            )
        }

        /// Cast an approval for an active proposal using the caller's signer badge Proof.
        pub fn approve_proposal(&mut self, proposal_id: u64, signer_proof: Proof) -> ProposalStatus {
            let signer_id = self.verify_signer_proof(&signer_proof);
            let now_epoch = Consensus::current_epoch();
            let active_signers = self.active_signers.clone();
            let threshold = self.threshold as usize;

            let proposal = self
                .proposals
                .get_mut(&proposal_id)
                .expect("Proposal not found");

            assert!(
                matches!(proposal.status, ProposalStatus::Pending | ProposalStatus::Ready),
                "Proposal is no longer active"
            );
            assert!(
                now_epoch <= proposal.expiry_epoch,
                "Proposal has expired at epoch {}",
                proposal.expiry_epoch
            );
            assert!(
                proposal.approvals.insert(signer_id),
                "Signer has already approved this proposal"
            );

            let valid_count = proposal
                .approvals
                .iter()
                .filter(|s| active_signers.contains(*s))
                .count();

            if valid_count >= threshold {
                proposal.status = ProposalStatus::Ready;
            }
            proposal.status.clone()
        }

        /// Revoke a previously cast approval before the proposal is executed.
        pub fn revoke_approval(&mut self, proposal_id: u64, signer_proof: Proof) -> ProposalStatus {
            let signer_id = self.verify_signer_proof(&signer_proof);
            let now_epoch = Consensus::current_epoch();
            let active_signers = self.active_signers.clone();
            let threshold = self.threshold as usize;

            let proposal = self
                .proposals
                .get_mut(&proposal_id)
                .expect("Proposal not found");

            assert!(
                matches!(proposal.status, ProposalStatus::Pending | ProposalStatus::Ready),
                "Cannot revoke approval on finalized proposal"
            );
            assert!(
                now_epoch <= proposal.expiry_epoch,
                "Proposal has already expired"
            );
            assert!(
                proposal.approvals.remove(&signer_id),
                "Signer has not approved this proposal"
            );

            let valid_count = proposal
                .approvals
                .iter()
                .filter(|s| active_signers.contains(*s))
                .count();

            proposal.status = if valid_count >= threshold {
                ProposalStatus::Ready
            } else {
                ProposalStatus::Pending
            };
            proposal.status.clone()
        }

        /// Cancel a pending or ready proposal (authorized co-signer only).
        pub fn cancel_proposal(&mut self, proposal_id: u64, signer_proof: Proof) {
            let _signer_id = self.verify_signer_proof(&signer_proof);
            let proposal = self
                .proposals
                .get_mut(&proposal_id)
                .expect("Proposal not found");
            assert!(
                matches!(proposal.status, ProposalStatus::Pending | ProposalStatus::Ready),
                "Only active proposals can be cancelled"
            );
            proposal.status = ProposalStatus::Cancelled;
        }

        /// Atomically execute a proposal once valid active-signer approvals >= M.
        ///
        /// Returns `Some(Bucket)` containing withdrawn funds for `Transfer` proposals
        /// (which the transaction manifest deposits into the recipient account) or
        /// `None` for governance `RotateSigners` proposals.
        pub fn execute_proposal(
            &mut self,
            proposal_id: u64,
            signer_proof: Proof,
        ) -> Option<Bucket> {
            let _caller = self.verify_signer_proof(&signer_proof);
            let now_epoch = Consensus::current_epoch();

            if now_epoch > self.last_spend_epoch {
                self.last_spend_epoch = now_epoch;
                self.epoch_spent = Amount::zero();
            }

            let active_signers = self.active_signers.clone();
            let threshold = self.threshold as usize;

            let proposal = self
                .proposals
                .get(&proposal_id)
                .expect("Proposal not found")
                .clone();

            assert!(
                proposal.status != ProposalStatus::Executed,
                "Replay rejected: proposal already executed"
            );
            assert!(
                proposal.status != ProposalStatus::Cancelled,
                "Proposal was cancelled"
            );
            assert!(
                now_epoch <= proposal.expiry_epoch,
                "Proposal expired at epoch {}",
                proposal.expiry_epoch
            );

            let valid_approvals = proposal
                .approvals
                .iter()
                .filter(|s| active_signers.contains(*s))
                .count();

            assert!(
                valid_approvals >= threshold,
                "Quorum not reached: {}/{} valid approvals",
                valid_approvals,
                threshold
            );

            let withdrawn = match &proposal.action {
                ProposalAction::Transfer { amount, .. } => {
                    assert!(
                        self.vault.balance() >= *amount,
                        "Insufficient vault balance"
                    );
                    if let Some(cap) = self.epoch_spend_cap {
                        assert!(
                            self.epoch_spent + *amount <= cap,
                            "Per-epoch spend cap exceeded"
                        );
                    }
                    self.epoch_spent += *amount;
                    Some(self.vault.withdraw(*amount))
                }
                ProposalAction::RotateSigners {
                    new_signers,
                    new_threshold,
                    ..
                } => {
                    self.active_signers = new_signers.iter().cloned().collect();
                    self.threshold = *new_threshold;
                    None
                }
            };

            self.nonce += 1;
            let settled_nonce = self.nonce;

            if let Some(p) = self.proposals.get_mut(&proposal_id) {
                p.status = ProposalStatus::Executed;
                p.settled_nonce = Some(settled_nonce);
                p.executed_epoch = Some(now_epoch);
            }

            withdrawn
        }

        /// Read-only snapshot of treasury configuration, balance, nonce, and active epoch.
        pub fn get_state(&self) -> TreasuryStateSummary {
            TreasuryStateSummary {
                name: self.name.clone(),
                vault_balance: self.vault.balance(),
                threshold: self.threshold,
                signer_count: self.active_signers.len() as u32,
                active_signers: self.active_signers.iter().cloned().collect(),
                nonce: self.nonce,
                current_epoch: Consensus::current_epoch(),
                epoch_spend_cap: self.epoch_spend_cap,
                epoch_spent: self.epoch_spent,
                total_proposals: self.proposals.len() as u64,
            }
        }

        /// Fetch a specific proposal by ID.
        pub fn get_proposal(&self, proposal_id: u64) -> Option<Proposal> {
            self.proposals.get(&proposal_id).cloned()
        }

        fn insert_proposal(
            &mut self,
            proposer: NonFungibleId,
            action: ProposalAction,
            now_epoch: u64,
            expiry_epoch: u64,
        ) -> u64 {
            let id = self.next_proposal_id;
            self.next_proposal_id += 1;

            let mut approvals = BTreeSet::new();
            approvals.insert(proposer.clone());
            let status = if self.threshold == 1 {
                ProposalStatus::Ready
            } else {
                ProposalStatus::Pending
            };

            self.proposals.insert(
                id,
                Proposal {
                    id,
                    proposer,
                    action,
                    approvals,
                    created_epoch: now_epoch,
                    expiry_epoch,
                    status,
                    settled_nonce: None,
                    executed_epoch: None,
                },
            );
            id
        }

        fn verify_signer_proof(&self, proof: &Proof) -> NonFungibleId {
            proof.assert_resource(self.signer_badge_resource);
            let ids = proof.get_non_fungible_ids();
            assert_eq!(
                ids.len(),
                1,
                "Signer proof must contain exactly one signer badge"
            );
            let badge_id = ids.into_iter().next().unwrap();
            assert!(
                self.active_signers.contains(&badge_id),
                "Signer badge is not an active treasury co-signer"
            );
            badge_id
        }
    }
}
