/**
 * OotleSafe Deterministic State Machine & Web Crypto Signer Engine
 *
 * Parity mirror of `engine/src/lib.rs` and `template/src/lib.rs`.
 * Runs identically in modern browsers and Node.js 22+ (ESM, zero dependencies).
 */

const subtle = globalThis.crypto?.subtle;
const encoder = new TextEncoder();

export function bytesToHex(bytes) {
  return Array.from(new Uint8Array(bytes))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

export function hexToBytes(hex) {
  if (typeof hex !== 'string' || hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) {
    throw new Error('Invalid hex string');
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export async function generateSignerKeypair(label, role = 'Co-Signer') {
  if (!subtle) {
    throw new Error('Web Crypto API (crypto.subtle) is unavailable in this context');
  }
  const keyPair = await subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['sign', 'verify']
  );
  const publicJwk = await subtle.exportKey('jwk', keyPair.publicKey);
  const rawPub = await subtle.exportKey('raw', keyPair.publicKey);
  const digest = await subtle.digest('SHA-256', rawPub);
  const fingerprint = bytesToHex(digest).slice(0, 16);
  const id = `badge_${fingerprint}`;
  return {
    id,
    label,
    role,
    fingerprint,
    publicKeyHex: bytesToHex(rawPub),
    publicJwk,
    privateKey: keyPair.privateKey,
    publicKey: keyPair.publicKey,
  };
}

export async function signCanonicalPayload(privateKey, payload) {
  const sigBuf = await subtle.sign(
    { name: 'ECDSA', hash: { name: 'SHA-256' } },
    privateKey,
    encoder.encode(payload)
  );
  return bytesToHex(sigBuf);
}

export async function verifyCanonicalSignature(publicJwk, payload, signatureHex) {
  try {
    const pubKey = await subtle.importKey(
      'jwk',
      publicJwk,
      { name: 'ECDSA', namedCurve: 'P-256' },
      false,
      ['verify']
    );
    const sigBytes = hexToBytes(signatureHex);
    return await subtle.verify(
      { name: 'ECDSA', hash: { name: 'SHA-256' } },
      pubKey,
      sigBytes,
      encoder.encode(payload)
    );
  } catch {
    return false;
  }
}

export async function verifyReceiptBundle(receipt) {
  const errors = [];
  if (!receipt || typeof receipt !== 'object') {
    return { valid: false, verifiedCount: 0, threshold: 0, results: [], errors: ['Receipt is not a valid JSON object'] };
  }
  const { payload, threshold, signatures } = receipt;
  if (typeof payload !== 'string' || !payload.startsWith('OOTLE_SAFE_V1|')) {
    errors.push('Missing or malformed canonical OOTLE_SAFE_V1 payload');
  }
  if (!Number.isInteger(threshold) || threshold < 1) {
    errors.push('Invalid quorum threshold');
  }
  if (!Array.isArray(signatures) || signatures.length === 0) {
    errors.push('No co-signer signatures present in receipt');
  }
  if (errors.length > 0) {
    return { valid: false, verifiedCount: 0, threshold: threshold || 0, results: [], errors };
  }

  const seenSigners = new Set();
  const results = [];
  let verifiedCount = 0;

  for (const sig of signatures) {
    const duplicate = seenSigners.has(sig.signerId);
    seenSigners.add(sig.signerId);
    const cryptoOk = !duplicate && (await verifyCanonicalSignature(sig.publicJwk, payload, sig.signatureHex));
    if (cryptoOk) verifiedCount += 1;
    results.push({
      signerId: sig.signerId,
      label: sig.label || sig.signerId,
      fingerprint: sig.fingerprint || '',
      duplicate,
      valid: cryptoOk,
    });
  }

  const quorumMet = verifiedCount >= threshold;
  if (!quorumMet) {
    errors.push(`Verified signatures (${verifiedCount}) below required threshold (${threshold})`);
  }

  return {
    valid: quorumMet && errors.length === 0,
    verifiedCount,
    threshold,
    results,
    errors,
  };
}

export const ProposalStatus = Object.freeze({
  Pending: 'Pending',
  Ready: 'Ready',
  Executed: 'Executed',
  Cancelled: 'Cancelled',
  Expired: 'Expired',
});

export class TreasuryError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'TreasuryError';
    this.code = code;
  }
}

function validateSignerSet(signers, threshold) {
  if (!Array.isArray(signers) || signers.length === 0) {
    throw new TreasuryError('EmptySignerSet', 'Treasury requires at least one signer');
  }
  const unique = new Set();
  for (const s of signers) {
    if (typeof s !== 'string' || !s.trim()) {
      throw new TreasuryError('UnauthorizedSigner', 'Signer ID must be a non-empty string');
    }
    if (unique.has(s)) {
      throw new TreasuryError('DuplicateSigner', `Duplicate signer detected: ${s}`);
    }
    unique.add(s);
  }
  if (!Number.isInteger(threshold) || threshold < 1 || threshold > unique.size) {
    throw new TreasuryError(
      'InvalidThreshold',
      `Threshold M (${threshold}) must satisfy 1 <= M <= N (${unique.size})`
    );
  }
  return unique;
}

export class OotleSafeEngine {
  constructor({
    name,
    componentAddress,
    resourceAddress = 'resource_0101010101010101010101010101010101010101010101010101010101010101',
    signerBadgeResource = 'resource_b4d6e0000000000000000000000000000000000000000000000000000000safe',
    signers,
    threshold,
    initialDeposit = 0,
    currentEpoch = 142,
    epochSpendCap = null,
  }) {
    if (typeof name !== 'string' || !name.trim()) {
      throw new TreasuryError('EmptyName', 'Treasury name must not be empty');
    }
    this.activeSigners = validateSignerSet(signers, threshold);
    if (initialDeposit < 0 || !Number.isFinite(initialDeposit)) {
      throw new TreasuryError('InvalidAmount', 'Initial deposit must be non-negative');
    }
    if (epochSpendCap !== null && (epochSpendCap <= 0 || !Number.isFinite(epochSpendCap))) {
      throw new TreasuryError('InvalidSpendCap', 'Epoch spend cap must be positive');
    }

    this.name = name.trim();
    this.componentAddress =
      componentAddress ||
      `component_${Math.random().toString(16).slice(2, 10)}${Math.random().toString(16).slice(2, 10)}`;
    this.resourceAddress = resourceAddress;
    this.signerBadgeResource = signerBadgeResource;
    this.threshold = threshold;
    this.vaultBalance = Math.floor(initialDeposit);
    this.currentEpoch = Math.floor(currentEpoch);
    this.nonce = 0;
    this.nextProposalId = 1;
    this.epochSpendCap = epochSpendCap === null ? null : Math.floor(epochSpendCap);
    this.epochSpent = 0;
    this.proposals = new Map();
    this.auditLog = [];
  }

  ensureActiveSigner(signerId) {
    if (!this.activeSigners.has(signerId)) {
      throw new TreasuryError('UnauthorizedSigner', `Signer '${signerId}' is not an active co-signer`);
    }
  }

  deposit(amount) {
    const amt = Math.floor(Number(amount));
    if (!Number.isFinite(amt) || amt <= 0) {
      throw new TreasuryError('InvalidAmount', 'Deposit amount must be a positive integer');
    }
    this.vaultBalance += amt;
    return this.vaultBalance;
  }

  advanceEpoch(newEpoch) {
    const target = Math.floor(Number(newEpoch));
    if (target < this.currentEpoch) {
      throw new TreasuryError('EpochRegression', `Cannot regress epoch from ${this.currentEpoch} to ${target}`);
    }
    if (target > this.currentEpoch) {
      this.currentEpoch = target;
      this.epochSpent = 0;
    }
    let newlyExpired = 0;
    for (const proposal of this.proposals.values()) {
      if (
        (proposal.status === ProposalStatus.Pending || proposal.status === ProposalStatus.Ready) &&
        proposal.expiryEpoch < this.currentEpoch
      ) {
        proposal.status = ProposalStatus.Expired;
        newlyExpired += 1;
      }
    }
    return newlyExpired;
  }

  proposeTransfer(proposer, recipient, amount, memo, expiryEpoch, signatureMeta = null) {
    this.ensureActiveSigner(proposer);
    if (typeof recipient !== 'string' || !recipient.trim()) {
      throw new TreasuryError('InvalidRecipient', 'Recipient Tari address is required');
    }
    const amt = Math.floor(Number(amount));
    if (!Number.isFinite(amt) || amt <= 0) {
      throw new TreasuryError('InvalidAmount', 'Transfer amount must be positive');
    }
    const exp = Math.floor(Number(expiryEpoch));
    if (exp < this.currentEpoch) {
      throw new TreasuryError('InvalidExpiry', `Expiry epoch (${exp}) must be >= current epoch (${this.currentEpoch})`);
    }
    return this.#insertProposal(
      proposer,
      { type: 'Transfer', recipient: recipient.trim(), amount: amt, memo: (memo || '').trim() },
      exp,
      signatureMeta
    );
  }

  proposeSignerChange(proposer, newSigners, newThreshold, memo, expiryEpoch, signatureMeta = null) {
    this.ensureActiveSigner(proposer);
    validateSignerSet(newSigners, newThreshold);
    const exp = Math.floor(Number(expiryEpoch));
    if (exp < this.currentEpoch) {
      throw new TreasuryError('InvalidExpiry', `Expiry epoch (${exp}) must be >= current epoch (${this.currentEpoch})`);
    }
    return this.#insertProposal(
      proposer,
      { type: 'SignerRotation', newSigners: [...newSigners], newThreshold, memo: (memo || '').trim() },
      exp,
      signatureMeta
    );
  }

  attachSignature(proposalId, signerId, signatureMeta) {
    const proposal = this.proposals.get(proposalId);
    if (!proposal) throw new TreasuryError('ProposalNotFound', `Proposal #${proposalId} not found`);
    if (signatureMeta) {
      proposal.signatures.set(signerId, signatureMeta);
    }
  }

  approveProposal(proposalId, signerId, signatureMeta = null) {
    this.ensureActiveSigner(signerId);
    const proposal = this.proposals.get(proposalId);
    if (!proposal) throw new TreasuryError('ProposalNotFound', `Proposal #${proposalId} not found`);

    if (proposal.status === ProposalStatus.Executed) {
      throw new TreasuryError('ProposalAlreadyExecuted', `Proposal #${proposalId} was already executed`);
    }
    if (proposal.status === ProposalStatus.Cancelled) {
      throw new TreasuryError('ProposalCancelled', `Proposal #${proposalId} was cancelled`);
    }
    if (proposal.status === ProposalStatus.Expired || this.currentEpoch > proposal.expiryEpoch) {
      proposal.status = ProposalStatus.Expired;
      throw new TreasuryError('ProposalExpired', `Proposal #${proposalId} expired at epoch ${proposal.expiryEpoch}`);
    }
    if (proposal.approvals.has(signerId)) {
      throw new TreasuryError('DuplicateApproval', `Signer '${signerId}' has already approved proposal #${proposalId}`);
    }

    proposal.approvals.add(signerId);
    if (signatureMeta) {
      proposal.signatures.set(signerId, signatureMeta);
    }

    const validCount = this.effectiveApprovals(proposalId);
    proposal.status = validCount >= this.threshold ? ProposalStatus.Ready : ProposalStatus.Pending;
    return proposal.status;
  }

  revokeApproval(proposalId, signerId) {
    this.ensureActiveSigner(signerId);
    const proposal = this.proposals.get(proposalId);
    if (!proposal) throw new TreasuryError('ProposalNotFound', `Proposal #${proposalId} not found`);

    if (proposal.status === ProposalStatus.Executed) {
      throw new TreasuryError('ProposalAlreadyExecuted', `Proposal #${proposalId} was already executed`);
    }
    if (proposal.status === ProposalStatus.Cancelled) {
      throw new TreasuryError('ProposalCancelled', `Proposal #${proposalId} was cancelled`);
    }
    if (proposal.status === ProposalStatus.Expired || this.currentEpoch > proposal.expiryEpoch) {
      proposal.status = ProposalStatus.Expired;
      throw new TreasuryError('ProposalExpired', `Proposal #${proposalId} expired at epoch ${proposal.expiryEpoch}`);
    }
    if (!proposal.approvals.has(signerId)) {
      throw new TreasuryError('ApprovalNotFound', `Signer '${signerId}' has not approved proposal #${proposalId}`);
    }

    proposal.approvals.delete(signerId);
    proposal.signatures.delete(signerId);

    const validCount = this.effectiveApprovals(proposalId);
    proposal.status = validCount >= this.threshold ? ProposalStatus.Ready : ProposalStatus.Pending;
    return proposal.status;
  }

  cancelProposal(proposalId, caller) {
    this.ensureActiveSigner(caller);
    const proposal = this.proposals.get(proposalId);
    if (!proposal) throw new TreasuryError('ProposalNotFound', `Proposal #${proposalId} not found`);

    if (proposal.status === ProposalStatus.Executed) {
      throw new TreasuryError('ProposalAlreadyExecuted', `Proposal #${proposalId} was already executed`);
    }
    if (proposal.status === ProposalStatus.Cancelled) {
      throw new TreasuryError('ProposalCancelled', `Proposal #${proposalId} is already cancelled`);
    }
    if (proposal.status === ProposalStatus.Expired) {
      throw new TreasuryError('ProposalExpired', `Proposal #${proposalId} is already expired`);
    }
    proposal.status = ProposalStatus.Cancelled;
    return proposal.status;
  }

  executeProposal(proposalId, caller) {
    this.ensureActiveSigner(caller);
    const proposal = this.proposals.get(proposalId);
    if (!proposal) throw new TreasuryError('ProposalNotFound', `Proposal #${proposalId} not found`);

    if (proposal.status === ProposalStatus.Executed) {
      throw new TreasuryError('ProposalAlreadyExecuted', `Replay rejected: proposal #${proposalId} already executed`);
    }
    if (proposal.status === ProposalStatus.Cancelled) {
      throw new TreasuryError('ProposalCancelled', `Proposal #${proposalId} was cancelled`);
    }
    if (proposal.status === ProposalStatus.Expired || this.currentEpoch > proposal.expiryEpoch) {
      proposal.status = ProposalStatus.Expired;
      throw new TreasuryError('ProposalExpired', `Proposal #${proposalId} expired at epoch ${proposal.expiryEpoch}`);
    }

    const validApprovers = [...proposal.approvals].filter((s) => this.activeSigners.has(s));
    if (validApprovers.length < this.threshold) {
      throw new TreasuryError(
        'QuorumNotReached',
        `Quorum not reached: ${validApprovers.length}/${this.threshold} valid active-signer approvals`
      );
    }

    const previousBalance = this.vaultBalance;
    const previousThreshold = this.threshold;
    const previousSigners = [...this.activeSigners];
    let summary = '';
    let amount = 0;
    let recipient = null;

    if (proposal.kind.type === 'Transfer') {
      amount = proposal.kind.amount;
      recipient = proposal.kind.recipient;
      if (this.vaultBalance < amount) {
        throw new TreasuryError(
          'InsufficientBalance',
          `Insufficient vault balance (${this.vaultBalance} XTM) for transfer of ${amount} XTM`
        );
      }
      if (this.epochSpendCap !== null && this.epochSpent + amount > this.epochSpendCap) {
        throw new TreasuryError(
          'SpendCapExceeded',
          `Epoch spend cap (${this.epochSpendCap} XTM) exceeded: spent ${this.epochSpent} + ${amount}`
        );
      }
      this.vaultBalance -= amount;
      this.epochSpent += amount;
      summary = `Transfer ${amount.toLocaleString('en-US')} XTM → ${recipient} (${proposal.kind.memo || 'no memo'})`;
    } else if (proposal.kind.type === 'SignerRotation') {
      const nextSet = validateSignerSet(proposal.kind.newSigners, proposal.kind.newThreshold);
      this.activeSigners = nextSet;
      this.threshold = proposal.kind.newThreshold;
      for (const [id, other] of this.proposals.entries()) {
        if (id !== proposalId && (other.status === ProposalStatus.Pending || other.status === ProposalStatus.Ready)) {
          const validCount = this.effectiveApprovals(id);
          other.status = validCount >= this.threshold ? ProposalStatus.Ready : ProposalStatus.Pending;
        }
      }
      summary = `Rotate quorum ${previousThreshold}-of-${previousSigners.length} → ${this.threshold}-of-${this.activeSigners.size} (${proposal.kind.memo || 'governance'})`;
    }

    this.nonce += 1;
    proposal.status = ProposalStatus.Executed;
    proposal.settledNonce = this.nonce;
    proposal.executedEpoch = this.currentEpoch;

    const payload = this.canonicalPayload(proposalId);
    const sigEntries = validApprovers
      .map((id) => proposal.signatures.get(id))
      .filter(Boolean);

    const manifest = this.buildOotleManifest(proposal, caller);
    const substateDiff = {
      component: this.componentAddress,
      epoch: this.currentEpoch,
      nonce_before: this.nonce - 1,
      nonce_after: this.nonce,
      vault_balance_before: previousBalance,
      vault_balance_after: this.vaultBalance,
      threshold_before: previousThreshold,
      threshold_after: this.threshold,
      proposal_id: proposal.id,
      proposal_status: 'Executed',
      approvers: validApprovers,
    };

    const entry = {
      proposalId: proposal.id,
      nonce: this.nonce,
      epoch: this.currentEpoch,
      executor: caller,
      summary,
      kind: proposal.kind.type,
      amount,
      recipient,
      approvers: validApprovers,
      thresholdAtExecution: previousThreshold,
      payload,
      signatures: sigEntries,
      manifest,
      substateDiff,
      timestampIso: new Date().toISOString(),
    };

    this.auditLog.unshift(entry);
    return entry;
  }

  effectiveApprovals(proposalId) {
    const proposal = this.proposals.get(proposalId);
    if (!proposal) throw new TreasuryError('ProposalNotFound', `Proposal #${proposalId} not found`);
    let count = 0;
    for (const s of proposal.approvals) {
      if (this.activeSigners.has(s)) count += 1;
    }
    return count;
  }

  canonicalPayload(proposalId) {
    const proposal = this.proposals.get(proposalId);
    if (!proposal) throw new TreasuryError('ProposalNotFound', `Proposal #${proposalId} not found`);
    let actionStr;
    if (proposal.kind.type === 'Transfer') {
      actionStr = `TRANSFER|to=${proposal.kind.recipient}|amount=${proposal.kind.amount}|memo=${proposal.kind.memo}`;
    } else {
      actionStr = `ROTATE|threshold=${proposal.kind.newThreshold}|signers=${proposal.kind.newSigners.join(',')}|memo=${proposal.kind.memo}`;
    }
    return `OOTLE_SAFE_V1|treasury=${this.name}|resource=${this.resourceAddress}|proposal_id=${proposal.id}|created_epoch=${proposal.createdEpoch}|expiry_epoch=${proposal.expiryEpoch}|${actionStr}`;
  }

  buildOotleManifest(proposal, executorId) {
    const lines = [
      `// Tari Ootle Transaction Manifest — OotleSafe M-of-N Settlement`,
      `// Treasury: ${this.name} (${this.componentAddress})`,
      `// Proposal #${proposal.id} | Epoch ${this.currentEpoch} | Nonce ${proposal.settledNonce ?? this.nonce + 1}`,
      `use template_ootle_safe as OotleSafe;`,
      ``,
      `let signer_account = var!["executor_account"];`,
      `let treasury = component!["${this.componentAddress}"];`,
      `let signer_proof = signer_account.create_proof_by_non_fungible_ids("${this.signerBadgeResource}", ["${executorId}"]);`,
    ];

    if (proposal.kind.type === 'Transfer') {
      lines.push(
        `let recipient_account = component!["${proposal.kind.recipient}"];`,
        ``,
        `// Atomically verify M-of-N quorum, epoch window, spend cap & withdraw vault Bucket`,
        `let payout_bucket = treasury.execute_proposal(${proposal.id}u64, signer_proof);`,
        `recipient_account.deposit(payout_bucket);`
      );
    } else {
      lines.push(
        ``,
        `// Atomically rotate active signer set & quorum threshold`,
        `treasury.execute_proposal(${proposal.id}u64, signer_proof);`
      );
    }
    lines.push(`drop_all_proofs();`);
    return lines.join('\n');
  }

  #insertProposal(proposer, kind, expiryEpoch, signatureMeta) {
    const id = this.nextProposalId++;
    const approvals = new Set([proposer]);
    const signatures = new Map();
    if (signatureMeta) {
      signatures.set(proposer, signatureMeta);
    }
    const status = this.threshold === 1 ? ProposalStatus.Ready : ProposalStatus.Pending;
    const proposal = {
      id,
      proposer,
      kind,
      approvals,
      signatures,
      createdEpoch: this.currentEpoch,
      expiryEpoch,
      status,
      settledNonce: null,
      executedEpoch: null,
    };
    this.proposals.set(id, proposal);
    return id;
  }
}
