import assert from 'node:assert/strict';
import {
  OotleSafeEngine,
  ProposalStatus,
  generateSignerKeypair,
  signCanonicalPayload,
  verifyReceiptBundle,
} from '../docs/engine.js';

let passed = 0;
async function test(name, fn) {
  await fn();
  passed += 1;
  console.log(`  PASS  ${name}`);
}

console.log('Running OotleSafe JS Engine Parity & Web Crypto Verification Suite...\n');

await test('1. Rejects invalid threshold (0 and M > N) and duplicate signers', () => {
  assert.throws(
    () => new OotleSafeEngine({ name: 'Bad', signers: ['a', 'b'], threshold: 0 }),
    (err) => err.code === 'InvalidThreshold'
  );
  assert.throws(
    () => new OotleSafeEngine({ name: 'Bad', signers: ['a', 'b'], threshold: 3 }),
    (err) => err.code === 'InvalidThreshold'
  );
  assert.throws(
    () => new OotleSafeEngine({ name: 'Bad', signers: ['a', 'a'], threshold: 1 }),
    (err) => err.code === 'DuplicateSigner'
  );
});

await test('2. Rejects unauthorized proposer and duplicate approvals', () => {
  const t = new OotleSafeEngine({
    name: 'Grants',
    signers: ['alice', 'bob', 'carol'],
    threshold: 2,
    initialDeposit: 100000,
    currentEpoch: 100,
  });
  assert.throws(
    () => t.proposeTransfer('mallory', 'component_x', 500, 'spoof', 110),
    (err) => err.code === 'UnauthorizedSigner'
  );
  const id = t.proposeTransfer('alice', 'component_x', 500, 'legit', 110);
  assert.throws(
    () => t.approveProposal(id, 'alice'),
    (err) => err.code === 'DuplicateApproval'
  );
});

await test('3. Enforces quorum strictly and handles revocation cleanly', () => {
  const t = new OotleSafeEngine({
    name: 'Grants',
    signers: ['alice', 'bob', 'carol'],
    threshold: 2,
    initialDeposit: 100000,
    currentEpoch: 100,
  });
  const id = t.proposeTransfer('alice', 'component_dev', 15000, 'milestone', 110);
  assert.throws(
    () => t.executeProposal(id, 'alice'),
    (err) => err.code === 'QuorumNotReached'
  );
  assert.equal(t.approveProposal(id, 'bob'), ProposalStatus.Ready);
  assert.equal(t.revokeApproval(id, 'bob'), ProposalStatus.Pending);
  assert.equal(t.effectiveApprovals(id), 1);
});

await test('4. Atomic execution updates balance, increments nonce, and blocks replay', () => {
  const t = new OotleSafeEngine({
    name: 'Grants',
    signers: ['alice', 'bob', 'carol'],
    threshold: 2,
    initialDeposit: 250000,
    currentEpoch: 100,
  });
  const id = t.proposeTransfer('alice', 'component_dev', 35000, 'audit', 120);
  t.approveProposal(id, 'carol');
  const receipt = t.executeProposal(id, 'bob');
  assert.equal(receipt.nonce, 1);
  assert.equal(t.vaultBalance, 215000);
  assert.equal(t.nonce, 1);
  assert.match(receipt.manifest, /treasury\.execute_proposal\(1u64, signer_proof\)/);
  assert.throws(
    () => t.executeProposal(id, 'alice'),
    (err) => err.code === 'ProposalAlreadyExecuted'
  );
});

await test('5. Epoch advancement expires stale proposals and resets spend cap', () => {
  const t = new OotleSafeEngine({
    name: 'Grants',
    signers: ['alice', 'bob'],
    threshold: 2,
    initialDeposit: 200000,
    currentEpoch: 100,
    epochSpendCap: 40000,
  });
  const p1 = t.proposeTransfer('alice', 'component_1', 30000, 'first', 105);
  t.approveProposal(p1, 'bob');
  t.executeProposal(p1, 'alice');

  const p2 = t.proposeTransfer('alice', 'component_2', 20000, 'over cap', 101);
  t.approveProposal(p2, 'bob');
  assert.throws(
    () => t.executeProposal(p2, 'alice'),
    (err) => err.code === 'SpendCapExceeded'
  );

  const pShort = t.proposeTransfer('alice', 'component_3', 5000, 'short', 100);
  const expired = t.advanceEpoch(101);
  assert.equal(expired, 1);
  assert.equal(t.proposals.get(pShort).status, ProposalStatus.Expired);
  assert.throws(
    () => t.approveProposal(pShort, 'bob'),
    (err) => err.code === 'ProposalExpired'
  );

  // Spend cap reset on epoch 101 allows p2 to settle
  const r2 = t.executeProposal(p2, 'alice');
  assert.equal(r2.nonce, 2);
  assert.equal(t.vaultBalance, 150000);
});

await test('6. Insufficient balance leaves vault and nonce untouched', () => {
  const t = new OotleSafeEngine({
    name: 'Tiny',
    signers: ['alice', 'bob'],
    threshold: 2,
    initialDeposit: 5000,
    currentEpoch: 100,
  });
  const id = t.proposeTransfer('alice', 'component_dest', 12000, 'too big', 110);
  t.approveProposal(id, 'bob');
  assert.throws(
    () => t.executeProposal(id, 'alice'),
    (err) => err.code === 'InsufficientBalance'
  );
  assert.equal(t.vaultBalance, 5000);
  assert.equal(t.nonce, 0);
});

await test('7. Signer rotation invalidates removed signer approvals on pending proposals', () => {
  const t = new OotleSafeEngine({
    name: 'DAO',
    signers: ['alice', 'bob', 'carol'],
    threshold: 2,
    initialDeposit: 100000,
    currentEpoch: 100,
  });
  const spendId = t.proposeTransfer('alice', 'component_a', 10000, 'grant', 120);
  t.approveProposal(spendId, 'carol');
  assert.equal(t.proposals.get(spendId).status, ProposalStatus.Ready);

  const rotId = t.proposeSignerChange('alice', ['alice', 'bob', 'dave'], 2, 'Replace Carol', 120);
  t.approveProposal(rotId, 'bob');
  t.executeProposal(rotId, 'alice');

  assert.equal(t.proposals.get(spendId).status, ProposalStatus.Pending);
  assert.equal(t.effectiveApprovals(spendId), 1);
  t.approveProposal(spendId, 'dave');
  const receipt = t.executeProposal(spendId, 'dave');
  assert.equal(receipt.nonce, 2);
});

await test('8. Cancellation blocks further approvals and execution', () => {
  const t = new OotleSafeEngine({
    name: 'DAO',
    signers: ['alice', 'bob'],
    threshold: 2,
    initialDeposit: 50000,
    currentEpoch: 100,
  });
  const id = t.proposeTransfer('alice', 'component_a', 5000, 'cancel me', 120);
  t.cancelProposal(id, 'bob');
  assert.throws(() => t.approveProposal(id, 'bob'), (err) => err.code === 'ProposalCancelled');
  assert.throws(() => t.executeProposal(id, 'alice'), (err) => err.code === 'ProposalCancelled');
});

await test('9. Canonical payload matches Rust engine format byte-for-byte', () => {
  const t = new OotleSafeEngine({
    name: 'Tari Core Grants',
    resourceAddress: 'resource_01010101_xtm',
    signers: ['signer_alice', 'signer_bob', 'signer_carol'],
    threshold: 2,
    initialDeposit: 50000,
    currentEpoch: 100,
  });
  const id = t.proposeTransfer('signer_alice', 'component_alpha', 7500, 'audit', 130);
  assert.equal(
    t.canonicalPayload(id),
    'OOTLE_SAFE_V1|treasury=Tari Core Grants|resource=resource_01010101_xtm|proposal_id=1|created_epoch=100|expiry_epoch=130|TRANSFER|to=component_alpha|amount=7500|memo=audit'
  );
});

await test('10. Real Web Crypto ECDSA P-256 co-signer signatures verify and detect tampering', async () => {
  const alice = await generateSignerKeypair('Alice', 'Maintainer');
  const bob = await generateSignerKeypair('Bob', 'Security');
  const carol = await generateSignerKeypair('Carol', 'Steward');

  const t = new OotleSafeEngine({
    name: 'Crypto Treasury',
    signers: [alice.id, bob.id, carol.id],
    threshold: 2,
    initialDeposit: 100000,
    currentEpoch: 142,
  });

  const id = t.proposeTransfer(alice.id, 'component_grant_target', 18500, 'SDK Audit', 150);
  const payload = t.canonicalPayload(id);
  const sigAlice = await signCanonicalPayload(alice.privateKey, payload);
  t.attachSignature(id, alice.id, {
    signerId: alice.id,
    label: alice.label,
    fingerprint: alice.fingerprint,
    publicJwk: alice.publicJwk,
    signatureHex: sigAlice,
  });

  const sigBob = await signCanonicalPayload(bob.privateKey, payload);
  t.approveProposal(id, bob.id, {
    signerId: bob.id,
    label: bob.label,
    fingerprint: bob.fingerprint,
    publicJwk: bob.publicJwk,
    signatureHex: sigBob,
  });

  const entry = t.executeProposal(id, bob.id);
  const receiptBundle = {
    protocol: 'OotleSafe-Receipt-v1',
    treasury: t.name,
    componentAddress: t.componentAddress,
    proposalId: entry.proposalId,
    nonce: entry.nonce,
    epoch: entry.epoch,
    threshold: entry.thresholdAtExecution,
    payload: entry.payload,
    signatures: entry.signatures,
  };

  const validCheck = await verifyReceiptBundle(receiptBundle);
  assert.equal(validCheck.valid, true);
  assert.equal(validCheck.verifiedCount, 2);

  // Tamper 1 digit of the amount in the canonical payload — verification MUST fail!
  const tampered = {
    ...receiptBundle,
    payload: receiptBundle.payload.replace('amount=18500', 'amount=18501'),
  };
  const tamperCheck = await verifyReceiptBundle(tampered);
  assert.equal(tamperCheck.valid, false);
  assert.equal(tamperCheck.verifiedCount, 0);
});

console.log(`\nAll ${passed} OotleSafe JS parity & crypto tests passed!`);
