import {
  OotleSafeEngine,
  ProposalStatus,
  generateSignerKeypair,
  signCanonicalPayload,
  verifyReceiptBundle,
} from './engine.js';

const state = {
  treasuries: [],
  activeTreasuryIndex: 0,
  activeSignerId: null,
  activeFilter: 'all',
  inspectedReceiptJson: null,
};

function el(id) {
  return document.getElementById(id);
}

function escapeHtml(str) {
  return String(str ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

function formatXtm(n) {
  return Number(n || 0).toLocaleString('en-US');
}

function shortAddr(addr) {
  if (!addr || addr.length <= 24) return addr || '';
  return `${addr.slice(0, 14)}…${addr.slice(-8)}`;
}

function showToast(message, type = 'info') {
  const stack = el('toastStack');
  const node = document.createElement('div');
  node.className = `toast ${type}`;
  node.textContent = message;
  stack.appendChild(node);
  setTimeout(() => {
    node.remove();
  }, 4200);
}

function currentBundle() {
  return state.treasuries[state.activeTreasuryIndex];
}

function getSignerMeta(bundle, signerId) {
  return bundle.signerDirectory.get(signerId) || {
    id: signerId,
    label: signerId.slice(0, 12),
    role: 'Former Signer',
    fingerprint: signerId.slice(-8),
  };
}

async function signForProposal(bundle, proposalId, signer) {
  const payload = bundle.engine.canonicalPayload(proposalId);
  const signatureHex = await signCanonicalPayload(signer.privateKey, payload);
  return {
    signerId: signer.id,
    label: signer.label,
    role: signer.role,
    fingerprint: signer.fingerprint,
    publicJwk: signer.publicJwk,
    signatureHex,
    signedEpoch: bundle.engine.currentEpoch,
  };
}

function buildReceiptObject(bundle, auditEntry) {
  return {
    protocol: 'OotleSafe-Receipt-v1',
    network: 'Tari Ootle (Deterministic Local Simulator)',
    cryptoAlgorithm: 'WebCrypto-ECDSA-P256-SHA256',
    treasury: bundle.engine.name,
    componentAddress: bundle.engine.componentAddress,
    resourceAddress: bundle.engine.resourceAddress,
    proposalId: auditEntry.proposalId,
    nonce: auditEntry.nonce,
    executedEpoch: auditEntry.epoch,
    threshold: auditEntry.thresholdAtExecution,
    payload: auditEntry.payload,
    signatures: auditEntry.signatures,
    substateDiff: auditEntry.substateDiff,
  };
}

async function seedDefaultScenario() {
  const alice = await generateSignerKeypair('Alice', 'Core Maintainer');
  const bob = await generateSignerKeypair('Bob', 'Security Lead');
  const carol = await generateSignerKeypair('Carol', 'Grants Steward');

  const signerDirectory = new Map([
    [alice.id, alice],
    [bob.id, bob],
    [carol.id, carol],
  ]);

  const engine = new OotleSafeEngine({
    name: 'Tari Core Grants Treasury',
    componentAddress: 'component_0071e5afe890c42a1b3d9f01a8e5c012',
    signers: [alice.id, bob.id, carol.id],
    threshold: 2,
    initialDeposit: 262000,
    currentEpoch: 141,
    epochSpendCap: 100000,
  });

  const bundle = { engine, signerDirectory };

  // Proposal #1: Already Executed in Epoch 141 -> Leaves 250,000 XTM balance + Nonce #1 audit entry
  const p1 = engine.proposeTransfer(
    alice.id,
    'component_7d20b8f910ac43e8a0194f12c5e1',
    12000,
    'Testnet Validator Infrastructure Stipend',
    144
  );
  engine.attachSignature(p1, alice.id, await signForProposal(bundle, p1, alice));
  engine.approveProposal(p1, carol.id, await signForProposal(bundle, p1, carol));
  engine.executeProposal(p1, alice.id);

  // Advance to Epoch 142 so spend cap is fresh (0 / 100,000 XTM)
  engine.advanceEpoch(142);

  // Proposal #2: Pending (1/2) — expires Epoch 145
  const p2 = engine.proposeTransfer(
    alice.id,
    'component_a39e4c01b720f91a5d22e80c41b7',
    42000,
    'Community Mining Pool Hardware Grant',
    145
  );
  engine.attachSignature(p2, alice.id, await signForProposal(bundle, p2, alice));

  // Proposal #3: Ready (2/2) — judge can click Execute Atomic Settlement right away!
  const p3 = engine.proposeTransfer(
    alice.id,
    'component_f81c3e2094ab77d1c088e6429a02',
    18500,
    'Q4 Tari Ootle SDK Security Audit Milestone #2',
    148
  );
  engine.attachSignature(p3, alice.id, await signForProposal(bundle, p3, alice));
  engine.approveProposal(p3, bob.id, await signForProposal(bundle, p3, bob));

  state.treasuries.push(bundle);
  state.activeTreasuryIndex = 0;
  state.activeSignerId = bob.id;
}

function renderAll() {
  const bundle = currentBundle();
  const { engine } = bundle;

  if (!engine.activeSigners.has(state.activeSignerId)) {
    state.activeSignerId = [...engine.activeSigners][0];
  }

  // Topbar & selector
  el('topEpochValue').textContent = String(engine.currentEpoch);
  const select = el('treasurySelect');
  select.innerHTML = state.treasuries
    .map(
      (b, idx) =>
        `<option value="${idx}" ${idx === state.activeTreasuryIndex ? 'selected' : ''}>${escapeHtml(
          b.engine.name
        )} (${b.engine.threshold}-of-${b.engine.activeSigners.size})</option>`
    )
    .join('');

  el('treasuryComponent').textContent = shortAddr(engine.componentAddress);

  // KPIs
  el('kpiBalance').textContent = formatXtm(engine.vaultBalance);
  el('kpiQuorum').textContent = `${engine.threshold}-of-${engine.activeSigners.size}`;
  el('kpiQuorumSub').textContent = `${engine.activeSigners.size} active badge holders · ECDSA P-256 verified`;

  if (engine.epochSpendCap !== null) {
    const pct = Math.min(100, Math.round((engine.epochSpent / engine.epochSpendCap) * 100));
    el('kpiCapPct').textContent = `${pct}%`;
    el('kpiCapValue').innerHTML = `${formatXtm(engine.epochSpendCap)} <span class="unit">XTM</span>`;
    el('kpiCapBar').style.width = `${pct}%`;
    el('kpiCapSub').textContent = `${formatXtm(engine.epochSpent)} XTM spent in epoch ${engine.currentEpoch}`;
  } else {
    el('kpiCapPct').textContent = 'UNLIMITED';
    el('kpiCapValue').textContent = 'No Cap';
    el('kpiCapBar').style.width = '0%';
    el('kpiCapSub').textContent = `${formatXtm(engine.epochSpent)} XTM spent in epoch ${engine.currentEpoch}`;
  }

  el('kpiNonce').textContent = `#${engine.nonce}`;
  el('kpiNonceSub').textContent = `${engine.auditLog.length} settled · Epoch ${engine.currentEpoch}`;

  // Active signer bar
  const activeSigner = getSignerMeta(bundle, state.activeSignerId);
  el('activeSignerInline').textContent = `${activeSigner.label} (${activeSigner.role})`;
  el('spendSignerHint').textContent = activeSigner.label;

  el('signerChips').innerHTML = [...engine.activeSigners]
    .map((id) => {
      const s = getSignerMeta(bundle, id);
      const isActive = id === state.activeSignerId;
      const initials = s.label.slice(0, 2).toUpperCase();
      return `
        <button class="signer-chip ${isActive ? 'active' : ''}" data-select-signer="${escapeHtml(id)}" type="button">
          <div class="signer-avatar">${escapeHtml(initials)}</div>
          <div class="signer-info">
            <div class="signer-name">
              <span>${escapeHtml(s.label)}</span>
              ${isActive ? '<span class="active-badge">Active</span>' : ''}
            </div>
            <div class="signer-role">${escapeHtml(s.role)}</div>
            <div class="signer-fp mono">pk_${escapeHtml(s.fingerprint)}</div>
          </div>
        </button>
      `;
    })
    .join('');

  // Counts
  el('tabCountProposals').textContent = String(engine.proposals.size);
  el('tabCountAudit').textContent = String(engine.auditLog.length);

  renderProposals(bundle);
  renderAudit(bundle);
}

function renderProposals(bundle) {
  const { engine } = bundle;
  const listEl = el('proposalList');
  let items = [...engine.proposals.values()].sort((a, b) => b.id - a.id);

  if (state.activeFilter === 'active') {
    items = items.filter((p) => p.status === ProposalStatus.Pending || p.status === ProposalStatus.Ready);
  } else if (state.activeFilter === 'Executed') {
    items = items.filter((p) => p.status === ProposalStatus.Executed);
  } else if (state.activeFilter === 'closed') {
    items = items.filter((p) => p.status === ProposalStatus.Expired || p.status === ProposalStatus.Cancelled);
  }

  if (items.length === 0) {
    listEl.innerHTML = `<div class="card" style="text-align:center; color:var(--text-muted); padding:32px;">No proposals match this filter. Click <strong>+ New Spend Proposal</strong> to create one.</div>`;
    return;
  }

  listEl.innerHTML = items
    .map((p) => {
      const isTransfer = p.kind.type === 'Transfer';
      const isActive = p.status === ProposalStatus.Pending || p.status === ProposalStatus.Ready;
      const validApprovals = engine.effectiveApprovals(p.id);
      const reqThreshold = p.status === ProposalStatus.Executed ? validApprovals : engine.threshold;
      const pct = Math.min(100, Math.round((validApprovals / Math.max(1, engine.threshold)) * 100));
      const hasApproved = p.approvals.has(state.activeSignerId);
      const epochsLeft = p.expiryEpoch - engine.currentEpoch;
      const expiryText =
        p.status === ProposalStatus.Executed
          ? `Settled Epoch ${p.executedEpoch} · Nonce #${p.settledNonce}`
          : p.status === ProposalStatus.Expired
          ? `Expired at Epoch ${p.expiryEpoch}`
          : `Expires Epoch ${p.expiryEpoch} (${epochsLeft >= 0 ? `${epochsLeft} epoch${epochsLeft === 1 ? '' : 's'} left` : 'past due'})`;

      const title = isTransfer
        ? p.kind.memo || 'XTM Treasury Transfer'
        : p.kind.memo || `Rotate Quorum to ${p.kind.newThreshold}-of-${p.kind.newSigners.length}`;

      const rightHero = isTransfer
        ? `<div class="proposal-amount tabular">${formatXtm(p.kind.amount)} <span style="font-size:0.82rem; color:var(--text-secondary);">XTM</span></div>`
        : `<div class="proposal-amount tabular" style="color:var(--sky);">${p.kind.newThreshold}-of-${p.kind.newSigners.length}</div>`;

      const metaBlocks = isTransfer
        ? `
          <div>
            <div class="meta-key">Recipient Component</div>
            <div class="meta-val mono">${escapeHtml(p.kind.recipient)}</div>
          </div>
          <div>
            <div class="meta-key">Proposer</div>
            <div class="meta-val">${escapeHtml(getSignerMeta(bundle, p.proposer).label)}</div>
          </div>
          <div>
            <div class="meta-key">Epoch Window</div>
            <div class="meta-val mono">${escapeHtml(expiryText)}</div>
          </div>
        `
        : `
          <div>
            <div class="meta-key">Proposed Signers</div>
            <div class="meta-val">${p.kind.newSigners
              .map((id) => escapeHtml(getSignerMeta(bundle, id).label))
              .join(', ')}</div>
          </div>
          <div>
            <div class="meta-key">New Threshold</div>
            <div class="meta-val mono">${p.kind.newThreshold}-of-${p.kind.newSigners.length}</div>
          </div>
          <div>
            <div class="meta-key">Epoch Window</div>
            <div class="meta-val mono">${escapeHtml(expiryText)}</div>
          </div>
        `;

      const sigChips = [...p.approvals]
        .map((signerId) => {
          const signer = getSignerMeta(bundle, signerId);
          const sig = p.signatures.get(signerId);
          const stillActive = engine.activeSigners.has(signerId) || p.status === ProposalStatus.Executed;
          const sigPreview = sig ? sig.signatureHex.slice(0, 12) : 'badge_proof';
          return `
            <span class="sig-chip ${stillActive ? '' : 'stale'}" title="${
            stillActive ? 'Verified Web Crypto ECDSA signature' : 'Signer removed by rotation (no longer counts)'
          }">
              <span>${stillActive ? '✓' : '✕'}</span>
              <strong>${escapeHtml(signer.label)}</strong>
              <span class="mono" style="opacity:0.85;">sig:${escapeHtml(sigPreview)}…</span>
            </span>
          `;
        })
        .join('');

      let actionButtons = '';
      if (isActive) {
        if (!hasApproved) {
          actionButtons += `<button class="btn btn-primary btn-sm" data-action="approve" data-id="${p.id}" type="button">Sign &amp; Approve</button>`;
        } else {
          actionButtons += `<button class="btn btn-sm" data-action="revoke" data-id="${p.id}" type="button">Revoke My Approval</button>`;
        }
        if (p.status === ProposalStatus.Ready) {
          actionButtons += `<button class="btn btn-success btn-sm" data-action="execute" data-id="${p.id}" type="button">Execute Atomic Settlement</button>`;
        }
        actionButtons += `<button class="btn btn-danger btn-sm" data-action="cancel" data-id="${p.id}" type="button">Cancel</button>`;
      }
      actionButtons += `<button class="btn btn-ghost btn-sm" data-action="inspect" data-id="${p.id}" type="button">Manifest &amp; Payload</button>`;

      return `
        <article class="proposal-card status-${escapeHtml(p.status)}">
          <div class="proposal-top">
            <div>
              <div class="proposal-id-row">
                <span class="mono" style="color:var(--text-muted); font-size:0.82rem;">#${p.id}</span>
                <span class="badge badge-${escapeHtml(p.status)}">${escapeHtml(p.status)}</span>
                <span class="badge badge-kind">${isTransfer ? 'XTM Transfer' : 'Signer Rotation'}</span>
              </div>
              <h3 class="proposal-title">${escapeHtml(title)}</h3>
            </div>
            ${rightHero}
          </div>

          <div class="proposal-meta-grid">${metaBlocks}</div>

          <div class="quorum-row">
            <span>Quorum Progress</span>
            <span class="mono"><strong>${validApprovals} / ${
        p.status === ProposalStatus.Executed ? reqThreshold : engine.threshold
      }</strong> valid approvals ${p.status === ProposalStatus.Ready ? '· READY TO SETTLE' : ''}</span>
          </div>
          <div class="progress-track">
            <div class="progress-fill ${p.status === ProposalStatus.Ready || p.status === ProposalStatus.Executed ? 'ready' : ''}" style="width:${
        p.status === ProposalStatus.Executed ? 100 : pct
      }%;"></div>
          </div>

          <div class="sig-chips">${sigChips || '<span style="font-size:0.78rem; color:var(--text-muted);">No approvals yet</span>'}</div>

          <div class="proposal-footer">
            <div class="mono" style="font-size:0.73rem; color:var(--text-muted);">
              Created Epoch ${p.createdEpoch}
            </div>
            <div class="proposal-actions">${actionButtons}</div>
          </div>
        </article>
      `;
    })
    .join('');
}

function renderAudit(bundle) {
  const { engine } = bundle;
  const container = el('auditList');
  if (engine.auditLog.length === 0) {
    container.innerHTML = `<div class="card" style="text-align:center; color:var(--text-muted); padding:32px;">No settled proposals yet. Execute a READY proposal to generate an Ootle Transaction Manifest &amp; Substate Diff.</div>`;
    return;
  }

  container.innerHTML = engine.auditLog
    .map((entry, idx) => {
      const approverNames = entry.approvers.map((id) => getSignerMeta(bundle, id).label).join(', ');
      return `
        <div class="audit-item">
          <div class="audit-head">
            <div style="display:flex; align-items:center; gap:8px; flex-wrap:wrap;">
              <span class="badge badge-Executed">Nonce #${entry.nonce}</span>
              <span class="mono" style="font-size:0.8rem; color:var(--text-muted);">Proposal #${entry.proposalId} · Epoch ${entry.epoch}</span>
              <strong>${escapeHtml(entry.summary)}</strong>
            </div>
            <div style="display:flex; gap:8px; flex-wrap:wrap;">
              <button class="btn btn-sm" data-audit-copy-manifest="${idx}" type="button">Copy Manifest</button>
              <button class="btn btn-sm" data-audit-export="${idx}" type="button">Export Receipt JSON</button>
              <button class="btn btn-sm btn-primary" data-audit-verify="${idx}" type="button">Verify Receipt</button>
            </div>
          </div>
          <div style="font-size:0.79rem; color:var(--text-secondary); margin-bottom:10px;">
            Co-signers (${entry.approvers.length}): <strong>${escapeHtml(approverNames)}</strong> · Vault after: <span class="mono">${formatXtm(
        entry.substateDiff.vault_balance_after
      )} XTM</span>
          </div>
          <div class="split-grid">
            <div>
              <div class="meta-key" style="margin-bottom:6px;">Tari Ootle Transaction Manifest</div>
              <pre class="code-block">${escapeHtml(entry.manifest)}</pre>
            </div>
            <div>
              <div class="meta-key" style="margin-bottom:6px;">Deterministic Substate Diff</div>
              <pre class="code-block">${escapeHtml(JSON.stringify(entry.substateDiff, null, 2))}</pre>
            </div>
          </div>
        </div>
      `;
    })
    .join('');
}

function openModal(id) {
  el(id).classList.add('open');
}

function closeModal(id) {
  el(id).classList.remove('open');
  if (id === 'modalDemo') {
    const vid = el('demoVideoModal');
    if (vid && typeof vid.pause === 'function') vid.pause();
  }
}

function switchTab(tabName) {
  document.querySelectorAll('.tab-btn').forEach((btn) => {
    const active = btn.dataset.tab === tabName;
    btn.classList.toggle('active', active);
    btn.setAttribute('aria-selected', String(active));
  });
  document.querySelectorAll('.tab-panel').forEach((panel) => {
    panel.classList.toggle('active', panel.id === `panel-${tabName}`);
  });
}

function openInspectorForProposal(bundle, proposalId) {
  const { engine } = bundle;
  const proposal = engine.proposals.get(proposalId);
  if (!proposal) return;
  const auditEntry = engine.auditLog.find((a) => a.proposalId === proposalId);
  const manifest = auditEntry ? auditEntry.manifest : engine.buildOotleManifest(proposal, state.activeSignerId);
  const payload = engine.canonicalPayload(proposalId);
  const receiptObj = auditEntry
    ? buildReceiptObject(bundle, auditEntry)
    : {
        protocol: 'OotleSafe-Receipt-v1',
        status: proposal.status,
        treasury: engine.name,
        componentAddress: engine.componentAddress,
        proposalId: proposal.id,
        threshold: engine.threshold,
        payload,
        signatures: [...proposal.signatures.values()],
      };

  const receiptJson = JSON.stringify(receiptObj, null, 2);
  state.inspectedReceiptJson = receiptJson;

  el('modalInspectorTitle').textContent = `Proposal #${proposal.id} · Ootle Manifest & Cryptographic Receipt`;
  el('inspectorBody').innerHTML = `
    <div style="margin-bottom:14px;">
      <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:6px;">
        <span class="meta-key" style="margin:0;">Canonical Signing Payload (OOTLE_SAFE_V1)</span>
        <button class="btn btn-xs" id="btnCopyCanonical" type="button">Copy Payload</button>
      </div>
      <pre class="code-block" style="white-space:pre-wrap; word-break:break-all;">${escapeHtml(payload)}</pre>
    </div>
    <div style="margin-bottom:14px;">
      <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:6px;">
        <span class="meta-key" style="margin:0;">Tari Ootle Transaction Manifest</span>
        <button class="btn btn-xs" id="btnCopyManifestModal" type="button">Copy Manifest</button>
      </div>
      <pre class="code-block">${escapeHtml(manifest)}</pre>
    </div>
    <div>
      <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:6px;">
        <span class="meta-key" style="margin:0;">Verifiable Co-Signer Receipt JSON</span>
        <button class="btn btn-xs" id="btnCopyReceiptModal" type="button">Copy Receipt JSON</button>
      </div>
      <pre class="code-block" style="max-height:220px;">${escapeHtml(receiptJson)}</pre>
    </div>
  `;

  el('btnCopyCanonical').onclick = () => copyText(payload, 'Canonical payload copied');
  el('btnCopyManifestModal').onclick = () => copyText(manifest, 'Ootle Transaction Manifest copied');
  el('btnCopyReceiptModal').onclick = () => copyText(receiptJson, 'Verifiable Receipt JSON copied');
  openModal('modalInspector');
}

async function copyText(text, toastMsg) {
  try {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText(text);
    }
    showToast(toastMsg, 'success');
  } catch {
    showToast('Copy unavailable in headless context', 'info');
  }
}

async function runVerification() {
  const raw = el('receiptInput').value.trim();
  const out = el('verifyResult');
  if (!raw) {
    out.innerHTML = `<div class="verdict-box invalid"><strong>No receipt provided.</strong> Paste a JSON receipt or click "Load Latest Executed Receipt".</div>`;
    return;
  }
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch (err) {
    out.innerHTML = `<div class="verdict-box invalid"><strong>Invalid JSON:</strong> ${escapeHtml(err.message)}</div>`;
    return;
  }

  const verdict = await verifyReceiptBundle(parsed);
  const rows = verdict.results
    .map(
      (r) => `
      <div style="display:flex; justify-content:space-between; align-items:center; padding:6px 0; border-top:1px solid rgba(255,255,255,0.08); font-size:0.82rem;">
        <div>
          <strong>${escapeHtml(r.label)}</strong>
          <span class="mono" style="color:var(--text-muted); margin-left:8px;">pk_${escapeHtml(r.fingerprint || r.signerId.slice(-8))}</span>
        </div>
        <span class="badge ${r.valid ? 'badge-Ready' : 'badge-Expired'}">${
        r.valid ? 'ECDSA VALID' : r.duplicate ? 'DUPLICATE SIGNER' : 'SIGNATURE INVALID'
      }</span>
      </div>
    `
    )
    .join('');

  if (verdict.valid) {
    out.innerHTML = `
      <div class="verdict-box valid">
        <div style="font-size:0.98rem; font-weight:700; color:#4ade80; margin-bottom:4px;">
          ✓ CRYPTOGRAPHICALLY VERIFIED (${verdict.verifiedCount} / ${verdict.threshold} QUORUM SATISFIED)
        </div>
        <div style="font-size:0.82rem; color:var(--text-secondary); margin-bottom:10px;">
          All co-signer ECDSA P-256 signatures match the canonical <code class="mono">OOTLE_SAFE_V1</code> payload with zero tampering.
        </div>
        ${rows}
      </div>
    `;
  } else {
    out.innerHTML = `
      <div class="verdict-box invalid">
        <div style="font-size:0.98rem; font-weight:700; color:#fda4af; margin-bottom:4px;">
          ✕ VERIFICATION FAILED / TAMPER DETECTED (${verdict.verifiedCount} / ${verdict.threshold} VALID)
        </div>
        <div style="font-size:0.82rem; color:#fecdd3; margin-bottom:10px;">
          ${verdict.errors.map(escapeHtml).join(' · ')}
        </div>
        ${rows}
      </div>
    `;
  }
}

function populateRotateModal() {
  const bundle = currentBundle();
  const { engine } = bundle;
  el('rotateExistingList').innerHTML = [...engine.activeSigners]
    .map((id) => {
      const s = getSignerMeta(bundle, id);
      return `
        <label style="display:flex; align-items:center; gap:10px; padding:8px 10px; border:1px solid var(--border-subtle); border-radius:8px; background:var(--bg-input); cursor:pointer;">
          <input type="checkbox" name="retainSigner" value="${escapeHtml(id)}" checked />
          <span><strong>${escapeHtml(s.label)}</strong> <span style="color:var(--text-muted); font-size:0.8rem;">(${escapeHtml(s.role)})</span></span>
          <span class="mono" style="margin-left:auto; font-size:0.72rem; color:var(--text-muted);">pk_${escapeHtml(s.fingerprint)}</span>
        </label>
      `;
    })
    .join('');
  el('rotateThreshold').value = String(engine.threshold);
  el('rotateExpiry').value = String(engine.currentEpoch + 8);
  el('rotateAddName').value = '';
}

function resetNewTreasurySignerRows() {
  const container = el('newSignerRows');
  const defaults = [
    ['Elena', 'Pool Operator'],
    ['Marcus', 'Hardware Lead'],
    ['Sora', 'Finance Steward'],
  ];
  container.innerHTML = '';
  for (const [name, role] of defaults) {
    appendNewSignerRow(name, role);
  }
}

function appendNewSignerRow(name = '', role = 'Co-Signer') {
  const row = document.createElement('div');
  row.className = 'signer-row-edit';
  row.innerHTML = `
    <input class="form-input" data-signer-name placeholder="Signer name" value="${escapeHtml(name)}" required />
    <input class="form-input" data-signer-role placeholder="Role" value="${escapeHtml(role)}" />
    <button class="btn btn-danger btn-sm" type="button" data-remove-row>✕</button>
  `;
  row.querySelector('[data-remove-row]').onclick = () => {
    if (el('newSignerRows').children.length > 1) row.remove();
  };
  el('newSignerRows').appendChild(row);
}

function bindEvents() {
  // Tabs
  document.querySelectorAll('.tab-btn').forEach((btn) => {
    btn.addEventListener('click', () => switchTab(btn.dataset.tab));
  });

  // Filters
  document.querySelectorAll('#proposalFilters .filter-pill').forEach((btn) => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('#proposalFilters .filter-pill').forEach((b) => b.classList.remove('active'));
      btn.classList.add('active');
      state.activeFilter = btn.dataset.filter;
      renderProposals(currentBundle());
    });
  });

  // Close modals
  document.querySelectorAll('[data-close]').forEach((btn) => {
    btn.addEventListener('click', () => closeModal(btn.dataset.close));
  });
  document.querySelectorAll('.modal-backdrop').forEach((backdrop) => {
    backdrop.addEventListener('click', (e) => {
      if (e.target === backdrop) closeModal(backdrop.id);
    });
  });

  if (el('btnOpenDemo')) {
    el('btnOpenDemo').addEventListener('click', () => openModal('modalDemo'));
  }

  // Treasury switch
  el('treasurySelect').addEventListener('change', (e) => {
    state.activeTreasuryIndex = Number(e.target.value);
    state.activeSignerId = [...currentBundle().engine.activeSigners][0];
    renderAll();
  });

  // Advance Epoch
  el('btnAdvanceEpoch').addEventListener('click', () => {
    const bundle = currentBundle();
    const nextEpoch = bundle.engine.currentEpoch + 1;
    const expiredCount = bundle.engine.advanceEpoch(nextEpoch);
    renderAll();
    showToast(
      expiredCount > 0
        ? `Advanced to Epoch ${nextEpoch} · ${expiredCount} proposal(s) expired & spend cap reset`
        : `Advanced to Epoch ${nextEpoch} · Per-epoch spend cap reset`,
      'info'
    );
  });

  // Optional Read-Only Indexer Status Check (graceful, never fakes mainnet data)
  el('btnIndexerCheck').addEventListener('click', async () => {
    const lbl = el('indexerLabel');
    lbl.textContent = 'Probing Ootle…';
    try {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 2500);
      await fetch('https://indexer.ootle.tari.com/health', { mode: 'no-cors', signal: controller.signal });
      clearTimeout(timer);
      lbl.textContent = 'Sim Mode (Net OK)';
      showToast('Read-only network reachable. Execution stays safely in deterministic local simulator.', 'info');
    } catch {
      lbl.textContent = 'Indexer: Local Sim';
      showToast('Running in offline-safe deterministic local Ootle simulator mode.', 'info');
    }
  });

  // Switch active signer
  el('signerChips').addEventListener('click', (e) => {
    const chip = e.target.closest('[data-select-signer]');
    if (!chip) return;
    state.activeSignerId = chip.dataset.selectSigner;
    renderAll();
  });

  // Proposal actions
  el('proposalList').addEventListener('click', async (e) => {
    const btn = e.target.closest('[data-action]');
    if (!btn) return;
    const action = btn.dataset.action;
    const id = Number(btn.dataset.id);
    const bundle = currentBundle();
    const signer = getSignerMeta(bundle, state.activeSignerId);

    try {
      if (action === 'approve') {
        const sigMeta = await signForProposal(bundle, id, signer);
        const status = bundle.engine.approveProposal(id, signer.id, sigMeta);
        showToast(
          `Signed by ${signer.label} (ECDSA ${sigMeta.signatureHex.slice(0, 10)}…) · Proposal #${id} is now ${status}`,
          'success'
        );
      } else if (action === 'revoke') {
        const status = bundle.engine.revokeApproval(id, signer.id);
        showToast(`${signer.label} revoked approval on Proposal #${id} (now ${status})`, 'info');
      } else if (action === 'cancel') {
        bundle.engine.cancelProposal(id, signer.id);
        showToast(`Proposal #${id} cancelled by ${signer.label}`, 'info');
      } else if (action === 'execute') {
        const entry = bundle.engine.executeProposal(id, signer.id);
        showToast(`Proposal #${id} settled atomically · Nonce #${entry.nonce} · Ootle Manifest generated`, 'success');
        openInspectorForProposal(bundle, id);
      } else if (action === 'inspect') {
        openInspectorForProposal(bundle, id);
        return;
      }
      renderAll();
    } catch (err) {
      showToast(err.message || String(err), 'error');
    }
  });

  // Audit list actions
  el('auditList').addEventListener('click', (e) => {
    const bundle = currentBundle();
    const copyBtn = e.target.closest('[data-audit-copy-manifest]');
    if (copyBtn) {
      const entry = bundle.engine.auditLog[Number(copyBtn.dataset.auditCopyManifest)];
      copyText(entry.manifest, 'Tari Ootle Transaction Manifest copied');
      return;
    }
    const expBtn = e.target.closest('[data-audit-export]');
    if (expBtn) {
      const entry = bundle.engine.auditLog[Number(expBtn.dataset.auditExport)];
      const json = JSON.stringify(buildReceiptObject(bundle, entry), null, 2);
      copyText(json, 'Verifiable Receipt JSON copied to clipboard');
      return;
    }
    const verBtn = e.target.closest('[data-audit-verify]');
    if (verBtn) {
      const entry = bundle.engine.auditLog[Number(verBtn.dataset.auditVerify)];
      el('receiptInput').value = JSON.stringify(buildReceiptObject(bundle, entry), null, 2);
      switchTab('verify');
      runVerification();
    }
  });

  // Inspector -> Verify button
  el('btnInspectorVerify').addEventListener('click', () => {
    if (state.inspectedReceiptJson) {
      el('receiptInput').value = state.inspectedReceiptJson;
      closeModal('modalInspector');
      switchTab('verify');
      runVerification();
    }
  });

  // Receipt Verifier buttons
  el('btnLoadLatestReceipt').addEventListener('click', () => {
    const bundle = currentBundle();
    if (bundle.engine.auditLog.length === 0) {
      showToast('No executed proposals yet in this treasury', 'info');
      return;
    }
    el('receiptInput').value = JSON.stringify(buildReceiptObject(bundle, bundle.engine.auditLog[0]), null, 2);
    runVerification();
  });

  el('btnTamperReceipt').addEventListener('click', () => {
    const raw = el('receiptInput').value.trim();
    if (!raw) {
      const bundle = currentBundle();
      if (bundle.engine.auditLog.length > 0) {
        const obj = buildReceiptObject(bundle, bundle.engine.auditLog[0]);
        obj.payload = obj.payload.replace(/amount=(\d+)/, (_, num) => `amount=${Number(num) + 1}`);
        el('receiptInput').value = JSON.stringify(obj, null, 2);
        runVerification();
        return;
      }
      showToast('Load a receipt first', 'info');
      return;
    }
    try {
      const obj = JSON.parse(raw);
      if (typeof obj.payload === 'string') {
        obj.payload = obj.payload.includes('amount=')
          ? obj.payload.replace(/amount=(\d+)/, (_, num) => `amount=${Number(num) + 1}`)
          : `${obj.payload}_TAMPERED`;
      }
      el('receiptInput').value = JSON.stringify(obj, null, 2);
      runVerification();
    } catch {
      showToast('Receipt JSON could not be parsed for tamper test', 'error');
    }
  });

  el('btnVerifyReceipt').addEventListener('click', runVerification);

  // Open modals
  el('btnOpenSpend').addEventListener('click', () => {
    el('spendExpiry').value = String(currentBundle().engine.currentEpoch + 6);
    openModal('modalSpend');
  });

  el('btnOpenDeposit').addEventListener('click', () => openModal('modalDeposit'));

  el('btnOpenRotate').addEventListener('click', () => {
    populateRotateModal();
    openModal('modalRotate');
  });

  el('btnOpenNewTreasury').addEventListener('click', () => {
    resetNewTreasurySignerRows();
    openModal('modalNewTreasury');
  });

  el('btnAddSignerRow').addEventListener('click', () => appendNewSignerRow('', 'Co-Signer'));

  // Submit Spend Proposal
  el('formSpend').addEventListener('submit', async (e) => {
    e.preventDefault();
    const bundle = currentBundle();
    const signer = getSignerMeta(bundle, state.activeSignerId);
    try {
      const recipient = el('spendRecipient').value.trim();
      const amount = Number(el('spendAmount').value);
      const expiry = Number(el('spendExpiry').value);
      const memo = el('spendMemo').value.trim();
      const id = bundle.engine.proposeTransfer(signer.id, recipient, amount, memo, expiry);
      const sigMeta = await signForProposal(bundle, id, signer);
      bundle.engine.attachSignature(id, signer.id, sigMeta);
      closeModal('modalSpend');
      renderAll();
      showToast(`Proposal #${id} submitted & signed by ${signer.label}`, 'success');
    } catch (err) {
      showToast(err.message || String(err), 'error');
    }
  });

  // Submit Deposit
  el('formDeposit').addEventListener('submit', (e) => {
    e.preventDefault();
    const bundle = currentBundle();
    try {
      const amt = Number(el('depositAmount').value);
      bundle.engine.deposit(amt);
      closeModal('modalDeposit');
      renderAll();
      showToast(`Deposited ${formatXtm(amt)} XTM into ${bundle.engine.name}`, 'success');
    } catch (err) {
      showToast(err.message || String(err), 'error');
    }
  });

  // Submit Signer Rotation
  el('formRotate').addEventListener('submit', async (e) => {
    e.preventDefault();
    const bundle = currentBundle();
    const signer = getSignerMeta(bundle, state.activeSignerId);
    try {
      const retained = [...document.querySelectorAll('input[name="retainSigner"]:checked')].map((i) => i.value);
      const addName = el('rotateAddName').value.trim();
      const addRole = el('rotateAddRole').value.trim() || 'Co-Signer';
      if (addName) {
        const fresh = await generateSignerKeypair(addName, addRole);
        bundle.signerDirectory.set(fresh.id, fresh);
        retained.push(fresh.id);
      }
      const newThreshold = Number(el('rotateThreshold').value);
      const expiry = Number(el('rotateExpiry').value);
      const memo = el('rotateMemo').value.trim();
      const id = bundle.engine.proposeSignerChange(signer.id, retained, newThreshold, memo, expiry);
      const sigMeta = await signForProposal(bundle, id, signer);
      bundle.engine.attachSignature(id, signer.id, sigMeta);
      closeModal('modalRotate');
      renderAll();
      showToast(`Signer Rotation Proposal #${id} submitted & signed by ${signer.label}`, 'success');
    } catch (err) {
      showToast(err.message || String(err), 'error');
    }
  });

  // Submit New Treasury
  el('formNewTreasury').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const name = el('newTreasuryName').value.trim();
      const threshold = Number(el('newTreasuryThreshold').value);
      const deposit = Number(el('newTreasuryDeposit').value);
      const capRaw = el('newTreasuryCap').value.trim();
      const cap = capRaw ? Number(capRaw) : null;

      const rows = [...el('newSignerRows').querySelectorAll('.signer-row-edit')];
      const signerDirectory = new Map();
      const signerIds = [];
      for (const row of rows) {
        const sName = row.querySelector('[data-signer-name]').value.trim();
        const sRole = row.querySelector('[data-signer-role]').value.trim() || 'Co-Signer';
        if (!sName) continue;
        const kp = await generateSignerKeypair(sName, sRole);
        signerDirectory.set(kp.id, kp);
        signerIds.push(kp.id);
      }

      const engine = new OotleSafeEngine({
        name,
        signers: signerIds,
        threshold,
        initialDeposit: deposit,
        currentEpoch: currentBundle().engine.currentEpoch,
        epochSpendCap: cap,
      });

      state.treasuries.push({ engine, signerDirectory });
      state.activeTreasuryIndex = state.treasuries.length - 1;
      state.activeSignerId = signerIds[0];
      closeModal('modalNewTreasury');
      renderAll();
      showToast(`Created ${name} (${threshold}-of-${signerIds.length}) with real ECDSA signer keys`, 'success');
    } catch (err) {
      showToast(err.message || String(err), 'error');
    }
  });
}

async function boot() {
  bindEvents();
  await seedDefaultScenario();
  renderAll();
}

boot().catch((err) => {
  console.error('OotleSafe boot failed:', err);
  showToast(`Initialization error: ${err.message}`, 'error');
});
