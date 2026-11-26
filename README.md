# OotleSafe — Trustless M-of-N Multisig Treasury for Tari Ootle

[![OotleSafe CI](https://github.com/AndreyJackKali/ootle-safe/actions/workflows/ci.yml/badge.svg)](https://github.com/AndreyJackKali/ootle-safe/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-f5be49.svg)](LICENSE)

**Live Interactive MVP:** https://andreyjackkali.github.io/ootle-safe/  
**60-Second HD Demo Video (`1280×720` H.264):** https://andreyjackkali.github.io/ootle-safe/demo.mp4  
**60-Second Judge Brief:** https://andreyjackkali.github.io/ootle-safe/judge-brief.html

[![Watch OotleSafe 60-Second HD Demo](docs/demo-poster.png)](https://andreyjackkali.github.io/ootle-safe/demo.mp4)

> **Transparency Note:** The hosted web app is a **Walletless Interactive MVP Simulator** running the exact deterministic `OotleSafe` state machine locally with **real browser Web Crypto (ECDSA P-256 / SHA-256) co-signer signatures** and authentic **Tari Ootle Transaction Manifest & Substate Diff export**. It never fabricates on-chain mainnet transaction hashes.

---

## Why OotleSafe?

DAOs, Tari mining co-ops, grant councils, and core engineering teams need shared, trustless XTM treasury custody where no single compromised key can move funds. **OotleSafe** provides a production-structured **M-of-N Multisig Treasury & Proposal Signer** purpose-built for **Tari Ootle**:

- **M-of-N Threshold Custody:** Enforces `1 <= M <= N` with unique NFT signer badges (`Proof` verification via `NonFungibleId`).
- **Full Proposal Lifecycle:** `Pending -> Ready -> Executed | Expired | Cancelled`, including pre-execution **Revoke Approval** and **Cancel**.
- **Epoch-Based Expiry & Spend Caps:** Uses `Consensus::current_epoch()` to automatically expire stale proposals and enforce optional per-epoch XTM spend limits.
- **Replay-Proof Monotonic Nonces:** Every settled proposal increments the treasury nonce and cannot be replayed.
- **Safe Signer & Quorum Rotation:** Governance proposals rotate active signers or update `M` atomically, automatically invalidating pending approvals from removed signers.
- **Cryptographic Receipt Verification:** Export any settled proposal as a JSON receipt and independently re-verify every co-signer ECDSA signature over the canonical `OOTLE_SAFE_V1` payload.

---

## Repository Structure

```text
ootle-safe/
├── template/                   # Tari Ootle WASM smart contract template (tari_template_lib)
│   ├── Cargo.toml
│   └── src/lib.rs              # #[template] mod ootle_safe (Vault, Bucket, Proof, Consensus::current_epoch)
├── engine/                     # Zero-dependency pure Rust core state machine + 18 unit tests
│   ├── Cargo.toml
│   └── src/lib.rs              # Exact deterministic mirror of template/src/lib.rs
├── docs/                       # Zero-build static GitHub Pages interactive MVP
│   ├── index.html              # Obsidian + Tari Amber interactive multisig console
│   ├── judge-brief.html        # 60-second evaluation walkthrough for judges
│   ├── engine.js               # Deterministic JS parity engine + Web Crypto ECDSA signer/verifier
│   ├── app.js                  # Interactive UI, modals, manifest builder & receipt verifier
│   └── styles.css              # Responsive desktop & mobile styling
├── tests/
│   └── engine_verify.mjs       # 10 Node.js parity & Web Crypto tamper-detection tests
└── .github/workflows/ci.yml    # GitHub Actions CI running Rust cargo test + Node parity suite
```

---

## Security Invariants Verified by Automated Tests

| Invariant | Rust Engine (`engine/src/lib.rs`) | JS Parity (`tests/engine_verify.mjs`) |
| --- | --- | --- |
| Rejects `M = 0`, `M > N`, empty/duplicate signers | ✅ | ✅ |
| Rejects unauthorized proposer/approver/executor | ✅ | ✅ |
| Rejects duplicate approval by same signer | ✅ | ✅ |
| Revocation drops `Ready` back to `Pending` | ✅ | ✅ |
| Execution below quorum fails atomically | ✅ | ✅ |
| Replay execution rejected after settlement | ✅ | ✅ |
| Proposals past `expiry_epoch` cannot approve/execute | ✅ | ✅ |
| Insufficient vault balance leaves state untouched | ✅ | ✅ |
| Per-epoch spend cap enforced & resets on next epoch | ✅ | ✅ |
| Signer rotation invalidates removed signers' pending votes | ✅ | ✅ |
| Real Web Crypto ECDSA P-256 verification & tamper detection | Canonical payload parity | ✅ |

---

## Running Locally

### 1. Rust Core State Machine Tests (18 tests)
```bash
cd engine
cargo test
```

### 2. JS State Machine Parity & Web Crypto Tests (10 tests)
```bash
node tests/engine_verify.mjs
```

### 3. Run the Interactive Web App Locally
```bash
python3 -m http.server 8080 --directory docs
# Open http://localhost:8080
```

---

## License

MIT License — see [LICENSE](LICENSE).
