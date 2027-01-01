# NosanaProof-MCP v1.0.0

**Deterministic Offline Verifier, GPU Container/Job-Definition & Inference Security Auditor (OASIS SARIF 2.1.0), and Stateless MCP (2025-03-26) Server for Nosana Decentralized GPU Compute, Solana Programs, and NNP-0001 Staking/Rewards**

- **License**: MIT (100% non-dilutive open-source public good — full IP ownership)
- **Hosted Stateless Demo**: `https://nosanaproof-mcp.pages.dev`
- **Repository**: `https://github.com/duongynhi000006-tech/nosanaproof-mcp`
- **Applicant**: Nguyen Quang Huy (Hanoi, Vietnam) — `duongynhi000005@gmail.com` | Telegram `@nhi2183`
- **Grant Program**: Nosana Grants Program (`https://grants.nosana.com/` — Developer Tooling & AI Infrastructure)
- **Funding Options**:
  - **Full Developer Tooling & AI Infrastructure Track**: **`$28,000 USD`** (12 weeks: `M1 $10,000 + M2 $9,000 + M3 $9,000` in USDC/NOS + Nosana GPU credits)
  - **Fast-Track Pilot Option**: **`$9,500 USD`** (4 weeks: standalone Nosana SARIF GitHub Action + `vLLM`/`Ollama` `container/run` pre-flight benchmark kit)

---

## Architecture & 34 Protocol-Native Rules (`6 + 6 + 6 + 16`)

`NosanaProof-MCP v1.0.0` ships upfront with **zero runtime dependencies**, pure Web-Standard ESM (`Uint8Array`, `TextEncoder`, `BigInt`, zero `node:*`/`Buffer`/`process.*` in edge modules), first-principles FIPS 180-4 SHA-256, RFC 4231 HMAC-SHA256, **32-byte Base58 Solana Ed25519 pubkey decoding**, and payload-bound RFC 6962 Merkle proofs (`leaf_index` bit-path parity):

| Pillar | Rule IDs | MCP Tool | Key Nosana Invariants Verified |
| :--- | :--- | :--- | :--- |
| **1. Job Definition `v0.1`** | `NJOB-01..06` | `nosanaproof_verify_job_definition` | Nosana `version: "0.1"`, `type: "container"`, `meta.trigger`, unique `container/run` `ops[].id`; pinned non-`:latest` / `@sha256` images; explicit boolean `gpu` + timeout/replica budget caps; strict `expose` ports (`1..65535`) & 4-octet `bind_ip`; sandbox isolation (no `privileged`/`host_network`/`docker.sock`); zero plaintext secrets in `env` & safe relative resource targets. |
| **2. Solana Programs & Escrow** | `NSOL-01..06` | `nosanaproof_verify_solana_program_and_market` | First-principles 32-byte Base58 pinning of all **6 official Mainnet IDs**: Jobs (`nosJhNRqr2bc9g1nfGDcXXTXvYUmxD4cVwy2pMWhrYM`), NOS SPL Token (`nosXBVoaCTtYdLvKY6Csb4AC8JCdQKKAaWYtx2ZMoo7`, 6 decimals, 100M cap), Nodes (`nosNeZR64wiEhQc5j251bsP4WqDabT6hmz4PHyoHLGD`), Staking (`nosScmHY2uR24Zh751PmGj9ww9QRNHewh9H59AfrTJE`), Pools (`nosPdZrfDzND1LAR28FLMDEATUPK53K8xbRBXAirevD`), Rewards (`nosRB8DUV67oLNrL45bo2pFLrmsWPiewe2Lk2DRNYCp`); exact `BigInt` `VaultAccount` escrow solvency; 19-instruction lifecycle; audited non-slashed nodes. |
| **3. NNP-0001 Safe Unwind & Pools** | `NSTK-01..06` | `nosanaproof_verify_staking_and_rewards` | Reflects **NNP-0001** transition from legacy passive staking emissions to usage-based compute incentives (`14..365d` lock, `1x..4x` exact `BigInt` `xNOS`); **blocks `UNSTAKE` while `unclaimed_rewards_atomic > 0`** (preventing reward-account voiding); enforces post-`UPSTAKE`/`EXTEND` reflection sync; exact cross-multiplied BPS share; Pools emission conservation; payload-bound Merkle+HMAC receipts. |
| **4. Workload & ML Auditor (SARIF 2.1.0)** | `NSEC-01..16` | `nosanaproof_audit_nosana_workload` | Comment-/string-stripped, per-function static auditor for Nosana Job Definitions, Dockerfiles, `@nosana/sdk` scripts, and Python GPU inference code (`--privileged`, `hostNetwork`, `docker.sock`, `:latest`, `curl|bash`, open `0.0.0.0` vLLM/Ollama without API key, hardcoded keys/64B arrays, per-function `unstake()` without `claim()`, multi-line `yaml.load` w/o `SafeLoader`, `torch.load` w/o `weights_only=True`/`pickle`, unpinned `trust_remote_code`, `eval`/`shell=True`/`verify=False`, `chmod 777`, unbounded timeout/replicas/`max_tokens`, `169.254.169.254` SSRF). |
| **5. Suite Summary** | All 34 | `nosanaproof_suite_summary` | Returns deterministic `catalog_sha256` + executes all 18 `synthetic_calibration_fixture: true` vectors (`V01..V18`). |

---

## Nosana GPU Compute Usage Plan (M1–M3)

- **M0 (v1.0.0 — Delivered Today)**: Deterministic offline verification engine, hardened CLI, and stateless MCP edge server (`18/18` `synthetic_calibration_fixture: true` vectors, zero key custody).
- **M1–M3 (Grant GPU Credits)**: Grant GPU credits directly fund an open **Nosana Deployment Benchmark & Pre-Flight Audit Corpus** that verifies `vLLM`, `Ollama`, and `ComfyUI` `container/run` job definitions via `NosanaProof-MCP` and executes them live on Nosana GPU markets, publishing reproducible MIT templates and SARIF baselines for the entire Nosana builder community.

---

## Quick Verification (Node.js >= 20, Zero `npm install` Needed)

```bash
npm test            # 18/18 unit, Base58, NNP-0001, adversarial, Buffer=undefined & CWE-59 tests
npm run verify      # 24/24 tracked files, LF-only, pure edge ESM, server-card parity & SHA256SUMS.txt
npm run self-test   # Hardened CLI pre-import SHA-256 companion check + 18/18 calibration fixtures
npm run pdf:check   # Verifies byte-exact 1-page US Letter Proposal PDF reproducibility
```
