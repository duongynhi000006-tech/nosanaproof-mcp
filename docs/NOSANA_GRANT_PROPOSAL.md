# NosanaProof-MCP v1.0.0 — Nosana Grants Program Technical Proposal

- **Program**: Nosana Grants Program (`https://grants.nosana.com/`) — **Developer Tooling & AI Infrastructure**
- **Application Form**: `https://forms.gle/1CzV4UdkiFov1Bhp8`
- **Applicant**: Nguyen Quang Huy (Individual Open-Source Developer, Hanoi, Vietnam) — `duongynhi000005@gmail.com` | Telegram `@nhi2183`
- **Repository**: `https://github.com/duongynhi000006-tech/nosanaproof-mcp`
- **Hosted Stateless MCP Endpoint**: `https://nosanaproof-mcp.pages.dev` (`/health`, `/mcp`, `/.well-known/mcp/server-card.json`)
- **License**: MIT (`100%` non-dilutive, full IP ownership, `$0` prior grant funding)
- **Funding Options**: **`$28,000 USD`** Full Track (12 weeks: `M1 $10k / M2 $9k / M3 $9k` in USDC/NOS + GPU credits) OR **`$9,500 USD`** Fast-Track Pilot (4 weeks).

---

## 1. Alignment With All 5 Verbatim `grants.nosana.com` Evaluation Criteria

1. **Strength of the Technical Approach**: Working `v1.0.0` delivered upfront — zero runtime npm dependencies, pure Web-Standard ESM (`globalThis.Buffer = undefined` verified), first-principles 32-byte Base58 Solana decoder pinning all **6 official Nosana Mainnet program IDs** (`nosJhNR...`, `nosXBV...`, `nosNeZ...`, `nosScm...`, `nosPdZ...`, `nosRB8...`), exact `BigInt` `VaultAccount` escrow solvency & `xNOS` math, **NNP-0001** safe stake-unwinding checks, payload-bound RFC 6962 Merkle (`leaf_index` bit-path parity), and CWE-59 atomic `O_NOFOLLOW` CLI hardening.
2. **Ecosystem or Community Impact**: Hosted stateless `MCP 2025-03-26` server (`https://nosanaproof-mcp.pages.dev/mcp`) and OASIS SARIF `2.1.0` static auditor plug directly into Claude, Cursor, Windsurf, and GitHub Code Scanning at `$0/mo` ongoing cost, protecting every AI builder and GPU operator from unpinned `:latest` images, container escapes, unauthenticated `0.0.0.0` vLLM endpoints, `torch.load` pickle RCE, and voided reward accounts.
3. **Clarity and Feasibility of the Roadmap**: Concrete, deterministic 12-week 3-milestone schedule (`$10k / $9k / $9k`) with verifiable open-source acceptance gates — plus a standalone `$9,500` 4-week Fast-Track Pilot option.
4. **Team Capability**: Solo independent open-source security engineer (`Nguyen Quang Huy`) with demonstrated delivery of zero-dependency, airgapped-verified protocol MCP tooling (`18/18` unit & adversarial tests, `18/18` synthetic calibration fixtures).
5. **Depth and Relevance of Nosana Compute Usage**: While M0 (`v1.0.0`) operates honestly off-chain with zero key custody (`synthetic_calibration_fixture: true`), **M1–M3 grant GPU credits directly execute live `vLLM`, `Ollama`, and `ComfyUI` `container/run` workloads on Nosana GPU markets** to build and verify a public **Nosana Deployment Benchmark & Pre-Flight Audit Corpus** (`50+` real, hardened, MIT-licensed GPU container templates with verified SARIF baselines).

---

## 2. Protocol Accuracy: All 6 Official Nosana Solana Programs & `NNP-0001`

| Program | Verified Mainnet Address (Base58, 32 Bytes) | Role in `NosanaProof-MCP` |
| :--- | :--- | :--- |
| **Nosana Jobs** (`nosana-jobs.sol`) | `nosJhNRqr2bc9g1nfGDcXXTXvYUmxD4cVwy2pMWhrYM` | `NSOL-01/03/04/05`: 19-instruction job lifecycle & `VaultAccount` escrow solvency |
| **NOS SPL Token** (`6` decimals, `100M` cap) | `nosXBVoaCTtYdLvKY6Csb4AC8JCdQKKAaWYtx2ZMoo7` | `NSOL-02`: exact `BigInt` micro-NOS (`10^6`) supply & payment bounds |
| **Nosana Nodes** (`nosana-nodes.sol`) | `nosNeZR64wiEhQc5j251bsP4WqDabT6hmz4PHyoHLGD` | `NSOL-06`: `Register`/`Audit`/`Update` active non-slashed node checks |
| **Nosana Staking** (`nosana-staking.sol`) | `nosScmHY2uR24Zh751PmGj9ww9QRNHewh9H59AfrTJE` | `NSTK-01/02/03`: `NNP-0001` `14..365d` lock (`1x..4x` xNOS) & safe unwinding |
| **Nosana Pools** (`nosana-pools.sol`) | `nosPdZrfDzND1LAR28FLMDEATUPK53K8xbRBXAirevD` | `NSTK-05`: pool emission conservation (`claimed <= unlocked <= total_pool`) |
| **Nosana Rewards** (`nosana-rewards.sol`) | `nosRB8DUV67oLNrL45bo2pFLrmsWPiewe2Lk2DRNYCp` | `NSTK-02/03/04`: blocks `UNSTAKE` with `unclaimed > 0` (prevents voiding!) |

---

## 3. Milestones & Budget Breakdown

- **Budget Allocation**: Engineering `78%` (`$21,840`) | Nosana GPU Benchmark Corpus & Security QA `14%` (`$3,920`) | Hosting & Developer Docs `8%` (`$2,240`) — paid in USDC/NOS + Nosana GPU credits.

| Track / Milestone | Window | Budget | Concrete Open-Source Deliverables & Verification Criteria (MIT) |
| :--- | :--- | :--- | :--- |
| **Pilot Option** | Weeks 1–4 | **$9,500** | Standalone Nosana SARIF GitHub Action + `vLLM`/`Ollama` `container/run` pre-flight benchmark kit (`>= 20` verified templates). |
| **M1 (v1.1)** | Weeks 1–4 | **$10,000** | `@nosana/sdk` / CLI pre-flight plugin + reusable SARIF GitHub Action + live `vLLM` & `Ollama` Nosana GPU benchmark runs. |
| **M2 (v1.2)** | Weeks 5–8 | **$9,000** | `ComfyUI` & multi-op GPU workload corpus on Nosana markets + `NNP-0001` safe-unwind SDK guard + `VaultAccount` escrow CLI. |
| **M3 (v1.3)** | Weeks 9–12 | **$9,000** | Public **Nosana Pre-Flight Audit Corpus** (`50+` real GPU templates verified on Nosana GPUs), IDE MCP blueprints & MIT handover. |
