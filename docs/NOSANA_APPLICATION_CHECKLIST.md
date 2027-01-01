# Nosana Grants Program — Application Checklist

- **Official Program Page**: `https://grants.nosana.com/`
- **Primary Application Form**: `https://forms.gle/1CzV4UdkiFov1Bhp8` (`docs.google.com/forms/d/e/1FAIpQLSfl6B_E8OEdGSfHz6ga5eylQrTy1pipTPtU1MRaA-D90V_Swg/viewform`)
- **Complete Ready-to-Submit Payload**: `docs/NOSANA_PORTAL_SUBMISSION_PAYLOAD.json`

## Pre-Submission Checklist

1. [x] **Public Repository Live**: `https://github.com/duongynhi000006-tech/nosanaproof-mcp` (MIT License, zero secrets, zero runtime deps).
2. [x] **Stateless Edge Demo Live**: `https://nosanaproof-mcp.pages.dev` (`/health`, `/mcp` MCP `2025-03-26`, `/.well-known/mcp/server-card.json`, `/NosanaProof_MCP_Nosana_28k_Proposal.pdf`).
3. [x] **Integrity & Determinism Sealed**: `npm test` (`18/18` PASS), `npm run verify` (`24/24` tracked files + `SHA256SUMS.txt`), `npm run self-test` (`18/18` fixtures), `npm run pdf:check` (byte-exact PASS).
4. [x] **All 5 Verbatim `grants.nosana.com` Criteria Covered**: Technical approach, Ecosystem impact, Roadmap clarity, Team capability, and **Depth & relevance of Nosana compute usage** (M1–M3 live `vLLM`/`Ollama`/`ComfyUI` GPU benchmark corpus).
5. [x] **Protocol Fluency Verified**: All 6 official Mainnet Solana program IDs pinned (`nosJhNR...`, `nosXBV...`, `nosNeZ...`, `nosScm...`, `nosPdZ...`, `nosRB8...`), `NNP-0001` transition & safe stake-unwinding documented, Job Definition `v0.1` schema exact.
6. [x] **Applicant Identity Exact**: `Nguyen Quang Huy` (Hanoi, Vietnam), `duongynhi000005@gmail.com`, Telegram `@nhi2183`, GitHub `duongynhi000006-tech`, `$0` prior grant funding, `0%` equity.
