# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 1.0.x   | Yes       |

## Security Design & Honest Scope

- **Zero Key Custody / Zero Signing**: `NosanaProof-MCP` is a deterministic, stateless offline verifier and static security auditor (`34` rules + OASIS SARIF `2.1.0`). It never stores Solana private keys, never signs transactions, and never makes outbound RPC calls.
- **Pure Web-Standard Edge Runtime**: `lib/*` and `functions/*` use zero Node.js built-ins (`node:*`, `Buffer`, `process.*`) and zero runtime npm dependencies.
- **Hardened CLI (`bin/nosanaproof-cli.mjs`)**: Pre-import SHA-256 companion pins (`lstatSync`, non-WW, `O_NOFOLLOW`, `timingSafeEqual`), narrow secret env firewall allowing benign CI metadata (`GITHUB_ACTIONS`, `GITHUB_REPOSITORY`), CWE-59 atomic dangling-symlink protection (`lstatSync` + `O_NOFOLLOW`) on `--out-json`, and fail-closed zero-argument exit (`rc=3`).
- **HTTP Edge Hardening (`public/_headers`, `functions/mcp.js`)**: Strict `default-src 'none'` CSP with zero `<script>`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `64 KiB` JSON-RPC body cap (`413`).

## Reporting a Vulnerability

Please report security issues privately to `duongynhi000005@gmail.com`. We aim to acknowledge reports within 48 hours.
