# Contributing to NosanaProof-MCP

Thank you for contributing to `NosanaProof-MCP`. All contributions are licensed under the MIT License.

## Development Standards

1. **Zero Runtime Dependencies**: Keep `lib/*` and `functions/*` pure Web-Standard ESM (`Uint8Array`, `TextEncoder`, `BigInt`) with zero `node:*`, `Buffer`, or `process.*` usage.
2. **Fail-Closed Validation**: Never coerce explicit wrong-type, negative, or whitespace-smuggled security inputs to permissive defaults.
3. **Synthetic Fixtures Only**: Never commit private keys, Solana keypairs, Nosana API keys, or live PII; tag all test vectors with `synthetic_calibration_fixture: true`.
4. **Verification Gate**: Before opening a PR, run `npm test`, `npm run verify`, `npm run self-test`, and `npm run pdf:check`.
