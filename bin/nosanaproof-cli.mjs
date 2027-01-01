#!/usr/bin/env node
// NosanaProof-MCP v1.0.0 -- Hardened Zero-Dependency CLI with Pre-Import SHA-256 Companion Pins
// Includes CWE-59 atomic dangling-symlink protection (unconditional lstatSync + O_NOFOLLOW) on --out-json

import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { fileURLToPath, pathToFileURL } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");

const CLI_VERSION = "1.0.0";

const COMPANION_SHA256_PINS = Object.freeze({
  "lib/nosanaproof_crypto.mjs": "389073a4bfad3cb89ec6ac0ba99c5a7355b8310b0cb5cebd20c5a9170ff91533",
  "lib/nosanaproof_engine.mjs": "7c056fcf8fb56bb4f044bfe31cfc54a849d6027ba25f258b0b2bfadedcb08f9e",
  "lib/nosanaproof_vectors.mjs": "0904868eb3c77ec328d38138cd96017bf3f914e2a448b8c2b16ca7f63a2dbd1c",
  "lib/nosanaproof_mcp_core.mjs": "717c89ee9273bf2d632842841fdcbb9f2f30e0395a89c36dd973f745b962860a",
});

// Narrow secret-only firewall: blocks sensitive tokens/keys while permitting benign CI vars (GITHUB_ACTIONS, GITHUB_REPOSITORY)
const FORBIDDEN_ENV_RE = /(?:GITHUB_TOKEN|GITHUB_PAT|GH_TOKEN|CLOUDFLARE_API_TOKEN|CF_API_TOKEN|NOSANA_API_KEY|API_KEY|API_TOKEN|ACCESS_TOKEN|SECRET_KEY|CLIENT_SECRET|PRIVATE_KEY|MNEMONIC|SEED_PHRASE|PASSWD|PASSWORD|KAGGLE_KEY|KAGGLE_USERNAME|ANTHROPIC_API_KEY|OPENAI_API_KEY|GEMINI_API_KEY|AWS_SECRET_ACCESS_KEY|VAST_API_KEY|RUNPOD_API_KEY|MODAL_TOKEN_SECRET)/i;
const FORBIDDEN_OUT_TOKEN_RE = /(?:kaggle|token|secret|key|env|cred|passwd|password|private|mnemonic)/i;

function fail(code, reason, detail = "") {
  process.stderr.write(JSON.stringify({ ok: false, error: reason, detail }) + "\n");
  process.exit(code);
}

function checkForbiddenEnv() {
  for (const k of Object.keys(process.env)) {
    if (FORBIDDEN_ENV_RE.test(k) && String(process.env[k] || "").length > 0) {
      fail(2, "FORBIDDEN_ENV_FIREWALL", `Sensitive environment variable detected: ${k}`);
    }
  }
}

function validateOutJsonPath(rawPath) {
  if (typeof rawPath !== "string" || rawPath.trim().length === 0) fail(2, "INVALID_OUT_JSON", "Empty --out-json path");
  if (rawPath.includes("\0") || rawPath.includes("..")) fail(2, "INVALID_OUT_JSON", "Path traversal or NUL byte forbidden");
  const base = path.basename(rawPath);
  if (!base.endsWith(".json")) fail(2, "INVALID_OUT_JSON", "--out-json file must end with .json");
  if (FORBIDDEN_OUT_TOKEN_RE.test(base)) fail(2, "INVALID_OUT_JSON", "Sensitive keyword forbidden in --out-json filename");
  const resolved = path.resolve(rawPath);
  try {
    const lst = fs.lstatSync(resolved);
    if (lst.isSymbolicLink() || !lst.isFile()) fail(2, "OUT_JSON_SYMLINK_FORBIDDEN", "Target --out-json cannot be a symlink or directory");
  } catch (err) {
    if (!err || err.code !== "ENOENT") fail(2, "INVALID_OUT_JSON", "Unable to inspect --out-json target");
  }
  let cur = path.dirname(resolved);
  while (true) {
    let plst;
    try {
      plst = fs.lstatSync(cur);
    } catch {
      fail(2, "INVALID_OUT_JSON", "Parent directory of --out-json missing");
    }
    if (plst.isSymbolicLink() || !plst.isDirectory()) {
      fail(2, "OUT_JSON_SYMLINK_FORBIDDEN", "Ancestor directory cannot be a symlink");
    }
    const parent = path.dirname(cur);
    if (parent === cur) break;
    cur = parent;
  }
  return resolved;
}

function writeOutJsonSafe(outJson, serialized) {
  const flags = fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_TRUNC | (fs.constants.O_NOFOLLOW || 0);
  let fd;
  try {
    fd = fs.openSync(outJson, flags, 0o600);
    if (!fs.fstatSync(fd).isFile()) fail(2, "OUT_JSON_SYMLINK_FORBIDDEN", "--out-json fd is not a regular file");
    fs.writeFileSync(fd, serialized, "utf8");
  } catch (err) {
    if (err && (err.code === "ELOOP" || err.code === "EMLINK")) fail(2, "OUT_JSON_SYMLINK_FORBIDDEN", "Refused to follow symlink on --out-json");
    fail(2, "OUT_JSON_WRITE_FAILED", err && err.message ? err.message : String(err));
  } finally {
    if (fd !== undefined) {
      try {
        fs.closeSync(fd);
      } catch (closeErr) {
        void closeErr;
      }
    }
  }
}

function verifyCompanionFile(relPath, expectedHex) {
  const absPath = path.join(ROOT, relPath);
  let lst;
  try {
    lst = fs.lstatSync(absPath);
  } catch {
    fail(2, "COMPANION_MISSING", relPath);
  }
  if (lst.isSymbolicLink() || !lst.isFile()) fail(2, "COMPANION_SYMLINK_OR_NONFILE", relPath);
  if (process.platform !== "win32" && (lst.mode & 0o002) !== 0) fail(2, "COMPANION_WORLD_WRITABLE", relPath);
  const openFlags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0);
  let fd;
  let bytes;
  try {
    fd = fs.openSync(absPath, openFlags);
    const fst = fs.fstatSync(fd);
    if (!fst.isFile()) fail(2, "COMPANION_NONFILE_FD", relPath);
    if (process.platform !== "win32" && (fst.mode & 0o002) !== 0) fail(2, "COMPANION_WORLD_WRITABLE", relPath);
    bytes = fs.readFileSync(fd);
  } catch {
    fail(2, "COMPANION_OPEN_FAILED", relPath);
  } finally {
    if (fd !== undefined) {
      try {
        fs.closeSync(fd);
      } catch (closeErr) {
        void closeErr;
      }
    }
  }
  const actualBuf = crypto.createHash("sha256").update(bytes).digest();
  const expectedBuf = Buffer.from(expectedHex, "hex");
  if (actualBuf.length !== expectedBuf.length || !crypto.timingSafeEqual(actualBuf, expectedBuf)) {
    fail(2, "COMPANION_SHA256_MISMATCH", `${relPath}: expected=${expectedHex} actual=${actualBuf.toString("hex")}`);
  }
  return absPath;
}

function verifyAllCompanions() {
  const verified = {};
  for (const [rel, pin] of Object.entries(COMPANION_SHA256_PINS)) {
    verified[rel] = verifyCompanionFile(rel, pin);
  }
  return verified;
}

function parseArgs(argv) {
  const opts = { mode: null, inputPath: null, outJson: null, sarif: false };
  const allowedModes = new Set([
    "--version",
    "--self-test",
    "--catalog",
    "--audit-job",
    "--audit-solana",
    "--audit-staking",
    "--audit-source",
  ]);
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--sarif") {
      opts.sarif = true;
      continue;
    }
    if (arg === "--out-json") {
      if (i + 1 >= argv.length) fail(2, "MISSING_FLAG_VALUE", "--out-json requires path");
      opts.outJson = validateOutJsonPath(argv[++i]);
      continue;
    }
    if (allowedModes.has(arg)) {
      if (opts.mode !== null) fail(2, "MULTIPLE_MODES", `Conflicting mode flags: ${opts.mode} and ${arg}`);
      opts.mode = arg;
      if (arg.startsWith("--audit-")) {
        if (i + 1 >= argv.length) fail(2, "MISSING_FLAG_VALUE", `${arg} requires input file path`);
        opts.inputPath = argv[++i];
      }
      continue;
    }
    fail(2, "UNKNOWN_FLAG", `Unrecognized CLI flag: ${arg}`);
  }
  return opts;
}

function readRegularInputFile(filePath) {
  const resolved = path.resolve(filePath);
  let lst;
  try {
    lst = fs.lstatSync(resolved);
  } catch {
    fail(2, "INPUT_MISSING", filePath);
  }
  if (lst.isSymbolicLink() || !lst.isFile()) fail(2, "INPUT_INVALID", filePath);
  const openFlags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0);
  let fd;
  try {
    fd = fs.openSync(resolved, openFlags);
    return fs.readFileSync(fd, "utf8");
  } catch {
    fail(2, "INPUT_READ_ERROR", filePath);
  } finally {
    if (fd !== undefined) {
      try {
        fs.closeSync(fd);
      } catch (closeErr) {
        void closeErr;
      }
    }
  }
}

function readJsonInput(filePath) {
  try {
    return JSON.parse(readRegularInputFile(filePath));
  } catch {
    fail(2, "INPUT_JSON_PARSE_ERROR", filePath);
  }
}

function emitOutput(payload, outJson) {
  const serialized = JSON.stringify(payload, null, 2) + "\n";
  if (outJson) writeOutJsonSafe(outJson, serialized);
  process.stdout.write(serialized);
}

async function main() {
  checkForbiddenEnv();
  const argv = process.argv.slice(2);
  if (argv.length === 0) {
    process.stderr.write(
      JSON.stringify({
        ok: false,
        status: "HOLD",
        reason: "Zero-argument execution blocked (fail-closed). Pass --version, --self-test, --catalog, or --audit-{job|solana|staking|source} <file>.",
      }) + "\n"
    );
    process.exit(3);
  }
  const opts = parseArgs(argv);
  if (!opts.mode) fail(2, "NO_MODE_SPECIFIED", "Specify one action flag.");

  const verifiedPaths = verifyAllCompanions();

  if (opts.mode === "--version") {
    emitOutput({
      ok: true,
      cli: "nosanaproof-cli",
      version: CLI_VERSION,
      companions_verified: Object.keys(COMPANION_SHA256_PINS).length,
    }, opts.outJson);
    return;
  }

  const engine = await import(pathToFileURL(verifiedPaths["lib/nosanaproof_engine.mjs"]).href);
  const vectors = await import(pathToFileURL(verifiedPaths["lib/nosanaproof_vectors.mjs"]).href);

  if (opts.mode === "--catalog") {
    emitOutput({ ok: true, ...engine.getRuleCatalogSummary() }, opts.outJson);
    return;
  }
  if (opts.mode === "--self-test") {
    const suite = vectors.runCalibrationSuite();
    emitOutput({ ok: suite.all_matched, ...suite }, opts.outJson);
    if (!suite.all_matched) process.exit(1);
    return;
  }
  if (opts.mode === "--audit-job") {
    const res = engine.verifyJobDefinition(readJsonInput(opts.inputPath));
    emitOutput({ ok: res.passed, ...res }, opts.outJson);
    if (!res.passed) process.exit(1);
    return;
  }
  if (opts.mode === "--audit-solana") {
    const res = engine.verifySolanaProgramAndMarket(readJsonInput(opts.inputPath));
    emitOutput({ ok: res.passed, ...res }, opts.outJson);
    if (!res.passed) process.exit(1);
    return;
  }
  if (opts.mode === "--audit-staking") {
    const res = engine.verifyStakingAndRewards(readJsonInput(opts.inputPath));
    emitOutput({ ok: res.passed, ...res }, opts.outJson);
    if (!res.passed) process.exit(1);
    return;
  }
  if (opts.mode === "--audit-source") {
    const src = readRegularInputFile(opts.inputPath);
    const res = engine.auditNosanaWorkload(src, { filename: path.basename(opts.inputPath), sarif: opts.sarif });
    emitOutput({ ok: res.passed, ...res }, opts.outJson);
    if (!res.passed) process.exit(1);
  }
}

main().catch((err) => {
  fail(2, "UNHANDLED_CLI_ERROR", err && err.message ? err.message : String(err));
});
