#!/usr/bin/env node
// NosanaProof-MCP v1.0.0 -- Stage 1 Deterministic Integrity, Purity & SHA256SUMS Verifier

import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { fileURLToPath } from "node:url";

import { NOSANA_OFFICIAL_PROGRAMS } from "../lib/nosanaproof_crypto.mjs";
import { getRuleCatalogSummary } from "../lib/nosanaproof_engine.mjs";
import { MCP_TOOLS } from "../lib/nosanaproof_mcp_core.mjs";
import { runCalibrationSuite } from "../lib/nosanaproof_vectors.mjs";
import { generateProposalPdfBytes } from "./build_proposal_pdf.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");

const EDGE_PURE_FILES = [
  "lib/nosanaproof_crypto.mjs",
  "lib/nosanaproof_engine.mjs",
  "lib/nosanaproof_vectors.mjs",
  "lib/nosanaproof_mcp_core.mjs",
  "functions/health.js",
  "functions/mcp.js",
];

const TEXT_EXTENSIONS = new Set([".mjs", ".js", ".json", ".md", ".html", ".txt"]);

function sha256File(absPath) {
  return crypto.createHash("sha256").update(fs.readFileSync(absPath)).digest("hex");
}

function walkStageFiles(dir, relBase = "") {
  const out = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const abs = path.join(dir, entry.name);
    const rel = relBase ? `${relBase}/${entry.name}` : entry.name;
    const lst = fs.lstatSync(abs);
    if (lst.isSymbolicLink()) throw new Error(`SYMLINK_FORBIDDEN: ${rel}`);
    if (entry.name === ".git" || entry.name === "wrangler.toml" || entry.name === "node_modules") {
      throw new Error(`FORBIDDEN_ARTIFACT: ${rel}`);
    }
    if (entry.isDirectory()) out.push(...walkStageFiles(abs, rel));
    else if (entry.isFile()) out.push(rel);
  }
  return out.sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
}

function main() {
  const writeSums = process.argv.includes("--write-sums");
  const manifestPath = path.join(ROOT, "manifests", "stage_manifest.json");
  const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
  const expectedTracked = [...manifest.tracked_files].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));

  const allFiles = walkStageFiles(ROOT);
  const actualTracked = allFiles.filter((f) => f !== "SHA256SUMS.txt");

  const errors = [];
  if (JSON.stringify(actualTracked) !== JSON.stringify(expectedTracked)) {
    errors.push(`TRACKED_MISMATCH: actual=${actualTracked.length} expected=${expectedTracked.length}`);
    for (const f of actualTracked) if (!expectedTracked.includes(f)) errors.push(`EXTRA_FILE: ${f}`);
    for (const f of expectedTracked) if (!actualTracked.includes(f)) errors.push(`MISSING_FILE: ${f}`);
  }

  for (const rel of actualTracked) {
    const abs = path.join(ROOT, rel);
    const ext = path.extname(rel).toLowerCase();
    const isText = TEXT_EXTENSIONS.has(ext) || rel === "LICENSE" || rel === "public/_headers";
    if (isText) {
      const buf = fs.readFileSync(abs);
      if (buf.includes(0x0d)) errors.push(`CRLF_DETECTED: ${rel}`);
    }
  }

  for (const rel of EDGE_PURE_FILES) {
    const src = fs.readFileSync(path.join(ROOT, rel), "utf8");
    if (/\bnode:|\bBuffer\b|\bprocess\./.test(src)) {
      errors.push(`EDGE_IMPURE: ${rel}`);
    }
  }

  const headersRaw = fs.readFileSync(path.join(ROOT, "public/_headers"), "utf8");
  if (!/^\/\*\s*$/m.test(headersRaw)) errors.push("HEADERS_MISSING_CATCHALL");
  if (/^\s*\/\//m.test(headersRaw)) errors.push("HEADERS_SLASH_COMMENT_FORBIDDEN");

  const htmlRaw = fs.readFileSync(path.join(ROOT, "public/index.html"), "utf8");
  if (/<script\b/i.test(htmlRaw)) errors.push("HTML_SCRIPT_FORBIDDEN");
  if (/https?:\/\//i.test(htmlRaw)) errors.push("HTML_EXTERNAL_URL_FORBIDDEN");

  const card = JSON.parse(fs.readFileSync(path.join(ROOT, "public/.well-known/mcp/server-card.json"), "utf8"));
  const catalog = getRuleCatalogSummary();
  const suite = runCalibrationSuite();
  if (catalog.total_rules !== 34) errors.push(`RULE_COUNT_MISMATCH: ${catalog.total_rules}`);
  if (MCP_TOOLS.length !== 5) errors.push(`TOOL_COUNT_MISMATCH: ${MCP_TOOLS.length}`);
  if (card.protocol_version !== "2025-03-26") errors.push("SERVER_CARD_PROTOCOL_MISMATCH");
  if (JSON.stringify(card.tools) !== JSON.stringify(MCP_TOOLS.map((t) => t.name))) {
    errors.push("SERVER_CARD_TOOLS_MISMATCH");
  }
  if (!suite.all_matched || suite.total_fixtures !== 18) {
    errors.push(`SUITE_MISMATCH: matched=${suite.matched_fixtures}/${suite.total_fixtures}`);
  }

  const pdfAbs = path.join(ROOT, "public/NosanaProof_MCP_Nosana_28k_Proposal.pdf");
  const pdfBuf = fs.readFileSync(pdfAbs);
  const expectedPdfBuf = generateProposalPdfBytes();
  if (!pdfBuf.subarray(0, 8).toString("ascii").startsWith("%PDF-1.4") || !pdfBuf.subarray(pdfBuf.length - 16).toString("ascii").includes("%%EOF")) {
    errors.push("PDF_STRUCTURE_INVALID");
  }
  if (!pdfBuf.equals(expectedPdfBuf)) {
    errors.push("PDF_DETERMINISM_MISMATCH");
  }

  const sumLines = [];
  let trackedBytes = 0;
  for (const rel of expectedTracked) {
    const abs = path.join(ROOT, rel);
    trackedBytes += fs.statSync(abs).size;
    sumLines.push(`${sha256File(abs)}  ${rel}`);
  }
  const expectedSumsText = sumLines.join("\n") + "\n";
  const sumsPath = path.join(ROOT, "SHA256SUMS.txt");

  if (writeSums) {
    fs.writeFileSync(sumsPath, expectedSumsText, "utf8");
  } else {
    if (!fs.existsSync(sumsPath) || fs.readFileSync(sumsPath, "utf8") !== expectedSumsText) {
      errors.push("SHA256SUMS_MISMATCH_OR_MISSING");
    }
  }

  if (errors.length > 0) {
    console.error(JSON.stringify({ ok: false, errors }, null, 2));
    process.exit(1);
  }

  const sumsBytes = fs.statSync(sumsPath).size;
  const sumsSha256 = sha256File(sumsPath);
  const inclLines = [...expectedTracked, "SHA256SUMS.txt"]
    .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0))
    .map((rel) => `${sha256File(path.join(ROOT, rel))}  ${rel}`)
    .join("\n") + "\n";
  const incl25Sha256 = crypto.createHash("sha256").update(inclLines, "utf8").digest("hex");

  console.log(JSON.stringify({
    ok: true,
    project: "nosanaproof-mcp",
    version: "1.0.0",
    pinned_program_count: Object.keys(NOSANA_OFFICIAL_PROGRAMS).length,
    tracked_files: expectedTracked.length,
    total_files_incl_sums: expectedTracked.length + 1,
    total_bytes: trackedBytes + sumsBytes,
    sha256sums_sha256: sumsSha256,
    incl25_sha256: incl25Sha256,
    pdf_bytes: pdfBuf.length,
    pdf_sha256: sha256File(pdfAbs),
    total_rules: catalog.total_rules,
    catalog_sha256: catalog.catalog_sha256,
    suite_fixtures: `${suite.matched_fixtures}/${suite.total_fixtures}`,
    suite_digest_sha256: suite.suite_digest_sha256,
  }, null, 2));
}

main();
