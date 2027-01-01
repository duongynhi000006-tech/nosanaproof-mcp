#!/usr/bin/env node
// NosanaProof-MCP v1.0.0 -- Deterministic 1-Page US Letter Proposal PDF Generator (Zero Dependencies)
// Outputs public/NosanaProof_MCP_Nosana_28k_Proposal.pdf (612 x 792 pt, Helvetica / Helvetica-Bold)

import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");
const PDF_PATH = path.join(ROOT, "public", "NosanaProof_MCP_Nosana_28k_Proposal.pdf");

function escPdf(text) {
  return String(text)
    .replace(/[^\x20-\x7e]/g, " ")
    .replace(/\\/g, "\\\\")
    .replace(/\(/g, "\\(")
    .replace(/\)/g, "\\)");
}

function buildContentStream() {
  const cmds = [];
  const rgbFill = (r, g, b) => cmds.push(`${r.toFixed(3)} ${g.toFixed(3)} ${b.toFixed(3)} rg`);
  const rgbStroke = (r, g, b) => cmds.push(`${r.toFixed(3)} ${g.toFixed(3)} ${b.toFixed(3)} RG`);
  const rectFill = (x, y, w, h) => cmds.push(`${x} ${y} ${w} ${h} re f`);
  const rectStroke = (x, y, w, h, lw = 0.7) => cmds.push(`${lw} w ${x} ${y} ${w} ${h} re S`);
  const line = (x1, y1, x2, y2, lw = 0.8) => cmds.push(`${lw} w ${x1} ${y1} m ${x2} ${y2} l S`);
  const text = (font, size, x, y, str) => {
    cmds.push(`BT /${font} ${size} Tf 1 0 0 1 ${x} ${y} Tm (${escPdf(str)}) Tj ET`);
  };

  // Top Header Banner (Deep Nosana Forest Black + Neon Emerald Accent Bar)
  rgbFill(0.039, 0.114, 0.086);
  rectFill(0, 706, 612, 86);
  rgbFill(0.063, 0.827, 0.490);
  rectFill(0, 702, 612, 4);

  // Header Typography (13.6 Tf keeps wide right margin on 612pt US Letter)
  rgbFill(0.280, 0.945, 0.650);
  text("F2", 8.2, 34, 773, "NOSANA GRANTS PROGRAM  |  DEVELOPER TOOLING & AI INFRASTRUCTURE  |  MIT OPEN SOURCE");
  rgbFill(1, 1, 1);
  text("F2", 13.6, 34, 751, "NosanaProof-MCP v1.0.0 -- GPU Workload, Solana & NNP-0001 Verifier");
  rgbFill(0.810, 0.940, 0.880);
  text("F1", 8.0, 34, 734, "Job Def v0.1 Sandbox  |  6 Official Solana Program Pins  |  NNP-0001 Safe Unwind & Pools  |  vLLM/PyTorch SARIF 2.1.0");
  rgbFill(0.640, 0.860, 0.770);
  text("F1", 7.3, 34, 718, "Applicant: Nguyen Quang Huy (Hanoi, Vietnam)  |  duongynhi000005@gmail.com  |  @nhi2183  |  github.com/duongynhi000006-tech/nosanaproof-mcp");

  // 4 Key Metric Cards
  const cards = [
    ["$28,000 Full Track", "12w (M1 $10k + M2 $9k + M3 $9k)"],
    ["$9,500 Pilot Opt", "4w Fast-Track + GPU Benchmark Kit"],
    ["34 Rules / 5 Tools", "6 Job + 6 Sol + 6 NNP + 16 SARIF"],
    ["6 Solana Pins | MIT", "Zero-Dep ESM | 18/18 Synth Fixtures"],
  ];
  for (let i = 0; i < 4; i++) {
    const cx = 34 + i * 138;
    rgbFill(0.945, 0.986, 0.969);
    rectFill(cx, 646, 130, 44);
    rgbStroke(0.710, 0.890, 0.810);
    rectStroke(cx, 646, 130, 44, 0.7);
    rgbFill(0.039, 0.165, 0.118);
    text("F2", 10.0, cx + 8, 673, cards[i][0]);
    rgbFill(0.210, 0.350, 0.290);
    text("F1", 7.0, cx + 8, 657, cards[i][1]);
  }

  // Section 1: Problem & Working Solution (v1.0.0 Already Delivered)
  rgbFill(0.035, 0.510, 0.330);
  text("F2", 10.2, 34, 626, "1. DECENTRALIZED GPU SECURITY GAP & WORKING v1.0.0 ARCHITECTURE");
  rgbStroke(0.063, 0.827, 0.490);
  line(34, 622, 578, 622, 0.9);

  const sec1Lines = [
    "AI builders deploying containers on Nosana GPUs face protocol- and ML-specific risks missed by generic scanners: unpinned :latest GPU images,",
    "privileged/docker.sock escapes, unauthenticated 0.0.0.0 vLLM servers, pickle/torch.load RCE, insolvent VaultAccount escrows, and voided",
    "reward accounts during NNP-0001 unstaking. NosanaProof-MCP v1.0.0 ships today (0 runtime deps, pure Web-Standard ESM, MCP 2025-03-26):",
    "- Pillar 1 (NJOB-01..06): Nosana Job Definition v0.1 (container/run), pinned tags/@sha256, GPU & timeout/replica caps, 1..65535 expose ports.",
    "- Pillar 2 (NSOL-01..06): Base58 32B pinning of all 6 official Mainnet IDs (Jobs nosJhNR.., NOS nosXBV.., Nodes nosNeZ.., Staking nosScm..,",
    "  Pools nosPdZ.., Rewards nosRB8..), 6-dec NOS 100M supply cap, exact BigInt VaultAccount escrow solvency, 19-instr lifecycle, audited nodes.",
    "- Pillar 3 (NSTK-01..06): NNP-0001 safe stake-unwinding (14..365d, 1x..4x xNOS, blocks UNSTAKE w/ unclaimed > 0), Pools & Merkle+HMAC.",
    "- Pillar 4 (NSEC-01..16): Comment-stripped static auditor for Nosana jobs, Dockerfiles, @nosana/sdk, and vLLM/PyTorch emitting SARIF 2.1.0.",
  ];
  rgbFill(0.095, 0.165, 0.135);
  let y = 609;
  for (const ln of sec1Lines) {
    text("F1", 7.6, 34, y, ln);
    y -= 11.4;
  }

  // Section 2: Explicit Alignment With All 5 Verbatim grants.nosana.com Criteria
  rgbFill(0.035, 0.510, 0.330);
  text("F2", 10.2, 34, 504, "2. ALIGNMENT WITH ALL 5 VERBATIM NOSANA GRANTS COMMITTEE CRITERIA");
  rgbStroke(0.063, 0.827, 0.490);
  line(34, 500, 578, 500, 0.9);

  const leftCrit = [
    ["1. Strength of Technical Approach:", "Working v1.0.0 upfront: pure-JS Base58 32B Solana verifier, exact BigInt Vault/xNOS/BPS math, payload-bound RFC 6962 Merkle (leaf_index bit-path parity), and CWE-59 O_NOFOLLOW CLI."],
    ["2. Ecosystem & Community Impact:", "Stateless MCP 2025-03-26 endpoint (nosanaproof-mcp.pages.dev) plugs into Claude, Cursor, and GitHub SARIF CI at $0/mo so every Nosana AI builder ships safe GPU containers."],
    ["3. Clarity & Feasibility of Roadmap:", "Verifiable MIT milestones with deterministic test suites, reusable GitHub Actions, and a $9,500 4-week Fast-Track Pilot option alongside the $28,000 12-week full track."],
  ];
  const rightCrit = [
    ["4. Team Capability (Solo Open-Source):", "Solo independent developer (Nguyen Quang Huy) delivering zero-dependency, battle-tested ESM + SARIF verification infrastructure verified in airgapped read-only sandboxes."],
    ["5. Depth & Relevance of Nosana Compute Usage:", "M0 (v1.0.0) stays honestly off-chain (18 synthetic fixtures). M1-M3 directly consume grant Nosana GPU credits to run an open Nosana Deployment Benchmark & Pre-Flight Audit Corpus validating live vLLM, Ollama, and ComfyUI container/run jobs end-to-end on Nosana GPUs."],
  ];

  function drawCritCol(xStart, items) {
    let cy = 486;
    for (const [hdr, body] of items) {
      rgbFill(0.039, 0.165, 0.118);
      text("F2", 8.0, xStart, cy, hdr);
      cy -= 10.2;
      rgbFill(0.160, 0.250, 0.210);
      const words = body.split(" ");
      let cur = "";
      for (const w of words) {
        if ((cur + " " + w).trim().length > 66) {
          text("F1", 7.2, xStart, cy, cur);
          cy -= 9.5;
          cur = w;
        } else {
          cur = (cur + " " + w).trim();
        }
      }
      if (cur) {
        text("F1", 7.2, xStart, cy, cur);
        cy -= 12.5;
      }
    }
  }
  drawCritCol(34, leftCrit);
  drawCritCol(314, rightCrit);

  // Section 3: Milestone Plan & Nosana GPU Compute Corpus Table
  rgbFill(0.035, 0.510, 0.330);
  text("F2", 10.2, 34, 336, "3. MILESTONE PLAN: $28,000 FULL TRACK (12w) OR $9,500 PILOT OPTION (4w)");
  rgbStroke(0.063, 0.827, 0.490);
  line(34, 332, 578, 332, 0.9);

  rgbFill(0.039, 0.114, 0.086);
  rectFill(34, 310, 544, 17);
  rgbFill(1, 1, 1);
  text("F2", 7.8, 40, 316, "Milestone");
  text("F2", 7.8, 92, 316, "Window");
  text("F2", 7.8, 142, 316, "Budget");
  text("F2", 7.8, 190, 316, "Concrete MIT Deliverables & Live Nosana GPU Compute Verification Criteria");

  const rows = [
    ["Pilot Opt", "Weeks 1-4", "$9,500", "Fast-Track Pilot: Nosana SARIF GitHub Action + vLLM/Ollama container/run pre-flight benchmark kit"],
    ["M1 (v1.1)", "Weeks 1-4", "$10,000", "Nosana CLI/SDK pre-flight plugin + SARIF CI Action + live vLLM & Ollama GPU benchmark runs"],
    ["M2 (v1.2)", "Weeks 5-8", "$9,000", "ComfyUI & multi-op GPU workload corpus on Nosana markets + NNP-0001 safe-unwind SDK guard"],
    ["M3 (v1.3)", "Weeks 9-12", "$9,000", "Public Nosana Pre-Flight Audit Corpus (50+ real GPU templates), IDE MCP blueprints & MIT handover"],
  ];
  let ry = 290;
  for (let i = 0; i < rows.length; i++) {
    rgbFill(i === 0 ? 0.915 : (i % 2 === 1 ? 0.960 : 1.0), i === 0 ? 0.985 : (i % 2 === 1 ? 0.990 : 1.0), i === 0 ? 0.955 : (i % 2 === 1 ? 0.978 : 1.0));
    rectFill(34, ry, 544, 20);
    rgbStroke(0.760, 0.890, 0.830);
    rectStroke(34, ry, 544, 20, 0.5);
    rgbFill(0.039, 0.165, 0.118);
    text("F2", 7.5, 40, ry + 7, rows[i][0]);
    rgbFill(0.160, 0.250, 0.210);
    text("F1", 7.5, 92, ry + 7, rows[i][1]);
    rgbFill(0.035, 0.510, 0.330);
    text("F2", 7.5, 142, ry + 7, rows[i][2]);
    rgbFill(0.100, 0.175, 0.145);
    text("F1", 7.1, 190, ry + 7, rows[i][3]);
    ry -= 20;
  }

  // Section 4: Verification Commands & Technical Invariants Box
  rgbFill(0.035, 0.510, 0.330);
  text("F2", 10.2, 34, 206, "4. REPRODUCIBLE VERIFICATION & HONEST SCOPE");
  rgbStroke(0.063, 0.827, 0.490);
  line(34, 202, 578, 202, 0.9);

  rgbFill(0.945, 0.986, 0.969);
  rectFill(34, 148, 544, 48);
  rgbStroke(0.710, 0.890, 0.810);
  rectStroke(34, 148, 544, 48, 0.6);
  rgbFill(0.080, 0.165, 0.130);
  text("F1", 7.8, 42, 183, "Offline Audit (Node >= 20, 0 deps):  npm test (18/18 PASS)  |  npm run verify  |  npm run self-test (18/18 fixtures)  |  npm run pdf:check");
  text("F1", 7.8, 42, 170, "Hosted Stateless Endpoints:  GET https://nosanaproof-mcp.pages.dev/health  |  POST https://nosanaproof-mcp.pages.dev/mcp (MCP 2025-03-26)");
  text("F1", 7.8, 42, 157, "Honest Scope: M0 v1.0.0 is an off-chain deterministic verifier (18 synthetic fixtures, zero key custody); M1-M3 execute live Nosana GPU runs.");

  // Section 5: Budget Split & Non-Duplication Disclosures
  rgbFill(0.035, 0.510, 0.330);
  text("F2", 10.2, 34, 128, "5. BUDGET ALLOCATION, COMPUTE CREDITS & DISCLOSURES");
  rgbStroke(0.063, 0.827, 0.490);
  line(34, 124, 578, 124, 0.9);

  const discLines = [
    "- Budget Split (USDC / NOS + Nosana GPU Credits): Engineering 78% ($21,840) | GPU Benchmark & QA 14% ($3,920) | Docs & Hosting 8% ($2,240).",
    "- Non-Dilutive MIT Open Source: NosanaProof-MCP has received $0 USD in prior grant funding, has zero duplicate applications elsewhere,",
    "  offers 0% equity, and releases 100% of code, schemas, benchmark templates, and SARIF rules under the permissive MIT License.",
    "- Applicant: Nguyen Quang Huy (Hanoi, Vietnam, duongynhi000005@gmail.com, Telegram @nhi2183, GitHub duongynhi000006-tech).",
  ];
  rgbFill(0.095, 0.165, 0.135);
  let dy = 110;
  for (const dl of discLines) {
    text("F1", 7.6, 34, dy, dl);
    dy -= 11.2;
  }

  // Footer
  rgbStroke(0.710, 0.890, 0.810);
  line(34, 52, 578, 52, 0.6);
  rgbFill(0.280, 0.420, 0.360);
  text("F1", 7.3, 34, 38, "Submitted to: Nosana Grants Program (https://grants.nosana.com/)  |  Application Form: https://forms.gle/1CzV4UdkiFov1Bhp8");
  text("F1", 7.3, 34, 27, "NosanaProof-MCP v1.0.0  |  Nguyen Quang Huy  |  https://github.com/duongynhi000006-tech/nosanaproof-mcp  |  Page 1 of 1");

  return cmds.join("\n") + "\n";
}

export function generateProposalPdfBytes() {
  const streamBody = buildContentStream();
  const streamLen = Buffer.byteLength(streamBody, "ascii");

  const objects = [
    "1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
    "2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
    "3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R /F2 5 0 R >> >> /Contents 6 0 R >>\nendobj\n",
    "4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n",
    "5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>\nendobj\n",
    `6 0 obj\n<< /Length ${streamLen} >>\nstream\n${streamBody}endstream\nendobj\n`,
    "7 0 obj\n<< /Title (NosanaProof-MCP v1.0.0 - Nosana Grants Program Proposal) /Author (Nguyen Quang Huy) /Creator (NosanaProof-MCP Deterministic PDF Builder) /Producer (NosanaProof-MCP v1.0.0) /CreationDate (D:20270101000000Z) >>\nendobj\n",
  ];

  let pdf = "%PDF-1.4\n%\x25\x25\x25\x25\n";
  const offsets = [0];
  for (const obj of objects) {
    offsets.push(Buffer.byteLength(pdf, "ascii"));
    pdf += obj;
  }
  const xrefPos = Buffer.byteLength(pdf, "ascii");
  pdf += `xref\n0 ${objects.length + 1}\n`;
  pdf += "0000000000 65535 f \n";
  for (let i = 1; i < offsets.length; i++) {
    pdf += String(offsets[i]).padStart(10, "0") + " 00000 n \n";
  }
  pdf += `trailer\n<< /Size ${objects.length + 1} /Root 1 0 R /Info 7 0 R >>\nstartxref\n${xrefPos}\n%%EOF\n`;
  return Buffer.from(pdf, "ascii");
}

function main() {
  const checkOnly = process.argv.includes("--check");
  const expectedBytes = generateProposalPdfBytes();
  const expectedHash = crypto.createHash("sha256").update(expectedBytes).digest("hex");

  if (checkOnly) {
    if (!fs.existsSync(PDF_PATH)) {
      console.error("FAIL: proposal PDF missing:", PDF_PATH);
      process.exit(1);
    }
    const actualBytes = fs.readFileSync(PDF_PATH);
    const actualHash = crypto.createHash("sha256").update(actualBytes).digest("hex");
    if (actualHash !== expectedHash || actualBytes.length !== expectedBytes.length) {
      console.error("FAIL: proposal PDF mismatch", { actualHash, expectedHash });
      process.exit(1);
    }
    console.log(JSON.stringify({ ok: true, mode: "check", pdf_bytes: actualBytes.length, pdf_sha256: actualHash }, null, 2));
    return;
  }

  fs.mkdirSync(path.dirname(PDF_PATH), { recursive: true });
  fs.writeFileSync(PDF_PATH, expectedBytes);
  console.log(JSON.stringify({ ok: true, mode: "write", pdf_bytes: expectedBytes.length, pdf_sha256: expectedHash }, null, 2));
}

if (process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url))) {
  main();
}
