// NosanaProof-MCP v1.0.0 -- Stateless Web-Standard MCP Server Core (2025-03-26)
// Pure Web-Standard JavaScript ESM (zero Node APIs, zero runtime dependencies)

import { isPlainObj } from "./nosanaproof_crypto.mjs";
import {
  auditNosanaWorkload,
  ENGINE_VERSION,
  getRuleCatalogSummary,
  verifyJobDefinition,
  verifySolanaProgramAndMarket,
  verifyStakingAndRewards,
} from "./nosanaproof_engine.mjs";
import { runCalibrationSuite } from "./nosanaproof_vectors.mjs";

export const MCP_PROTOCOL_VERSION = "2025-03-26";
export const MAX_MCP_BODY_BYTES = 65536;

export const SERVER_INFO = Object.freeze({
  name: "nosanaproof-mcp",
  version: ENGINE_VERSION,
  title: "NosanaProof-MCP -- Deterministic Nosana GPU Compute, Solana Program & NNP-0001 Security Server",
});

const TD = new TextDecoder();

export const MCP_TOOLS = Object.freeze([
  {
    name: "nosanaproof_verify_job_definition",
    description:
      "Verify Nosana container Job Definition v0.1 (version '0.1', type 'container', unique container/run ops[].id), pinned non-:latest images or @sha256 digests, explicit GPU & timeout/replica budget bounds, strict expose ports (1..65535) & 4-octet bind_ip, container sandbox isolation, and zero plaintext env secrets (NJOB-01..06).",
    inputSchema: {
      type: "object",
      additionalProperties: true,
      properties: {
        version: { type: "string" },
        type: { type: "string" },
        timeout_seconds: { type: "integer" },
        ops: { type: "array" },
      },
      required: ["version", "type", "timeout_seconds", "ops"],
    },
  },
  {
    name: "nosanaproof_verify_solana_program_and_market",
    description:
      "Verify official 32-byte Base58 Nosana Solana Mainnet program pins (Jobs, NOS Token, Nodes, Staking, Pools, Rewards), 6-decimal NOS atomic supply cap (<= 100M NOS), market pricing/timeout bounds, exact BigInt VaultAccount escrow solvency, 19-instruction job lifecycle transitions, and audited node eligibility (NSOL-01..06).",
    inputSchema: {
      type: "object",
      additionalProperties: true,
      properties: {
        cluster: { type: "string", enum: ["mainnet-beta", "devnet"] },
        program_role: { type: "string", enum: ["jobs", "token_nos", "nodes", "staking", "pools", "rewards"] },
        program_id: { type: "string" },
        nos_mint_address: { type: "string" },
      },
      required: ["cluster", "program_role", "program_id", "nos_mint_address"],
    },
  },
  {
    name: "nosanaproof_verify_staking_and_rewards",
    description:
      "Verify NNP-0001 Nosana staking bounds (14..365 days, 1x..4x exact BigInt xNOS), safe UNSTAKE guard (blocks unstake with unclaimed_rewards_atomic > 0 to prevent reward-account voiding), post-UPSTAKE/EXTEND reflection sync, exact BPS reflection share, Pools vesting conservation, and payload-bound RFC 6962 Merkle+HMAC receipt (NSTK-01..06).",
    inputSchema: {
      type: "object",
      additionalProperties: true,
      properties: {
        staked_nos_atomic: { type: "string" },
        lock_duration_days: { type: "string" },
        claimed_xnos_atomic: { type: "string" },
        staking_action: { type: "string", enum: ["CLAIM", "UNSTAKE", "UPSTAKE", "EXTEND", "HOLD"] },
      },
      required: ["staked_nos_atomic", "lock_duration_days", "claimed_xnos_atomic", "staking_action"],
    },
  },
  {
    name: "nosanaproof_audit_nosana_workload",
    description:
      "Run comment-/string-stripped, per-function balanced-brace 16-rule static security auditor (NSEC-01..16) across Nosana Job Definitions, Dockerfiles, @nosana/sdk TS scripts, and Python GPU inference code (vLLM/Ollama/torch.load/HuggingFace) with optional OASIS SARIF 2.1.0 output.",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        source: { type: "string" },
        filename: { type: "string" },
        sarif: { type: "boolean" },
      },
      required: ["source"],
    },
  },
  {
    name: "nosanaproof_suite_summary",
    description:
      "Return the 34-rule NosanaProof-MCP catalog digest (including all 6 official Solana program IDs) and execute all 18 deterministic synthetic calibration fixtures (V01..V18) with canonical SHA-256 suite digest.",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        include_rules: { type: "boolean" },
      },
    },
  },
]);

function corsHeaders(extra = {}) {
  return {
    "access-control-allow-origin": "*",
    "access-control-allow-methods": "GET, POST, OPTIONS",
    "access-control-allow-headers": "content-type, accept, mcp-protocol-version",
    "cache-control": "no-store",
    "x-content-type-options": "nosniff",
    ...extra,
  };
}

function jsonResponse(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: corsHeaders({ "content-type": "application/json; charset=utf-8" }),
  });
}

function rpcError(id, code, message, status = 200) {
  return jsonResponse({ jsonrpc: "2.0", id: id ?? null, error: { code, message } }, status);
}

export function dispatchToolCall(name, args) {
  const safeArgs = isPlainObj(args) ? args : {};
  switch (name) {
    case "nosanaproof_verify_job_definition":
      return verifyJobDefinition(safeArgs);
    case "nosanaproof_verify_solana_program_and_market":
      return verifySolanaProgramAndMarket(safeArgs);
    case "nosanaproof_verify_staking_and_rewards":
      return verifyStakingAndRewards(safeArgs);
    case "nosanaproof_audit_nosana_workload":
      return auditNosanaWorkload(safeArgs.source, {
        filename: safeArgs.filename,
        sarif: safeArgs.sarif === true,
      });
    case "nosanaproof_suite_summary": {
      const suite = runCalibrationSuite();
      if (safeArgs.include_rules === true) {
        return { ...suite, catalog: getRuleCatalogSummary().rules };
      }
      return suite;
    }
    default:
      return null;
  }
}

export function handleHealthRequest(request) {
  if (request.method === "OPTIONS") {
    return new Response(null, { status: 204, headers: corsHeaders() });
  }
  if (request.method !== "GET") {
    return jsonResponse({ ok: false, error: "Method Not Allowed" }, 405);
  }
  const catalog = getRuleCatalogSummary();
  return jsonResponse({
    ok: true,
    service: SERVER_INFO.name,
    version: ENGINE_VERSION,
    mcp_protocol_version: MCP_PROTOCOL_VERSION,
    runtime: "stateless-web-standard-esm",
    total_rules: catalog.total_rules,
    rule_counts: catalog.counts,
    catalog_sha256: catalog.catalog_sha256,
    tools: MCP_TOOLS.map((t) => t.name),
    tool_count: MCP_TOOLS.length,
    endpoints: {
      health: "/health",
      mcp: "/mcp",
      server_card: "/.well-known/mcp/server-card.json",
    },
  });
}

export async function handleMcpRequest(request) {
  if (request.method === "OPTIONS") {
    return new Response(null, { status: 204, headers: corsHeaders() });
  }
  if (request.method !== "POST") {
    return jsonResponse({ jsonrpc: "2.0", id: null, error: { code: -32600, message: "POST required" } }, 405);
  }

  let rawBytes;
  try {
    const ab = await request.arrayBuffer();
    rawBytes = new Uint8Array(ab);
  } catch {
    return rpcError(null, -32700, "Failed to read request body", 400);
  }
  if (rawBytes.byteLength > MAX_MCP_BODY_BYTES) {
    return rpcError(null, -32600, `Request body exceeds ${MAX_MCP_BODY_BYTES} byte cap`, 413);
  }

  let rpc;
  try {
    rpc = JSON.parse(TD.decode(rawBytes));
  } catch {
    return rpcError(null, -32700, "Parse error: invalid JSON", 400);
  }

  if (!isPlainObj(rpc)) {
    return rpcError(null, -32600, "Invalid Request: JSON-RPC object required", 400);
  }
  if (rpc.jsonrpc !== "2.0" || typeof rpc.method !== "string") {
    return rpcError(rpc.id ?? null, -32600, "Invalid Request: jsonrpc 2.0 and method required", 400);
  }

  const isNotification = !Object.prototype.hasOwnProperty.call(rpc, "id") || rpc.id === undefined;
  if (rpc.method === "notifications/initialized" || (isNotification && rpc.method.startsWith("notifications/"))) {
    return new Response(null, { status: 204, headers: corsHeaders() });
  }

  const id = rpc.id ?? null;

  if (rpc.method === "initialize") {
    return jsonResponse({
      jsonrpc: "2.0",
      id,
      result: {
        protocolVersion: MCP_PROTOCOL_VERSION,
        capabilities: { tools: { listChanged: false } },
        serverInfo: SERVER_INFO,
      },
    });
  }

  if (rpc.method === "ping") {
    return jsonResponse({ jsonrpc: "2.0", id, result: {} });
  }

  if (rpc.method === "tools/list") {
    return jsonResponse({
      jsonrpc: "2.0",
      id,
      result: { tools: MCP_TOOLS },
    });
  }

  if (rpc.method === "tools/call") {
    const params = isPlainObj(rpc.params) ? rpc.params : {};
    const toolName = typeof params.name === "string" ? params.name : "";
    const toolResult = dispatchToolCall(toolName, params.arguments);
    if (toolResult === null) {
      return rpcError(id, -32601, `Unknown tool: ${toolName}`, 200);
    }
    return jsonResponse({
      jsonrpc: "2.0",
      id,
      result: {
        content: [{ type: "text", text: JSON.stringify(toolResult) }],
        structuredContent: toolResult,
        isError: false,
      },
    });
  }

  return rpcError(id, -32601, `Method not found: ${rpc.method}`, 200);
}
