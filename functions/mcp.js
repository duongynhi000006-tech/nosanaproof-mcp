// NosanaProof-MCP v1.0.0 -- Cloudflare Pages Function: POST/OPTIONS /mcp
import { handleMcpRequest } from "../lib/nosanaproof_mcp_core.mjs";

export async function onRequest(context) {
  return handleMcpRequest(context.request);
}
