// NosanaProof-MCP v1.0.0 -- Cloudflare Pages Function: GET/OPTIONS /health
import { handleHealthRequest } from "../lib/nosanaproof_mcp_core.mjs";

export async function onRequest(context) {
  return handleHealthRequest(context.request);
}
