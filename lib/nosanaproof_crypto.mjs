// NosanaProof-MCP v1.0.0 -- First-Principles Cryptographic & Solana Base58 Primitives
// Pure Web-Standard JavaScript ESM (Uint8Array, TextEncoder, BigInt only; zero runtime dependencies)

const TE = new TextEncoder();

export function utf8ToBytes(input) {
  if (input instanceof Uint8Array) return input;
  return TE.encode(String(input ?? ""));
}

export function bytesToHex(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

export function hexToBytes(hex) {
  if (typeof hex !== "string") throw new Error("hex must be string");
  const clean = hex.startsWith("0x") || hex.startsWith("0X") ? hex.slice(2) : hex;
  if (clean.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(clean)) {
    throw new Error("invalid hex string");
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function concatBytes(...parts) {
  let total = 0;
  for (const p of parts) total += p.length;
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

export function timingSafeHexEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  const la = a.toLowerCase();
  const lb = b.toLowerCase();
  if (la.length !== lb.length) return false;
  let diff = 0;
  for (let i = 0; i < la.length; i++) {
    diff |= la.charCodeAt(i) ^ lb.charCodeAt(i);
  }
  return diff === 0;
}

// ============================================================================
// 1. Strict Type, Plain-Object, BigInt & IPv4 Guards (Zero .trim() Smuggling!)
// ============================================================================

export function isPlainObj(x) {
  return x !== null && typeof x === "object" && !Array.isArray(x);
}

export function isStrictInt(v) {
  return typeof v === "number" && Number.isFinite(v) && Number.isSafeInteger(v);
}

export function parseStrictBigInt(val) {
  if (typeof val === "bigint") return val;
  if (typeof val === "number") {
    if (!Number.isFinite(val) || !Number.isInteger(val) || !Number.isSafeInteger(val)) return null;
    return BigInt(val);
  }
  if (typeof val === "string") {
    if (!/^-?[0-9]+$/.test(val)) return null;
    return BigInt(val);
  }
  return null;
}

export function parseNonNegBigInt(val) {
  const b = parseStrictBigInt(val);
  return b !== null && b >= 0n ? b : null;
}

export function absBigInt(x) {
  return x < 0n ? -x : x;
}

export function withinBpsExact(actual, expected, maxBps) {
  const a = parseNonNegBigInt(actual);
  const e = parseNonNegBigInt(expected);
  const bps = parseNonNegBigInt(maxBps);
  if (a === null || e === null || bps === null || e === 0n) return false;
  const diff = absBigInt(a - e);
  return diff * 10000n <= e * bps;
}

export function normalizeHex(raw) {
  if (typeof raw !== "string") return null;
  const body = raw.startsWith("0x") || raw.startsWith("0X") ? raw.slice(2) : raw;
  if (body.length === 0 || body.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(body)) {
    return null;
  }
  return body.toLowerCase();
}

export function isValidIpv4Strict(ip) {
  if (typeof ip !== "string") return false;
  return /^(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(?:\.(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3}$/.test(ip);
}

export function isSafeRelativeFilename(name) {
  if (typeof name !== "string" || name.length === 0 || name.length > 255) return false;
  if (/[\x00-\x1f\x7f]/.test(name)) return false;
  if (name.startsWith("/") || name.startsWith("\\") || /^[A-Za-z]:/.test(name)) return false;
  if (name.includes("..")) return false;
  return true;
}

// ============================================================================
// 2. First-Principles Base58 Decoder & Official Nosana Solana Program Registry
// ============================================================================

const BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const BASE58_MAP = new Map();
for (let i = 0; i < BASE58_ALPHABET.length; i++) {
  BASE58_MAP.set(BASE58_ALPHABET[i], BigInt(i));
}

export function decodeBase58(str) {
  if (typeof str !== "string" || str.length === 0 || str.length > 128) return null;
  let num = 0n;
  for (let i = 0; i < str.length; i++) {
    const val = BASE58_MAP.get(str[i]);
    if (val === undefined) return null;
    num = num * 58n + val;
  }
  const bytes = [];
  while (num > 0n) {
    bytes.push(Number(num & 0xffn));
    num >>= 8n;
  }
  bytes.reverse();
  let leadingZeros = 0;
  for (let i = 0; i < str.length && str[i] === "1"; i++) leadingZeros++;
  const out = new Uint8Array(leadingZeros + bytes.length);
  out.set(bytes, leadingZeros);
  return out;
}

export function isValidSolanaPubkey(addr) {
  if (typeof addr !== "string" || addr.length < 32 || addr.length > 44) return false;
  const decoded = decodeBase58(addr);
  if (decoded === null || decoded.length !== 32) return false;
  // Reject all-zero 32-byte system program null key (11111111111111111111111111111111)
  let nonZero = false;
  for (let i = 0; i < 32; i++) {
    if (decoded[i] !== 0) {
      nonZero = true;
      break;
    }
  }
  return nonZero;
}

// All 6 Official Nosana Solana Mainnet Program IDs & SPL Token Mint (verified live on learn.nosana.com)
export const NOSANA_OFFICIAL_PROGRAMS = Object.freeze({
  jobs: "nosJhNRqr2bc9g1nfGDcXXTXvYUmxD4cVwy2pMWhrYM",
  token_nos: "nosXBVoaCTtYdLvKY6Csb4AC8JCdQKKAaWYtx2ZMoo7",
  nodes: "nosNeZR64wiEhQc5j251bsP4WqDabT6hmz4PHyoHLGD",
  staking: "nosScmHY2uR24Zh751PmGj9ww9QRNHewh9H59AfrTJE",
  pools: "nosPdZrfDzND1LAR28FLMDEATUPK53K8xbRBXAirevD",
  rewards: "nosRB8DUV67oLNrL45bo2pFLrmsWPiewe2Lk2DRNYCp",
});

export const NOS_DECIMALS = 6;
export const NOS_MAX_SUPPLY_ATOMIC = 100000000n * 1000000n; // 100,000,000 NOS * 10^6

// ============================================================================
// 3. FIPS 180-4 SHA-256 & RFC 4231 HMAC-SHA256
// ============================================================================

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

export function sha256Bytes(input) {
  const data = utf8ToBytes(input);
  const len = data.length;
  const bitLenHi = Math.floor(len / 0x20000000);
  const bitLenLo = (len << 3) >>> 0;
  const padLen = (len + 9 + 63) & ~63;
  const buf = new Uint8Array(padLen);
  buf.set(data, 0);
  buf[len] = 0x80;
  const dv = new DataView(buf.buffer);
  dv.setUint32(padLen - 8, bitLenHi, false);
  dv.setUint32(padLen - 4, bitLenLo, false);

  let h0 = 0x6a09e667;
  let h1 = 0xbb67ae85;
  let h2 = 0x3c6ef372;
  let h3 = 0xa54ff53a;
  let h4 = 0x510e527f;
  let h5 = 0x9b05688c;
  let h6 = 0x1f83d9ab;
  let h7 = 0x5be0cd19;
  const w = new Uint32Array(64);

  for (let off = 0; off < padLen; off += 64) {
    for (let i = 0; i < 16; i++) w[i] = dv.getUint32(off + i * 4, false);
    for (let i = 16; i < 64; i++) {
      const s0 = ((w[i - 15] >>> 7) | (w[i - 15] << 25)) ^ ((w[i - 15] >>> 18) | (w[i - 15] << 14)) ^ (w[i - 15] >>> 3);
      const s1 = ((w[i - 2] >>> 17) | (w[i - 2] << 15)) ^ ((w[i - 2] >>> 19) | (w[i - 2] << 13)) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }
    let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, hh = h7;
    for (let i = 0; i < 64; i++) {
      const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const ch = (e & f) ^ (~e & g);
      const t1 = (hh + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
      const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) >>> 0;
      hh = g; g = f; f = e; e = (d + t1) >>> 0;
      d = c; c = b; b = a; a = (t1 + t2) >>> 0;
    }
    h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + hh) >>> 0;
  }

  const out = new Uint8Array(32);
  const odv = new DataView(out.buffer);
  odv.setUint32(0, h0, false); odv.setUint32(4, h1, false);
  odv.setUint32(8, h2, false); odv.setUint32(12, h3, false);
  odv.setUint32(16, h4, false); odv.setUint32(20, h5, false);
  odv.setUint32(24, h6, false); odv.setUint32(28, h7, false);
  return out;
}

export function sha256Hex(input) {
  return bytesToHex(sha256Bytes(input));
}

export function hmacSha256Hex(key, message) {
  let kb = utf8ToBytes(key);
  if (kb.length > 64) kb = sha256Bytes(kb);
  const keyBlock = new Uint8Array(64);
  keyBlock.set(kb, 0);
  const ipad = new Uint8Array(64);
  const opad = new Uint8Array(64);
  for (let i = 0; i < 64; i++) {
    ipad[i] = keyBlock[i] ^ 0x36;
    opad[i] = keyBlock[i] ^ 0x5c;
  }
  const inner = sha256Bytes(concatBytes(ipad, utf8ToBytes(message)));
  return bytesToHex(sha256Bytes(concatBytes(opad, inner)));
}

// ============================================================================
// 4. Payload-Bound RFC 6962 Domain-Separated Merkle Proofs (NOSANAPROOF_AUDIT_V1:)
// ============================================================================

const MERKLE_DOMAIN = utf8ToBytes("NOSANAPROOF_AUDIT_V1:");

export function merkleLeafHash(item) {
  return bytesToHex(sha256Bytes(concatBytes(MERKLE_DOMAIN, new Uint8Array([0x00]), utf8ToBytes(item))));
}

export function merkleNodeHash(leftHex, rightHex) {
  return bytesToHex(sha256Bytes(concatBytes(MERKLE_DOMAIN, new Uint8Array([0x01]), hexToBytes(leftHex), hexToBytes(rightHex))));
}

export function buildMerkleTree(items) {
  if (!Array.isArray(items) || items.length === 0) throw new Error("Merkle tree requires >= 1 item");
  const leaves = items.map((it) => merkleLeafHash(it));
  const layers = [leaves];
  while (layers[layers.length - 1].length > 1) {
    const prev = layers[layers.length - 1];
    const next = [];
    for (let i = 0; i < prev.length; i += 2) {
      const left = prev[i];
      const right = i + 1 < prev.length ? prev[i + 1] : prev[i];
      next.push(merkleNodeHash(left, right));
    }
    layers.push(next);
  }
  const root = layers[layers.length - 1][0];
  function proofFor(index) {
    if (!Number.isInteger(index) || index < 0 || index >= leaves.length) throw new Error("Merkle leaf index out of range");
    const steps = [];
    let idx = index;
    for (let l = 0; l < layers.length - 1; l++) {
      const layer = layers[l];
      const isRight = idx % 2 === 1;
      const sibIdx = isRight ? idx - 1 : (idx + 1 < layer.length ? idx + 1 : idx);
      steps.push({ side: isRight ? "left" : "right", hash: layer[sibIdx] });
      idx = Math.floor(idx / 2);
    }
    return { leaf_index: index, leaf_hash: leaves[index], steps, root };
  }
  return { root, leaves, layers, proofFor };
}

export function verifyMerkleProof(proof, expectedRoot, expectedPayload) {
  if (!isPlainObj(proof)) return false;
  const validPayload =
    (typeof expectedPayload === "string" && expectedPayload.length > 0) ||
    (expectedPayload instanceof Uint8Array && expectedPayload.length > 0);
  if (!validPayload) return false;
  if (typeof proof.leaf_hash !== "string" || !/^[0-9a-f]{64}$/.test(proof.leaf_hash)) return false;
  if (typeof expectedRoot !== "string" || !/^[0-9a-f]{64}$/.test(expectedRoot)) return false;
  if (!Array.isArray(proof.steps)) return false;
  const hasLeafIndex = Object.prototype.hasOwnProperty.call(proof, "leaf_index") && proof.leaf_index !== undefined;
  if (hasLeafIndex && (!isStrictInt(proof.leaf_index) || proof.leaf_index < 0)) return false;
  const hasIndex = Object.prototype.hasOwnProperty.call(proof, "index") && proof.index !== undefined;
  if (hasIndex && (!isStrictInt(proof.index) || proof.index < 0)) return false;
  const expectedLeaf = merkleLeafHash(expectedPayload);
  if (!timingSafeHexEqual(proof.leaf_hash, expectedLeaf)) return false;
  let cur = expectedLeaf;
  let derivedIdx = 0n;
  for (let i = 0; i < proof.steps.length; i++) {
    const step = proof.steps[i];
    if (!isPlainObj(step) || (step.side !== "left" && step.side !== "right")) return false;
    if (typeof step.hash !== "string" || !/^[0-9a-f]{64}$/.test(step.hash)) return false;
    if (step.side === "left") derivedIdx |= 1n << BigInt(i);
    cur = step.side === "left" ? merkleNodeHash(step.hash, cur) : merkleNodeHash(cur, step.hash);
  }
  if (hasLeafIndex && derivedIdx !== BigInt(proof.leaf_index)) return false;
  if (hasIndex && derivedIdx !== BigInt(proof.index)) return false;
  return timingSafeHexEqual(cur, expectedRoot);
}

// ============================================================================
// 5. Canonical JSON
// ============================================================================

export function canonicalJson(value) {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(typeof value === "bigint" ? value.toString() : value);
  }
  if (Array.isArray(value)) {
    return "[" + value.map((v) => canonicalJson(v)).join(",") + "]";
  }
  const keys = Object.keys(value).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  const pairs = [];
  for (const k of keys) {
    if (value[k] === undefined) continue;
    pairs.push(JSON.stringify(k) + ":" + canonicalJson(value[k]));
  }
  return "{" + pairs.join(",") + "}";
}
