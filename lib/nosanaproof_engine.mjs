// NosanaProof-MCP v1.0.0 -- Deterministic Nosana GPU Compute, Solana Program & NNP-0001 Verifier
// Pure Web-Standard JavaScript ESM (zero Node APIs, zero runtime dependencies)
// 34 Protocol-Native Rules: 6 NJOB + 6 NSOL + 6 NSTK + 16 NSEC (OASIS SARIF 2.1.0)

import {
  canonicalJson,
  hmacSha256Hex,
  isPlainObj,
  isSafeRelativeFilename,
  isStrictInt,
  isValidIpv4Strict,
  isValidSolanaPubkey,
  NOS_DECIMALS,
  NOS_MAX_SUPPLY_ATOMIC,
  NOSANA_OFFICIAL_PROGRAMS,
  parseNonNegBigInt,
  sha256Hex,
  timingSafeHexEqual,
  verifyMerkleProof,
  withinBpsExact,
} from "./nosanaproof_crypto.mjs";

export const ENGINE_VERSION = "1.0.0";

// ============================================================================
// 1. Canonical 34-Rule Catalog (6 NJOB + 6 NSOL + 6 NSTK + 16 NSEC)
// ============================================================================

export const RULE_CATALOG = Object.freeze([
  // Pillar 1: Nosana Container Job Definition v0.1 & Deployment Sandbox (NJOB-01..06)
  { id: "NJOB-01", domain: "job_definition", severity: "high", title: "Valid Nosana Job Definition v0.1 envelope (version '0.1', type 'container', meta.trigger, unique container/run ops[].id)" },
  { id: "NJOB-02", domain: "job_definition", severity: "high", title: "Pinned immutable container image tag or @sha256 digest (rejects untagged or :latest GPU images)" },
  { id: "NJOB-03", domain: "job_definition", severity: "medium", title: "Explicit boolean gpu requirement, bounded timeout_seconds, and bounded replicas budget cap" },
  { id: "NJOB-04", domain: "job_definition", severity: "high", title: "Strict expose port range (1..65535), valid visibility/private policy, and strict 4-octet bind IP validation" },
  { id: "NJOB-05", domain: "job_definition", severity: "critical", title: "Fail-closed container isolation (forbids privileged, host_network, host_pid, and docker.sock/host root mounts)" },
  { id: "NJOB-06", domain: "job_definition", severity: "critical", title: "Zero plaintext secret literals in ops[].args.env and safe relative resource/output filenames" },

  // Pillar 2: Nosana Solana Programs, NOS Tokenomics & GPU Market Escrow (NSOL-01..06)
  { id: "NSOL-01", domain: "solana_market", severity: "critical", title: "Exact 32-byte Base58 Solana pubkey pinning against all 6 official Nosana Mainnet program IDs" },
  { id: "NSOL-02", domain: "solana_market", severity: "high", title: "NOS SPL token 6-decimal atomic BigInt supply cap (<= 100,000,000 NOS = 10^14 micro-NOS) and official mint pin" },
  { id: "NSOL-03", domain: "solana_market", severity: "high", title: "Market pricing, job_timeout, and job_expiration BigInt bounds with valid Base58 market/authority keys" },
  { id: "NSOL-04", domain: "solana_market", severity: "critical", title: "Exact BigInt VaultAccount escrow solvency (vault_balance_atomic >= job_price_per_sec * job_timeout_sec)" },
  { id: "NSOL-05", domain: "solana_market", severity: "high", title: "Valid Nosana Jobs 19-instruction lifecycle state transition (QUEUED -> RUNNING -> COMPLETED/STOPPED/QUIT)" },
  { id: "NSOL-06", domain: "solana_market", severity: "medium", title: "Nosana Nodes Register/Audit verification: distinct Base58 node & authority keys, non-slashed active audit status" },

  // Pillar 3: NNP-0001 Safe Stake Unwinding, Rewards Reflection & Pools Vesting (NSTK-01..06)
  { id: "NSTK-01", domain: "staking_rewards", severity: "high", title: "NNP-0001 staking duration bounds (14..365 days) and exact BigInt xNOS multiplier (1x..4x) verification" },
  { id: "NSTK-02", domain: "staking_rewards", severity: "critical", title: "Nosana Rewards safe UNSTAKE guard: blocks unstake while unclaimed_rewards_atomic > 0 (prevents voided reward account)" },
  { id: "NSTK-03", domain: "staking_rewards", severity: "high", title: "Post-UPSTAKE/EXTEND rewards reflection sync enforcement (rewards_synced === true for updated xNOS weight)" },
  { id: "NSTK-04", domain: "staking_rewards", severity: "high", title: "Exact cross-multiplied BigInt BPS verification of reflection reward share vs xNOS / total_xNOS ratio" },
  { id: "NSTK-05", domain: "staking_rewards", severity: "critical", title: "Nosana Pools emission conservation (claimed <= unlocked <= total_pool) and valid non-zero Base58 beneficiary" },
  { id: "NSTK-06", domain: "staking_rewards", severity: "critical", title: "Payload-bound RFC 6962 Merkle receipt proof (w/ leaf_index bit-path parity) and RFC 4231 HMAC-SHA256 attestation" },

  // Pillar 4: Comment-/String-Stripped Nosana Job, SDK & GPU Inference Static Auditor (NSEC-01..16)
  { id: "NSEC-01", domain: "static_audit", severity: "critical", title: "Privileged container flag (--privileged or privileged: true) in Nosana workload or Dockerfile" },
  { id: "NSEC-02", domain: "static_audit", severity: "critical", title: "Host namespace escape (hostNetwork, hostPID, --net=host, --pid=host) in container workload" },
  { id: "NSEC-03", domain: "static_audit", severity: "critical", title: "Docker socket (/var/run/docker.sock) or host root filesystem mount in container specification" },
  { id: "NSEC-04", domain: "static_audit", severity: "high", title: "Unpinned :latest GPU container image tag in Dockerfile FROM or Nosana Job Definition" },
  { id: "NSEC-05", domain: "static_audit", severity: "critical", title: "Remote shell pipe execution (curl/wget ... | sh/bash) in container cmd or entrypoint" },
  { id: "NSEC-06", domain: "static_audit", severity: "high", title: "Public 0.0.0.0 vLLM/Ollama/OpenAI inference bind without API key or auth guard" },
  { id: "NSEC-07", domain: "static_audit", severity: "critical", title: "Hardcoded NOSANA_API_KEY, Solana private key, 64-byte keypair array, or BIP-39 mnemonic" },
  { id: "NSEC-08", domain: "static_audit", severity: "critical", title: "Per-function Nosana SDK unstake() invoked without preceding claim()/claimRewards() (NNP-0001 reward void risk)" },
  { id: "NSEC-09", domain: "static_audit", severity: "high", title: "Unsafe YAML deserialization: multi-line yaml.load(...) without explicit SafeLoader or CSafeLoader" },
  { id: "NSEC-10", domain: "static_audit", severity: "critical", title: "Unsafe ML model checkpoint loading: pickle.loads/load or torch.load() without weights_only=True" },
  { id: "NSEC-11", domain: "static_audit", severity: "high", title: "HuggingFace trust_remote_code=True without pinned immutable commit SHA revision" },
  { id: "NSEC-12", domain: "static_audit", severity: "high", title: "Unsafe dynamic execution or TLS disable (eval/exec, shell=True, verify=False)" },
  { id: "NSEC-13", domain: "static_audit", severity: "medium", title: "Overly permissive chmod 777 / 0o777 on model weights, sockets, or credential files" },
  { id: "NSEC-14", domain: "static_audit", severity: "medium", title: "Missing or unbounded Nosana deployment timeout (timeout <= 0 or > 86400s) or replicas (> 64)" },
  { id: "NSEC-15", domain: "static_audit", severity: "medium", title: "Unbounded LLM max_tokens (> 131072 or None) risking GPU VRAM OOM denial-of-service" },
  { id: "NSEC-16", domain: "static_audit", severity: "critical", title: "Cloud metadata SSRF endpoint (169.254.169.254 / metadata.google.internal) reachable from inference container" },
]);

const CATALOG_SHA256 = sha256Hex(canonicalJson(RULE_CATALOG));

export function getRuleCatalogSummary() {
  return {
    engine: "nosanaproof-mcp",
    version: ENGINE_VERSION,
    total_rules: RULE_CATALOG.length,
    counts: {
      job_definition: 6,
      solana_market: 6,
      staking_rewards: 6,
      static_audit: 16,
    },
    official_nosana_programs: NOSANA_OFFICIAL_PROGRAMS,
    nnp_0001_note: "Reflects NNP-0001 transition from legacy passive staking emissions to usage-based GPU compute incentives while enforcing safe stake-unwinding (claim before unstake) and Pools emission invariants.",
    catalog_sha256: CATALOG_SHA256,
    rules: RULE_CATALOG,
  };
}

// ============================================================================
// 2. Absent-Only Strict Optional Helpers (Fail-Closed on Explicit Wrong Type)
// ============================================================================

function resolveOptionalInt(obj, key, defaultVal, minVal, maxVal) {
  if (!Object.prototype.hasOwnProperty.call(obj, key) || obj[key] === undefined) {
    return { ok: true, value: defaultVal };
  }
  const v = obj[key];
  if (!isStrictInt(v) || v < minVal || v > maxVal) {
    return { ok: false, value: null };
  }
  return { ok: true, value: v };
}

function resolveOptionalBigInt(obj, key, defaultVal, minVal, maxVal = null) {
  if (!Object.prototype.hasOwnProperty.call(obj, key) || obj[key] === undefined) {
    return { ok: true, value: defaultVal };
  }
  const v = parseNonNegBigInt(obj[key]);
  if (v === null || v < minVal || (maxVal !== null && v > maxVal)) {
    return { ok: false, value: null };
  }
  return { ok: true, value: v };
}

function finalizeAudit(domain, checks, metadata = {}) {
  const failed = checks.filter((c) => !c.passed).map((c) => c.rule_id);
  return {
    engine_version: ENGINE_VERSION,
    domain,
    passed: failed.length === 0,
    total_checks: checks.length,
    passed_checks: checks.length - failed.length,
    failed_rule_ids: failed,
    checks,
    metadata,
  };
}

// ============================================================================
// 3. Pillar 1: Nosana Container Job Definition v0.1 (NJOB-01..06)
// ============================================================================

const SECRET_ENV_NAME_RE = /(?:API_KEY|SECRET|PRIVATE_KEY|TOKEN|PASSWORD|PASSWD|MNEMONIC|SEED|SOLANA_KEY)/i;
const SECRET_ENV_VALUE_RE = /^(?:sk-[A-Za-z0-9]{16,}|nos_[A-Za-z0-9_-]{16,}|0x[0-9a-fA-F]{64}|\[(?:\s*\d{1,3}\s*,){63}\s*\d{1,3}\s*\])$/;

function isPinnedContainerImage(img) {
  if (typeof img !== "string" || img.length < 3 || img.length > 256 || /\s/.test(img)) return false;
  // P1-7 / P1-6: If '@' is present, ONLY accept valid repo@sha256:<64hex> (never fall through to tag parsing!)
  if (img.includes("@")) {
    return /^[A-Za-z0-9][A-Za-z0-9._:/-]*@sha256:[0-9a-f]{64}$/.test(img);
  }
  // Require non-empty repo prefix and explicit non-:latest tag after last slash
  const lastSlash = img.lastIndexOf("/");
  const lastColon = img.lastIndexOf(":");
  if (lastColon <= lastSlash || lastColon === 0) return false;
  const repoPart = img.slice(0, lastColon);
  if (!/^[A-Za-z0-9][A-Za-z0-9._:/-]*$/.test(repoPart) || repoPart.endsWith("/") || repoPart.endsWith(":")) return false;
  const tag = img.slice(lastColon + 1);
  if (tag.length === 0 || /^latest$/i.test(tag)) return false;
  return /^[A-Za-z0-9._-]+$/.test(tag);
}

export function verifyJobDefinition(input) {
  const checks = [];
  if (!isPlainObj(input)) {
    for (let i = 1; i <= 6; i++) {
      checks.push({ rule_id: `NJOB-0${i}`, passed: false, detail: "input_must_be_plain_object" });
    }
    return finalizeAudit("job_definition", checks, { valid_input: false });
  }

  const ops = Array.isArray(input.ops) ? input.ops : null;

  // NJOB-01: Nosana Job Definition v0.1 envelope (version "0.1", type "container", meta.trigger, unique container/run ops[].id)
  let njob01Ok = false;
  let njob01Detail = "invalid_job_definition_v0_1_envelope";
  const opIds = new Set();
  const validOps = [];
  if (
    input.version === "0.1" &&
    input.type === "container" &&
    isPlainObj(input.meta) &&
    typeof input.meta.trigger === "string" &&
    /^[A-Za-z0-9_-]{1,32}$/.test(input.meta.trigger) &&
    ops !== null &&
    ops.length >= 1 &&
    ops.length <= 32
  ) {
    let allOpsOk = true;
    for (const op of ops) {
      if (
        !isPlainObj(op) ||
        op.type !== "container/run" ||
        typeof op.id !== "string" ||
        !/^[A-Za-z0-9._-]{1,64}$/.test(op.id) ||
        opIds.has(op.id) ||
        !isPlainObj(op.args)
      ) {
        allOpsOk = false;
        break;
      }
      opIds.add(op.id);
      validOps.push(op);
    }
    njob01Ok = allOpsOk;
    njob01Detail = njob01Ok ? `job_v0_1_valid:${validOps.length}_ops` : "invalid_or_duplicate_container_run_op";
  }
  checks.push({ rule_id: "NJOB-01", passed: njob01Ok, detail: njob01Detail });

  const allOpsParsed = ops !== null && validOps.length > 0 && validOps.length === ops.length;

  // NJOB-02: Pinned non-:latest container image tag or @sha256 digest on EVERY op
  let njob02Ok = false;
  let njob02Detail = "unpinned_or_missing_container_image";
  if (allOpsParsed) {
    const bad = validOps.find((op) => !isPinnedContainerImage(op.args.image));
    njob02Ok = !bad;
    njob02Detail = njob02Ok ? `all_${validOps.length}_images_pinned` : `unpinned_image_in_op:${bad.id}`;
  }
  checks.push({ rule_id: "NJOB-02", passed: njob02Ok, detail: njob02Detail });

  // NJOB-03: Explicit boolean gpu flag on every op + bounded timeout_seconds & replicas budget cap
  const maxTimeoutRes = resolveOptionalInt(input, "max_timeout_seconds", 86400, 60, 604800);
  const maxReplicasRes = resolveOptionalInt(input, "max_replicas", 16, 1, 64);
  const timeoutOk = isStrictInt(input.timeout_seconds) && input.timeout_seconds >= 30;
  const replicasRes = resolveOptionalInt(input, "replicas", 1, 1, 64);
  let njob03Ok = false;
  let njob03Detail = "gpu_timeout_or_replicas_out_of_bounds";
  if (allOpsParsed && maxTimeoutRes.ok && maxReplicasRes.ok && timeoutOk && replicasRes.ok) {
    const gpuExplicit = validOps.every((op) => typeof op.args.gpu === "boolean");
    const timeoutBounded = input.timeout_seconds <= maxTimeoutRes.value;
    const replicasBounded = replicasRes.value <= maxReplicasRes.value;
    njob03Ok = gpuExplicit && timeoutBounded && replicasBounded;
    njob03Detail = njob03Ok
      ? `timeout=${input.timeout_seconds}s;replicas=${replicasRes.value}`
      : !gpuExplicit
        ? "op_args_gpu_must_be_explicit_boolean"
        : !timeoutBounded
          ? "timeout_seconds_exceeds_budget_cap"
          : "replicas_exceeds_budget_cap";
  }
  checks.push({ rule_id: "NJOB-03", passed: njob03Ok, detail: njob03Detail });

  // NJOB-04: Strict expose port (1..65535), private visibility boolean, and strict 4-octet bind_ip validation
  let njob04Ok = false;
  let njob04Detail = "invalid_expose_port_visibility_or_bind_ip";
  if (allOpsParsed) {
    let allExposeOk = true;
    for (const op of validOps) {
      const hasExpose = Object.prototype.hasOwnProperty.call(op.args, "expose") && op.args.expose !== undefined;
      if (hasExpose) {
        const exp = op.args.expose;
        const ports = Array.isArray(exp) ? exp : [exp];
        if (ports.length === 0) {
          allExposeOk = false;
          njob04Detail = `empty_expose_array_in_op:${op.id}`;
          break;
        }
        for (const p of ports) {
          if (isStrictInt(p)) {
            if (p < 1 || p > 65535) {
              allExposeOk = false;
              njob04Detail = `invalid_expose_port_in_op:${op.id}`;
              break;
            }
          } else if (isPlainObj(p)) {
            if (!isStrictInt(p.port) || p.port < 1 || p.port > 65535) {
              allExposeOk = false;
              njob04Detail = `invalid_expose_obj_port_in_op:${op.id}`;
              break;
            }
            if (Object.prototype.hasOwnProperty.call(p, "private") && p.private !== undefined && typeof p.private !== "boolean") {
              allExposeOk = false;
              njob04Detail = `expose_private_must_be_boolean:${op.id}`;
              break;
            }
          } else {
            allExposeOk = false;
            njob04Detail = `malformed_expose_entry:${op.id}`;
            break;
          }
        }
        if (!allExposeOk) break;
      }
      if (Object.prototype.hasOwnProperty.call(op.args, "private") && op.args.private !== undefined) {
        if (typeof op.args.private !== "boolean") {
          allExposeOk = false;
          njob04Detail = `op_private_must_be_boolean:${op.id}`;
          break;
        }
      }
      if (Object.prototype.hasOwnProperty.call(op.args, "bind_ip") && op.args.bind_ip !== undefined) {
        if (!isValidIpv4Strict(op.args.bind_ip)) {
          allExposeOk = false;
          njob04Detail = `invalid_strict_ipv4_bind_ip:${op.id}`;
          break;
        }
      }
    }
    njob04Ok = allExposeOk;
    if (njob04Ok) njob04Detail = "expose_ports_and_bind_ip_verified";
  }
  checks.push({ rule_id: "NJOB-04", passed: njob04Ok, detail: njob04Detail });

  // NJOB-05: Fail-closed container sandbox isolation (forbids privileged, host_network, host_pid, docker.sock/host root mounts)
  let njob05Ok = false;
  let njob05Detail = "container_isolation_violation";
  if (allOpsParsed) {
    let allIsolated = true;
    for (const op of validOps) {
      const a = op.args;
      if (Object.prototype.hasOwnProperty.call(a, "privileged") && a.privileged !== undefined && a.privileged !== false) {
        allIsolated = false;
        njob05Detail = `privileged_container_forbidden:${op.id}`;
        break;
      }
      if (Object.prototype.hasOwnProperty.call(a, "host_network") && a.host_network !== undefined && a.host_network !== false) {
        allIsolated = false;
        njob05Detail = `host_network_forbidden:${op.id}`;
        break;
      }
      if (Object.prototype.hasOwnProperty.call(a, "host_pid") && a.host_pid !== undefined && a.host_pid !== false) {
        allIsolated = false;
        njob05Detail = `host_pid_forbidden:${op.id}`;
        break;
      }
      if (Object.prototype.hasOwnProperty.call(a, "volumes") && a.volumes !== undefined) {
        if (!Array.isArray(a.volumes)) {
          allIsolated = false;
          njob05Detail = `volumes_must_be_array:${op.id}`;
          break;
        }
        for (const v of a.volumes) {
          const s = typeof v === "string" ? v : isPlainObj(v) && typeof v.source === "string" ? v.source : null;
          const norm = s === null ? null : s.replace(/\/+/g, "/");
          if (
            norm === null ||
            /docker\.sock|containerd\.sock|^\/\.?(?::|$)|^\/(?:etc|proc|sys|root|dev|run|var\/run)(?:\/|:|$)/.test(norm)
          ) {
            allIsolated = false;
            njob05Detail = `forbidden_host_volume_mount:${op.id}`;
            break;
          }
        }
        if (!allIsolated) break;
      }
    }
    njob05Ok = allIsolated;
    if (njob05Ok) njob05Detail = "sandbox_isolation_verified";
  }
  checks.push({ rule_id: "NJOB-05", passed: njob05Ok, detail: njob05Detail });

  // NJOB-06: Zero plaintext secrets in ops[].args.env and safe relative resource/artifact filenames
  let njob06Ok = false;
  let njob06Detail = "plaintext_secret_or_unsafe_filename";
  if (allOpsParsed) {
    let envClean = true;
    for (const op of validOps) {
      const a = op.args;
      if (Object.prototype.hasOwnProperty.call(a, "env") && a.env !== undefined) {
        if (!isPlainObj(a.env)) {
          envClean = false;
          njob06Detail = `env_must_be_plain_object:${op.id}`;
          break;
        }
        for (const [k, v] of Object.entries(a.env)) {
          if (typeof v !== "string") {
            envClean = false;
            njob06Detail = `env_value_must_be_string:${k}`;
            break;
          }
          // Allow secret references like ${NOSANA_SECRET:...}, block inline plaintext values on sensitive keys
          const isSecretRef = /^\$\{[A-Z0-9_:-]+\}$/.test(v);
          if ((SECRET_ENV_NAME_RE.test(k) && v.length > 0 && !isSecretRef) || SECRET_ENV_VALUE_RE.test(v)) {
            envClean = false;
            njob06Detail = `plaintext_secret_in_env:${k}`;
            break;
          }
        }
        if (!envClean) break;
      }
      if (Object.prototype.hasOwnProperty.call(a, "resources") && a.resources !== undefined) {
        if (!Array.isArray(a.resources)) {
          envClean = false;
          njob06Detail = `resources_must_be_array:${op.id}`;
          break;
        }
        for (const r of a.resources) {
          if (!isPlainObj(r) || (r.target !== undefined && !isSafeRelativeFilename(r.target))) {
            envClean = false;
            njob06Detail = `unsafe_resource_target_path:${op.id}`;
            break;
          }
        }
        if (!envClean) break;
      }
    }
    njob06Ok = envClean;
    if (njob06Ok) njob06Detail = "env_and_resource_paths_clean";
  }
  checks.push({ rule_id: "NJOB-06", passed: njob06Ok, detail: njob06Detail });

  return finalizeAudit("job_definition", checks, {
    op_count: validOps.length,
    version: input.version ?? null,
  });
}

// ============================================================================
// 4. Pillar 2: Nosana Solana Programs, NOS Tokenomics & Market Escrow (NSOL-01..06)
// ============================================================================

const VALID_JOB_TRANSITIONS = Object.freeze({
  QUEUED: new Set(["RUNNING", "DELISTED", "STOPPED"]),
  RUNNING: new Set(["COMPLETED", "STOPPED", "QUIT"]),
  COMPLETED: new Set(["CLEANED"]),
  STOPPED: new Set(["CLEANED", "RECOVERED"]),
  QUIT: new Set(["CLEANED"]),
});

export function verifySolanaProgramAndMarket(input) {
  const checks = [];
  if (!isPlainObj(input)) {
    for (let i = 1; i <= 6; i++) {
      checks.push({ rule_id: `NSOL-0${i}`, passed: false, detail: "input_must_be_plain_object" });
    }
    return finalizeAudit("solana_market", checks, { valid_input: false });
  }

  // NSOL-01: Exact 32-byte Base58 pinning against official Nosana Solana Mainnet programs
  let nsol01Ok = false;
  let nsol01Detail = "program_pin_mismatch";
  const cluster = input.cluster;
  const clusterValid = cluster === "mainnet-beta" || cluster === "devnet";
  const role = input.program_role;
  const expectedOfficial = typeof role === "string" && Object.prototype.hasOwnProperty.call(NOSANA_OFFICIAL_PROGRAMS, role)
    ? NOSANA_OFFICIAL_PROGRAMS[role]
    : null;
  if (clusterValid && expectedOfficial !== null && isValidSolanaPubkey(input.program_id)) {
    if (cluster === "mainnet-beta") {
      nsol01Ok = input.program_id === expectedOfficial;
      nsol01Detail = nsol01Ok
        ? `official_mainnet_${role}_pinned:${expectedOfficial}`
        : `mainnet_program_id_mismatch:expected_${expectedOfficial}`;
    } else {
      // Devnet requires explicit non-zero Base58 expected_devnet_program_id pin
      const devPinOk = isValidSolanaPubkey(input.expected_devnet_program_id);
      nsol01Ok = devPinOk && input.program_id === input.expected_devnet_program_id;
      nsol01Detail = nsol01Ok ? `devnet_${role}_pinned` : "devnet_program_pin_missing_or_mismatch";
    }
  }
  checks.push({ rule_id: "NSOL-01", passed: nsol01Ok, detail: nsol01Detail });

  // NSOL-02: NOS SPL token 6-decimal atomic BigInt supply cap & official mint pin
  let nsol02Ok = false;
  let nsol02Detail = "invalid_nos_token_params";
  const mintOk = isValidSolanaPubkey(input.nos_mint_address);
  const decOk = isStrictInt(input.nos_decimals) && input.nos_decimals === NOS_DECIMALS;
  const amountAtomic = parseNonNegBigInt(input.nos_amount_atomic);
  if (clusterValid && mintOk && decOk && amountAtomic !== null && amountAtomic >= 1n && amountAtomic <= NOS_MAX_SUPPLY_ATOMIC) {
    const mintPinned = cluster === "mainnet-beta"
      ? input.nos_mint_address === NOSANA_OFFICIAL_PROGRAMS.token_nos
      : true;
    nsol02Ok = mintPinned;
    nsol02Detail = nsol02Ok
      ? `nos_atomic_ok:${amountAtomic.toString()}`
      : `mainnet_nos_mint_mismatch:expected_${NOSANA_OFFICIAL_PROGRAMS.token_nos}`;
  }
  checks.push({ rule_id: "NSOL-02", passed: nsol02Ok, detail: nsol02Detail });

  // NSOL-03: Market pricing, job_timeout, job_expiration BigInt bounds & valid Base58 market/authority keys
  const jobPrice = parseNonNegBigInt(input.job_price_atomic_per_sec);
  const jobTimeout = parseNonNegBigInt(input.job_timeout_sec);
  const jobExp = parseNonNegBigInt(input.job_expiration_sec);
  const maxTimeoutRes = resolveOptionalBigInt(input, "max_market_timeout_sec", 86400n, 60n, 604800n);
  let nsol03Ok = false;
  let nsol03Detail = "invalid_market_pricing_or_keys";
  if (
    isValidSolanaPubkey(input.market_address) &&
    isValidSolanaPubkey(input.authority_address) &&
    input.market_address !== input.authority_address &&
    jobPrice !== null &&
    jobPrice >= 1n &&
    jobTimeout !== null &&
    jobTimeout >= 30n &&
    maxTimeoutRes.ok &&
    jobTimeout <= maxTimeoutRes.value &&
    jobExp !== null &&
    jobExp >= jobTimeout
  ) {
    nsol03Ok = true;
    nsol03Detail = `market_ok:price=${jobPrice.toString()}/s;timeout=${jobTimeout.toString()}s`;
  }
  checks.push({ rule_id: "NSOL-03", passed: nsol03Ok, detail: nsol03Detail });

  // NSOL-04: Exact BigInt VaultAccount escrow solvency (vault_balance_atomic >= job_price * job_timeout)
  const vaultBal = parseNonNegBigInt(input.vault_balance_atomic);
  let requiredEscrow = null;
  let nsol04Ok = false;
  let nsol04Detail = "vault_escrow_insolvent_or_invalid";
  if (jobPrice !== null && jobTimeout !== null && vaultBal !== null && jobPrice >= 1n && jobTimeout >= 1n) {
    requiredEscrow = jobPrice * jobTimeout;
    nsol04Ok = vaultBal >= requiredEscrow && vaultBal <= NOS_MAX_SUPPLY_ATOMIC;
    nsol04Detail = nsol04Ok
      ? `vault_solvent:${vaultBal.toString()}>=${requiredEscrow.toString()}`
      : `vault_underfunded:${vaultBal.toString()}<${requiredEscrow.toString()}`;
  }
  checks.push({ rule_id: "NSOL-04", passed: nsol04Ok, detail: nsol04Detail });

  // NSOL-05: Valid 19-instruction job lifecycle state transition
  let nsol05Ok = false;
  let nsol05Detail = "invalid_job_lifecycle_transition";
  const prevState = input.prev_job_state;
  const nextState = input.next_job_state;
  if (typeof prevState === "string" && typeof nextState === "string") {
    const allowed = Object.prototype.hasOwnProperty.call(VALID_JOB_TRANSITIONS, prevState)
      ? VALID_JOB_TRANSITIONS[prevState]
      : null;
    nsol05Ok = allowed !== null && allowed.has(nextState);
    nsol05Detail = nsol05Ok ? `transition_ok:${prevState}->${nextState}` : `forbidden_transition:${prevState}->${nextState}`;
  }
  checks.push({ rule_id: "NSOL-05", passed: nsol05Ok, detail: nsol05Detail });

  // NSOL-06: Nosana Nodes Register/Audit verification (distinct Base58 node & authority, audited=true, slashed=false)
  let nsol06Ok = false;
  let nsol06Detail = "node_audit_or_identity_failed";
  const nodeOk = isValidSolanaPubkey(input.node_address);
  const authOk = isValidSolanaPubkey(input.authority_address);
  if (nodeOk && authOk && input.node_address !== input.authority_address) {
    const audited = input.node_audited === true;
    const notSlashed = input.node_slashed === false;
    nsol06Ok = audited && notSlashed;
    nsol06Detail = nsol06Ok
      ? "node_audited_and_unslashed"
      : !audited
        ? "node_not_audited_or_non_boolean"
        : "node_slashed_or_non_boolean";
  }
  checks.push({ rule_id: "NSOL-06", passed: nsol06Ok, detail: nsol06Detail });

  return finalizeAudit("solana_market", checks, {
    required_escrow_atomic: requiredEscrow !== null ? requiredEscrow.toString() : null,
    official_program_id: expectedOfficial,
  });
}

// ============================================================================
// 5. Pillar 3: NNP-0001 Safe Stake Unwinding, Rewards & Pools (NSTK-01..06)
// ============================================================================

const MIN_STAKE_DAYS = 14n;
const MAX_STAKE_DAYS = 365n;

export function verifyStakingAndRewards(input) {
  const checks = [];
  if (!isPlainObj(input)) {
    for (let i = 1; i <= 6; i++) {
      checks.push({ rule_id: `NSTK-0${i}`, passed: false, detail: "input_must_be_plain_object" });
    }
    return finalizeAudit("staking_rewards", checks, { valid_input: false });
  }

  const staked = parseNonNegBigInt(input.staked_nos_atomic);
  const lockDays = parseNonNegBigInt(input.lock_duration_days);
  const claimedXnos = parseNonNegBigInt(input.claimed_xnos_atomic);

  // NSTK-01: NNP-0001 staking duration bounds (14..365 days) & exact BigInt xNOS calculation (1x..4x)
  // Exact linear scaling: multiplier_bps = 10000 + floor(30000 * (lock_days - 14) / (365 - 14)), or 1x at 14d -> 4x at 365d
  let expectedXnos = null;
  let nstk01Ok = false;
  let nstk01Detail = "invalid_stake_or_xnos_bounds";
  if (
    staked !== null &&
    staked >= 1n &&
    staked <= NOS_MAX_SUPPLY_ATOMIC &&
    lockDays !== null &&
    lockDays >= MIN_STAKE_DAYS &&
    lockDays <= MAX_STAKE_DAYS &&
    claimedXnos !== null
  ) {
    // Exact BigInt formula: xnos = staked + (staked * 3 * (lockDays - 14)) / 351
    expectedXnos = staked + (staked * 3n * (lockDays - MIN_STAKE_DAYS)) / (MAX_STAKE_DAYS - MIN_STAKE_DAYS);
    const inRange = claimedXnos >= staked && claimedXnos <= staked * 4n;
    const exactMatch = claimedXnos === expectedXnos;
    nstk01Ok = inRange && exactMatch;
    nstk01Detail = nstk01Ok
      ? `xnos_verified:${expectedXnos.toString()}`
      : `xnos_mismatch:expected_${expectedXnos.toString()}_got_${claimedXnos.toString()}`;
  }
  checks.push({ rule_id: "NSTK-01", passed: nstk01Ok, detail: nstk01Detail });

  // NSTK-02: Nosana Rewards safe UNSTAKE guard (blocks UNSTAKE while unclaimed_rewards_atomic > 0 -> avoids voided reward account!)
  const action = input.staking_action;
  const actionValid = action === "CLAIM" || action === "UNSTAKE" || action === "UPSTAKE" || action === "EXTEND" || action === "HOLD";
  const unclaimed = parseNonNegBigInt(input.unclaimed_rewards_atomic);
  let nstk02Ok = false;
  let nstk02Detail = "invalid_staking_action_or_unclaimed_rewards";
  if (actionValid && unclaimed !== null && unclaimed <= NOS_MAX_SUPPLY_ATOMIC) {
    if (action === "UNSTAKE") {
      nstk02Ok = unclaimed === 0n;
      nstk02Detail = nstk02Ok
        ? "safe_unstake_zero_unclaimed_rewards"
        : `unsafe_unstake_would_void_${unclaimed.toString()}_unclaimed_rewards`;
    } else {
      nstk02Ok = true;
      nstk02Detail = `action_${action}_reward_account_safe`;
    }
  }
  checks.push({ rule_id: "NSTK-02", passed: nstk02Ok, detail: nstk02Detail });

  // NSTK-03: Post-UPSTAKE / EXTEND rewards reflection sync enforcement (fail-closed boolean!)
  let nstk03Ok = false;
  let nstk03Detail = "rewards_sync_status_invalid";
  if (actionValid && typeof input.rewards_synced === "boolean") {
    if (action === "UPSTAKE" || action === "EXTEND") {
      nstk03Ok = input.rewards_synced === true;
      nstk03Detail = nstk03Ok ? "rewards_reflection_synced_after_mutation" : "must_sync_rewards_after_upstake_or_extend";
    } else {
      nstk03Ok = true;
      nstk03Detail = "rewards_sync_not_stale";
    }
  }
  checks.push({ rule_id: "NSTK-03", passed: nstk03Ok, detail: nstk03Detail });

  // NSTK-04: Exact cross-multiplied BigInt BPS verification of reflection reward share
  const totalXnos = parseNonNegBigInt(input.total_pool_xnos_atomic);
  const feePool = parseNonNegBigInt(input.distributed_fees_atomic);
  const expectedShare = parseNonNegBigInt(input.claimed_reward_share_atomic);
  const maxDriftBpsRes = resolveOptionalInt(input, "max_share_drift_bps", 10, 0, 1000);
  let nstk04Ok = false;
  let nstk04Detail = "reflection_share_mismatch";
  if (
    claimedXnos !== null &&
    totalXnos !== null &&
    totalXnos >= claimedXnos &&
    totalXnos > 0n &&
    feePool !== null &&
    feePool >= 1n &&
    expectedShare !== null &&
    maxDriftBpsRes.ok
  ) {
    const theoreticalShare = (feePool * claimedXnos) / totalXnos;
    if (theoreticalShare === 0n) {
      nstk04Ok = expectedShare === 0n;
    } else {
      nstk04Ok = withinBpsExact(expectedShare, theoreticalShare, BigInt(maxDriftBpsRes.value));
    }
    nstk04Detail = nstk04Ok
      ? `reflection_share_within_${maxDriftBpsRes.value}_bps`
      : `reflection_share_drift:expected_${theoreticalShare.toString()}_got_${expectedShare.toString()}`;
  }
  checks.push({ rule_id: "NSTK-04", passed: nstk04Ok, detail: nstk04Detail });

  // NSTK-05: Nosana Pools emission conservation & non-zero Base58 beneficiary
  let nstk05Ok = false;
  let nstk05Detail = "pool_emission_conservation_failed";
  const pool = input.pool_emission;
  if (isPlainObj(pool)) {
    const benOk = isValidSolanaPubkey(pool.beneficiary_address);
    const totalPool = parseNonNegBigInt(pool.total_pool_atomic);
    const unlocked = parseNonNegBigInt(pool.unlocked_atomic);
    const claimed = parseNonNegBigInt(pool.claimed_atomic);
    const poolPidOk = !Object.prototype.hasOwnProperty.call(pool, "pool_program_id") || pool.pool_program_id === undefined
      ? true
      : pool.pool_program_id === NOSANA_OFFICIAL_PROGRAMS.pools;
    if (benOk && poolPidOk && totalPool !== null && totalPool >= 1n && totalPool <= NOS_MAX_SUPPLY_ATOMIC && unlocked !== null && claimed !== null) {
      nstk05Ok = claimed <= unlocked && unlocked <= totalPool;
      nstk05Detail = nstk05Ok
        ? `pool_conserved:${claimed.toString()}<=${unlocked.toString()}<=${totalPool.toString()}`
        : "pool_overclaim_or_unlock_overflow";
    }
  }
  checks.push({ rule_id: "NSTK-05", passed: nstk05Ok, detail: nstk05Detail });

  // NSTK-06: Payload-bound RFC 6962 Merkle receipt proof (w/ leaf_index bit-path parity) + RFC 4231 HMAC-SHA256
  let nstk06Ok = false;
  let nstk06Detail = "merkle_or_hmac_attestation_failed";
  const att = input.receipt_attestation;
  if (isPlainObj(att)) {
    const payloadStr = typeof att.canonical_payload === "string" && att.canonical_payload.length > 0 ? att.canonical_payload : null;
    const hmacKey = typeof att.hmac_key === "string" && att.hmac_key.length >= 8 ? att.hmac_key : null;
    const hmacSig = typeof att.hmac_sha256 === "string" && /^[0-9a-f]{64}$/.test(att.hmac_sha256) ? att.hmac_sha256 : null;
    if (payloadStr && hmacKey && hmacSig) {
      const merkleOk = verifyMerkleProof(att.merkle_proof, att.merkle_root, payloadStr);
      const hmacOk = timingSafeHexEqual(hmacSig, hmacSha256Hex(hmacKey, payloadStr));
      nstk06Ok = merkleOk && hmacOk;
      nstk06Detail = nstk06Ok
        ? "payload_bound_merkle_and_hmac_verified"
        : !merkleOk
          ? "merkle_proof_or_leaf_index_failed"
          : "hmac_sha256_mismatch";
    }
  }
  checks.push({ rule_id: "NSTK-06", passed: nstk06Ok, detail: nstk06Detail });

  return finalizeAudit("staking_rewards", checks, {
    computed_xnos_atomic: expectedXnos !== null ? expectedXnos.toString() : null,
    nnp_0001_compliant: nstk01Ok && nstk02Ok && nstk03Ok,
  });
}

// ============================================================================
// 6. Pillar 4: Comment-/String-Stripped Static Workload Auditor (NSEC-01..16)
// ============================================================================

function stripCommentsPreserveLines(src, preserveStrings = false) {
  let out = "";
  let i = 0;
  const n = src.length;
  while (i < n) {
    const ch = src[i];
    const next = i + 1 < n ? src[i + 1] : "";
    if (ch === "/" && next === "/" && (i === 0 || src[i - 1] !== ":")) {
      while (i < n && src[i] !== "\n") {
        out += " ";
        i++;
      }
      continue;
    }
    if (ch === "/" && next === "*") {
      out += "  ";
      i += 2;
      while (i < n && !(src[i] === "*" && src[i + 1] === "/")) {
        out += src[i] === "\n" ? "\n" : " ";
        i++;
      }
      if (i + 1 < n) {
        out += "  ";
        i += 2;
      }
      continue;
    }
    if ((ch === '"' && src.slice(i, i + 3) === '"""') || (ch === "'" && src.slice(i, i + 3) === "'''")) {
      const q = src.slice(i, i + 3);
      out += "   ";
      i += 3;
      while (i < n && src.slice(i, i + 3) !== q) {
        out += src[i] === "\n" ? "\n" : " ";
        i++;
      }
      if (i + 2 < n) {
        out += "   ";
        i += 3;
      }
      continue;
    }
    if (ch === "#") {
      const prevCh = i > 0 ? src[i - 1] : "\n";
      const isJsPrivMember =
        prevCh === "." ||
        ((prevCh === "\n" || prevCh === " " || prevCh === "\t" || prevCh === "{" || prevCh === ";") &&
          /^#[A-Za-z_][A-Za-z0-9_]*\s*[=(]/.test(src.slice(i, i + 80)));
      if (!isJsPrivMember) {
        while (i < n && src[i] !== "\n") {
          out += " ";
          i++;
        }
        continue;
      }
    }
    if (ch === '"' || ch === "'") {
      const q = ch;
      out += q;
      i++;
      while (i < n && src[i] !== q) {
        if (src[i] === "\\" && i + 1 < n) {
          out += preserveStrings ? src[i] + src[i + 1] : (src[i + 1] === "\n" ? " \n" : "  ");
          i += 2;
          continue;
        }
        out += preserveStrings ? src[i] : (src[i] === "\n" ? "\n" : " ");
        i++;
      }
      if (i < n) {
        out += q;
        i++;
      }
      continue;
    }
    out += ch;
    i++;
  }
  return out;
}

function lineNumberAt(text, index) {
  let line = 1;
  for (let i = 0; i < index && i < text.length; i++) {
    if (text[i] === "\n") line++;
  }
  return line;
}

const NON_METHOD_KEYWORDS = new Set([
  "if", "for", "while", "switch", "catch", "with", "else", "do", "try", "finally",
  "function", "class", "return", "throw", "new", "case", "default", "typeof", "await",
]);

function extractJsTsFunctions(stripped) {
  const re = /(?:(?:async\s+)?function\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:<[^>{}]*>)?\s*\([^)]*\)(?:\s*:\s*[^{=;]+)?|(?:const|let|var)\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?::\s*[^=]+)?=\s*(?:async\s+)?(?:\([^)]*\)(?:\s*:\s*[^={;]+)?|[A-Za-z_][A-Za-z0-9_]*)\s*=>|(?:(?:public|private|protected|static|readonly|override)\s+)*(?:async\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*(?:<[^>{}]*>)?\s*\([^)]*\)(?:\s*:\s*[^{=;]+)?)\s*\{/g;
  const slices = [];
  let m;
  while ((m = re.exec(stripped)) !== null) {
    const fnName = m[1] || m[2] || m[3];
    if (!fnName) continue;
    if (m[3]) {
      if (NON_METHOD_KEYWORDS.has(fnName)) continue;
      if (m.index > 0 && stripped[m.index - 1] === ".") continue;
    }
    const braceIdx = m.index + m[0].length - 1;
    let depth = 0;
    let endIdx = -1;
    for (let i = braceIdx; i < stripped.length; i++) {
      if (stripped[i] === "{") depth++;
      else if (stripped[i] === "}") {
        depth--;
        if (depth === 0) {
          endIdx = i;
          break;
        }
      }
    }
    if (endIdx !== -1) {
      slices.push({
        name: fnName,
        line: lineNumberAt(stripped, m.index),
        bodyStart: braceIdx + 1,
        bodyEnd: endIdx,
        body: stripped.slice(braceIdx + 1, endIdx),
      });
    }
  }
  return slices;
}

function extractBalancedParenArgs(text, openParenIdx) {
  if (openParenIdx < 0 || text[openParenIdx] !== "(") return "";
  let depth = 0;
  let i = openParenIdx;
  const n = text.length;
  while (i < n) {
    const ch = text[i];
    if (ch === '"' || ch === "'") {
      const q = ch;
      i++;
      while (i < n && text[i] !== q) {
        if (text[i] === "\\" && i + 1 < n) {
          i += 2;
          continue;
        }
        i++;
      }
      if (i < n) i++;
      continue;
    }
    if (ch === "(") {
      depth++;
    } else if (ch === ")") {
      depth--;
      if (depth === 0) return text.slice(openParenIdx + 1, i);
    }
    i++;
  }
  return text.slice(openParenIdx + 1);
}

function buildSarifReport(filename, findings) {
  const ruleMap = new Map(RULE_CATALOG.map((r) => [r.id, r]));
  const usedIds = [...new Set(findings.map((f) => f.rule_id))];
  const levelOf = (sev) => (sev === "critical" || sev === "high" ? "error" : "warning");
  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "NosanaProof-MCP",
            version: ENGINE_VERSION,
            informationUri: "https://nosanaproof-mcp.pages.dev",
            rules: usedIds.map((id) => {
              const r = ruleMap.get(id);
              const fMatch = findings.find((f) => f.rule_id === id);
              const sev = r ? r.severity : (fMatch ? fMatch.severity : "warning");
              return {
                id,
                shortDescription: { text: r ? r.title : id },
                defaultConfiguration: { level: levelOf(sev) },
              };
            }),
          },
        },
        results: findings.map((f) => ({
          ruleId: f.rule_id,
          level: levelOf(f.severity),
          message: { text: f.message },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: filename },
                region: { startLine: f.line },
              },
            },
          ],
        })),
      },
    ],
  };
}

export function auditNosanaWorkload(source, opts = {}) {
  const safeOpts = isPlainObj(opts) ? opts : {};
  const rawFilename = typeof safeOpts.filename === "string" && isSafeRelativeFilename(safeOpts.filename) ? safeOpts.filename : "nosana_job.json";
  const wantSarif = safeOpts.sarif === true;
  if (typeof source !== "string") {
    const inputFindings = [{ rule_id: "NSEC-INPUT", severity: "critical", line: 1, message: "source must be a string" }];
    return {
      engine_version: ENGINE_VERSION,
      domain: "static_audit",
      filename: rawFilename,
      passed: false,
      finding_count: inputFindings.length,
      triggered_rule_ids: ["NSEC-INPUT"],
      findings: inputFindings,
      ...(wantSarif ? { sarif: buildSarifReport(rawFilename, inputFindings) } : {}),
    };
  }

  const stripped = stripCommentsPreserveLines(source, false);
  const codeWithStrings = stripCommentsPreserveLines(source, true);
  const ruleMeta = new Map(RULE_CATALOG.map((r) => [r.id, r]));
  const findings = [];
  const seen = new Set();

  function addFinding(ruleId, line, message) {
    const key = `${ruleId}:${line}`;
    if (seen.has(key)) return;
    seen.add(key);
    const meta = ruleMeta.get(ruleId);
    findings.push({
      rule_id: ruleId,
      severity: meta ? meta.severity : "high",
      line,
      message,
    });
  }

  // NSEC-01: --privileged or privileged: true / "true"
  {
    const re = /--privileged\b|["']?privileged["']?\s*[:=]\s*(?:true\b|["']true["'])/gi;
    let m;
    while ((m = re.exec(codeWithStrings)) !== null) {
      addFinding("NSEC-01", lineNumberAt(codeWithStrings, m.index), "Privileged container mode forbidden in Nosana GPU workload");
    }
  }

  // NSEC-02: hostNetwork / hostPID / hostIPC / --net=host / --network host / --pid host / JSON cmd arrays
  {
    const re = /["']?(?:hostNetwork|host_network|hostPID|host_pid|hostIPC|host_ipc)["']?\s*[:=]\s*(?:true\b|["']true["'])|--(?:net|network|pid|ipc)(?:\s*=\s*|\s+|["']?\s*,\s*["']?)["']?host["']?(?![A-Za-z0-9_-])/gi;
    let m;
    while ((m = re.exec(codeWithStrings)) !== null) {
      addFinding("NSEC-02", lineNumberAt(codeWithStrings, m.index), "Host network/PID/IPC namespace escape forbidden");
    }
  }

  // NSEC-03: /var/run/docker.sock, /run/docker.sock, containerd.sock, or host root mount (CLI, --mount, JSON volumes)
  {
    const re = /(?:\/var)?\/run\/docker\.sock|containerd\.sock|["']?source["']?\s*[:=]\s*(?:["']\/+(?:\.)?["']|\/+(?:\.)?(?=[,\s]|$))|(?:^|[\s\[,])(?:-v|--volume)(?:\s+|\s*=\s*|["']?\s*,\s*["']?)["']?\/+(?:\.)?:|["']\/+(?:\.)?:[^"'\s]*["']/gi;
    let m;
    while ((m = re.exec(codeWithStrings)) !== null) {
      addFinding("NSEC-03", lineNumberAt(codeWithStrings, m.index), "Docker/containerd socket or host root filesystem mount forbidden");
    }
  }

  // NSEC-04: Unpinned :latest container image tag (Dockerfile FROM incl. --platform, JSON, or unquoted YAML)
  {
    const re = /(?:^\s*FROM\s+(?:--[A-Za-z0-9_-]+=\S+\s+)*\S+:latest\b|["']?image["']?\s*[:=]\s*(?:["'][^"'\s]+:latest["']|[^\s,"'{}[\]]+:latest\b))/gim;
    let m;
    while ((m = re.exec(codeWithStrings)) !== null) {
      addFinding("NSEC-04", lineNumberAt(codeWithStrings, m.index), "Unpinned :latest GPU container image tag; pin version or @sha256 digest");
    }
  }

  // NSEC-05: curl/wget piped to sh/bash/zsh (incl. /bin/bash, /usr/bin/bash, env bash)
  {
    const re = /\b(?:curl|wget)\b[^\n|]{0,180}\|\s*(?:sudo\s+)?(?:(?:\/usr)?\/bin\/|env\s+)?(?:sh|bash|zsh)\b/gi;
    let m;
    while ((m = re.exec(codeWithStrings)) !== null) {
      addFinding("NSEC-05", lineNumberAt(codeWithStrings, m.index), "Remote curl/wget pipe to shell forbidden in container cmd");
    }
  }

  // NSEC-06: Public 0.0.0.0 vLLM/Ollama/OpenAI inference bind without API key (CLI, --host=0.0.0.0, JSON cmd arrays)
  {
    const re = /(?:--host(?:\s*=\s*|\s+|["']?\s*,\s*["']?)["']?0\.0\.0\.0["']?|["']?host["']?\s*[:=]\s*["']0\.0\.0\.0["']|OLLAMA_HOST\s*=\s*["']?0\.0\.0\.0)/gi;
    const hasAuthFlag = /--api-key\b|VLLM_API_KEY|API_KEY_HEADER|Authorization\b/i.test(codeWithStrings);
    let m;
    while ((m = re.exec(codeWithStrings)) !== null) {
      if (!hasAuthFlag) {
        addFinding("NSEC-06", lineNumberAt(codeWithStrings, m.index), "Public 0.0.0.0 inference server bind without API key or auth guard");
      }
    }
  }

  // NSEC-07: Hardcoded NOSANA_API_KEY, Solana private key, 64-byte keypair array, or BIP-39 mnemonic (JSON-quoted & unquoted!)
  {
    const reKey = /(?<![A-Za-z0-9_])["']?(?:NOSANA_API_KEY|SOLANA_PRIVATE_KEY|PRIVATE_KEY|SIGNER_KEY|WALLET_SECRET|SECRET_KEY|solKeypair)["']?\s*[:=]\s*(?:["'](?:0x)?[A-Za-z0-9_-]{24,}["']|\[(?:\s*\d{1,3}\s*,){63}\s*\d{1,3}\s*\])/gi;
    let m;
    while ((m = reKey.exec(codeWithStrings)) !== null) {
      addFinding("NSEC-07", lineNumberAt(codeWithStrings, m.index), "Hardcoded Nosana API key or Solana keypair secret detected");
    }
    const reMnemonic = /(?<![A-Za-z0-9_])["']?(?:MNEMONIC|SEED_PHRASE)["']?\s*[:=]\s*["'](?:[a-z]+\s+){11,23}[a-z]+["']/gi;
    while ((m = reMnemonic.exec(codeWithStrings)) !== null) {
      addFinding("NSEC-07", lineNumberAt(codeWithStrings, m.index), "Hardcoded BIP-39 mnemonic seed phrase detected");
    }
  }

  // NSEC-08: Per-function + top-level Nosana SDK unstake() without preceding claim() / claimRewards()
  {
    const fns = extractJsTsFunctions(stripped);
    for (const fn of fns) {
      const reFnUnstake = /\.unstake\s*\(/g;
      let um;
      while ((um = reFnUnstake.exec(fn.body)) !== null) {
        const before = fn.body.slice(0, um.index);
        if (!/\.(?:claim|claimRewards|claimAll)\s*\(/.test(before)) {
          addFinding("NSEC-08", fn.line, `Function ${fn.name}() calls unstake() without preceding claim()/claimRewards() (risks voiding reward account)`);
          break;
        }
      }
    }
    // Also scan ALL .unstake() occurrences outside extracted function bodies (prevents helper shadowing!)
    const chars = stripped.split("");
    for (const fn of fns) {
      for (let i = fn.bodyStart; i < fn.bodyEnd; i++) {
        if (chars[i] !== "\n") chars[i] = " ";
      }
    }
    const topLevelOnly = chars.join("");
    const reTop = /\.unstake\s*\(/g;
    let tm;
    while ((tm = reTop.exec(topLevelOnly)) !== null) {
      const before = topLevelOnly.slice(0, tm.index);
      if (!/\.(?:claim|claimRewards|claimAll)\s*\(/.test(before)) {
        addFinding("NSEC-08", lineNumberAt(stripped, tm.index), "Top-level unstake() invoked without preceding claim()/claimRewards()");
      }
    }
  }

  // NSEC-09: Balanced-paren multi-line yaml.load(...) without explicit SafeLoader or CSafeLoader
  {
    const re = /\byaml\.load\s*\(/g;
    let m;
    while ((m = re.exec(stripped)) !== null) {
      const args = extractBalancedParenArgs(stripped, m.index + m[0].length - 1);
      if (!/\b(?:C)?SafeLoader\b/.test(args)) {
        addFinding("NSEC-09", lineNumberAt(stripped, m.index), "yaml.load() without explicit SafeLoader/CSafeLoader");
      }
    }
  }

  // NSEC-10: Unsafe pickle.loads/load or balanced-paren torch.load() without weights_only=True
  {
    const rePickle = /\bpickle\.loads?\s*\(/g;
    let m;
    while ((m = rePickle.exec(stripped)) !== null) {
      addFinding("NSEC-10", lineNumberAt(stripped, m.index), "Unsafe pickle.load/loads deserialization in inference container");
    }
    const reTorch = /\btorch\.load\s*\(/g;
    while ((m = reTorch.exec(stripped)) !== null) {
      const args = extractBalancedParenArgs(stripped, m.index + m[0].length - 1);
      if (!/\bweights_only\s*=\s*True\b/.test(args)) {
        addFinding("NSEC-10", lineNumberAt(stripped, m.index), "torch.load() missing weights_only=True (arbitrary pickle RCE risk)");
      }
    }
  }

  // NSEC-11: Balanced-paren HuggingFace trust_remote_code=True without pinned 40-hex commit SHA revision
  {
    const re = /\.from_pretrained\s*\(/g;
    let m;
    while ((m = re.exec(codeWithStrings)) !== null) {
      const args = extractBalancedParenArgs(codeWithStrings, m.index + m[0].length - 1);
      if (/\btrust_remote_code\s*=\s*True\b/.test(args) && !/\brevision\s*=\s*["'][0-9a-f]{40}["']/i.test(args)) {
        addFinding("NSEC-11", lineNumberAt(codeWithStrings, m.index), "trust_remote_code=True without pinned 40-char commit SHA revision");
      }
    }
  }

  // NSEC-12: Bare eval/exec (zero FP on PyTorch model.eval() / RegExp.exec()), child_process.exec, shell=True, verify=False
  {
    const re = /(?<!\.)\b(?:eval|exec)\s*\(|\bchild_process\.exec(?:Sync)?\s*\(|\bshell\s*=\s*True\b|\bverify\s*=\s*False\b/g;
    let m;
    while ((m = re.exec(stripped)) !== null) {
      addFinding("NSEC-12", lineNumberAt(stripped, m.index), "Unsafe eval/exec, shell=True, or TLS verify=False");
    }
  }

  // NSEC-13: chmod 777 / 0o777
  {
    const re = /\bchmod\s+(?:-[A-Za-z]+\s+)*(?:0?777|a\+rwx)\b|os\.chmod\s*\([^,]+,\s*0o?777\b/g;
    let m;
    while ((m = re.exec(codeWithStrings)) !== null) {
      addFinding("NSEC-13", lineNumberAt(codeWithStrings, m.index), "World-writable chmod 777 / 0o777 forbidden in GPU workload");
    }
  }

  // NSEC-14: Unbounded or zero Nosana deployment timeout or excessive replicas (global /g loops!)
  {
    const reTimeout = /["']?(?:timeout|timeout_seconds)["']?\s*[:=]\s*(-?[0-9]+)\b/gi;
    let m;
    while ((m = reTimeout.exec(codeWithStrings)) !== null) {
      const val = Number(m[1]);
      if (val <= 0 || val > 86400) {
        addFinding("NSEC-14", lineNumberAt(codeWithStrings, m.index), `Nosana deployment timeout (${val}s) out of safe bounds (1..86400s)`);
      }
    }
    const reRep = /["']?replicas["']?\s*[:=]\s*(-?[0-9]+)\b/gi;
    while ((m = reRep.exec(codeWithStrings)) !== null) {
      const val = Number(m[1]);
      if (val <= 0 || val > 64) {
        addFinding("NSEC-14", lineNumberAt(codeWithStrings, m.index), `Nosana deployment replicas (${val}) out of safe bounds (1..64)`);
      }
    }
  }

  // NSEC-15: Unbounded LLM max_tokens (> 131072, <= 0, or None/null) risking GPU VRAM OOM
  {
    const re = /["']?max_tokens["']?\s*[:=]\s*(None\b|null\b|-?[0-9]+\b)/gi;
    let m;
    while ((m = re.exec(codeWithStrings)) !== null) {
      const raw = m[1];
      const num = /^-?[0-9]+$/.test(raw) ? Number(raw) : null;
      if (num === null || num <= 0 || num > 131072) {
        addFinding("NSEC-15", lineNumberAt(codeWithStrings, m.index), `Unbounded or invalid LLM max_tokens (${raw}) risks GPU VRAM OOM`);
      }
    }
  }

  // NSEC-16: Cloud metadata SSRF endpoint (169.254.169.254 or metadata.google.internal)
  {
    const re = /169\.254\.169\.254|metadata\.google\.internal/gi;
    let m;
    while ((m = re.exec(codeWithStrings)) !== null) {
      addFinding("NSEC-16", lineNumberAt(codeWithStrings, m.index), "Cloud metadata SSRF endpoint referenced in GPU inference workload");
    }
  }

  findings.sort((a, b) => a.line - b.line || (a.rule_id < b.rule_id ? -1 : a.rule_id > b.rule_id ? 1 : 0));
  const triggeredIds = [...new Set(findings.map((f) => f.rule_id))].sort();

  const result = {
    engine_version: ENGINE_VERSION,
    domain: "static_audit",
    filename: rawFilename,
    passed: findings.length === 0,
    finding_count: findings.length,
    triggered_rule_ids: triggeredIds,
    findings,
  };
  if (wantSarif) {
    result.sarif = buildSarifReport(rawFilename, findings);
  }
  return result;
}
