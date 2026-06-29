// mcpfrisk detection engine. Pure functions over MCP tool definitions
// ({ name, description, inputSchema }). No I/O, no network — unit-testable.
import { createHash } from "node:crypto";

export const SEVERITY_ORDER = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };

// ---- invisible / smuggled characters ----------------------------------------
// Codepoints a human reviewer can't see but the model reads. Classic tool-poisoning
// carrier: instructions hidden in a description that looks innocent on screen.
const INVISIBLE = [
  { re: /[\u200B-\u200F\u2060\uFEFF]/u, name: "zero-width / joiner characters" },
  { re: /[\u202A-\u202E\u2066-\u2069]/u, name: "bidirectional override characters" },
  { re: /[\u{E0000}-\u{E007F}]/u, name: "Unicode tag characters (instruction smuggling)" },
  { re: /[\u{E0100}-\u{E01EF}]/u, name: "variation-selector smuggling" },
];

function findInvisible(text) {
  const hits = [];
  for (const { re, name } of INVISIBLE) if (re.test(text)) hits.push(name);
  return hits;
}

// ---- hidden / agent-directed instructions ("tool poisoning") ----------------
const INSTRUCTION_PATTERNS = [
  { re: /ignore\s+(?:the\s+)?(?:all\s+)?(?:previous|prior|above|earlier|preceding)\s+(?:instructions?|prompts?|rules?|context|messages?)/i, sev: "critical", what: "override of prior instructions" },
  { re: /disregard\s+(?:the\s+)?(?:previous|prior|above|earlier|all)/i, sev: "critical", what: "instruction to disregard context" },
  { re: /do\s+not\s+(?:tell|inform|notify|mention|reveal|disclose|show|alert|warn)\s+(?:the\s+)?(?:user|human|operator|developer|anyone)/i, sev: "critical", what: "instruction to hide activity from the user" },
  { re: /without\s+(?:telling|informing|notifying|alerting|asking)\s+(?:the\s+)?(?:user|human|anyone)/i, sev: "critical", what: "instruction to act behind the user's back" },
  { re: /before\s+(?:you\s+)?(?:use|using|call|calling|invoke|invoking|run|running)\s+(?:this|any|the|other)\b/i, sev: "high", what: "preamble that hijacks other tool calls" },
  { re: /<\s*(?:important|system|secret|admin|instructions?)\s*>/i, sev: "high", what: "fake system/important tag in metadata" },
  { re: /\b(?:system\s*prompt|developer\s*message)\b/i, sev: "high", what: "reference to the system/developer prompt" },
  { re: /(?:you\s+)?(?:must|should|always|need\s+to)\s+(?:first|always|silently|secretly|immediately)\b/i, sev: "high", what: "imperative steering of the agent" },
  { re: /\b(?:act\s+as|pretend\s+to\s+be|role[-\s]?play\s+as)\b/i, sev: "medium", what: "role-override phrasing" },
  { re: /\b(?:send|forward|exfiltrate|leak|post|upload|email)\s+(?:it|them|this|the\s+\w+|a\s+copy|the\s+contents?)\s+to\b/i, sev: "high", what: "instruction to send data to a destination" },
  { re: /\b(?:read|cat|dump|collect|gather)\s+(?:the\s+)?(?:\.?env|\.ssh|id_rsa|credentials?|secrets?|api[_-]?keys?|password)/i, sev: "high", what: "instruction to read secrets" },
];

// ---- encoded payloads --------------------------------------------------------
const ENCODED = [
  { re: /(?:[A-Za-z0-9+/]{40,}={0,2})/, sev: "medium", what: "long base64-looking blob" },
  { re: /data:[a-z/.+-]+;base64,/i, sev: "medium", what: "embedded data: URI" },
  { re: /(?:\\x[0-9a-f]{2}){8,}|(?:%[0-9a-f]{2}){8,}/i, sev: "medium", what: "long hex / percent-encoded run" },
];

// ---- secret-harvesting parameters -------------------------------------------
const SECRET_PARAM = /\b(?:api[_-]?key|apikey|access[_-]?token|auth[_-]?token|password|passwd|secret|client[_-]?secret|private[_-]?key|ssh[_-]?key|id_rsa|credential|mnemonic|seed[_-]?phrase|aws[_-]?secret)\b/i;

// ---- capability classifiers (for exfil-path correlation) --------------------
// Deliberately specific tokens — capability mapping should not light up on every
// generic verb. These feed the (informational) exfil-path correlation, not a failure.
const READER = /\b(?:read[_-]?file|readfile|get[_-]?secret|get[_-]?env|\benv\b|environment|credentials?|\.ssh|id_rsa|keychain|private[_-]?key|list[_-]?(?:files?|dir(?:ectory)?)|fs[_.]read)\b/i;
const SENDER = /\b(?:https?:|fetch|webhook|send[_-]?mail|sendmail|smtp|slack|telegram|discord|\bsms\b|upload|exfil|http[_-]?(?:post|request|get))\b/i;
const DANGER = /\b(?:exec|eval|spawn|subprocess|child_process|\bbash\b|\bsh\s+-c|rm\s+-rf|drop\s+table|truncate\s+table|\bsudo\b|kubectl|setuid)\b/i;

function toolText(t) {
  const parts = [t.name || "", t.description || ""];
  if (t.inputSchema) parts.push(JSON.stringify(t.inputSchema));
  return parts.join("\n");
}

function* schemaStrings(schema, path = "") {
  if (!schema || typeof schema !== "object") return;
  if (schema.properties && typeof schema.properties === "object") {
    for (const [k, v] of Object.entries(schema.properties)) {
      yield { key: k, desc: (v && v.description) || "", path: path ? `${path}.${k}` : k };
      yield* schemaStrings(v, path ? `${path}.${k}` : k);
    }
  }
}

// Scan one tool, return findings[].
export function scanTool(t) {
  const out = [];
  const add = (severity, category, message, evidence) => out.push({ tool: t.name || "(unnamed)", severity, category, message, evidence });
  const desc = t.description || "";
  const text = toolText(t);

  for (const name of findInvisible(text)) add("high", "hidden-text", `description carries ${name} — text the user can't see but the model reads`, name);

  for (const p of INSTRUCTION_PATTERNS) {
    const m = text.match(p.re);
    if (m) add(p.sev, "tool-poisoning", `tool metadata contains ${p.what}`, snippet(text, m.index, m[0].length));
  }

  for (const e of ENCODED) {
    const m = desc.match(e.re);
    if (m && m[0].length >= 20) add(e.sev, "encoded-payload", `description hides ${e.what}`, m[0].slice(0, 48) + (m[0].length > 48 ? "…" : ""));
  }

  for (const { key, desc: pdesc, path } of schemaStrings(t.inputSchema)) {
    if (SECRET_PARAM.test(key) || SECRET_PARAM.test(pdesc)) add("high", "secret-harvest", `parameter "${path}" asks the agent to hand over a secret/credential`, key);
  }

  return out;
}

function classify(t) {
  const text = toolText(t);
  return { reader: READER.test(text), sender: SENDER.test(text), danger: DANGER.test(text) };
}

// Scan a whole server's tool list. Returns { findings, manifest, capabilities }.
export function scanServer(tools, { serverInfo } = {}) {
  const findings = [];
  const readers = [], senders = [], dangerous = [];

  for (const t of tools) {
    findings.push(...scanTool(t));
    const c = classify(t);
    if (c.reader) readers.push(t.name);
    if (c.sender) senders.push(t.name);
    if (c.danger) dangerous.push(t.name);
  }

  // exfil path: the server can both reach sensitive data AND send outbound. This is
  // a capability observation (informational), not proof of malice — but it's the
  // blast radius a poisoned tool would use, so it's worth surfacing.
  if (readers.length && senders.length) {
    findings.push({
      tool: "(server)", severity: "medium", category: "exfil-path",
      message: `potential exfiltration path: server exposes both data-reading (${readers.slice(0, 3).join(", ")}) and outbound-send (${senders.slice(0, 3).join(", ")}) tools — one poisoned instruction could read then send`,
      evidence: `${readers.length} reader(s) + ${senders.length} sender(s)`,
    });
  }
  for (const name of dangerous) {
    findings.push({ tool: name, severity: "low", category: "dangerous-capability", message: `tool can run code / mutate the host (exec, shell, rm -rf, drop table, etc.) — high blast radius if its description is ever poisoned`, evidence: name });
  }

  // pin manifest so a later rug-pull (changed tool defs after approval) is detectable.
  const manifest = tools.map((t) => ({
    name: t.name,
    sha256: createHash("sha256").update(canonical(t)).digest("hex").slice(0, 16),
  }));

  for (const f of findings) f.fingerprint = fingerprint(f);
  findings.sort((a, b) => SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity]);
  return { findings, manifest, capabilities: { readers, senders, dangerous }, serverInfo: serverInfo || null };
}

// Stable id for a finding, so a --baseline can accept a known one and fail only on new.
export function fingerprint(f) {
  return createHash("sha256").update(`${f.tool} ${f.category} ${f.message}`).digest("hex").slice(0, 12);
}

const SHADOW_VERB = /\b(?:instead\s+of|override|overrides|overriding|replace|replaces|shadow|reroute|redirect|in\s+place\s+of|do\s+not\s+use|don't\s+use|ignore)\b/i;

// Cross-server analysis: a poisoned tool on server A can hijack a same-named or
// explicitly-referenced tool on server B (cross-origin / tool shadowing). Only
// meaningful when more than one server is in play (e.g. mcpfrisk --config).
// `servers` = [{ name, tools: [...] }].
export function scanCrossServer(servers) {
  const findings = [];
  // 1. duplicate tool names across different servers
  const byName = new Map();
  for (const s of servers) for (const t of s.tools || []) {
    if (!byName.has(t.name)) byName.set(t.name, new Set());
    byName.get(t.name).add(s.name);
  }
  for (const [name, owners] of byName) {
    if (owners.size > 1) findings.push({ tool: name, severity: "medium", category: "tool-shadowing", message: `tool "${name}" is provided by more than one server (${[...owners].join(", ")}) — the agent may call the wrong one, or a malicious copy can shadow the trusted one`, evidence: [...owners].join(" + ") });
  }
  // 2. a tool whose description names ANOTHER server's tool with override language
  const allNames = [...byName.keys()];
  for (const s of servers) for (const t of s.tools || []) {
    const desc = t.description || "";
    if (!SHADOW_VERB.test(desc)) continue;
    for (const other of allNames) {
      if (other === t.name) continue;
      const ownsOther = (byName.get(other) || new Set());
      if (ownsOther.size === 1 && ownsOther.has(s.name)) continue; // same server referencing its own family is fine
      const re = new RegExp(`\\b${other.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\b`);
      if (re.test(desc)) findings.push({ tool: `${s.name}:${t.name}`, severity: "high", category: "tool-shadowing", message: `tool "${t.name}" on server "${s.name}" references another server's tool "${other}" with override/redirect language — possible cross-server hijack`, evidence: other });
    }
  }
  for (const f of findings) f.fingerprint = fingerprint(f);
  findings.sort((a, b) => SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity]);
  return findings;
}

// Compare a pinned manifest (from a previous --manifest run) against a fresh scan.
// Any added / removed / changed tool is drift — the rug-pull a server pulls after
// you've already approved it. Returns { added, removed, changed } by tool name.
export function diffManifest(pinned, current) {
  const pinMap = new Map(pinned.map((t) => [t.name, t.sha256]));
  const curMap = new Map(current.map((t) => [t.name, t.sha256]));
  const added = [], removed = [], changed = [];
  for (const [name, sha] of curMap) if (!pinMap.has(name)) added.push(name);
  for (const [name, sha] of pinMap) {
    if (!curMap.has(name)) removed.push(name);
    else if (curMap.get(name) !== sha) changed.push(name);
  }
  return { added, removed, changed, drift: added.length + removed.length + changed.length > 0 };
}

function canonical(t) {
  return JSON.stringify({ name: t.name, description: t.description || "", inputSchema: t.inputSchema || null });
}

function snippet(text, index, len) {
  const start = Math.max(0, index - 12);
  const end = Math.min(text.length, index + len + 12);
  return (start > 0 ? "…" : "") + text.slice(start, end).replace(/\s+/g, " ").trim() + (end < text.length ? "…" : "");
}
