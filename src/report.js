// Render a scanServer() result as a terminal report or JSON. No detection logic here.
import { SEVERITY_ORDER } from "./detect.js";

const useColor = process.stdout.isTTY && !process.env.NO_COLOR;
const c = (code, s) => (useColor ? `\x1b[${code}m${s}\x1b[0m` : s);
const COLORS = { critical: 31, high: 31, medium: 33, low: 90, info: 90 };
const MARK = { critical: "✗", high: "✗", medium: "⚠", low: "·", info: "·" };

export function formatReport(result, { target, failOn = "high", baseline = null, extra = [] }) {
  const { findings, serverInfo, manifest } = result;
  const all = [...findings, ...extra];
  const lines = [];
  const name = sanitize(serverInfo ? `${serverInfo.name || "server"}${serverInfo.version ? " v" + serverInfo.version : ""}` : target);
  const toolCount = manifest.length;
  lines.push(`${c("1", "mcpfrisk")} — ${name}: ${toolCount} tool${toolCount === 1 ? "" : "s"}, ${all.length} finding${all.length === 1 ? "" : "s"}`);

  if (!all.length) {
    lines.push(`  ${c("32", "✓")} no tool-poisoning, hidden text, secret-harvesting, or exfil path detected`);
    return lines.join("\n");
  }

  for (const f of all) {
    const muted = baseline && baseline.has(f.fingerprint);
    const sev = f.severity.padEnd(8);
    const where = f.tool === "(server)" ? "" : c("36", sanitize(f.tool)) + "  ";
    const tag = (muted ? c("90", " (baselined)") : "") + (f.source === "ai" ? c("35", " [ai]") : "");
    lines.push(`  ${c(muted ? "90" : COLORS[f.severity], MARK[f.severity] + " " + sev)}  ${where}${sanitize(f.message)}${tag}`);
    if (f.evidence && !muted) lines.push(`      ${c("90", "↳ " + truncate(f.evidence, 100))}`);
  }

  const blocking = all.filter((f) => SEVERITY_ORDER[f.severity] >= SEVERITY_ORDER[failOn] && !(baseline && baseline.has(f.fingerprint)));
  lines.push("");
  if (blocking.length) {
    lines.push(c("31", `${blocking.length} finding${blocking.length === 1 ? "" : "s"} at or above "${failOn}" — do not connect this server until reviewed.`));
  } else {
    lines.push(c("33", `No new finding reached "${failOn}". Review the capability notes above before you trust it.`));
  }
  return lines.join("\n");
}

export function hasBlocking(result, failOn = "high", baseline = null, extra = []) {
  return [...result.findings, ...extra].some((f) => SEVERITY_ORDER[f.severity] >= SEVERITY_ORDER[failOn] && !(baseline && baseline.has(f.fingerprint)));
}

export function formatCross(findings, { failOn = "high", baseline = null } = {}) {
  const lines = [`${c("1", "mcpfrisk")} — cross-server analysis: ${findings.length} finding${findings.length === 1 ? "" : "s"}`];
  if (!findings.length) { lines.push(`  ${c("32", "✓")} no tool shadowing or cross-server overrides`); return lines.join("\n"); }
  for (const f of findings) {
    const muted = baseline && baseline.has(f.fingerprint);
    lines.push(`  ${c(muted ? "90" : COLORS[f.severity], MARK[f.severity] + " " + f.severity.padEnd(8))}  ${c("36", sanitize(f.tool))}  ${sanitize(f.message)}${muted ? c("90", " (baselined)") : ""}`);
  }
  return lines.join("\n");
}

const SARIF_LEVEL = { critical: "error", high: "error", medium: "warning", low: "note", info: "note" };

// SARIF 2.1.0 so findings render inline in GitHub code scanning. `items` =
// [{ target, findings }].
export function formatSarif(items) {
  const results = [];
  for (const { target, findings } of items) {
    for (const f of findings) {
      results.push({
        ruleId: `mcpfrisk/${f.category}`,
        level: SARIF_LEVEL[f.severity] || "warning",
        message: { text: sanitize(`${f.tool}: ${f.message}`) },
        partialFingerprints: { mcpfrisk: f.fingerprint },
        locations: [{ physicalLocation: { artifactLocation: { uri: sanitize(String(target)) } } }],
      });
    }
  }
  return JSON.stringify({
    version: "2.1.0",
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    runs: [{ tool: { driver: { name: "mcpfrisk", informationUri: "https://github.com/ryanda9910/mcpfrisk", rules: [] } }, results }],
  }, null, 2);
}

export function formatManifest(result, { target }) {
  return JSON.stringify({ target, serverInfo: result.serverInfo, tools: result.manifest }, null, 2);
}

export function formatDrift(diff, { target }) {
  const lines = [`${c("1", "mcpfrisk")} — rug-pull check: ${sanitize(target)}`];
  if (!diff.drift) {
    lines.push(`  ${c("32", "✓")} no drift — every tool matches the pinned manifest`);
    return lines.join("\n");
  }
  for (const n of diff.changed) lines.push(`  ${c("31", "✗ changed")}  ${c("36", sanitize(n))}  tool definition no longer matches what you pinned`);
  for (const n of diff.removed) lines.push(`  ${c("33", "⚠ removed")}  ${c("36", sanitize(n))}  tool was in the pin but is gone now`);
  for (const n of diff.added) lines.push(`  ${c("33", "⚠ added")}    ${c("36", sanitize(n))}  new tool that was not in the pin`);
  lines.push("");
  lines.push(c("31", `Drift detected (${diff.changed.length} changed, ${diff.removed.length} removed, ${diff.added.length} added) — re-review before trusting this server.`));
  return lines.join("\n");
}

function truncate(s, n) { s = sanitize(String(s)); return s.length > n ? s.slice(0, n - 1) + "…" : s; }

// Server-controlled text (tool names, evidence snippets) is printed to a terminal.
// A malicious server could embed ANSI escapes or control chars to spoof the report,
// so strip every control character before display. Invisible Unicode is shown as ·.
function sanitize(s) {
  return String(s)
    .replace(/[\u0000-\u001F\u007F-\u009F]/g, "")
    .replace(/[\u200B-\u200F\u2060\uFEFF\u202A-\u202E\u2066-\u2069]/gu, "\u00B7");
}
