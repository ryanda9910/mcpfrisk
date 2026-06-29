// Render a scanServer() result as a terminal report or JSON. No detection logic here.
import { SEVERITY_ORDER } from "./detect.js";

const useColor = process.stdout.isTTY && !process.env.NO_COLOR;
const c = (code, s) => (useColor ? `\x1b[${code}m${s}\x1b[0m` : s);
const COLORS = { critical: 31, high: 31, medium: 33, low: 90, info: 90 };
const MARK = { critical: "✗", high: "✗", medium: "⚠", low: "·", info: "·" };

export function formatReport(result, { target, failOn = "high" }) {
  const { findings, capabilities, serverInfo, manifest } = result;
  const lines = [];
  const name = sanitize(serverInfo ? `${serverInfo.name || "server"}${serverInfo.version ? " v" + serverInfo.version : ""}` : target);
  const toolCount = manifest.length;
  lines.push(`${c("1", "mcpfrisk")} — ${name}: ${toolCount} tool${toolCount === 1 ? "" : "s"}, ${findings.length} finding${findings.length === 1 ? "" : "s"}`);

  if (!findings.length) {
    lines.push(`  ${c("32", "✓")} no tool-poisoning, hidden text, secret-harvesting, or exfil path detected`);
    return lines.join("\n");
  }

  for (const f of findings) {
    const sev = f.severity.padEnd(8);
    const where = f.tool === "(server)" ? "" : c("36", sanitize(f.tool)) + "  ";
    lines.push(`  ${c(COLORS[f.severity], MARK[f.severity] + " " + sev)}  ${where}${sanitize(f.message)}`);
    if (f.evidence) lines.push(`      ${c("90", "↳ " + truncate(f.evidence, 100))}`);
  }

  const blocking = findings.filter((f) => SEVERITY_ORDER[f.severity] >= SEVERITY_ORDER[failOn]);
  lines.push("");
  if (blocking.length) {
    lines.push(c("31", `${blocking.length} finding${blocking.length === 1 ? "" : "s"} at or above "${failOn}" — do not connect this server until reviewed.`));
  } else {
    lines.push(c("33", `No finding reached "${failOn}". Review the capability notes above before you trust it.`));
  }
  return lines.join("\n");
}

export function hasBlocking(result, failOn = "high") {
  return result.findings.some((f) => SEVERITY_ORDER[f.severity] >= SEVERITY_ORDER[failOn]);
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
