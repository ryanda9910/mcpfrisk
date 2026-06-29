#!/usr/bin/env node
// mcpfrisk — frisk an MCP server's tools for poisoning before you connect it.
import { readFileSync, writeFileSync } from "node:fs";
import { fetchToolsViaStdio, fetchToolsViaHttp } from "../src/client.js";
import { scanServer, scanCrossServer, diffManifest, fingerprint } from "../src/detect.js";
import { formatReport, formatManifest, formatDrift, formatSarif, formatCross, hasBlocking } from "../src/report.js";
import { discoverServers } from "../src/config.js";
import { aiScan, aiAvailable } from "../src/ai.js";

const VERSION = "0.4.0";
const HELP = `mcpfrisk ${VERSION} — frisk an MCP server's tools for poisoning before you connect it

USAGE
  mcpfrisk [options] -- <server-command> [server-args...]   scan a stdio server
  mcpfrisk [options] --url <https://host/mcp>               scan a Streamable HTTP server
  mcpfrisk [options] --config [path]                        scan every server in your MCP config(s)
  mcpfrisk [options] --tools <tools.json>                   scan a saved tools/list response
  mcpfrisk --manifest -- <server-command>                  print a pin manifest (detect rug-pulls)
  mcpfrisk --check <pinned.json> -- <server-command>       fail if the server drifted from a pin

OPTIONS
  --url <url>          scan a remote Streamable HTTP MCP server
  --config [path]      scan all servers in MCP client config(s); also checks cross-server shadowing
  --tools <file>       scan a JSON file (a tools/list result or a bare tool array)
  --check <file>       diff the target against a saved manifest; non-zero on any drift
  --ai                 deep-scan with an LLM for obfuscated poisoning the regex misses
                       (needs OPENROUTER_API_KEY or ANTHROPIC_API_KEY; opt-in, off by default)
  --json               machine-readable output
  --sarif              SARIF 2.1.0 output for GitHub code scanning
  --manifest           print only the per-tool sha256 pin manifest
  --baseline <file>    suppress findings listed in this baseline (fail only on new ones)
  --write-baseline <f> write the current findings to a baseline file and exit
  --fail-on <sev>      exit non-zero at/above this severity (default: high)
  --timeout <ms>       handshake timeout (default: 20000)
  --no-color           disable ANSI colors
  -h, --help / -v, --version

EXIT CODE
  0  clean   1  blocking finding / drift   2  usage or connection error

It only calls initialize + tools/list. It never invokes a tool.`;

function parseArgs(argv) {
  const o = { failOn: "high", timeout: 20000 };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--") { o.server = argv.slice(i + 1); break; }
    else if (a === "--json") o.json = true;
    else if (a === "--ai") o.ai = true;
    else if (a === "--sarif") o.sarif = true;
    else if (a === "--manifest") o.manifest = true;
    else if (a === "--no-color") process.env.NO_COLOR = "1";
    else if (a === "--tools") o.toolsFile = argv[++i];
    else if (a === "--url") o.url = argv[++i];
    else if (a === "--check") o.checkFile = argv[++i];
    else if (a === "--baseline") o.baselineFile = argv[++i];
    else if (a === "--write-baseline") o.writeBaseline = argv[++i];
    else if (a === "--fail-on") o.failOn = argv[++i];
    else if (a === "--timeout") o.timeout = Number(argv[++i]);
    else if (a === "--config") { o.config = true; const n = argv[i + 1]; if (n && !n.startsWith("-")) o.configPath = argv[++i]; }
    else if (a === "-h" || a === "--help") o.help = true;
    else if (a === "-v" || a === "--version") o.version = true;
    else if (a.startsWith("-")) { o.error = `unknown option: ${a}`; return o; }
    else { o.server = argv.slice(i); break; }
  }
  return o;
}

function normalizeTools(parsed) {
  if (Array.isArray(parsed)) return parsed;
  if (parsed && Array.isArray(parsed.tools)) return parsed.tools;
  throw new Error("expected a tools array or an object with a .tools array");
}
function loadBaseline(file) {
  const p = JSON.parse(readFileSync(file, "utf8"));
  return new Set(Array.isArray(p) ? p : p.fingerprints || []);
}
function writeBaselineFile(file, findings) {
  writeFileSync(file, JSON.stringify({ generated: "mcpfrisk", fingerprints: [...new Set(findings.map((f) => f.fingerprint))] }, null, 2) + "\n");
}

const SEV = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };
async function applyAi(o, tools, result) {
  if (!o.ai) return;
  if (!aiAvailable()) { console.error("mcpfrisk: --ai needs OPENROUTER_API_KEY or ANTHROPIC_API_KEY; running regex-only."); return; }
  try {
    const extra = await aiScan(tools, result.findings, { timeoutMs: o.timeout * 2 });
    for (const f of extra) f.fingerprint = fingerprint(f);
    result.findings.push(...extra);
    result.findings.sort((a, b) => SEV[b.severity] - SEV[a.severity]);
  } catch (e) { console.error(`mcpfrisk: --ai failed (${e.message}); regex findings stand.`); }
}

async function fetchFor(o) {
  if (o.toolsFile) return { target: o.toolsFile, tools: normalizeTools(JSON.parse(readFileSync(o.toolsFile, "utf8"))), serverInfo: null };
  if (o.url) return { target: o.url, ...(await fetchToolsViaHttp(o.url, { timeoutMs: o.timeout })) };
  if (o.server?.length) return { target: o.server.join(" "), ...(await fetchToolsViaStdio(o.server[0], o.server.slice(1), { timeoutMs: o.timeout })) };
  return null;
}

async function main() {
  const o = parseArgs(process.argv.slice(2));
  if (o.help) { console.log(HELP); return 0; }
  if (o.version) { console.log(VERSION); return 0; }
  if (o.error) { console.error(o.error + "\n\n" + HELP); return 2; }
  if (!["critical", "high", "medium", "low", "info"].includes(o.failOn)) { console.error(`--fail-on must be one of: critical high medium low info`); return 2; }

  let baseline = null;
  if (o.baselineFile) { try { baseline = loadBaseline(o.baselineFile); } catch (e) { console.error(`mcpfrisk: could not read baseline ${o.baselineFile}: ${e.message}`); return 2; } }

  // ---------- config mode: scan every server + cross-server shadowing ----------
  if (o.config) {
    let servers;
    try { servers = discoverServers(o.configPath ? [o.configPath] : null); } catch (e) { console.error(`mcpfrisk: ${e.message}`); return 2; }
    for (const s of servers.filter((s) => s.error)) console.error(`! ${s.error}`);
    const real = servers.filter((s) => !s.error);
    if (!real.length) { console.error("mcpfrisk: no MCP servers found in any config" + (o.configPath ? ` at ${o.configPath}` : " (looked in Claude Desktop / Claude Code / Cursor / VS Code)")); return 2; }

    let worst = 0;
    const scanned = []; // { name, tools, result }
    for (const s of real) {
      try {
        const r = s.transport === "http" ? await fetchToolsViaHttp(s.url, { timeoutMs: o.timeout, headers: s.headers }) : await fetchToolsViaStdio(s.command, s.args, { timeoutMs: o.timeout, env: s.env });
        const res = scanServer(r.tools, { serverInfo: r.serverInfo });
        await applyAi(o, r.tools, res);
        scanned.push({ name: s.name, source: s.source, tools: r.tools, result: res });
      } catch (e) { console.error(`mcpfrisk: ${s.name}: ${e.message}`); worst = Math.max(worst, 2); }
    }
    const cross = scanCrossServer(scanned.map((s) => ({ name: s.name, tools: s.tools })));
    const allFindings = scanned.flatMap((s) => s.result.findings).concat(cross);
    if (o.writeBaseline) { writeBaselineFile(o.writeBaseline, allFindings); console.log(`wrote ${new Set(allFindings.map((f) => f.fingerprint)).size} fingerprint(s) to ${o.writeBaseline}`); return 0; }

    if (o.sarif) {
      const items = scanned.map((s) => ({ target: `${s.name}`, findings: s.result.findings })).concat([{ target: "(cross-server)", findings: cross }]);
      console.log(formatSarif(items));
    } else {
      for (const s of scanned) { console.log(formatReport(s.result, { target: `${s.name} (${s.source})`, failOn: o.failOn, baseline })); console.log(""); }
      if (scanned.length > 1) { console.log(formatCross(cross, { failOn: o.failOn, baseline })); console.log(""); }
    }
    for (const s of scanned) if (hasBlocking(s.result, o.failOn, baseline)) worst = Math.max(worst, 1);
    if (hasBlocking({ findings: [] }, o.failOn, baseline, cross)) worst = Math.max(worst, 1);
    return worst;
  }

  // ---------- single target ----------
  let got;
  try { got = await fetchFor(o); } catch (e) { console.error(`mcpfrisk: ${e.message}`); return 2; }
  if (!got) { console.error("nothing to scan.\n\n" + HELP); return 2; }
  const result = scanServer(got.tools, { serverInfo: got.serverInfo });
  await applyAi(o, got.tools, result);

  if (o.checkFile) {
    let pinned;
    try { const p = JSON.parse(readFileSync(o.checkFile, "utf8")); pinned = Array.isArray(p) ? p : p.tools; } catch (e) { console.error(`mcpfrisk: could not read pin ${o.checkFile}: ${e.message}`); return 2; }
    const diff = diffManifest(pinned, result.manifest);
    console.log(formatDrift(diff, { target: got.target }));
    return diff.drift ? 1 : 0;
  }
  if (o.writeBaseline) { writeBaselineFile(o.writeBaseline, result.findings); console.log(`wrote ${new Set(result.findings.map((f) => f.fingerprint)).size} fingerprint(s) to ${o.writeBaseline}`); return 0; }
  if (o.manifest) { console.log(formatManifest(result, { target: got.target })); return 0; }
  if (o.sarif) console.log(formatSarif([{ target: got.target, findings: result.findings }]));
  else if (o.json) console.log(JSON.stringify({ target: got.target, serverInfo: result.serverInfo, findings: result.findings, capabilities: result.capabilities, manifest: result.manifest }, null, 2));
  else console.log(formatReport(result, { target: got.target, failOn: o.failOn, baseline }));
  return hasBlocking(result, o.failOn, baseline) ? 1 : 0;
}

main().then((code) => process.exit(code)).catch((e) => { console.error(e); process.exit(2); });
