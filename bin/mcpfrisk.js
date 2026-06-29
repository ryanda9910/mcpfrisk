#!/usr/bin/env node
// mcpfrisk — frisk an MCP server's tools for poisoning before you connect it.
import { readFileSync } from "node:fs";
import { fetchToolsViaStdio, fetchToolsViaHttp } from "../src/client.js";
import { scanServer, diffManifest } from "../src/detect.js";
import { formatReport, formatManifest, formatDrift, hasBlocking } from "../src/report.js";
import { discoverServers } from "../src/config.js";

const VERSION = "0.2.0";
const HELP = `mcpfrisk ${VERSION} — frisk an MCP server's tools for poisoning before you connect it

USAGE
  mcpfrisk [options] -- <server-command> [server-args...]   scan a stdio server
  mcpfrisk [options] --url <https://host/mcp>               scan a Streamable HTTP server
  mcpfrisk [options] --config [path]                        scan every server in your MCP config(s)
  mcpfrisk [options] --tools <tools.json>                   scan a saved tools/list response
  mcpfrisk --manifest -- <server-command>                  print a pin manifest (detect rug-pulls)
  mcpfrisk --check <pinned.json> -- <server-command>       fail if the server drifted from a pin

EXAMPLES
  mcpfrisk -- npx -y @modelcontextprotocol/server-filesystem /tmp
  mcpfrisk --url https://mcp.example.com/mcp
  mcpfrisk --config                       # auto-detect Claude Desktop / Claude Code / Cursor / VS Code
  mcpfrisk --manifest -- npx -y some-server > pinned.json
  mcpfrisk --check pinned.json -- npx -y some-server

OPTIONS
  --url <url>        scan a remote Streamable HTTP MCP server
  --config [path]    scan all servers in MCP client config(s); path optional (defaults auto-detected)
  --tools <file>     scan a JSON file (a tools/list result or a bare tool array)
  --check <file>     diff the target against a saved manifest; non-zero on any drift
  --json             machine-readable output
  --manifest         print only the per-tool sha256 pin manifest
  --fail-on <sev>    exit non-zero at/above this severity (default: high)
  --timeout <ms>     handshake timeout (default: 20000)
  --no-color         disable ANSI colors
  -h, --help         this help
  -v, --version      version

EXIT CODE
  0  clean   1  blocking finding / drift   2  usage or connection error

It only calls initialize + tools/list. It never invokes a tool.`;

function parseArgs(argv) {
  const o = { failOn: "high", timeout: 20000 };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--") { o.server = argv.slice(i + 1); break; }
    else if (a === "--json") o.json = true;
    else if (a === "--manifest") o.manifest = true;
    else if (a === "--no-color") process.env.NO_COLOR = "1";
    else if (a === "--tools") o.toolsFile = argv[++i];
    else if (a === "--url") o.url = argv[++i];
    else if (a === "--check") o.checkFile = argv[++i];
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

// Resolve one target into { tools, serverInfo } without ever invoking a tool.
async function getTools(o) {
  if (o.toolsFile) return { target: o.toolsFile, ...({ tools: normalizeTools(JSON.parse(readFileSync(o.toolsFile, "utf8"))), serverInfo: null }) };
  if (o.url) { const r = await fetchToolsViaHttp(o.url, { timeoutMs: o.timeout }); return { target: o.url, ...r }; }
  if (o.server?.length) { const r = await fetchToolsViaStdio(o.server[0], o.server.slice(1), { timeoutMs: o.timeout }); return { target: o.server.join(" "), ...r }; }
  return null;
}

async function main() {
  const o = parseArgs(process.argv.slice(2));
  if (o.help) { console.log(HELP); return 0; }
  if (o.version) { console.log(VERSION); return 0; }
  if (o.error) { console.error(o.error + "\n\n" + HELP); return 2; }
  if (!["critical", "high", "medium", "low", "info"].includes(o.failOn)) { console.error(`--fail-on must be one of: critical high medium low info`); return 2; }

  // --- config mode: scan every server we can find ---
  if (o.config) {
    let servers;
    try { servers = discoverServers(o.configPath ? [o.configPath] : null); } catch (e) { console.error(`mcpfrisk: ${e.message}`); return 2; }
    const real = servers.filter((s) => !s.error);
    for (const s of servers.filter((s) => s.error)) console.error(`! ${s.error}`);
    if (!real.length) { console.error("mcpfrisk: no MCP servers found in any config" + (o.configPath ? ` at ${o.configPath}` : " (looked in Claude Desktop / Claude Code / Cursor / VS Code)")); return 2; }
    let worst = 0;
    for (const s of real) {
      try {
        const r = s.transport === "http" ? await fetchToolsViaHttp(s.url, { timeoutMs: o.timeout, headers: s.headers }) : await fetchToolsViaStdio(s.command, s.args, { timeoutMs: o.timeout, env: s.env });
        const result = scanServer(r.tools, { serverInfo: r.serverInfo });
        console.log(formatReport(result, { target: `${s.name} (${s.source})`, failOn: o.failOn }));
        console.log("");
        if (hasBlocking(result, o.failOn)) worst = 1;
      } catch (e) {
        console.error(`mcpfrisk: ${s.name}: ${e.message}\n`);
        worst = Math.max(worst, 2);
      }
    }
    return worst;
  }

  // --- single target ---
  let got;
  try { got = await getTools(o); } catch (e) { console.error(`mcpfrisk: ${e.message}`); return 2; }
  if (!got) { console.error("nothing to scan.\n\n" + HELP); return 2; }

  const result = scanServer(got.tools, { serverInfo: got.serverInfo });

  // --- rug-pull check ---
  if (o.checkFile) {
    let pinned;
    try { const p = JSON.parse(readFileSync(o.checkFile, "utf8")); pinned = Array.isArray(p) ? p : p.tools; } catch (e) { console.error(`mcpfrisk: could not read pin ${o.checkFile}: ${e.message}`); return 2; }
    const diff = diffManifest(pinned, result.manifest);
    console.log(formatDrift(diff, { target: got.target }));
    return diff.drift ? 1 : 0;
  }

  if (o.manifest) { console.log(formatManifest(result, { target: got.target })); return 0; }
  if (o.json) console.log(JSON.stringify({ target: got.target, serverInfo: result.serverInfo, findings: result.findings, capabilities: result.capabilities, manifest: result.manifest }, null, 2));
  else console.log(formatReport(result, { target: got.target, failOn: o.failOn }));
  return hasBlocking(result, o.failOn) ? 1 : 0;
}

main().then((code) => process.exit(code)).catch((e) => { console.error(e); process.exit(2); });
