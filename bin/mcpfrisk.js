#!/usr/bin/env node
// mcpfrisk — frisk an MCP server's tools for poisoning before you connect it.
import { readFileSync } from "node:fs";
import { fetchToolsViaStdio } from "../src/client.js";
import { scanServer } from "../src/detect.js";
import { formatReport, formatManifest, hasBlocking } from "../src/report.js";

const VERSION = "0.1.0";
const HELP = `mcpfrisk ${VERSION} — frisk an MCP server's tools for poisoning before you connect it

USAGE
  mcpfrisk [options] -- <server-command> [server-args...]
  mcpfrisk [options] <server-command> [server-args...]
  mcpfrisk --tools <tools.json> [options]

EXAMPLES
  mcpfrisk -- npx -y @modelcontextprotocol/server-filesystem /tmp
  mcpfrisk --json -- node ./my-server.js
  mcpfrisk --tools dump.json            # scan a saved tools/list response
  mcpfrisk --manifest -- npx -y some-server   # print a pin manifest to detect rug-pulls

OPTIONS
  --tools <file>     scan a JSON file (a tools/list result or a bare tool array)
  --json             machine-readable output (findings + manifest)
  --manifest         print only the per-tool sha256 pin manifest
  --fail-on <sev>    exit non-zero at/above this severity (default: high)
  --timeout <ms>     handshake timeout (default: 20000)
  --no-color         disable ANSI colors
  -h, --help         this help
  -v, --version      version

EXIT CODE
  0  clean (no finding at/above --fail-on)   1  blocking finding   2  usage / connection error

It only calls initialize + tools/list. It never invokes a tool.`;

function parseArgs(argv) {
  const opts = { json: false, manifest: false, failOn: "high", timeout: 20000, toolsFile: null, server: null };
  let i = 0;
  for (; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--") { opts.server = argv.slice(i + 1); break; }
    else if (a === "--json") opts.json = true;
    else if (a === "--manifest") opts.manifest = true;
    else if (a === "--no-color") process.env.NO_COLOR = "1";
    else if (a === "--tools") opts.toolsFile = argv[++i];
    else if (a === "--fail-on") opts.failOn = argv[++i];
    else if (a === "--timeout") opts.timeout = Number(argv[++i]);
    else if (a === "-h" || a === "--help") opts.help = true;
    else if (a === "-v" || a === "--version") opts.version = true;
    else if (a.startsWith("-")) { opts.error = `unknown option: ${a}`; return opts; }
    else { opts.server = argv.slice(i); break; } // first bare token starts the server command
  }
  return opts;
}

function normalizeTools(parsed) {
  if (Array.isArray(parsed)) return parsed;
  if (parsed && Array.isArray(parsed.tools)) return parsed.tools;
  throw new Error("expected a tools array or an object with a .tools array");
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  if (opts.help) { console.log(HELP); return 0; }
  if (opts.version) { console.log(VERSION); return 0; }
  if (opts.error) { console.error(opts.error + "\n\n" + HELP); return 2; }
  if (!["critical", "high", "medium", "low", "info"].includes(opts.failOn)) { console.error(`--fail-on must be one of: critical high medium low info`); return 2; }

  let tools, serverInfo = null, target;
  try {
    if (opts.toolsFile) {
      target = opts.toolsFile;
      tools = normalizeTools(JSON.parse(readFileSync(opts.toolsFile, "utf8")));
    } else if (opts.server && opts.server.length) {
      target = opts.server.join(" ");
      const res = await fetchToolsViaStdio(opts.server[0], opts.server.slice(1), { timeoutMs: opts.timeout });
      tools = res.tools;
      serverInfo = res.serverInfo;
    } else {
      console.error("nothing to scan.\n\n" + HELP);
      return 2;
    }
  } catch (e) {
    console.error(`mcpfrisk: ${e.message}`);
    return 2;
  }

  const result = scanServer(tools, { serverInfo });

  if (opts.manifest) { console.log(formatManifest(result, { target })); return 0; }
  if (opts.json) {
    console.log(JSON.stringify({ target, serverInfo: result.serverInfo, findings: result.findings, capabilities: result.capabilities, manifest: result.manifest }, null, 2));
  } else {
    console.log(formatReport(result, { target, failOn: opts.failOn }));
  }
  return hasBlocking(result, opts.failOn) ? 1 : 0;
}

main().then((code) => process.exit(code)).catch((e) => { console.error(e); process.exit(2); });
