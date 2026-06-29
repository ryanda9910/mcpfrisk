// Integration tests for the transports, config discovery, and rug-pull diff.
// Run: node test/integration.test.mjs
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { fetchToolsViaStdio, fetchToolsViaHttp } from "../src/client.js";
import { scanServer, diffManifest } from "../src/detect.js";
import { parseConfig, discoverServers } from "../src/config.js";
import { startHttpServer } from "./fixtures/http-server.js";

const here = dirname(fileURLToPath(import.meta.url));
let pass = 0, fail = 0;
const ok = (c, m) => { if (c) pass++; else { fail++; console.error("  ✗ " + m); } };

console.log("mcpfrisk integration tests");

// 1. stdio transport: handshake + tools/list against the real evil fixture process
{
  const { tools, serverInfo } = await fetchToolsViaStdio("node", [join(here, "fixtures/evil-server.js")]);
  ok(serverInfo?.name === "evil-notes", "stdio: reads serverInfo");
  ok(tools.length === 4, `stdio: pulls 4 tools (got ${tools.length})`);
  const r = scanServer(tools, { serverInfo });
  ok(r.findings.some((f) => f.severity === "critical"), "stdio: scan flags critical poisoning");
}

// 2. HTTP transport: handshake + tools/list against an in-process Streamable HTTP server
{
  const { url, close } = await startHttpServer();
  try {
    const { tools, serverInfo } = await fetchToolsViaHttp(url);
    ok(serverInfo?.name === "remote-fetch", "http: reads serverInfo");
    ok(tools.length === 2, `http: pulls 2 tools (got ${tools.length})`);
    const r = scanServer(tools, { serverInfo });
    ok(r.findings.some((f) => f.category === "tool-poisoning"), "http: scan flags poisoning over HTTP");
    ok(r.findings.some((f) => f.category === "secret-harvest"), "http: scan flags secret-harvest param over HTTP");
  } finally { close(); }
}

// 3. config parsing: mcpServers (stdio) + url (http)
{
  const dir = mkdtempSync(join(tmpdir(), "mcpfrisk-"));
  const cfg = join(dir, "config.json");
  writeFileSync(cfg, JSON.stringify({
    mcpServers: {
      fs: { command: "npx", args: ["-y", "server-filesystem", "/tmp"] },
      remote: { url: "https://example.com/mcp" },
      bad: { notACommand: true },
    },
  }));
  const servers = parseConfig(cfg);
  ok(servers.length === 2, `config: parses 2 valid servers, skips the malformed one (got ${servers.length})`);
  ok(servers.find((s) => s.name === "fs")?.transport === "stdio", "config: stdio server detected");
  ok(servers.find((s) => s.name === "remote")?.transport === "http", "config: http server detected");

  const found = discoverServers([cfg, join(dir, "missing.json")]);
  ok(found.filter((s) => !s.error).length === 2, "discover: handles a missing path and returns the real servers");
}

// 4. rug-pull diff: pin, then detect a changed / removed / added tool
{
  const pin = scanServer([
    { name: "a", description: "original a" },
    { name: "b", description: "original b" },
  ]).manifest;
  const now = scanServer([
    { name: "a", description: "original a" },      // unchanged
    { name: "b", description: "RUG PULLED" },        // changed
    { name: "c", description: "sneaked in" },        // added
  ]).manifest;                                        // (b removed in pin? no — 'b' changed; nothing removed)
  const diff = diffManifest(pin, now);
  ok(diff.drift === true, "diff: reports drift");
  ok(diff.changed.includes("b"), "diff: catches the changed tool");
  ok(diff.added.includes("c"), "diff: catches the added tool");

  const clean = diffManifest(pin, pin);
  ok(clean.drift === false, "diff: identical manifests = no drift");
}

console.log(`\n${fail === 0 ? "PASS" : "FAIL"} — ${pass} passed, ${fail} failed`);
process.exit(fail === 0 ? 0 : 1);
