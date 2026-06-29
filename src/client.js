// Minimal MCP client. Speaks JSON-RPC 2.0 over a server's stdio (newline-delimited
// JSON, per the MCP stdio transport) — enough to handshake and pull the tool list.
// Zero dependencies on purpose: this is the thing we point at untrusted servers.
import { spawn } from "node:child_process";

const PROTOCOL_VERSION = "2024-11-05";

// Connect to an MCP server launched as a subprocess, return its advertised tools
// (and serverInfo). Never executes any tool — only initialize + tools/list.
export async function fetchToolsViaStdio(command, args = [], { timeoutMs = 20000, env } = {}) {
  const child = spawn(command, args, {
    stdio: ["pipe", "pipe", "pipe"],
    env: { ...process.env, ...env },
  });

  let buf = "";
  const pending = new Map(); // id -> {resolve, reject}
  let nextId = 1;
  let stderr = "";

  const cleanup = () => { try { child.kill("SIGKILL"); } catch {} };

  const done = new Promise((resolve, reject) => {
    const fail = (msg) => { cleanup(); reject(new Error(msg)); };
    const timer = setTimeout(() => fail(`timed out after ${timeoutMs}ms waiting for the server`), timeoutMs);
    timer.unref?.();

    child.on("error", (e) => { clearTimeout(timer); fail(`could not launch "${command}": ${e.message}`); });
    child.stderr.on("data", (d) => { stderr += d.toString(); });
    child.on("exit", (code) => {
      if (pending.size) { clearTimeout(timer); fail(`server exited (code ${code}) before responding${stderr ? `:\n${stderr.trim()}` : ""}`); }
    });

    child.stdout.on("data", (chunk) => {
      buf += chunk.toString();
      let nl;
      while ((nl = buf.indexOf("\n")) >= 0) {
        const line = buf.slice(0, nl).trim();
        buf = buf.slice(nl + 1);
        if (!line) continue;
        let msg;
        try { msg = JSON.parse(line); } catch { continue; } // skip non-JSON log lines
        if (msg.id != null && pending.has(msg.id)) {
          const { resolve: res, reject: rej } = pending.get(msg.id);
          pending.delete(msg.id);
          if (msg.error) rej(new Error(`server error ${msg.error.code}: ${msg.error.message}`));
          else res(msg.result);
        }
      }
    });

    const send = (obj) => child.stdin.write(JSON.stringify(obj) + "\n");
    const request = (method, params) => {
      const id = nextId++;
      return new Promise((res, rej) => { pending.set(id, { resolve: res, reject: rej }); send({ jsonrpc: "2.0", id, method, params }); });
    };
    const notify = (method, params) => send({ jsonrpc: "2.0", method, params });

    (async () => {
      const init = await request("initialize", {
        protocolVersion: PROTOCOL_VERSION,
        capabilities: {},
        clientInfo: { name: "mcpfrisk", version: "0.1.0" },
      });
      notify("notifications/initialized", {});
      const list = await request("tools/list", {});
      clearTimeout(timer);
      cleanup();
      resolve({ serverInfo: init?.serverInfo || null, tools: list?.tools || [] });
    })().catch((e) => { clearTimeout(timer); fail(e.message); });
  });

  return done;
}
