// Find and parse MCP client config files. They share the `mcpServers` shape across
// Claude Desktop, Claude Code, and Cursor (VS Code uses `servers`); each entry is
// either a stdio server ({command,args,env}) or an HTTP server ({url} / {type,url}).
import { readFileSync, existsSync } from "node:fs";
import { homedir, platform } from "node:os";
import { join } from "node:path";

export function defaultConfigPaths() {
  const home = homedir();
  const paths = [];
  if (platform() === "darwin") paths.push(join(home, "Library/Application Support/Claude/claude_desktop_config.json"));
  else if (platform() === "win32" && process.env.APPDATA) paths.push(join(process.env.APPDATA, "Claude/claude_desktop_config.json"));
  else paths.push(join(home, ".config/Claude/claude_desktop_config.json"));
  paths.push(join(home, ".cursor/mcp.json"));
  paths.push(join(process.cwd(), ".cursor/mcp.json"));
  paths.push(join(process.cwd(), ".mcp.json"));         // Claude Code project
  paths.push(join(process.cwd(), ".vscode/mcp.json"));  // VS Code
  return paths;
}

// Parse one config file into a list of server descriptors.
export function parseConfig(path) {
  const raw = JSON.parse(readFileSync(path, "utf8"));
  const block = raw.mcpServers || raw.servers || {};
  const servers = [];
  for (const [name, cfg] of Object.entries(block)) {
    if (!cfg || typeof cfg !== "object") continue;
    const url = cfg.url || (cfg.type === "http" || cfg.type === "sse" ? cfg.endpoint : null);
    if (url) servers.push({ name, source: path, transport: "http", url, headers: cfg.headers || {} });
    else if (cfg.command) servers.push({ name, source: path, transport: "stdio", command: cfg.command, args: cfg.args || [], env: cfg.env || {} });
  }
  return servers;
}

// Discover every server across the given paths (or the defaults).
export function discoverServers(paths) {
  const list = paths || defaultConfigPaths();
  const found = [];
  const seen = new Set();
  for (const p of list) {
    if (!existsSync(p)) continue;
    let servers;
    try { servers = parseConfig(p); } catch (e) { found.push({ error: `could not parse ${p}: ${e.message}` }); continue; }
    for (const s of servers) {
      const key = s.transport === "http" ? s.url : `${s.command} ${s.args.join(" ")}`;
      if (seen.has(key)) continue; // same server wired into two clients — scan once
      seen.add(key);
      found.push(s);
    }
  }
  return found;
}
