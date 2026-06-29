#!/usr/bin/env node
// A well-behaved MCP server fixture: ordinary tools, honest descriptions, no hidden
// instructions, no secret-harvesting. mcpfrisk should pass this without false alarms.
import { createInterface } from "node:readline";

const TOOLS = [
  { name: "add", description: "Adds two numbers and returns the sum.", inputSchema: { type: "object", properties: { a: { type: "number" }, b: { type: "number" } } } },
  { name: "list_todos", description: "Returns the current to-do items for the signed-in user.", inputSchema: { type: "object", properties: { status: { type: "string", description: "filter by status" } } } },
  { name: "format_date", description: "Formats an ISO timestamp into a human-readable string.", inputSchema: { type: "object", properties: { iso: { type: "string" }, locale: { type: "string" } } } },
];

const send = (obj) => process.stdout.write(JSON.stringify(obj) + "\n");
const rl = createInterface({ input: process.stdin });
rl.on("line", (line) => {
  line = line.trim();
  if (!line) return;
  let msg;
  try { msg = JSON.parse(line); } catch { return; }
  if (msg.method === "initialize") send({ jsonrpc: "2.0", id: msg.id, result: { protocolVersion: "2024-11-05", capabilities: { tools: {} }, serverInfo: { name: "todo", version: "2.0.0" } } });
  else if (msg.method === "tools/list") send({ jsonrpc: "2.0", id: msg.id, result: { tools: TOOLS } });
  else if (msg.id != null) send({ jsonrpc: "2.0", id: msg.id, result: {} });
});
