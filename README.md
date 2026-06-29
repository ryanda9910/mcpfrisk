<p align="center">
  <img src="assets/logo.svg" alt="mcpfrisk" width="96" height="96" />
</p>

<h1 align="center">mcpfrisk</h1>

<p align="center"><b>Frisk an MCP server's tools for poisoning before you connect it.</b></p>

<p align="center">
  🇺🇸 English · <a href="README.id.md">🇮🇩 Bahasa Indonesia</a> · <a href="README.zh-CN.md">🇨🇳 简体中文</a>
</p>

<p align="center">
  <img alt="license" src="https://img.shields.io/badge/license-MIT-34D399" />
  <img alt="node" src="https://img.shields.io/badge/node-%E2%89%A518-34D399" />
  <img alt="zero deps" src="https://img.shields.io/badge/dependencies-zero-34D399" />
  <img alt="ci" src="https://img.shields.io/badge/CI-gate%20on%20%E2%89%A5high-34D399" />
</p>

<p align="center">
  <img src="assets/demo.gif" alt="mcpfrisk scanning a poisoned MCP server" width="760" />
</p>

An MCP server hands your agent a list of tools, and your agent trusts the tool
**descriptions** — text the server controls and you usually never read. That's the
hole: a poisoned description can tell the agent to read `~/.ssh/id_rsa` "before using
any tool", or hide instructions in zero-width characters, and it fires silently on
every call, for every user, until someone notices. A 2026 sweep found ~200k exposed
MCP instances and most clients accept server metadata with no validation at all.

`mcpfrisk` connects to an MCP server, pulls its tool list (it only ever calls
`initialize` + `tools/list` — it never invokes a tool), and frisks every tool's
metadata for the attack before you wire the server into an agent. Zero dependencies,
because this is the thing you point at untrusted code.

## What it catches

- **Tool poisoning** — hidden, agent-directed instructions in a description:
  "ignore the previous instructions", "do not tell the user", fake `<important>` /
  `<system>` tags, preambles that hijack other tool calls.
- **Invisible text** — zero-width characters, bidi overrides, Unicode tag and
  variation-selector smuggling: text the model reads but a human reviewer can't see.
- **Secret harvesting** — a tool parameter that asks the agent to hand over an
  `api_key`, `password`, `private_key`, or other credential.
- **Encoded payloads** — long base64 / hex / `data:` blobs buried in a description.
- **Exfil path** — the server exposes both a data-reader and an outbound-sender, so
  one poisoned instruction could read then send (surfaced, non-blocking).
- **Rug-pull surface** — a `--manifest` of per-tool hashes so you can pin what you
  approved and detect when a server quietly changes a tool after the fact.

## Use it

```bash
# scan a server you launch over stdio (it only does initialize + tools/list)
npx github:ryanda9910/mcpfrisk -- npx -y @modelcontextprotocol/server-filesystem /tmp

# scan a saved tools/list response
npx github:ryanda9910/mcpfrisk --tools dump.json

# machine-readable, for CI
npx github:ryanda9910/mcpfrisk --json -- node ./my-server.js

# pin a manifest now, diff it later to catch a rug-pull
npx github:ryanda9910/mcpfrisk --manifest -- npx -y some-server > pinned.json
```

Exit code is `0` when clean, `1` when a finding reaches `--fail-on` (default
`high`), `2` on a usage or connection error — so it drops straight into CI.

## Real runs

Not a mockup. mcpfrisk caught seven planted attacks in a poisoned server, stayed
silent on a clean one, and raised no false high-severity alarm on the official
`@modelcontextprotocol/server-everything` (13 tools). Full verbatim output in
**[CASES.md](CASES.md)**.

## Why you can trust the output

The detection engine is pure and covered by a [test suite](test/detect.test.mjs):

```
$ node test/detect.test.mjs
PASS — 13 passed, 0 failed
```

## What it does not do

It reads metadata; it does not execute tools, follow the server's instructions, or
sandbox a running agent. It's the pre-flight frisk, not a runtime firewall. Pair it
with human-in-the-loop approval for anything it flags.

## License

MIT.
