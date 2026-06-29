<p align="center">
  <img src="assets/logo.svg" alt="mcpfrisk" width="96" height="96" />
</p>

<h1 align="center">mcpfrisk</h1>

<p align="center"><b>在连接 MCP 服务器之前，先搜查它的工具是否被投毒。</b></p>

<p align="center">
  <a href="README.md">🇺🇸 English</a> · <a href="README.id.md">🇮🇩 Bahasa Indonesia</a> · 🇨🇳 简体中文
</p>

<p align="center">
  <img src="assets/demo.gif" alt="mcpfrisk 扫描被投毒的 MCP 服务器" width="760" />
</p>

MCP 服务器给你的 agent 一份工具清单，而 agent 会信任工具的**描述**——这是服务器控制、
你通常从不阅读的文本。漏洞就在这里：一段被投毒的描述可以让 agent 在"使用任何工具之前"
先读 `~/.ssh/id_rsa`，或把指令藏在零宽字符里，而它会在每次调用、对每个用户都静默触发，
直到有人发现。2026 年的一次普查发现约 20 万个暴露的 MCP 实例，且大多数客户端完全不校验
服务器元数据。

`mcpfrisk` 连接到 MCP 服务器，拉取它的工具清单（只调用 `initialize` + `tools/list`，
绝不调用任何工具），在你把它接入 agent 之前搜查每个工具的元数据。零依赖——因为这是你要
指向不可信代码的东西。

## 它能抓到什么

- **工具投毒** —— 隐藏的、面向 agent 的指令："ignore the previous instructions"、
  "do not tell the user"、伪造的 `<important>`/`<system>` 标签、劫持其他工具调用的前导语。
- **不可见文本** —— 零宽字符、双向覆盖、Unicode tag 与变体选择符走私：模型读得到、人看不见。
- **凭据收割** —— 要求 agent 交出 `api_key`、`password`、`private_key` 等凭据的工具参数。
- **编码载荷** —— 埋在描述里的长 base64 / hex / `data:` 数据块。
- **外泄路径** —— 服务器同时暴露"读数据"和"对外发送"工具，一条投毒指令就能先读后发（提示，不阻断）。
- **跑路（rug-pull）面** —— `--manifest` 输出每个工具的哈希，让你固定已批准的内容，
  并在服务器悄悄改动工具时发现。

## 使用

```bash
# 扫描你已安装的所有 MCP 服务器（Claude Desktop / Claude Code / Cursor / VS Code）
npx github:ryanda9910/mcpfrisk --config

# 通过 stdio 扫描你启动的服务器（只做 initialize + tools/list）
npx github:ryanda9910/mcpfrisk -- npx -y @modelcontextprotocol/server-filesystem /tmp

# 扫描远程 Streamable HTTP 服务器
npx github:ryanda9910/mcpfrisk --url https://mcp.example.com/mcp

# 先固定清单，之后若服务器悄悄改动工具（rug-pull）则失败
npx github:ryanda9910/mcpfrisk --manifest -- npx -y some-server > pinned.json
npx github:ryanda9910/mcpfrisk --check pinned.json -- npx -y some-server
```

在 CI 中用 GitHub Action：`uses: ryanda9910/mcpfrisk@main`，配合
`args: "-- node ./dist/server.js"` —— 出现 high+ 发现时任务失败。

退出码：干净为 `0`，达到 `--fail-on`（默认 `high`）为 `1`，连接/用法错误为 `2`，可直接接入 CI。

## 真实运行

不是演示稿。mcpfrisk 在一个被投毒的服务器里抓到七处植入的攻击，在干净服务器上保持沉默，
并且对官方 `@modelcontextprotocol/server-everything`（13 个工具）没有任何 high 级误报。
完整逐字输出见 **[CASES.md](CASES.md)**。

## 为什么结果可信

```
$ node test/detect.test.mjs
PASS — 13 passed, 0 failed
```

## 许可证

MIT。
