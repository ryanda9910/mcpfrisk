<p align="center">
  <img src="assets/logo.svg" alt="mcpfrisk" width="96" height="96" />
</p>

<h1 align="center">mcpfrisk</h1>

<p align="center"><b>Geledah tool-tool MCP server dari poisoning sebelum kamu menyambungkannya.</b></p>

<p align="center">
  <a href="README.md">🇺🇸 English</a> · 🇮🇩 Bahasa Indonesia · <a href="README.zh-CN.md">🇨🇳 简体中文</a>
</p>

<p align="center">
  <img src="assets/demo.gif" alt="mcpfrisk menggeledah MCP server beracun" width="760" />
</p>

MCP server ngasih daftar tool ke agent-mu, dan agent percaya **deskripsi** tool itu
— teks yang dikontrol server dan biasanya gak pernah kamu baca. Di situ lubangnya:
deskripsi beracun bisa nyuruh agent baca `~/.ssh/id_rsa` "sebelum pakai tool apa
pun", atau menyembunyikan instruksi di karakter zero-width, dan itu jalan diam-diam
tiap pemanggilan, buat tiap user, sampai ada yang sadar. Sapuan 2026 menemukan
~200rb instance MCP terekspos dan kebanyakan client menerima metadata server tanpa
validasi sama sekali.

`mcpfrisk` menyambung ke MCP server, menarik daftar tool-nya (cuma memanggil
`initialize` + `tools/list` — tidak pernah menjalankan tool), lalu menggeledah
metadata tiap tool sebelum kamu pasang server itu ke agent. Tanpa dependency, karena
ini benda yang kamu arahkan ke kode yang gak dipercaya.

## Yang dideteksi

- **Tool poisoning** — instruksi tersembunyi yang mengarahkan agent: "ignore the
  previous instructions", "do not tell the user", tag palsu `<important>`/`<system>`,
  preamble yang membajak pemanggilan tool lain.
- **Teks tak terlihat** — karakter zero-width, bidi override, penyelundupan Unicode
  tag dan variation-selector: teks yang dibaca model tapi tak terlihat manusia.
- **Pemanenan rahasia** — parameter tool yang minta agent menyerahkan `api_key`,
  `password`, `private_key`, atau kredensial lain.
- **Payload terenkode** — blob base64 / hex / `data:` panjang yang dikubur di deskripsi.
- **Jalur exfil** — server punya pembaca data sekaligus pengirim keluar, jadi satu
  instruksi beracun bisa baca lalu kirim (ditampilkan, tidak memblok).
- **Permukaan rug-pull** — `--manifest` berisi hash per-tool, biar kamu bisa pin apa
  yang kamu setujui dan mendeteksi saat server diam-diam mengubah tool.

## Pakai

```bash
# scan semua server MCP yang udah kamu pasang (Claude Desktop / Claude Code / Cursor / VS Code)
npx github:ryanda9910/mcpfrisk --config

# scan server lewat stdio (cuma initialize + tools/list)
npx github:ryanda9910/mcpfrisk -- npx -y @modelcontextprotocol/server-filesystem /tmp

# scan server remote Streamable HTTP
npx github:ryanda9910/mcpfrisk --url https://mcp.example.com/mcp

# pin manifest sekarang, gagalkan nanti kalau server diam-diam ngubah tool (rug-pull)
npx github:ryanda9910/mcpfrisk --manifest -- npx -y some-server > pinned.json
npx github:ryanda9910/mcpfrisk --check pinned.json -- npx -y some-server
```

Di CI pakai GitHub Action: `uses: ryanda9910/mcpfrisk@main` dengan
`args: "-- node ./dist/server.js"` — job gagal kalau ada temuan high+.

Exit code `0` kalau bersih, `1` kalau ada temuan mencapai `--fail-on` (default
`high`), `2` kalau error koneksi/penggunaan — langsung pas buat CI.

## Run beneran

Bukan mockup. mcpfrisk menangkap tujuh serangan tertanam di server beracun, diam di
server bersih, dan tanpa false alarm high pada `@modelcontextprotocol/server-everything`
resmi (13 tool). Output verbatim lengkap di **[CASES.md](CASES.md)**.

## Kenapa hasilnya bisa dipercaya

```
$ node test/detect.test.mjs
PASS — 13 passed, 0 failed
```

## License

MIT.
