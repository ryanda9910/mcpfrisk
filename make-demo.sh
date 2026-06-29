#!/usr/bin/env bash
# Render the README demo (demo.gif + demo.mp4 + card.png). No deps beyond vhs/ffmpeg.
set -euo pipefail
cd "$(dirname "$0")"

# put a runnable `mcpfrisk` on PATH for the recording
BIN="$(mktemp -d)"
ln -sf "$PWD/bin/mcpfrisk.js" "$BIN/mcpfrisk"
chmod +x bin/mcpfrisk.js
export PATH="$BIN:$PATH"

echo "› recording demo.gif (vhs)…"
vhs demo.tape

if command -v ffmpeg >/dev/null 2>&1; then
  echo "› demo.gif → demo.mp4 + card.png…"
  ffmpeg -y -loglevel error -i demo.gif -movflags faststart -pix_fmt yuv420p \
    -vf "scale=trunc(iw/2)*2:trunc(ih/2)*2" demo.mp4
  ffmpeg -y -loglevel error -sseof -0.5 -i demo.gif -frames:v 1 -update 1 card.png
  cp demo.gif assets/demo.gif
  cp demo.mp4 assets/demo.mp4
  cp card.png assets/card.png
fi
ls -lh demo.gif card.png 2>/dev/null | awk '{print "   "$9" "$5}'
