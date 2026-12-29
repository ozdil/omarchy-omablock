#!/bin/bash -p
# Builds the Firefox AMO upload package from extensions/firefox.
# - names the archive after the manifest version
# - verifies no Chrome "key" field is present
set -euo pipefail

DIR="$(cd "$(/usr/bin/dirname "$(/usr/bin/realpath "${BASH_SOURCE[0]}")")" && /usr/bin/pwd)"
SRC="${DIR}/firefox"
OUT_DIR="${DIR}/dist"

/usr/bin/python3 -I - "${SRC}" "${OUT_DIR}" <<'PY'
import json, os, sys, zipfile

src, out_dir = sys.argv[1], sys.argv[2]

with open(os.path.join(src, "manifest.json"), encoding="utf-8") as f:
    manifest = json.load(f)
if "key" in manifest:
    raise SystemExit("Firefox manifest must not contain a Chrome 'key' field")
version = manifest["version"]

os.makedirs(out_dir, exist_ok=True)
target = os.path.join(out_dir, f"omablock-firefox-bridge-v{version}.zip")
with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED) as zf:
    for root, _dirs, files in os.walk(src):
        for name in sorted(files):
            path = os.path.join(root, name)
            rel = os.path.relpath(path, src)
            zf.write(path, rel)
print(target)
PY
