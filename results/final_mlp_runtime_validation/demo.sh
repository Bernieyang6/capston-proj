#!/usr/bin/env bash
set -eu
here=$(cd -- "$(dirname -- "$0")" && pwd)
pkg=${MLP_PACKAGE:-"$here/extracted/final_mlp_v1"}
python=${MLP_PYTHON:-"$here/../../.venv/bin/python"}
runs=${MLP_OUTPUT_DIR:-"$here/runs"}
[[ -x "$python" ]] || { echo "Missing Python executable: $python (set MLP_PYTHON)" >&2; exit 1; }
[[ -f "$pkg/manifest.json" ]] || { echo "Missing package manifest in $pkg (set MLP_PACKAGE)" >&2; exit 1; }
"$python" -IB - "$pkg" <<'PY'
import hashlib
import json
import platform
import sys
from importlib import metadata
from pathlib import Path

package = Path(sys.argv[1])
manifest_file = package / "manifest.json"
if hashlib.sha256(manifest_file.read_bytes()).hexdigest() != "96c636e5683aaccc4baafec2bbfbe61caddee58ac3ea797a9e55e30d3b0ba209":
    sys.exit("Frozen manifest SHA256 mismatch")
manifest = json.loads(manifest_file.read_text())
if sys.prefix == sys.base_prefix or platform.python_version() != manifest["python"]:
    sys.exit(f"Set MLP_PYTHON to a virtual environment with Python {manifest['python']}; running {sys.executable} ({platform.python_version()})")
for name, required in manifest["packages"].items():
    try:
        version = metadata.version(name)
    except metadata.PackageNotFoundError:
        version = "missing"
    if version != required:
        sys.exit(f"{name}=={required} required, found {version}. Use requirements-inference.txt in the demo environment.")
for name, expected in manifest["artifact_sha256"].items():
    path = package / name
    if not path.is_file():
        sys.exit(f"Missing package file: {path}")
    if hashlib.sha256(path.read_bytes()).hexdigest() != expected:
        sys.exit(f"Package file SHA256 mismatch: {path}")
PY
mkdir -p -- "$runs"
run=$(mktemp -d -- "$runs/run-XXXXXXXX")
export PYTHONPATH="$pkg/src" OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 MKL_NUM_THREADS=1
unset PYTHONHOME
"$python" -BsP -m triage.final_mlp --model "$pkg" \
    --alerts "$pkg/example/alerts.jsonl" --targets "$pkg/example/targets.jsonl" \
    --input-kind complete-context --output "$run/cli.jsonl"
printf '%s\n' "$run/cli.jsonl"
