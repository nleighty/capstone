#!/usr/bin/env bash
# render.sh deck.pptx outdir : WSL wrapper around render.ps1 (real PowerPoint export).
set -e
here="$(cd "$(dirname "$0")" && pwd)"
mkdir -p "$2"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$(wslpath -w "$here/render.ps1")" "$(wslpath -w "$(realpath "$1")")" "$(wslpath -w "$(realpath "$2")")" ${3:-1600}
