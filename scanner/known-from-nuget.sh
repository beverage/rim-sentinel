#!/usr/bin/env bash
# Print a --known list for mod-scan from official NuGet builds in the local package cache:
# "<sha256> <package> <version> <tfm>/<file> (NuGet)" for every dll under each package's lib/.
# Usage: known-from-nuget.sh [package id]...   (default: lib.harmony)
# Only versions already restored on this machine are listed; a shipped copy of an older
# version is then scanned like any other dll.
set -euo pipefail
cache="${NUGET_PACKAGES:-$HOME/.nuget/packages}"
pkgs=("$@")
[ ${#pkgs[@]} -eq 0 ] && pkgs=(lib.harmony)
for pkg in "${pkgs[@]}"; do
  [ -d "$cache/$pkg" ] || { echo "# $pkg: not in $cache" ; continue; }
  find "$cache/$pkg" -path '*/lib/*' -name '*.dll' -print0 | sort -z | while IFS= read -r -d '' f; do
    rel="${f#"$cache/$pkg/"}"            # <version>/lib/<tfm>/<file>
    ver="${rel%%/*}"; rest="${rel#*/lib/}"
    echo "$(shasum -a 256 "$f" | cut -d' ' -f1) $pkg $ver $rest (NuGet)"
  done
done
