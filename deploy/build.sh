#!/usr/bin/env bash
# Build everything rim-sentinel runs into build/: the scanner, the canary mod it tests itself
# on, and DepotDownloader. Needs the .NET 9 SDK, and python3 for the canary's zip; tested on
# macOS. The canary targets net472 through Microsoft's reference-assembly packages, which the SDK
# restores.
#
#   deploy/build.sh [path/to/DepotDownloader-framework.zip]
#
# DepotDownloader is SteamRE's open-source Steam content downloader. Its framework build runs on
# any machine with the .NET 9 runtime. The zip is checked against the hash pinned below; a new
# version means a new pin.
set -euo pipefail
cd "$(dirname "$0")/.."
DD_VERSION=3.4.0
DD_SHA256=7419f65efb7eb16b6e56987ed1b76475f29c02475c0016166c84798388e796bc
zip=${1:-build/DepotDownloader-framework.zip}

mkdir -p build
dotnet build scanner/ModScan.csproj -c Release -o build/mod-scan -nologo -v:q
bash scanner/canary/build.sh "$PWD/build/canary-mod" >/dev/null

if [ ! -f "$zip" ]; then
  echo "missing $zip: download DepotDownloader-framework.zip $DD_VERSION from" >&2
  echo "https://github.com/SteamRE/DepotDownloader/releases and pass its path" >&2
  exit 2
fi
got=$(shasum -a 256 "$zip" | cut -d' ' -f1)
[ "$got" = "$DD_SHA256" ] || { echo "DepotDownloader zip hash $got is not the pinned $DD_SHA256" >&2; exit 2; }
[ "$zip" = build/DepotDownloader-framework.zip ] || cp "$zip" build/DepotDownloader-framework.zip
rm -rf build/depotdownloader && mkdir build/depotdownloader
unzip -q build/DepotDownloader-framework.zip -d build/depotdownloader
echo "built: build/mod-scan, build/canary-mod, build/depotdownloader ($DD_VERSION)"
