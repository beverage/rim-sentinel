#!/usr/bin/env bash
# Build everything rim-sentinel runs into build/: the scanner, the canary mod it tests itself
# on, and DepotDownloader. Needs the .NET 10 SDK, Python 3.11 or later for the canary (python3, or
# the one PYTHON names), unzip, and curl
# when the DepotDownloader zip has to be fetched. The canary targets net472 through Microsoft's
# reference-assembly packages, which the SDK restores.
#
#   deploy/build.sh [path/to/DepotDownloader-framework.zip]
#
# DepotDownloader is SteamRE's open-source Steam content downloader. Its framework build runs on
# any machine with the .NET 9 runtime or later. Without a zip given or already in build/, the pinned
# version is fetched from its GitHub release. Either way the zip is checked against the hash
# pinned below; a new version means a new pin.
set -euo pipefail
cd "$(dirname "$0")/.."
DD_VERSION=3.4.0
DD_SHA256=7419f65efb7eb16b6e56987ed1b76475f29c02475c0016166c84798388e796bc
DD_URL=https://github.com/SteamRE/DepotDownloader/releases/download/DepotDownloader_$DD_VERSION/DepotDownloader-framework.zip
zip=${1:-build/DepotDownloader-framework.zip}
command -v unzip >/dev/null || { echo "unzip is missing: install it (apt install unzip) and build again" >&2; exit 2; }

mkdir -p build
dotnet build scanner/ModScan.csproj -c Release -o build/mod-scan -nologo -v:q
bash scanner/canary/build.sh "$PWD/build/canary-mod" > build/canary-build.log 2>&1 || {
  tail -n 30 build/canary-build.log >&2
  echo "the canary did not build; its full output is in build/canary-build.log" >&2; exit 2
}

fetched=0
if [ ! -f "$zip" ] && [ $# -eq 0 ]; then
  fetched=1
  echo "fetching DepotDownloader $DD_VERSION from its GitHub release" >&2
  curl -fsSL --retry 2 -o "$zip.part" "$DD_URL" && mv "$zip.part" "$zip" \
    || { rm -f "$zip.part"; echo "could not fetch $DD_URL: download it and pass its path" >&2; exit 2; }
fi
if [ ! -f "$zip" ]; then
  echo "missing $zip: download DepotDownloader-framework.zip $DD_VERSION from" >&2
  echo "https://github.com/SteamRE/DepotDownloader/releases and pass its path" >&2
  exit 2
fi
if command -v shasum >/dev/null; then
  got=$(shasum -a 256 "$zip" | cut -d' ' -f1)
else
  got=$(sha256sum "$zip" | cut -d' ' -f1)
fi
if [ "$got" != "$DD_SHA256" ]; then
  [ "$fetched" = 0 ] || rm -f "$zip"
  echo "DepotDownloader zip hash $got is not the pinned $DD_SHA256" >&2
  [ "$fetched" = 1 ] || echo "delete $zip, or pass the right zip, and build again" >&2
  exit 2
fi
[ "$zip" -ef build/DepotDownloader-framework.zip ] || cp "$zip" build/DepotDownloader-framework.zip
rm -rf build/depotdownloader && mkdir build/depotdownloader
unzip -q build/DepotDownloader-framework.zip -d build/depotdownloader
echo "built: build/mod-scan, build/canary-mod, build/depotdownloader ($DD_VERSION)"
