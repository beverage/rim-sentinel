#!/usr/bin/env bash
# Build the mod-scan canary and lay it out as a mod folder for the scanner to read.
# Usage: build.sh <output mod folder>
# The folder is a scan fixture only: never link it into a game's Mods folder.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
out="${1:?usage: build.sh <output mod folder>}"

# Embedded resources: one high-entropy blob, one that starts with a Windows executable header.
mkdir -p "$here/gen"
head -c 65536 /dev/urandom > "$here/gen/blob.bin"
{ printf 'MZ'; head -c 4094 /dev/urandom; } > "$here/gen/payload.bin"

dotnet build "$here/Canary.csproj" -c Release -o "$here/bin/out" -nologo -v:q

rm -rf "$out"
mkdir -p "$out/About" "$out/Gated/Assemblies" "$out/Textures" "$out/native" "$out/tools"
cat > "$out/About/About.xml" <<'XML'
<?xml version="1.0" encoding="utf-8"?>
<ModMetaData>
  <name>mod-scan canary</name>
  <packageId>MrBeverage.ModScanCanary</packageId>
  <author>MrBeverage</author>
  <description>Scanner fixture. Not a mod.</description>
</ModMetaData>
XML
# The dll sits in a folder that loads only while another mod is active.
cat > "$out/LoadFolders.xml" <<'XML'
<loadFolders>
  <v1.6>
    <li>/</li>
    <li IfModActive="nobody.notamod">Gated</li>
  </v1.6>
</loadFolders>
XML
cp "$here/bin/out/ModScanCanary.dll" "$out/Gated/Assemblies/ModScanCanary.dll"
# Malformed assemblies the scan must read past, reporting each as unreadable.
dotnet run --project "$here/crafted" -c Release --verbosity quiet -- "$out/crafted"
cp "$here/bin/out/ModScanCanary.dll" "$out/Textures/icon.png"           # disguised-binary
{ printf '\x7fELF'; head -c 60 /dev/zero; } > "$out/native/libhelper.so"  # native-binary
echo '# mod-scan canary: does nothing' > "$out/tools/setup.ps1"          # script-file
# persistence from a script's text, elevation from a manifest beside a program, and none from
# Python code, whose help text and tests name sudo
echo 'Register-ScheduledTask -TaskName canary  # mod-scan canary: does nothing' > "$out/tools/task.ps1"
cat > "$out/tools/canary.exe.manifest" <<'XML'
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <trustInfo><security><requestedPrivileges>
    <requestedExecutionLevel level="requireAdministrator" uiAccess="false"/>
  </requestedPrivileges></security></trustInfo>
</assembly>
XML
echo 'print("run it with sudo -E to keep your environment")  # mod-scan canary' > "$out/tools/helper.py"
mkdir -p "$out/engine/bin"
{ printf '\x7fELF'; head -c 60 /dev/zero; } > "$out/engine/bin/python3"     # bundled-interpreter
mkdir -p "$out/engine/pwsh"
cp "$here/bin/out/ScriptHostStubs.dll" "$out/engine/pwsh/System.Management.Automation.dll"  # bundled-interpreter (PowerShell SDK)
# A zip the scan opens (src/rim_sentinel/archives.py): a stand-in Python runtime (bundled-interpreter
# inside a zip) and an entry whose name climbs out of the archive (archive).
"${PYTHON:-python3}" -I - "$out/engine/packed.zip" <<'PY'
import sys, zipfile
with zipfile.ZipFile(sys.argv[1], "w", zipfile.ZIP_DEFLATED) as z:
    z.writestr("_engine/python311.dll", b"MZ" + bytes(62))
    z.writestr("../outside.ps1", "# mod-scan canary: does nothing\n")
    z.writestr("_engine/readme.txt", "skipped as text\n")
PY
# A script whose text names a mining pool, saved as UTF-16 without a byte order mark (mining from
# a script's text), and a PyInstaller app holding an interpreter and a module that names a miner
# (bundled-interpreter and mining from what archives.py lays out of it).
"${PYTHON:-python3}" -I - "$out" "$here/../../src" <<'PY'
import sys
sys.path.insert(0, sys.argv[2])
from rim_sentinel import frozen
out = sys.argv[1]
with open(f"{out}/tools/pool.ps1", "wb") as f:
    f.write("# mod-scan canary: does nothing\n$pool = 'stratum+tcp://pool.example.org:3333'\n".encode("utf-16-le"))
with open(f"{out}/engine/app.exe", "wb") as f:
    f.write(frozen.pack([("python311.dll", "b", b"MZ" + bytes(62)),
                         ("main", "s", b"mod-scan canary: does nothing"),
                         ("PYZ.pyz", "z", {"helper": b"miner = 'xmrig' # mod-scan canary"})]))
PY
echo "canary mod at $out"
