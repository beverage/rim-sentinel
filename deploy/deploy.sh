#!/usr/bin/env bash
# Copy rim-sentinel to a host and install its systemd user units. Code and tools (about 10 MB)
# go to ~/rim-sentinel; every byte of data stays under RIM_SENTINEL_DATA (/dev/shm/rim-sentinel).
#
#   deploy/deploy.sh [--host rimpi] [--key-file FILE] [--enable]
#
# --key-file writes the Steam Web API key into the host's ~/.config/rim-sentinel/env (mode 600)
# without printing it. --enable starts the timer, which runs 5 minutes after each run ends;
# without it only the units are installed. Run deploy/build.sh first. deploy.sh runs the self-test
# on this machine before copying anything, so this machine needs the .NET runtime and Python 3.11
# or later, and it refuses if the self-test fails.
# Redeploy between runs: it replaces src/ and build/, and refuses while a run is going.
set -euo pipefail
cd "$(dirname "$0")/.."
host=rimpi key=; enable=0
while [ $# -gt 0 ]; do
  case "$1" in
    --host) host=$2; shift 2 ;;
    --key-file) key=$2; shift 2 ;;
    --enable) enable=1; shift ;;
    *) echo "unknown option $1" >&2; exit 2 ;;
  esac
done
for f in build/mod-scan/mod-scan.dll build/depotdownloader/DepotDownloader.dll build/canary-mod/About/About.xml; do
  [ -f "$f" ] || { echo "missing $f: run deploy/build.sh first" >&2; exit 2; }
done
# Every run on the host starts with the self-test, so a scanner or canary that fails it here would
# stop every run there. It runs build/'s scanner and canary on this machine's dotnet and Python,
# from a scratch data folder.
python=python3; [ -x .venv/bin/python ] && python=.venv/bin/python
"$python" -c 'import sys; sys.exit(sys.version_info < (3, 11))' 2>/dev/null \
  || { echo "$python is not Python 3.11 or later, which the self-test needs" >&2; exit 2; }
scratch=$(mktemp -d); trap 'rm -rf "$scratch"' EXIT
if ! out=$(PYTHONPATH=src RIM_SENTINEL_ENV=/dev/null RIM_SENTINEL_DATA="$scratch" MODSCAN=build/mod-scan/mod-scan.dll \
    CANARY=build/canary-mod KNOWN=scanner/known.txt "$python" -m rim_sentinel selftest 2>&1); then
  printf '%s\n' "$out" | tail -3 >&2
  echo "the self-test fails on this machine: fix what it names, or run deploy/build.sh, then deploy" >&2; exit 2
fi

# A run uses build/ and src/ until it ends. A oneshot service reads "activating" while it runs,
# so anything but inactive or failed means a run is going.
state=$(ssh "$host" 'systemctl --user show -p ActiveState --value rim-sentinel.service 2>/dev/null || true')
case "$state" in
  ""|inactive|failed) ;;
  *) echo "rim-sentinel.service is $state on $host: a run is going; deploy after it ends" >&2; exit 3 ;;
esac
ssh "$host" 'mkdir -p ~/rim-sentinel ~/.config/systemd/user && cd ~/rim-sentinel && rm -rf src build scanner deploy'
COPYFILE_DISABLE=1 tar -c --no-mac-metadata --no-xattrs --exclude __pycache__ \
  src scanner/known.txt deploy build/mod-scan build/canary-mod build/depotdownloader README.md \
  | ssh "$host" 'tar -C ~/rim-sentinel -xf - && cp ~/rim-sentinel/deploy/rim-sentinel.service ~/rim-sentinel/deploy/rim-sentinel.timer ~/.config/systemd/user/ && systemctl --user daemon-reload'

# The commit deployed, for each run's record; "+dirty" when src/ differs from it.
build=$(git rev-parse --short HEAD 2>/dev/null || echo unknown)
[ -z "$(git status --porcelain -- src 2>/dev/null)" ] || build="$build+dirty"
printf '%s\n' "$build" | ssh "$host" 'cat > ~/rim-sentinel/BUILD'

if [ -n "$key" ]; then
  { printf 'STEAM_API_KEY='; tr -d '\r\n' < "$key"; printf '\n'; } \
    | ssh "$host" 'umask 077; mkdir -p ~/.config/rim-sentinel; f=~/.config/rim-sentinel/env; touch "$f"; grep -v "^STEAM_API_KEY=" "$f" > "$f.new" || true; cat >> "$f.new"; mv "$f.new" "$f"'
fi
if [ "$enable" = 1 ]; then
  ssh "$host" 'systemctl --user enable --now rim-sentinel.timer'
fi
ssh "$host" 'du -sh ~/rim-sentinel; systemctl --user list-timers rim-sentinel.timer --no-pager | head -3'
