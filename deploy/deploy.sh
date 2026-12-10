#!/usr/bin/env bash
# Copy rim-sentinel to a host and install its systemd user units. Code and tools (about 10 MB)
# go to ~/rim-sentinel; every byte of data stays under RIM_SENTINEL_DATA (/dev/shm/rim-sentinel).
#
#   deploy/deploy.sh [--host rimpi] [--key-file FILE] [--enable]
#
# --key-file writes the Steam Web API key into the host's ~/.config/rim-sentinel/env (mode 600)
# without printing it. --enable starts the timer, which runs 5 minutes after each run ends;
# without it only the units are installed. Run deploy/build.sh first. Redeploy between runs: it
# replaces src/ and build/, and refuses while a run is going.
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
# The canary's zip came with the zip check: a canary built before it fails every run's self-test.
for f in build/mod-scan/mod-scan.dll build/depotdownloader/DepotDownloader.dll build/canary-mod/About/About.xml \
    build/canary-mod/engine/packed.zip; do
  [ -f "$f" ] || { echo "missing $f: run deploy/build.sh first" >&2; exit 2; }
done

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
