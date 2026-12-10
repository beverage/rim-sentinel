#!/usr/bin/env bash
# Set rim-sentinel up to run from this folder, keeping everything in its SQLite state file:
# check what it needs, build the scanner and its tools, write the settings file, run the
# self-test, and schedule runs (a systemd user timer where systemd runs, else a cron line).
#
#   deploy/setup.sh [--key-file FILE] [--data DIR] [--zip FILE] [--no-schedule]
#
#   --key-file FILE  a file holding the Steam Web API key; without one, setup asks for the key
#                    when run in a terminal, and otherwise says where to add it
#   --data DIR       where state and reports go (default ~/.local/share/rim-sentinel)
#   --zip FILE       a DepotDownloader-framework.zip already downloaded; otherwise it is fetched
#   --no-schedule    set up and self-test, but schedule nothing
#
# Run it again after a git pull: it rebuilds, keeps the settings file (lines for --key-file or
# --data are replaced) and schedules again. It waits for no run: while one is going it stops.
# Needs Python 3.11 or later (set PYTHON to one that is not on PATH), the .NET 10 SDK and runtime
# (set DOTNET to a dotnet that is not on PATH), unzip, and curl to fetch DepotDownloader.
set -euo pipefail
start=$PWD
cd "$(dirname "$0")/.."
repo=$PWD
key= data= zip= schedule=1
abs() { case "$1" in /*) printf '%s\n' "$1" ;; *) printf '%s\n' "$start/$1" ;; esac; }
while [ $# -gt 0 ]; do
  case "$1" in
    --key-file) key=$(abs "$2"); shift 2 ;;
    --data) data=$(abs "$2"); shift 2 ;;
    --zip) zip=$(abs "$2"); shift 2 ;;
    --no-schedule) schedule=0; shift ;;
    -h|--help) sed -n '2,17p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "unknown option $1 (see deploy/setup.sh --help)" >&2; exit 2 ;;
  esac
done
fail() { printf 'setup: %s\n' "$*" >&2; exit 2; }
step() { printf '\n== %s\n' "$*"; }

step "checking Python and .NET"
ok_python() { "$1" -c 'import sys; sys.exit(sys.version_info < (3, 11))' 2>/dev/null; }
python=
if [ -n "${PYTHON:-}" ]; then
  case "$PYTHON" in */*) PYTHON=$(abs "$PYTHON") ;; esac
  ok_python "$PYTHON" || fail "PYTHON=$PYTHON is not Python 3.11 or later"
  python=$(command -v "$PYTHON")
else
  for p in python3 python3.15 python3.14 python3.13 python3.12 python3.11; do
    if command -v "$p" >/dev/null && ok_python "$p"; then python=$(command -v "$p"); break; fi
  done
  [ -n "$python" ] || fail "no Python 3.11 or later found (macOS's own python3 is 3.9): install one, or set PYTHON to its path"
fi
dotnet=${DOTNET:-$(command -v dotnet || true)}
case "$dotnet" in */*) dotnet=$(abs "$dotnet") ;; esac
if [ -z "$dotnet" ] && [ -x "$HOME/.dotnet/dotnet" ]; then dotnet=$HOME/.dotnet/dotnet; fi
[ -n "$dotnet" ] && [ -x "$dotnet" ] \
  || fail "dotnet not found: install the .NET 10 SDK (https://dotnet.microsoft.com/download/dotnet/10.0), or set DOTNET to its path"
# Follow a link such as /usr/local/bin/dotnet to the install, but not one to a launcher (snap).
real=$("$python" -c 'import os, sys; print(os.path.realpath(sys.argv[1]))' "$dotnet")
[ "$(basename "$real")" != dotnet ] || dotnet=$real
"$dotnet" --list-sdks | grep -Eq '^([1-9][0-9])\.' \
  || fail "$dotnet has no .NET SDK 10 or later, which builds the scanner: install the .NET 10 SDK"
runtime=$("$dotnet" --list-runtimes | sed -n 's/^Microsoft\.NETCore\.App 10\.[^ ]* \[\(.*\)\]$/\1/p' | tail -1)
[ -n "$runtime" ] \
  || fail "$dotnet has no .NET 10 runtime (Microsoft.NETCore.App 10.x), which the scanner runs on: install the .NET 10 SDK or runtime"
dotnet_root=${runtime%/shared/Microsoft.NETCore.App}
echo "python: $python ($("$python" -c 'import platform; print(platform.python_version())'))"
echo "dotnet: $dotnet"
export PATH="$(dirname "$dotnet"):$PATH" DOTNET_ROOT="$dotnet_root" PYTHON="$python"

step "writing settings"
envfile=${RIM_SENTINEL_ENV:-$HOME/.config/rim-sentinel/env}
case "$envfile" in /*) ;; *) envfile=$(abs "$envfile") ;; esac
# A setting's value in the env file, read as rim-sentinel reads it; empty when it has none.
setting() {
  "$python" -I -c 'import sys; sys.path.insert(0, sys.argv[3] + "/src")
from rim_sentinel.config import read_env_file
print(read_env_file(sys.argv[1]).get(sys.argv[2], ""))' "$envfile" "$1" "$repo"
}
# Writes the KEY=VALUE line on stdin into the env file, in place of every line for KEY.
put_setting() (
  umask 077
  mkdir -p "$(dirname "$envfile")"
  touch "$envfile"
  { grep -v -E "^[[:space:]]*(export[[:space:]]+)?$1[[:space:]]*=" "$envfile" || true; cat; } > "$envfile.new"
  mv "$envfile.new" "$envfile"
  chmod 600 "$envfile"
)
new=0; [ -f "$envfile" ] || new=1
if [ -n "$data" ] || [ -z "$(setting RIM_SENTINEL_DATA)" ]; then
  printf 'RIM_SENTINEL_DATA=%s\n' "${data:-$HOME/.local/share/rim-sentinel}" | put_setting RIM_SENTINEL_DATA
fi
# Runs started by cron or systemd see neither this shell's PATH nor its environment.
[ -n "$(setting DOTNET)" ] || printf 'DOTNET=%s\n' "$dotnet" | put_setting DOTNET
if [ -n "$key" ]; then
  [ -s "$key" ] || fail "--key-file $key is empty or missing"
  { printf 'STEAM_API_KEY='; tr -d '\r\n' < "$key"; printf '\n'; } | put_setting STEAM_API_KEY
elif [ -z "$(setting STEAM_API_KEY)" ] && [ -z "$(setting STEAM_API_KEY_FILE)" ]; then
  if [ -n "${STEAM_API_KEY:-}" ]; then
    printf 'STEAM_API_KEY=%s\n' "$STEAM_API_KEY" | put_setting STEAM_API_KEY
    echo "copied STEAM_API_KEY from this shell into the settings file, where scheduled runs read it"
  elif [ -n "${STEAM_API_KEY_FILE:-}" ]; then
    printf 'STEAM_API_KEY_FILE=%s\n' "$(abs "$STEAM_API_KEY_FILE")" | put_setting STEAM_API_KEY_FILE
    echo "copied STEAM_API_KEY_FILE from this shell into the settings file, where scheduled runs read it"
  elif [ -t 0 ]; then
    printf 'Steam Web API key (https://steamcommunity.com/dev/apikey; typing is hidden, Enter to add it later): '
    read -rs typed || typed=
    echo
    if [ -n "$typed" ]; then printf 'STEAM_API_KEY=%s\n' "$typed" | put_setting STEAM_API_KEY; fi
    typed=
  fi
fi
[ "$new" = 1 ] && echo "wrote $envfile" || echo "updated $envfile (other lines kept)"
datadir=$(setting RIM_SENTINEL_DATA)
if [ -n "${RIM_SENTINEL_DATA:-}" ] && [ "$RIM_SENTINEL_DATA" != "$datadir" ]; then
  echo "note: this shell sets RIM_SENTINEL_DATA=$RIM_SENTINEL_DATA; scheduled runs use the settings file's $datadir"
fi
mkdir -p "$datadir"
echo "data: $datadir"

# Build and self-test holding the run lock, as every rim-sentinel command does: a scheduled run
# that comes due meanwhile finds it held and does nothing, and setup does not start while a run
# is going, since a run uses the files a build replaces.
hold_lock='import fcntl, subprocess, sys
fh = open(sys.argv[1], "w")
try:
    fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
except BlockingIOError:
    sys.exit(75)
sys.exit(subprocess.call(sys.argv[2:]))'
build_and_test='set -euo pipefail
printf "\n== building the scanner, the canary and DepotDownloader\n"
if [ -n "$1" ]; then bash deploy/build.sh "$1"; else bash deploy/build.sh; fi
printf "\n== self-test: the scanner must trip every check on the canary mod\n"
env -u RIM_SENTINEL_DATA RIM_SENTINEL_ENV="$2" PYTHONPATH=src "$PYTHON" -m rim_sentinel selftest'
status=0
"$python" -c "$hold_lock" "$datadir/run.lock" bash -c "$build_and_test" setup "$zip" "$envfile" || status=$?
[ "$status" != 75 ] || fail "a rim-sentinel run is going (it holds $datadir/run.lock): set up again after it ends"
[ "$status" = 0 ] || exit "$status"

custom_env=
[ "$envfile" = "$HOME/.config/rim-sentinel/env" ] || custom_env=$envfile
schedule_note="none (--no-schedule); start a run with the command below"
if [ "$schedule" = 1 ]; then
  step "scheduling runs"
  if command -v systemctl >/dev/null && systemctl --user show-environment >/dev/null 2>&1; then
    case "$repo$python$dotnet$dotnet_root$custom_env" in
      *[[:space:]\#\&\\]*) fail "systemd units cannot take these paths as they are (a space, #, & or backslash): move the folder, or use --no-schedule and schedule runs yourself" ;;
    esac
    units=$HOME/.config/systemd/user
    mkdir -p "$units"
    sed -e "s#%h/rim-sentinel#$repo#g" \
        -e "s#^Environment=DOTNET_ROOT=.*#Environment=DOTNET_ROOT=$dotnet_root#" \
        -e "s#^Environment=DOTNET=.*#Environment=DOTNET=$dotnet#" \
        -e "s#^ExecStart=/usr/bin/python3 #ExecStart=$python #" \
        deploy/rim-sentinel.service \
      | awk -v extra="${custom_env:+Environment=RIM_SENTINEL_ENV=$custom_env}" \
          '{ print } /^Environment=PYTHONUNBUFFERED=/ && extra != "" { print extra }' \
      > "$units/rim-sentinel.service"
    grep -q "^ExecStart=$python -m rim_sentinel run" "$units/rim-sentinel.service" \
      || fail "could not write the unit's ExecStart line: check deploy/rim-sentinel.service"
    cp deploy/rim-sentinel.timer "$units/"
    systemctl --user daemon-reload
    systemctl --user enable --now rim-sentinel.timer
    schedule_note="systemd timer rim-sentinel.timer: the first run starts in 2 minutes, each next one 5 minutes after the last ends"
    user=${USER:-$(id -un)}
    if [ "$(loginctl show-user "$user" -p Linger --value 2>/dev/null || true)" != yes ]; then
      echo "The timer stops while you are logged out. To keep it running, run once (it may ask for an admin password):"
      echo "  loginctl enable-linger $user"
    fi
  elif command -v crontab >/dev/null; then
    line="*/30 * * * * cd '$repo' && ${custom_env:+RIM_SENTINEL_ENV='$custom_env' }PYTHONPATH=src '$python' -m rim_sentinel run >> '$datadir/cron.log' 2>&1 # rim-sentinel"
    # Read the crontab whole before writing it back, keeping every line but our own.
    current=$(crontab -l 2>/dev/null || true)
    { printf '%s\n' "$current" | grep -v -e '# rim-sentinel$' -e '^$' || true; printf '%s\n' "$line"; } | crontab -
    schedule_note="cron, every 30 minutes (a run still going holds the lock, and the next one skips); log in $datadir/cron.log"
    if [ "$(uname -s)" = Darwin ]; then
      case "$repo/" in
        "$HOME"/Documents/*|"$HOME"/Desktop/*|"$HOME"/Downloads/*)
          echo "macOS keeps cron out of ~/Documents, ~/Desktop and ~/Downloads, so these runs will fail: move the"
          echo "clone elsewhere and set up again, or give cron Full Disk Access (System Settings, Privacy & Security)." ;;
      esac
    fi
  else
    schedule_note="none: this machine has neither systemd nor cron; start runs with the command below"
  fi
fi

cat <<EOF

rim-sentinel is set up.
  settings  $envfile
  data      $datadir (state.sqlite holds every item, version and alert)
  schedule  $schedule_note

From $repo:
  ${custom_env:+RIM_SENTINEL_ENV=$custom_env }PYTHONPATH=src $python -m rim_sentinel run                one run now
  ${custom_env:+RIM_SENTINEL_ENV=$custom_env }PYTHONPATH=src $python -m rim_sentinel status             what it has seen
  ${custom_env:+RIM_SENTINEL_ENV=$custom_env }PYTHONPATH=src $python -m rim_sentinel.console            the live feed, at http://127.0.0.1:5310/
  ${custom_env:+RIM_SENTINEL_ENV=$custom_env }PYTHONPATH=src $python -m rim_sentinel baseline --top 200  optional: compare the 200 most subscribed mods from their next update
EOF
if [ -z "$(setting STEAM_API_KEY)" ] && [ -z "$(setting STEAM_API_KEY_FILE)" ]; then
  echo
  echo "No Steam Web API key yet: add a line STEAM_API_KEY=... to $envfile. Runs stop at the poll until then."
fi
