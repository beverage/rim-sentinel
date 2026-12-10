#!/bin/sh
# Exit 1, which makes systemd skip this run, while one of the named user units is running.
# Units come from the arguments, else from YIELD_TO (space-separated) in the environment, else
# from a YIELD_TO= line in the env file (RIM_SENTINEL_ENV, default ~/.config/rim-sentinel/env).
# With none named it exits 0.
# A oneshot unit reads "activating" while it runs, so this tests the unit's state rather than
# `systemctl is-active`, which answers no for it. A unit that does not exist reads "inactive".
#
#   yield-to.sh [some-heavy-job.service ...]
if [ $# -eq 0 ]; then
  units=${YIELD_TO:-}
  envfile=${RIM_SENTINEL_ENV:-$HOME/.config/rim-sentinel/env}
  if [ -z "$units" ] && [ -r "$envfile" ]; then
    # As rim-sentinel reads the file: an "export " prefix, spaces around =, quotes and a CR allowed.
    units=$(sed -n 's/^[[:space:]]*\(export[[:space:]][[:space:]]*\)\{0,1\}YIELD_TO[[:space:]]*=//p' "$envfile" \
      | tail -1 | tr -d '\r"'"'")
  fi
  set -f
  set -- $units
  set +f
fi
for unit in "$@"; do
  state=$(systemctl --user show -p ActiveState --value "$unit" 2>/dev/null)
  case "$state" in
    active|activating|reloading) exit 1 ;;
  esac
done
exit 0
