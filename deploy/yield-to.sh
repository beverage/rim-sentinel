#!/bin/sh
# Exit 1, which makes systemd skip this run, while the named user unit is running.
# A oneshot unit reads "activating" while it runs, so this tests the unit's state rather than
# `systemctl is-active`, which answers no for it. A unit that does not exist reads "inactive".
#
#   yield-to.sh some-heavy-job.service
state=$(systemctl --user show -p ActiveState --value "$1" 2>/dev/null)
case "$state" in
  active|activating|reloading) exit 1 ;;
esac
exit 0
