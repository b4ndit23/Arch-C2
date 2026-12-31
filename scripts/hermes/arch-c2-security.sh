#!/bin/sh
# Cron wrapper for the `security` routine.
# Runs the routine, stores its report under ~/.local/state/arch-c2/reports/,
# and stays silent on success (empty stdout = silent cron run).
set -u

script="$0"
# Follow symlinks so an install under $HERMES_HOME/scripts still resolves the repo.
if command -v readlink >/dev/null 2>&1; then
  resolved=$(readlink -f -- "$script" 2>/dev/null) || resolved=""
  [ -n "$resolved" ] && script="$resolved"
fi
script_dir=$(CDPATH= cd -- "$(dirname -- "$script")" && pwd -P) || {
  echo "arch-c2-security: cannot resolve script directory" >&2
  exit 1
}
repo=$(CDPATH= cd -- "$script_dir/../.." && pwd -P) || {
  echo "arch-c2-security: cannot resolve repository root" >&2
  exit 1
}
archctl="$repo/bin/archctl"
if [ ! -x "$archctl" ]; then
  echo "arch-c2-security: archctl is not executable: $archctl" >&2
  exit 1
fi

exec "$archctl" routines run security --quiet
