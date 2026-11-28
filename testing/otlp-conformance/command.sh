#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Run one bounded command. A live supervisor owns its process group until cleanup;
# even an exited command cannot free the group leader PID for an unrelated process.
set -u

TIMEOUT_EXIT=124
UNAVAILABLE_EXIT=127
USAGE_EXIT=2
SIGNAL_EXIT_OFFSET=128

seconds="${1-}"
seconds="${seconds#+}"
while [[ "$seconds" = 0* ]]; do seconds="${seconds#0}"; done
case "$seconds" in
  '' | *[!0-9]*)
    echo "command.sh: timeout must be positive whole seconds" >&2
    exit "$USAGE_EXIT"
    ;;
esac
shift
if [ "$#" -eq 0 ]; then
  echo "command.sh: a command is required" >&2
  exit "$USAGE_EXIT"
fi
shown="$*"
if ! program="$(type -P -- "$1")" || [ ! -f "$program" ] || [ ! -x "$program" ]; then
  echo "otlp: cannot start $shown: $1: not found or not executable" >&2
  exit "$UNAVAILABLE_EXIT"
fi
shift

work="$(mktemp -d "${TMPDIR:-/tmp}/otlp-command.XXXXXX")" || exit "$UNAVAILABLE_EXIT"
child=
interrupted=
finish() {
  local status=$?
  trap - EXIT
  trap '' INT TERM
  set +m
  if [ -n "$child" ]; then
    kill -KILL -- "-$child" 2>/dev/null || :
    wait "$child" 2>/dev/null || :
  fi
  rm -f "$work/result" "$work/hold"
  rmdir "$work"
  return "$status"
}
trap finish EXIT
# Defer signals until the supervisor PID is recorded so cleanup always owns it.
trap 'interrupted=2' INT
trap 'interrupted=15' TERM
mkfifo "$work/result" "$work/hold" || exit "$UNAVAILABLE_EXIT"
# Opening both ends avoids a blocking open. Only the supervisor writes the result;
# nobody writes the hold pipe, so its group leader stays alive until we kill it.
exec 3<>"$work/result" 4<>"$work/hold"
set -m
(
  set +m
  "$program" "$@" 3>&- 4>&-
  result=$?
  printf '%s\n' "$result" >&3
  read -r _ <&4
) &
child=$!
set +m

interrupt() {
  echo "otlp: $shown interrupted by signal $1" >&2
  exit $((SIGNAL_EXIT_OFFSET + $1))
}
# Exit from the trap itself: a trapped signal must not leave read waiting for
# the result pipe or race between the pending-signal check and that read.
trap 'interrupt 2' INT
trap 'interrupt 15' TERM
if [ -n "$interrupted" ]; then
  interrupt "$interrupted"
fi

status=
read_status=0
read -r -t "$seconds" status <&3 || read_status=$?
# The result pipe is held open read-write, so a failed read is only the deadline; bash 3.2 reports it as 1,
# newer bash as above 128.
if [ "$read_status" -ne 0 ]; then
  echo "otlp: $shown timed out after ${seconds}s" >&2
  exit "$TIMEOUT_EXIT"
fi
if [ -z "$status" ]; then
  echo "command.sh: timeout must be positive whole seconds" >&2
  exit "$USAGE_EXIT"
fi
exit "$status"
