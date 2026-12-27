#!/usr/bin/env bash
# Checks wait_for_job's three outcomes against a stub kubectl -- see
# `make test-backup-scripts`. No cluster needed.
set -euo pipefail
# shellcheck source=cluster/wait-for-job.sh
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/wait-for-job.sh"

calls=$(mktemp)
trap 'rm -f "$calls"' EXIT
export WAIT_FOR_JOB_INTERVAL=0.1

# Prints $FIRST for the first two polls, then $THEN. "ERR" is an API error.
kubectl() {
	echo x >>"$calls"
	local s="$THEN"
	[ "$(wc -l <"$calls")" -gt 2 ] || s="$FIRST"
	[ "$s" != ERR ] || return 1
	echo "$s"
}

check() { # description, first, then, seconds, wanted exit code
	FIRST="$2" THEN="$3" rc=0
	: >"$calls"
	wait_for_job ns job "$4" || rc=$?
	[ "$rc" = "$5" ] || { echo "FAIL: $1: got $rc, want $5" >&2; exit 1; }
	echo "ok: $1"
}

check "running, then complete" / 1/ 5 0
check "running, then failed" / /1 5 1
check "never finishes" / / 1 2
check "API error, then complete" ERR 1/ 5 0
check "API error is never a verdict" ERR ERR 1 2
