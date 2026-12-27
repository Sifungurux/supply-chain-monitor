# shellcheck shell=bash
# Sourced by postgres-restore.sh and postgres-list-backups.sh.
#
# wait_for_job NAMESPACE JOB SECONDS
#   0  completed    1  failed    2  still not finished after SECONDS
#
# `kubectl wait --for=condition=complete` only sees success: a job that
# failed at once sits there for the whole timeout, and is then
# indistinguishable from one that is merely slow.
#
# Expects backoffLimit: 0, where one failed pod is a failed job.
wait_for_job() {
	local deadline=$((SECONDS + $3)) state
	while :; do
		# An API error is not a verdict: keep asking until the deadline.
		state=$(kubectl -n "$1" get job "$2" \
			-o jsonpath='{.status.succeeded}/{.status.failed}' 2>/dev/null || true)
		case "$state" in
		[1-9]*/*) return 0 ;;
		*/[1-9]*) return 1 ;;
		esac
		[ "$SECONDS" -lt "$deadline" ] || return 2
		sleep "${WAIT_FOR_JOB_INTERVAL:-3}"
	done
}
