#!/usr/bin/env bash
# Lists what's in the scm-postgres-backups PVC by running a tiny,
# throwaway Job that mounts it read-only -- there's no long-running
# pod with that PVC mounted to `kubectl exec` into otherwise (only the
# backup CronJob's own short-lived Jobs touch it). See `make
# db-backups-list`.
set -euo pipefail

NAMESPACE="supply-chain-monitor"
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=cluster/wait-for-job.sh
. "$DIR/wait-for-job.sh"
# It checksums every backup at 100m CPU: seven of 149M took 220s.
WAIT_SECONDS=600

kubectl -n "$NAMESPACE" delete job scm-postgres-list-backups --ignore-not-found >/dev/null
kubectl -n "$NAMESPACE" apply -f "$DIR/postgres-list-backups-job.yaml"
echo "checking every backup's checksum -- this can take a few minutes"
rc=0
wait_for_job "$NAMESPACE" scm-postgres-list-backups "$WAIT_SECONDS" || rc=$?
kubectl -n "$NAMESPACE" logs job/scm-postgres-list-backups || true
case "$rc" in
0) ;;
1) echo "ERROR: the listing job failed." >&2; exit 1 ;;
*) echo "ERROR: the listing job is still not finished after ${WAIT_SECONDS}s -- the list above may be incomplete." >&2; exit 1 ;;
esac
kubectl -n "$NAMESPACE" delete job scm-postgres-list-backups --ignore-not-found >/dev/null
