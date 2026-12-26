#!/usr/bin/env bash
# Re-queues a full scan for every artifact whose last completed scan
# predates a cutoff -- by default the scan-Job memory fix (#223,
# 2026-09-21), the Phase 0 carry-over in docs/roadmap.md.
#
# WHY. Until #223, trivy and grype scan Jobs could be OOM-killed on
# heavy images. With cveScanner "both", one dead scanner left the
# artifact "scanned" with half its CVE coverage, and nothing marked
# which artifacts those were (scan errors from that era were recorded
# as the generic "crashed"; OOM kills are named since H-carry-1). The
# status cannot tell you, so the honest remediation is: rescan
# everything last scanned before the fix.
#
# The nightly SBOM re-evaluation deliberately never touches
# last_scan_at (docs/architecture.md), so an artifact the sweep has
# re-evaluated since is still selected here -- correctly, because a
# re-evaluation runs on the stored SBOM and cannot recover what the
# image-mode scan missed.
#
# Usage (API reachable, e.g. `make port-forward` in another terminal):
#   make ca-cert && export CURL_CA_BUNDLE=$PWD/scm-ca.crt   # monitorApi.tls (default)
#   API_KEY=... ./cluster/rescan-before.sh   # SCM_API defaults to https://localhost:8080
#   BEFORE=2026-10-01T00:00:00Z DRY_RUN=1 ./cluster/rescan-before.sh
# The key needs `read` and `scan`. It is sent only to SCM_API and never
# echoed.
#
# Paced by the server: SCAN_CONCURRENCY answers 429 + Retry-After when
# every slot is busy, and this waits exactly that long and retries the
# same artifact, so it never outruns the cluster.
set -euo pipefail

SCM_API="${SCM_API:-https://localhost:8080}"
BEFORE="${BEFORE:-2026-09-21T08:08:03Z}"
DRY_RUN="${DRY_RUN:-0}"
: "${API_KEY:?set API_KEY (needs read + scan scopes)}"
AUTH=(-H "Authorization: Bearer ${API_KEY}")

ids=()
for type in image sbom; do
	offset=0
	while :; do
		page="$(curl -fsS "${AUTH[@]}" "${SCM_API}/api/v1/artifacts?type=${type}&status=scanned&limit=200&offset=${offset}")"
		# ISO-8601 UTC strings compare correctly as text.
		while IFS= read -r id; do
			[[ -n "$id" ]] && ids+=("$id")
		done < <(jq -r --arg before "$BEFORE" '.artifacts[] | select(.last_scan_at != null and .last_scan_at < $before) | .id' <<<"$page")
		n="$(jq '.artifacts | length' <<<"$page")"
		[[ "$n" -lt 200 ]] && break
		offset=$((offset + 200))
	done
done

echo "${#ids[@]} artifact(s) last scanned before ${BEFORE}"
[[ "$DRY_RUN" == 1 ]] && { printf '%s\n' "${ids[@]+"${ids[@]}"}"; exit 0; }

queued=0
for id in "${ids[@]+"${ids[@]}"}"; do
	while :; do
		hdrs="$(mktemp)"
		code="$(curl -sS -o /dev/null -D "$hdrs" -w '%{http_code}' -X POST "${AUTH[@]}" "${SCM_API}/api/v1/artifacts/${id}/scan")"
		retry="$(awk 'tolower($1)=="retry-after:"{print $2}' "$hdrs" | tr -d '\r')"
		rm -f "$hdrs"
		case "$code" in
		202) queued=$((queued + 1)); echo "queued ${id}"; break ;;
		429) sleep "${retry:-10}" ;;
		*) echo "ERROR  ${id}: HTTP ${code}" >&2; exit 1 ;;
		esac
	done
done
echo "queued ${queued}/${#ids[@]}"
