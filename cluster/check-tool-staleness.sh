#!/usr/bin/env bash
# Fails when any tool the monitor-api image downloads is pinned behind
# its project's latest GitHub release.
#
# WHY THIS EXISTS. .github/dependabot.yml says it plainly: the tool
# ARGs in services/monitor-api/Dockerfile are "ARGs with hand-maintained
# sha256 checksums, which no ecosystem parser understands". Nothing
# opened a PR for them, so on 2026-12-23 trivy was five releases behind
# -- a window that included its eMudhra CA-compromise response -- and
# oras and cosign were behind fixes for published GHSAs, with nobody
# told. Run weekly by .github/workflows/tool-staleness.yml; a red run is
# the alert.
#
# It deliberately does NOT bump anything: a bump is the version plus
# both per-arch checksums from the release's own checksums file plus a
# changelog read against our invocations (see the Dockerfile's comment
# above the tools stage). That is a human's job; noticing is this one's.
#
# Usage: cluster/check-tool-staleness.sh [path/to/Dockerfile]
# GITHUB_TOKEN, if set, is sent to api.github.com to lift the
# unauthenticated rate limit. Nothing else leaves this machine.
set -euo pipefail

DOCKERFILE="${1:-$(dirname "$0")/../services/monitor-api/Dockerfile}"

# ARG name -> GitHub repository it is released from.
TOOLS=(
	"TRIVY_VERSION aquasecurity/trivy"
	"ORAS_VERSION oras-project/oras"
	"UNPACKER_VERSION Sifungurux/unpacker"
	"GRYPE_VERSION anchore/grype"
	"COSIGN_VERSION sigstore/cosign"
	"UMOCI_VERSION opencontainers/umoci"
)

auth=()
[[ -n "${GITHUB_TOKEN:-}" ]] && auth=(-H "Authorization: Bearer ${GITHUB_TOKEN}")

stale=0
for entry in "${TOOLS[@]}"; do
	read -r arg repo <<<"$entry"
	pinned="$(sed -n "s/^ARG ${arg}=\(.*\)$/\1/p" "$DOCKERFILE")"
	if [[ -z "$pinned" ]]; then
		# A renamed or removed ARG must not read as "up to date".
		echo "ERROR: ARG ${arg} not found in ${DOCKERFILE}" >&2
		exit 2
	fi
	latest="$(curl -fsSL ${auth[@]+"${auth[@]}"} -H "Accept: application/vnd.github+json" \
		"https://api.github.com/repos/${repo}/releases/latest" | jq -r '.tag_name')"
	latest="${latest#v}"
	if [[ -z "$latest" || "$latest" == "null" ]]; then
		echo "ERROR: could not read the latest release of ${repo}" >&2
		exit 2
	fi
	if [[ "$pinned" == "$latest" ]]; then
		echo "ok     ${arg}=${pinned}"
	else
		echo "STALE  ${arg}=${pinned}, latest is ${latest}: https://github.com/${repo}/releases/tag/v${latest}"
		stale=1
	fi
done

if [[ "$stale" == 1 ]]; then
	echo ""
	echo "Bump each STALE tool in services/monitor-api/Dockerfile: version AND both"
	echo "per-arch sha256 ARGs from that release's checksums file, after reading its"
	echo "changelog against internal/scanner's invocations."
	exit 1
fi
