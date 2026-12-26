# Roadmap

Source of truth for the daily automated review. Seeded from the *Next-Phase
Plan* (2026-09-17).

The review has no memory between runs. Without this file it re-proposes work
that was considered and deliberately rejected, and it cannot tell a genuinely
new finding from something already scheduled three phases out. Everything
below exists to answer one question per item: **has this already been
decided, and if so, what was decided?**

## Accepted

Work in the current phase, tracked to completion. Items graduate here from
**Deferred** as each phase opens.

| ID | Item | Phase | Status | PR |
|---|---|---|---|---|
| H-1 | Scope split (`scan` vs `results:write`) + default-closed enforcement | 0 | done — also added `stage:write`, so a CI key never needs `admin` | #220 |
| S-1 | Dashboard proxy: no master-key fallback, GET-only, ClusterIP, read-only scope | 0 | done | #221 |
| S-4 | No master-key fallback in image scan Jobs; `token_mint_failed` + alert | 0 | done — refusal shipped earlier (#212/#213); the counter and alert followed | #217 |
| S-2 | `make check-live-secrets` against every cluster that ever ran the chart | 0 | done — exercised live 2026-12-25 on the k3d dev cluster: PASS, then FAIL on both planted credentials, then PASS after revert. **The rack has not been checked.** | #218 |
| S-7 | Tekton examples use a scoped `ci` key | 0 | done — `register\|scan\|read\|stage:write`, no `admin` | #222 |
| L-1 | Split `postgres_store.go` by concern, before H-2 | 0 | done — 2,350 lines into six files, no behaviour change | #219 |
| H-3 | Provenance verification on; bundle support; dogfooded in CI; `require_provenance` | 1 | done — see below; "bundle support" landed as a scanner change, not the upload endpoint it was scoped as | #232, #234 |
| S-8 | Registry credentials never on argv | 1 | done — the fallback is unexpressible, not merely unused | #241 |
| S-9 | Loud warning when backups run unencrypted; `make backup-key` in quickstart | 1 | done | #240 |
| H-5 | Per-source finding ownership in the SBOM sweep; trivy + grype re-evaluate | 1 | **done 2026-12-25** — the ownership half is wired, on `(tool, mode)` attribution (H-new-3 of the 2026-12-23 review); see below | #242, #243 |
| M-2 | CycloneDX SBOM+VEX export; fleet findings CSV; validated by a Dependency-Track import | 1 | done — validated against DT 4.14.6; see below for what DT cannot apply | #244, #254, #255 |

**Phase 0 is complete.** Two things it did not finish, carried deliberately
rather than silently:

- `make check-live-secrets` (S-2) has **never been run against a live cluster**.
  It is only a check once someone has watched it fail — set a throwaway role's
  password to the leaked value, confirm it reports the failure, revert.
  **Done on the dev cluster (2026-12-25)**, and it needed a fix to work at all.
  The first live run came back INCONCLUSIVE, because the check pod connects
  before the CNI has programmed its IP into the Postgres NetworkPolicy, and
  that rejection reads as "Connection refused". Both checks now retry
  connection-level failures, never auth verdicts. Then `monitor_api`'s password
  was set to the leaked value and a leaked API key was planted: both were
  reported FAIL (exit 1), and the check went back to PASS after the revert.
  **Still open: run it against the rack.**
- Any artifact scanned while trivy was being OOM-killed is recorded `scanned`
  with **half its CVE coverage** and no failure reason (see #223). Those need a
  rescan; the status cannot tell you which they are.
  **Mechanism closed, fleet rescan still open (2026-12-25):** an OOM-killed
  scanner Job is now read from the kubelet's `terminated.reason` and recorded
  as `scan_oom_killed` in `last_scan_errors`, with that scanner's buckets
  blocked from fix-detection, so it can no longer pass silently.
  `make rescan-before` re-queues every artifact last scanned before the fix.
  **It has not been run against the rack**, and that is an ops step, not code.

**Phase 1 is complete** (closed 2026-11-23), with one item carried
rather than finished:

- **H-5's ownership half** shipped 2026-12-25 on `(tool, mode)`
  attribution: the schema change plus backfill, scheduled by the
  2026-12-23 review as H-new-3 (see below).
- **M-2 has never carried a real decision**: the fleet has no
  `not_affected` or accepted findings, so the DT import is proven only
  with harness-marked ones.
- Both Phase 0 carry-overs above are still open.

**H-3's scope changed on contact with the pinned binary**, and the
roadmap line is kept as written so the change is visible rather than
tidied away. "Bundle support" was scoped as a stored bundle per artifact
— upload endpoint, new document kind, verification from the file. Four
probe rounds against cosign 3.1.3 established that it has **no
`--bundle` flag** on `verify` or `verify-attestation`, so that design was
never implementable with this binary; and that our SLSA attestation is
already an OCI **referrer** that `oras copy --recursive` carries, so a
mirrored copy verifies on its own. (**2026-12-25:** the dogfooded
"verified" was partly a cosign bug. Our images were attested but never
`cosign sign`ed, and cosign ≤3.1.5's `verify` accepted any bundle from
the trusted identity as a signature (GHSA-8984-84r5-8mvx). Under 3.1.7
they read `unsigned`. publish-image now signs the image, as
release-chart already signs the chart.) What shipped is the useful half:
provenance tries the mirrored ref first and falls back to the original,
removing an upstream round-trip per scan. A classic `sha256-<digest>.sig`
tag still does not travel, which is why the fallback stays.

**H-5 is delivered: the ownership half runs on `(tool, mode)`
attribution (2026-12-25, H-new-3).** `Finding.SourceModes` (column
`source_modes`) records which tool reported a finding *and in which mode*:
`trivy:image`, `grype:sbom`, and so on. Stored cve rows were backfilled from
the artifact's type, and an empty value (a row an older pod wrote) reads as
image-mode. The sbom sweep now has fix-detection on, through
`RetainUnrunSources` keyed on `tool:mode` with the scanners that finished
clean. A finding resolves only when every claim on it was re-checked in its
own mode: claimed solely by sbom-mode tools that all ran, and absent. Every
image-mode finding, every legacy row, and every finding whose scanner failed
stays exactly as stored. Already-fixed and not_affected findings are never
handed back as "still reported", so they are never reopened. What this buys
is narrow by design. A CVE the sweep itself introduced (a new advisory
matched against the stored SBOM) and later withdrawn or fixed now resolves
at the next sweep instead of waiting for a full scan. An image-mode finding
still waits for a full scan, and the constraint stands: a stale "open" is
visible and self-corrects, a wrong "fixed" is invisible and does not. The
same change fixed a narrowing seen live (Q-1): a full round where grype was
OOM-killed rewrote "grype, trivy" to "trivy". `CarrySourcesForward` now
also runs whenever a cve scanner failed.

**M-2's Dependency-Track import needed two fixes the export alone did not
show.** grype's "Negligible" severity is outside CycloneDX's enum and made
DT reject 28 of 90 artifact exports whole (#254). And DT applies a VEX
analysis only on an exact `(source, id)` match: with its OSV ecosystems on
it files a CVE as `OSV/ALPINE-CVE-…`, `DEBIAN-`, `UBUNTU-` or the Go
`GO-…` id, so until #255 renamed entries by the affected package's purl,
not one exported analysis applied. Verified on four real images with DT
4.14.6 (OSV Alpine, Debian, Ubuntu, Go enabled). Three things DT still
cannot apply, by construction:

- **Grype-only findings**: absent from trivy's SBOM, so no `affects`.
- **`resolved`**: a fixed finding is absent from the latest SBOM, same reason.
- **Findings DT does not report itself**: it reports far fewer than trivy
  on Debian/Ubuntu (rust:1.80: 598 vs 9,000 entries).

The fleet has no `not_affected` or accepted findings yet, so the import has
never carried a real decision — only harness-marked ones.

## Deferred

Accepted in principle, not yet in play. No status is tracked until the item
reaches **Accepted** — a Deferred item is never a review finding.

| ID | Item | Lands in |
|---|---|---|
| H-2 | API-managed keys: create/list/revoke, expiry, hashed at rest | Phase 2 |
| M-3 | CycloneDX fleet VEX + cached fleet-VEX reads | Phase 2 |
| *new* | Versioned pluggable-scanner schema + conformance test + user-guide page | Phase 2 |
| M-6 | modelscan as the first out-of-tree pluggable scanner | Phase 2 |
| M-1 | Three policy fields + Kyverno external-data example — **not** the CEL engine (see Declined) | Phase 2 |
| S-3 | In-process SSRF: fail closed on unresolvable hosts, dial vetted addresses only | Phase 2 — **done 2026-12-25** (pulled forward by the 2026-12-23 review) for the `oras` points of use: `dialPin` fails closed at fetch time and pins the connection with `oras --resolve`/`--from-resolve`; registration stays tolerant. Residuals: registry-chosen redirects and token realms; and tools that dial a ref's host behind `ValidateRef` alone -- cosign (`sigstore.go`, in the API pod) and, with scan isolation off, in-process trivy/grype/pluggable scanners. Closing those needs an in-process registry client or a per-tool resolve override |
| H-4 | Fleet gauges behind the metrics token + PrometheusRule alerts | Phase 3 |
| S-5 | TLS in-cluster by default, ClusterIP, Postgres `verify-full`, `insecureDev` escape hatch | Phase 3 — **first slice done 2026-12-25** (pulled forward by the 2026-12-23 review): `monitorApi.tls.enabled` defaults on, plus the `BackendTLSPolicy` the Gateway needed to reach it (that also closes the rack's `/api` 503 once deployed; unverified on Envoy Gateway). monitor-api Service ClusterIP by default (`monitorApi.service.type`; it had been a hardcoded NodePort while README said ClusterIP) also done 2026-12-25. Still open: Postgres `verify-full`, and a single `insecureDev` switch (today: four `*.tls.enabled=false`) |
| S-6 | Metrics token required when exposed; trusted-proxy CIDRs narrowed; throttle keyed on peer | Phase 3 — **done 2026-12-25** (pulled forward by the 2026-12-23 review). The chart refuses a published API (`monitorApi.service.type` ≠ ClusterIP) without `metricsToken`, and the Gateway never routes `/metrics`. The throttle keys on the socket peer unless that peer is a trusted proxy, and then on the rightmost *untrusted* XFF hop (it took the first value, which a client controls through Envoy). Unconfigured now trusts no proxy (it trusted all), and the chart no longer defaults the trusted set to the RFC1918 node CIDRs. It is empty unless set to the gateway's own range (follow-up after automated review: RFC1918 made every LAN client a proxy) |
| L-3 | Blast-radius SQL view + endpoint | Phase 3 |
| M-4 | Notification digest CronJob + issue-shaped webhook payload | Phase 3 |
| M-5 | Dashboard: sparkline, top-risks panel, failed-scan recovery state | Phase 3 |
| S-10 | Manual dashboard key override moves to `sessionStorage` | Phase 3 — **done 2026-12-25** (pulled forward by the 2026-12-23 review). The override (key and address) now lives in `sessionStorage`, and anything an older build left in `localStorage` is deleted on load |
| L-2 | PITR/HA: document the CloudNativePG or WAL-G path only — **not** built by hand (see Declined) | Phase 3 |

## Declined

Not being built. Each row carries the reason it was rejected and the single
condition that would justify revisiting it.

| Not building | Why not | Reopen if |
|---|---|---|
| Multi-tenancy: projects/teams as authz boundaries (L-4) | Biggest lift on the list; only pays off with more than one team on one instance. Dependency-Track owns this ground. | A paying client wants two teams on one deployment, or a second maintainer joins. |
| Users, SSO/OIDC, RBAC UI | Same buyer as multi-tenancy. Named scoped keys plus API-managed keys (H-2) cover CI and one ops team. | Same trigger as above, or an audit requires per-person attribution beyond key names. |
| CEL policy engine (M-1) | First non-stdlib dependency beyond pgx, plus an evaluation surface to secure. Two or three policy fields cover the gates people actually write. Kyverno at admission covers the rest. | A concrete client policy cannot be expressed as JSON fields plus a Kyverno rule. |
| SPA dashboard / trend charts beyond M-5 | The static page with 74 tests is a feature (auditable, no build chain). | Someone other than the maintainer uses the dashboard daily. |
| Ticketing sync (Jira), SLA clocks, assignment | Workflow product territory. The digest plus a generic "create issue" webhook payload (M-4) is the ceiling. | A client runs remediation out of SCM rather than out of their tracker. |
| Postgres HA / PITR by hand (L-2) | Document a CloudNativePG or WAL-G migration path in the chart; do not build it. | The store holds evidence a client is contractually required to retain. |
| Horizontal scale-out of monitor-api | Advisory-lock scan slots and one API pod are right-sized for fleets of hundreds, not hundreds of thousands. | Sweep duration exceeds the sweep interval on a real fleet. |
| Adopting GUAC | The component index plus one SQL blast-radius view (L-3) answers the common questions at this fleet size. | Cross-artifact attestation graph queries become a real ask. |

### Two IDs appear twice, with different scopes

**M-1** and **L-2** are listed in both Declined and Deferred. This is not a
contradiction, and reading only the Declined row will cause scheduled work to
be skipped:

- **M-1** — the *CEL engine* is declined. *Three JSON policy fields plus a
  Kyverno example* is Phase 2 work.
- **L-2** — *hand-built Postgres HA/PITR* is declined. *Documenting the
  CloudNativePG or WAL-G migration path* is Phase 3 work.

## How the daily review uses this file

Read it before reporting anything.

- **Declined items are closed.** Never re-propose one unless its reopen
  trigger is *visibly* met in the repo or the conversation — the trigger is a
  fact to be observed, not a judgement call. If a trigger has been met, say
  which one and what met it.
- **Accepted items get one of three verdicts:** done, regressed, or still
  open. Do not redesign them, re-argue their approach, or expand their scope.
- **Deferred items are not findings.** Noting that Phase 3 work has not
  happened is noise.
- **Genuinely new findings go in their own section**, clearly separated from
  the items above, so they can be triaged into this file rather than
  rediscovered next run.

When an item's state changes, edit this file in the same PR that changed it.
