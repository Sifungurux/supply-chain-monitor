# Review findings worklog — report 2026-12-23

Branch `review/2026-12-23-findings`, off `main` at `8d69544`. One finding per commit.
Source: `supply-chain-monitor-report-2026-12-23.md` (kept untracked).

## Final summary (2026-12-25)

**Outcome:** SUCCESS, in 3 of the 5 allowed iterations. Iteration 1 produced C1-1..C1-7. Iteration 2 was NOT clean: automated review raised two Medium findings on C1-6, fixed as C1-6b, and the final advisor review found a migration race, fixed as C1-6c. Iteration 3, at HEAD b670edd, is clean under the stated criterion. The only findings left are bundled binaries (C1-3 needs your decision, C1-4 is blocked upstream). 29 fix commits on `review/2026-12-23-findings` (plus this worklog), not pushed. Every commit passed the full local CI gate. Every commit that touched runtime behaviour also passed a k3d deploy and smoke (register, scan, findings, policy, SBOM, dashboard).

**Fixed (report worklist):**

| Finding | Commits |
|---|---|
| SEC-1 / H-new-1, H-new-2 | cebdddb, b990c5f |
| SEC-2 / H-carry-1 | ae0d6dd |
| SEC-3 / M-carry-1 | 4be3cef |
| SEC-4 / S-5 | 2fc7e7b |
| SEC-5 / S-6 | 4770897 |
| SEC-6 / L-new-1 | 057b2e6 |
| SEC-7 / S-10 | 0fff370 |
| SEC-8 / S-3 | c0eff92, da823d8, 95068ac |
| H-new-3 (+Q-1) | d658e82, 4bf045b, e17c51d |
| M-new-1 | bb98284 |
| M-new-2 | 6529b93 |

**Found and fixed along the way:**
- N-1 oras/cosign: fc576b6
- N-2 mirror referrers: db53366
- N-3 TLS reload: 1ae45e5
- Q-3 ClusterIP: 9261d0d
- N-4 trusted proxies: 4352bb9
- N-5 dashboard proxy: 9e001d7

**Phase C iteration 1:**
- C1-1 busybox CVEs: 785dd88
- C1-2 umoci: 9f798ec
- C1-5 cluster Jobs: 985bbb4
- C1-6 (Q-2) policy fail-open: 54621c7, 8c1c887 (6b), b670edd (6c)
- C1-7 init resources: f799637

**Blocked:**
- **SEC-2 fleet rescan:** `make rescan-before` must run against the rack, which this session has no access to.
- **SEC-3 rack run:** `check-live-secrets` must run against the rack, same reason.
- **C1-3 unpacker v0.9.1** (3 Critical / 17 High): **your decision.** It is your own repo. The split:
  - stdlib (go1.26.6): 1 Critical, 11 High. A toolchain-only source build at the v0.9.1 commit, the umoci pattern, would clear these here.
  - modules: the x/net Critical GO-2026-6612, plus x/net, grpc and compress Highs. These need a dependency bump, which means an unpacker release.
  - Cutting v0.9.2 on Go 1.27.5 with x/net ≥0.64, grpc ≥1.83.1 and compress ≥1.20.2 clears all of it, with no new build stage to maintain here. Recommended.
- **C1-4 trivy, grype, oras, cosign** (and umoci's residual compress/moby-user): all are at their latest release and built on go1.27.3/1.27.4. The fix is upstream rebuilds, which the weekly tool-staleness job will surface.

**Scanner proof (iteration 3, HEAD b670edd, image monitor-api:b670edd built from the clean tree):**
- govulncheck: "No vulnerabilities found."
- gosec: 44 issues, all triaged, none new.
- trivy fs: 0 vulns, 0 secrets, 0 HIGH/CRITICAL misconfig.
- trivy config charts/: HIGH/CRITICAL exit 0.
- actionlint: clean.
- grype: 0 matches outside the six bundled binaries, which are C1-3/C1-4.

Details are in the Phase C sections below.

**Rack follow-ups this branch creates:**
- Run the TLS-default upgrade flip (S-5) and verify BackendTLSPolicy on Envoy Gateway.
- Check callers of NodePort 30300, now ClusterIP.
- CI keys that upload SBOMs now need `results:write`.
- After upgrade, artifacts whose latest full scan was partial fail `requireScanWithinDays` (C1-6). The one-time backfill also flags rows whose last sbom sweep failed.
  - A rescan clears it only if the failure was transient. An artifact whose scanner fails every round now fails the rule permanently, by intent.
  - Before anything gates on `/policy`, size it on the rack: `select count(*) filter (where last_scan_error_at = last_scan_at), count(*) filter (where last_scan_error_at > last_scan_at) from artifacts;`
  - On dev: 1 of 16 flagged (a misregistered chart).
  - The trivy-401-on-mirrored-refs issue reports "scanned" with no error, so this flag does not catch that coverage loss either.
- Residual: a policy WITHOUT `requireScanWithinDays` still passes on a partial scan (deliberately scoped; see C1-6).
- Run the cluster Jobs' uid 26 against a Longhorn backup PVC (k3d's local-path is world-writable). Also check the restore Job's 512Mi limit at rack row sizes: only a 4.7M dump was restored here, both plain and encrypted.

**Suggested roadmap edits:**
- S-3, S-5, S-6 and S-10 rows are already updated in their commits. H-5 was marked done in d658e82.
- Add a row: "bundled-binary CVEs gate on upstream releases". Track unpacker (own repo, cut a release) separately from the four third-party tools.
- Add a Deferred row for the S-3 residuals: redirects and token realms, plus cosign and the non-isolated scanners, which stay unpinned.
- Consider a docs line on registering Helm charts as image-mode artifacts.

## Verification gate (run for every finding)

- **Offline gate:** every `ci.yml` job except `publish-image`. That is test-api, test-postgres,
  test-swagger-docs, test-backup-scripts, test-dashboard, check-dashboard-configmap,
  check-openapi-spec, check-duplicate-keys, check-alert-rules, check-chart-version, helm-lint,
  helm-template, trivy-config, check-go-image-pin, vulncheck, shellcheck, plus actionlint, plus
  test-image when the Dockerfile changes.
  - `test-swagger-docs` runs inside the podman VM (`podman machine ssh`), because
    `--network host` is unreachable from the macOS host. The script's own failure text documents
    this.
- **e2e:** a k3d dev cluster on podman (1 server, 3 agents), in an **isolated KUBECONFIG**,
  so the user's `rack` (production) context is never reachable.
  - Deployed with `helm upgrade --install` from the working tree, with a locally built image
    imported into k3d. `make deploy` was not used: it runs `git add -A && git commit && git push`.
  - Smoke test: register an image, POST scan, poll until `scanned`, read findings, `/policy`
    and the SBOM document, then load the dashboard page and the dashboard proxy.
- **Not verifiable here:** the amd64 image build. qemu cannot build it on this machine, and
  CI's ubuntu runner is the only amd64 check.

## Aliases

The report lists some items twice. Each is done once:

- SEC-1 = H-new-1 + H-new-2
- SEC-2 = H-carry-1
- SEC-3 = M-carry-1
- SEC-6 = L-new-1

## Checklist

| ID | Item | Status | Commit | Evidence |
|---|---|---|---|---|
| SEC-1 / H-new-1 | trivy 0.72.0→0.77.0, grype 0.116.1→0.124.0 (+ Makefile TRIVY_IMAGE 0.73.0→0.77.0) | verified | cebdddb | offline gate green incl. test-image (arm64); e2e: grype primer OK on 0.124.0, nginx scan 231 CVEs from both tools, SMOKE=GREEN |
| SEC-1 / H-new-2 | weekly tool-staleness workflow + `cluster/check-tool-staleness.sh` | verified | b990c5f | main's Dockerfile → exit 1 naming 4 tools; bumped tree → oras+cosign only; missing ARG → exit 2; gate green; SMOKE=GREEN |
| N-1 (new; SEC-1 class) | oras 1.3.2→1.5.0 + cosign 3.1.3→3.1.7 (GHSAs); `--include-referrers`, `--concurrency 3`; publish-image now `cosign sign`s | verified | fc576b6 | verify-provenance on published digest: 3.1.3=verified, 3.1.7=unsigned (GHSA-8984); signed chart verified under both; mirroring e2e via oras 1.5.0 OK; gate green incl. test-image. CI sign step runs on main only. Referrers through mirror verified only after N-2. **Rack impact:** once on cosign 3.1.7, attested-but-unsigned ghcr.io/sifungurux/ artifacts (all pre-fc576b6 images) read `unsigned`; first main-push sign step unverified |
| SEC-2 / H-carry-1 | OOM-killed scanner Jobs named from `terminated.reason` (`scan_oom_killed`); `make rescan-before` | verified (code) / **blocked (fleet rescan)** | ae0d6dd | real OOM in k3d (grype capped 48Mi): artifact `scanned` + "Scanner was OOM-killed" in last_scan_errors, 231 CVEs kept open; rescan script dry/real runs OK on dev; gate green. Fleet rescan blocked: needs rack (prod) access |
| SEC-3 / M-carry-1 | check-live-secrets exercised live; retry on CNI race; TTL 600s; wait 240s | verified (dev) / **blocked (rack run)** | 4be3cef | k3d: PASS → plant (PG pw `changeme123` + leaked key) → FAIL both (exit 1) → revert → PASS; first run had been INCONCLUSIVE (CNI race), fixed; gate green; smoke green. Rack run blocked: prod access |
| N-2 (new, found verifying N-1) | digest-pinned mirror tag `sha256-<hex>` = OCI referrers tag-schema name → mirror lost attestations; now `digest-sha256-<hex>` | verified | db53366 | oras discover: upstream has SLSA bundle, old mirror none, new mirror (8d69544 image) has it; regression test; gate green; smoke green. Pre-existing copies on rack keep no referrers (harmless: provenance verifies original ref) |
| Q-1 (queued, from H-carry-1 e2e) | After a round with grype OOM-killed, nginx `cve_sources` narrowed from ["grype","grype, trivy","trivy"] to ["grype","trivy"]: findings both tools reported got attributed to trivy alone | verified (in H-new-3) | d658e82 | RetainUnrunSources must preserve sources of a *failed* tool, not only an un-run mode |
| Q-2 (queued, Phase C) | `/policy` returned pass:true while last_scan_errors named an OOM-killed scanner | verified (as C1-6) | 54621c7, 8c1c887 | not intended: fail-open gate; see C1-6 |
| N-3 (new, found verifying SEC-4) | monitor-api read its TLS cert once at startup → pod older than the 90d cert serves an expired cert; now reloads on mtime change | verified | 1ae45e5 | live: Secret deleted → cert-manager reissued → same pod (0 restarts) served new serial after 30s + "reloaded" log; unit test rotation + bad-write fallback; smoke (https) green; gate green |
| SEC-4 / S-5 (first slice) | monitorApi.tls default on + BackendTLSPolicy + localhost SAN + make ca-cert + guard/check fixes + docs | verified (dev) | 2fc7e7b | default deploy: Gateway /api 200 (was 400 with TLS and no policy), policy negative test 500; https smoke --cacert green (worker upload over TLS); sbom-only 0 errors; sweep Complete; swagger 200; quick start verbatim OK; gate green. Rack (Envoy Gateway, Secret CA ref) unverified. S-5 remainder (ClusterIP, verify-full, insecureDev) left Deferred — see Q-3 |
| Q-3 | README says monitor-api Service is ClusterIP; template hardcoded NodePort 30300 → `monitorApi.service.type` default ClusterIP | verified | 9261d0d | upgrade NodePort→ClusterIP in place on k3d; svc ClusterIP no nodePort; gateway /api 200; https smoke green; manifest check pins it; gate green. Rack: anything using node:30300 must move to gateway/port-forward |
| SEC-5 / S-6 | throttle keys on socket peer (unconfigured) / rightmost untrusted XFF hop (trusted proxy); chart refuses published API without metricsToken; gateway never routes /metrics | verified | 4770897 | unit: inverted old-behaviour tests + prepend-forged-hop case; live via Traefik: 25 rotating forged XFF → 10×401 then 429 (pre-S-6 image identical through Traefik — Traefik strips client XFF; Envoy append case unit-tested only, rack unverified); manifest checks; smoke green; gate green |
| SEC-6 / L-new-1 | XSS canary tests over all data-driven innerHTML sinks | verified | 057b2e6 | 2 jsdom tests (rows, stages, filter empty, detail+policy+diff, both pickers incl. empty, 4 notes); mutation (drop one esc) → fails "an <img> materialised"; gate green; smoke green. CSP skipped (inline script needs per-build hash) |
| N-4 (automated review of 4770897) | chart defaulted trusted proxies to RFC1918 (LAN clients = proxies → forgeable); all-trusted used leftmost hop; only first XFF line read | verified | 4352bb9 | default now empty → keys on peer (pod log confirms); rightmost fallback; lines joined; 3 new unit cases; live: forged XFF 10×401→429, valid key via same gateway 200 after bucket exhausted; smoke + gate green |
| N-5 (automated review) | dashboard nginx /dash-api/ forwarded every path → /dash-api/metrics readable via the Gateway | verified | 9e001d7 | live via Traefik: /dash-api/metrics, /healthz, ../metrics, %2e%2e/metrics 200 → 404 after; /dash-api/api/v1/stats 200; POST reaches API (scope 403 JSON); manifest check; smoke + gate green |
| SEC-7 / S-10 | dashboard key/address override → sessionStorage; legacy localStorage key/address deleted on load | verified | 0fff370 | tests: never reaches localStorage; stale localStorage key deleted + never sent; suite 80/80; served page checked on k3d; smoke + gate green |
| SEC-8 / S-3 | dialPin: fail closed at fetch + oras --resolve/--from-resolve pin at Fetch/Resolve/Mirror | verified | c0eff92 | unit (fake DNS: rebinding, LAN, NXDOMAIN, docker.io→registry-1, v6, allowlist); live: memcached resolve+mirror+scan green, busybox (Docker Hub) via registry-1 pin, oras pull real pin OK / dead pin FAIL; gate green. Residual: registry-chosen redirects/token realms |
| SEC-8b (review follow-up) | dialPin refuses non-canonical registry tokens (upper-case, 0443/99999/empty port); IP literals skip lookup | verified | da823d8 | live: oras 1.5.0 already honours pin for GHCR.IO/:0443 (dead pin blocks, no pin reaches registry) — hardening, not an observed bypass; unit + gate + smoke green |
| SEC-8c (advisor follow-up) | pin keyed on :80 under --plain-http; S-3 residuals (cosign, non-isolated scanners) documented | verified | 95068ac | live: :443 key under --plain-http let first hop reach real ghcr.io:80; :80 key → dial 192.0.2.1:80; unit + gate + smoke green |
| H-new-3 (+Q-1) | (tool, mode) attribution: source_modes column + backfill, mode-aware carry/retain, sweep fix-detection via RetainUnrunSources; Q-1 carry on failed cve scanner; retain no longer reopens fixed/not_affected | verified | d658e82 | unit table + API e2e (resolve after clean sweep, nothing on failed sweep) + Q-1 mutation-checked + pg integration; live dev DB: 833 rows backfilled tool:image, 3 sweeps → 0 fixed, restart → 0 legacy rows; gate + smoke green |
| M-new-1 | CISA 2026 SBOM minimum elements: EnrichCycloneDX adds lifecycles(post-build) + supply-chain-monitor tool@buildVersion pre-upload; conformance test on real trivy fixture; operations.md status table (author+signature not met) | verified | bb98284 | unit (gaps → none after enrich, idempotent, components identical); live: scan-worker SBOM carries both; gate green. (busybox OOM message seen = stale from H-carry-1's deliberate 48Mi test; last_scan_error_at < last_scan_at) |
| H-new-3a (review follow-up) | SBOM upload via API key needs results:write too (forged SBOM could resolve sweep-claimed findings) | verified | 4bf045b | unit: docs-only key 403 sbom / 200 sarif, docs+results 200; token path test unchanged; live: worker sbom upload 200 under enforced scopes; gate + smoke green |
| H-new-3b (review follow-up) | ModesOf gives empty-Source findings an uncoverable "unknown:image" claim | verified | e17c51d | unit: re-reported then absent stays open; live sweep (14 artifacts) → 0 fixed / 1729 open; gate + smoke green |
| M-new-2 | architecture.md Known-limitations /healthz drift → readiness=/readyz (2s store ping) vs liveness=/healthz split; auth-exempt list adds /readyz, /metrics | verified | 6529b93 | live: healthz/readyz/metrics 200 without key; gate + smoke green |

## Phase C — iteration 1 (2026-12-25)

Scanners run against HEAD 6529b93 (clean worktree); raw output in the session scratchpad `phaseC1/`.

| Scanner | Result |
|---|---|
| govulncheck v1.7.0 (pinned, `make vulncheck`, golang:1.27-alpine) | No vulnerabilities found |
| govulncheck v1.11.0 on the pinned toolchain (go1.27.5) | No vulnerabilities found |
| govulncheck v1.11.0 on local go1.26.4 | 22 stdlib hits, all fixed in go ≥1.26.9 / the pinned 1.27 toolchain — artefact of the local toolchain, not the build |
| gosec v2 (73 files) | 44: 4 HIGH (G115 4096-byte chunk, G101 secret *name*, G703 CreateTemp path, G118 deliberate async scan), 12 G204 (shell-free exec, refs validated + `--`), 8 G304 (guarded/operator paths), 20 LOW (G104 Close/Remove, G706 slog JSON) — all triaged false positive / accepted |
| trivy fs vuln,secret,misconfig (local 0.71 and pinned aquasec/trivy:0.77.0) | 0 vuln, 0 secret; misconfig only (below), identical across versions |
| trivy config charts/ | 0 HIGH/CRITICAL; LOW/MEDIUM below |
| actionlint 1.7.12 | clean |
| grype 0.124.0 on monitor-api image | 3 Critical / 43 High / 18 Medium — none in monitor-api's own binary (below) |

Worklist (classified):

| ID | Sev | Finding | Disposition |
|---|---|---|---|
| C1-1 | High | Runtime base alpine:3.25 ships busybox/ssl_client 1.38.0-r9 (CVE-2026-124747, -38753, -38755); fix r13 is in the 3.25 repo but no newer base digest has it | fix: `apk upgrade` in final stage |
| C1-2 | High | umoci pinned at v0.4.7 (2021): logrus 1.6.0, runc rc90 advisories in the shipped binary, run against untrusted images in scan Jobs | fixed in 9f798ec; residual 1H/1M in umoci v0.6.0 go.mod (compress 1.11.3, moby/sys/user 0.4.0) → **blocked upstream** with C1-4 |
| C1-3 | Critical | unpacker v0.9.1 (latest) built with go1.26.6, x/net 0.57, grpc 1.82.1, klauspost/compress 1.19.2 | **blocked — your decision**: stdlib subset (1C/11H) clearable by a toolchain-only source build here; module subset (x/net Critical, grpc, compress) needs an unpacker release. Recommended: cut v0.9.2. See summary |
| C1-4 | High | trivy/grype/oras/cosign (all latest) built with go1.27.3/1.27.4 (GO-2026-7037/7038, fixed 1.27.5), x/net 0.62/0.63 | **blocked** — every tool is already at its latest release (check-tool-staleness.sh: all ok); the fix is upstream rebuilds, which the weekly tool-staleness workflow will surface |
| C1-5 | Medium | cluster/check-live-secrets-job.yaml, postgres-list-backups-job.yaml, postgres-restore-job.template.yaml: no securityContext (root, privilege escalation, no seccomp; trivy KSV-0118 HIGH) | fix + run each |
| C1-6 | Medium | Q-2: `/policy` passes while the latest full scan recorded scanner errors (incomplete coverage) — fail-open gate | fix |
| C1-7 | Low | dashboard render-config initContainer has no resources | fix (cheap) |
| — | — | KSV-0125 untrusted registry (rule's own allowlist; images digest-pinned), KSV-01010 ConfigMap "sensitive" (API_KEY_SCOPES holds client names, not keys), KSV-0048 Role manages Jobs/pods (monitor-api creates scan Jobs), KSV-0020/21 UID/GID ≤10000 (image-defined users), DS-0026 HEALTHCHECK (k8s probes) | false positive / by design |
| — | — | clamav root + capabilities (KSV-0012/0022) | by design — documented in templates/clamav/deployment.yaml: the image entrypoint must chown as root; clamd/freshclam drop to uid 1000, caps cut to five, escalation forbidden |

**Pass criterion** (so the loop can converge): a Phase C pass is clean when it yields no security finding and no High/Medium item beyond the IDs already marked blocked above (C1-3, C1-4), which re-appear on every grype run until upstream ships.

**Manual pass (iteration 1)** over Phase B's changes and the named files — no new findings:
- `ClientAddress` (ratelimit.go): untrusted peer → socket address; trusted → rightmost untrusted XFF hop across all header lines; a forged/garbage value left of the proxy's own hop is never reached; unparseable rightmost hop falls back to the peer.
- router.go / apikeys.go / scantoken.go: failed-auth limiter only on invalid keys; scan tokens are per-artifact, per-kind, consumed; token requests carry no scope set (unrestricted) by design and only reach document routes. A compromised scan Job could upload a forged SBOM for *its own* artifact only — no escalation beyond content the attacker already controls.
- `dialPin` call sites (fetch/digest/mirror): exact oras string, canonical tokens, port per plain-http, fail-closed; residuals documented (redirects/token realms, cosign + non-isolated scanners).
- SBOM upload scope rule (documents.go): API keys need results:write for sbom; SARIF unchanged.
- BackendTLSPolicy: CA from scm-ca-tls, hostname = service FQDN (verified live: wrong hostname → 500).
- Dockerfile: every downloaded binary sha256-checked per arch, empty checksum aborts; umoci commit-pinned with rev-parse check; go build images digest-pinned.
- Helm: NetworkPolicies unchanged in Phase B except none; Service ClusterIP default; TLS default on; securityContexts unchanged except none.
- dashboard: every data-driven innerHTML sink covered by XSS canaries (SEC-6); key override in sessionStorage (SEC-7).
| C1-1 | runtime base: apk upgrade → busybox/ssl_client r9→r13 | verified | 785dd88 | grype rebuilt image: 0 apk findings (was 9H/3M); gate --with-image green; smoke green |
| C1-7 | dashboard render-config init container gets dashboard.resources | verified | f799637 | trivy config dashboard 10→6 failures (resource checks gone); live rollout ok; gate + smoke green |
| C1-2 | umoci v0.4.7→v0.6.0 (commit 1c44d6f), UMOCI_VERSION in staleness check | verified | 9f798ec | identical extraction (714 files/55928K); in-cluster clamav files_scanned=701/701; grype umoci 3H/5M→1H/1M; gate --with-image + smoke green |
| C1-5 | cluster Jobs: securityContext (uid 26 / curl 100, RO rootfs, no escalation, seccomp) + resources | verified | 985bbb4 | trivy: HIGH/MEDIUM cleared (LOW UID + KSV-0125 remain, triaged); ran list (4.7M ok), restore into empty schema (counts identical), check-live-secrets PASS→planted FAIL; gate + smoke green. Rack Longhorn uid-26 run still TODO |
| C1-6 | Q-2: last_scan_incomplete (full rounds only) fails requireScanWithinDays | verified | 54621c7 | 4-case scan test (mutation-checked) + policy test + pg round-trip/backfill PASS; live: backfill flagged the 2 equal-clock rows, nginx partial → fail, recovered alpine → pass, clean rescan clears; gate + smoke green. **Rack impact:** artifacts whose latest full scan was partial start failing requireScanWithinDays after upgrade, by intent; a rescan clears it |
| C1-6b | review follow-up: panic path sets LastScanIncomplete + error clock; one-time fail-closed (>=) backfill | verified | 8c1c887 | panic test (mutation-checked); pg test simulates pre-migration DB incl. no-reflag restart, PASS; gate + deploy + smoke green |

## Phase C — iteration 2 (2026-12-25), final HEAD 8c1c887

| Scanner | Result |
|---|---|
| govulncheck (pinned toolchain, `make vulncheck`) | No vulnerabilities found |
| gosec | 44 issues, 0 new rule/file pairs vs iteration 1 (all triaged there) |
| trivy 0.77.0 fs vuln,secret,misconfig | 0 vulns, 0 secrets, 0 HIGH/CRITICAL misconfig; 15 MEDIUM = the triaged set (clamav KSV-0012/0022, RBAC KSV-0048, ConfigMap KSV-01010, KSV-0125 ×11) |
| trivy config charts/ --severity HIGH,CRITICAL | exit 0 |
| actionlint 1.7.12 | clean |
| grype on monitor-api image (all iteration-1 Dockerfile changes) | apk: 0. Remaining only in bundled binaries: unpacker 3C/17H/6M, trivy 5H/1M, oras 4H/1M, cosign 4H/2M, grype 1H, umoci 1H/1M: all C1-3/C1-4 (blocked upstream) |

Manual pass over iteration-1 changes:
- `apk upgrade` takes signed 3.25-branch packages on a digest-pinned base. It trades byte-reproducibility for fixed CVEs, as documented in the Dockerfile.
- umoci is commit-pinned with the rev-parse check and peeled from the annotated tag.
- Cluster Jobs: non-root, RO rootfs, no escalation, seccomp.
- Policy change: one follow-up from automated review (C1-6b).

Also seen, discarded as Low/non-security: a Helm chart registered as `type: file` fails every scan with "oras pull produced no files". Helm layers have no title annotation, and charts go through image mode (unpacker `-m helm`). It fails closed and loudly, but the user guide never says how to register a chart.

**Result: NOT clean.** Its scanners showed nothing new, but the C1-6 diff then drew two Medium findings in automated review (C1-6b) and a migration race in the advisor review (C1-6c). Both went back through Phase B.

## Phase C — iteration 3 (2026-12-25), final HEAD b670edd

| Scanner | Result |
|---|---|
| govulncheck (pinned toolchain) | No vulnerabilities found |
| gosec | 44 issues, 0 new rule/file pairs vs iteration 1 |
| trivy 0.77.0 fs vuln,secret,misconfig | 0 vulns, 0 secrets, 0 HIGH/CRITICAL; 15 MEDIUM = the triaged set |
| trivy config charts/ HIGH,CRITICAL | exit 0 |
| actionlint | clean |
| grype on monitor-api:b670edd (clean-tree build) | 0 matches outside the six bundled binaries; those = C1-3/C1-4 |

Manual pass over the C1-6/6b/6c diff:
- The flag is written in exactly two places: a full round's outcome, and the panic path for full rounds only.
- Read and write are wired through select/scan/update.
- No handler decodes client JSON into Artifact, so a client cannot clear the flag.
- The rule is ordered after "never scanned" and before age.
- The migration is one-time and tolerates a concurrent replica.
- Encrypted restore verified live (C1-5 addendum).

**Result: clean pass.** No new security finding and no High/Medium item beyond C1-3 (your decision) and C1-4 (upstream).
| C1-6c | one-time backfill tolerates a concurrent replica (duplicate_column) | verified | b670edd | race test: fails round 0 without handler (42701), PASS with; gate + deploy + smoke green |
| C1-5 (addendum) | encrypted restore path under the hardened Job | verified | 985bbb4 | k3d: throwaway GPG key → encrypted backup (list: "yes (key)", checksum ok) → API scaled to 0, schema emptied → `db-restore` with GPG_PRIVATE_KEY_FILE: key imported into the /tmp emptyDir as uid 26 on RO rootfs, checksum verified, counts identical (16/1800/30/2230/5), lent key removed. **Unverified:** the 512Mi restore limit at rack row sizes (exercised on a 4.7M dump only) |
