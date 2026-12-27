# Supply Chain Monitor

[![CI](https://github.com/Sifungurux/supply-chain-monitor/actions/workflows/ci.yml/badge.svg)](https://github.com/Sifungurux/supply-chain-monitor/actions/workflows/ci.yml)

[![CVE: Trivy + Grype](https://img.shields.io/badge/CVE-Trivy%20%2B%20Grype-2f6feb?style=flat-square)](docs/operations.md#choosing-a-cve-scanner-trivy-grype-or-both)
[![Malware: ClamAV + malcontent](https://img.shields.io/badge/Malware-ClamAV%20%2B%20malcontent-c2410c?style=flat-square)](docs/operations.md#image-scanning-cves-and-malware-not-just-one-or-the-other)
[![Triage: KEV + EPSS](https://img.shields.io/badge/Triage-KEV%20%2B%20EPSS-7c3aed?style=flat-square)](docs/operations.md#which-cves-are-actually-being-exploited)
[![VEX: OpenVEX](https://img.shields.io/badge/VEX-OpenVEX-0f766e?style=flat-square)](docs/operations.md#suppressing-findings-with-vex)
[![Policy gate: pass / fail](https://img.shields.io/badge/Policy%20gate-pass%20%2F%20fail-15803d?style=flat-square)](docs/operations.md#gating-a-pipeline-on-policy)
[![Provenance: cosign + SLSA](https://img.shields.io/badge/Provenance-cosign%20%2B%20SLSA-334155?style=flat-square)](docs/operations.md#provenance-was-this-image-signed-and-by-whom)

**Know what is in every image you ship, what is wrong with it, whether it
came from you — and keep knowing after the day you built it.**

Supply Chain Monitor is a self-hosted service that tracks the artifacts your
pipeline produces (container images, files, SBOMs, SARIF reports), scans them
for vulnerabilities and malware, records where each one is in your pipeline,
and answers one question your CI job cannot: *is this still true today?*

> ### ⚠️ Rotate every credential before any real deployment
>
> This repository and its git history are public, and two placeholder
> credentials were committed until `aebf6fe` (2026-08-09):
> `POSTGRES_PASSWORD: changeme123` and
> `monitorApi.apiKey: qwe4r56789009876543223456789`. Both are permanently
> readable by anyone who clones this repo — grep your own cluster for them.
> Both now ship **empty** and the
> chart fails closed — but a database initialised before that date still
> has the old password, because Postgres only reads `POSTGRES_PASSWORD` on
> first init. Rotating it needs the `ALTER ROLE` step in
> [`cluster/chart-secrets.sh`](cluster/chart-secrets.sh), not just a new
> Secret. Confirm it took with `make check-live-secrets`, which presents
> the leaked credentials to a live cluster and requires both to be
> refused — run it against every cluster that has ever had this chart
> installed. It has been verified to catch a planted leaked password and
> key (see the rehearsal in the operations guide). Details: [docs/operations.md § Bringing your own
> secrets](docs/operations.md#bringing-your-own-secrets).

---

## The problem

A CI scan is a photograph. It tells you an image was clean at 14:03 on a
Tuesday, and then it is thrown away.

But CVEs are published after your build, not before it. The image you shipped
last month is still running, and nothing rescans it. Severity scores tell you
how bad exploitation *would* be, not whether anyone is doing it, so your
"critical" list is thousands of rows long and nobody reads it. Your scanner
tells you a package is vulnerable but not whether your code even reaches it.
And nothing at all tells you a dependency showed up in the build that nobody
added.

This service is the thing that keeps looking after CI has moved on.

## What it does

Six beats, in the order the animation below walks through them.

| Beat | What you get |
|---|---|
| **1 · Register** | The digest is the identity, not the tag — two registrations of the same bytes are one artifact, which is what makes "which images still ship this CVE" answerable at all. A ref whose digest will not confirm is flagged, not quietly trusted. |
| **2 · The sweep picks it up** | Nothing scans on registration — a CronJob does it, or your pipeline calls `POST /scan` itself and doesn't wait. The sweep also retries what failed and backfills what wouldn't resolve, so there is no pipeline step to babysit. |
| **3 · Scanners fan out** | Trivy **and** Grype for CVEs (findings merged, not duplicated), ClamAV plus [malcontent](https://github.com/chainguard-dev/malcontent) for malware and suspicious binary behaviour, Trivy's secret scanner, license policy, and **cosign** + **SLSA** provenance — the one question a CVE scanner cannot ask. Each runs in its own isolated, unprivileged Job. |
| **4 · Findings merge** | open → fixed → open again, each with a `first_seen_at`. CISA **KEV** and **EPSS** rank them, so a medium under active attack outranks a critical nobody has touched. **VEX** and time-boxed risk acceptance suppress *with a reason* instead of deleting. An SBOM and a SARIF report are generated and kept, and a component diff alerts when a package appears that nobody added. |
| **5 · Three clocks send it back** | A sweep rescans continuously, the vulnerability DBs refresh nightly, and stored SBOMs are re-evaluated against fresh data without re-pulling every image. This is the part CI does not do. |
| **6 · Policy gate** | One `GET .../policy` returns pass/fail with the violated rules named — call it from CI, or from Kyverno/Gatekeeper at admission. |

Across all six: a plain JSON API with an OpenAPI spec and a Swagger UI, a small
dashboard, and fleet-wide questions — *which images still ship this CVE?* ·
*which contain this package?* · *what changed between these two builds?*

## How it works

<img src="docs/images/artifact-lifecycle.svg" alt="A looping walkthrough of an artifact's life: registered, picked up by the sweep, scanned by trivy, grype, the unpacker and cosign in isolated Jobs, merged into the findings record, sent back through scanning by three different clocks, and judged by the policy gate." width="100%">

Five things shape every integration, one per beat:

- **Identity is the digest, not the tag** *(1)*. The digest is resolved at
  registration and pins what was assessed. Under `requireDigest`, a ref that
  won't confirm sets `unsafe: true` rather than blocking — the artifact is
  recorded *and* visibly untrustworthy, which a rejection would not achieve.
- **Scanning is asynchronous** *(2–3)*. `POST /scan` returns `202`. A pipeline
  that reads findings immediately reads an empty set, which looks exactly like
  a clean image. Wait for `status: scanned`, or read the gate.
- **A scan that fails is not a scan that passed** *(4)*. Failures are recorded
  per artifact and block fix-detection for the buckets they cover, so a broken
  scanner can never quietly mark everything resolved. Nothing is ever
  overwritten: `fixed` findings stay in their bucket, and so do suppressed ones.
  A rescan re-reporting the same CVE is not news, and does not notify.
- **The cheap path cannot satisfy the expensive path's clock** *(5)*. The
  nightly SBOM re-evaluation may add and update findings but never resolve
  them, and it deliberately leaves `last_scan_at` alone. Stamping it would make
  every artifact look freshly scanned while malware coverage decayed behind a
  green dashboard.
- **The gate tells you whether there is a gate** *(6)*. The response carries
  `configured` alongside `pass`, because "cleared every rule" and "there are no
  rules" are otherwise the same empty answer — and only one of them is a green
  light anyone earned.

Scan status is not pipeline stage. Your CI reports the stage (`source` →
`deploy`) and nothing derives it from a scan, so an artifact can legitimately be
`scanned`, sitting at `deploy`, and failing the gate — three independent facts.

Full design and rationale: [docs/architecture.md](docs/architecture.md).
Cutting a chart release: [docs/releasing.md](docs/releasing.md).

## Deploy it

### Locally, from scratch

Needs [Colima](https://github.com/abiosoft/colima) (recommended) or
Podman + [k3d](https://k3d.io), plus `kubectl` and Docker.

```bash
make cluster-up        # starts the VM + k3s, installs Flux and the Gateway API CRDs
make chart-secrets     # generates the Postgres password, API keys and registry accounts
make deploy            # builds the image, pushes to git, lets Flux reconcile
kubectl -n supply-chain-monitor get pods -w
```

`make chart-secrets` is not optional — Postgres and monitor-api both refuse to
start without it rather than coming up with an empty password.

Give it a few minutes on first boot: ClamAV downloads its virus definitions,
and monitor-api retries Postgres for up to ~60s while both start at once.

```bash
make port-forward      # one terminal
make test-artifact     # another — registers alpine:3.19 and scans it
```

Both Services are **ClusterIP**, so `make port-forward` is how you reach them —
the API on `30300` is a NodePort only if you ask for one. The dashboard's proxy
attaches an API credential server-side to everything it forwards, so publishing
it on every node publishes that credential to everyone who can reach a node.

The dashboard is also **read-only by default**: its nginx proxy forwards `GET`
and `HEAD` only, and the key it presents is scoped `read`. Set
`dashboard.allowWrites: true` (and give the dashboard client `scan`) to get the
Scan button back — both gates have to be open, because nginx refuses the method
before the scope is ever consulted.

### On a cluster you already have

It is an ordinary Helm chart — Flux is how *this* repo deploys it, not a
requirement:

```bash
helm install supply-chain-monitor ./charts/supply-chain-monitor \
  --namespace supply-chain-monitor --create-namespace \
  -f my-values.yaml
```

You need a `StorageClass` (Postgres, the registry, and the scanner DB caches
all want PVCs), the Kubernetes Gateway API CRDs (1.5 or newer: older ones
reject the chart's 308 redirect), and cert-manager: by default the chart
issues TLS for the Gateway, the registry, Postgres and the API from a private
CA. Without cert-manager, set all four `*.tls.enabled` to `false` (see
[In-cluster TLS for the API](docs/operations.md#in-cluster-tls-for-the-api)). For
the GitOps path, see [docs/operations.md § GitOps
(Flux)](docs/operations.md#gitops-flux).

Tear down with `make undeploy`, `make cluster-down`, or `make cluster-destroy`.

## Configure it

**The chart exposes ~200 values; these ~30 need a decision.** The rest are
sized already and safe to leave alone —
`helm show values ./charts/supply-chain-monitor` lists every one of them with
the reasoning for its default inline.

### 1. Set these before first boot

| Value | Default | Recommended | Why |
|---|---|---|---|
| `postgres.credentials.password` | `""` | from `make chart-secrets` | Empty by design; Postgres refuses to init without it |
| `monitorApi.apiKey` | `""` | from `make chart-secrets` | The master key. Every route but `/healthz` needs a key |
| `monitorApi.apiKeys` | `""` | one named key per consumer | Named keys are attributable in the audit log and revocable one at a time |
| `dockerAuth.accounts.*.password` | `""` | from `make chart-secrets` | Three registry accounts: reader (scan Jobs), writer (mirroring), admin |
| `monitorApi.image.repository` / `.digest` | `monitor-api:dev` | your registry, pinned by digest | A floating tag means a node keeps whatever it has, forever |

### 2. Turn these on — they ship off, and a real deployment wants them

| Value | Default | Recommended | Why |
|---|---|---|---|
| `monitorApi.apiKeyScopes` | `""` (unenforced) | `dashboard=read\|scan;sweep=read\|scan` | Without scopes every in-cluster consumer holds full authority. Dashboard reach == dashboard key |
| `monitorApi.requireDigest` | `false` | `true` for pipelines you control | Makes an unverifiable ref land as `unsafe: true` instead of silently trusted |
| `monitorApi.cosign.enabled` | `false` | `true`, **scoped** | Needs `certIdentityRegexp` + `certOIDCIssuer` or it refuses to start. Note: unsigned is a `high` finding, so enabling it against a fleet of upstream images lights up every one of them |
| `monitorApi.sweepSbom.enabled` | `false` | `true` | Re-derives CVEs from stored SBOMs nightly — a CVE published today surfaces fleet-wide tomorrow, at a fraction of the IO of a full rescan |
| `monitorApi.rateLimit.requestsPerSecond` / `.burst` | `0` (off) / `20` | `20` / `50` | Off means one client can saturate the API |
| `postgres.backup.encryption.publicKeySecret` | `""` | `make backup-key`, then the Secret it creates | Otherwise every nightly dump is plaintext on a PVC that outlives the pod. The cluster holds only the half that **encrypts** and cannot read its own backups; keep the private half off-cluster. Each unencrypted run says so in its log |
| `monitorApi.retention.enabled` | `false` | `true` with `days: 90` | Nothing ages out on its own |
| `monitorApi.prometheusRule.enabled` / `serviceMonitor.enabled` | `false` | `true` if you run Prometheus | Ships real alert rules, including "backups have gone stale" |

`monitorApi.enrichment.enabled` (KEV/EPSS) and `monitorApi.sweep.enabled`
are **on** by default. Leave them on — without the sweep nothing is ever
rescanned, and without enrichment every finding has `epss_score: 0` and no
triage signal.

### 3. Capacity — the numbers that came from measurement

Defaults are sized for a small single-node cluster. The right-hand column is
what this project runs on its own fleet (~97 images), and every number has a
report behind it in `docs/`.

| Value | Default | Fleet | Why |
|---|---|---|---|
| `monitorApi.scanConcurrency` | `8` | `12` | Cluster-wide scan slot budget, shared across API replicas |
| `monitorApi.sweep.schedule` / `.batchSize` / `.concurrency` | `*/15` / `5` / `1` | `*/5` / `10` / `4` | How fast the fleet is re-covered. **Raise this last** — 4 sweep slots fan out to ~10 scan pods, and that is what exhausts a small node, not the cap itself |
| `monitorApi.mirrorArtifacts.enabled` | `false` | `true` | Mirrors every scanned artifact into the local registry, so a deleted upstream tag stays scannable. Costs real disk: mirroring copies **all platforms**, ~5.3 per image |
| `registry.persistence.size` | `150Gi` | `150Gi`+ | Only meaningful with mirroring on. 97 images cost ~80GB |
| `registry.resources.limits.memory` | `2Gi` | `2Gi` | **Do not lower.** At 512Mi the registry OOMs under a mirrored fleet before disk or node memory binds — [docs/scan-concurrency-2026-08-24.md](docs/scan-concurrency-2026-08-24.md) |
| `monitorApi.scanJobResources.perKind.grype.memoryLimit` | `1536Mi` | `1536Mi` | **Do not lower.** Grype peaks at ~1.04GiB on heavy images; at 1Gi it is OOM-killed and the artifact still reports "scanned" with half its CVE coverage |
| `monitorApi.maxArtifacts` | `0` (unlimited) | `500` | A registration limit is a capacity guardrail, not a licence check |
| `clamav.autoscaling.maxReplicas` | `16` | `16` | ClamAV is the first thing to saturate under a burst; `make load-test-clamav` measures it |

### 4. Scanner choice

| Value | Default | Notes |
|---|---|---|
| `monitorApi.cveScanner` | `both` | `trivy`, `grype`, or `both`. Under `both`, a CVE found by both tools merges into one finding with `source: "grype, trivy"` |
| `monitorApi.grypeDB.byCVE` | `false` | Recommended `true`. Grype otherwise names findings after the advisory (`GHSA-`, `GO-`, `ELSA-`), which never dedupes against Trivy's CVE ids, never matches a VEX statement, and never carries KEV/EPSS |
| `monitorApi.malwareScanner` | `clamav` | `malcontent` adds behavioural analysis; its `minRisk` defaults to `critical` because a stock `alpine` reports four HIGHs |
| `monitorApi.pluggableScanners` | `[]` | Shell out to any tool that emits a JSON findings array — OSV-Scanner, your own. No Go changes |

Full per-value reference with the reasoning behind each default:
[`charts/supply-chain-monitor/values.yaml`](charts/supply-chain-monitor/values.yaml)
and [docs/operations.md](docs/operations.md).

## Use it

```bash
make ca-cert && export CURL_CA_BUNDLE=$PWD/scm-ca.crt   # the API serves TLS
AUTH=(-H "Authorization: Bearer $SCM_API_KEY")

# register something your pipeline just built
curl -s "${AUTH[@]}" -H 'Content-Type: application/json' \
  -d '{"ref":"ghcr.io/acme/checkout:2.4.1","type":"image"}' \
  https://localhost:8080/api/v1/artifacts

# scan it (202 — it runs in a Job)
curl -s -X POST "${AUTH[@]}" https://localhost:8080/api/v1/artifacts/$ID/scan

# ask whether it may ship
curl -s "${AUTH[@]}" https://localhost:8080/api/v1/artifacts/$ID/policy
# => {"pass":false,"configured":true,
#     "violations":[{"rule":"maxSeverity","detail":"...","finding_id":"CVE-2024-1234"}]}

# which images still ship this CVE?
curl -s "${AUTH[@]}" "https://localhost:8080/api/v1/findings/CVE-2024-1234/artifacts"
```

Swagger UI is at `/swagger`, the spec at `/openapi.yaml`.

**[docs/user-guide.md](docs/user-guide.md) is the place to start** — it is
task-oriented ("turn this into a gate", "living with findings", Tekton
integration) and every example in it was run against a live cluster.

CI pipelines get their own scoped key, never the master one. The Tekton example
([`examples/tekton/`](examples/tekton/)) shows the shape:
`ci=register|scan|read|stage:write` — enough to register, scan, read a verdict
and record a stage, and nothing else. See [§ 7 Tekton
integration](docs/user-guide.md#7-tekton-integration).

## Contributing

```bash
git checkout -b feat/my-change     # never commit to main directly
# ... edit ...
make test                          # everything CI runs, locally
git push -u origin feat/my-change  # then open a PR against main
```

CI runs on every PR targeting `main` and on every push to it. Dependencies
are kept current by Dependabot ([`.github/dependabot.yml`](.github/dependabot.yml)).

`make test` needs Docker and nothing else — no local Go, no local Node. It
runs the Go suite (with `gofmt` and `go vet` enforced), the dashboard's
jsdom tests, and the chart/manifest/OpenAPI checks. CI runs the same `make`
targets on every PR, so "passes locally" and "passes in CI" mean the same
thing.

Targets worth knowing:

| Command | What it covers |
|---|---|
| `make test-api` | Go tests, `gofmt`, `go vet` (MemStore only — no database needed) |
| `make test-postgres` | The real Postgres store, against a throwaway container |
| `make test-swagger-docs` | Boots a real API and runs the documented `curl` examples against it |
| `make test-dashboard` | `dashboard/index.html`, Node + jsdom |
| `make helm-lint` / `helm-template` | The chart renders and lints |
| `make check-openapi-spec` | Every route is described and every `$ref` resolves |

Conventions the code holds itself to, and reviews will ask about:

- **Explain the non-obvious in a comment**, especially where the simple thing
  is wrong. This codebase is unusually heavily commented on purpose — the
  comments carry the reasoning that would otherwise be re-derived (or
  re-broken) by the next person.
- **A bugfix fixes the root cause**, not the one caller in the report.
- **New logic leaves a runnable check behind.** If you cannot write a test that
  fails without your change, say so in the PR.
- **Editing `dashboard/index.html`?** Copy it to
  `charts/supply-chain-monitor/files/index.html` — Helm cannot read outside
  the chart directory, so it is a real second copy. `make
  check-dashboard-configmap` catches the drift.

## Where things live

```
charts/supply-chain-monitor/   the whole application as one Helm chart
cluster/                       cluster create/destroy, secrets, backup/restore scripts
dashboard/                     the dashboard (source of truth)
docs/                          see below
k8s/                           what Flux reconciles: namespaces + two HelmReleases
services/monitor-api/          the Go service and its tests
```

| Document | What it is |
|---|---|
| [docs/user-guide.md](docs/user-guide.md) | Task-oriented: wiring it into a pipeline. **Start here.** |
| [docs/operations.md](docs/operations.md) | The full manual — every feature, flag and failure mode, with the reasoning |
| [docs/architecture.md](docs/architecture.md) | Design, data model, and known limitations |
| [docs/tech-debt-audit.md](docs/tech-debt-audit.md) | What is knowingly unfinished, scored |
| [docs/roadmap.md](docs/roadmap.md) | What is planned, what is deferred, and what was declined — with the trigger that would reopen each |
| [docs/load-test-2026-08-13.md](docs/load-test-2026-08-13.md), `docs/scan-concurrency-*.md` | The measurements behind the capacity numbers above |

## License

Copyright (C) 2026 Jonas Kirk Pedersen.

Supply Chain Monitor is licensed under the [GNU General Public License
v3.0](LICENSE).
