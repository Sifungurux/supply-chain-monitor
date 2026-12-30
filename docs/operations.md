# Supply Chain Monitor — operations manual

A local Kubernetes test environment for a supply-chain security monitor:
an API-driven service that tracks artifacts (container images, files,
SBOMs, SARIF reports — anything packable into an OCI artifact), scans
them for CVEs and malware, and records what pipeline step each one is
currently at.

This is a v1 skeleton meant to run locally and grow from. See
`architecture.md` for the design and known gaps.

> ### Rotate every credential before any real deployment
>
> This repository is public, and **its git history is public with it.**
> Two credentials were checked in until `aebf6fe` (2026-08-09) and are
> now permanently readable by anyone who clones it:
>
> - `POSTGRES_PASSWORD: changeme123`
> - `monitorApi.apiKey: qwe4r56789009876543223456789`
>
> Both were placeholders for a single-user local cluster, and neither is
> a default any more — the chart ships both values **empty** and fails
> closed, see [Bringing your own secrets](#bringing-your-own-secrets).
> But removing a value from `values.yaml` does not remove it from a
> running system: Postgres reads `POSTGRES_PASSWORD` only on initdb
> against an empty volume, so **a database initialised before
> 2026-08-09 is still using `changeme123` no matter what the chart now
> renders.** Rotating it needs the `ALTER ROLE` step
> `cluster/chart-secrets.sh` documents, not just a new Secret.
>
> The same goes for anything else this repo taught you to paste: API
> keys, registry credentials, the metrics token, TLS material. Treat
> every credential that has ever appeared in this repo, its history, or
> its docs as compromised, and issue fresh ones before pointing any of
> this at something you care about.

## What's here

```
cluster/               cluster create/destroy scripts (colima by default, podman optional)
  runtimes/colima.sh    colima --kubernetes runtime path (default, recommended)
  runtimes/podman.sh    k3d-on-podman runtime path (experimental, see below)
  k3d-config.yaml       k3d config used only by the podman path
  install-flux.sh       installs Flux via Helm (`make flux-install`, or automatic via `make cluster-up`)
  install-gateway-api.sh   installs the Gateway API CRDs (`make gateway-api-install`, or automatic via `make cluster-up`)
  postgres-restore.sh, postgres-list-backups.sh   on-demand Postgres backup restore/listing (`make db-restore`/`db-backups-list`)
charts/supply-chain-monitor/   the whole application as ONE Helm chart (see "GitOps (Flux)" below)
  Chart.yaml, values.yaml (namespaced per service: registry.*, clamav.*, postgres.*,
    monitorApi.*, dashboard.*, gateway.*), templates/{registry,clamav,postgres,
    monitor-api,dashboard,gateway}/, files/index.html
k8s/                    what Flux actually reconciles (path: ./k8s) -- no raw per-service
                        manifests anymore, just the namespaces, Flux's own bootstrap
                        self-reference, and two HelmReleases (the app, and Traefik)
  namespace.yaml, traefik-namespace.yaml
  flux-system/          GitRepository + root Kustomization (gotk-sync.yaml), Flux install values.yaml
  sources/              upstream HelmRepository for Traefik's chart (not vendored into charts/)
  releases/             supply-chain-monitor-helmrelease.yaml (the app) + traefik-helmrelease.yaml
services/monitor-api/   the Go API service source + tests (internal/.../*_test.go)
dashboard/index.html    the dashboard itself (source of truth -- charts/supply-chain-monitor/files/index.html is a copy of this)
dashboard/tests/        dashboard test suite (Node + jsdom)
architecture.md    design notes, rationale, roadmap
Makefile                cluster-up/down/destroy, build, deploy, port-forward, test
```

## Prerequisites

Install on your Mac (this runs against your local machine, not a sandbox):

- kubectl
- Go 1.25+ (only if you want to build/run `monitor-api` outside a container)
- **Either** [Colima](https://github.com/abiosoft/colima) (default runtime — `brew install colima docker`)
  **or** [Podman](https://podman.io/) + [k3d](https://k3d.io/#installation) (optional alternate runtime — `brew install podman k3d`)

## Choosing a runtime

Two ways to run the cluster, selected via `SCM_RUNTIME`:

- **`colima` (default)** — `colima start --kubernetes` runs k3s directly
  inside the Colima VM, sharing its image store with `docker build`. No
  image-import step needed. This is the path to use unless you have a
  specific reason not to.
- **`podman`** — runs k3d (k3s-in-container) against Podman's socket
  instead. k3d's own docs mark Podman support **experimental**, and
  there are open macOS-specific bugs (k3d-io/k3d#1388, #1447). Only use
  this if you already have a Podman-based workflow; fall back to colima
  if cluster creation fails outright.

```bash
./cluster/create-cluster.sh                   # colima (default)
SCM_RUNTIME=podman ./cluster/create-cluster.sh  # podman, experimental
```

`make` targets detect the runtime: a running podman machine with no
running colima picks podman, and anything else (both running, neither
running, colima only) falls back to colima. Override whenever the guess
is wrong — `make cluster-up SCM_RUNTIME=podman`, or export it — since a
running VM doesn't prove the k3d cluster was created on it. The scripts
above are unchanged: run directly, they still default to colima.

Getting this wrong used to fail badly rather than loudly. On podman
without the flag, `DOCKER_HOST` was never resolved, so `make build` went
looking for `/var/run/docker.sock` and reported what reads like a broken
Docker install — and the k3d image import was skipped silently, so a
`make deploy` that appeared to succeed would roll out the previous
image.

### Why the image is pinned rather than pushed to `scm-registry`

On the podman/k3d runtime, `make build` follows `k3d image import` with
`cluster/pin-image.sh`, which labels `monitor-api:dev` as **pinned** in
each node's containerd.

That import is the image's *only* copy — nothing pushes it to a
registry, so containerd has nowhere to re-pull it from. Kubelet's image
GC doesn't know that. It frees images once the node filesystem crosses
`--image-gc-high-threshold` (85% by default), and it counts an image as
in-use only if a container **on that node** is using it. So the image
survives on whichever node runs monitor-api and is collected everywhere
else, silently. Nothing fails until a Job — a DB primer, the sweep, a
scan worker — is scheduled onto one of those nodes:

```
Failed to pull image "monitor-api:dev": ... pull access denied,
repository does not exist or may require authorization
```

which reads like a credentials problem and is nothing of the kind. The
DB primers are Helm hooks, so the Helm upgrade then blocks behind the
failing pod for its full 15-minute timeout and the deploy looks hung.

Pushing to the in-cluster `scm-registry` looks like the obvious fix and
isn't. `scm-registry` authenticates through a token realm at
`https://scm-docker-auth.supply-chain-monitor.svc.cluster.local:5001/auth`
— a cluster-DNS name that node-level containerd cannot resolve, behind a
private CA it doesn't trust. Node pulls would need a `registries.yaml`
on every node *and* a node-reachable auth realm, and k3d only writes
`registries.yaml` when a cluster is **created** — meaning destroy and
recreate a cluster holding the live database. Pinning states the actual
invariant ("this image cannot be re-fetched, never collect it") in one
label, with no restart and no cluster surgery.

If a deploy ever does hang on `ImagePullBackOff` for this image, the
recovery is `make build` (re-imports and re-pins), or directly:

```bash
k3d image import docker.io/library/monitor-api:dev -c supply-chain-monitor
./cluster/pin-image.sh
```

Worth watching the node filesystem regardless — image GC firing at all
means the disk is near 85%:

```bash
docker exec k3d-supply-chain-monitor-agent-0 df -h /var/lib/rancher/k3s
podman system df        # dangling build layers are usually the bulk
```

## Quickstart

```bash
make cluster-up       # colima start --kubernetes (or podman, if SCM_RUNTIME=podman); also installs Flux
make chart-secrets     # generates the Postgres password + API key the chart needs (see "Bringing your own secrets" below)
make deploy            # docker build + git push + trigger Flux reconcile + rollout restart
kubectl -n supply-chain-monitor get pods -w   # wait for everything to go Ready
```

`postgres.credentials.password` and `monitorApi.apiKey` are empty by
default in the chart's `values.yaml` — Postgres and monitor-api both
fail to start without `make chart-secrets` run first.

`make cluster-up` also installs Flux (see "GitOps (Flux)" below) —
`SCM_SKIP_FLUX=1 make cluster-up` if you don't want that yet. The whole
application (registry, clamav, postgres, monitor-api, dashboard) is one
Helm chart deployed via Flux now — `make deploy` no longer applies
manifests directly, it pushes to Git and lets Flux do it (see "GitOps
(Flux)"). That means `make deploy` needs this repo to actually be pushed
to a Git remote first — see that section for the one-time setup.

**This setup — a single Helm chart + Flux, path `./k8s` — has been run
end-to-end on a real, multi-node podman/k3d cluster**, repeatedly,
including `make deploy` and `make load-test-clamav` — see
`tech-debt-audit.md`'s Status section for what that testing found
and fixed (a Flux `reconcileStrategy` bug that silently stopped chart
updates from ever reaching the cluster, a Gateway API listener-port
mismatch, an ephemeral-storage eviction under load, among others), all
against the real cluster, not simulated. Colima (the default,
recommended runtime — see "Choosing a runtime" below) hasn't been
separately re-confirmed against this exact chart in the same round of
testing; if you hit something there that doesn't match this doc,
that's the more likely place to look first.

Note: the `clamav` pod downloads its virus definition DB on first boot,
which can take a few minutes before its readiness probe passes.
`monitor-api`'s own pod can take up to ~60s to go Ready on a fresh
`make deploy` too — it retries connecting to `scm-postgres` a dozen
times, 5s apart, since both pods start at once and there's no
guarantee Postgres finishes initializing first (see
`connectStoreWithRetry` in `main.go`, and its own logs via `make logs`
if it's taking longer than that).

Once everything is Ready:

```bash
make port-forward     # in one terminal
make test-artifact    # in another — registers a test image artifact
```

Or skip port-forwarding by publishing the API on purpose
(`monitorApi.service.type=NodePort`; it is ClusterIP by default, so the
whole API is not on every node unless you ask):

- **colima**: `create-cluster.sh` prints a VM address (from `--network-address`) —
  `curl --cacert scm-ca.crt --resolve localhost:30300:<vm-address> https://localhost:30300/healthz`.
- **podman**: k3d's config maps the NodePorts straight to localhost —
  `curl --cacert scm-ca.crt https://localhost:30300/healthz`.

(`make ca-cert` writes `scm-ca.crt`; see [In-cluster TLS for the
API](#in-cluster-tls-for-the-api). With `monitorApi.tls.enabled=false`
it is plain `http://`.)

## Dashboard

`kubectl -n supply-chain-monitor port-forward svc/scm-dashboard 8081:80`
then `http://localhost:8081`, or through the Gateway. It is a static page
(nginx + a ConfigMap, no build step, no framework): an artifact table
(ref, type, status, pipeline stage, CVE/malware counts), a
pipeline-stage strip, a form to register new artifacts, and a per-row
"Details" expando with stage history and full finding lists. It polls
every 10s and has a "Scan" button per row (with `dashboard.allowWrites`).

It calls the API on its **own origin**, at `/dash-api/`. The dashboard's
nginx proxies that to monitor-api server-side, verifies monitor-api's
certificate, and attaches the dashboard's API key itself, so the browser
never holds a key and no CORS is involved. That is also why the API
Service can stay ClusterIP. The "API"/"Key" fields in the page exist
only for pointing one tab at an API elsewhere, with a key of its own.

To edit the dashboard: change `dashboard/index.html`, copy it into the
dashboard chart (Helm's `.Files.Get` can only read files inside the
chart directory, so this is a real second copy, not a symlink —
`make check-dashboard-configmap` catches drift between the two), then
deploy:

```bash
cp dashboard/index.html charts/supply-chain-monitor/files/index.html
make deploy
```

### Auto-configured API address/key

**The dashboard no longer holds an API key at all.** It calls
`/dash-api/` on its own origin; the dashboard's nginx proxies that to
`monitor-api` and attaches `Authorization` **server-side** from the
mounted Secret. The key never reaches a browser.

That closes a real hole: `env.js` is served unauthenticated to anyone
who can reach the dashboard, so writing the key into it published the
only credential this API had — full register/scan/delete authority,
retrievable with a plain `curl .../env.js`. A CI guard now fails the
build if `apiKey` reappears in that file.

`/dash-api` rather than `/api` deliberately: the Gateway already routes
`/api/` straight to `monitor-api` for real API clients, so a dashboard
calling `/api/` would bypass its own proxy when served through the
Gateway. The distinct prefix always lands on the dashboard's nginx, on
both the Gateway path and the direct NodePort.

**Be clear about what this does and does not buy.** The key can no
longer be *extracted and reused elsewhere*, which is the actual fix.
But anyone who can reach the dashboard can still drive the API
*through* it — that is moving the trust boundary to "can you reach the
dashboard", not adding authentication. Per-user auth on the dashboard
is a separate, larger piece of work.

CORS is now an **allowlist** (`monitorApi.corsAllowedOrigins`), empty by
default, meaning same-origin only — no `Access-Control-Allow-Origin`
header is sent at all. It was `*`, which meant any page a
cluster-adjacent user visited could call this API with a key obtained
elsewhere. The dashboard needs no entry, being same-origin.

The dashboard no longer needs anyone to open it and paste an API key
in by hand. `charts/supply-chain-monitor/templates/dashboard/deployment.yaml` runs a small
initContainer before nginx starts that reads `API_KEY` from the same
`scm-monitor-api-auth` Secret the monitor-api chart creates, and writes
it (plus an optional API-address override from the
`scm-dashboard-config` ConfigMap, empty/unset by default) into a
generated `env.js` the page loads automatically. Rotate the key in one
place (`charts/supply-chain-monitor/values.yaml`'s `monitorApi.apiKey`,
or an override in
`k8s/releases/supply-chain-monitor-helmrelease.yaml`'s `spec.values`) and
redeploy — both `monitor-api` and every dashboard pod pick up the new
value, no manual re-entry anywhere. If you ever *do* want the dashboard
to point at a fixed address instead of self-detecting one from
`window.location`, set `dashboard.apiBase` in
`charts/supply-chain-monitor/values.yaml` (or override it in
`k8s/releases/supply-chain-monitor-helmrelease.yaml`) and redeploy. See
architecture.md ("Configuring the dashboard via ConfigMap/Secret
instead of by hand") for the full design and a real bug that was found
and fixed while wiring this up (a ConfigMap name mismatch that left the
dashboard pod unable to mount its own HTML at all).

## Authentication

Every endpoint except `/healthz`, `/readyz` and `/metrics` requires
`Authorization: Bearer <key>` (a kubelet probe can't present one).
The key is sourced from `API_KEY`, which `monitor-api` reads from the
`scm-monitor-api-auth` Secret (rendered from
`charts/supply-chain-monitor/values.yaml`'s `monitorApi.apiKey` by
default) — see "Bringing your own secrets" below before this cluster
is anything but local and throwaway, the same caveat as
`scm-postgres-credentials`. A request with no key, the wrong key, or a
missing `Bearer ` prefix gets a `401`.

```bash
curl -s https://localhost:8080/api/v1/artifacts \
  -H "Authorization: Bearer $API_KEY"
```

That endpoint is paginated: it answers with
`{"total": N, "artifacts": [...]}` where `total` counts everything
matching the filters (not the page), plus `X-Total-Count` and RFC 5988
`Link` headers carrying next/prev. Default page size is 50, the maximum
is 200 (a larger `limit` is a `400`, not a silent clamp), and
`?status=` / `?type=` narrow the set server-side:

```bash
curl -s "https://localhost:8080/api/v1/artifacts?limit=100&offset=100&status=scanned&type=image" \
  -H "Authorization: Bearer $API_KEY"
```

See architecture.md ("Adding API authentication") for why a
single shared key, why the probe endpoints and CORS preflight `OPTIONS` are
exempt, and what's still missing (per-client keys, rotation, rate
limiting).

### TLS at the Gateway

Every request to this API carries a bearer token. Over plain HTTP that
token crosses the network in cleartext — and combined with a shared key
it compounds rather than adds, since one packet capture is then full
fleet access. `gateway.tls.enabled` (**on**) terminates TLS at the
Gateway with a certificate cert-manager issues and **renews**.

The certificate chain is three objects, and the shape is the point:

```
selfSigned Issuer  ->  CA Certificate  ->  CA Issuer  ->  leaf cert
```

The naive version is a single self-signed leaf, which means every client
must trust that exact certificate — and trust it *again* on every
reissue or added hostname. With a CA there is **one** thing to trust, it
stays stable across reissues, and any further certificate this cluster
needs is already trusted by anyone who trusted the CA once. The leaf
rotates on a 90-day schedule with its key (`rotationPolicy: Always`);
the CA does not.

This is a **private** CA. Browsers warn until it is trusted, and it is
not a substitute for a real certificate on anything public. That is the
honest option for a cluster with no public DNS name and no reachable
ACME endpoint — which is why no ACME issuer is offered here rather than
being configured and silently failing.

`gateway.tls.redirectHTTP` (**on**) sends plain HTTP to HTTPS with a
**308**, so a bearer token can't travel unencrypted just because
someone typed the wrong scheme. 308 rather than 301 deliberately: 308
requires the method and body to be preserved, while 301 lets a client
turn a POST into a GET and silently drop the body of a write.

This only affects traffic through the **Gateway**. monitor-api's and the
dashboard's NodePorts (30300/30301, when published; both are ClusterIP
by default) are direct and unaffected.

**`redirectPort` is the port a client dials (30443), not
`listenerPort` (8443).** They mean opposite things: a listener names
Traefik's *internal* EntryPoint, while the redirect goes into a
`Location` header a browser follows and must name an address the
browser can actually reach. Swapping them fails silently both ways —
8443 in the redirect sends visitors to a port nothing listens on, and
30443 on the listener programs no route at all. There are CI guards for
both directions.

Turn the redirect **off** if HTTPS isn't reachable from where your
clients are: it would otherwise send every visitor somewhere they can't
connect, turning a working dashboard into a broken one. Verify HTTPS
first, redirect second.

**The API is routed through the Gateway too** (`gateway.api.enabled`,
on): `/api/`, `/swagger` and `/openapi.yaml` go to `monitor-api`, so the
bearer token is covered by the Gateway's TLS and the dashboard reaches
the API on its **own origin**.

That second part is not cosmetic. The dashboard derives its API address
from `window.location.protocol`, so before this route existed a page
served over HTTPS asked for `https://<host>:30300` — a port speaking
plain HTTP, which fails the TLS handshake outright. Every API call
failed, and enabling the HTTP→HTTPS redirect made that the default way
in. Terminating TLS in front of the dashboard alone encrypted its HTML
and left the token in cleartext, which was the whole thing TLS was
added to fix.

`monitor-api`'s own NodePort (30300) exists only with
`monitorApi.service.type=NodePort`; the default is ClusterIP. Where it is
published it speaks **HTTPS** (next section) from the release's private
CA, as an additional path in, not a replacement.

### In-cluster TLS for the API

`monitorApi.tls.enabled` is **on by default** (since 2026-12-25; S-5's
first slice). monitor-api serves HTTPS on 8080 with a cert-manager
certificate from the chart's private CA (`scm-ca-tls`), and every
in-cluster caller switches scheme with it: the dashboard proxy (verified
with `proxy_ssl_verify on`), both sweep CronJobs, the scan workers'
document upload and download, and the ServiceMonitor. Those hops carry
the dashboard key, the sweep keys and the per-Job scan tokens.

- **The Gateway route keeps working** because the chart also renders a
  `BackendTLSPolicy` (`templates/gateway/backendtlspolicy-api.yaml`).
  Without one, a Gateway talks plaintext to an HTTPS backend: `/api`
  returns 400 (Traefik) or 503 (Envoy Gateway) while every status
  reports healthy. The policy references the CA **Secret**. Gateway API
  calls a Secret reference implementation-specific (ConfigMap is core).
  It is verified on Traefik 3. On another controller, check
  `kubectl -n supply-chain-monitor get backendtlspolicy scm-monitor-api -o yaml`
  for `ResolvedRefs=True`.
- **Host-side callers need the CA.** The certificate names `localhost`
  and `127.0.0.1`, so both `make port-forward` and the NodePort verify:

  ```bash
  make ca-cert                                   # writes ./scm-ca.crt
  export CURL_CA_BUNDLE=$PWD/scm-ca.crt          # curl honours it natively
  curl https://localhost:8080/healthz            # after make port-forward
  ```

  `make test-artifact`, `cluster/rescan-before.sh` and
  `cluster/load-test-clamav.sh` default to `https://localhost:8080`.
- **Needs cert-manager.** The CA exists whenever gateway, registry or
  Postgres TLS is on (all three are by default). On a cluster without
  cert-manager, turn all four off, including
  `monitorApi.tls.enabled=false`. With only the first three off, the
  chart fails to render and its message names this opt-out.

**Upgrading an existing install flips it.** A release that never set
`monitorApi.tls.enabled` goes from HTTP to HTTPS on the next upgrade.
Everything the chart deploys follows automatically. What does not
follow is anything **outside** the chart that calls monitor-api over
`http://`: scripts against the NodePort or a port-forward, a Prometheus
not using the chart's ServiceMonitor, or a CI job. Point those at
`https://` with the CA, or pin `monitorApi.tls.enabled: false` until
they are ready.

**Reaching HTTPS from your host needs two things this chart does not
control:**

1. Traefik must expose its `websecure` entrypoint — done in
   `k8s/releases/traefik-helmrelease.yaml` (NodePort 30443).
2. The k3d cluster must map a host port to it. `cluster/k3d-config.yaml`
   does **not**, and k3d fixes host port mappings at cluster-create
   time, so adding one means editing or recreating the cluster.

Until (2), HTTPS works in-cluster and through `kubectl port-forward`.
The plain-HTTP listener keeps working throughout — enabling TLS cannot
break a cluster that hasn't done the other two steps, which is why both
listeners exist rather than HTTP redirecting to HTTPS. Redirecting is
the right end state once the path works end to end.

**The listener port is 8443, not 30443**, and that distinction has bitten
this project before: a Gateway listener must name Traefik's *internal*
EntryPoint port, not the externally-exposed NodePort. Using the external
port programs no route at all and surfaces as a silent 404. There is a
CI guard that fails the build if the port lands in the NodePort range.

To trust the CA locally:

```bash
kubectl -n supply-chain-monitor get secret scm-ca-tls \
  -o jsonpath='{.data.tls\.crt}' | base64 -d > scm-ca.crt
```

### Alerting

`monitorApi.prometheusRule` ships alert rules for the signals this
service exposes. **Off by default**, like `serviceMonitor` and for the
same reason: `PrometheusRule` is a CRD, so rendering it without
prometheus-operator installed fails the install on an unknown kind.

| alert | fires when |
|---|---|
| `ScmPostgresBackupFailed` | a backup Job failed |
| `ScmPostgresBackupStale` | no successful backup in 36h — catches a **suspended or unscheduled** CronJob, which produces no failed Job to alert on |
| `ScmMonitorApiDown` | Prometheus cannot scrape `/metrics` |
| `ScmServerErrors` | sustained 5xx (this service's fault; 4xx is the caller's and is deliberately not alerted on) |
| `ScmCredentialStuffing` | sustained failed-auth throttling |
| `ScmScansFailing` | more scans failing than succeeding — meaning *every* scanner failed, not scanner flakiness |

**An alert is the second half of a fix, never the first.** The backup
bug that motivated these wrote empty files and **exited 0** for three
days: no alert on job failure could have fired, because the job never
failed. It only became alertable once the job was fixed to fail closed.
Worth remembering before adding an alert anywhere — ask whether the
broken state is one the system actually reports.

The two recovery alerts read `kube_job_status_*` from
kube-state-metrics, which `kube-prometheus-stack` installs. Without it
they evaluate against nothing and stay permanently silent, which looks
exactly like healthy.

`make check-alert-rules` runs `promtool` over the rendered rules, in CI
too. Invalid PromQL makes Prometheus reject the **whole rule file**, so
alerts that look configured never evaluate — and `helm lint` and
`helm template` both pass on it, because to them a rule is a string in
a CRD.

### Registry TLS

`registry.tls.enabled` (**on**) serves scm-registry over HTTPS with a
certificate from the in-cluster private CA, so image pulls — and the
bearer token that authorises them — stop crossing the pod network in
cleartext. `scm-docker-auth`'s token endpoint gets the same treatment,
and the realm URL the registry advertises switches scheme with it.

**In-cluster clients need no configuration**: monitor-api and every
scan-worker Job get the CA mounted and `SSL_CERT_DIR` pointed at it.

**`SSL_CERT_DIR`, not `SSL_CERT_FILE`** — this matters. In Go,
`SSL_CERT_FILE` *replaces* the system trust store, so pointing it at a
private CA makes `oras`/`trivy`/`grype` stop trusting gcr.io, ghcr.io
and docker.io, and every public-image scan fails. `SSL_CERT_DIR` is
additive, so the private CA is trusted **alongside** the public roots.

**Renewal restarts both.** The registry and `scm-docker-auth` read their
certificate only at startup, so each one's liveness probe compares the
certificate it started with to the mounted one, and Kubernetes restarts
the container when they differ. Expect one short restart of each, 30 days
before the old certificate expires. The restart shows up as `Liveness
probe failed` in the pod's events.

**From your own machine** the CA is not trusted, so export it first:

```bash
kubectl -n supply-chain-monitor get secret scm-ca-tls \
  -o jsonpath='{.data.ca\.crt}' | base64 -d > scm-ca.crt
oras ... --ca-file scm-ca.crt
```

Set `registry.tls.enabled: false` (and `monitorApi.fetchPlainHTTP:
"true"`) for a k3d/colima quickstart that would rather push over plain
HTTP than manage a CA on the host.

### Failed-authentication throttling

Repeated wrong keys from one address are throttled: **10 failures, then
1 per second**, answered with `429` and `Retry-After`. A correct key
**never touches this limiter**, so no amount of legitimate traffic can
be slowed by it — authenticated traffic is governed separately by
`monitorApi.rateLimit`.

Not configurable, deliberately: no deployment wants unlimited
credential guessing, and a knob here would only ever be turned the
wrong way.

Two counters on `/metrics` make it visible, because
`scm_http_responses_total` buckets by status *class* — a 401 from
credential guessing and a 404 from a typo are the same number there:

| metric | means |
|---|---|
| `scm_auth_failures_total` | a key was checked and rejected (401) |
| `scm_auth_throttled_total` | refused **before** the key was checked, because that address had already failed too often (429) |

They are **disjoint**. A rising `scm_auth_throttled_total` is the signal
that someone is being slowed down — alert on that rather than on 4xx.

**Callers are identified conditionally**, and the reason is worth
knowing. `X-Forwarded-For` is written by whoever connects, so honouring
it from any peer lets an attacker rotate the header and get a fresh
allowance per request — throttling nobody. Ignoring it entirely is
worse in the other direction: every request through the Gateway arrives
with Traefik's pod IP, all callers share one bucket, and one attacker
locks out everyone behind the ingress.

`monitorApi.trustedProxyCIDRs` (`TRUSTED_PROXY_CIDRS`) resolves it: the
header is believed **only when the direct socket peer is inside a
trusted CIDR**, and otherwise ignored in favour of the address the
caller actually connected from — which cannot be forged without
spoofing TCP.

| socket peer | `X-Forwarded-For` | bucketed on |
|---|---|---|
| trusted CIDR | present | the **rightmost hop that is not itself trusted** |
| trusted CIDR | absent, or a non-address hop reached first | socket address |
| **not** trusted | present (forged) | **socket address**, header ignored |
| any (setting empty) | anything | **socket address**, header ignored |

**Read from the right (S-6, 2026-12-25).** Each proxy *appends* the
address it saw, so the right end of the header is what this
deployment's proxies wrote and the left end is whatever the client sent.
Before S-6 the throttle took the first value. Envoy (the rack's gateway)
passes a client's own `X-Forwarded-For` through and appends to it, so a
client could pick its own bucket per request even through a trusted
proxy. An **empty setting now trusts no proxy** (it used to trust every
peer), and the chart's default **is** empty (it used to inherit the
node CIDRs, all of RFC1918, which made every LAN client a "proxy").
Keying every Gateway caller on the gateway pod is cheap here, because
the throttle only ever sees failed authentications: a valid key is
never throttled. Set `monitorApi.trustedProxyCIDRs` to the gateway's own
pod range only if you want per-client buckets behind it.

**It is still a speed bump, not a security boundary.** What protects
the API is that keys are 32 bytes of entropy compared in constant time;
this makes the cheap attack uneconomic.

What actually protects the API is that keys are 32 bytes of entropy
compared in constant time. This only makes the cheap attack uneconomic.

The bucket map is capped at 10k addresses and evicts least-recently-used
first, because the key space is chosen by strangers and an unbounded map
is a more reliable way to take the process down than guessing keys is. A
*sustained* attacker is never evicted — every attempt refreshes their
entry — while idle ones are dropped.

`monitor-api` also **warns at startup** if `API_KEY` is under 32
characters. A warning rather than a refusal: fataling would brick a
running deployment on upgrade over a key that is weak but working,
turning a security note into an outage.

### Per-client API keys

`monitorApi.apiKey` is a single shared credential. `monitorApi.apiKeys`
adds **named** keys — one per consumer — which is what makes three
otherwise-unanswerable questions answerable:

- **Who made this request.** Every mutation is logged with the client
  that made it: `{"msg":"request","client":"ci-pipeline","method":"POST",...}`.
- **Can I revoke one consumer.** Delete its entry and reconcile. With a
  shared key, revoking anyone re-keys everyone, which is why nobody
  does it.
- **Which consumer is misbehaving.** A client failing repeatedly shows
  up by name, including the rejected status.

Generate them with the desired set of client names:

```bash
API_KEY_NAMES="ci-pipeline,dashboard,kirk-laptop" ./cluster/chart-secrets.sh
```

The generated Secret holds them as `name:key;name:key`. **Semicolons,
not commas** — Flux resolves a `valuesFrom` entry with a `targetPath`
through Helm's `strvals` parser, where a comma is a delimiter, so a
comma-separated value is torn apart before Helm sees it and the
HelmRelease fails to reconcile with `key ... has no value`. That is not
theoretical; it broke a live reconcile. The binary accepts either
separator, so an `API_KEYS` set by hand still works.

`API_KEY_NAMES` is the **desired set**, not an addition to it: a name
present keeps its existing key (adding a consumer never re-keys the
others), and a name absent is dropped — that is how you revoke. Running
the script *without* `API_KEY_NAMES` leaves named keys untouched, so
rotating an unrelated credential can't silently revoke every client.

Two rules worth knowing:

- **The shared `apiKey` stays valid alongside named keys**, as the
  client `default`. Enabling this must never lock out a running
  deployment mid-upgrade. Once every consumer has its own key, set
  `apiKey: ""` to retire the shared one.
- **An entry with an empty key is dropped**, by both the chart and the
  binary. An empty key would match the empty string a caller presents
  with a bare `Bearer `, authenticating every *anonymous* request as
  that client — so removing a consumer would otherwise open the API to
  the world. There is a CI guard and a test on each side.

Only mutations are audited. The dashboard issues several GETs every ten
seconds per open tab, and an audit trail nobody can grep is not an audit
trail — read volume belongs in `/metrics`, where it already is.

#### Scopes

`monitorApi.apiKeyScopes` limits what each named client may do, as
`name=scope|scope;name2=scope` (semicolons and pipes, for the same
`strvals` reason as above):

| Scope | Covers |
|---|---|
| `read` | every GET |
| `register` | `POST /artifacts`, `/artifacts/bulk` |
| `scan` | `POST /artifacts/{id}/scan` — asking for a scan, nothing else |
| `results:write` | submitting results: findings, per-artifact VEX, fleet VEX |
| `stage:write` | `POST /artifacts/{id}/stage` |
| `documents:write` | uploading SBOM/SARIF documents. Replacing an **SBOM** also needs `results:write`: the nightly re-evaluation resolves findings against the stored SBOM, so swapping it is a results-affecting act. Scan-worker uploads use a per-Job token and are unaffected |
| `admin` | implies every scope; required alone for delete, maintainer and risk acceptance |

A denial is **403, not 401** — the credential is valid and identified,
it simply may not do this.

`scan` and `results:write` are separate deliberately. While they were
one scope, "may ask for a rescan" and "may declare a finding suppressed"
were the same permission, so the dashboard key — attached by the
dashboard's nginx proxy to every request it forwards, and reachable by
anyone who can reach the dashboard — could suppress findings across the
whole fleet. `stage:write` is the same reasoning applied to `admin`: a
build pipeline reports which stage an artifact reached without also
being able to delete it or accept its risk.

**Enforcement is default-closed.** A client that authenticates but has
no entry can do nothing — every request answers 403, and it is named in
a startup warning. Adding a consumer means adding its entry. Leaving
`apiKeyScopes` empty disables enforcement altogether, which the binary
refuses to start into when more than one client is configured; set
`monitorApi.apiKeyScopesStrict: false` to accept that deliberately
(a single-consumer install, or a laptop).

Scan workers are not scope-checked. They present a per-Job token rather
than a key — scoped to one artifact and one document kind, single use,
expiring with the Job — so the gate above never applies to them.

### Bringing your own secrets

`postgres.credentials.password` and `monitorApi.apiKey` are **empty**
in the chart's own `values.yaml` — deliberately, so a real value never
sits in plaintext in a committed file. Left empty, Postgres's own
entrypoint refuses to start (it requires a non-empty
`POSTGRES_PASSWORD`) and `monitor-api` refuses to start (`no API key
configured`, satisfied by either `monitorApi.apiKey` or
`monitorApi.apiKeys`) — a fresh `helm install` with truly default values fails
loudly rather than coming up with a known, checked-in password. You
need to supply real values one of two ways:

**Through Flux (this project's actual deployment path):**
`k8s/releases/supply-chain-monitor-helmrelease.yaml`'s `spec.valuesFrom`
sources both from a Secret, `scm-chart-secrets`, in the `flux-system`
namespace (not `supply-chain-monitor` — Flux requires a `valuesFrom`
Secret to live alongside the `HelmRelease` object itself). Create/update
it with:

```bash
make chart-secrets   # first run: generates a strong random value for
                      # anything you don't pass in
                      # POSTGRES_PASSWORD=... API_KEY=... make chart-secrets
                      # rotates just the one(s) you pass — the other is
                      # carried over unchanged from the existing Secret
```

Nothing in this repo ever sees either value — see
`cluster/chart-secrets.sh`, which also prints the extra step Postgres
needs on rotation (an `ALTER ROLE`, since it only reads
`POSTGRES_PASSWORD` on first init against an empty volume — a plain
pod restart against the existing PVC won't pick up a new one).
`monitor-api` and `scm-dashboard` just need a restart, since a
Secret's *content* changing doesn't trigger a rollout on its own, the
same as any other running pod's env vars.

#### Confirming a rotation actually took

```bash
make check-live-secrets                          # current kube context
make check-live-secrets CONTEXT=other-cluster    # any other
```

Run it against **every cluster that has ever had this chart installed** —
a credential is only rotated where it was actually rotated.

**It has been watched to fail** (2026-12-25, on the k3d dev cluster).
`ALTER ROLE monitor_api PASSWORD 'changeme123'` plus the leaked key added
to `monitorApi.apiKeys` turned it into `FAIL` on both checks (exit 1).
Reverting both returned it to `PASS`. To rehearse it yourself, do the same
on a throwaway cluster, then put the real password back with the
`ALTER ROLE` step that `cluster/chart-secrets.sh` prints. Exit codes:
`0` pass, `1` a leaked credential works, `2` inconclusive. Treat `2` as a
failure, not a pass. Each check retries connection-level failures for a
few seconds, because a fresh pod is rejected until the CNI programs its
NetworkPolicy, but it never retries an authentication verdict.

This exists because rotating is not the same as having rotated, and
Postgres has a failure mode that makes the difference invisible. It reads
`POSTGRES_PASSWORD` only on initdb against an empty volume, so updating
the Secret without the `ALTER ROLE` step above leaves the **old password
valid indefinitely** while the Secret, the dashboard, the logs and every
Flux reconcile look completely healthy. Nothing reports a problem,
because from Kubernetes' point of view there isn't one.

The check presents the credentials that were removed from this repo's
`values.yaml` in `aebf6fe` — public in git history since 2026-09-02 — and
requires each to be actively *refused*: a `password authentication
failed` from Postgres, a literal `401` from the API.

It reports three outcomes, not two. **Unreachable is `INCONCLUSIVE`, not a
pass**, and exits non-zero. A check that reads "could not connect" as
"safe" is the same shape as the backup that exited 0 on empty files.

It needs a live cluster, so it is deliberately not part of `make test`.

**Without Flux** (a bare `helm install`/`helm upgrade`, or testing
locally): pass real values directly —
`--set postgres.credentials.password=... --set monitorApi.apiKey=...`,
or a gitignored `-f my-secrets.yaml`.

**Fully external management** (sealed-secrets, an external-secrets
operator, SOPS, or you'd just rather `kubectl create secret` the exact
Secret objects yourself): set `postgres.credentials.existingSecret: true`
and/or `monitorApi.apiKeyExistingSecret: true` instead of either path
above. The chart then skips rendering its own copy of that Secret
entirely — you're expected to have already created one yourself under
the exact name the rest of the chart already expects
(`scm-postgres-credentials` with `POSTGRES_USER`/`POSTGRES_PASSWORD`/
`POSTGRES_DB` keys, `scm-monitor-api-auth` with an `API_KEY` key, both
in the `supply-chain-monitor` namespace this time, not `flux-system` —
this is a different mechanism from `valuesFrom` above, matching
whatever namespace the chart itself deploys into). If the named Secret
doesn't actually exist when a pod that needs it starts, that pod fails
to start (`CreateContainerConfigError`, missing key/Secret) — the
normal, expected Kubernetes failure mode for this pattern, not
something this chart adds extra validation on top of.

The three `dockerAuth.accounts.*.password` values (registry auth) work
the same way as of this change: empty in `values.yaml`, sourced from
`make chart-secrets` (which generates one per account), `--set`/`-f`,
or `dockerAuth.existingSecret: true` if you manage docker_auth's config
and monitor-api's registry credentials yourself.

An account left empty is **omitted from docker_auth's config entirely**
— no user entry, no ACL rule — so it cannot authenticate at all. That
is deliberate and is not the same as rendering an empty password:
piping `""` through Helm's `bcrypt` produces a perfectly valid hash
that *accepts an empty password*, so an unconfigured account would have
become an open one. Leave them all empty and the registry refuses
everyone, which is the right direction for a credential nobody set.

## API

Interactive docs (every route below, plus request/response schemas) are
served by `monitor-api` itself at `/swagger` — no auth required to read
them, same as `/healthz` (the spec is `/openapi.yaml`). This table stays
as a quick-reference summary; `/swagger` is the source of truth for exact
request/response shapes.

| Method | Path                              | Purpose                                   |
|--------|-----------------------------------|--------------------------------------------|
| GET    | `/healthz`                        | liveness — the process only, never the database (a liveness failure kills the pod) |
| GET    | `/readyz`                         | readiness — pings Postgres; 503 when it is unreachable, so the pod leaves the Service instead of serving 500s |
| GET    | `/metrics`                        | Prometheus metrics — process and scan counters only, never fleet data (which is why it needs no key) |
| GET    | `/api/v1/pipeline/stages`         | list configured pipeline stages            |
| GET    | `/api/v1/stats`                   | fleet-wide counts: artifacts by status/type/stage, plus how many carry active findings per bucket — what the dashboard's summary cards read, since `/api/v1/artifacts` is paginated |
| POST   | `/api/v1/artifacts`                | register an artifact `{ref, type}`         |
| POST   | `/api/v1/artifacts/bulk`           | register many artifacts in one request `{artifacts: [{ref, type}, ...]}`, max 500 |
| GET    | `/api/v1/artifacts`                | list tracked artifacts, newest first — paginated (`?limit=50&offset=0`, max 200) with optional `?status=`/`?type=` filters |
| GET    | `/api/v1/artifacts/{id}`           | get one artifact (findings, current stage) |
| DELETE | `/api/v1/artifacts/{id}`           | permanently delete an artifact and everything recorded against it (no undo) |
| POST   | `/api/v1/artifacts/{id}/scan`      | run the scanner appropriate for its type   |
| POST   | `/api/v1/artifacts/{id}/findings`  | record findings an external system already computed `{bucket, findings}` |
| POST   | `/api/v1/artifacts/{id}/vex`       | upload an OpenVEX/CycloneDX-VEX document and suppress the findings it clears |
| POST   | `/api/v1/artifacts/{id}/findings/{findingID}/acceptance` | accept the risk of a finding until a date `{until, reason}` — admin scope; drops it out of counts and policy until it expires |
| DELETE | `/api/v1/artifacts/{id}/findings/{findingID}/acceptance` | revoke a risk acceptance early — admin scope |
| POST   | `/api/v1/artifacts/{id}/stage`     | record a pipeline-stage transition         |
| GET    | `/api/v1/findings?q=...`           | search finding ids/titles ("log4j") — returns matching ids with artifact counts |
| GET    | `/api/v1/findings/{findingID}/artifacts` | every artifact still affected by a given finding ID (e.g. a CVE) |
| GET    | `/api/v1/components?purl=...`      | every artifact whose ingested SBOM lists that component |
| GET    | `/api/v1/components?license=...`   | every artifact containing a component under that exact SPDX identifier |
| GET    | `/api/v1/artifacts/{id}/components/diff` | what changed in this artifact's SBOM between two scans — added, removed, and upgraded packages (optional `?from=&to=`) |

`type` is one of `image`, `file`, `sbom`, `sarif`.

Example flow:

```bash
# a bash array, not a plain string -- keeps "Authorization: Bearer <key>"
# as one argument through expansion instead of being word-split on the
# space (a plain `AUTH='-H Authorization:Bearer\ <key>'` string looks
# like it should work but silently truncates the header at the space
# when $AUTH is expanded unquoted below; use "${AUTH[@]}", quoted, with
# an array instead)
AUTH=(-H "Authorization: Bearer $API_KEY")

# register a container image artifact
curl -s -X POST https://localhost:8080/api/v1/artifacts "${AUTH[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"ref":"alpine:3.19","type":"image"}'
# => {"id":"...", "ref":"alpine:3.19", "type":"image", "status":"registered", ...}

# tell the monitor it just left the "build" stage of your pipeline
curl -s -X POST https://localhost:8080/api/v1/artifacts/<id>/stage "${AUTH[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"stage":"build","note":"CI job #482"}'

# scan it: for type=image this runs Trivy (CVEs) *and* unpacker+ClamAV
# (malware) and merges both into the same artifact
curl -s -X POST https://localhost:8080/api/v1/artifacts/<id>/scan "${AUTH[@]}"

# check results -- cve_findings from trivy, malware_findings from clamav,
# misconfiguration_findings/secret_findings/other_findings from parsed
# SARIF, classified per-result (see "SBOM and SARIF scanning" below)
curl -s https://localhost:8080/api/v1/artifacts/<id> "${AUTH[@]}"

# search findings by id or title when you don't have the exact id
curl -s "${AUTH[@]}" --get --data-urlencode 'q=log4j' https://localhost:8080/api/v1/findings

# find every artifact still affected by a given finding (e.g. after a
# fix ships, confirm nothing registered still carries this CVE)
curl -s https://localhost:8080/api/v1/findings/CVE-2024-1234/artifacts "${AUTH[@]}"
```

### Registering many artifacts at once

`POST /api/v1/artifacts/bulk` takes `{"artifacts": [{"ref":..., "type":...}, ...]}`
and registers every entry in one request, instead of one round trip per
artifact via plain `POST /api/v1/artifacts`. It's best-effort, not
all-or-nothing: one bad entry (missing `ref`, invalid `type`) doesn't
stop the rest of the batch from registering, and the response reports
success/failure per entry. `testdata/bulk-test-images.json` is a ready-
made batch of 95 real image refs spread across six public registries
(public.ecr.aws, quay.io, ghcr.io, registry.k8s.io, mcr.microsoft.com,
gcr.io) for exercising this in one call:

It deliberately contains **no Docker Hub references**: a 100-image burst
exhausts Docker Hub's anonymous pull limit part-way through, and the
resulting 401/429 is classified as `registry_auth_failed` — so a load
test reports failures for perfectly healthy images and two runs are
never comparable. Official images are mirrored at
`public.ecr.aws/docker/library/<name>`; keep new entries off Docker Hub
for the same reason.

```bash
curl -s -X POST https://localhost:8080/api/v1/artifacts/bulk "${AUTH[@]}" \
  -H 'Content-Type: application/json' \
  -d @testdata/bulk-test-images.json
# => {"created":100,"failed":0,"duplicates":0,"results":[{"ref":"alpine:3.19","type":"image","artifact":{...}}, ...]}
```

### Scanning from your own registry instead of Docker Hub

The public registry is the least reliable participant in a scan.
Anonymous Docker Hub pull limits are the most common single cause of a
scan failing here, an upstream tag can move or be deleted under an
artifact you have already assessed, and every re-scan re-downloads the
same gigabytes.

Turn on `monitorApi.mirrorArtifacts.enabled` and registration copies each
artifact into `scm-registry` and points the artifact at the copy, keeping
the ref you registered as `source_ref`:

```bash
curl -s -X POST https://localhost:8080/api/v1/artifacts "${AUTH[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"ref":"ghcr.io/acme/checkout:2.4.1","type":"image"}'
# => {"id":"...",
#     "ref":"scm-registry...:5000/mirror/ghcr.io/acme/checkout:2.4.1",
#     "source_ref":"ghcr.io/acme/checkout:2.4.1", ...}
```

Every scanner reads `ref`, so from then on each scan is a same-cluster
pull of the exact bytes that were registered. `source_ref` is shown in
the dashboard, returned by the API, matched by search, and still counted
as a duplicate if you re-register the original ref.

The copy is verified before the rewrite: the mirrored ref is resolved and
required to have the same digest as the source, because a zero exit from
`oras copy` is not evidence of a usable copy. If anything fails --
registry unreachable, out of disk, push refused -- the artifact simply
keeps its original ref and the next scan tries again.

**Two things to know before turning it on:**

- **Registry disk.** Every artifact is stored in full;
  `registry.persistence.size` is `50Gi` for that reason. Note that on
  k3d's local-path provisioner the PVC is a host directory with no quota,
  so that figure bounds nothing and node disk is the real ceiling --
  watch the node, not the PVC.
- **Bulk registration does not copy inline.** 500 refs in one request
  cannot each wait for a full pull-and-push, so those artifacts keep
  their original ref until their first scan mirrors them -- which the
  `sweep-registered` CronJob already triggers. That same path backfills
  artifacts registered before you turned this on. Those first scans
  still pull from upstream; the copy happens once, after the scan.
- **A second registry credential appears.** Mirroring writes to
  `scm-registry`, and the account monitor-api normally uses is read-only
  -- deliberately, because every scan-worker Job reads those same two
  Secret keys and has no business being able to write to the registry it
  pulls from. Enabling mirroring adds a separate
  `MIRROR_REGISTRY_USERNAME`/`PASSWORD` pair (`scm-writer`) mounted only
  on monitor-api. `cluster/chart-secrets.sh` already generates that
  password; the chart refuses to render without it.

Artifacts you registered before turning this on are backfilled by the
`sweep-registered` CronJob, which gains a pass over scanned artifacts
that have never been mirrored -- paced by `SWEEP_BATCH_SIZE`, so the
fleet drains gradually rather than all at once.

Signature verification keeps running against `source_ref`: cosign
signatures live at a sibling tag that a copy does not bring along, and
the signer signed that identity, not a path in your registry.

### Duplicate registration is caught by content, not by ref string

Both `POST /api/v1/artifacts` and the bulk endpoint above resolve each
`image`/`sbom`/`sarif` ref's real OCI content digest (via `oras manifest
fetch --descriptor`, best-effort -- an unreachable/rate-limited registry
never fails a registration) and check it against every digest already on
record. This catches the same
underlying image registered twice even under two different tags
(`alpine:3.19` and `alpine:latest` resolving to the same digest), not
just an exact repeated ref string.

`POST /api/v1/artifacts` returns `409 Conflict` for a genuine duplicate:

```bash
curl -s -X POST https://localhost:8080/api/v1/artifacts "${AUTH[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"ref":"alpine:latest","type":"image"}'
# => {"error":"an artifact with this digest is already registered", "digest":"sha256:...",
#     "existing_artifact_id":"...", "existing_artifact_ref":"alpine:3.19"}
```

**When a digest can't be resolved, the ref is the fallback key.** An
unresolvable digest is routine, not exceptional — a dead or moved ref, a
rate-limited registry, or a `file`-type path that never had one. Dedup
used to be skipped entirely in that case, so every re-registration
created a *new* artifact: this deployment accumulated 43 duplicate rows
from 5 unresolvable refs across ~9 runs, all with an empty digest. Now a
registration with no resolved digest matches on the exact ref instead.

A resolved digest always wins — it's strictly better evidence, and only
a digest distinguishes "the same image twice" from "a mutable tag whose
content changed". The ref fallback applies *only* when there's no digest
to compare, where there is no evidence of a change either way and
creating an unscannable second row is the worse outcome.

The bulk endpoint treats a duplicate as its own outcome, not a failure --
`duplicates` is a separate counter from `failed`, and a duplicate
entry's `artifact` field still points at the *existing* artifact rather
than being empty, so re-submitting `testdata/bulk-test-images.json` a
second time (e.g. re-running `make load-test-clamav`) still returns a
usable artifact id per ref instead of erroring the whole batch. `file`-
type artifacts using the opt-in local-path convention (see
`looksLikeLocalPath` and "Local filesystem paths as refs") never
attempt digest resolution at all -- there's no registry to check a
filesystem path against.

A bare Docker Hub ref (`nginx:alpine`, `bitnami/redis:7.2.5` -- no
explicit registry host) is qualified with `docker.io/` (and `library/`
for a single-segment official-image name) before being handed to `oras`:
unlike `docker pull`, `oras` never applies that default itself, so
`oras manifest fetch nginx:alpine` parses `nginx` as the registry host
and fails a DNS lookup for it -- every unqualified Docker Hub ref,
deterministically, every time (confirmed live: `oras manifest fetch
bitnami/redis:7.2.5` tried to resolve a registry literally named
`bitnami`). `qualifyDockerHubRef` (`internal/scanner/digest.go`) is the
fix, applied only to digest resolution -- image *scanning* (trivy, via
go-containerregistry) already applies this same default on its own, so
it was never affected.

Registration-time resolution above is one-shot -- a registry that's
rate-limited or briefly unreachable at that moment leaves the digest
empty forever, with no automatic retry. `monitor-api sweep-registered`
(a `CronJob`, `monitorApi.sweep.schedule` -- every 15 minutes by
default) periodically scans up to `monitorApi.sweep.batchSize` (default
5) artifacts still sitting at status `registered`, oldest first; every
scan it triggers also backfills a missing digest if the registry
resolves cleanly this time. Set `monitorApi.sweep.enabled: false` to
turn it off. See architecture.md ("Sweeping registered-but-
unscanned artifacts, and backfilling missing digests") for the full
reasoning.

### Notifications

When a scan introduces **new** findings at or above a severity
threshold, monitor-api can POST an event outbound. Off by default — with
no URL configured nothing is sent, and nothing can fail.

```yaml
monitorApi:
  notifications:
    webhookURL: "https://example.internal/scm-hook"   # generic receiver
    webhookSecret: "..."                              # optional HMAC-SHA256
    slackURL: "https://hooks.slack.com/services/..."  # optional Slack
    minSeverity: "high"                               # critical|high|medium|low
    suppressFirstScan: true                           # default; see below
```

Env equivalents: `NOTIFY_WEBHOOK_URL`, `NOTIFY_WEBHOOK_SECRET`,
`NOTIFY_SLACK_URL`, `NOTIFY_MIN_SEVERITY`,
`NOTIFY_SUPPRESS_FIRST_SCAN`.

The generic webhook payload:

```json
{
  "artifact_id": "8f14e45fceea167a",
  "artifact_ref": "ghcr.io/acme/checkout:2.4.1",
  "severity": "CRITICAL",
  "new_findings": [
    { "id": "CVE-2024-1234", "severity": "CRITICAL", "title": "openssl", "source": "trivy", "status": "open", "first_seen_at": "..." }
  ]
}
```

**"New" means new to this artifact in this scan round.** A re-scan
reporting the same findings is silent, so a nightly sweep doesn't page
about a CVE that has been known for weeks; a finding that was fixed and
came back counts as new again.

**New *components* notify too, on the same destinations.** When an
artifact's SBOM is indexed and contains packages the previous SBOM did
not, the event carries `new_components` instead of `new_findings`, with
no severity:

```json
{
  "artifact_id": "8f14e45fceea167a",
  "artifact_ref": "ghcr.io/acme/checkout:2.4.1",
  "new_components": [
    { "purl": "pkg:npm/left-pad@1.3.0", "name": "left-pad", "version": "1.3.0" }
  ]
}
```

This is the one signal no scanner produces. Trivy and grype answer "is
this component known-bad"; a dependency that arrived in the build
without anyone adding it has no advisory, so it has no severity, no CVE
and no finding — and that is what a compromised build or a swapped
dependency looks like. There is no threshold to set, because there is
no severity to compare.

**Additions only.** A removal is not a risk signal, and a version change
is an ordinary dependency bump that would fire on every base-image
update. And there is nothing to compare on the first SBOM, so a newly
registered artifact is silent without needing `suppressFirstScan` — as
is a re-scan of an unchanged digest, which produces the same inventory.
One case is *not* quiet: a trivy upgrade that changes package detection
reports new components across the fleet for one round.

**An artifact's first ever scan does not notify** —
`suppressFirstScan: true`, the default. Every finding is "new" there
only because nobody had looked before; that's not a change in the
artifact, which is what this signal is for. Without it, switching
notifications on in an existing deployment pages once per
already-registered artifact as the sweep works through the backlog, and
re-registering anything re-pages it.

Set `suppressFirstScan: false` (`NOTIFY_SUPPRESS_FIRST_SCAN=false`)
where the first scan *is* the interesting event — a pipeline that
registers and scans each artifact once at import never gets a second
scan to compare against, so the default would mean it never notifies at
all.

A first scan that *failed* still counts as having looked, so the next
successful scan notifies under either setting. That decision isn't recomputed here — it
reuses the `FirstSeenAt` stamp `MergeFindings` already assigns (see
architecture.md, "Tracking finding lifecycle").

**Severity is compared case-insensitively**, because scanners disagree:
trivy emits `HIGH`, grype emits `High`, ClamAV findings are written
`critical`, and all three land in the same table. A finding a scanner
couldn't rate (`UNKNOWN`, `Negligible`) never satisfies a real threshold
on its own.

**Signing.** With `webhookSecret` set, each request carries
`X-Signature-256: sha256=<hex>` — HMAC-SHA256 over the exact request
body, the same shape GitHub uses, so a receiver written against that
convention verifies it unchanged. Compare with a constant-time helper
(`hmac.Equal`, `crypto.timingSafeEqual`), not `==`.

**Delivery is fire-and-forget.** Each destination gets its own
goroutine with a 30s budget; the generic webhook retries once on a 5xx
or transport error (never on a 4xx — the request itself is wrong).
Failures are logged and dropped. A destination that is down, slow, or
panicking can never fail a scan, change its result, or delay it —
there's a test for each of those.

`webhookSecret` and `slackURL` are templated into their own Secret
(`scm-monitor-api-notify`), not the ConfigMap: the Slack incoming
webhook URL *is* the credential.

### Scanning is asynchronous

`POST /api/v1/artifacts/{id}/scan` returns **202** as soon as the scan
starts and does not wait for it to finish. Poll
`GET /api/v1/artifacts/{id}` (the `Location` header points there) until
`status` leaves `scanning` — it settles on `scanned`, or `failed` if
every scanner failed:

```bash
curl -s -o /dev/null -w '%{http_code} %header{Location}\n' \
  -X POST https://localhost:8080/api/v1/artifacts/$ID/scan \
  -H "Authorization: Bearer $API_KEY"
# 202 /api/v1/artifacts/8f14e45fceea167a

curl -s https://localhost:8080/api/v1/artifacts/$ID \
  -H "Authorization: Bearer $API_KEY" | jq -r .status
# scanning  ... then: scanned
```

The 202 body is the artifact as the scan *started*, so its findings are
the previous scan's — read results from the poll, not from the 202.

This used to block until every scanner finished, which never worked end
to end: the API's `http.Server` sets a 30s write timeout, the deadline
starts when the request headers are read, and a real scan runs
30–330s — so the server tore the connection down before it could answer
and callers saw a dropped connection (`curl` reports `000`) for anything
but the fastest scans. The work always completed server-side; only the
answer was lost.

A scan interrupted by a pod restart leaves its artifact at `scanning`
with nothing left to finish it; the `sweep-registered` CronJob reclaims
those by re-scanning anything stuck there for over 20 minutes.

### Logs and metrics

Logs are **structured JSON on stderr**, one object per line
(`log/slog`). `monitorApi.logLevel` (`LOG_LEVEL`, **info**) sets the
floor — `debug`, `info`, `warn`, `error`; anything unrecognized means
`info` rather than refusing to start.

Fields are named consistently across packages so one identifier finds
everything about it: `artifact_id`, `ref`, `err`, `scanner`, `status`,
`job`, `host`, `count`.

```bash
kubectl logs deploy/monitor-api | jq 'select(.artifact_id == "b4e826f58da2884c")'
kubectl logs deploy/monitor-api | jq 'select(.level == "ERROR")'
```

`monitor-api scan-worker` prints its result JSON to stderr too, and the
parent reads it back out of the Job pod's logs. Keep everything on that
one stream: with two, a log line can land in the middle of a long result.

`GET /metrics` serves Prometheus text-format metrics — responses by
status class, scans started/succeeded/failed, uptime, goroutines, heap.
It needs no API key: it reports *process* state only, never fleet data
(that's `/api/v1/stats`, which does need the key), and it never queries
the database — a scrape endpoint that did would fail exactly when the
database is down.

`monitorApi.metricsToken` puts it behind its own bearer token, which the
ServiceMonitor then presents. It is optional while the API Service is
ClusterIP, and **required once the API is published**: with
`monitorApi.service.type` other than ClusterIP the chart refuses to
render without it (S-6). The Gateway never routes `/metrics`.

Set `monitorApi.serviceMonitor.enabled=true` to have a Prometheus
Operator scrape it. Off by default because `ServiceMonitor` is a CRD:
enabling it without prometheus-operator installed makes the install
fail on an unknown kind.

### Component licenses and the denylist

`ParseSBOMComponents` captures license identifiers from both formats —
CycloneDX `components[].licenses[]` (`license.id`, `license.name`, or an
`expression`) and SPDX `packages[].licenseConcluded`/`licenseDeclared`
— stored comma-joined on each component and shown in the dashboard's
package picker. SPDX's `NOASSERTION`/`NONE` placeholders are dropped, so
empty means "the document said nothing usable", not "unlicensed".

`monitorApi.licenseDenylist` (`LICENSE_DENYLIST`, e.g.
`"AGPL-3.0-only,SSPL-1.0"`) turns a denied license into a
**medium-severity finding in the artifact's "other" bucket**, with the
same open/fixed lifecycle as any scanner finding — it resolves on its
own once the package is removed or relicensed. Empty by default, which
denies nothing.

**Matching is exact per identifier, case-insensitive, never a
substring**, for both the denylist and `?license=`:

- `GPL-3.0-only` does **not** match a component licensed
  `LGPL-3.0-only` — a different license.
- `AGPL-3.0-only` does **not** match the expression
  `MIT OR AGPL-3.0-only`. The `OR` is exactly the permissive escape
  that makes such a package usable, so flagging it would be a false
  positive. Add the whole expression as its own denylist entry to
  refuse those too; expressions are stored verbatim.

The finding ID is `license:<package>` with the **version stripped** —
`license:pkg:npm/foo`, not `license:pkg:npm/foo@1.2.3`. A denylisted
package that bumps version is the same unresolved compliance problem,
so it stays one finding: `FirstSeenAt` says how long you have shipped
it, an accepted VEX exception keeps holding across upgrades (VEX
suppression keys on the finding ID), and the findings list does not
accumulate a dimmed "fixed" row per release for something nobody fixed.
It still resolves normally once the package is removed or relicensed.

Which releases carried the denied license is recorded by
`components_history` instead — per-scan inventory with licenses,
queryable through the diff endpoint.

### SBOM component diffing

Every time an SBOM is indexed for an artifact, its component set is
snapshotted into `components_history` — in the same transaction that
replaces the current inventory, so the two can't disagree. The last 10
snapshots per artifact are kept.

`GET /api/v1/artifacts/{id}/components/diff` compares the two most
recent (or the pair named by `?from=&to=`):

```json
{
  "from": "2026-08-14T10:00:00Z",
  "to": "2026-08-15T10:00:00Z",
  "added":   [{"purl": "pkg:apk/alpine/curl@8.5.0-r0", "name": "curl", "version": "8.5.0-r0"}],
  "removed": [{"purl": "pkg:apk/alpine/apk-tools@2.14.4-r0", "name": "apk-tools", "version": "2.14.4-r0"}],
  "version_changed": [{"purl": "pkg:apk/alpine/openssl@3.1.4-r6", "from": "3.1.4-r5", "to": "3.1.4-r6"}]
}
```

`version_changed` is separate on purpose. **A purl embeds its version**,
so an upgrade changes the purl — a diff keyed on purl alone reports
every upgrade as an unrelated removal plus addition, which is exactly
the change anyone comparing two SBOMs is looking for. Packages are
matched on exact purl first, then by package identity with the version
stripped, so an artifact legitimately shipping two versions of one
library and dropping one reports a removal rather than inventing an
upgrade.

Fewer than two snapshots is a `200` with null `from`/`to` and three
empty lists, not a `404` — an artifact indexed once has genuinely had
nothing change yet. The dashboard's detail view shows this as an "SBOM
changes" section.

The current inventory (`/api/v1/components?purl=`) is still
latest-only: a package that only ever appeared in an old snapshot does
not answer component search.

### Scan freshness

`monitorApi.scanFreshness.warnAfterDays` (**7**, `0` disables) marks an
artifact whose last scan is older than that as **stale** — a `STALE`
badge on the row and detail page, plus a "Not scanned recently" summary
card. `GET /api/v1/stats` carries both the threshold and the count, so
the dashboard gets them in a request it already makes.

`monitorApi.scanFreshness.autoRescan` (**true**) has the sweep CronJob
rescan artifacts whose last scan has aged out, at
`monitorApi.scanFreshness.rescanAfterDays` (**1**). The warning is
**independent** and shows either way — a backlogged or failing
auto-rescan stays visible rather than hiding behind the feature meant to
fix it. Rescans are paced by `sweep.batchSize`, which matters: enabling
it against a fleet that has never been swept finds nearly all of it
stale at once, and those rescans then age out together on the same
future day.

**`rescanAfterDays` and `warnAfterDays` are separate on purpose.** They
answer different questions — how often findings should be re-derived
from a newer vulnerability DB, versus how long before a human should be
told something looks wrong. Sharing one value makes the badge useless at
any aggressive cadence: rescans are paced at `batchSize` per run, so a
full pass over ~100 artifacts takes hours, and most artifacts would sit
past a 1-day threshold most of the time with the dashboard permanently
red while everything worked as designed. `make helm-template` fails if
the two are wired to the same source again. Leave `rescanAfterDays`
unset to inherit `warnAfterDays` (the pre-split behaviour); use
`autoRescan: false` to turn rescanning off, not `0`.

**Why rescanning is on by default:** `scm-trivy-db-refresh` and its
grype counterpart update the vulnerability databases daily, but nothing
re-evaluates already-scanned artifacts against them. With auto-rescan
off, a CVE published today against a package in an image scanned last
month never appears — the refreshed DB is only consulted the next time
something is actually scanned. The DB refresh on its own buys nothing.

Two rules worth knowing, applied identically by the API count and the
dashboard badge so they cannot contradict each other:

- **Never-scanned artifacts are not stale.** They sit at `registered`
  and the sweep already collects them.
- **A failed scan still counts as a scan.** `last_scan_at` is set when a
  scan *completes*, including one that failed — so an artifact failing
  every scan stays "fresh" here, and staleness will never retry it.
  Failures have their own treatment instead, below.

**Failed scans are retried on every sweep run**, regardless of age and
regardless of `autoRescan`. Staleness cannot cover this and never will:
a repeatedly-failing artifact refreshes its own freshness clock, so left
to staleness alone it would be retried exactly never — the opposite of
what it needs. Retries are paced by `sweep.batchSize` like everything
else, and the sweep picks **least-recently-attempted first**, so a
permanently-broken artifact cannot monopolise the batch: once retried it
goes to the back, behind anything that has waited longer, and behind
everything never scanned at all.

They are flagged in two places: a red badge naming the reason on the row
and detail page (`last_scan_failure_reason`), and a **"Failed scans"**
summary card that appears only when the count is non-zero. A permanent
"0 failed" card would be wallpaper; one that appears is an alarm.

An artifact that is genuinely broken — a deleted upstream image, a
permanently unreachable registry — is therefore retried indefinitely at
the sweep interval. That is intentional: it costs one scan slot per
sweep and keeps the failure visible. There is no backoff and no retry
cap; if a fleet accumulates enough dead refs for that to matter, delete
them or let `monitorApi.retention` do it.

### Retention: deleting old artifacts

`monitorApi.retention` runs `monitor-api prune` as a CronJob, deleting
artifacts **nothing has touched** in `days` (default 90), oldest first,
up to `maxPerRun` (500) per run.

**Off by default, and irreversible when on.** Deleting an artifact
takes its findings, stage history, documents and components with it via
`ON DELETE CASCADE` — there is no archive and no undo. Start with
`dryRun: true`, which counts and deletes nothing:

```
{"level":"INFO","msg":"prune: artifacts eligible for deletion","count":2,"retention_days":90,...,"dry_run":true}
{"level":"INFO","msg":"prune: RETENTION_DRY_RUN=true -- nothing deleted"}
```

"Touched" means `updated_at`, not `created_at`. An artifact registered
two years ago that is still being re-scanned or re-staged is in active
use and is **never** eligible, however old it is. The flip side is
real: an image still deployed but never re-registered *will* age out.
If that matters, keep re-registering it (CI already does on every
build) or leave retention off.

Two guards, because the failure mode here is an empty database:

- `RETENTION_DAYS` unset or `0` means **retention is disabled**, not "a
  cutoff of now". The process exits without connecting to Postgres at
  all.
- Below `1` it refuses to run and exits non-zero, so the CronJob shows
  as failed. A value that low is far more likely to be a units mistake
  or an unset variable than a real intent.

A run that hits `maxPerRun` says so (`"capped":true`) and reports what
is left, so a partial prune doesn't read as a finished one.

### Capping how many artifacts can exist

`monitorApi.maxArtifacts` (`MAX_ARTIFACTS`, **0 = unlimited** by
default) bounds the total number of artifacts.

Nothing else does: the bulk endpoint caps *one request* at 500 entries
and the body limits cap bytes per request, but a caller can repeat
either indefinitely — and every artifact costs a row, its findings, its
stage history, and a share of every list the dashboard polls every 10s.

```bash
curl -s -X POST https://localhost:8080/api/v1/artifacts "${AUTH[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"ref":"alpine:3.19","type":"image"}'
# => 403 {"error":"artifact limit reached (500) -- delete artifacts to free
#          capacity, or raise monitorApi.maxArtifacts", "max_artifacts":500}
```

**403, not 429** — a quota is not a rate limit. Retrying doesn't help;
deleting artifacts does, and it frees the quota again. This matches
Kubernetes' own `ResourceQuota` behaviour.

The check is a `COUNT(*)` followed by an insert, not one transaction, so
the bound is **approximate under concurrent registration**: N requests
arriving at once with one slot left can all pass the gate. Overshoot is
bounded by the number of in-flight registrations, which is what a
deployment guardrail needs — but don't read `count > maxArtifacts` after
a burst as a bug.

A **bulk** request fills to the cap and reports the rest per entry, so a
batch that half fits still registers the half that does — the same
best-effort shape that endpoint already uses for bad refs. Duplicates
create nothing and so never consume quota, which keeps re-submitting the
same batch a safe no-op — and for the same reason **single registration
of an existing artifact still answers 409 at the cap**, not 403.

Note the API key is a single shared one, so this bounds the
*deployment*, not a caller: there is no per-client identity to meter.

### Capping concurrent scans

One scan fans out to a scan-worker Job **per registered scanner**, all
running at once — with `cveScanner: "both"` that's three (trivy, grype,
unpacker) — and each extracts the whole image under scan into its own
`/tmp` (512Mi request, 3Gi limit, measured peaks 1.8–2.6Gi). That
per-Job limit stops one Job from filling a node; it does nothing about
fifty scans' worth of Jobs at once, which an unbounded
`POST /api/v1/artifacts/{id}/scan` allowed.

`monitorApi.scanConcurrency` (`SCAN_CONCURRENCY`, **8** in the chart —
so up to ~24 concurrent Jobs at the default `cveScanner`; multiply
before changing it) caps how many scans run at once across the process.
It is bounded by node scratch disk **and by the access mode of the
scanner DB cache PVCs** — see the warning immediately below, which on a
multi-node cluster binds long before disk does. `values.yaml` documents
the disk measurements and what would let you raise it (bigger nodes, or
moving per-Job `/tmp` onto a networked StorageClass such as Ceph RBD).

> **The cap cannot buy concurrency the storage layer will not grant.**
> Every isolated scan-worker Job mounts a shared vulnerability-DB PVC
> (`scm-grype-db-cache`, or `scm-trivy-db-cache` for isolated trivy).
> Those default to `ReadWriteOnce`, which means one **node**, not one
> pod: Jobs scheduled onto the node holding the volume run fine, and
> every Job scheduled anywhere else sits `Pending` with
> `Multi-Attach error for volume "pvc-..."` until
> `activeDeadlineSeconds` (1200s) kills it — at which point it is
> recorded as a **scan failure against an artifact that was never the
> problem**.
>
> Measured on a 3-worker cluster at cap 12: 3 Jobs running on the node
> with the volume, 14 `Pending` on the other two, 84
> `FailedAttachVolume` events, scan p95 **674s** against a median of
> **204s** — the tail is pure queueing. The same corpus and cap on a
> single-node k3d cluster was more than twice as fast.
>
> On any cluster with real CSI storage, set
> `monitorApi.grypeCache.persistence.accessMode` (and
> `monitorApi.trivyCache.persistence.accessMode`) to `ReadWriteMany`.
> The DB is read-only to every scan Job — only the primer Job and the
> refresh CronJob write it — so concurrent mounts across nodes are
> safe.
>
> The default stays `ReadWriteOnce` because `local-path`, the k3d/dev
> default, does not support `ReadWriteMany` at all. It is also why this
> went unnoticed: `local-path` is `hostPath` underneath, with no
> attach/detach controller, so RWO never bites there. The consequence
> was even written down elsewhere in this document — see "Where this
> lives, and why not the trivy cache", which notes that attaching the
> RWO cache to a Deployment would pin every scan-worker Job to one node
> — it just was not carried across to the Jobs themselves.
>
> **Changing it on a running deployment is not a values edit alone.**
> `accessModes` is immutable on a bound PVC, so Helm's pre-upgrade hook
> fails applying the change and Flux rolls back every other change in
> the same commit. Delete the PVC while no scan is running, then let
> the hook recreate it; the primer Job repopulates the DB.
Scanning is asynchronous, so nobody is blocked on the response: a
request arriving with every slot busy is rejected immediately with a
`429` and `Retry-After`, rather than queueing:

Per-scanner caps (`monitorApi.scanConcurrencyPerKind`,
`SCAN_CONCURRENCY_MALCONTENT` and friends) bound one tool independently.
The chart ships `malcontent: 2` because that scanner has OOMKilled at
2Gi–8Gi on ordinary language-runtime images where trivy on the same
image is comfortable — without a per-kind cap the one global number has
to be set for malcontent's worst case and throttles everything else with
it. Unset inherits the global cap; `0` means unlimited for that kind.

Both are **cluster-wide**, not per replica: slots are rows in Postgres,
so two monitor-api pods share one budget. A rejected scan still leaves
the artifact's status untouched and answers `429` with `Retry-After: 10`,
naming which cap refused so an operator knows which knob to turn.

```bash
curl -s -o /dev/null -w '%{http_code} %header{Retry-After}\n' \
  -X POST https://localhost:8080/api/v1/artifacts/$ID/scan \
  -H "Authorization: Bearer $API_KEY"
# 429 10
```

A rejected request leaves the artifact untouched — it is never marked
`scanning`. `0` disables the cap entirely (the binary's own default when
the chart isn't in play). Note that per-key rate limiting
(`RATE_LIMIT_RPS`) also answers `429`; the two are distinguishable by
the error message. `cluster/load-test-clamav.sh` honors `Retry-After`
and reports retries separately, so a load test at `PARALLELISM` above
the cap still measures the scan pipeline rather than the cap.

### Requiring a verified digest at registration

`expected_digest` above is normally optional, and a mismatch refuses the
whole registration (409). `monitorApi.requireDigest` (`REQUIRE_DIGEST`)
is a deployment-wide policy that changes both of those: `expected_digest`
becomes a **required** field on every `POST /api/v1/artifacts` (and every
entry in a bulk request) -- missing it is a 400, before any registry call
happens -- and a mismatch (or an unresolvable ref) no longer refuses
registration. The artifact is still created, just with `"unsafe": true`:

```bash
curl -s -X POST https://localhost:8080/api/v1/artifacts "${AUTH[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"ref":"alpine:3.19","type":"image","expected_digest":"sha256:claimed..."}'
# resolved digest doesn't match "sha256:claimed..." ->
# {"id":"...", "ref":"alpine:3.19", "digest":"sha256:actual...", "unsafe":true, ...}
```

This is deliberately a mark, not a block: refusing every unverifiable
registration outright would be too disruptive to turn on for an existing
pipeline that doesn't yet know about it. The dashboard shows a red
"Unsafe" badge next to the status badge, both in the artifact table and
on the detail page, for anything registered this way. Off by default --
turning it on is a real policy change, not something a deployment should
pick up silently.

### Where an artifact ref may point

A `ref` is caller-supplied, and monitor-api makes outbound requests with
it (digest resolution, `oras pull`, trivy/grype/unpacker) -- so it is
validated before any of that happens, on both `POST /api/v1/artifacts`
and `/artifacts/bulk`, and again in the fetch/resolve code itself so the
scan-worker Jobs are covered too. Refused with a `400`:

- anything carrying a URL scheme (`https://...`, `file://...`) -- an OCI
  ref is `host/repo:tag`, never a URL;
- a host ending in `.svc.cluster.local`;
- a host resolving to a loopback, link-local, RFC1918/IPv6-ULA, or
  unspecified address.

```bash
curl -s -X POST https://localhost:8080/api/v1/artifacts "${AUTH[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"ref":"169.254.169.254/latest/meta-data:1","type":"image"}'
# {"error":"ref host \"169.254.169.254\" resolves to a link-local address -- refused (set REF_HOST_ALLOWLIST to permit it)"}
```

That link-local range is where every major cloud serves instance
credentials, which is the whole point: without this, an artifact ref is
a way to make monitor-api fetch from anything its pod can reach.

`monitorApi.refHostAllowlist` (`REF_HOST_ALLOWLIST`, comma-separated
`host` or `host:port`) exempts hosts you actually do run a registry on.
This chart's own `scm-registry` is already exempt automatically -- it is
both a cluster-DNS name and a `ClusterIP`, so it would otherwise be
refused twice over. A ref whose host doesn't resolve at all is allowed
through, unchanged from before: there is nothing to reach, and
registering an artifact whose registry is temporarily unreachable is
normal here. A ref that is already a filesystem path inside the pod
(the `/path/to/file` convention) makes no outbound request and is left
alone.

### Submitting findings from an external scanner

`/scan` always has monitor-api run one of its own registered scanners
(Trivy, unpacker+ClamAV, ...) against `ref` itself. If a scan already
happened somewhere else -- an external pipeline's own malware scanner,
a SAST tool run in CI -- and you just want to record the result,
`/api/v1/artifacts/{id}/findings` takes the findings directly instead,
with no fetch or re-scan of `ref` involved at all:

```bash
curl -s -X POST https://localhost:8080/api/v1/artifacts/<id>/findings "${AUTH[@]}" \
  -H 'Content-Type: application/json' \
  -d '{
    "bucket": "malware",
    "findings": [
      {"id": "eicar-test-signature", "severity": "critical", "title": "EICAR test file detected", "source": "external-clamav"}
    ]
  }'
```

`bucket` is one of `cve`, `malware`, `misconfiguration`, `secret`,
`other` -- matching `cve_findings`/`malware_findings`/
`misconfiguration_findings`/`secret_findings`/`other_findings` on the
artifact. This call only ever touches the one bucket named, unlike
`/scan` (which re-runs every scanner for the type and touches all
five), so submitting external malware results here won't disturb CVE
findings a real Trivy scan already produced against the same artifact.
An artifact still in `registered` status moves to `scanned` after its
first `/findings` call; an artifact that's already
`scanning`/`scanned`/`failed` keeps its existing status.

An external SAST/IaC/secrets-scanning tool that already produces its
own SARIF report doesn't need to pre-sort its results into these
buckets by hand -- registering the report as a `sarif`-type artifact
and calling `/scan` gets the same classification `/findings` requires
manually, done automatically (see "SBOM and SARIF scanning" below).
`/findings` exists for tools that report in some other format
entirely, or that already know which single bucket their result
belongs in.

### Finding lifecycle: open, new, and fixed

Both `/scan` and `/findings` **merge** each round's report into the
bucket's existing findings rather than replacing it wholesale. Every
finding carries a `status` (`"open"` or `"fixed"`), a `first_seen_at`,
and a `resolved_at` (set once it's fixed):

- A finding reported again keeps its original `first_seen_at` -- it
  doesn't look newly discovered just because a scan re-ran.
- A finding that stops being reported becomes `"fixed"`, with
  `resolved_at` set -- it stays visible (so "what got fixed, and when"
  is answerable), it just isn't currently open anymore.
- A finding reported once, then absent, then reported again (a
  regression) goes back to `"open"` and `resolved_at` clears -- but
  `first_seen_at` still reflects the original discovery date.
- `/scan` only marks anything fixed on a fully clean run -- if any
  registered scanner for the type errored, existing findings are left
  exactly as they were rather than risk a scanner failure looking like
  "everything got fixed." `/findings` always trusts the caller's report
  as complete for the bucket named.

`GET /api/v1/artifacts/{id}` and the dashboard both reflect this: the
count columns and summary cards only count `open` findings (a fixed CVE
doesn't inflate "With CVEs"), and the detail view shows a `Fixed`
badge with how long ago, or a `New` badge for anything discovered on
the most recent update.

### Suppressing findings with VEX

A scanner can tell you a vulnerable component is *present*. It cannot
tell you whether the vulnerable code is reachable in your image, whether
the affected feature is even compiled in, or whether the CVE applies to
your platform at all. Those are human judgements, and without somewhere
to record them the list of findings only grows — until nobody reads it,
which costs more than the CVEs did.

VEX (Vulnerability EXploitability eXchange) is the format for recording
them, and `POST /api/v1/artifacts/{id}/vex` is where it goes. A
suppressed finding is not deleted: it stays on the artifact with its
justification and a badge, out of every count.

**Writing a document.** Both formats are accepted — OpenVEX
(`{"statements": […]}`) and CycloneDX VEX
(`{"vulnerabilities": [{"id": …, "analysis": {"state": …}}]}`) — told
apart by shape rather than by a version string, so a document whose
`@context`/`bomFormat` is missing or misspelled still parses. OpenVEX's
`vulnerability` may be the 0.0.1 bare string or the 0.2.0 object form.

The smallest document this service will act on is two fields:

```json
{ "statements": [ { "vulnerability": "CVE-2024-1234", "status": "not_affected" } ] }
```

A realistic one adds the reason, which is what makes the record worth
keeping. `@context`, `author`, `timestamp` and `version` are all
accepted and ignored here — keep them if you want the document to be
valid OpenVEX for other tools:

```json
{
  "@context": "https://openvex.dev/ns/v0.2.0",
  "author": "security@example.com",
  "statements": [
    {
      "vulnerability": { "name": "CVE-2024-1234" },
      "status": "not_affected",
      "justification": "vulnerable_code_not_in_execute_path"
    }
  ]
}
```

**Uploading it.** From a file, which is what a document checked in next
to a Dockerfile or produced by `vexctl create` looks like:

```bash
curl -s -X POST https://localhost:8080/api/v1/artifacts/<id>/vex "${AUTH[@]}" \
  -H 'Content-Type: application/json' \
  --data-binary @vex.json
```

A file isn't required — the endpoint takes the document as the request
body, so a one-off assessment can go inline, and a generator can pipe
straight in:

```bash
curl -s -X POST https://localhost:8080/api/v1/artifacts/<id>/vex "${AUTH[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"statements":[{"vulnerability":{"name":"CVE-2024-1234"},
       "status":"not_affected","justification":"component_not_present"}]}'

# anything that writes an OpenVEX document to stdout (vexctl, a build
# step, jq) can pipe straight in -- see vexctl's own docs for its flags
vexctl create <args> \
  | curl -s -X POST https://localhost:8080/api/v1/artifacts/<id>/vex "${AUTH[@]}" \
      -H 'Content-Type: application/json' --data-binary @-
```

The response reports how many statements were understood — the one
number that tells you the document said something this service could
read — plus the updated artifact:

```json
{ "status": "applied", "statements": 1, "artifact": { ... } }
```

`"statements": 0` means a document that parsed but asserted nothing
matchable: usually a `vulnerability` field this parser couldn't find an
id in. It's a successful upload that changed nothing, which is worth
being able to see without diffing the artifact.

An artifact holds **one** VEX document: re-uploading replaces the
previous one, so upload the complete current set of statements rather
than a delta. A document that fails to parse is a `400` and leaves
whatever was already applied in place — deliberately unlike an SBOM
upload, which stores the document and only skips the indexing, because
there the parse is a bonus and here it *is* the point.

What each status does:

| VEX status | effect on a matching finding |
|------------|------------------------------|
| `not_affected` (CycloneDX `not_affected`, `false_positive`) | `status` becomes `"not_affected"`, `justification` attached, dropped from every count |
| `fixed` (CycloneDX `resolved`, `resolved_with_pedigree`) | `status` becomes `"fixed"` with `resolved_at` set, same as a scan-detected fix |
| `affected` (CycloneDX `exploitable`) | revokes an earlier `not_affected` on that vulnerability — this is how a wrong assessment is retracted. Nothing otherwise: a reported finding already means "affected" |
| `under_investigation` (`in_triage`) | nothing — "nobody's decided yet" is not a reason to hide a finding, or to un-hide one somebody already assessed |
| anything unrecognized | nothing — a status this parser doesn't know shows the vulnerability rather than hiding it |

**What happens to the finding.** It gains `"status": "not_affected"` and
the `justification` from the statement, and drops out of every count:
the dashboard's summary cards, the per-artifact CVE/malware columns, the
risk spectrum, the tab counts, and search. It stays visible on the
artifact's detail page with a `VEX: not affected` badge (justification in
the tooltip), dimmed the way a fixed finding is — the record of an
assessment is worth as much as the assessment.

Notifications follow the same line: a suppressed finding is not "new and
at or above the threshold", so it never pages anyone.

**You upload once, not per scan.** The suppression is written onto the
finding, so the next scan — which *will* report that CVE again, because
VEX asserts reachability and doesn't change the image — leaves it
suppressed. That matters more than it sounds: if suppression were
re-derived from the document each time, a scan that couldn't read it
would silently reopen work somebody had already assessed.

The document is *also* re-read on every scan and every `/findings`
submission, but only to catch what wasn't there before: a vulnerability
first reported next month lands already suppressed rather than being
open until something merges it.

**Checking it worked**, without trusting a `200`:

```bash
# the finding itself
curl -s "${AUTH[@]}" https://localhost:8080/api/v1/artifacts/<id> \
  | jq '.cve_findings[] | select(.status == "not_affected")
        | {id, status, justification}'
```
```sql
-- or across the fleet, via `make db-shell`
SELECT a.ref, f.finding_id, f.justification
FROM findings f JOIN artifacts a ON a.id = f.artifact_id
WHERE f.status = 'not_affected';
```

**Retracting.** Upload a document that states `affected` for that
vulnerability and it reopens immediately, on the same upload path that
applies one:

```bash
curl -s -X POST https://localhost:8080/api/v1/artifacts/<id>/vex "${AUTH[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"statements":[{"vulnerability":{"name":"CVE-2024-1234"},"status":"affected"}]}'
```

The status goes back to `open` and the justification is cleared with the
suppression it explained. A document that merely *stops mentioning* a
vulnerability retracts nothing — silence isn't an assertion, so removing
a statement leaves the earlier one standing.

Some details worth knowing:

- **`justification` is server-managed.** Only a VEX document can set it;
  `MergeFindings` recomputes it on every write, so a `/findings` caller
  can't attach a reason to a finding nobody assessed. The same is true of
  `status` — `not_affected` cannot be submitted, only asserted.
- **A statement applies to the artifact you uploaded it to, and only
  that one.** OpenVEX `products[]`/`subcomponents` are ignored: the
  document arrived at `/artifacts/{id}/vex`, so the scoping is already
  done. There is no fleet-wide VEX ingestion — the same document has to
  be uploaded per artifact (a loop over
  `/api/v1/findings/{cve}/artifacts` is the practical way to do that).
- **Unrecognized statuses suppress nothing.** A typo or an unfamiliar
  vocabulary leaves the finding exactly as the scan found it. The
  failure direction is showing a real vulnerability, never hiding one.
- **It suppresses findings, not artifacts.** An image whose only CVE is
  suppressed shows 0 CVEs and stays exactly where it was in every other
  view.
- **The document is kept** (document kind `vex`) so a later scan can
  re-read it — but it is deliberately *not* reachable through
  `POST /documents/{kind}`, which stores bytes and would let a document
  land without ever being applied.

### Provenance: was this image signed, and by whom

Every other scanner here answers *what is wrong with this artifact*.
cosign answers *where did it come from* — a question a CVE scanner
cannot ask at all.

```yaml
monitorApi:
  cosign:
    enabled: true
    certIdentityRegexp: "^https://github.com/acme/.*$"
    certOIDCIssuer: "https://token.actions.githubusercontent.com"
    requireAttestation: true   # also demand SLSA provenance
```

**Both identity fields are required.** `cosign verify` with neither only
proves that *somebody* signed the image and that it chains to the trust
root — which anybody can arrange for any image — and it reports that as
a pass. monitor-api refuses to start in that state, and
`make helm-template` catches it before deploy: an artifact list with no
provenance findings must not read as "everything is signed".

Findings land in the **other** bucket with source `cosign`:

| Finding | Severity | Means |
|---|---|---|
| `provenance:unsigned` | high | No valid signature from the required identity |
| `provenance:no-slsa-provenance` | medium | Signed, but no SLSA attestation (`requireAttestation`) |
| `provenance:verification-error` | medium | Could **not find out** — registry unreachable, trust root unusable |

That last row is the important one. cosign exits non-zero both when an
image is genuinely unsigned and when verification could not be
completed, so treating the exit code alone as "unsigned" turns a
registry outage into a false accusation that looks exactly like a true
one. An unrecognised failure is always reported as "could not verify",
never as "unsigned".

#### Seeing that an image *is* verified

A verified image produces **no finding** — one per signed image would
bury the unsigned ones. So the verdict is recorded on the artifact
instead, as `provenance` (with `provenance_checked_at` and
`provenance_trust_root`), and badged in both the list and detail views:

| State | Badge | Means |
|---|---|---|
| `verified` | green **Signed** | Valid signature from the required identity |
| `unsigned` | red **Unsigned** | Checked, and there is no such signature |
| `unverified` | amber **Unverified** | Could **not find out** — registry down, trust root unusable |
| `""` | *(no badge)* | Not checked: cosign is off, or not scanned since it was enabled |

That fourth state is the reason this is a field at all. Without it,
"signed" and "we never looked" both render as nothing, and a blank reads
as an all-clear nobody earned. It shows no badge rather than a grey
"not checked" one, because a badge on every row of every deployment that
never enables cosign is noise forever — the absence is honest precisely
because the other three are explicit.

The badge tooltip names **which** Sigstore reached the verdict. Verified
against the public instance and verified against your own are different
claims.

A later scan with cosign disabled **keeps** the previous verdict rather
than resetting it to not-checked — turning the scanner off should not
silently erase what it found.

An unsigned image is a **finding, not a scan error** — an error would
block fix-detection for the whole bucket and read as a broken scanner,
so the first unsigned image in a fleet would switch provenance checking
off for everything.

#### Public Sigstore, or your own

Leave `trustedRoot` and `tufMirror` empty to verify against the **public**
Sigstore instance. For an on-prem deployment — your own Fulcio, Rekor and
TUF repo — pick one:

```yaml
# 1. A Sigstore TrustedRoot JSON, mounted by the chart.
#    No network at startup, no writable TUF cache.
monitorApi:
  cosign:
    trustedRootSecret: scm-sigstore-root   # key: trusted_root.json

# 2. Or your TUF repository, initialised once at startup.
monitorApi:
  cosign:
    tufMirror: "https://tuf.sigstore.internal"
    tufRoot: "/etc/sigstore/root.json"      # optional bootstrap root
```

```bash
kubectl -n supply-chain-monitor create secret generic scm-sigstore-root \
  --from-file=trusted_root.json=./trusted_root.json
```

**These are cosign v3 mechanisms, and that matters.** v2's
`--fulcio-url`/`--rekor-url` flags were **removed** from `cosign verify` —
checked against the v3.1.3 binary and re-checked on v3.1.7, not assumed. Configuring endpoints
that way would be silently ignored, verification would fall back to the
public root, and it would still report a pass. Every finding names which
Sigstore judged it (`public Sigstore` / `private Sigstore, trusted root …`)
so "unsigned" is never ambiguous between *not signed by us* and *not
signed by anyone the public instance knows*.

#### Verifying one ref by hand

`monitor-api verify-provenance <ref>` runs the configured cosign settings
against a single ref, prints the verdict, the trust root and any finding,
and exits non-zero unless the result is `verified`. It is how you answer
"why does the dashboard say unsigned" without reading Job logs:

```bash
kubectl -n supply-chain-monitor exec deploy/monitor-api -- \
  monitor-api verify-provenance ghcr.io/acme/checkout:2.4.1
```

Run inside the pod it inherits that deployment's real configuration, which
is usually the point — a ref outside `refPrefixes` reports `(not checked)`
rather than a verdict, and that is almost always the explanation.

**CI runs this against its own published image on every push to main.**
Not as a formality: every bug this verification path has had was invisible
to `go test`, because the unit tests drive a stub cosign binary. The real
one needs a writable TUF cache under a read-only root filesystem, and
cosign's `slsaprovenance` shorthand means SLSA **v0.2** while
`actions/attest-build-provenance` emits **v1** — an image with a perfectly
good attestation was reported as having none. Both reached production and
were found by hand there. So `ci.yml` verifies the image it just pushed,
with the binary it just built, under the same read-only rootfs plus
`tmpfs /tmp` the Deployment gives it, and it does **not** pin
`COSIGN_ATTESTATION_TYPE` — the default is what every deployment gets, so
the default is what has to be proven right.

GitHub's own verifier runs first in that job, on purpose: if it fails the
attestation is wrong and this project's code is not implicated, which is
worth knowing before reading a stack trace.

### Which CVEs are actually being exploited

Severity describes how bad exploitation *would* be. It says nothing
about whether anyone is doing it — so a findings list sorted by severity
puts a critical nobody has ever exploited above a medium with a working
exploit in the wild. Two feeds fix that:

- **CISA KEV** — exploitation has been **observed**. A fact, not a
  prediction.
- **FIRST EPSS** — the estimated probability of exploitation in the next
  30 days.

CVE findings carry `known_exploited` and `epss_score`, the dashboard
badges them, and detail tabs sort by **known-exploited → EPSS →
severity**, with the id as a stable tiebreak so the list doesn't
reshuffle between polls.

Slack notifications lead with KEV when there is one:

```
KNOWN EXPLOITED: 2 of 11 new finding(s) on app:1.4 are in CISA's KEV catalog
• CVE-2024-3400 (CRITICAL)  [KNOWN EXPLOITED]  EPSS 94%
```

The feeds are refreshed daily by a CronJob
(`monitorApi.enrichment.refreshSchedule`) running `monitor-api
enrich-refresh`, into Postgres. Both URLs are configurable
(`monitorApi.enrichment.kevFeedURL` / `.epssFeedURL`) so an air-gapped
cluster can mirror them, the same way `trivyDB.repository` works.

**Where this lives, and why not the trivy cache.** The obvious home is
the trivy cache dir the scanners already share. It can't go there:
monitor-api runs with a read-only root filesystem and doesn't mount that
PVC, and the PVC is `ReadWriteOnce` on `local-path` storage, so
attaching it to a long-lived Deployment would pin every scan-worker Job
to monitor-api's node. Postgres is already reachable from both the API
and the refresh Job, already backed up, and shared across replicas. The
cost is roughly 20MB of database (~300k EPSS rows), which flows into the
nightly backup.

**Absence is not a negative.** A CVE with no feed entry and a CVE the
feed was never downloaded for both come back `known_exploited: false`,
`epss_score: 0` — and a red badge that silently never appears reads as
good news. So:

- `enrich-refresh` **exits non-zero** if either feed fails, even when
  the other succeeded and was stored, because the CronJob's exit status
  is the only signal anyone watches.
- It **refuses a feed that parses to zero entries** rather than
  replacing good data with nothing — a mirror serving the wrong file
  would otherwise clear every `known_exploited` flag at once.
- A failed download leaves the *other* feed's data intact, and leaves
  the failed feed's stored copy untouched rather than blanking it.
- Enrichment **never overwrites a CVE the feeds don't know** with
  zeroes, so a scan that ran before the first refresh is filled in by a
  later one rather than permanently stamped "not exploited".

`known_exploited` and `epss_score` are **derived facts about a CVE**,
never trusted from a `POST /findings` caller — the same rule that makes
`MergeFindings` recompute `status` and `justification`. A submitter
asserting `known_exploited: false` about its own findings is claiming
something it has no standing to know, and the direction of that lie is
always "this is fine".

### Gating a pipeline on policy

`GET /api/v1/artifacts/{id}/policy` answers "is this artifact
acceptable" in one call, so a pipeline does not fetch every finding and
re-derive the rules for itself — which is how two pipelines reading the
same artifact end up disagreeing.

Rules come from `monitorApi.policy` (rendered to `POLICY_JSON`):

```yaml
monitorApi:
  policy:
    maxSeverity:
      cve: high        # high passes, critical fails
      malware: none    # no active malware finding at all
    disallowUnsafe: true
    requireSBOM: true
    requireScanWithinDays: 7
    licenseDenylist: true
    requireProvenance: true   # see the warning below before enabling
```

**`requireProvenance` fails three different things, and one of them is
your own configuration.** It passes only `provenance: verified`. It fails
`unsigned` (checked, no signature) and `unverified` (the check could not
complete) — and it fails the empty state, meaning *nothing ever looked*,
just as hard.

That last case is the one to plan for. Only refs matching
`monitorApi.cosign.refPrefixes` are checked at all, so enabling this rule
on a deployment whose prefixes do not cover the fleet fails **every
artifact outside them** on the next evaluation. That is deliberate — a
gate that passes what it never inspected certifies nothing — but it is a
deployment gap rather than a supply-chain one, and the violation detail
says so in those words, so a build log tells you which you are looking at.

Check what you are about to gate before turning it on:

```bash
curl -s -H "Authorization: Bearer $SCM_API_KEY" \
  "https://localhost:8080/api/v1/artifacts?limit=500" \
  | jq -r '.artifacts[] | select(.type=="image") | .provenance // "(never checked)"' \
  | sort | uniq -c | sort -rn
```

Anything but `verified` in that tally is an artifact this rule will fail.

**A `verified` that predates the artifact's last scan also fails.** When no
provenance check runs, a scan deliberately leaves the previous verdict in
place, so that disabling cosign does not erase every answer it ever gave —
right for a field that is displayed, fail-open for one that gates. Without
this, switching cosign off would leave every previously-verified artifact
passing the gate forever, and a scan that updated the digest without
re-verifying would leave a verdict certifying the artifact's *earlier*
content.

So the rule compares `provenance_checked_at` against `last_scan_at`. With
cosign enabled and the ref in scope the two are written in the same update
and move together; they diverge only when a scan ran and verified nothing.
No configuration, and nothing to keep in step. If this violation appears
across the fleet at once, the cause is almost always cosign being disabled
or `refPrefixes` having been narrowed — not anything about the artifacts.

```bash
curl -s -H "Authorization: Bearer $SCM_API_KEY" \
  https://localhost:8080/api/v1/artifacts/$ARTIFACT_ID/policy
```

```json
{
  "pass": false,
  "violations": [
    {
      "rule": "maxSeverity",
      "detail": "cve: critical finding \"OpenSSL buffer overflow\" exceeds the \"high\" this policy allows",
      "finding_id": "CVE-2024-2511"
    }
  ]
}
```

As a build step that fails on a violation and prints why:

```bash
policy=$(curl -sf -H "Authorization: Bearer $SCM_API_KEY" \
  "https://localhost:8080/api/v1/artifacts/$ARTIFACT_ID/policy") || {
    echo "could not reach the policy endpoint" >&2; exit 2; }

if [ "$(printf '%s' "$policy" | jq -r .pass)" != "true" ]; then
  printf '%s' "$policy" | jq -r '.violations[] | "  \(.rule): \(.detail)"' >&2
  exit 1
fi
```

**This endpoint returns 200 even when the policy fails.** That is
deliberate, and it is why the example above uses `curl -sf` for
transport errors and reads `.pass` separately for the verdict. With a
non-2xx for a violation, `curl --fail` could not tell "this artifact
violates the policy" from "the API is down, the id is wrong, or my key
is invalid" — the first must block a release, the others must be
investigated rather than silently treated as a failed gate. Note the
distinct exit codes above: `1` is a real violation, `2` is "I could not
find out".

Three things worth knowing before relying on it:

- **Fixed and VEX-suppressed findings never count.** A critical someone
  has already assessed as `not_affected` does not keep failing builds —
  otherwise assessing it buys nothing and people route around the gate.
  See "Suppressing findings with VEX".
- **A severity this system does not recognize fails rather than
  passes.** Severity ranking maps anything unknown to the bottom, so a
  scanner that starts spelling severities differently would otherwise
  walk straight through every threshold with the gate still green.
- **With no policy configured everything passes**, with an empty
  `violations` list. `monitor-api` refuses to start on a policy that is
  set but invalid — an unknown rule name, bucket, or severity — because
  a typo'd rule that gates nothing is exactly the failure this exists to
  prevent, and startup is the only place it can be caught.

### Searching findings: which images still have this CVE?

Exact ids are the right thing to *answer* with and a poor thing to
*search* with — you remember "log4j" or "that Spring RCE", not
`CVE-2021-44228`. So finding lookup works in the same two steps
component search does:

```bash
# 1. which ids exist, and where's the weight?
curl -s "${AUTH[@]}" --get --data-urlencode 'q=log4j' \
  https://localhost:8080/api/v1/findings
```
```json
{ "total": 2, "findings": [
  { "id": "CVE-2021-44228", "title": "log4j: RCE via JNDI lookup",
    "severity": "critical", "artifacts": 12 },
  { "id": "CVE-2021-45046", "title": "log4j: incomplete fix for CVE-2021-44228",
    "severity": "high", "artifacts": 9 } ] }
```
```bash
# 2. exactly which artifacts are still affected by the one you meant
curl -s "${AUTH[@]}" https://localhost:8080/api/v1/findings/CVE-2021-44228/artifacts
```

`q` matches a substring of the finding id *or* its title,
case-insensitively, so `log4j`, `CVE-2021`, and `jndi` all get there.
Results are distinct ids (not one row per artifact), most widespread
first, capped at 200 with the true total reported alongside. `severity`
is the **worst** recorded for that id across artifacts — a scanner
revising a rating between scans shouldn't let a search rank a critical
as medium.

**Both steps count the same population: findings that are neither fixed
nor VEX-suppressed.** A search promising "12 artifacts" that opens onto
15 would be worse than no count at all, so the exact lookup applies the
same filter — it has always described itself as "still affected", and an
artifact that patched the CVE or formally assessed it as not applying is
not still affected. If you need the historical view ("who *ever* had
this"), query the `findings` table via `make db-shell`; the API answers
the operational question.

The dashboard's second search box is this endpoint: type `log4j`, get
the matching ids with severity and artifact counts, click one to see the
artifacts, with a link back to the other matches. An exact `CVE-…` id
skips the picker.

### SBOM and SARIF scanning

`sbom` and `sarif` artifacts are wired up now too, alongside `image`
and `file`:

- **`sbom`** — `trivy sbom` scans a CycloneDX/SPDX document for known
  CVEs in the components it lists, landing in `cve_findings` same as
  image scans (and sharing the same air-gapped DB-mirror config, see
  above).
- **`sarif`** — a SARIF file already **is** a set of findings (from
  CodeQL, Semgrep, Checkov, Gitleaks, trivy's own `--format sarif`
  output, etc.), so nothing gets re-scanned; the file is parsed
  directly. A single SARIF document can legitimately mix several kinds
  of result at once — trivy's own SARIF output alone can carry both
  CVEs and misconfigurations in the same file — so each result is
  classified individually into `cve_findings`,
  `misconfiguration_findings`, `secret_findings`, or `other_findings`
  (the catch-all for SAST/code-quality/license findings and anything
  else that doesn't fit the more specific buckets), rather than
  lumping every SARIF result into one bucket regardless of what it
  actually is. Classification checks, in order:
  1. The rule's SARIF `name` field against trivy's own convention
     (`OsPackageVulnerability`/`LanguageSpecificPackageVulnerability` →
     cve, `Misconfiguration` → misconfiguration, `Secret` → secret,
     `License` → other) — trusted first since it's the producing tool
     telling us directly what a result is.
  2. A CVE-ID-shaped rule ID (`CVE-YYYY-NNNN`, with or without a
     prefix like `go/`) → cve — tool-agnostic, for scanners besides
     trivy that use CVE numbers as rule IDs.
  3. Keyword matching against the rule's `tags` (e.g. `secret`/
     `credential` → secret, `misconfig`/`iac`/`compliance` →
     misconfiguration, `cve`/`vulnerab` → cve) — SARIF's own spec says
     tags shouldn't be used this way, but in practice most tools don't
     follow that, and tags remain the most common cross-tool signal.
  4. Anything matching none of the above lands in `other_findings`,
     the same place every SARIF result used to land before this
     classification existed — this only ever adds precision, it never
     drops a finding.

### SBOM conformance: CISA 2026 minimum elements

Every image scan generates a CycloneDX SBOM (`trivy convert` of the scan's
own report) and stores it as the artifact's `sbom` document. Before upload,
`scanner.EnrichCycloneDX` adds what trivy leaves out and this service can
truthfully supply. Documents in storage are never rewritten, so an SBOM
generated before this change stays as it was until the next full scan. The
check is `TestEnrichCycloneDX_MeetsCISAMinimumElements`
(`internal/scanner/sbom_cisa_test.go`), run against a real trivy 0.77
document. Status against **CISA's 2026 SBOM minimum elements** (the July
2026 update to the 2021 NTIA list):

| Element | Status | Where it comes from |
|---|---|---|
| Format name and version | met | `bomFormat` / `specVersion` (CycloneDX 1.7) |
| SBOM version / serial number | met | `version`, `serialNumber` (trivy) |
| Timestamp | met | `metadata.timestamp` (trivy) |
| Tool name and version | met | `metadata.tools.components`: trivy (trivy) **and** `supply-chain-monitor@<build sha>` (added) |
| Generation context | met | `metadata.lifecycles: [{phase: post-build}]` (added; every SBOM here is derived from a built image) |
| Component name, version, supplier | met | trivy, per package |
| Machine-processable identifier | met for packages | `purl` per package; trivy's single `operating-system` component carries none |
| Component hash and algorithm | met for packages | `hashes` per package; not on the `operating-system` component |
| License | met where known | `licenses` per package, as the package metadata declares it |
| Dependency relationships / transitive coverage | met as far as trivy sees | `dependencies`; a binary the image doesn't record in a package database is not described (the same reason sbom-mode and image-mode scans differ) |
| SBOM author | **not met** | trivy and this service are recorded as *tools*. No author entity is claimed, because nothing here can truthfully name the organisation responsible for the image |
| SBOM signature | **not met** | the document is stored, not signed. The chart's cosign machinery could sign it as an OCI referrer of the image; not built yet |

Cite it as "conforms to the CISA 2026 SBOM minimum elements except author
and signature" for SBOMs generated after this change. A document uploaded
through `POST .../documents/sbom` is stored exactly as uploaded and is
never enriched.

### Searching by component: which images ship this package?

An SBOM answers "what is in this artifact". Stored as a document, that
answer can only be read one download at a time — which is the wrong
shape for the question people actually turn up with, which is the
inverse: *"we just heard about log4j / that base image / this
transitive Go module — where is it?"*

So every SBOM ingested through
`POST /api/v1/artifacts/{id}/documents/sbom` is also parsed into a
normalized `components` table (purl, name, version, artifact id) indexed
on purl, and `GET /api/v1/components?purl=…` answers across the whole
fleet at once. It's the package-level counterpart to
`GET /api/v1/findings/{findingID}/artifacts`, which answers the same
shape of question about a CVE, and it shares that endpoint's
conventions: the full artifacts rather than bare IDs, newest first, and
an empty array (not a `404`) when nothing ships it.

**Getting SBOMs in.** For `image` artifacts this is already happening:
a scan-worker Job converts the trivy report it just produced into a
CycloneDX SBOM and uploads it (see "Image scanning" above), and that
upload is what triggers indexing. **Scan an image and its components
index themselves** — there is no second tool to run and no extra step.

To index an SBOM produced somewhere else (syft, a build system, a
vendor-supplied document), upload it yourself:

```bash
curl -s -X POST "${AUTH[@]}" \
  -H 'Content-Type: application/vnd.cyclonedx+json' \
  --data-binary @sbom.json \
  https://localhost:8080/api/v1/artifacts/<id>/documents/sbom
```

CycloneDX and SPDX are both read, and in JSON only. They're told apart
by shape (a `components` array vs a `packages` one) rather than by
`bomFormat`/`spdxVersion`, so a hand-assembled document that omits or
misspells those still parses. Nested `components[].components[]` are
walked, which matters for producers like syft that express transitive
dependencies as nesting rather than a flat list.

**Querying it, in two steps.** Nobody knows they want
`pkg:apk/alpine/openssl@3.1.4-r6?arch=x86_64&distro=3.19.1`. They know
`openssl`. So the endpoint answers two questions — search, then answer:

```bash
# 1. which openssl packages actually exist, and where's the weight?
curl -s "${AUTH[@]}" --get --data-urlencode 'q=openssl' \
  https://localhost:8080/api/v1/components
```
```json
{ "total": 3, "packages": [
  { "purl": "pkg:apk/alpine/openssl@3.1.4-r6?arch=x86_64&distro=3.19.1",
    "name": "openssl", "version": "3.1.4-r6", "artifacts": 12 },
  { "purl": "pkg:deb/debian/openssl@3.0.11-1~deb12u2?arch=amd64&distro=debian-12.5",
    "name": "openssl", "version": "3.0.11-1~deb12u2", "artifacts": 4 } ] }
```
```bash
# 2. exactly which artifacts contain the one you meant
curl -s "${AUTH[@]}" \
  --get --data-urlencode 'purl=pkg:apk/alpine/openssl@3.1.4-r6?arch=x86_64&distro=3.19.1' \
  https://localhost:8080/api/v1/components
```

`q` matches a substring of either the package name or the purl,
case-insensitively, so `q=openssl`, `q=OpenSSL` and `q=pkg:apk/alpine/`
all work — and it returns *distinct packages* (one entry per purl, with
the number of artifacts containing it), most widespread first, capped at
200 with the true total always reported. `purl` stays exact, qualifiers
included: the search is forgiving so a person can find the thing, and
the answer is precise so it can be trusted. If both are supplied, `purl`
wins.

`--get --data-urlencode`, not a hand-built query string: a purl contains
`/`, `@`, and frequently a query string of its own
(`?arch=x86_64&distro=3.19.9`), all of which have to arrive
percent-encoded. That's also why these are query parameters rather than
path segments.

The dashboard's component box (above the artifact table) is exactly this
flow: type `openssl`, press Enter, and you get the matching packages
with their artifact counts; click one and the table narrows to the
artifacts containing precisely that purl, with a link back to the other
matches. Pasting a full `pkg:…` purl skips the picker and goes straight
to the artifacts. The status and type filters grey out while a component
search is active — this endpoint takes no filters — and clearing the box
returns to the normal paginated list.

For fleet-wide aggregates the endpoint deliberately doesn't try to
answer ("what is most widespread", "which packages appear in more than
N artifacts"), query the table directly via `make db-shell`:

```sql
-- the packages that would hurt most to have a CVE published against
SELECT purl, count(DISTINCT artifact_id) AS artifacts
FROM components GROUP BY purl ORDER BY artifacts DESC LIMIT 20;

-- everything one artifact contains
SELECT purl FROM components WHERE artifact_id = '<id>' ORDER BY purl;
```

**Finding the exact purl.** `?q=` above is the answer for this most of
the time. The SQL equivalent, if you're already in `make db-shell`:

```sql
SELECT DISTINCT purl FROM components WHERE name = 'openssl' ORDER BY purl;
```

Some details worth knowing:

- **`purl` is matched exactly, qualifiers included.**
  `pkg:apk/alpine/openssl@3.1.4-r5?arch=x86_64` and the same purl
  without `?arch=` are different keys — which is the point: an answer
  that quietly included packages you didn't ask about would be worth
  less than no answer. Use `?q=` (or `q=openssl@3.1` for a
  version-family) when you want the forgiving side; it's the step that
  hands you the exact purl to ask with.
- **Indexing happens on upload.** SBOMs that were already stored before
  this feature existed have no inventory until their next scan re-uploads
  one. To backfill without rescanning anything, replay the documents the
  API already holds — download each stored SBOM and POST it straight
  back, which is idempotent:

  ```bash
  for id in $(curl -s "${AUTH[@]}" 'https://localhost:8080/api/v1/artifacts?limit=200' \
                | jq -r '.artifacts[] | select(.has_sbom) | .id'); do
    curl -s "${AUTH[@]}" "https://localhost:8080/api/v1/artifacts/$id/documents/sbom" -o /tmp/sbom.json
    curl -s -o /dev/null -X POST "${AUTH[@]}" -H 'Content-Type: application/vnd.cyclonedx+json' \
      --data-binary @/tmp/sbom.json "https://localhost:8080/api/v1/artifacts/$id/documents/sbom"
  done
  ```

- **A re-uploaded SBOM replaces the inventory**, exactly as it replaces
  the document itself — so an artifact stops matching a package a
  rebuild removed, rather than matching forever. Upload the complete
  current document, never a delta.
- **A component with no purl is skipped**, since a purl is what this
  query keys on (in practice: the CycloneDX `operating-system` entry).
  A minimal image can legitimately index to zero components — `pause`
  and `busybox` SBOMs list no packages at all, so an empty inventory
  there is the correct answer, not a failure.
- **The artifact an SBOM describes is not a component of itself.**
  CycloneDX keeps it in `metadata.component`, SPDX in `packages[]` with
  `primaryPackagePurpose: CONTAINER` — both are skipped, so searching an
  image's own `pkg:oci/…` purl returns nothing.
- **An SBOM that can't be parsed doesn't fail the upload.** The document
  is stored and downloadable either way; only the inventory is skipped,
  and the reason is logged (`kubectl -n supply-chain-monitor logs
  deployment/monitor-api | grep -i sbom`). A scan worker uploading a
  document treats any non-200 as a scan error, and a component inventory
  is not worth turning a good scan into a failed one.
- **`sbom`-*type artifacts* don't get an inventory** — those are scanned
  from a ref (`trivy sbom`, see above) and never pass through the
  document-upload path. Upload the document itself to index it.
- **Deleting an artifact takes its inventory with it** (`ON DELETE
  CASCADE`), so a deleted image never lingers in a component search.

### Registering `file`/`sbom`/`sarif` artifacts by registry reference

`ref` for `file`, `sbom`, and `sarif` artifacts can now be an OCI
registry reference (to `scm-registry`, same as `image` artifacts) —
`monitor-api` fetches it via `oras pull` before scanning/parsing, so
these three types don't require the artifact to already be sitting on
the pod's filesystem. Push something to scan first (`brew install
oras` if you don't already have it, same as for
`cluster/seed-trivy-db.sh`):

```bash
# push a SARIF file as a single-blob OCI artifact -- scm-registry now
# requires auth (see "Registry authentication" below); scm-writer can
# push, scm-reader can only pull. The password is whatever you
# configured (see "Registry authentication" for how to read it back).
oras push --ca-file scm-ca.crt -u scm-writer -p "$SCM_WRITER_PASSWORD" localhost:30500/scans/app-sarif:1 results.sarif

# register it -- ref is the registry reference, not a local path
curl -s -X POST https://localhost:8080/api/v1/artifacts \
  -H "Authorization: Bearer $API_KEY" \
  -H 'Content-Type: application/json' \
  -d '{"ref":"scm-registry.supply-chain-monitor.svc.cluster.local:5000/scans/app-sarif:1","type":"sarif"}'
```

Anything starting with `/`, `.`, or `~` is treated as a filesystem path
rather than a registry reference — and **is refused by default**, see
"Local filesystem paths as refs" below. Anything else is a registry
reference, fetched plain-HTTP (`FETCH_PLAIN_HTTP` in the ConfigMap) and
authenticated with the credentials in `REGISTRY_USERNAME`/
`REGISTRY_PASSWORD` — see "Registry authentication" below.

#### Local filesystem paths as refs

`ref` used to accept any path the `monitor-api` pod could read, and
`file`/`sarif` artifacts are scanned **in-process** (they have no
isolated scan-worker Job), so that path was opened inside the API pod
itself — the one holding `POSTGRES_PASSWORD` and `API_KEY` in its
environment. `ref: "/proc/self/environ"`, the ServiceAccount token, or
`/dev/zero` streamed to clamd until something gave out were all valid
registrations. They are refused now, at registration and again at open
time.

Two environment variables bring the convention back, and both are
required — either one alone is refused rather than guessed at:

| Variable | Meaning |
| --- | --- |
| `ALLOW_LOCAL_ARTIFACT_PATHS` | `true` opts in. Default `false`: every ref is fetched from a registry. |
| `LOCAL_ARTIFACT_ROOT` | Absolute path to the **one** directory such refs may live under. |

A path must be absolute, must stay inside that root after
`filepath.Clean` **and** after symlink resolution (a symlink inside the
root pointing at `/etc/shadow` is refused), and must be a regular file.
`SARIFScanner` and `ClamAVScanner` re-check this themselves before
opening anything, rather than trusting their caller.

Both are chart values — `monitorApi.localArtifacts.enabled` and
`.root` — alongside `monitorApi.extraVolumes`/`extraVolumeMounts`,
which is how you give the pod the directory to read in the first place:

```yaml
monitorApi:
  localArtifacts:
    enabled: "true"
    root: /artifacts
  extraVolumes:
    - name: artifacts
      persistentVolumeClaim:
        claimName: scm-artifacts
  extraVolumeMounts:
    - name: artifacts
      mountPath: /artifacts
      readOnly: true
```

One caveat: a local path is only reachable by a scanner running
**in-process**. That is always the case for `file` and `sarif`, and for
`sbom`/`image` only under `DISABLE_SCAN_ISOLATION` — an isolated
scan-worker Job runs in its own pod with its own filesystem, which is
why registry refs exist. Nothing new in this release; it has always been
true of the path convention.

### Registry authentication

`scm-registry` requires a Bearer token from `scm-docker-auth`
([cesanta/docker_auth](https://github.com/cesanta/docker_auth)) for
every `/v2/` request — the registry used to be fully open (plain HTTP,
no auth at all), so anyone with network access could push. Three static
accounts, one flat role each (not scoped per-repository — this is a
single shared registry):

| account | role | can |
|---|---|---|
| `scm-reader` | read | pull only |
| `scm-writer` | read-write | pull, push |
| `scm-admin` | admin | pull, push, delete — no restrictions |

`values.yaml` ships **no passwords** for these accounts — see
"Bringing your own secrets" above for where a real one comes from, and
what happens to an account you leave unset (it is omitted, so it cannot
log in at all).

With `make chart-secrets`, one is generated per account. Read one back:

```bash
SCM_WRITER_PASSWORD=$(kubectl get secret scm-chart-secrets -n flux-system \
  -o jsonpath='{.data.registry-writer-password}' | base64 --decode)
```

`docker`/`oras` pick up a token automatically once you've logged in or
passed `-u`/`-p`:

```bash
docker login localhost:30500 -u scm-writer -p "$SCM_WRITER_PASSWORD"   # needs the CA in the daemon's trust store
# or, per-command, no login needed:
oras push --ca-file scm-ca.crt -u scm-writer -p "$SCM_WRITER_PASSWORD" localhost:30500/myapp:1 ./myapp.tar
```

`monitor-api` itself only ever pulls (never pushes) — it authenticates
as `scm-reader` via the `REGISTRY_USERNAME`/`REGISTRY_PASSWORD` env vars
(`registry-credentials-secret.yaml`), forwarded into every isolated
scan-worker Job it creates the same way `SCM_API_KEY` already is.

### Plain-HTTP is scoped to the in-cluster registry

`scm-registry` serves TLS by default (`registry.tls.enabled`), but a
quickstart or k3d cluster can legitimately run it over plain HTTP. Three
settings exist for that:

| Setting | Tool |
|---|---|
| `monitorApi.unpacker.insecure` | `unpacker --insecure` |
| `monitorApi.fetchPlainHTTP` | `oras pull --plain-http` |
| (derived from the same flag) | `GRYPE_REGISTRY_INSECURE_USE_HTTP` |

Each is deployment-wide, and each used to be applied to **every pull the
process made**. So turning on *"my in-cluster registry has no TLS"* also
spoke plain HTTP to `docker.io`, `ghcr.io` and every other public
registry — on the same code path, with nothing in the output saying so.
For `oras pull` that is the worst of the three: `--username` and
`--password` are on the same command line.

They now apply only to:

- the host in `REGISTRY_ADDR` (the chart sets this from
  `monitorApi.registry.service`), and
- anything listed in `monitorApi.refHostAllowlist`, which is already how
  an operator declares *"this host is mine and internal"*

**Everything else keeps TLS regardless of how these are set.** A dev
cluster pulling from a plain-HTTP `scm-registry` no longer means a
downgraded connection to Docker Hub in the same process, so the
quickstart flow needs one switch rather than a trade-off.

Two details worth knowing:

- **All candidate hosts must qualify.** A bare `alpine:3.19` reads both
  as `docker.io/library/alpine` and as a literal first segment; which one
  a given tool dials is exactly the ambiguity that makes guessing unsafe,
  so any doubt keeps TLS.
- **Matching is on the whole host, never a substring.** A host that
  merely contains the registry name —
  `scm-registry.supply-chain-monitor.svc.cluster.local.evil.test` —
  is a different host and gets TLS.

See `services/monitor-api/internal/scanner/insecuretransport.go`.

### Image scanning: CVEs and malware, not just one or the other

A container image is a real filesystem underneath, so it can carry
malware the same way a plain file can — Trivy only checks known
package-level CVEs, it doesn't look at file contents. For `image`
artifacts, `/scan` now runs both:

- **Trivy** — CVE scan against package metadata (as before, but now
  isolated the same way ClamAV's malware scan is — see below).
- **[unpacker](https://github.com/Sifungurux/unpacker) + ClamAV** —
  `unpacker` pulls the image and reconstructs its filesystem into a
  plain directory (oras-go/crane + umoci), then every regular file
  under it is streamed to ClamAV over the same INSTREAM protocol used
  for standalone `file` artifacts.

Both scanners' findings land on the same artifact — `cve_findings` from
Trivy, `malware_findings` from ClamAV — told apart by `Finding.source`,
not by artifact type. Relevant env vars (see
`charts/supply-chain-monitor/values.yaml`'s `monitorApi.unpacker.*`
keys, rendered into the ConfigMap by that chart):
`UNPACKER_INSECURE` (now `false` — `scm-registry` serves TLS; flip it
back alongside `registry.tls.enabled=false`), `UNPACKER_PUBLIC`,
`UNPACKER_MAX_FILE_MB` (skip huge files
when walking the unpacked image, default 100MB).

Files go to ClamAV eight at a time. If any of them could not be checked,
usually because the scan ran out of time, the artifact is marked
`last_scan_incomplete` with "Malware scan incomplete: some files could
not be checked", and whatever was found in the rest is still recorded.
Files over `UNPACKER_MAX_FILE_MB` are skipped on purpose and do not
count; the scan Job's log has the number (`files_skipped`).

**The unpack+malware-scan step runs in its own Kubernetes Job, not
inside `monitor-api`.** `unpacker`/`umoci` parse arbitrary,
potentially-malicious image content — running that in the same
process as the API and its Postgres connection was a bigger blast
radius than it needed to be. Each image scan now spins up a dedicated,
short-lived Job (`monitor-api scan-worker` — the same binary, a
different mode) whose pod has a read-only root filesystem, every Linux
capability dropped, runs as non-root, and has no Kubernetes
ServiceAccount token at all. `monitor-api`'s own ServiceAccount gained
just enough access to create/watch that Job and read its logs — see
`charts/supply-chain-monitor/templates/monitor-api/rbac.yaml` and architecture.md ("Isolating the
unpack+scan step") for exactly what that token can and can't do.
One practical effect: each `/scan` on an image now pays for a pod
being scheduled (usually a few seconds, since the image is normally
already cached) on top of the scan itself.

**Trivy's CVE scan for `image` artifacts runs in its own Job too, the
same way.** `IsolatedTrivyScanner` mirrors the unpack+malware-scan
isolation above almost exactly (same `monitor-api scan-worker` binary,
same hardened pod spec), governed by the same
`DISABLE_SCAN_ISOLATION` flag — there's one on/off switch for
isolation, not two. The one real difference: trivy needs its
vulnerability DB to actually scan anything, and downloading that fresh
inside every scan-worker Job would make every scan slow and
network-dependent. Instead, a shared `PersistentVolumeClaim`
(`scm-trivy-db-cache`) holds a copy of the DB that a dedicated primer
Job downloads at install/upgrade time and a daily `CronJob`
(`scm-trivy-db-refresh`, `charts/supply-chain-monitor/values.yaml`'s
`monitorApi.trivyCache.refreshSchedule`, `0 3 * * *` UTC by default)
keeps current — every scan-worker Job mounts this PVC **read-only** and
never tries to update it itself. This is safe to share across many
concurrent scans because trivy opens its vulnerability DB read-only
internally; see architecture.md ("Isolating Trivy scanning") for
the fuller reasoning, including why trivy's *separate* scan-cache
(a different thing from the DB, and NOT safe to share the same way)
is kept in-memory per Job instead (`--cache-backend memory`) rather
than on that same PVC.

**`sbom` artifacts are scanned in an isolated Job too, the same way.**
`IsolatedTrivyScanner` (`SubCommand: "sbom"`) covers this now, governed
by the same `DISABLE_SCAN_ISOLATION` flag as `image` above — no
separate switch. The one thing this Job has to do that `image`'s
doesn't: an `sbom` artifact's ref may be an OCI registry reference
rather than a path already on disk, and a scan-worker Job's pod can't
see whatever monitor-api's own pod might have already fetched, so it
fetches its own copy first (the same `oras pull`-backed fetch
`FetchingScanner` already does in-process). See architecture.md's
"Scanning pipeline" section for the full reasoning.

### Resizing a scanner DB cache (the `size` value does nothing on an existing install)

> **Before resizing: check whether the volume is full of garbage rather
> than too small.** On 2026-10-07 the grype cache hit "no space left on
> device" at 10Gi — it held ten abandoned `grype-db-download*` staging
> directories totalling ~8GB, against a real database of 2.1GB. grype
> does not remove its temp directory when an update fails, so each
> failure made the next likelier and no size would have been enough.
> Raising 2Gi to 10Gi (#224) bought time and nothing else. The primer and
> the refresh CronJob now sweep those before downloading, but a volume
> that filled before that shipped still needs clearing once:
>
> ```bash
> kubectl -n supply-chain-monitor run scm-cacheclean --rm -i --restart=Never \
>   --image=busybox:1.36 --overrides='{"spec":{"containers":[{"name":"d","image":"busybox:1.36",
>   "command":["sh","-c","df -h /c|tail -1; rm -rf /c/grype-db-download*; df -h /c|tail -1"],
>   "volumeMounts":[{"name":"c","mountPath":"/c"}]}],
>   "volumes":[{"name":"c","persistentVolumeClaim":{"claimName":"scm-grype-db-cache"}}]}}'
> ```
>
> **Why this is worth checking first:** the primer is a Helm
> **pre-upgrade hook**. When it fails the upgrade fails, Flux rolls back,
> and *every unrelated change in the same commit is reverted* — so the
> symptom is not "scans are stale", it is "deploys merge and silently do
> nothing". Confirm with
> `kubectl get helmrelease -n flux-system supply-chain-monitor -o jsonpath='{.status.conditions}'`
> and compare `status.lastAttemptedRevision` against the live
> `status.history[0].chartVersion`.

`monitorApi.grypeCache.persistence.size` and `monitorApi.trivyCache.persistence.size`
apply **only when the PVC is first created.** Changing either on a cluster that
already has the claim renders a new manifest that is never applied, and nothing
reports a problem.

That is not Helm being unhelpful — it follows from how these PVCs are declared.
Both are Helm **hooks**:

```yaml
"helm.sh/hook": pre-install,pre-upgrade
"helm.sh/hook-weight": "-5"
"helm.sh/hook-delete-policy": hook-failed
```

The weight is what makes the claim exist before the primer Job (weight `-4`)
mounts it. The delete policy keeps it on success — which is right, since
deleting it every upgrade would throw away the cache — but it also means an
existing claim is never re-created, and hook resources are not part of the
release's managed manifest, so nothing patches it either. The primer Job uses
`before-hook-creation`, so *it* is recreated and re-run on every upgrade; the
PVC beside it is not.

**The symptom when a cache is too small** is a primer or refresh Job failing
with something that reads like a node problem and is not:

```
unable to update vulnerability database: unable to create db client temp dir:
mkdir /grype-cache/grype-db-download...: no space left on device
```

The resting DB is a few hundred MB; the *download* is a multiple of that,
because the Job writes a temp download directory and extracts alongside it.

This was invisible for as long as the project ran on k3d's `local-path`
provisioner, which hands out a host directory and enforces **no quota at all** —
the declared size meant nothing there and node disk was the real ceiling. On any
real CSI driver the quota is enforced and an undersized value finally says so.

**To actually resize**, change the value in the chart (so fresh installs are
right) *and* patch the live claim:

```bash
kubectl -n supply-chain-monitor patch pvc scm-grype-db-cache \
  -p '{"spec":{"resources":{"requests":{"storage":"10Gi"}}}}'
```

Then check that the volume, not just the request, actually grew — `spec` is what
was asked for, `status.capacity` is what you have:

```bash
kubectl -n supply-chain-monitor get pvc scm-grype-db-cache \
  -o jsonpath='{.spec.resources.requests.storage} / {.status.capacity.storage}{"\n"}'
```

If `spec` grew but `status.capacity` did not, the filesystem has not been
expanded yet and the consumer has to remount — delete the failed primer pod and
let it run again. A `flux reconcile helmrelease supply-chain-monitor -n
flux-system --with-source` re-runs the primer, since that Job is recreated on
every upgrade.

If the StorageClass refuses expansion (`allowVolumeExpansion: false`), delete the
PVC and let the next reconcile's `pre-upgrade` hook recreate it at the new size.
**These hold nothing but a re-downloadable cache**, so that costs a download, not
data — unlike every other PVC in this chart. Expect the delete to block on
finalizers until nothing has it mounted.

### Scan scratch space: node disk or a StorageClass

Every scan Job extracts the image it is scanning to `/tmp`, and that
`/tmp` is an `emptyDir` — which means the **node's own disk**. Measured
extractions reach 2395Mi, so a handful of concurrent scans compete for
the same filesystem as the kubelet, the container images and every other
pod on that node. On this project's own cluster that has already gone
wrong once: a load test filled the disk and evicted `monitor-api` itself.

`monitorApi.scanScratch.storageClass` moves that traffic onto storage:

```yaml
monitorApi:
  scanScratch:
    storageClass: "ceph-rbd"   # or "-" for the cluster default
    size: "3Gi"                # per Job; defaults to 3Gi
```

Each Job then gets a **generic ephemeral volume** — a PVC created from
an inline template when the pod starts and deleted with it. That is an
`emptyDir`'s lifecycle (per-pod, nothing shared between concurrent
scans, nothing to clean up) with a StorageClass's capacity behind it.
Empty (the default) keeps today's `emptyDir`, so nothing changes until
you set it.

**`sbom`-mode Jobs opt out automatically.** They fetch a single JSON
document and scan it — that's why they already carry the much smaller
128Mi/256Mi ephemeral sizing — so giving them a PVC would add
provisioning latency and a volume attach to buy storage they never write
to. Image-mode Jobs, which extract gigabytes, take whatever you
configured. The rule lives next to the sizing rationale it mirrors
(`scratchClassFor` in `internal/scanner/isolated.go`), so the two can't
drift into disagreeing about which modes touch disk.

The mechanism behind that is `"none"`, which any Job can use to opt back
into an `emptyDir` even where a StorageClass is configured
process-wide.

So the setting has three non-default values, and they mean three
different things: a class name, `"-"` for the cluster default, and
`"none"` for an explicit `emptyDir`.

Two more things to know:

- **The chart grants extra RBAC only when you set it.** A pod requesting
  a generic ephemeral volume creates a PVC indirectly, so monitor-api
  needs `create`/`delete` on `persistentvolumeclaims`. That rule is
  rendered only when a `storageClass` is configured — an unused
  permission is one worth not having.
- **The class has to be backed by something other than the node.**
  k3s/k3d ship `local-path`, which provisions from
  `/var/lib/rancher/k3s/storage` *on the node* — setting that moves the
  bytes into a PVC without moving them off the disk they were already
  competing for. Verified end to end against `local-path` (PVC created
  per Job, bound, scan ran, PVC deleted with the pod), which proves the
  plumbing but not the relief. For relief, point it at network or
  attached storage.

This applies to every scan Job — trivy, grype, unpacker+ClamAV and
malcontent alike — not just to one scanner.

### A second malware scanner: malcontent (prototype)

ClamAV answers "is this a *known* threat". It cannot answer "does this
image behave like a compromised package" — and that second question is
the one a supply-chain attack actually trips. `monitorApi.malwareScanner`
adds [malcontent](https://github.com/chainguard-dev/malcontent) alongside
it, the same way `cveScanner` adds Grype alongside Trivy:

```yaml
monitorApi:
  malwareScanner: "both"   # "clamav" (default) | "malcontent" | "both"
  malcontent:
    minRisk: "critical"
```

Both land in `malware_findings`, each finding sourced to the tool that
produced it. malcontent matches YARA rules describing *capabilities*, so
a finding reads "runs atypical busybox programs" or "userland rootkit
designed to hide files" rather than a signature name, keyed on the rule
id (`exec/shell/busybox_exec`) so it stays stable across scans.

**Why `minRisk` defaults to `critical`.** Measured, not guessed: a stock
`alpine:3.19` reports **four HIGH behaviours** — busybox exec patterns, a
`/dev/shm` reference, a route lookup. Nothing about that image is
compromised. At `high` most of a normal fleet grows malware findings and
notifications page on them, so the default sits one notch above and you
lower it deliberately.

**The threshold is applied by monitor-api, not by malcontent.** Its
`--min-risk` flag is still passed, but on a live scan it filters nothing
in `scan` mode: `--min-risk critical`, `high` and `any` all returned
byte-identical output for the same image. `scan` is documented as
returning "findings of the highest severity" and means it literally. So
the floor is enforced on the parsed findings (`scanner.FilterBySeverity`)
— which is the difference between a default that reads like a filter and
one that is one.

Two things worth knowing before enabling it:

- **The scan Job runs Chainguard's image, not monitor-api's.** malcontent
  publishes no release binaries, and the binary in its container is
  glibc-linked — copying it into this project's musl/alpine image builds
  fine and then fails with `missing dynamic library`. So the Job runs
  `cgr.dev/chainguard/malcontent` directly, pinned by digest
  (`monitorApi.malcontent.image`). Nodes need to pull that image once.
- **`DISABLE_SCAN_ISOLATION` can't use it** for the same reason — there
  is no `mal` in the API image. monitor-api says so loudly at startup;
  provide one on `PATH` in a derived image if you need that path.

Nothing to mirror or refresh: malcontent embeds its rules, so there is no
DB cache PVC and no refresh CronJob, and the air-gapped story is simpler
than Trivy's or Grype's. Private-registry pulls are not wired up yet —
public images work today; see `IsolatedMalcontentConfig`'s note.

**What a trial actually measured**, one Job per image on a four-node k3d
cluster, before enabling this anywhere:

| image | limit | result |
|---|---|---|
| `alpine:3.19` | 2Gi | 15s · 4 rules · 0 critical |
| `node-exporter:v1.8.1` | 2Gi | 27s · 1 rule · **1 CRITICAL** |
| `python:3.11-slim` | 2Gi | 25s · 16 rules · 34 HIGH |
| `lambda/python:3.12` | 2Gi | **OOMKilled** |
| `rust:1.79` | 2Gi / 4Gi / 6Gi | **OOMKilled** |
| `rust:1.79` | 8Gi | 119s · peak 6351Mi · 28 rules |
| `playwright:v1.44.0-jammy` | 8Gi | **OOMKilled** |

Two things follow, and both are why `malwareScanner` still defaults to
`clamav`:

- **Memory.** A rust-sized image needs ~6.4GiB — over three times the
  2Gi this shipped with, now raised to 8Gi — and the largest image in
  this fleet needs more than 8GiB. One scan is most of a 15GiB node, and
  `SCAN_CONCURRENCY` applies to every scanner equally, so enabling this
  fleet-wide wants a per-scanner concurrency cap that doesn't exist yet.
- **False positives at the default threshold.** A stock
  `node-exporter:v1.8.1` reports CRITICAL `malware/family/mirai` on
  `/bin/getconf`. At `notify`'s default that pages someone. malcontent's
  `--ignore-rules` is the lever for this, unwired here.

What did hold up: runtime is a non-issue when a scan completes (25–120s),
and five consecutive OOMKills had no effect on anything else in the
cluster — no evictions, no disk growth, other workloads untouched. The
Job isolation does exactly what it exists for, which is what made
measuring this against a live cluster safe in the first place.

### Choosing a CVE scanner: Trivy, Grype, or both

Trivy is the default CVE scanner for `image`/`sbom` artifacts, but
[Grype](https://github.com/anchore/grype) is available as a drop-in
alternative or a second opinion, via `monitorApi.cveScanner` (env
`CVE_SCANNER`):

```yaml
monitorApi:
  cveScanner: "trivy"   # default — exactly today's behavior
  # cveScanner: "grype"  # Grype only
  # cveScanner: "both"   # both, findings merged (see below)
```

Grype gets full parity with Trivy, not a stripped-down add-on: it
scans both `image` and `sbom` artifacts, runs in its own isolated
Kubernetes Job the same way Trivy does (`IsolatedGrypeScanner`
mirrors `IsolatedTrivyScanner`), and keeps its vulnerability DB warm
via its own read-only PVC (`scm-grype-db-cache`) with a primer Job at
install/upgrade time and a daily refresh `CronJob`
(`monitorApi.grypeCache.refreshSchedule`, `0 4 * * *` UTC by
default — staggered an hour after Trivy's own 03:00 refresh so they
don't compete for disk/CPU on a small cluster). None of this
Grype-specific infrastructure runs unless `cveScanner` is `"grype"`
or `"both"`.

**`cveScanner: "both"` doesn't duplicate findings.** When Trivy and
Grype both report the same CVE ID for one scan round, they're merged
into a single finding whose `source` lists every tool that found it
(e.g. `"grype, trivy"`, alphabetically sorted) instead of one
silently overwriting the other — see `CoalesceSameIDSources` in
`internal/artifact/merge.go`.

```bash
curl -s -X POST https://localhost:8080/api/v1/artifacts/<id>/scan -H 'Authorization: Bearer <key>'
curl -s https://localhost:8080/api/v1/artifacts/<id> -H 'Authorization: Bearer <key>' | \
  jq '.cve_findings[] | {id, source}'
# under cveScanner: both, a CVE both tools found: {"id":"CVE-2024-1234","source":"grype, trivy"}
```

**Registry credentials work differently for Grype than for Trivy —
this is already wired up, but worth knowing if you're debugging a
pull failure.** Trivy takes `TRIVY_USERNAME`/`TRIVY_PASSWORD` env vars
directly; Grype's documented `SYFT_REGISTRY_AUTH_*` env vars looked
like the equivalent but turned out not to work at all (confirmed by
inspecting the actual requests it sends — no `Authorization` header
went out no matter how they were set). Grype instead needs a real
`~/.docker/config.json`-shaped file, pointed at via `DOCKER_CONFIG`;
`main.go`'s `writeDockerConfig` already generates one from
`REGISTRY_USERNAME`/`REGISTRY_PASSWORD` for both the malware-scan
unpacker step and Grype, so no extra setup is needed here — see
architecture.md ("Adding Grype as a second CVE scanner") for the
full story. `GRYPE_REGISTRY_INSECURE_USE_HTTP` is set only when
`FETCH_PLAIN_HTTP` is on, so it switches off automatically with
`registry.tls.enabled`.

### When a scanner is OOM-killed

Image content drives scanner memory, so a heavy image can push one
scanner Job past `monitorApi.scanJobResources.memoryLimit`. With
`cveScanner: "both"` the other scanner still succeeds, so the
artifact stays `scanned`. It does **not** read as a clean scan:

- the kill is recorded in `last_scan_errors` as *"Scanner was
  OOM-killed -- findings from it are incomplete"*. monitor-api reads
  the pod's `terminated.reason` and trusts only `OOMKilled`, never a
  bare exit code 137, because a Job killed by its deadline also exits
  137;
- that scanner's buckets are blocked from fix-detection for the round,
  so nothing it would have re-reported is marked fixed;
- if *every* scanner was killed, the artifact is `failed` with
  `last_scan_failure_reason: scan_oom_killed` (dashboard badge
  "OOM-Killed").

Raise the limit, then rescan what was affected.

**Artifacts scanned before the #223 memory fix (2026-09-21)** were
killed without being named: they hold only the generic "crashed"
error, or nothing at all. The status cannot tell you which ones those
are, so rescan everything whose last full scan predates the fix:

```bash
make port-forward   # in another terminal
make ca-cert && export CURL_CA_BUNDLE=$PWD/scm-ca.crt
API_KEY=<key with read+scan> DRY_RUN=1 make rescan-before   # list only
API_KEY=<key with read+scan> make rescan-before
```

`BEFORE=<RFC3339>` moves the cutoff. The script waits out every
`429 + Retry-After`, so it never runs ahead of `SCAN_CONCURRENCY`.
The nightly SBOM re-evaluation does not count as a scan here, because
it never updates `last_scan_at` and cannot recover what an image-mode
scan missed.

### Running monitor-api outside a Kubernetes pod

Isolating the unpack+scan step (above) means `monitor-api` now needs a
real Kubernetes API client to start at all, which normally means a
real ServiceAccount token — a bare `docker run` outside any cluster
doesn't have one, and would otherwise fail immediately. Set
`DISABLE_SCAN_ISOLATION=true` to run it anyway, for quick local
iteration:

```bash
docker run --rm -p 8080:8080 \
  -e API_KEY=dev-key \
  -e POSTGRES_DSN='postgres://monitor_api:test@host.docker.internal:5432/monitor_api?sslmode=disable' \
  -e DISABLE_SCAN_ISOLATION=true \
  monitor-api:dev
```

This is a real, deliberate downgrade, not a free convenience: image
malware scanning *and* image CVE scanning both run in-process again
(like every version of this code before isolation shipped), so a bug
in `unpacker`/`umoci`/`oras-go`/`trivy` parsing a malicious image once
again shares this process's blast radius with the API server and its
Postgres connection. Leave it unset
(the default, `false`) for every real deployment —
`charts/supply-chain-monitor/values.yaml`'s
`monitorApi.disableScanIsolation` already does. See
architecture.md ("Running monitor-api outside a Kubernetes pod")
for the full reasoning.

### Pluggable scanners

Trivy, ClamAV, and the built-in SBOM/SARIF scanners aren't the only
option — `monitorApi.pluggableScanners` in
`charts/supply-chain-monitor/values.yaml` lets you register an
arbitrary command as an *additional* scanner for any artifact type,
alongside (not instead of) the built-in ones.

**This is not the same thing as "a scanner running somewhere else."**
A pluggable scanner is a command *monitor-api itself* execs, in this
cluster, every time `/scan` runs — the "external" in its old name
meant "external to this project's Go code," not "external to this
infrastructure." If what you actually want is to record results a
scanner produced somewhere else entirely — a CI pipeline, a different
cluster, a vendor's SaaS scanner — skip this section and use
`POST /api/v1/artifacts/{id}/findings` instead (see "Submitting
findings from an external scanner" above), which takes a JSON body
over HTTP and never runs anything itself.

```yaml
monitorApi:
  pluggableScanners:
    - name: grype
      artifactTypes: ["image"]
      command: grype-to-findings.sh
      args: ["{{ref}}"]
      category: cve
      timeoutSeconds: 300
```

The command is run as `<command> <args...>`, with every arg containing
the literal substring `{{ref}}` replaced by the actual artifact
ref/local path being scanned. It must print a JSON array of findings
on stdout:

```json
[
  {"id": "CVE-2024-1234", "severity": "high", "title": "...", "source": "grype", "category": "cve"}
]
```

`source` and `category` are both optional per finding — a finding that
omits either falls back to that entry's own `name`/`category`. `source`
becomes `Finding.Source`; `category` picks which bucket the finding
lands in (`cve`, `misconfiguration`, `secret`, or `other` — never
`malware`, since this isn't a signature scanner). This is deliberately
the same low-level contract `POST /api/v1/artifacts/{id}/findings`
findings already use, just delivered by running a command instead of
an HTTP call.

**monitor-api never needs to understand your scanner's own output
format** — it understands exactly one JSON shape, and the `command`
you point it at is responsible for producing that shape, however it
gets there. In practice `command` is almost always a small wrapper
script, not the third-party scanner binary directly, since tools like
Grype/OSV-Scanner/Syft don't natively emit this exact schema. A
minimal Grype example (`grype-to-findings.sh`, needs `jq`):

```bash
#!/bin/sh
set -eu
grype "$1" -o json | jq '[.matches[] | {
  id: .vulnerability.id,
  severity: (.vulnerability.severity | ascii_downcase),
  title: .vulnerability.description,
  source: "grype",
  category: "cve"
}]'
```

**The scanner binary itself has to actually be in the image.** This
project's own `Dockerfile` can't bake in every possible third-party
scanner on the chance someone configures one — build a derived image
instead:

```dockerfile
FROM monitor-api:dev
# The base image ends with USER 65534, so any build step that writes
# outside /tmp needs root back for the duration -- and must hand it
# back, or the derived image runs as root in a cluster whose manifests
# all expect 65534. Without this you get "Unable to lock database:
# Permission denied" from apk, or a permission error from COPY targets.
USER root
# curl is installed here because the base image deliberately ships
# without it (it lives in the Dockerfile's `tools` stage only). busybox
# wget is present and looks like it would do, but it fails on GitHub
# release URLs specifically -- those redirect to
# objects.githubusercontent.com, and it gives up with "error getting
# response: Resource temporarily unavailable".
RUN apk add --no-cache curl jq

# Pin the version AND verify a checksum, the way this project's own
# Dockerfile installs its tools. `curl ... | sh` from a project's main
# branch runs whatever that file says on the day you happen to build,
# which is precisely the class of thing a supply-chain scanner exists to
# catch. SCANNER_SHA256 comes from the release's own checksums.txt.
ARG SCANNER_VERSION=1.2.3
ARG SCANNER_SHA256=""
RUN curl -fsSL -o /tmp/scanner.tar.gz \
      "https://example.com/scanner/releases/download/v${SCANNER_VERSION}/scanner_linux_amd64.tar.gz" \
    && echo "${SCANNER_SHA256}  /tmp/scanner.tar.gz" | sha256sum -c - \
    && tar -xzf /tmp/scanner.tar.gz -C /usr/local/bin scanner \
    && rm -f /tmp/scanner.tar.gz

COPY grype-to-findings.sh /usr/local/bin/grype-to-findings.sh
RUN chmod +x /usr/local/bin/grype-to-findings.sh
USER 65534:65534
```

...then point `monitorApi.image.repository`/`tag` (and, if scanning
runs isolated in scan-worker Jobs, the same image is used automatically
since `SCAN_WORKER_IMAGE` defaults to it — see `monitorApi.scanWorkerImage`)
at your derived image.

Registration is additive per artifact type — adding a pluggable
scanner against `image` doesn't remove trivy or the malware scan, the
same way `image` already runs both today. `file`/`sbom`/`sarif`
registrations automatically get the same registry-fetch treatment
(`ref` may be an OCI reference, not a local path) the built-in
scanners for those types already get; `image` registrations receive
the raw ref, since an image/CVE scanner is expected to resolve it
itself, same as trivy. See architecture.md ("Pluggable scanners")
for the full design.

### Rate limiting

`monitorApi.rateLimit` in `charts/supply-chain-monitor/values.yaml`
throttles requests per API key, so one misbehaving or compromised
caller can't overwhelm the scan pipeline or database:

```yaml
monitorApi:
  rateLimit:
    requestsPerSecond: 20
    burst: 40
```

`requestsPerSecond: 0` (the default) disables it entirely. `/healthz`
is always exempt, so liveness/readiness probes are never affected.
Since every caller currently shares one `API_KEY` (see "Authentication"
below), this is effectively one global limit rather than per-client
until per-client keys exist — see architecture.md ("Fixed: nothing
throttled request volume per API key").

### Scaling ClamAV

`clamav.autoscaling` in `charts/supply-chain-monitor/values.yaml`
(enabled by default) puts a `HorizontalPodAutoscaler` in front of
`scm-clamav` — it scales the Deployment between `minReplicas` (2) and
`maxReplicas` (10) on CPU utilization (target `70%`), since clamd
scanning is CPU-bound and each pod freshclams its own DB independently
(no shared storage), so adding pods scales cleanly with no other
change needed. A `topologySpreadConstraint` on the Deployment
(`preferred`, not `required`, so it's a no-op on a single-node cluster)
spreads replicas across nodes rather than letting the scheduler stack
them all on one, so scaling up on a multi-node cluster actually buys
you separate nodes' worth of CPU, not just separate pods competing for
the same node.

Each scan sends every file to the replica with the fewest of that scan's
files in progress, through the headless Service `scm-clamav-headless`,
and looks the replicas up again every 10 seconds so new ones are used
mid-scan. The plain `scm-clamav` Service picks a replica at random, which
let files pile up on one busy replica while the others were half idle.

**This needs a `metrics-server`** (the `metrics.k8s.io` API) in the
target cluster to actually act on — without one the HPA object still
creates fine, it just can't read CPU metrics and never scales. If the
target cluster doesn't have one, or its node pool can't itself grow to
give the HPA somewhere to schedule new pods, set
`clamav.autoscaling.enabled: false` to fall back to a fixed
`clamav.replicas` (default `2`, matching `minReplicas` so turning
autoscaling off holds the count steady rather than jumping) instead —
raise that manually if scans
start queuing behind clamd connections faster than one instance keeps
up.

**Scaling up is bounded by node disk, not just CPU.** Every replica
freshclams its own virus DB into its own writable layer — measured
168Mi steady-state, ~260Mi mid-update — so `clamav.resources` declares
`ephemeral-storage` at `512Mi`, request *and* limit.

That declaration is what keeps autoscaling from evicting itself, and the
mechanism is eviction ranking rather than scheduler placement: under node
`DiskPressure` the kubelet kills pods by how far their disk usage exceeds
their **request**, worst first. Undeclared, ClamAV's whole 168Mi counted
as over-request and it went to the front of that queue — so the first
scale-up to `maxReplicas` evicted most of the new pods *and* some
already-healthy ones, while the actual disk hogs (concurrent scan-worker
Jobs, `2048Mi` limit each) survived. Setting request to cover real peak
keeps these pods under their request and out of the queue; keeping limit
equal to request stops a pod growing back over it.

**Every long-lived component declares `ephemeral-storage` for this
reason**, not just ClamAV — `postgres`, `registry`, `dashboard`,
`docker-auth`, `monitor-api`. Protecting only one component doesn't fix
the problem, it just moves the target: the first run after ClamAV was
given a request evicted **Postgres** instead, and losing the database
took down 99 of 100 scans in that run. A pod with a PVC is not exempt —
eviction ranking looks at the pod's ephemeral usage, not where its real
data lives. If you add a component to this chart, give it an
`ephemeral-storage` request or it becomes the new easiest victim.

**Verify your cluster's disk accounting is real before trusting
`maxReplicas`.** On the local k3d path the four "nodes" are containers
sharing one filesystem, so each reports ~37GiB allocatable
ephemeral-storage while the cluster physically has ~40GiB total — a 4×
overcommit the scheduler cannot see. Autoscaling to 10 replicas is fine
against ClamAV's own footprint (10 × 512Mi = 5GiB), but it shares that
one real disk with every concurrent scan-worker Job, which is what
tipped it into `DiskPressure` under a `PARALLELISM=30` load test. If
ClamAV pods evict or sit `Pending` at high load, the cluster is out of
real room: give the nodes more disk, or lower `maxReplicas` to what it
can actually host.

**Testing this for real, at scale**, needs two things the default local
setup doesn't give you on its own:

1. **A multi-node cluster.** The default runtime, Colima
   (`cluster/create-cluster.sh`), runs k3s inside a single VM — one
   node, no matter how many replicas the HPA asks for. For an actual
   multi-node cluster, use the podman/k3d path with `SCM_K3D_AGENTS` set
   (see `cluster/k3d-config.yaml`):
   ```bash
   SCM_RUNTIME=podman SCM_K3D_AGENTS=3 ./cluster/create-cluster.sh
   ```
2. **Real concurrent scan load.** `cluster/load-test-clamav.sh` (`make
   load-test-clamav`) bulk-registers `testdata/bulk-test-images.json`
   (100 artifacts) and fires `PARALLELISM` (default 10) concurrent
   `POST /scan` requests, reporting success/failure counts and latency
   (min/p50/p95/max). Watch the HPA react while it runs, then again
   once it's done (scale-down lags behind by the HPA's default
   stabilization window):
   ```bash
   make port-forward   # separate terminal
   kubectl -n supply-chain-monitor get hpa scm-clamav -w   # separate terminal
   PARALLELISM=30 ./cluster/load-test-clamav.sh   # heavier concurrency
   ```

### Verbose scan-worker logging

By default, `kubectl logs` on a scan-worker Job's pod (the short-lived
Job each `image`/`sbom` scan runs in — see "Image scanning" above)
shows almost nothing: trivy and unpacker's own progress output is
captured for parsing/error messages but never printed to the pod's own
log stream. That's fine once things are working, but not much help
diagnosing a scan that's slow, silently stuck, or failing in a way the
final error alone doesn't explain.

`monitorApi.scanWorker.verboseLogs` in
`charts/supply-chain-monitor/values.yaml` (default `false`) turns this
on:

```yaml
monitorApi:
  scanWorker:
    verboseLogs: true
```

With it set, every scan-worker Job's pod logs also show trivy's own
scan-step output (it runs with `--debug` instead of `--quiet`) and
unpacker's own pull messages (the `pulling <ref> with oras`,
oras-failed-falling-back-to-crane lines) as they happen, alongside the
final findings/error every scan already reports. Applies to both the
isolated (default) and in-process (`DISABLE_SCAN_ISOLATION=true`) scan
paths.

### Tuning scan timeouts for heavier images

A scan can fail with something like:

```
scan job for "mysql:8.0": timed out waiting for trivy scan job to complete: context deadline exceeded
```

even though nothing is actually stuck -- it's a budget problem, not a
hang. Two timeouts are involved: how long Kubernetes lets each
scan-worker Job's pod run (`monitorApi.scanWorker.activeDeadlineSeconds`,
default 1200s), and how long the API handler itself waits for one to
finish before giving up on the whole scan
(`monitorApi.scanTimeoutSeconds`, default 1320s, deliberately 120s above
the first). Both are sized for alpine/busybox-sized images; a heavier
one (more OS packages for trivy to walk/query -- `mysql`, `postgres`, and
similar images are common examples) plus real scheduling delay and CPU
contention from several scans running concurrently (see "Scaling
ClamAV"/`make load-test-clamav` above) can push actual runtime past
that. Raise both together, keeping `scanTimeoutSeconds` above
`activeDeadlineSeconds`:

```yaml
monitorApi:
  scanWorker:
    activeDeadlineSeconds: 900
  scanTimeoutSeconds: 960
```

`runAPIServer` refuses to start if `scanTimeoutSeconds` isn't strictly
greater than `scanWorker.activeDeadlineSeconds` -- that ordering is what
keeps this handler from ever giving up on a scan before Kubernetes' own
deadline would have killed a genuinely stuck Job, so a config that gets
it backwards is rejected at startup instead of surfacing later as
confusing, intermittent timeouts under load.

The scan itself gets 90% of `activeDeadlineSeconds` (18 of the default
20 minutes). The rest covers starting the pod and reporting an error
before Kubernetes kills it.

### Debugging a specific scan-worker Job

Every scan-worker Job prints a start line naming which tool it's
running (`trivy`, `grype`, or `unpacker + clamav`) and a completion
line with the finding count or error, regardless of `verboseLogs` — so
`kubectl logs` on a `scm-scan-*` pod always shows *something* while a
scan is in flight, not just silence until a final JSON result line.
The malware path (`unpacker + clamav`) also logs the handoff between
its two tools: "image unpacked, scanning files with clamav" once
`unpacker` finishes pulling the image, then a scanned/failed/finding
count once ClamAV's done. `verboseLogs` is a separate, much noisier
knob on top of this — it tees the underlying CLI tool's own
step-by-step output (trivy's own progress lines, unpacker's oras/crane
pull attempts) into the same log stream, for the rarer case where the
tool-level summary above isn't enough to tell what's actually stuck.

Scan-worker Job pods are deleted right after each scan finishes (see
`architecture.md`, "Isolating the unpack+scan step"), so to
actually watch one's logs live, trigger a scan and immediately tail
Jobs in the namespace:

```bash
kubectl get jobs -n supply-chain-monitor -w
# once a scm-scan-* Job appears:
kubectl logs -n supply-chain-monitor -l job-name=<job-name> -f
```

## Database

Artifacts, findings, and stage history are stored in Postgres
(`percona/percona-distribution-postgresql`, deployed as `scm-postgres`
in-cluster) instead of in-memory, so a `monitor-api` pod restart no
longer loses everything registered so far. `monitor-api` connects
using `POSTGRES_HOST`/`PORT`/`USER`/`DB`/`SSLMODE` (rendered from
`charts/supply-chain-monitor/values.yaml`'s `monitorApi.postgres.*`
keys) plus `POSTGRES_PASSWORD` from the `scm-postgres-credentials`
Secret (from `charts/supply-chain-monitor/values.yaml`'s
`postgres.credentials.password`) — see "Bringing your own secrets"
above before this cluster is anything but local and throwaway.
`POSTGRES_DSN` is also accepted as a full connection string override
if you'd rather set one directly.

```bash
make db-shell   # opens a psql shell in the scm-postgres pod
```

Connection pool size is set via `monitorApi.postgres.pool.maxConns`/
`.minConns` in values.yaml (defaults `10`/`2`) rather than left at
pgxpool's own CPU-count-derived default, which has no relationship to
Postgres's own `max_connections` limit. Raise `maxConns` if this chart
is ever scaled to more than one `monitor-api` replica.

Findings and stage history live in their own tables (`stage_history`,
`findings`, `scan_errors`), not as JSONB blobs on the `artifacts` row —
this is what makes the `GET /api/v1/findings/{findingID}/artifacts`
endpoint above possible (an indexed lookup, not a full-table scan). If
you're upgrading a cluster that's still on the older single-table
JSONB schema, nothing extra to do: `monitor-api` detects and migrates
it automatically the next time it connects, in place, with no data
loss (see architecture.md, "Normalizing findings and stage
history into their own tables," for exactly how).

See architecture.md ("Swapping the in-memory store for Postgres")
for why Postgres specifically, and how retrying the initial connection
is handled since Postgres and `monitor-api` start up concurrently.

### Postgres memory: stored SBOM and SARIF documents

Each scan upserts its SBOM and SARIF into `artifact_documents` as one
`bytea` row, and the largest are 58–64MB raw. Postgres holds several
copies of the value while it writes it, so one upsert costs about 3.4×
the document size in that backend. Measured on the rack (2026-12-21) with a 64MB document over an
idle ~154MiB server:

| Concurrent upserts | Extra memory |
|---|---|
| 1 | +218MiB |
| 2 | +437MiB |
| 4 | +874MiB |
| 8 | +1748MiB |

Reads cost less, about +85MiB each, and level off near +380MiB.

At the chart's 768Mi default this OOM-killed `scm-postgres` 19 times
through 2026-12-11. The last kill (21:31:45 UTC) came six seconds
after four 33–41MB documents were written within 40 seconds. Nothing in
the default settings is to blame (`shared_buffers` 128MB, `work_mem`
4MB), and Postgres's own logs only go back seven days, so look at
`artifact_documents.created_at` when matching a kill to the writes
behind it.

Two limits keep it in bounds:

- `monitor-api` runs at most two `SaveDocument` upserts at once
  (`maxDocWrites` in `internal/artifact/postgres_artifacts.go`), so a
  burst of finishing scans queues for a few seconds instead of
  multiplying memory. The worst case is about 154 + 2×218 ≈ 590MiB,
  whatever the scan concurrency. The cap is per process: with more than
  one `monitor-api` replica it multiplies.
- The rack sets `postgres.resources.limits.memory: 1536Mi` (homelab
  #83), which leaves room for reads and autovacuum on top of two
  writes.

If documents grow much past 64MB, re-measure: the cost scales with the
largest document, not the row count.

### Backing up and restoring Postgres

**Before the first backup can run, create the encryption key:**

```bash
make backup-key
```

Backups are encrypted to a GPG **public** key held in the
`scm-backup-encryption` Secret. The chart mounts that Secret
non-optionally, so without it the nightly backup pod fails to start —
deliberately, since the alternative is a job that quietly writes
plaintext under a configuration that says it encrypts. Nothing else
creates it, and it is cluster state rather than anything in git, so a
rebuilt cluster needs this run again.

The cluster gets only the half that encrypts and cannot read a single
dump, including the ones it wrote itself. `make backup-key` writes the
**private** half outside this repo (`~/.scm-backup-keys` by default),
verifies the pair round-trips through the same gpg the backup and
restore jobs use *before* touching the Secret, and never overwrites an
existing key file. **That private key is the only thing that can read a
backup — back it up somewhere you would still have if this machine
died.**

```bash
# does the key I hold still match what the cluster encrypts to?
GPG_PRIVATE_KEY_FILE=~/.scm-backup-keys/<...>.private.asc   ./cluster/backup-encryption-key.sh --check

# leaked or retired key
./cluster/backup-encryption-key.sh --rotate
```

Rotating does **not** re-encrypt anything: every existing backup stays
encrypted to the key that was current when it was written, and always
will be. Keep old private keys until you are certain no backup you would
ever want still needs them — `--rotate` prints how to take a fresh
backup immediately so that window closes.

#### Restoring is two halves, and the dump is only one of them

**A database restore alone leaves the cluster broken.** Once an artifact
has been mirrored its `ref` points at `scm-registry`, so a dump restored
into a cluster whose registry PVC is empty gives you a full finding
history attached to artifacts that every scan then fails with
`MANIFEST_UNKNOWN`. Nothing repairs it on its own: mirroring happens at
*registration*, and `mirrorArtifact` returns early once `source_ref` is
set, so the sweep's backfill skips precisely the artifacts that need it.

Full recovery onto a fresh cluster is therefore:

```bash
make chart-secrets     # credentials (cluster state, not in git)
make backup-key        # backup encryption key (ditto)
make db-restore BACKUP=<name> GPG_PRIVATE_KEY_FILE=<...>
make remirror          # re-populate the registry from each source_ref
```

`make remirror` is idempotent and resumable — anything already in the
registry is skipped — and it stops cleanly when free disk drops below
`SCM_REMIRROR_MIN_FREE_GB` (default 15) rather than filling the node. A
full mirror copies every platform of every image, which is a great deal
more than the images themselves; `--dry-run` lists what it would copy.

A daily `pg_dump` (gzip-compressed, into its own PVC separate from the
live data) runs automatically once deployed — see
`charts/supply-chain-monitor/templates/postgres/backup-cronjob.yaml`. Retention keeps the
newest 7 backups by default (`postgres.backup.keepBackups` in
`charts/supply-chain-monitor/values.yaml`).

The backups PVC binds via a small pre-install Helm hook
(`backup-pvc-primer-job.yaml`) rather than waiting for its first real
consumer — needed because that consumer is the daily CronJob, and on
most single-node dev clusters' default StorageClass, a PVC only binds
once some pod is actually scheduled against it. Without this, the
first `helm upgrade`/`flux reconcile` for postgres would time out with
`PersistentVolumeClaim/.../scm-postgres-backups status: 'InProgress'`
— see architecture.md ("Why scm-postgres-backups needed a
pre-install hook") if you hit that.

**If `scm-postgres-backups` shows up stuck in `Terminating` after a
`make deploy`:** this was a real bug (fixed in `pvc.yaml` — see
architecture.md, "Fixed: `scm-postgres-backups` was getting
deleted and recreated on every single `make deploy`") where the PVC
had no explicit `helm.sh/hook-delete-policy`, so it silently inherited
Helm's destructive `before-hook-creation` default and got
deleted-then-recreated on every upgrade — losing every backup on it,
and hanging in `Terminating` if a pod (a recent backup CronJob run, or
the primer Job) was still mounting it at that exact moment. **The live
database itself (`scm-postgres-data`) is never touched by this — only
the separate backup-copy PVC is at risk.** If you're on a chart version
from before the fix, or you're currently looking at a stuck PVC:

```bash
# 1. Find whatever pod is still mounting it -- that's what's holding
#    the kubernetes.io/pvc-protection finalizer open.
kubectl get pods -n supply-chain-monitor -o json \
  | jq -r '.items[] | select(.spec.volumes[]?.persistentVolumeClaim.claimName=="scm-postgres-backups") | .metadata.name'

# 2. Delete that pod (a completed backup-CronJob pod or the primer
#    Job's pod, almost always) so the finalizer can clear.
kubectl delete pod -n supply-chain-monitor <pod-name>

# 3. Before the PVC actually finishes disappearing, if you want a
#    chance at recovering whatever backups were on it: find its
#    PersistentVolume and flip its reclaim policy to Retain. Once the
#    PVC (and then the PV) are gone with the default Delete policy, the
#    underlying storage -- and the backup files on it -- are gone too;
#    Retain keeps the PV (and its data) around in a Released state
#    instead, for manual recovery later.
PV=$(kubectl get pvc scm-postgres-backups -n supply-chain-monitor -o jsonpath='{.spec.volumeName}')
kubectl patch pv "$PV" -p '{"spec":{"persistentVolumeReclaimPolicy":"Retain"}}'
```

Then pull the chart fix (`pvc.yaml`'s explicit `hook-delete-policy`) and
redeploy — the next upgrade creates a fresh `scm-postgres-backups` PVC
and leaves it alone from then on.

```bash
make db-backup          # trigger an on-demand backup right now, don't wait for the schedule
make db-backups-list    # see what's available
make db-restore BACKUP=scm-postgres-20260101T020000Z.sql.gz   # restore one (asks for confirmation first)
```

`db-restore` doesn't drop/recreate the database first — restoring onto
a database that already has conflicting data can fail loudly rather
than silently merging, which is the safer failure mode. Restoring into
a freshly created, empty `scm-postgres` (e.g. right after `make
cluster-up && make deploy` on a new cluster) is the well-tested path.

This is periodic backup, not point-in-time recovery — a restore can
still lose whatever changed since the last completed backup (up to a
day, on the default schedule). See architecture.md ("Postgres
backups") for the full design and why WAL-based PITR isn't part of
this yet.

#### Postgres over TLS

The database serves TLS by default (`postgres.tls.enabled`), with a
certificate from the same private CA as the Gateway and registry. Without
it, the database password and every row that crosses the pod network —
artifacts, findings, SBOM documents, API-key hashes — travel in
cleartext. `NetworkPolicy` limits *who* can connect; it does nothing
about what a passive observer on the path can read.

monitor-api's `sslmode` is **derived** from that setting, not configured
separately:

| `postgres.tls.enabled` | `postgres.tls.verify` | `POSTGRES_SSLMODE` |
|---|---|---|
| `true` (default) | `false` (default) | `require` |
| `true` | `true` | `verify-full` |
| `false` | — | `disable` |

Deriving it is the point. A server serving TLS while clients connect with
`sslmode=disable` is a failure with **no runtime symptom** — both sides
healthy, certificate renewing on schedule, every connection in cleartext.
`make helm-template` fails if the two halves disagree.

`require` encrypts but doesn't check the server's certificate, so it
stops passive eavesdropping and not an active in-path attacker.
`verify-full` closes that, and is opt-in because it turns a missing CA
mount or a certificate whose SAN doesn't match the DSN host into
monitor-api being unable to open its pool at all — a hard outage on the
database path rather than a degraded one. The certificate already carries
every DNS form of the service name, so it's a one-value change.

**With `verify-full`, restart Postgres after each renewal**
(`kubectl -n supply-chain-monitor rollout restart deploy/scm-postgres`).
Postgres copies its certificate when the pod starts and does not pick up
a renewed one by itself. `require` doesn't check the certificate, so the
default keeps working with an expired one.

To check it's actually on — that the *connection* is encrypted, not just
that the server offers it:

```bash
kubectl -n supply-chain-monitor exec deploy/scm-postgres -- sh -c \
  'PGPASSWORD=$POSTGRES_PASSWORD psql -U $POSTGRES_USER -d $POSTGRES_DB -c \
   "SELECT usename, ssl, version FROM pg_stat_ssl JOIN pg_stat_activity USING (pid) WHERE ssl"'
```

To turn it off (e.g. a cluster with no cert-manager), set
`postgres.tls.enabled: false` — `sslmode` follows automatically.

#### Encrypting backups

Backups are plaintext `.sql.gz` by default. That's defensible while
they never leave the cluster, and a liability the moment they're
copied off it — a dump contains every artifact, finding and API-key
hash the system holds.

Encryption is opt-in, to a **public key**. The cluster gets only the
half that encrypts, so neither the backup job nor anyone who walks off
with the PVC can read a single dump — including the ones the job wrote
itself.

Generate a keypair **on your machine, not in the cluster**:

```bash
gpg --batch --quick-generate-key 'scm-backup' default default never
gpg --armor --export scm-backup > scm-backup-public.asc
gpg --armor --export-secret-keys scm-backup > scm-backup-private.asc
```

Put the **public** half in the cluster and switch it on:

```bash
kubectl -n supply-chain-monitor create secret generic scm-backup-encryption \
  --from-file=publickey.asc=scm-backup-public.asc
```

```yaml
# charts/supply-chain-monitor/values.yaml
postgres:
  backup:
    encryption:
      publicKeySecret: scm-backup-encryption
```

```bash
make deploy && make db-backup
```

New backups are written as `.sql.gz.gpg`. Existing plaintext ones are
left exactly as they are — this changes what gets written from now on,
not what's already on the PVC, and both kinds restore with the same
command.

**Store `scm-backup-private.asc` somewhere outside this cluster, and
test that you can still read it.** It is the only thing that can
decrypt these backups. There is no recovery path if it's lost — that
is the property you switched on, working as intended.

To restore an encrypted backup, hand the private key to the restore:

```bash
make db-restore BACKUP=scm-postgres-20260101T020000Z.sql.gz.gpg \
  GPG_PRIVATE_KEY_FILE=~/keys/scm-backup-private.asc
```

Add `GPG_PASSPHRASE_FILE=...` if the key is passphrase-protected.

The key is **lent**, not installed: `cluster/postgres-restore.sh`
creates a `scm-backup-decryption` Secret immediately before the restore
Job and deletes it on the way out — including on failure or Ctrl-C. It
exists in etcd for about the length of one restore. Leaving the private
key permanently mounted would give the cluster back the ability to read
every backup it has ever written, which is precisely what encrypting
them removed; `make helm-template` fails if any deployed template
references it.

Two integrity details that come with this:

- Each backup gets a `.sha256` sidecar, written and immediately
  verified. For an encrypted backup it's the only integrity statement
  available in-cluster, since nothing there can decrypt the file.
- The nightly sweep discards a backup that fails its own checksum, but
  **keeps** an encrypted backup with no sidecar and says so. "Can't
  verify" doesn't mean "delete" — otherwise the first run after
  enabling this would eat every backup written before it.

`make db-backups-list` shows which backups are encrypted and verifies
each checksum as it lists them.

### Pinned dependencies (go.sum)

`services/monitor-api/go.sum` isn't committed yet — this project was
built in a sandbox with no Go toolchain and no network access to the
module proxy, so it couldn't be generated correctly there (see the
comment in `go.mod`). Every build currently resolves and verifies
dependencies fresh via `go mod tidy` (see the `Dockerfile` and
`make test-api`/`make test-postgres`) instead of from a pinned
lockfile. Fix this once, from your own machine:

```bash
make lock-deps   # needs only Docker, not a local Go install
git diff services/monitor-api/go.sum
git add services/monitor-api/go.sum && git commit
```

From then on, every build verifies against the committed `go.sum`
instead of resolving from scratch.

## Air-gapped operation

Trivy pulls its vulnerability DB (and a separate Java DB) from
`ghcr.io` on every scan — invisible with normal internet access, a hard
blocker in an air-gapped cluster. To run without that dependency,
mirror both DBs into the in-cluster `scm-registry` once, while still
online:

```bash
brew install oras            # if you don't already have it
SCM_REGISTRY_CA=./scm-ca.crt ./cluster/seed-trivy-db.sh   # mirrors both trivy DBs into localhost:30500
```

Then set `monitorApi.trivyDB.enabled: true` and fill in
`monitorApi.trivyDB.repository`/`monitorApi.trivyDB.javaRepository` in
`charts/supply-chain-monitor/values.yaml` (the script prints the values
to use) and redeploy:

```bash
make deploy
```

From then on `monitor-api` points trivy at the mirrored DBs in
`scm-registry` instead of `ghcr.io`, and skips even trying the public
default (`TRIVY_SKIP_DB_UPDATE`/`TRIVY_SKIP_JAVA_DB_UPDATE`). Leave the
four lines commented out (the default) for a normal, internet-connected
setup — trivy's own defaults are used and nothing changes.

One wrinkle since image-type CVE scans moved into their own Job (see
"Trivy's CVE scan for `image` artifacts runs in its own Job too"
above): a scan-worker Job never fetches or updates the DB itself
anymore, only `scm-trivy-db-cache-primer`/`scm-trivy-db-refresh` do, on
your behalf, into the shared `scm-trivy-db-cache` PVC. So in an
air-gapped cluster, it's specifically *those* two — not each individual
scan — that need to reach `monitorApi.trivyDB.repository`/
`javaRepository` (`scm-registry` by default); `monitorApi.trivyDB.*`
still configures where they pull from either way, this just moves
*which* thing in the cluster actually does the pulling.

## Testing

```bash
make test            # both suites below
make test-api         # services/monitor-api's Go tests (httptest, no cluster needed)
make test-dashboard   # dashboard/index.html's Node+jsdom tests
make test-postgres    # real Postgres round-trip against a throwaway container (not part of `make test`)
```

These run in containers (`golang:1.26-alpine`, `node:22-alpine`,
`percona/percona-distribution-postgresql`) so there's nothing extra to
install beyond Docker, which you already have via Colima or Podman. No
CI workflow is wired up yet -- these `make`
targets (plus `make check-dashboard-configmap`, which checks that
`charts/supply-chain-monitor/files/index.html` actually matches `dashboard/index.html`
— the exact class of bug that shipped once already, see above) are
meant to be the entry point whenever you set one up against your own
git server.

- **API tests** (`services/monitor-api/internal/.../*_test.go`): exercise
  every endpoint through `httptest`, using fake in-memory `Scanner`
  implementations instead of real trivy/clamav/unpacker, and the
  in-memory `MemStore` instead of Postgres — covers create/list/get,
  stage validation, the multi-scanner-per-type merge and
  partial-failure behavior in `/scan`, the CORS headers, the auth
  middleware, and `FindByFindingID`/`GET /api/v1/findings/{id}/artifacts`.
- **main.go tests** (`services/monitor-api/main_test.go`): `buildPostgresDSN`'s
  string logic, and `buildImageScanners`'s `DISABLE_SCAN_ISOLATION`
  selection logic (isolated vs. in-process scanner) — both pure Go, no
  real database, Kubernetes API, or trivy/unpacker binary needed.
- **Postgres integration test**
  (`internal/artifact/postgres_store_integration_test.go`): a real
  round-trip against a throwaway Percona Postgres container, run via
  `make test-postgres` (not part of `make test`/`test-api`, since it
  needs Docker networking `test-api` otherwise doesn't). Covers
  create/get/list/update, that findings and stage history survive the
  normalized-table round-trip, that concurrent updates to the *same*
  artifact don't silently drop one of them, `FindByFindingID` against
  the real index, and migrating a hand-built copy of the old
  single-table JSONB schema (seeded with data, including a
  since-fixed bug where SARIF findings never actually persisted under
  that schema) into the new tables without data loss.
- **Dashboard tests** (`dashboard/tests/dashboard.test.js`): load the
  real `dashboard/index.html` into `jsdom`, mock `fetch` with canned API
  responses, and assert on the rendered DOM — summary cards, stage
  strip, empty state, a real network-error state, HTML-escaping of
  user-supplied data, the register-form POST, SARIF/other findings
  rendering, the API key being sent as a Bearer header and kept for the
  tab on save, a distinguishable message on a 401, `window.SCM_CONFIG`
  (simulating the render-config initContainer's `env.js`) being picked
  up automatically, `sessionStorage` still overriding it when a person
  has explicitly saved something (and a key an older build left in
  `localStorage` being deleted, never sent), XSS canaries over every
  data-driven `innerHTML` sink, the graceful fallback when
  `window.SCM_CONFIG` is absent, and (as a standing regression test)
  that the API-base default is derived from `window.location` rather
  than hardcoded. This suite actually runs in CI-like conditions today
  (Node's own test runner, no external services) — all 13 tests pass.

## GitOps (Flux)

The whole application — registry, clamav, postgres, monitor-api,
dashboard, plus the Gateway API resources routing to the dashboard —
deploys as **one Helm chart** via [Flux](https://fluxcd.io), not
`kubectl apply -k` against raw manifests, and not 5 separate per-service
charts either (an earlier iteration of this project's design — see
architecture.md, "A single chart for the whole application", for
why it was consolidated). See `architecture.md` for the full
picture; the short version:

- `charts/supply-chain-monitor/` — one real Helm chart for the entire
  application (`Chart.yaml`, one `values.yaml` namespaced per service,
  `templates/{registry,clamav,postgres,monitor-api,dashboard,gateway}/`).
  A completely normal Helm chart — `helm install supply-chain-monitor
  ./charts/supply-chain-monitor` works standalone too, with or without
  Flux.
- `k8s/releases/supply-chain-monitor-helmrelease.yaml` — the one Flux
  `HelmRelease` for that chart, sourcing it from this same repo, with
  `chart.spec.reconcileStrategy: Revision` set explicitly — **this
  matters**. Left at Flux's default (`ChartVersion`), a chart sourced
  from a `GitRepository` (ours) only gets rebuilt when
  `Chart.yaml`'s `version:` field itself changes, which is very easy to
  forget on routine template edits. Confirmed this the hard way: chart
  changes sat committed and pushed, `make deploy` reported success
  every time, `flux get helmreleases -A` showed `Ready: True`, and yet
  the actual release never moved past its very first install (`.v1`)
  — see architecture.md, "Fixed: chart template changes never
  actually reaching the cluster." `Revision` makes any new commit
  enough on its own to trigger a real rebuild+upgrade, matching what
  this repo's whole "every push deploys" workflow already assumes is
  happening.
  No `dependsOn` needed between the former 5 services anymore — they're
  one Helm release now, so Helm's own resource-kind apply ordering
  (Secrets/ConfigMaps/PVCs before Deployments/Jobs/CronJobs) covers what
  `dependsOn` used to guarantee between separate `HelmRelease`s (e.g.
  the dashboard's `render-config` initContainer reading monitor-api's
  auth Secret still works, since Secrets apply before any Deployment).
  `monitor-api`'s own `connectStoreWithRetry` remains the
  belt-and-suspenders layer for Postgres specifically.
- `k8s/releases/traefik-helmrelease.yaml` — a second, separate
  `HelmRelease` for Traefik (the ingress controller), sourced from an
  upstream `HelmRepository` rather than this repo's own charts/ — it's
  third-party infrastructure, not part of the application, so it stays
  its own release. See "Ingress: Traefik + Gateway API" below.
- `k8s/flux-system/gotk-sync.yaml` — the `GitRepository` (pointing at
  `https://github.com/sifungurux/supply-chain-monitor.git`, branch
  `main`) and the root `Kustomization` (`path: ./k8s` — the whole tree,
  self-referencing).
- `k8s/kustomization.yaml` — the plain kustomize file Flux actually
  builds at that path: the namespaces, the `flux-system` self-reference,
  and the two `HelmRelease`s above.

**Installing Flux is automated** — `make cluster-up` installs it for you
via `cluster/install-flux.sh` (the `fluxcd-community/flux2` Helm chart,
not `flux bootstrap` — see `k8s/flux-system/README.md` for why). Skip it
with `SCM_SKIP_FLUX=1 make cluster-up`, or run it standalone against an
already-running cluster with `make flux-install`.

**This repo is private, so the `GitRepository` also needs credentials**
— `gotk-sync.yaml`'s `secretRef` points at a `flux-system-git-auth`
Secret that's never committed. Set it up once per cluster:

```bash
make git-auth   # prompts for a GitHub username + personal access token
make git-test   # confirms those credentials actually work (git ls-remote),
                # in seconds — don't wait on Flux's own retry loop to tell you
```

See `k8s/flux-system/README.md`'s "Private repo authentication" for
token scope details and why a wrong token and a nonexistent repo look
identical (GitHub returns 404 for both, on purpose).

**`make deploy` no longer applies manifests directly** — it builds the
local `monitor-api:dev` image, commits and pushes the working tree,
triggers an immediate Flux reconcile (via the `flux` CLI if installed,
otherwise by annotating the `GitRepository`/`Kustomization`), then
rollout-restarts `monitor-api`/`scm-dashboard` (still needed since the
`:dev` image tag doesn't change on rebuild, so Flux/Helm can't detect a
restart is warranted on their own). It's finite and hands off once
done — Flux keeps reconciling on its own after that, independent of any
particular `make deploy` run.

What's still on you: **this project needs to actually be pushed to that
Git remote.** The Flux install and `make deploy` both succeed
regardless; nothing actually reconciles until
`https://github.com/sifungurux/supply-chain-monitor.git` exists, has
this content, and is reachable from the cluster.

Once it is, `flux get kustomizations -A` and `flux get helmreleases -A`
should show `flux-system` and both releases (`supply-chain-monitor` and
`traefik`) `Ready` — confirmed on a real podman/k3d cluster (see the
note under Quickstart). If `kubectl -n supply-chain-monitor get pods`,
`flux get helmreleases -A`, or `make test-artifact` ever show anything
`NotReady`, `CrashLoopBackOff`, or failed on a fresh install, that's a
real regression worth reporting, not an expected first-run rough edge.

### Ingress: Traefik + Gateway API

The dashboard is also reachable through an ingress path now — Traefik,
configured for the Kubernetes **Gateway API** specifically (not classic
`Ingress`, not Traefik's own `IngressRoute` CRDs — both disabled). Its
direct NodePort (`30301`) still works unchanged; this is an additional
path in.

Same per-runtime address split as every other NodePort in this project
(see Quickstart):

- **colima**: `http://<vm-address>:30080` — the VM address `create-cluster.sh`
  prints (`--network-address` gives the VM its own routable IP; `localhost`
  does *not* reach it, since colima doesn't forward NodePorts to the host's
  loopback the way k3d's port mapping does).
- **podman/k3d**: `http://localhost:30080` — forwarded via the `30080:30080`
  mapping in `cluster/k3d-config.yaml`.

Both runtimes already disable k3s's *bundled* Traefik
(`--k3s-arg="--disable=traefik"` / `--disable=traefik`) — this project
installs its own version-pinned Traefik instead via a Flux `HelmRelease`
(`k8s/releases/traefik-helmrelease.yaml`, chart from the upstream
`https://traefik.github.io/charts` repo), same reproducibility reasoning
as pinning Flux's own chart version. The Gateway API CRDs themselves are
installed by `cluster/install-gateway-api.sh`, automatically at the end
of `make cluster-up` (`SCM_SKIP_GATEWAY_API=1` to skip, `make
gateway-api-install` to run standalone) — Traefik's chart doesn't
install these for you, same shape of problem Flux's own CRDs have. See
`architecture.md`'s "Ingress: Traefik + Gateway API" for the full
design, including the exact `GatewayClass`/`Gateway`/`HTTPRoute` wiring
and the version pins used (checked against the real upstream sources at
write time, not assumed). No TLS/HTTPS yet — see Known limitations.

## Tearing down

```bash
make undeploy
make cluster-down       # stops the VM/machine, keeps it around for next time
make cluster-destroy    # stops AND deletes the VM/machine + its data
```

## Known limitations

See `architecture.md`'s "Known limitations" for the
actively-maintained list of what's genuinely still open today — kept in
one place rather than duplicated here, where a previous version of this
list drifted out of sync with reality (see `tech-debt-audit.md`,
#11).

The summary that used to sit here is deliberately gone rather than
updated: it had drifted again, still listing "no TLS on the Gateway"
and "single shared API key" after both had shipped. A summary of a
list that says it must not be duplicated is a duplicate.

A few more specific to running this repo day to day, not covered there:

- `file`/`sbom`/`sarif` artifacts can only be fetched from
  `scm-registry` (via `oras pull`), or from a mounted directory an
  operator has explicitly opted into (see "Local filesystem paths as
  refs") — no S3/HTTPS fetcher yet. `Fetcher` is an interface
  specifically so another source is a small addition later, not a
  rewrite.
- SARIF severity falls back to a rough three-level mapping
  (error/warning/note → high/medium/low) unless a rule carries a
  `security-severity` score, which not every SARIF producer sets.
- CVE scanning shells out to the `trivy`/`grype` CLI per scan rather
  than talking to a shared server process — fine at today's scan
  volume.
- Both registry-fetching paths (`UnpackerScanner`, the file/sbom/sarif
  `Fetcher`) hardcode unauthenticated, plain-HTTP access — fine for the
  local `scm-registry`; a private or authenticated registry isn't
  wired up on either path yet (would need mounting a
  `dockerconfig.json`/credentials secret and passing the right flags
  to both).
- `monitor-api` needs a real Kubernetes ServiceAccount token to start
  by default, since it creates scan-worker Jobs on the hot path — set
  `DISABLE_SCAN_ISOLATION=true` to run it via a bare `docker run`
  outside a cluster instead (see "Running monitor-api outside a
  Kubernetes pod"), at the cost of moving image scanning back
  in-process.
- The dashboard's auto-configured key/address (see "Auto-configured
  API address/key" above) is rendered with `sed`-based string escaping
  in a shell script, not a real templating engine — fine for a flat
  key and a plain URL, would need revisiting if that config ever grows
  more complex.
