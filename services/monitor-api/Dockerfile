# Every base image here is pinned by DIGEST as well as tag. A tag is a
# mutable pointer -- "alpine:3.21" a month from now is not the filesystem
# this was built and tested against -- and for a supply-chain scanner,
# "we don't know exactly what we shipped" is the one answer that can't
# stand. The tag is kept alongside the digest purely so a human can read
# what it is; the digest is what actually resolves.
#
# Both digests are multi-arch image INDEXES (amd64 and arm64/v8 both
# present -- confirmed against the registry, not assumed), so this still
# builds on an Apple Silicon Colima/Podman VM and on amd64 CI alike.
# To bump: `docker buildx imagetools inspect <image>:<tag>` and take the
# top-level digest it prints, not a per-platform one.

# --- monitor-api build stage ---
# --platform=$BUILDPLATFORM pins this stage to the machine DOING the
# build, then Go cross-compiles to the target. The alternative -- letting
# BuildKit run this stage under the target platform -- means emulating
# the whole Go toolchain through QEMU, which on this project measurably
# does not work: building the amd64 image on an Apple Silicon machine
# died with a register dump inside `go mod download`, so CI's amd64
# runner was the only place the amd64 branch had ever been built.
#
# CGO_ENABLED=0 is what makes cross-compiling free: no C toolchain to
# match, so GOOS/GOARCH alone produce a correct static binary at native
# speed. This is the standard buildx pattern for Go, and it makes a
# multi-arch build cheap enough for CI to produce both arches from one
# amd64 runner -- which the cluster needs, since it is arm64.
FROM --platform=$BUILDPLATFORM golang:1.27-alpine@sha256:116c17d8c68fa18fe4d06e6701246279c4640780f2b45d91282fa33b3bc8e3b1 AS build
WORKDIR /src
COPY go.mod go.sum ./
COPY . .
# go.sum is committed (see go.mod's comment) -- `go mod download`
# verifies the module graph against it and populates the local module
# cache, rather than `go mod tidy`, which can silently rewrite go.sum
# (re-resolving versions) instead of just checking it. `go mod verify`
# then double-checks every downloaded module's content against go.sum's
# checksums before anything is compiled against it -- exactly the
# reproducible-build guarantee committing go.sum exists for. Network
# access is only actually needed the first time an image is built on a
# machine with an empty module cache, or after go.mod/go.sum change.
RUN go mod download && go mod verify
# CGO_ENABLED=0 makes this a static binary: it needs nothing from the
# runtime image but a kernel, which is what keeps the runtime stage free
# to be as bare as its own comment allows.
# GIT_SHA stamps the commit into the binary so a running pod can say
# which code it is. Defaults to "unknown" so a bare `docker build` still
# works -- the Makefile passes the real value.
#
# WHY THIS EXISTS. This image is tagged `dev` and imported straight into
# k3d, so the tag never changes no matter how many times it is rebuilt.
# Nothing in the cluster recorded which commit was running: not the tag,
# not an annotation, not the binary. "Is the fix I merged the thing that
# is actually running?" had no answer, which is an uncomfortable gap in
# a service whose whole job is artifact provenance.
#
# -X sets a string variable at link time; -s -w drop the symbol and DWARF
# tables, which this binary has no debugger attached to and which are a
# meaningful share of its size.
ARG GIT_SHA=unknown
# TARGETOS/TARGETARCH are set by BuildKit from the --platform being
# built, and are what turn this into a cross-compile rather than a
# native build of the builder's own architecture.
ARG TARGETOS
ARG TARGETARCH
RUN CGO_ENABLED=0 GOOS=${TARGETOS:-linux} GOARCH=${TARGETARCH:-$(go env GOARCH)} \
    go build -ldflags "-s -w -X main.buildVersion=${GIT_SHA}" -o /out/monitor-api .

# --- umoci build stage ---
# Built from source rather than pulling the project's release binary
# (which only ships amd64), so this also works on Apple Silicon Macs
# (arm64 Colima/Podman VMs) without emulation. If this stage fails
# because umoci's go.mod wants a newer toolchain, bump the golang tag
# here.
# Same cross-compile treatment as the monitor-api stage above, for the
# same reason -- see its comment. This stage's own note about avoiding
# emulation is now enforced by the build rather than left to whoever
# happens to be building.
FROM --platform=$BUILDPLATFORM golang:1.27-alpine@sha256:116c17d8c68fa18fe4d06e6701246279c4640780f2b45d91282fa33b3bc8e3b1 AS umoci-build
# Pinned to a COMMIT, not a tag. `--branch v0.4.7` (what this used to
# do) looked exactly as pinned as this does while guaranteeing nothing:
# a tag is a mutable ref the upstream repo can move, or anyone with push
# access can re-point, and the build would follow it silently. This is
# the commit v0.6.0 resolved to (peeled: the tag is annotated, so
# refs/tags/v0.6.0 itself names a tag object, not this commit).
#
# UMOCI_VERSION exists only for cluster/check-tool-staleness.sh, which
# compares it to umoci's latest release -- v0.4.7 sat here four years
# because nothing did. Bump BOTH lines together; unpacker shells out to
# `umoci raw unpack --rootless --image`, so re-check that after a bump.
#
# The rev-parse check is what makes the pin real rather than merely
# stated -- if the fetch ever lands somewhere else, the build fails
# instead of shipping a different umoci under the same version comment.
ARG UMOCI_VERSION=0.6.0
ARG UMOCI_COMMIT=1c44d6f2f9e4b50f5d2a99463f540acf9915dd47
RUN apk add --no-cache git
WORKDIR /src/umoci
RUN set -eux; \
    git init -q; \
    git remote add origin https://github.com/opencontainers/umoci.git; \
    git fetch -q --depth 1 origin "${UMOCI_COMMIT}"; \
    git checkout -q FETCH_HEAD; \
    test "$(git rev-parse HEAD)" = "${UMOCI_COMMIT}"
ARG TARGETOS
ARG TARGETARCH
RUN CGO_ENABLED=0 GOOS=${TARGETOS:-linux} GOARCH=${TARGETARCH:-$(go env GOARCH)} \
    go build -o /out/umoci ./cmd/umoci

# --- grype build stage ---
# github.com/anchore/grype: alternative CVE scanner to trivy, selectable
# via monitorApi.cveScanner (internal/scanner/grype.go).
#
# TEMPORARY: built from source only to carry one patch. Released grype
# hashes the whole ~4 GB vulnerability DB twice per scan even with
# GRYPE_DB_VALIDATE_BY_HASH_ON_START=false, then ignores the result
# (anchore/grype#3946). With ten scans reading the shared cache volume
# at once, that filled its node's network link. The patch is the
# non-test half of anchore/grype#3947.
#
# Once a grype release contains that fix: delete this stage and
# patches/, and go back to the checksummed release tarball in the tools
# stage below, like trivy and oras.
#
# Pinned to a commit and checked, as umoci is above. Bump VERSION and
# COMMIT together; `git apply` fails the build if the patch no longer
# fits. Tags and ldflags follow grype's own .goreleaser.yaml.
FROM --platform=$BUILDPLATFORM golang:1.27-alpine@sha256:116c17d8c68fa18fe4d06e6701246279c4640780f2b45d91282fa33b3bc8e3b1 AS grype-build
ARG GRYPE_VERSION=0.124.0
ARG GRYPE_COMMIT=f28c64817b91de352e6ecc6e90303b644c627b70
RUN apk add --no-cache git
WORKDIR /src/grype
COPY patches/grype-3947-skip-db-hash.patch /tmp/grype.patch
RUN set -eux; \
    git init -q; \
    git remote add origin https://github.com/anchore/grype.git; \
    git fetch -q --depth 1 origin "${GRYPE_COMMIT}"; \
    git checkout -q FETCH_HEAD; \
    test "$(git rev-parse HEAD)" = "${GRYPE_COMMIT}"; \
    git apply /tmp/grype.patch
ARG TARGETOS
ARG TARGETARCH
RUN CGO_ENABLED=0 GOOS=${TARGETOS:-linux} GOARCH=${TARGETARCH:-$(go env GOARCH)} \
    go build -tags containers_image_openpgp,exclude_graphdriver_btrfs \
      -ldflags "-s -w -X main.version=${GRYPE_VERSION} -X main.gitCommit=${GRYPE_COMMIT} -X main.gitDescription=v${GRYPE_VERSION}+grype-3947" \
      -o /out/grype ./cmd/grype

# --- tool download + verification stage ---
# Downloading happens in its own stage so that curl and GNU tar exist
# only here and never in the shipped image: the runtime stage below
# copies four already-verified binaries out of /out and carries no
# downloader of its own.
#
# Every tarball is checked against a checksum pinned in this file before
# it is unpacked. Pinning the version alone is not enough -- a release
# asset can be replaced under an unchanged tag, and this project's whole
# job is to notice exactly that class of thing happening to somebody
# else. The checksums come from each release's own published
# checksums.txt:
#   curl -sSL https://github.com/<org>/<repo>/releases/download/v<ver>/<..>checksums.txt
# so bumping a version means replacing the version AND its two digests
# together.
FROM alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e AS tools
# TARGETARCH is set automatically by BuildKit (amd64/arm64) -- used below
# to pick the right release tarball and the checksum that goes with it.
ARG TARGETARCH

# trivy used to be installed by piping contrib/install.sh from the tip
# of trivy's main branch straight into sh. That fetched an unpinned
# script over the network and executed it as root at build time, so
# every build trusted whatever that file said today -- for a scanner
# whose findings this project reports as fact. It is now the same
# pinned-tarball-plus-checksum path as everything else here. Note
# trivy's asset naming differs from the goreleaser convention the other
# three use: Linux-64bit / Linux-ARM64, not linux_amd64 / linux_arm64.
ARG TRIVY_VERSION=0.77.0
ARG TRIVY_SHA256_AMD64=c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6
ARG TRIVY_SHA256_ARM64=fd74c0251b136a68532f1cdbe38c3a52c2da1b4f11b0b81f643babfbc36ca595

# oras (github.com/oras-project/oras) fetches file/sbom/sarif artifacts
# from an OCI registry so their `ref` can be a real registry reference
# instead of assuming the artifact is already a path inside this pod --
# see internal/scanner/fetch.go.
ARG ORAS_VERSION=1.5.0
ARG ORAS_SHA256_AMD64=a3f9600ede822fa0eacc1160cb27243c1253f62cf2ddada7bebe203c551e6bb6
ARG ORAS_SHA256_ARM64=26a0cc897d9237b828c997b767d096798cdb46184183e20765d623edaf3eba95

# github.com/Sifungurux/unpacker: pulls an image/OCI artifact from a
# registry and unpacks it to a plain directory (oras-go / crane + umoci),
# so ClamAV can scan a container image's actual file contents instead of
# just its compressed layers.
# BUMPED BECAUSE 0.7.1 STOPPED EXISTING, not because it was time.
# Sifungurux/unpacker's releases below v0.9.1 were removed on
# 2026-09-04; the tags remain, the release ASSETS do not, so every build
# of this repo -- on every branch, and at every historical commit --
# started failing with `curl (22) 404` about 13 minutes later. The other
# four tool downloads were verified fine at the same moment, which is
# what isolated it to this one.
#
# Worth stating in this repo in particular: a pinned build is only
# reproducible while the artifact it pins still exists. Deleting a
# release does not just break the next build, it breaks every past one.
#
# 0.9.1 NEEDS umoci ON PATH and 0.7.1 did not -- it shells out to it for
# the extract and exits 1 with `umoci: executable file not found` when
# it is missing. This image already ships umoci (the umoci-build stage
# above), so nothing here breaks, but that is a coincidence rather than
# a design: anything running this binary somewhere else needs umoci too.
#
# Verified equivalent to 0.7.1 rather than assumed, on the case v0.7.1
# itself existed to fix -- an OCI image index, where an earlier version
# unpacked to nothing at all. Both extract 94 files / 11860K from
# public.ecr.aws/docker/library/alpine:3.20 and exit 0.
#
# 0.10.0 IS A SECURITY FIX: with 0.9.1 a malicious image could delete
# files next to the directory it was unpacked into. It also adds a
# --timeout flag, which internal/scanner/unpacker.go passes, so do not
# go back below 0.10.0 without removing that.
ARG UNPACKER_VERSION=0.10.0
ARG UNPACKER_SHA256_AMD64=4aa7b3a4b4ac0412434101ac9feac2992fda227c2133e6bbfe0389246e4450ed
ARG UNPACKER_SHA256_ARM64=f21379afad0832565cf5a3f7804b5c9cfa1497d400c33d99fb495e6436b0480d

# github.com/sigstore/cosign: signature and SLSA-provenance attestation
# verification (internal/scanner/sigstore.go), enabled per deployment
# via monitorApi.cosign.enabled.
#
# v3, not v2, and that matters for how on-prem Sigstore is configured:
# v3's `verify` dropped the --fulcio-url/--rekor-url flags in favour of
# a single --trusted-root pointing at a Sigstore TrustedRoot JSON (or a
# TUF mirror initialised into TUF_ROOT). Checked against the real binary
# rather than assumed -- `cosign verify --help` on v3.1.3 (and again on v3.1.7) has no
# --rekor-url at all.
#
# Downloaded as a bare binary, not a tarball, which is why it is not in
# the tar loop below.
ARG COSIGN_VERSION=3.1.7
ARG COSIGN_SHA256_AMD64=51c91de4d1a42872db0067b48518175e8cb08f6c1d53c21bdc8cb1c552f53afe
ARG COSIGN_SHA256_ARM64=c84ae4e7cf6e53144927a255cc74f160d737d916332d2e78eec681ec33b90977

RUN apk add --no-cache curl tar
# CURL_OPTS: -f so an HTTP error is a failed build rather than an error
# page saved as a .tar.gz, and --retry so a connection that dies
# mid-transfer is retried instead of failing the whole build. That is not
# hypothetical -- this stage makes four release downloads in a row, and
# CI has now hit two different transient failures on these downloads on
# two separate days -- `curl: (56) Connection died` mid-transfer, and a
# straight `503` from GitHub's release CDN that outlasted a 3x2s retry
# budget. Hence 5 retries at 5s rather than 3 at 2s: the failure mode is
# GitHub being briefly unavailable, which lasts longer than a couple of
# seconds. --retry-all-errors is what
# makes --retry cover a mid-transfer receive failure; without it curl
# only retries a narrower set (timeouts, 5xx, 429).
#
# Retrying is safe precisely because of the sha256 check below: a
# corrupt or truncated retry cannot pass unnoticed, it fails the build.
ARG CURL_OPTS="-fsSL --retry 5 --retry-delay 5 --retry-all-errors"
# Two guards inside the script below are worth naming, since neither is
# obvious from the code:
#
#   - the empty-checksum loop. An empty expected checksum is not a
#     checksum: busybox sha256sum can be talked into accepting a blank
#     digest line, which would turn this entire stage into theatre. A
#     missing per-arch ARG fails the build instead.
#   - CURL_OPTS (see just above) -- -f and the retry flags.
#
# (Both live in the comment rather than inline: a comment line inside a
# RUN continuation is stripped by BuildKit but is not portable across
# every Dockerfile parser, and this file has to build under podman/
# buildah too.)
RUN set -eux; \
    ARCH="${TARGETARCH:-$(uname -m | sed -e 's/x86_64/amd64/' -e 's/aarch64/arm64/')}"; \
    case "$ARCH" in \
      amd64) TRIVY_ASSET="Linux-64bit"; \
             TRIVY_SHA="${TRIVY_SHA256_AMD64}"; ORAS_SHA="${ORAS_SHA256_AMD64}"; \
             UNPACKER_SHA="${UNPACKER_SHA256_AMD64}"; \
             COSIGN_SHA="${COSIGN_SHA256_AMD64}" ;; \
      arm64) TRIVY_ASSET="Linux-ARM64"; \
             TRIVY_SHA="${TRIVY_SHA256_ARM64}"; ORAS_SHA="${ORAS_SHA256_ARM64}"; \
             UNPACKER_SHA="${UNPACKER_SHA256_ARM64}"; \
             COSIGN_SHA="${COSIGN_SHA256_ARM64}" ;; \
      *) echo "unsupported architecture: ${ARCH} -- add its release checksums above before building for it" >&2; exit 1 ;; \
    esac; \
    for sum in "$TRIVY_SHA" "$ORAS_SHA" "$UNPACKER_SHA" "$COSIGN_SHA"; do \
      [ -n "$sum" ] || { echo "empty expected checksum for ${ARCH}" >&2; exit 1; }; \
    done; \
    mkdir -p /out; \
    curl ${CURL_OPTS} -o /tmp/trivy.tar.gz "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_${TRIVY_ASSET}.tar.gz"; \
    echo "${TRIVY_SHA}  /tmp/trivy.tar.gz" | sha256sum -c -; \
    tar -xzf /tmp/trivy.tar.gz -C /out trivy; \
    curl ${CURL_OPTS} -o /tmp/oras.tar.gz "https://github.com/oras-project/oras/releases/download/v${ORAS_VERSION}/oras_${ORAS_VERSION}_linux_${ARCH}.tar.gz"; \
    echo "${ORAS_SHA}  /tmp/oras.tar.gz" | sha256sum -c -; \
    tar -xzf /tmp/oras.tar.gz -C /out oras; \
    curl ${CURL_OPTS} -o /tmp/unpacker.tar.gz "https://github.com/Sifungurux/unpacker/releases/download/v${UNPACKER_VERSION}/unpacker_${UNPACKER_VERSION}_linux_${ARCH}.tar.gz"; \
    echo "${UNPACKER_SHA}  /tmp/unpacker.tar.gz" | sha256sum -c -; \
    tar -xzf /tmp/unpacker.tar.gz -C /out unpacker; \
    curl ${CURL_OPTS} -o /out/cosign "https://github.com/sigstore/cosign/releases/download/v${COSIGN_VERSION}/cosign-linux-${ARCH}"; \
    echo "${COSIGN_SHA}  /out/cosign" | sha256sum -c -; \
    rm -f /tmp/*.tar.gz; \
    chmod 0755 /out/trivy /out/oras /out/unpacker /out/cosign

# --- runtime stage ---
# Alpine, not distroless, and that is a checked decision rather than an
# omission: four of this chart's own workloads run `sh -c` from THIS
# image -- the trivy/grype DB primer Jobs and refresh CronJobs (see
# charts/supply-chain-monitor/templates/monitor-api/) -- so a base
# without a shell breaks the vulnerability-DB pipeline every scan
# depends on. The monitor-api binary is static (CGO_ENABLED=0) and would
# drop into gcr.io/distroless/static unchanged the day those four stop
# needing a shell; nothing else here is in the way.
#
# What did go: curl and GNU tar, which existed only to fetch the tools
# above and now live in the `tools` stage instead, so the shipped image
# carries no downloader. busybox still provides sh, tar and wget --
# that is alpine, and the shell is load-bearing per the paragraph above.
FROM alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e
# ca-certificates is the one genuine runtime dependency: trivy, grype
# and oras all make TLS calls to registries and DB mirrors.
#
# `apk upgrade` first: the digest pins the base, but Alpine fixes
# packages in the 3.25 repo long before it republishes the base image.
# Measured 2026-12-25: the newest alpine:3.25 digest still shipped
# busybox/ssl_client 1.38.0-r9 (three High CVEs), while the repo had
# r13. This takes only 3.25-branch security updates on top of the
# pinned base; the shell the DB-pipeline Jobs need is still busybox.
RUN apk upgrade --no-cache && apk add --no-cache ca-certificates

# malcontent (the optional second malware scanner, MALWARE_SCANNER) is
# deliberately NOT installed here, and that is worth writing down so the
# next person does not spend the afternoon I did: upstream publishes no
# release binaries, and the binary inside cgr.dev/chainguard/malcontent
# is glibc-linked (`/lib/ld-linux-aarch64.so.1`, GLIBC_2.29). Copying it
# into this musl/alpine image builds fine and then fails at run time with
# "exec container process (missing dynamic library?)".
#
# So the malcontent scan-worker Job runs Chainguard's own image directly
# instead of this one -- see internal/scanner/isolated_malcontent.go. The
# in-process path (DISABLE_SCAN_ISOLATION) therefore needs a `mal` you
# provide yourself, on PATH, in an image derived from this one.

COPY --from=tools       /out/trivy       /usr/local/bin/trivy
COPY --from=tools       /out/oras        /usr/local/bin/oras
COPY --from=tools       /out/unpacker    /usr/local/bin/unpacker
COPY --from=grype-build /out/grype       /usr/local/bin/grype
COPY --from=tools       /out/cosign      /usr/local/bin/cosign
COPY --from=build       /out/monitor-api /usr/local/bin/monitor-api
COPY --from=umoci-build /out/umoci       /usr/local/bin/umoci

# nobody:nobody, alpine's built-in 65534 -- the same uid
# k8sjob.NewScanJob hardcodes for scan-worker pods. Every workload in
# this chart already pins runAsUser: 65534 explicitly, so this changes
# nothing in-cluster; it is here so that a bare `docker run`, or any
# future manifest that forgets, doesn't quietly get root. Set after the
# COPYs so those still run as root and land root-owned 0755 -- readable
# and executable by 65534, writable by nobody.
USER 65534:65534
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/monitor-api"]
