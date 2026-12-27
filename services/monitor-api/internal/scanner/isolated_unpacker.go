package scanner

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"strconv"
	"time"

	"github.com/kirk-pedersen/supply-chain-monitor/monitor-api/internal/artifact"
	"github.com/kirk-pedersen/supply-chain-monitor/monitor-api/internal/k8sjob"
)

// jobClient is the slice of *k8sjob.Client this scanner needs --
// narrowed to an interface so IsolatedUnpackerScanner is unit-testable
// with a fake instead of a real Kubernetes API server (see
// isolated_unpacker_test.go). *k8sjob.Client satisfies this as-is.
type jobClient interface {
	CreateJob(ctx context.Context, job *k8sjob.Job) error
	JobStatus(ctx context.Context, name string) (succeeded, failed bool, err error)
	FindPodForJob(ctx context.Context, jobName string) (string, error)
	PodLogs(ctx context.Context, podName string) (string, error)
	DeleteJob(ctx context.Context, name string) error
	Namespace() string
}

// IsolatedUnpackerConfig configures the Kubernetes Job
// IsolatedUnpackerScanner creates per scan. Mirrors the env vars
// UnpackerScanner itself takes (see main.go's runAPIServer), since
// they're just forwarded into the Job's container -- the actual
// unpacking/scanning code (UnpackerScanner) is unchanged and runs
// inside the Job's pod via `monitor-api scan-worker`.
type IsolatedUnpackerConfig struct {
	// Image is the container image the scan-worker Job runs --
	// almost always the same image monitor-api itself runs from
	// (SCAN_WORKER_IMAGE env var, defaults to monitor-api's own image
	// tag), since `monitor-api scan-worker` is the same binary.
	Image string
	// ServiceAccount is the Job pod's ServiceAccount -- deliberately
	// NOT monitor-api's own (see the scm-scan-worker ServiceAccount in
	// charts/supply-chain-monitor/templates/monitor-api/serviceaccount.yaml, which has zero
	// RBAC bound to it).
	ServiceAccount string

	ClamAddr          string
	UnpackerBin       string
	UnpackerInsecure  bool
	UnpackerPublic    bool
	UnpackerMaxFileMB int

	// RegistryAddr, RegistryCredentialsSecretName/UsernameKey/PasswordKey:
	// once set, the worker builds a dockerconfig.json (main.go's
	// writeDockerConfig, keyed to RegistryAddr) and passes it to
	// unpacker's own --config flag, authenticating the image pull
	// against scm-registry's token-auth (see docs/architecture.md's
	// registry-auth section). Empty RegistryCredentialsSecretName
	// disables this, the pre-registry-auth default -- RegistryAddr is
	// forwarded as a plain env var (not a secret) regardless, harmless
	// on its own since it's not credential material.
	RegistryAddr                  string
	RegistryCredentialsSecretName string
	RegistryUsernameKey           string
	RegistryPasswordKey           string

	// VerboseLogs, forwarded to the worker as SCM_SCAN_VERBOSE, makes
	// this Job set scanner.VerboseScanLogs at startup (see main.go's
	// runScanWorker) -- see VerboseScanLogs's own comment in scanner.go.
	// Sourced from SCAN_WORKER_VERBOSE_LOGS in runAPIServer (values.yaml's
	// monitorApi.scanWorker.verboseLogs), off by default.
	VerboseLogs bool

	// PollInterval controls how often Scan checks the Job's status.
	// Defaults to 2s if zero.
	PollInterval time.Duration
	// ActiveDeadlineSeconds bounds how long Kubernetes lets the Job's
	// pod run before killing it outright, as a backstop in addition to
	// the worker's own internal scan timeout (main.go's
	// runScanWorker), which k8sjob.NewScanJob sets to 90% of this.
	// Defaults to 330 (5m30s) if zero.
	ActiveDeadlineSeconds int64

	CPURequest, MemoryRequest, EphemeralStorageRequest string
	CPULimit, MemoryLimit, EphemeralStorageLimit       string
}

func (c IsolatedUnpackerConfig) withDefaults() IsolatedUnpackerConfig {
	if c.Image == "" {
		c.Image = "monitor-api:dev"
	}
	if c.ServiceAccount == "" {
		c.ServiceAccount = "scm-scan-worker"
	}
	if c.PollInterval <= 0 {
		c.PollInterval = 2 * time.Second
	}
	if c.ActiveDeadlineSeconds <= 0 {
		c.ActiveDeadlineSeconds = 330
	}
	if c.CPURequest == "" {
		c.CPURequest = "200m"
	}
	if c.MemoryRequest == "" {
		c.MemoryRequest = "256Mi"
	}
	if c.EphemeralStorageRequest == "" {
		// Same pull-and-extract work, same numbers, as the "image"-mode
		// trivy/grype Jobs -- see isolated.go for the measurements and
		// for why the request stays well under the limit.
		c.EphemeralStorageRequest = ephemeralStorageRequestFor("image")
	}
	if c.CPULimit == "" {
		c.CPULimit = "1"
	}
	if c.MemoryLimit == "" {
		c.MemoryLimit = "1Gi"
	}
	if c.EphemeralStorageLimit == "" {
		// Was 2Gi, which the measured 2395Mi peak
		// (mcr.microsoft.com/playwright:v1.44.0) already exceeded. Read
		// isolated.go's ceiling note before raising it again.
		c.EphemeralStorageLimit = ephemeralStorageLimitFor("image")
	}
	if c.RegistryCredentialsSecretName != "" {
		if c.RegistryUsernameKey == "" {
			c.RegistryUsernameKey = "REGISTRY_USERNAME"
		}
		if c.RegistryPasswordKey == "" {
			c.RegistryPasswordKey = "REGISTRY_PASSWORD"
		}
	}
	return c
}

// IsolatedUnpackerScanner scans an `image` artifact for malware the
// same way UnpackerScanner does (pull + unpack + stream every file to
// ClamAV), but runs that work in a dedicated, short-lived Kubernetes
// Job instead of inside monitor-api's own long-running process.
//
// Why: UnpackerScanner pulls and parses arbitrary, potentially
// malicious image content via third-party libraries (oras-go /
// go-containerregistry / umoci). Running that in-process meant a
// parsing bug in any of them had the same blast radius as a bug in
// monitor-api itself -- the same process that holds every artifact's
// findings and the Postgres connection. A Job-per-scan gives each scan
// its own pod: a read-only root filesystem, every Linux capability
// dropped, a non-root user, no ServiceAccount token, and resource/time
// limits that can't affect the API server pod at all. See
// docs/architecture.md ("Isolating the unpack+scan step").
type IsolatedUnpackerScanner struct {
	client jobClient
	cfg    IsolatedUnpackerConfig
}

func NewIsolatedUnpackerScanner(client jobClient, cfg IsolatedUnpackerConfig) *IsolatedUnpackerScanner {
	return &IsolatedUnpackerScanner{client: client, cfg: cfg.withDefaults()}
}

func randomJobName() (string, error) {
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return "scm-scan-" + hex.EncodeToString(b), nil
}

// Bucket implements BucketAffinity: this Job always runs
// UnpackerScanner's exact code (see runScanWorker in main.go), which
// only ever produces Source: "clamav" findings -- always "malware".
func (s *IsolatedUnpackerScanner) Bucket() string { return "malware" }

func (s *IsolatedUnpackerScanner) Scan(ctx context.Context, ref string) ([]artifact.Finding, error) {
	name, err := randomJobName()
	if err != nil {
		return nil, fmt.Errorf("generate scan job name: %w", err)
	}

	var secretEnv []k8sjob.SecretEnvVar
	if s.cfg.RegistryCredentialsSecretName != "" {
		secretEnv = append(secretEnv,
			k8sjob.SecretEnvVar{Name: "REGISTRY_USERNAME", SecretName: s.cfg.RegistryCredentialsSecretName, SecretKey: s.cfg.RegistryUsernameKey},
			k8sjob.SecretEnvVar{Name: "REGISTRY_PASSWORD", SecretName: s.cfg.RegistryCredentialsSecretName, SecretKey: s.cfg.RegistryPasswordKey},
		)
	}

	job := k8sjob.NewScanJob(k8sjob.ScanJobConfig{
		Name:                  name,
		Namespace:             s.client.Namespace(),
		Image:                 s.cfg.Image,
		ServiceAccount:        s.cfg.ServiceAccount,
		Command:               []string{"/usr/local/bin/monitor-api", "scan-worker"},
		ActiveDeadlineSeconds: s.cfg.ActiveDeadlineSeconds,
		Env: unpackerWorkerEnv(map[string]string{
			"SCM_SCAN_REF":         ref,
			"CLAMAV_ADDR":          s.cfg.ClamAddr,
			"UNPACKER_BIN":         s.cfg.UnpackerBin,
			"UNPACKER_INSECURE":    strconv.FormatBool(s.cfg.UnpackerInsecure),
			"UNPACKER_PUBLIC":      strconv.FormatBool(s.cfg.UnpackerPublic),
			"UNPACKER_MAX_FILE_MB": strconv.Itoa(s.cfg.UnpackerMaxFileMB),
			// Only actually used by the worker to key the dockerconfig.json
			// it builds when REGISTRY_USERNAME is also set (see
			// main.go's writeDockerConfig) -- harmless to always forward.
			"REGISTRY_ADDR": s.cfg.RegistryAddr,
			// See VerboseLogs's own comment.
			"SCM_SCAN_VERBOSE": strconv.FormatBool(s.cfg.VerboseLogs),
		}),
		SecretEnvVars:           secretEnv,
		CPURequest:              s.cfg.CPURequest,
		MemoryRequest:           s.cfg.MemoryRequest,
		EphemeralStorageRequest: s.cfg.EphemeralStorageRequest,
		CPULimit:                s.cfg.CPULimit,
		MemoryLimit:             s.cfg.MemoryLimit,
		EphemeralStorageLimit:   s.cfg.EphemeralStorageLimit,
	})

	// Cleanup always runs, and always with its own short-lived,
	// never-already-canceled context -- ctx may be at (or past) its
	// deadline by the time we get here (e.g. the poll loop below timed
	// out), and internal/api/scan.go already learned this lesson
	// once: never make cleanup/completion depend on a context that
	// might already be dead. Registered *before* CreateJob is even
	// attempted, not after: a defer only runs if control reached the
	// defer statement, so registering it after the CreateJob
	// error-check meant a CreateJob failure returned before cleanup was
	// ever armed -- a real bug (caught by go test actually running for
	// the first time, not by this file's own review, since no Go
	// toolchain exists in the sandbox this project was originally built
	// in). CreateJob can fail after the Job was actually created
	// server-side (e.g. the response timed out but the API server still
	// processed it), so DeleteJob still needs to at least try.
	defer func() {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		_ = s.client.DeleteJob(cleanupCtx, name)
	}()

	if err := s.client.CreateJob(ctx, job); err != nil {
		return nil, fmt.Errorf("create scan job for %q: %w", ref, err)
	}

	if err := s.waitForCompletion(ctx, name); err != nil {
		return nil, fmt.Errorf("scan job for %q: %w", ref, err)
	}

	pod, err := s.client.FindPodForJob(ctx, name)
	if err != nil {
		return nil, fmt.Errorf("find pod for finished scan job %q: %w", name, err)
	}
	logs, err := s.client.PodLogs(ctx, pod)
	if err != nil {
		return nil, fmt.Errorf("read logs for scan job %q: %w", name, err)
	}

	result, err := ExtractWorkerResult(logs)
	if err != nil {
		return nil, fmt.Errorf("scan job %q %w", name, err)
	}
	if result.Error != "" {
		// With the findings: UnpackerScanner reports an error for a scan
		// that only got through part of the image, and a match in that
		// part is still a match.
		return result.Findings, fmt.Errorf("%s", result.Error)
	}
	return result.Findings, nil
}

// waitForCompletion delegates to the shared wait loop -- see waitForJob
// in jobwait.go for the retry and backoff behaviour, and why polling
// every Job at a flat interval was enough to saturate this project's
// API server at SCAN_CONCURRENCY=8.
func (s *IsolatedUnpackerScanner) waitForCompletion(ctx context.Context, name string) error {
	return waitForJob(ctx, s.client, name, "scan job", s.cfg.PollInterval)
}

// Kind implements ScanKind. Same kind as the in-process unpacker scanner:
// the cap bounds concurrent runs of the TOOL, and whether it runs in a
// Job or in this process does not change what it costs to run.
func (s *IsolatedUnpackerScanner) Kind() string { return "unpacker" }

// unpackerWorkerEnv forwards REF_HOST_ALLOWLIST into the Job.
//
// This worker runs "monitor-api scan-worker", which calls the same
// RegistryFetcher -> ValidateRef this process does, reading the same
// variable -- so without it the Job REFUSES the in-cluster registry it
// exists to pull from, and the refusal happens before any pull is
// attempted. The isolated trivy and grype scanners already do this; the
// unpacker one did not, which is why malware scanning of any image in
// scm-registry failed with "is an in-cluster service address -- refused"
// while CVE scanning of the same image worked.
//
// Found by actually scanning an image from the in-cluster registry,
// which apparently had never been done -- the two scanners that forward
// it were enough to make the failure look like a partial success
// (status "scanned", one scan error).
func unpackerWorkerEnv(env map[string]string) map[string]string {
	if allow := os.Getenv(RefHostAllowlistEnv); allow != "" {
		env[RefHostAllowlistEnv] = allow
	}
	return env
}
