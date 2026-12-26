package scanner

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"time"
)

// GeneratedDocument is one SBOM/SARIF document derived from an image
// scan's raw trivy JSON report -- see GenerateImageDocuments. Kind is a
// plain string (artifact.DocumentKindSBOM/DocumentKindSARIF) rather
// than importing internal/artifact here just for two constants.
type GeneratedDocument struct {
	Kind        string
	ContentType string
	Content     []byte
}

// GenerateImageDocuments derives a CycloneDX SBOM and a SARIF report
// from rawJSON (trivy's own `--format json` output -- see
// TrivyScanner.ScanRaw, already produced for the same scan) via `trivy
// convert`, rather than re-scanning the image a second or third time.
// `--scanners vuln` on the cyclonedx conversion keeps the vulnerability
// data already present in rawJSON in the generated SBOM -- without it,
// trivy convert produces a component inventory only (confirmed via
// trivy's own CLI: "'--format cyclonedx' disables security scanning"
// unless this flag is passed); it does not trigger a re-scan, it only
// controls what the converter includes from the report it's already
// been given.
//
// Best-effort, mirroring Artifact.Digest's convention (see that
// field's comment): returns whatever documents it managed to generate
// plus every error encountered, never a single all-or-nothing failure
// -- a SARIF conversion failing shouldn't also discard a successfully
// generated SBOM, and neither should ever fail the scan that produced
// rawJSON in the first place (see runScanWorker's caller).
//
// trivy convert only accepts a file path argument, not stdin, so
// rawJSON is written to a temp file under dir first and removed
// afterward. dir must be writable -- runScanWorker passes the
// scan-worker Job's /tmp scratch emptyDir (see k8sjob.NewScanJob),
// since the rest of that pod's root filesystem is deliberately
// read-only.
func GenerateImageDocuments(ctx context.Context, rawJSON []byte, dir, toolVersion string) ([]GeneratedDocument, []error) {
	reportFile, err := os.CreateTemp(dir, "trivy-report-*.json")
	if err != nil {
		return nil, []error{fmt.Errorf("write trivy report for conversion: %w", err)}
	}
	reportPath := reportFile.Name()
	defer os.Remove(reportPath)

	if _, err := reportFile.Write(rawJSON); err != nil {
		reportFile.Close()
		return nil, []error{fmt.Errorf("write trivy report for conversion: %w", err)}
	}
	if err := reportFile.Close(); err != nil {
		return nil, []error{fmt.Errorf("write trivy report for conversion: %w", err)}
	}

	var docs []GeneratedDocument
	var errs []error

	if content, err := runTrivyConvert(ctx, reportPath, "cyclonedx", "--scanners", "vuln"); err != nil {
		errs = append(errs, fmt.Errorf("generate sbom: %w", err))
	} else {
		// Enriched before upload, never in storage (M-new-1). A failure
		// keeps trivy's document as-is: a less complete SBOM beats none.
		if enriched, eerr := EnrichCycloneDX(content, toolVersion); eerr != nil {
			errs = append(errs, fmt.Errorf("enrich sbom (stored unenriched): %w", eerr))
		} else {
			content = enriched
		}
		docs = append(docs, GeneratedDocument{Kind: "sbom", ContentType: "application/vnd.cyclonedx+json", Content: content})
	}

	if content, err := runTrivyConvert(ctx, reportPath, "sarif"); err != nil {
		errs = append(errs, fmt.Errorf("generate sarif: %w", err))
	} else {
		docs = append(docs, GeneratedDocument{Kind: "sarif", ContentType: "application/sarif+json", Content: content})
	}

	return docs, errs
}

// runTrivyConvert runs `trivy convert --format <format> [extraArgs...]
// <reportPath>` and returns its stdout -- confirmed directly against
// trivy (v0.72, this project's pinned version, see Dockerfile) that
// omitting -o writes the converted document to stdout as clean JSON,
// with any informational logging going to stderr instead, so no -o/temp
// output file is needed here the way reportPath itself needed one.
//
// Its own short timeout (rather than inheriting whatever's left of the
// caller's overall scan budget) reflects that this is a fast, local
// reformat of data trivy already produced -- not a network operation --
// so a slow conversion is a strong signal something's actually wrong,
// worth failing on its own terms rather than silently eating whatever
// time happens to remain in ctx.
func runTrivyConvert(ctx context.Context, reportPath, format string, extraArgs ...string) ([]byte, error) {
	cctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()

	args := append([]string{"convert", "--format", format}, extraArgs...)
	args = append(args, reportPath)

	cmd := exec.CommandContext(cctx, "trivy", args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("trivy convert --format %s: %w (%s)", format, err, stderr.String())
	}
	return stdout.Bytes(), nil
}

// UploadDocument POSTs a generated document to monitor-api's
// POST /api/v1/artifacts/{id}/documents/{kind} endpoint. This is how a
// scan-worker Job hands a generated SBOM/SARIF document back to
// monitor-api -- see GenerateImageDocuments' own comment for why this
// exists instead of returning the bytes through the existing pod-logs/
// WorkerResult channel used for findings (that channel is a single
// small JSON line; these documents commonly run 10-20MB for a
// real-world image).
//
// Authenticates with the same shared Bearer API key every other
// request in this system already uses (see internal/api/router.go's
// withAuth) -- no separate auth scheme needed for this one caller.
func UploadDocument(ctx context.Context, apiBaseURL, apiKey, artifactID, kind, contentType string, content []byte) error {
	url := strings.TrimRight(apiBaseURL, "/") + "/api/v1/artifacts/" + artifactID + "/documents/" + kind
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(content))
	if err != nil {
		return fmt.Errorf("build %s document upload request: %w", kind, err)
	}
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("Authorization", "Bearer "+apiKey)

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return fmt.Errorf("upload %s document: %w", kind, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("upload %s document: server returned %d: %s", kind, resp.StatusCode, string(body))
	}
	return nil
}

// maxDocumentDownloadBytes bounds what DownloadDocument will read into
// memory. Generated SBOMs for real-world images run 10-20MB (see
// UploadDocument), so this leaves an order of magnitude of headroom
// while still refusing to be fed an unbounded stream by a compromised
// or misbehaving API.
const maxDocumentDownloadBytes = 256 << 20

// DownloadDocument GETs a stored document back from monitor-api's
// GET /api/v1/artifacts/{id}/documents/{kind} endpoint and writes it to
// a file in dir, returning that path.
//
// The read counterpart of UploadDocument, and it exists for exactly one
// caller: the sbom re-evaluation worker (runScanWorker's "sbom-doc"
// mode), which re-runs grype against an image's already-generated SBOM
// instead of pulling and re-scanning the image. That document lives in
// Postgres, so unlike "sbom" mode there is no registry ref to fetch --
// this is the only way into the Job.
//
// Written to disk rather than returned as bytes because that is what
// GrypeSBOMScanner takes ("sbom:<path>", see grype_sbom.go), and the
// caller is responsible for cleaning the file up.
func DownloadDocument(ctx context.Context, apiBaseURL, apiKey, artifactID, kind, dir string) (string, error) {
	url := strings.TrimRight(apiBaseURL, "/") + "/api/v1/artifacts/" + artifactID + "/documents/" + kind
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", fmt.Errorf("build %s document download request: %w", kind, err)
	}
	req.Header.Set("Authorization", "Bearer "+apiKey)

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("download %s document: %w", kind, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return "", fmt.Errorf("download %s document: server returned %d: %s", kind, resp.StatusCode, string(body))
	}

	f, err := os.CreateTemp(dir, "scm-"+kind+"-*.json")
	if err != nil {
		return "", fmt.Errorf("create local %s document file: %w", kind, err)
	}
	defer f.Close()

	written, err := io.Copy(f, io.LimitReader(resp.Body, maxDocumentDownloadBytes))
	if err != nil {
		os.Remove(f.Name())
		return "", fmt.Errorf("write local %s document file: %w", kind, err)
	}
	// An empty document is a real failure mode worth naming here rather
	// than letting grype report a confusing parse error: it is what a
	// deployment sees when HasSBOM is true but the stored bytes never
	// made it (see the project's own "zero files scanned reads as
	// clean" lesson -- an empty input that scans cleanly is worse than
	// an error).
	if written == 0 {
		os.Remove(f.Name())
		return "", fmt.Errorf("download %s document: server returned an empty document", kind)
	}
	return f.Name(), nil
}

// SBOMToolName is how this service names itself in a generated SBOM's
// metadata.tools.
const SBOMToolName = "supply-chain-monitor"

// EnrichCycloneDX adds the CISA 2026 SBOM minimum elements trivy's
// CycloneDX output lacks and this service can truthfully supply:
//
//   - metadata.lifecycles [{phase: "post-build"}] (generation context):
//     every generated SBOM here is derived from a built image;
//   - this service in metadata.tools.components (tool name + version),
//     next to trivy, which trivy already records.
//
// Nothing else is touched: components, hashes, licenses and the
// dependency graph pass through as raw bytes, so ParseSBOMComponents
// reads an enriched document exactly as it reads a plain one.
// Idempotent. Author and signature are deliberately NOT supplied -- see
// docs/operations.md, "SBOM conformance".
//
// ponytail: decodes the top level into raw messages, ~3x the document
// in memory at peak; stream the rewrite if SBOMs outgrow the worker.
func EnrichCycloneDX(doc []byte, toolVersion string) ([]byte, error) {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(doc, &top); err != nil {
		return doc, fmt.Errorf("parse cyclonedx: %w", err)
	}
	if string(top["bomFormat"]) != `"CycloneDX"` {
		return doc, fmt.Errorf("not a CycloneDX document")
	}
	meta := map[string]json.RawMessage{}
	if raw, ok := top["metadata"]; ok {
		if err := json.Unmarshal(raw, &meta); err != nil {
			return doc, fmt.Errorf("parse metadata: %w", err)
		}
	}
	if _, ok := meta["lifecycles"]; !ok {
		meta["lifecycles"] = json.RawMessage(`[{"phase":"post-build"}]`)
	}
	if toolVersion == "" {
		toolVersion = "unknown"
	}
	self := map[string]string{"type": "application", "name": SBOMToolName, "version": toolVersion}
	tools := map[string]json.RawMessage{}
	if raw, ok := meta["tools"]; ok && len(raw) > 0 && raw[0] == '{' {
		if err := json.Unmarshal(raw, &tools); err != nil {
			return doc, fmt.Errorf("parse metadata.tools: %w", err)
		}
	} else if ok {
		// CycloneDX <1.5's legacy tools ARRAY: append in that shape.
		var legacy []json.RawMessage
		if err := json.Unmarshal(raw, &legacy); err != nil {
			return doc, fmt.Errorf("parse metadata.tools: %w", err)
		}
		if !hasNamedEntry(legacy) {
			b, _ := json.Marshal(map[string]string{"name": SBOMToolName, "version": toolVersion})
			legacy = append(legacy, b)
		}
		meta["tools"], _ = json.Marshal(legacy)
		tools = nil
	}
	if tools != nil {
		var comps []json.RawMessage
		if raw, ok := tools["components"]; ok {
			if err := json.Unmarshal(raw, &comps); err != nil {
				return doc, fmt.Errorf("parse metadata.tools.components: %w", err)
			}
		}
		if !hasNamedEntry(comps) {
			b, _ := json.Marshal(self)
			comps = append(comps, b)
		}
		tools["components"], _ = json.Marshal(comps)
		meta["tools"], _ = json.Marshal(tools)
	}
	var err error
	if top["metadata"], err = json.Marshal(meta); err != nil {
		return doc, err
	}
	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	enc.SetEscapeHTML(false) // keep purls/licenses byte-identical apart from whitespace
	if err := enc.Encode(top); err != nil {
		return doc, err
	}
	return out.Bytes(), nil
}

func hasNamedEntry(entries []json.RawMessage) bool {
	for _, e := range entries {
		var t struct {
			Name string `json:"name"`
		}
		if json.Unmarshal(e, &t) == nil && t.Name == SBOMToolName {
			return true
		}
	}
	return false
}
