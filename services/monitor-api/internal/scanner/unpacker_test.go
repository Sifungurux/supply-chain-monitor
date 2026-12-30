package scanner

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// writeFakeUnpacker writes a small shell script standing in for the
// real `unpacker` binary (github.com/Sifungurux/unpacker), returning
// its path. UnpackerScanner.Scan always builds argv as
// ["--output-dir", tmpDir, (--insecure), (--public), ref] -- "--output-dir"
// and its value come first, before any flags -- so a fake script can
// rely on $1/$2 positionally without parsing the rest of argv at all.
// script is the shell body that runs with $1="--output-dir", $2=<the
// output dir>; it's responsible for creating whatever
// $2/image/... layout (or not) the test needs, and for its own exit
// code.
func writeFakeUnpacker(t *testing.T, script string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "fake-unpacker.sh")
	content := "#!/bin/sh\n" + script + "\n"
	if err := os.WriteFile(path, []byte(content), 0o755); err != nil {
		t.Fatalf("write fake unpacker script: %v", err)
	}
	return path
}

func newTestUnpackerScanner(t *testing.T, clamAddr, unpackerScript string, maxFileSize int64) *UnpackerScanner {
	t.Helper()
	return NewUnpackerScanner(clamAddr, writeFakeUnpacker(t, unpackerScript), false, false, maxFileSize, "")
}

func TestUnpackerScanner_Bucket(t *testing.T) {
	s := NewUnpackerScanner("127.0.0.1:1", "unpacker", false, false, 0, "")
	if got := s.Bucket(); got != "malware" {
		t.Fatalf("Bucket() = %q, want %q", got, "malware")
	}
}

func TestUnpackerScanner_Scan_HappyPathFindsMalwareAmongCleanFiles(t *testing.T) {
	addr := startFakeClamd(t, func(received []byte) string {
		if string(received) == "malware content" {
			return "stream: Eicar-Test-Signature FOUND"
		}
		return "stream: OK"
	})
	script := `
mkdir -p "$2/image/sub"
printf 'clean content' > "$2/image/clean.txt"
printf 'malware content' > "$2/image/sub/bad.txt"
`
	s := newTestUnpackerScanner(t, addr, script, 0)

	findings, err := s.Scan(context.Background(), "ref-does-not-matter:latest")
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("findings = %+v, want exactly one", findings)
	}
	f := findings[0]
	if f.Source != "clamav" || f.Severity != "critical" || f.ID != "clamav-signature-match" {
		t.Errorf("finding = %+v, want the standard clamav-signature-match shape", f)
	}
	// Title includes the path relative to the unpacked image root, so
	// the specific infected file (not just "something matched") is
	// visible from the finding alone.
	if !strings.Contains(f.Title, "sub/bad.txt") {
		t.Errorf("Title = %q, want it to include the relative path %q", f.Title, "sub/bad.txt")
	}
}

// TestUnpackerScanner_Scan_DockerConfigPathIsPassedThrough confirms
// dockerConfigPath (set once registry auth is enabled -- see
// main.go's writeDockerConfig) reaches unpacker as --config, the flag
// docs/architecture.md's Roadmap already identified unpacker supports
// for exactly this. The fake script records argv to argvFile, a fixed
// path outside the ephemeral scm-unpack-* dir Scan creates and cleans
// up itself, so it survives long enough for this test to read it back.
func TestUnpackerScanner_Scan_DockerConfigPathIsPassedThrough(t *testing.T) {
	// A real (clean) file and a reachable clamd, because this test is
	// about argv and wants the scan itself to succeed. An empty image/
	// is now an error in its own right -- see
	// TestUnpackerScanner_Scan_EmptyImageDirIsAnError.
	addr := startFakeClamd(t, func([]byte) string { return "stream: OK" })
	argvFile := filepath.Join(t.TempDir(), "argv.txt")
	script := `mkdir -p "$2/image"
printf 'clean' > "$2/image/f.txt"
echo "$@" > ` + argvFile
	s := newTestUnpackerScanner(t, addr, script, 0)
	s.dockerConfigPath = "/creds/dockerconfig.json"

	if _, err := s.Scan(context.Background(), "ref-does-not-matter:latest"); err != nil {
		t.Fatalf("Scan: %v", err)
	}

	got, err := os.ReadFile(argvFile)
	if err != nil {
		t.Fatalf("read recorded argv: %v", err)
	}
	if !strings.Contains(string(got), "--config /creds/dockerconfig.json") {
		t.Errorf("argv = %q, want it to include \"--config /creds/dockerconfig.json\"", string(got))
	}
}

// unpacker gives up after 10 minutes unless told otherwise, so the scan's
// own budget has to reach it: a caller allowing longer would otherwise be
// cut short by a limit nothing here configures.
func TestUnpackerScanner_Scan_PassesTheRemainingBudgetAsTimeout(t *testing.T) {
	addr := startFakeClamd(t, func([]byte) string { return "stream: OK" })
	argvFile := filepath.Join(t.TempDir(), "argv.txt")
	s := newTestUnpackerScanner(t, addr, `mkdir -p "$2/image"
printf 'clean' > "$2/image/f.txt"
printf '%s\n' "$@" > `+argvFile, 0)

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel()
	if _, err := s.Scan(ctx, "ref-does-not-matter:latest"); err != nil {
		t.Fatalf("Scan: %v", err)
	}

	raw, err := os.ReadFile(argvFile)
	if err != nil {
		t.Fatalf("read recorded argv: %v", err)
	}
	argv := strings.Split(strings.TrimSpace(string(raw)), "\n")
	for i, arg := range argv {
		if arg != "--timeout" || i+1 == len(argv) {
			continue
		}
		got, err := time.ParseDuration(argv[i+1])
		if err != nil {
			t.Fatalf("--timeout %q does not parse: %v", argv[i+1], err)
		}
		if got <= 19*time.Minute || got > 20*time.Minute {
			t.Errorf("--timeout = %s, want what is left of the scan's 20m", got)
		}
		return
	}
	t.Errorf("argv = %q, want a --timeout", argv)
}

func TestUnpackerScanner_Scan_UnpackerFailureIsReturnedWithItsOutput(t *testing.T) {
	script := `
echo "pulling ref with oras" >&2
echo "oras: manifest unknown" >&2
exit 1
`
	s := newTestUnpackerScanner(t, "127.0.0.1:1", script, 0)

	_, err := s.Scan(context.Background(), "missing:tag")
	if err == nil {
		t.Fatal("expected an error when the unpacker binary exits nonzero, got nil")
	}
	if !strings.Contains(err.Error(), "unpacker failed for") || !strings.Contains(err.Error(), "manifest unknown") {
		t.Fatalf("error = %q, want it to include both the failure context and the captured output", err.Error())
	}
}

func TestUnpackerScanner_Scan_MissingImageDirIsAnError(t *testing.T) {
	// Exits 0 (a "successful" run, as far as the process exit code
	// goes) but never creates <output-dir>/image -- e.g. a future
	// unpacker version changing its documented output layout.
	s := newTestUnpackerScanner(t, "127.0.0.1:1", "exit 0", 0)

	_, err := s.Scan(context.Background(), "ref")
	if err == nil {
		t.Fatal("expected an error when unpacker doesn't produce an image/ directory, got nil")
	}
	if !strings.Contains(err.Error(), "did not produce") {
		t.Fatalf("error = %q, want it to mention the missing image directory", err.Error())
	}
}

// Skipping oversized files must not stop the rest of the image being
// scanned. Split from the all-skipped case below, which is now an error:
// the two used to be one test asserting only "no error", which could not
// tell "skipped the big one, scanned the small one" from "scanned
// nothing at all".
func TestUnpackerScanner_Scan_OversizedFilesAreSkippedButTheRestIsScanned(t *testing.T) {
	// Everything clamd sees is reported as malware, so a finding count
	// of exactly one proves the oversized file never reached it -- and
	// that the small one did.
	addr := startFakeClamd(t, func(received []byte) string {
		return "stream: Eicar-Test-Signature FOUND"
	})
	script := `
mkdir -p "$2/image"
printf 'this content is well over the ten byte limit' > "$2/image/big.txt"
printf 'small' > "$2/image/small.txt"
`
	s := newTestUnpackerScanner(t, addr, script, 10) // maxFileSize=10 bytes

	findings, err := s.Scan(context.Background(), "ref")
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("findings = %+v, want exactly one -- big.txt is over maxFileSize and must never reach clamd", findings)
	}
	if !strings.Contains(findings[0].Title, "small.txt") {
		t.Errorf("finding = %q, want it to name small.txt", findings[0].Title)
	}
}

// An image where EVERY file is over the limit means clamd was handed
// nothing. Reporting that as clean records the artifact malware-free on
// the strength of a scan that opened no bytes, so it is an error -- and
// the message has to name the limit, because raising
// monitorApi.unpacker.maxFileMB is the fix.
func TestUnpackerScanner_Scan_EveryFileSkippedIsAnError(t *testing.T) {
	addr := startFakeClamd(t, func([]byte) string { return "stream: OK" })
	script := `
mkdir -p "$2/image"
printf 'this content is well over the ten byte limit' > "$2/image/big.txt"
`
	s := newTestUnpackerScanner(t, addr, script, 10)

	_, err := s.Scan(context.Background(), "ref")
	if err == nil {
		t.Fatal("Scan returned nil error with every file skipped -- that records an image nobody opened as clean")
	}
	if !strings.Contains(err.Error(), "maxFileMB") {
		t.Errorf("error = %q, want it to name the limit that has to be raised", err)
	}
}

// The failure this whole guard exists for: unpacker exits 0 having
// produced an empty image/ (measured against a multi-arch index, where
// it downloads no blobs at all). The stat succeeds, the walk finds
// nothing, and before this the artifact came back malware-clean.
func TestUnpackerScanner_Scan_EmptyImageDirIsAnError(t *testing.T) {
	addr := startFakeClamd(t, func([]byte) string { return "stream: OK" })
	s := newTestUnpackerScanner(t, addr, `mkdir -p "$2/image"`, 0)

	findings, err := s.Scan(context.Background(), "ref")
	if err == nil {
		t.Fatalf("Scan returned nil error and %d findings for an empty image dir -- "+
			"an unpack that produced nothing must not read as clean", len(findings))
	}
	if !strings.Contains(err.Error(), "no regular files") {
		t.Errorf("error = %q, want it to say the unpacked image had no files", err)
	}
}

func TestUnpackerScanner_Scan_AllFilesFailingToScanIsAnError(t *testing.T) {
	// Bind then close -- guaranteed nothing is listening.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	unreachable := ln.Addr().String()
	if err := ln.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	script := `
mkdir -p "$2/image"
printf 'irrelevant' > "$2/image/a.txt"
printf 'irrelevant' > "$2/image/b.txt"
`
	s := newTestUnpackerScanner(t, unreachable, script, 0)

	_, err = s.Scan(context.Background(), "ref")
	if err == nil {
		t.Fatal("expected an error when clamd is unreachable for every file, got nil")
	}
	if !strings.Contains(err.Error(), "clamav scan failed for all") {
		t.Fatalf("error = %q, want it to say every file's scan failed", err.Error())
	}
}

// One file's scan failing (not every file) has to be reported: an image
// with files nobody checked is not a clean image, and a nil error here
// had the API record it as one. The findings from the files that WERE
// checked must still come back with the error.
// The fake clamd server below fails only the very first connection it
// accepts (draining the client's INSTREAM chunks first, so the client's
// writes don't race a connection reset, then closing without a reply --
// a real reply-read failure, not a write-side one) and replies normally
// to every connection after that.
func TestUnpackerScanner_Scan_OneFailingFileIsAnErrorButKeepsOtherFindings(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	var mu sync.Mutex
	connCount := 0
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()

				handshake := make([]byte, len("zINSTREAM\x00"))
				if _, err := io.ReadFull(conn, handshake); err != nil {
					return
				}
				sizeBuf := make([]byte, 4)
				for {
					if _, err := io.ReadFull(conn, sizeBuf); err != nil {
						return
					}
					size := binary.BigEndian.Uint32(sizeBuf)
					if size == 0 {
						break
					}
					chunk := make([]byte, size)
					if _, err := io.ReadFull(conn, chunk); err != nil {
						return
					}
				}

				mu.Lock()
				connCount++
				isFirst := connCount == 1
				mu.Unlock()

				if isFirst {
					// Close without replying -- the client's final
					// ReadString('\x00') fails, a real reply-read error.
					return
				}
				_, _ = conn.Write([]byte("stream: Eicar-Test-Signature FOUND\x00"))
			}(conn)
		}
	}()

	script := `
mkdir -p "$2/image"
printf 'a' > "$2/image/a-fails.txt"
printf 'b' > "$2/image/b-succeeds.txt"
`
	s := newTestUnpackerScanner(t, ln.Addr().String(), script, 0)

	findings, err := s.Scan(context.Background(), "ref")
	if err == nil || !strings.Contains(err.Error(), "clamav could not check 1 of 2 files") {
		t.Fatalf("err = %v, want it to say 1 of 2 files was not checked", err)
	}
	if len(findings) != 1 {
		t.Fatalf("findings = %+v, want the match from the file that was checked", findings)
	}
}

// Files go to clamd several at a time: one by one, an ordinary node
// image did not finish within the scan's deadline.
func TestUnpackerScanner_Scan_FilesAreScannedConcurrently(t *testing.T) {
	const files = 40
	var mu sync.Mutex
	inFlight, peak := 0, 0
	addr := startFakeClamd(t, func([]byte) string {
		mu.Lock()
		inFlight++
		peak = max(peak, inFlight)
		mu.Unlock()
		time.Sleep(20 * time.Millisecond)
		mu.Lock()
		inFlight--
		mu.Unlock()
		return "stream: Eicar-Test-Signature FOUND"
	})
	s := newTestUnpackerScanner(t, addr, fmt.Sprintf(`
mkdir -p "$2/image"
i=0; while [ $i -lt %d ]; do printf x > "$2/image/$i"; i=$((i+1)); done
`, files), 0)

	findings, err := s.Scan(context.Background(), "ref")
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if len(findings) != files {
		t.Errorf("%d findings, want one for each of the %d files", len(findings), files)
	}
	if peak < 2 || peak > clamdConcurrency {
		t.Errorf("at most %d files in flight, want 2 to %d", peak, clamdConcurrency)
	}
}

// TestUnpackerScanner_Scan_InsecureIsScopedToTheLocalRegistry is report
// S4 leg 3 at the unpacker call site.
//
// UNPACKER_INSECURE is deployment-wide and exists for one host:
// scm-registry serving plain HTTP in a dev cluster. Before this it was
// appended to EVERY pull, so enabling it also dropped TLS verification
// for docker.io in the same process, on the same code path, with
// nothing in the output saying so.
//
// The scanner is constructed with insecure=true throughout -- the flag
// being on is the premise, not the thing under test. What is under test
// is that the flag alone is no longer enough.
func TestUnpackerScanner_Scan_InsecureIsScopedToTheLocalRegistry(t *testing.T) {
	const addr = "scm-registry.supply-chain-monitor.svc.cluster.local:5000"

	cases := []struct {
		name        string
		ref         string
		wantFlag    bool
		allowlist   string
		registryEnv string
	}{
		{
			name: "the in-cluster registry still gets --insecure",
			// Allowlisted so ValidateRef permits an in-cluster address
			// at all -- which is how a real deployment is configured
			// (see the chart's refHostAllowlist).
			ref:         addr + "/app:v1",
			allowlist:   "scm-registry.supply-chain-monitor.svc.cluster.local",
			registryEnv: addr,
			wantFlag:    true,
		},
		{
			name:        "docker.io does not, even with the switch on",
			ref:         "docker.io/library/alpine:3.19",
			registryEnv: addr,
			wantFlag:    false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(RegistryAddrEnv, tc.registryEnv)
			t.Setenv(RefHostAllowlistEnv, tc.allowlist)

			// As above: one clean file and a reachable clamd, so the
			// scan succeeds and this stays a test about argv.
			clam := startFakeClamd(t, func([]byte) string { return "stream: OK" })
			argvFile := filepath.Join(t.TempDir(), "argv.txt")
			script := `mkdir -p "$2/image"
printf 'clean' > "$2/image/f.txt"
echo "$@" > ` + argvFile
			s := NewUnpackerScanner(clam, writeFakeUnpacker(t, script), true, false, 0, "")

			if _, err := s.Scan(context.Background(), tc.ref); err != nil {
				t.Fatalf("Scan(%q): %v", tc.ref, err)
			}
			got, err := os.ReadFile(argvFile)
			if err != nil {
				t.Fatalf("read recorded argv: %v", err)
			}
			hasFlag := strings.Contains(string(got), "--insecure")
			if hasFlag != tc.wantFlag {
				t.Fatalf("--insecure present = %v for ref %q, want %v (argv: %q)",
					hasFlag, tc.ref, tc.wantFlag, strings.TrimSpace(string(got)))
			}
		})
	}
}

// Images ship files nobody may read (etc/shadow is 0000 in mysql and
// amazonlinux), and unpacker restores those modes. The worker is not
// root, so without help those files go unchecked and the image can never
// scan complete. A locked directory is worse: it ends the walk.
func TestUnpackerScanner_Scan_ReadsFilesTheImageLocked(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores file modes")
	}
	addr := startFakeClamd(t, func(received []byte) string {
		if string(received) == "malware content" {
			return "stream: Eicar-Test-Signature FOUND"
		}
		return "stream: OK"
	})
	script := `
mkdir -p "$2/image/etc" "$2/image/locked"
printf 'malware content' > "$2/image/etc/shadow"
printf 'malware content' > "$2/image/locked/f"
chmod 0000 "$2/image/etc/shadow" "$2/image/locked"
`
	findings, err := newTestUnpackerScanner(t, addr, script, 0).Scan(context.Background(), "ref-does-not-matter:latest")
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if len(findings) != 2 {
		t.Fatalf("findings = %+v, want one in etc/shadow and one in locked/f", findings)
	}
}
