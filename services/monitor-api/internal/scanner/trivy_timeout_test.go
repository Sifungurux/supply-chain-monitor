package scanner

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// trivy stops itself after 5 minutes unless told otherwise, in both modes.
func TestTrivyScanners_PassTheRemainingBudgetAsTimeout(t *testing.T) {
	dir := t.TempDir()
	argvFile := filepath.Join(dir, "argv")
	script := "#!/bin/sh\n[ \"$1\" = clean ] || printf '%s\\n' \"$@\" > " + argvFile + "\necho '{}'\n"
	if err := os.WriteFile(filepath.Join(dir, "trivy"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	sbom := filepath.Join(dir, "sbom.json")
	if err := os.WriteFile(sbom, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}

	for name, scan := range map[string]func(context.Context) error{
		"image": func(ctx context.Context) error {
			_, err := NewTrivyScanner("", TrivyDBConfig{}).Scan(ctx, "alpine:3.20")
			return err
		},
		"sbom": func(ctx context.Context) error {
			_, err := NewSBOMScanner(TrivyDBConfig{}).Scan(ctx, sbom)
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			os.Remove(argvFile)
			ctx, cancel := context.WithTimeout(context.Background(), 18*time.Minute)
			defer cancel()
			scanErr := scan(ctx)
			raw, err := os.ReadFile(argvFile)
			if err != nil {
				t.Fatalf("trivy was not run (scan error: %v): %v", scanErr, err)
			}
			argv := strings.Split(string(raw), "\n")
			if argv[0] != "--timeout" {
				t.Fatalf("argv = %q, want --timeout first", argv)
			}
			got, err := time.ParseDuration(argv[1])
			if err != nil || got <= 17*time.Minute || got > 18*time.Minute {
				t.Errorf("--timeout = %q (%v), want what is left of the scan's 18m", argv[1], err)
			}
		})
	}
}
