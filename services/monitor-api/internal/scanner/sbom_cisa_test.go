package scanner

import (
	"bytes"
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"
)

// cisaGaps is the conformance check for CISA's 2026 SBOM minimum
// elements (M-new-1), as far as a document can show them. It lists
// what is missing; empty means conformant on everything checked here.
// Not checkable from the document, and documented as gaps instead:
// SBOM author signature.
func cisaGaps(t *testing.T, doc []byte) []string {
	t.Helper()
	var d struct {
		BOMFormat    string `json:"bomFormat"`
		SpecVersion  string `json:"specVersion"`
		SerialNumber string `json:"serialNumber"`
		Version      int    `json:"version"`
		Metadata     struct {
			Timestamp  string            `json:"timestamp"`
			Lifecycles []json.RawMessage `json:"lifecycles"`
			Tools      struct {
				Components []struct{ Name, Version string } `json:"components"`
			} `json:"tools"`
		} `json:"metadata"`
		Components []struct {
			Type   string `json:"type"`
			Name   string `json:"name"`
			PURL   string `json:"purl"`
			Hashes []struct {
				Alg     string `json:"alg"`
				Content string `json:"content"`
			} `json:"hashes"`
			Licenses []json.RawMessage `json:"licenses"`
		} `json:"components"`
		Dependencies []json.RawMessage `json:"dependencies"`
	}
	if err := json.Unmarshal(doc, &d); err != nil {
		t.Fatalf("parse: %v", err)
	}
	var gaps []string
	need := func(ok bool, what string) {
		if !ok {
			gaps = append(gaps, what)
		}
	}
	need(d.BOMFormat == "CycloneDX" && d.SpecVersion != "", "format name/version")
	need(d.SerialNumber != "" && d.Version > 0, "SBOM serial/version")
	need(d.Metadata.Timestamp != "", "timestamp")
	need(len(d.Metadata.Lifecycles) > 0, "generation context (lifecycles)")
	tools := map[string]string{}
	for _, c := range d.Metadata.Tools.Components {
		tools[c.Name] = c.Version
	}
	need(tools["trivy"] != "", "tool: trivy name+version")
	need(tools[SBOMToolName] != "", "tool: "+SBOMToolName+" name+version")
	need(len(d.Dependencies) > 0, "dependency relationships")
	for _, c := range d.Components {
		// trivy's operating-system component carries neither purl nor
		// hash -- a known, documented gap (docs/operations.md).
		if c.Type == "operating-system" {
			continue
		}
		need(c.PURL != "", c.Name+": machine-processable identifier (purl)")
		need(len(c.Hashes) > 0 && c.Hashes[0].Alg != "" && c.Hashes[0].Content != "", c.Name+": hash alg+content")
		need(len(c.Licenses) > 0, c.Name+": license")
	}
	return gaps
}

func TestEnrichCycloneDX_MeetsCISAMinimumElements(t *testing.T) {
	plain, err := os.ReadFile("testdata/trivy-cyclonedx-alpine.json") // real trivy 0.77 output, trimmed
	if err != nil {
		t.Fatal(err)
	}
	before := strings.Join(cisaGaps(t, plain), "; ")
	for _, want := range []string{"generation context", "tool: " + SBOMToolName} {
		if !strings.Contains(before, want) {
			t.Errorf("fixture already has %q -- the test no longer proves enrichment adds it (gaps: %s)", want, before)
		}
	}

	enriched, err := EnrichCycloneDX(plain, "abc1234")
	if err != nil {
		t.Fatal(err)
	}
	if gaps := cisaGaps(t, enriched); len(gaps) > 0 {
		t.Errorf("enriched SBOM still misses CISA 2026 minimum elements: %v", gaps)
	}
	var m struct {
		Metadata struct {
			Tools struct {
				Components []struct{ Name, Version string } `json:"components"`
			} `json:"tools"`
		} `json:"metadata"`
	}
	_ = json.Unmarshal(enriched, &m)
	if n := len(m.Metadata.Tools.Components); n != 2 || m.Metadata.Tools.Components[1].Version != "abc1234" {
		t.Errorf("tools = %+v, want trivy then supply-chain-monitor@abc1234", m.Metadata.Tools.Components)
	}

	// Idempotent: a second pass changes nothing.
	again, err := EnrichCycloneDX(enriched, "abc1234")
	if err != nil || !bytes.Equal(again, enriched) {
		t.Errorf("not idempotent (err=%v)", err)
	}

	// ParseSBOMComponents reads enriched and plain documents identically.
	a, err1 := ParseSBOMComponents(plain)
	b, err2 := ParseSBOMComponents(enriched)
	if err1 != nil || err2 != nil || len(a) == 0 || !reflect.DeepEqual(a, b) {
		t.Errorf("components differ after enrichment (%v/%v): %v vs %v", err1, err2, a, b)
	}
}

func TestEnrichCycloneDX_LegacyToolsArrayAndRefusals(t *testing.T) {
	legacy := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.4","metadata":{"tools":[{"vendor":"aquasecurity","name":"trivy","version":"0.50.0"}]},"components":[]}`)
	got, err := EnrichCycloneDX(legacy, "v1")
	if err != nil || !bytes.Contains(got, []byte(`{"name":"supply-chain-monitor","version":"v1"}`)) || !bytes.Contains(got, []byte(`"name":"trivy"`)) {
		t.Fatalf("legacy tools array: %s (%v)", got, err)
	}
	spdx, _ := os.ReadFile("testdata/spdx_sbom_sample.json")
	if out, err := EnrichCycloneDX(spdx, "v1"); err == nil || !bytes.Equal(out, spdx) {
		t.Errorf("an SPDX document must be refused and returned unchanged (err=%v)", err)
	}
}
