package artifact_test

import (
	"testing"
	"time"

	"github.com/kirk-pedersen/supply-chain-monitor/monitor-api/internal/artifact"
)

var mergeNow = time.Date(2026, 7, 22, 12, 0, 0, 0, time.UTC)

func TestMergeFindings_NewFindingIsOpenWithFirstSeenNow(t *testing.T) {
	merged := artifact.MergeFindings(nil, []artifact.Finding{
		{ID: "CVE-2024-1", Severity: "high", Source: "trivy"},
	}, mergeNow, true, nil)

	if len(merged) != 1 {
		t.Fatalf("merged = %+v, want 1 finding", merged)
	}
	f := merged[0]
	if f.Status != artifact.FindingStatusOpen {
		t.Fatalf("status = %q, want %q", f.Status, artifact.FindingStatusOpen)
	}
	if !f.FirstSeenAt.Equal(mergeNow) {
		t.Fatalf("first_seen_at = %v, want %v", f.FirstSeenAt, mergeNow)
	}
	if f.ResolvedAt != nil {
		t.Fatalf("resolved_at = %v, want nil", f.ResolvedAt)
	}
}

func TestMergeFindings_StillReportedStaysOpenAndKeepsFirstSeen(t *testing.T) {
	firstSeen := mergeNow.Add(-48 * time.Hour)
	existing := []artifact.Finding{
		{ID: "CVE-2024-1", Severity: "high", Source: "trivy", Status: artifact.FindingStatusOpen, FirstSeenAt: firstSeen},
	}
	// Reported again, severity revised upstream.
	reported := []artifact.Finding{
		{ID: "CVE-2024-1", Severity: "critical", Title: "revised", Source: "trivy"},
	}

	merged := artifact.MergeFindings(existing, reported, mergeNow, true, nil)
	if len(merged) != 1 {
		t.Fatalf("merged = %+v, want 1 finding", merged)
	}
	f := merged[0]
	if f.Status != artifact.FindingStatusOpen {
		t.Fatalf("status = %q, want %q", f.Status, artifact.FindingStatusOpen)
	}
	if !f.FirstSeenAt.Equal(firstSeen) {
		t.Fatalf("first_seen_at = %v, want original %v (should not reset just because it was reported again)", f.FirstSeenAt, firstSeen)
	}
	if f.Severity != "critical" || f.Title != "revised" {
		t.Fatalf("expected refreshed severity/title, got %+v", f)
	}
}

func TestMergeFindings_MissingBecomesFixedWhenDetectFixedTrue(t *testing.T) {
	firstSeen := mergeNow.Add(-24 * time.Hour)
	existing := []artifact.Finding{
		{ID: "CVE-2024-1", Severity: "high", Source: "trivy", Status: artifact.FindingStatusOpen, FirstSeenAt: firstSeen},
	}

	merged := artifact.MergeFindings(existing, nil, mergeNow, true, nil)
	if len(merged) != 1 {
		t.Fatalf("merged = %+v, want the fixed finding to still be present, not deleted", merged)
	}
	f := merged[0]
	if f.Status != artifact.FindingStatusFixed {
		t.Fatalf("status = %q, want %q", f.Status, artifact.FindingStatusFixed)
	}
	if f.ResolvedAt == nil || !f.ResolvedAt.Equal(mergeNow) {
		t.Fatalf("resolved_at = %v, want %v", f.ResolvedAt, mergeNow)
	}
	if !f.FirstSeenAt.Equal(firstSeen) {
		t.Fatalf("first_seen_at should be untouched by becoming fixed, got %v want %v", f.FirstSeenAt, firstSeen)
	}
}

func TestMergeFindings_AlreadyFixedStaysUntouched(t *testing.T) {
	firstSeen := mergeNow.Add(-72 * time.Hour)
	resolvedAt := mergeNow.Add(-24 * time.Hour)
	existing := []artifact.Finding{
		{ID: "CVE-2024-1", Source: "trivy", Status: artifact.FindingStatusFixed, FirstSeenAt: firstSeen, ResolvedAt: &resolvedAt},
	}

	merged := artifact.MergeFindings(existing, nil, mergeNow, true, nil)
	if len(merged) != 1 {
		t.Fatalf("merged = %+v", merged)
	}
	f := merged[0]
	if f.Status != artifact.FindingStatusFixed {
		t.Fatalf("status = %q, want %q", f.Status, artifact.FindingStatusFixed)
	}
	if f.ResolvedAt == nil || !f.ResolvedAt.Equal(resolvedAt) {
		t.Fatalf("resolved_at = %v, want the original %v unchanged (shouldn't bump forward every scan)", f.ResolvedAt, resolvedAt)
	}
}

func TestMergeFindings_RegressionReopensAndClearsResolvedAt(t *testing.T) {
	firstSeen := mergeNow.Add(-72 * time.Hour)
	resolvedAt := mergeNow.Add(-24 * time.Hour)
	existing := []artifact.Finding{
		{ID: "CVE-2024-1", Severity: "high", Source: "trivy", Status: artifact.FindingStatusFixed, FirstSeenAt: firstSeen, ResolvedAt: &resolvedAt},
	}
	reported := []artifact.Finding{
		{ID: "CVE-2024-1", Severity: "high", Source: "trivy"},
	}

	merged := artifact.MergeFindings(existing, reported, mergeNow, true, nil)
	if len(merged) != 1 {
		t.Fatalf("merged = %+v", merged)
	}
	f := merged[0]
	if f.Status != artifact.FindingStatusOpen {
		t.Fatalf("status = %q, want %q (a regression should reopen)", f.Status, artifact.FindingStatusOpen)
	}
	if f.ResolvedAt != nil {
		t.Fatalf("resolved_at = %v, want nil after reopening", f.ResolvedAt)
	}
	if !f.FirstSeenAt.Equal(firstSeen) {
		t.Fatalf("first_seen_at = %v, want original discovery date %v preserved through the regression", f.FirstSeenAt, firstSeen)
	}
}

func TestMergeFindings_DetectFixedFalseLeavesMissingFindingsAlone(t *testing.T) {
	firstSeen := mergeNow.Add(-24 * time.Hour)
	existing := []artifact.Finding{
		{ID: "CVE-2024-1", Severity: "high", Source: "trivy", Status: artifact.FindingStatusOpen, FirstSeenAt: firstSeen},
	}

	// Simulates a scan round where the scanner covering this bucket
	// errored -- reported is empty, but that must NOT be read as
	// "everything got fixed."
	merged := artifact.MergeFindings(existing, nil, mergeNow, false, nil)
	if len(merged) != 1 {
		t.Fatalf("merged = %+v, want the finding preserved untouched", merged)
	}
	f := merged[0]
	if f.Status != artifact.FindingStatusOpen {
		t.Fatalf("status = %q, want %q (a failed scan round must not mark findings fixed)", f.Status, artifact.FindingStatusOpen)
	}
	if f.ResolvedAt != nil {
		t.Fatalf("resolved_at = %v, want nil", f.ResolvedAt)
	}
	if !f.FirstSeenAt.Equal(firstSeen) {
		t.Fatalf("first_seen_at = %v, want unchanged %v", f.FirstSeenAt, firstSeen)
	}
}

func TestMergeFindings_MixOfNewStillOpenAndFixed(t *testing.T) {
	firstSeenA := mergeNow.Add(-48 * time.Hour)
	firstSeenB := mergeNow.Add(-96 * time.Hour)
	existing := []artifact.Finding{
		{ID: "CVE-A", Source: "trivy", Status: artifact.FindingStatusOpen, FirstSeenAt: firstSeenA}, // still reported below
		{ID: "CVE-B", Source: "trivy", Status: artifact.FindingStatusOpen, FirstSeenAt: firstSeenB}, // missing this round -> fixed
	}
	reported := []artifact.Finding{
		{ID: "CVE-A", Source: "trivy"},
		{ID: "CVE-C", Source: "trivy"}, // brand new
	}

	merged := artifact.MergeFindings(existing, reported, mergeNow, true, nil)
	byID := make(map[string]artifact.Finding, len(merged))
	for _, f := range merged {
		byID[f.ID] = f
	}
	if len(merged) != 3 {
		t.Fatalf("merged = %+v, want 3 findings (A still open, B fixed, C new)", merged)
	}
	if byID["CVE-A"].Status != artifact.FindingStatusOpen {
		t.Fatalf("CVE-A status = %q, want open", byID["CVE-A"].Status)
	}
	if byID["CVE-B"].Status != artifact.FindingStatusFixed {
		t.Fatalf("CVE-B status = %q, want fixed", byID["CVE-B"].Status)
	}
	if byID["CVE-C"].Status != artifact.FindingStatusOpen || !byID["CVE-C"].FirstSeenAt.Equal(mergeNow) {
		t.Fatalf("CVE-C = %+v, want new+open+first_seen=now", byID["CVE-C"])
	}
}

// notAffected is the VEX overlay MergeFindings takes, for one
// vulnerability, as internal/api/vex.go builds it from a parsed
// document.
func notAffected(id, justification string) map[string]artifact.VEXStatement {
	return artifact.VEXByID([]artifact.VEXStatement{
		{VulnID: id, Status: artifact.FindingStatusNotAffected, Justification: justification},
	})
}

// TestMergeFindings_VEXSuppressesAndSurvivesLaterScans is the whole
// point of VEX support: an operator suppresses a finding once, and it
// stays suppressed through every subsequent scan that keeps reporting
// it -- without the VEX document being consulted again. If the
// suppression only held while the document was being re-read, every
// scan that couldn't load it would reopen findings somebody already
// assessed.
func TestMergeFindings_VEXSuppressesAndSurvivesLaterScans(t *testing.T) {
	firstSeen := mergeNow.Add(-72 * time.Hour)
	existing := []artifact.Finding{
		{ID: "CVE-2024-1", Severity: "high", Source: "trivy", Status: artifact.FindingStatusOpen, FirstSeenAt: firstSeen},
	}

	// Upload: a merge with nothing reported at all (detectFixed false,
	// exactly how uploadVEX applies a freshly uploaded document).
	suppressed := artifact.MergeFindings(existing, nil, mergeNow, false,
		notAffected("CVE-2024-1", "vulnerable_code_not_in_execute_path"))
	if len(suppressed) != 1 {
		t.Fatalf("merged = %+v, want 1 finding", suppressed)
	}
	if suppressed[0].Status != artifact.FindingStatusNotAffected {
		t.Fatalf("status after VEX upload = %q, want %q", suppressed[0].Status, artifact.FindingStatusNotAffected)
	}
	if suppressed[0].Justification != "vulnerable_code_not_in_execute_path" {
		t.Fatalf("justification = %q, want the statement's own", suppressed[0].Justification)
	}
	if suppressed[0].ResolvedAt != nil {
		t.Fatalf("resolved_at = %v, want nil -- not_affected means it never applied, nothing was resolved", suppressed[0].ResolvedAt)
	}
	if !suppressed[0].FirstSeenAt.Equal(firstSeen) {
		t.Fatalf("first_seen_at = %v, want original %v", suppressed[0].FirstSeenAt, firstSeen)
	}

	// Next scan: trivy reports it again (it always will -- VEX is an
	// assertion about reachability, not a change to the image), and no
	// VEX overlay is passed at all this round.
	secondScan := mergeNow.Add(24 * time.Hour)
	rescanned := artifact.MergeFindings(suppressed, []artifact.Finding{
		{ID: "CVE-2024-1", Severity: "critical", Title: "revised upstream", Source: "trivy"},
	}, secondScan, true, nil)
	if len(rescanned) != 1 {
		t.Fatalf("merged = %+v, want 1 finding", rescanned)
	}
	f := rescanned[0]
	if f.Status != artifact.FindingStatusNotAffected {
		t.Fatalf("status after rescan = %q, want %q (a re-report must not reopen a VEX-suppressed finding)", f.Status, artifact.FindingStatusNotAffected)
	}
	if f.Justification != "vulnerable_code_not_in_execute_path" {
		t.Fatalf("justification after rescan = %q, want it carried over like first_seen_at", f.Justification)
	}
	if f.Severity != "critical" || f.Title != "revised upstream" {
		t.Fatalf("expected refreshed severity/title from the new report, got %+v", f)
	}
	if !f.FirstSeenAt.Equal(firstSeen) {
		t.Fatalf("first_seen_at = %v, want original %v", f.FirstSeenAt, firstSeen)
	}

	// Third scan, still no overlay, and this time the scanner stops
	// reporting it with detectFixed true. It must stay "not affected"
	// rather than being relabelled "fixed" -- a human's assessment
	// outranks an inference from a scanner going quiet.
	thirdScan := secondScan.Add(24 * time.Hour)
	quiet := artifact.MergeFindings(rescanned, nil, thirdScan, true, nil)
	if len(quiet) != 1 {
		t.Fatalf("merged = %+v, want 1 finding", quiet)
	}
	if quiet[0].Status != artifact.FindingStatusNotAffected {
		t.Fatalf("status = %q, want %q", quiet[0].Status, artifact.FindingStatusNotAffected)
	}
	if quiet[0].Justification != "vulnerable_code_not_in_execute_path" {
		t.Fatalf("justification = %q, want it preserved", quiet[0].Justification)
	}
}

// An assessment that turns out to be wrong has to be retractable, or
// the only way back is editing the database by hand.
func TestMergeFindings_VEXAffectedRevokesAnEarlierSuppression(t *testing.T) {
	firstSeen := mergeNow.Add(-72 * time.Hour)
	suppressed := artifact.MergeFindings([]artifact.Finding{
		{ID: "CVE-2024-1", Severity: "high", Source: "trivy", Status: artifact.FindingStatusOpen, FirstSeenAt: firstSeen},
	}, nil, mergeNow, false, notAffected("CVE-2024-1", "assessed in error"))
	if suppressed[0].Status != artifact.FindingStatusNotAffected {
		t.Fatalf("setup: status = %q, want it suppressed first", suppressed[0].Status)
	}

	// Corrected document: it IS affected after all.
	corrected := artifact.VEXByID([]artifact.VEXStatement{
		{VulnID: "CVE-2024-1", Status: artifact.VEXStatusAffected},
	})
	reopened := artifact.MergeFindings(suppressed, []artifact.Finding{
		{ID: "CVE-2024-1", Severity: "high", Source: "trivy"},
	}, mergeNow, true, corrected)

	f := reopened[0]
	if f.Status != artifact.FindingStatusOpen {
		t.Fatalf("status = %q, want %q -- an explicit 'affected' must revoke the suppression", f.Status, artifact.FindingStatusOpen)
	}
	if f.Justification != "" {
		t.Fatalf("justification = %q, want cleared with the suppression it explained", f.Justification)
	}
	if !f.FirstSeenAt.Equal(firstSeen) {
		t.Fatalf("first_seen_at = %v, want original %v", f.FirstSeenAt, firstSeen)
	}

	// A later document that simply doesn't mention it must NOT revoke
	// anything -- silence is not an assertion.
	stillSuppressed := artifact.MergeFindings(suppressed, []artifact.Finding{
		{ID: "CVE-2024-1", Severity: "high", Source: "trivy"},
	}, mergeNow, true, notAffected("CVE-2024-OTHER", "unrelated"))
	if stillSuppressed[0].Status != artifact.FindingStatusNotAffected {
		t.Fatalf("status = %q, want it still suppressed -- a document that says nothing about it changes nothing", stillSuppressed[0].Status)
	}
}

func TestMergeFindings_VEXFixedSetsResolvedAt(t *testing.T) {
	firstSeen := mergeNow.Add(-48 * time.Hour)
	existing := []artifact.Finding{
		{ID: "CVE-2024-1", Severity: "high", Source: "trivy", Status: artifact.FindingStatusOpen, FirstSeenAt: firstSeen},
	}
	vex := artifact.VEXByID([]artifact.VEXStatement{
		{VulnID: "CVE-2024-1", Status: artifact.FindingStatusFixed, Justification: "patched in 1.2.4"},
	})

	merged := artifact.MergeFindings(existing, []artifact.Finding{
		{ID: "CVE-2024-1", Severity: "high", Source: "trivy"},
	}, mergeNow, true, vex)
	f := merged[0]
	if f.Status != artifact.FindingStatusFixed {
		t.Fatalf("status = %q, want %q", f.Status, artifact.FindingStatusFixed)
	}
	if f.ResolvedAt == nil || !f.ResolvedAt.Equal(mergeNow) {
		t.Fatalf("resolved_at = %v, want %v -- a VEX 'fixed' did resolve something", f.ResolvedAt, mergeNow)
	}
	if f.Justification != "patched in 1.2.4" {
		t.Fatalf("justification = %q", f.Justification)
	}

	// Next scan, same document, scanner still reporting it: the
	// resolution date must not walk forward every round -- the dashboard
	// renders "Fixed <time ago>" from it, so a drifting stamp would read
	// as "just fixed" forever. Same invariant
	// TestMergeFindings_AlreadyFixedStaysUntouched protects for
	// scan-detected fixes.
	secondScan := mergeNow.Add(24 * time.Hour)
	rescanned := artifact.MergeFindings(merged, []artifact.Finding{
		{ID: "CVE-2024-1", Severity: "high", Source: "trivy"},
	}, secondScan, true, vex)
	if got := rescanned[0]; got.ResolvedAt == nil || !got.ResolvedAt.Equal(mergeNow) {
		t.Fatalf("resolved_at after a second scan = %v, want the original %v unchanged", got.ResolvedAt, mergeNow)
	}
}

// A VEX document can arrive before the scanner ever reports the
// vulnerability -- the finding must land suppressed on discovery rather
// than being open until some later merge notices.
func TestMergeFindings_VEXAppliesToBrandNewFinding(t *testing.T) {
	merged := artifact.MergeFindings(nil, []artifact.Finding{
		{ID: "CVE-2024-1", Severity: "high", Source: "trivy"},
	}, mergeNow, true, notAffected("CVE-2024-1", "component_not_present"))

	f := merged[0]
	if f.Status != artifact.FindingStatusNotAffected {
		t.Fatalf("status = %q, want %q", f.Status, artifact.FindingStatusNotAffected)
	}
	if f.Justification != "component_not_present" {
		t.Fatalf("justification = %q", f.Justification)
	}
	if !f.FirstSeenAt.Equal(mergeNow) {
		t.Fatalf("first_seen_at = %v, want %v -- it is still a first sighting", f.FirstSeenAt, mergeNow)
	}
}

// Statuses that assert nothing must leave a finding exactly as the scan
// found it, including a status string this service doesn't recognize at
// all (a typo, a vocabulary from tooling we've never seen) -- failing
// toward showing a real vulnerability, never toward hiding one.
func TestMergeFindings_VEXNonSuppressingStatusesChangeNothing(t *testing.T) {
	for _, status := range []string{"affected", "under_investigation", "sort_of_maybe", ""} {
		t.Run(status, func(t *testing.T) {
			vex := artifact.VEXByID([]artifact.VEXStatement{
				{VulnID: "CVE-2024-1", Status: status, Justification: "should not be applied"},
			})
			merged := artifact.MergeFindings(nil, []artifact.Finding{
				{ID: "CVE-2024-1", Severity: "high", Source: "trivy"},
			}, mergeNow, true, vex)

			f := merged[0]
			if f.Status != artifact.FindingStatusOpen {
				t.Fatalf("status = %q, want %q", f.Status, artifact.FindingStatusOpen)
			}
			if f.Justification != "" {
				t.Fatalf("justification = %q, want empty -- a non-suppressing statement attaches nothing", f.Justification)
			}
		})
	}
}

// Justification is lifecycle metadata, not caller input: submitFindings
// decodes reported findings straight from a caller's JSON, so a
// justification arriving that way must be dropped rather than persisted
// as if somebody had assessed the finding.
func TestMergeFindings_JustificationFromReportedFindingIsIgnored(t *testing.T) {
	merged := artifact.MergeFindings(nil, []artifact.Finding{
		{ID: "CVE-2024-1", Source: "external", Status: artifact.FindingStatusNotAffected, Justification: "trust me"},
	}, mergeNow, true, nil)

	f := merged[0]
	if f.Status != artifact.FindingStatusOpen {
		t.Fatalf("status = %q, want %q -- only a VEX document may suppress", f.Status, artifact.FindingStatusOpen)
	}
	if f.Justification != "" {
		t.Fatalf("justification = %q, want empty", f.Justification)
	}
}

func TestCoalesceSameIDSources(t *testing.T) {
	tests := []struct {
		name     string
		reported []artifact.Finding
		want     []artifact.Finding
	}{
		{
			name: "two scanners same ID joins sources",
			reported: []artifact.Finding{
				{ID: "CVE-1", Severity: "high", Title: "t", Source: "trivy"},
				{ID: "CVE-1", Severity: "high", Title: "t", Source: "grype"},
			},
			want: []artifact.Finding{
				{ID: "CVE-1", Severity: "high", Title: "t", Source: "grype, trivy"},
			},
		},
		{
			name: "three sources joined and deduped",
			reported: []artifact.Finding{
				{ID: "CVE-1", Source: "trivy"},
				{ID: "CVE-1", Source: "grype"},
				{ID: "CVE-1", Source: "trivy"},
			},
			want: []artifact.Finding{
				{ID: "CVE-1", Source: "grype, trivy"},
			},
		},
		{
			name: "already-joined source passed through unchanged, not doubled",
			reported: []artifact.Finding{
				{ID: "CVE-1", Source: "grype, trivy"},
			},
			want: []artifact.Finding{
				{ID: "CVE-1", Source: "grype, trivy"},
			},
		},
		{
			name: "different IDs stay independent",
			reported: []artifact.Finding{
				{ID: "CVE-1", Source: "trivy"},
				{ID: "CVE-2", Source: "grype"},
			},
			want: []artifact.Finding{
				{ID: "CVE-1", Source: "trivy"},
				{ID: "CVE-2", Source: "grype"},
			},
		},
		{
			name: "empty source doesn't produce a stray comma",
			reported: []artifact.Finding{
				{ID: "CVE-1", Source: ""},
			},
			want: []artifact.Finding{
				{ID: "CVE-1", Source: ""},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := artifact.CoalesceSameIDSources(tt.reported)
			if len(got) != len(tt.want) {
				t.Fatalf("got %+v, want %+v", got, tt.want)
			}
			for i := range got {
				if got[i].ID != tt.want[i].ID || got[i].Source != tt.want[i].Source {
					t.Fatalf("got[%d] = %+v, want %+v", i, got[i], tt.want[i])
				}
			}
		})
	}
}

// Revoking has to work through the SAME path suppressing works through:
// uploadVEX merges with nothing reported and detectFixed=false (see
// internal/api/vex.go). The original revocation only took effect when a
// scanner happened to report the finding in the same round, so the
// upload that was supposed to retract an assessment silently did
// nothing until the next scan -- while the upload that APPLIED one took
// effect immediately. Same asymmetry the suppression path was
// deliberately built to avoid.
func TestMergeFindings_VEXAffectedRevokesOnUploadWithNothingReported(t *testing.T) {
	firstSeen := mergeNow.Add(-72 * time.Hour)
	suppressed := artifact.MergeFindings([]artifact.Finding{
		{ID: "CVE-2024-1", Severity: "high", Source: "trivy", Status: artifact.FindingStatusOpen, FirstSeenAt: firstSeen},
	}, nil, mergeNow, false, notAffected("CVE-2024-1", "assessed in error"))
	if suppressed[0].Status != artifact.FindingStatusNotAffected {
		t.Fatalf("setup: status = %q, want it suppressed first", suppressed[0].Status)
	}

	corrected := artifact.VEXByID([]artifact.VEXStatement{
		{VulnID: "CVE-2024-1", Status: artifact.VEXStatusAffected},
	})
	// Exactly what uploadVEX does: nothing reported, detectFixed false.
	reopened := artifact.MergeFindings(suppressed, nil, mergeNow, false, corrected)

	f := reopened[0]
	if f.Status != artifact.FindingStatusOpen {
		t.Fatalf("status = %q, want %q -- uploading an 'affected' statement must retract immediately, not at the next scan", f.Status, artifact.FindingStatusOpen)
	}
	if f.Justification != "" {
		t.Fatalf("justification = %q, want cleared with the suppression it explained", f.Justification)
	}
	if f.ResolvedAt != nil {
		t.Fatalf("resolved_at = %v, want nil", f.ResolvedAt)
	}
	if !f.FirstSeenAt.Equal(firstSeen) {
		t.Fatalf("first_seen_at = %v, want original %v", f.FirstSeenAt, firstSeen)
	}
}

// acceptedUntil is a *time.Time helper -- an acceptance is only
// meaningful as a pointer (nil is "never accepted"), and every test
// below needs one relative to a fixed instant.
func acceptedUntil(t time.Time) *time.Time { return &t }

// The point of the feature across merges: an acceptance is a decision
// recorded about a finding, and a scanner reporting that finding again
// is not new information about the decision. Without the carry in
// MergeFindings this fails on the very next scan, because a reported
// finding is decoded from scanner/caller JSON and carries none of these
// fields.
func TestMergeFindings_AcceptanceSurvivesRescan(t *testing.T) {
	// Relative to the REAL clock, not mergeNow. MergeFindings never
	// looks at this value -- it only carries it -- but IsActive judges
	// expiry against the wall clock (see its comment), and mergeNow is a
	// fixed instant that drifts into the past as time passes, so an
	// "until" derived from it would silently become an expired
	// acceptance and this test would start asserting the opposite of
	// what it means.
	until := time.Now().UTC().Add(30 * 24 * time.Hour)
	existing := []artifact.Finding{{
		ID: "CVE-2024-1", Severity: "critical", Source: "trivy",
		Status: artifact.FindingStatusOpen, FirstSeenAt: mergeNow.Add(-48 * time.Hour),
		AcceptedUntil: acceptedUntil(until), AcceptedBy: "security-team",
		AcceptanceReason: "no upstream fix yet",
	}}
	reported := []artifact.Finding{{ID: "CVE-2024-1", Severity: "critical", Source: "trivy"}}

	merged := artifact.MergeFindings(existing, reported, mergeNow, true, nil)
	if len(merged) != 1 {
		t.Fatalf("merged = %+v, want 1 finding", merged)
	}
	f := merged[0]
	if f.AcceptedUntil == nil || !f.AcceptedUntil.Equal(until) {
		t.Fatalf("accepted_until = %v, want %v (an acceptance must survive a rescan)", f.AcceptedUntil, until)
	}
	if f.AcceptedBy != "security-team" || f.AcceptanceReason != "no upstream fix yet" {
		t.Fatalf("accepted_by/reason = %q/%q, want them preserved", f.AcceptedBy, f.AcceptanceReason)
	}
	// Still open, and still suppressed by the acceptance rather than by
	// a status change: an acceptance concedes the finding is real.
	if f.Status != artifact.FindingStatusOpen {
		t.Fatalf("status = %q, want %q -- an acceptance must not rewrite the status", f.Status, artifact.FindingStatusOpen)
	}
	if f.IsActive() {
		t.Fatal("a finding under an in-force acceptance reports itself active")
	}
}

// The trust boundary. submitFindings decodes findings straight from
// request JSON, so a caller that could set these fields would be able
// to accept the risk of its own findings -- which is what the endpoint's
// admin scope exists to prevent.
func TestMergeFindings_AcceptanceIsNeverTakenFromAReportedFinding(t *testing.T) {
	forged := acceptedUntil(mergeNow.Add(365 * 24 * time.Hour))

	t.Run("on a finding nobody has seen before", func(t *testing.T) {
		merged := artifact.MergeFindings(nil, []artifact.Finding{{
			ID: "CVE-2024-9", Severity: "critical",
			AcceptedUntil: forged, AcceptedBy: "me", AcceptanceReason: "trust me",
		}}, mergeNow, true, nil)

		if merged[0].AcceptedUntil != nil || merged[0].AcceptedBy != "" || merged[0].AcceptanceReason != "" {
			t.Fatalf("a reported finding accepted its own risk: %+v", merged[0])
		}
		if !merged[0].IsActive() {
			t.Fatal("a self-accepted finding was suppressed")
		}
	})

	t.Run("on one already on record and not accepted", func(t *testing.T) {
		existing := []artifact.Finding{{
			ID: "CVE-2024-9", Severity: "critical",
			Status: artifact.FindingStatusOpen, FirstSeenAt: mergeNow.Add(-time.Hour),
		}}
		merged := artifact.MergeFindings(existing, []artifact.Finding{{
			ID: "CVE-2024-9", Severity: "critical",
			AcceptedUntil: forged, AcceptedBy: "me", AcceptanceReason: "trust me",
		}}, mergeNow, true, nil)

		if merged[0].AcceptedUntil != nil {
			t.Fatalf("a reported finding overwrote the record's acceptance: %+v", merged[0])
		}
	})
}

// An acceptance must never block fix-detection. A finding that actually
// got fixed while accepted is good news, and swallowing it would leave
// a resolved problem looking like one somebody chose to tolerate.
func TestMergeFindings_AcceptedFindingStillBecomesFixed(t *testing.T) {
	until := mergeNow.Add(30 * 24 * time.Hour)
	existing := []artifact.Finding{{
		ID: "CVE-2024-1", Severity: "critical",
		Status: artifact.FindingStatusOpen, FirstSeenAt: mergeNow.Add(-48 * time.Hour),
		AcceptedUntil: acceptedUntil(until), AcceptedBy: "security-team",
		AcceptanceReason: "no upstream fix yet",
	}}

	// Not reported this round, and the report is trusted as complete.
	merged := artifact.MergeFindings(existing, nil, mergeNow, true, nil)
	if len(merged) != 1 {
		t.Fatalf("merged = %+v, want 1 finding", merged)
	}
	f := merged[0]
	if f.Status != artifact.FindingStatusFixed {
		t.Fatalf("status = %q, want %q -- an acceptance must not block fix detection", f.Status, artifact.FindingStatusFixed)
	}
	if f.ResolvedAt == nil || !f.ResolvedAt.Equal(mergeNow) {
		t.Fatalf("resolved_at = %v, want %v", f.ResolvedAt, mergeNow)
	}
	// Kept as history alongside the fix, not cleared: who accepted what,
	// and until when, stays answerable after the fact.
	if f.AcceptedUntil == nil || !f.AcceptedUntil.Equal(until) || f.AcceptedBy != "security-team" {
		t.Fatalf("the acceptance history was lost on fix: %+v", f)
	}
}

// Expiry is the whole justification for the feature: an acceptance ends
// on its own, with nothing to run and nobody to remember. Nothing in
// MergeFindings clears the fields -- the finding simply becomes active
// again once the date passes, which is what makes an expired acceptance
// distinguishable from a deleted one.
func TestFindingAcceptanceExpires(t *testing.T) {
	base := artifact.Finding{ID: "CVE-2024-1", Severity: "critical", Status: artifact.FindingStatusOpen}

	inForce := base
	inForce.AcceptedUntil = acceptedUntil(time.Now().Add(24 * time.Hour))
	if inForce.IsActive() {
		t.Fatal("a finding accepted until tomorrow reports itself active")
	}

	expired := base
	expired.AcceptedUntil = acceptedUntil(time.Now().Add(-time.Second))
	if !expired.IsActive() {
		t.Fatal("an EXPIRED acceptance still suppresses the finding -- it would never come back")
	}
	// The record survives the expiry rather than being cleared.
	if expired.AcceptedUntil == nil {
		t.Fatal("expiry erased the acceptance history")
	}

	// The boundary, asserted against Accepted directly since IsActive
	// can only be asked about the wall clock: expiring exactly at t has
	// expired, which fails toward showing a problem.
	at := mergeNow
	boundary := base
	boundary.AcceptedUntil = acceptedUntil(at)
	if boundary.Accepted(at) {
		t.Fatal("an acceptance expiring exactly now still counts as in force")
	}
	if !boundary.Accepted(at.Add(-time.Nanosecond)) {
		t.Fatal("an acceptance one nanosecond before its expiry is not in force")
	}

	// A finding nobody accepted is untouched by any of this.
	if !base.IsActive() {
		t.Fatal("a finding with no acceptance reports itself inactive")
	}
	if base.Accepted(at) {
		t.Fatal("a nil accepted_until counts as accepted")
	}
}

// TestCarrySourcesForward covers the rule that keeps a PARTIAL scan
// round from erasing another scanner's attribution.
//
// MergeFindings replaces a stored finding with the reported one, so
// Source becomes whatever ran most recently. Correct for a full round;
// wrong for one that never asked the other scanner. The sbom-only sweep
// runs trivy alone, and within a day of enabling it findings sourced
// "grype, trivy" on this project's own fleet fell from 7,073 to 7.
func TestCarrySourcesForward(t *testing.T) {
	existing := []artifact.Finding{
		{ID: "CVE-1", Source: "grype, trivy"},
		{ID: "CVE-2", Source: "grype"},
		{ID: "CVE-3", Source: "trivy"},
	}
	reported := []artifact.Finding{
		{ID: "CVE-1", Source: "trivy"},   // both had it; trivy re-reports
		{ID: "CVE-2", Source: "trivy"},   // grype had it; trivy now sees it too
		{ID: "CVE-3", Source: "trivy"},   // unchanged
		{ID: "CVE-NEW", Source: "trivy"}, // no prior record
	}

	got := artifact.CarrySourcesForward(existing, reported)
	want := map[string]string{
		"CVE-1":   "grype, trivy",
		"CVE-2":   "grype, trivy",
		"CVE-3":   "trivy",
		"CVE-NEW": "trivy",
	}
	if len(got) != len(reported) {
		t.Fatalf("returned %d findings, want %d", len(got), len(reported))
	}
	for _, f := range got {
		if want[f.ID] != f.Source {
			t.Errorf("%s source = %q, want %q", f.ID, f.Source, want[f.ID])
		}
	}

	// Must not mutate the caller's slice -- reported is also handed to
	// the enrichment and notification paths.
	if reported[0].Source != "trivy" {
		t.Errorf("caller's slice was mutated: %q", reported[0].Source)
	}
}

// TestCarrySourcesForward_Idempotent pins the property that makes this
// safe to run on every partial round: passing an already-joined value
// back through must not accumulate duplicates.
func TestCarrySourcesForward_Idempotent(t *testing.T) {
	existing := []artifact.Finding{{ID: "CVE-1", Source: "grype, trivy"}}
	reported := []artifact.Finding{{ID: "CVE-1", Source: "grype, trivy"}}

	once := artifact.CarrySourcesForward(existing, reported)
	twice := artifact.CarrySourcesForward(existing, once)
	if once[0].Source != "grype, trivy" || twice[0].Source != "grype, trivy" {
		t.Errorf("not idempotent: once=%q twice=%q", once[0].Source, twice[0].Source)
	}
}

// TestCarrySourcesForward_EmptyInputs covers the degenerate cases
// rather than leaving them to a nil-deref at 05:00.
func TestCarrySourcesForward_EmptyInputs(t *testing.T) {
	if got := artifact.CarrySourcesForward(nil, nil); got != nil {
		t.Errorf("nil/nil = %+v, want nil", got)
	}
	reported := []artifact.Finding{{ID: "CVE-1", Source: "trivy"}}
	if got := artifact.CarrySourcesForward(nil, reported); len(got) != 1 || got[0].Source != "trivy" {
		t.Errorf("no existing findings should pass reported through: %+v", got)
	}
	if got := artifact.CarrySourcesForward([]artifact.Finding{{ID: "CVE-1", Source: "grype"}}, nil); got != nil {
		t.Errorf("no reported findings = %+v, want nil", got)
	}
}

// TestCarrySourcesForward_DoesNotResurrectFixed guards the boundary
// with fix detection: carrying a source forward must not carry a
// finding forward. Only findings the round actually reported are in
// the result, so a finding absent from the report stays absent and
// MergeFindings decides its fate as before.
func TestCarrySourcesForward_DoesNotResurrectFixed(t *testing.T) {
	existing := []artifact.Finding{
		{ID: "CVE-1", Source: "grype, trivy"},
		{ID: "CVE-GONE", Source: "grype"},
	}
	reported := []artifact.Finding{{ID: "CVE-1", Source: "trivy"}}

	got := artifact.CarrySourcesForward(existing, reported)
	if len(got) != 1 {
		t.Fatalf("returned %d findings, want 1 -- this must not add findings", len(got))
	}
	if got[0].ID != "CVE-1" {
		t.Errorf("returned %q, want CVE-1", got[0].ID)
	}
}

func TestSourcesOf(t *testing.T) {
	for _, tc := range []struct {
		source string
		want   []string
	}{
		{"trivy", []string{"trivy"}},
		{"grype, trivy", []string{"grype", "trivy"}},
		// Tolerated because Source is also settable by a POST
		// /findings caller, not only by CoalesceSameIDSources.
		{"grype,trivy", []string{"grype", "trivy"}},
		{"  grype ,  trivy ", []string{"grype", "trivy"}},
		// A finding nobody attributed is owned by nobody, NOT by a
		// scanner named "". RetainUnrunSources depends on this: the
		// empty case must retain, never resolve.
		{"", nil},
		{"   ", nil},
	} {
		got := artifact.SourcesOf(artifact.Finding{Source: tc.source})
		if len(got) != len(tc.want) {
			t.Errorf("SourcesOf(%q) = %v, want %v", tc.source, got, tc.want)
			continue
		}
		for i := range got {
			if got[i] != tc.want[i] {
				t.Errorf("SourcesOf(%q) = %v, want %v", tc.source, got, tc.want)
				break
			}
		}
	}
}

// The table is the whole point: every combination of who claims a
// finding and who re-checked it, because the wrong answer in any cell
// is thousands of findings silently resolved or silently kept.
func TestRetainUnrunSources(t *testing.T) {
	ran := func(names ...string) map[string]bool {
		m := map[string]bool{}
		for _, n := range names {
			m[n] = true
		}
		return m
	}
	existing := []artifact.Finding{
		{ID: "CVE-1", Source: "trivy"},
		{ID: "CVE-2", Source: "grype"},
		{ID: "CVE-3", Source: "grype, trivy"},
		{ID: "CVE-4", Source: ""},
	}

	for _, tc := range []struct {
		name string
		ran  map[string]bool
		// IDs expected to be ADDED back (i.e. protected from resolution).
		retained []string
	}{
		{
			// Today's behaviour, expressed through the new mechanism:
			// a round that covered nothing resolves nothing.
			name:     "empty coverage retains everything",
			ran:      ran(),
			retained: []string{"CVE-1", "CVE-2", "CVE-3", "CVE-4"},
		},
		{
			// trivy re-checked and dropped CVE-1, so CVE-1 may resolve.
			// CVE-3 is also claimed by grype, which did not run.
			name:     "trivy only",
			ran:      ran("trivy:image"),
			retained: []string{"CVE-2", "CVE-3", "CVE-4"},
		},
		{
			name:     "grype only",
			ran:      ran("grype:image"),
			retained: []string{"CVE-1", "CVE-3", "CVE-4"},
		},
		{
			// Full coverage: everything attributed may resolve. CVE-4
			// still cannot -- nothing establishes who would re-report it.
			name:     "both",
			ran:      ran("grype:image", "trivy:image"),
			retained: []string{"CVE-4"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := artifact.RetainUnrunSources(existing, nil, tc.ran)
			ids := map[string]bool{}
			for _, f := range got {
				ids[f.ID] = true
			}
			if len(ids) != len(tc.retained) {
				t.Fatalf("retained %d findings, want %d: %v", len(ids), len(tc.retained), ids)
			}
			for _, want := range tc.retained {
				if !ids[want] {
					t.Errorf("%s was not retained -- it would be resolved by a round that never re-checked it", want)
				}
			}
		})
	}

	t.Run("a re-reported finding is not duplicated", func(t *testing.T) {
		reported := []artifact.Finding{{ID: "CVE-3", Source: "grype, trivy"}}
		got := artifact.RetainUnrunSources(existing, reported, ran("trivy:image"))
		n := 0
		for _, f := range got {
			if f.ID == "CVE-3" {
				n++
			}
		}
		if n != 1 {
			t.Fatalf("CVE-3 appears %d times; a duplicate would make MergeFindings merge it against itself", n)
		}
	})

	t.Run("retained findings keep their stored state verbatim", func(t *testing.T) {
		seen := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
		stored := []artifact.Finding{{
			ID: "CVE-9", Source: "grype", Status: artifact.FindingStatusOpen,
			FirstSeenAt: seen, Justification: "assessed",
		}}
		got := artifact.RetainUnrunSources(stored, nil, ran("trivy:image"))
		if len(got) != 1 {
			t.Fatalf("got %d findings, want 1", len(got))
		}
		// Retention must hand MergeFindings the finding AS STORED --
		// that is what makes "still reported" mean "unchanged".
		if got[0].FirstSeenAt != seen || got[0].Justification != "assessed" || got[0].Source != "grype" {
			t.Errorf("retained finding was altered: %+v", got[0])
		}
	})
}

// The claim PR 2 will rely on, proved against the real MergeFindings
// rather than asserted: retention + fix-detection ON resolves exactly
// the findings the round re-checked, and nothing else.
//
// Without retention this same call resolves all four, which is the
// nightly-sweep failure the sbom round currently avoids by refusing to
// resolve anything at all.
func TestRetainUnrunSources_ComposedWithMergeFindings(t *testing.T) {
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	seen := now.Add(-30 * 24 * time.Hour)
	existing := []artifact.Finding{
		{ID: "CVE-1", Source: "trivy", Status: artifact.FindingStatusOpen, FirstSeenAt: seen},
		{ID: "CVE-2", Source: "grype", Status: artifact.FindingStatusOpen, FirstSeenAt: seen},
		{ID: "CVE-3", Source: "grype, trivy", Status: artifact.FindingStatusOpen, FirstSeenAt: seen},
	}
	// trivy re-ran and reported nothing: CVE-1 is genuinely gone as far
	// as trivy is concerned. grype did not run at all.
	ranTrivy := map[string]bool{"trivy:image": true} // legacy rows read as image-mode

	merged := artifact.MergeFindings(existing,
		artifact.RetainUnrunSources(existing, nil, ranTrivy), now, true, nil)

	status := map[string]string{}
	for _, f := range merged {
		status[f.ID] = f.Status
	}
	if status["CVE-1"] != artifact.FindingStatusFixed {
		t.Errorf("CVE-1 = %q, want fixed -- trivy re-checked and dropped it", status["CVE-1"])
	}
	if status["CVE-2"] != artifact.FindingStatusOpen {
		t.Errorf("CVE-2 = %q, want open -- grype never ran", status["CVE-2"])
	}
	if status["CVE-3"] != artifact.FindingStatusOpen {
		t.Errorf("CVE-3 = %q, want open -- grype also claims it and never ran", status["CVE-3"])
	}

	// And the control: with NO coverage declared, the same merge must
	// resolve nothing. This is the configuration PR 1 ships with.
	none := artifact.MergeFindings(existing,
		artifact.RetainUnrunSources(existing, nil, nil), now, true, nil)
	for _, f := range none {
		if f.Status != artifact.FindingStatusOpen {
			t.Errorf("%s = %q with empty coverage, want open -- a round that covered nothing may resolve nothing", f.ID, f.Status)
		}
	}
}

// H-new-3: (tool, mode) attribution, driven through the exact sbom-sweep
// sequence scan.go runs: Stamp -> CarrySourcesForward -> RetainUnrunSources
// -> MergeFindings with fix-detection on. The failure direction that must
// never happen is a wrong "fixed".
func sbomSweep(existing, reported []artifact.Finding, ran map[string]bool, now time.Time) map[string]artifact.Finding {
	rep := artifact.StampSourceModes(reported, artifact.ModeSBOM)
	rep = artifact.CarrySourcesForward(existing, rep)
	rep = artifact.RetainUnrunSources(existing, rep, ran)
	out := map[string]artifact.Finding{}
	for _, f := range artifact.MergeFindings(existing, rep, now, true, nil) {
		out[f.ID] = f
	}
	return out
}

func TestSourceModes_SBOMSweep(t *testing.T) {
	now := time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)
	seen := now.Add(-48 * time.Hour)
	resolved := now.Add(-24 * time.Hour)
	bothRan := map[string]bool{"trivy:sbom": true, "grype:sbom": true}
	open := func(id, src, modes string) artifact.Finding {
		return artifact.Finding{ID: id, Source: src, SourceModes: modes, Status: artifact.FindingStatusOpen, FirstSeenAt: seen}
	}
	existing := []artifact.Finding{
		open("IMG-ONLY", "trivy", "trivy:image"),         // image-mode only, absent from the sweep
		open("SBOM-ONLY", "trivy", "trivy:sbom"),         // a previous sweep's finding, now gone
		open("BOTH", "trivy", "trivy:image, trivy:sbom"), // seen in both modes, now absent
		open("LEGACY", "grype, trivy", ""),               // pre-migration row: image-mode
		open("GRYPE-SBOM", "grype", "grype:sbom"),        // grype failed this round
		open("STILL", "trivy", "trivy:image"),            // re-reported by the sweep
		{ID: "WAS-FIXED", Source: "trivy", SourceModes: "trivy:image", Status: artifact.FindingStatusFixed, FirstSeenAt: seen, ResolvedAt: &resolved},
		{ID: "VEXED", Source: "trivy", SourceModes: "trivy:image", Status: artifact.FindingStatusNotAffected, Justification: "component_not_present", FirstSeenAt: seen, ResolvedAt: &resolved},
	}
	reported := []artifact.Finding{{ID: "STILL", Source: "trivy"}, {ID: "NEW", Source: "trivy"}}
	got := sbomSweep(existing, reported, map[string]bool{"trivy:sbom": true}, now) // grype failed

	want := map[string]string{
		"IMG-ONLY":   artifact.FindingStatusOpen,  // sbom-mode trivy cannot vouch for image-mode trivy
		"SBOM-ONLY":  artifact.FindingStatusFixed, // sbom-mode trivy re-checked the same SBOM and it is gone
		"BOTH":       artifact.FindingStatusOpen,  // the image-mode claim was never re-checked
		"LEGACY":     artifact.FindingStatusOpen,  // empty modes read as image, never as sbom
		"GRYPE-SBOM": artifact.FindingStatusOpen,  // its scanner failed: not in ran
		"STILL":      artifact.FindingStatusOpen,
		"NEW":        artifact.FindingStatusOpen,
		"WAS-FIXED":  artifact.FindingStatusFixed,       // NOT reopened
		"VEXED":      artifact.FindingStatusNotAffected, // NOT reopened
	}
	for id, st := range want {
		if got[id].Status != st {
			t.Errorf("%s = %q, want %q", id, got[id].Status, st)
		}
	}
	if r := got["WAS-FIXED"].ResolvedAt; r == nil || !r.Equal(resolved) {
		t.Errorf("WAS-FIXED ResolvedAt = %v, want the original %v", r, resolved)
	}
	if got["VEXED"].Justification != "component_not_present" {
		t.Errorf("VEXED lost its justification: %+v", got["VEXED"])
	}
	// A re-reported image finding gains the sbom claim and KEEPS the image one.
	if m := got["STILL"].SourceModes; m != "trivy:image, trivy:sbom" {
		t.Errorf("STILL modes = %q, want the union", m)
	}
	if m := got["NEW"].SourceModes; m != "trivy:sbom" {
		t.Errorf("NEW modes = %q, want trivy:sbom", m)
	}

	// The legacy trap: "" + a reported trivy:sbom must not carry forward
	// as sbom-only, or the NEXT sweep resolves it.
	next := sbomSweep([]artifact.Finding{got["LEGACY"]}, nil, bothRan, now.Add(24*time.Hour))
	if next["LEGACY"].Status != artifact.FindingStatusOpen {
		t.Errorf("a legacy finding resolved on a later sweep: %+v", next["LEGACY"])
	}
	reReported := sbomSweep([]artifact.Finding{open("L2", "trivy", "")}, []artifact.Finding{{ID: "L2", Source: "trivy"}}, bothRan, now)
	if m := reReported["L2"].SourceModes; m != "trivy:image, trivy:sbom" {
		t.Errorf("legacy row re-reported by a sweep = %q, want image kept", m)
	}
}

func TestStampSourceModes_ReplacesCallerSuppliedModes(t *testing.T) {
	got := artifact.StampSourceModes([]artifact.Finding{{ID: "X", Source: "grype, trivy", SourceModes: "evil:sbom"}}, "image")
	if got[0].SourceModes != "grype:image, trivy:image" {
		t.Fatalf("modes = %q", got[0].SourceModes)
	}
}

// Review follow-up: a finding nobody attributed must stay unresolvable
// by the sweep even after a sweep re-reports it.
func TestSourceModes_UnattributedFindingNeverSweepResolvable(t *testing.T) {
	now := time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)
	bothRan := map[string]bool{"trivy:sbom": true, "grype:sbom": true}
	stored := []artifact.Finding{{ID: "CVE-X", Source: "", Status: artifact.FindingStatusOpen, FirstSeenAt: now}}
	once := sbomSweep(stored, []artifact.Finding{{ID: "CVE-X", Source: "trivy"}}, bothRan, now)
	if m := once["CVE-X"].SourceModes; m != "trivy:sbom, "+artifact.UnknownSourceMode {
		t.Fatalf("modes after re-report = %q, want the unknown claim kept", m)
	}
	twice := sbomSweep([]artifact.Finding{once["CVE-X"]}, nil, bothRan, now.Add(24*time.Hour))
	if twice["CVE-X"].Status != artifact.FindingStatusOpen {
		t.Errorf("an unattributed finding was resolved by a sweep: %+v", twice["CVE-X"])
	}
}
