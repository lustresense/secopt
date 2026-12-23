package model

import (
	"testing"
)

func TestSeverityRank(t *testing.T) {
	cases := []struct {
		s    Severity
		want int
	}{
		{SevCritical, 5},
		{SevHigh, 4},
		{SevMedium, 3},
		{SevLow, 2},
		{SevInfo, 1},
		{Severity("unknown"), 0},
		{Severity(""), 0},
	}
	for _, tc := range cases {
		if got := SeverityRank(tc.s); got != tc.want {
			t.Errorf("SeverityRank(%q) = %d, want %d", tc.s, got, tc.want)
		}
	}
}

func TestDeduplicateAndSort(t *testing.T) {
	raw := []Finding{
		{RuleID: "SAST-007", Severity: SevHigh, File: "b.js", Line: 10, Evidence: "el.innerHTML = x"},
		{RuleID: "SAST-007", Severity: SevHigh, File: "b.js", Line: 10, Evidence: "el.innerHTML = x"}, // dup
		{RuleID: "SEC-001", Severity: SevCritical, File: "a.go", Line: 2, Evidence: "key"},
		{RuleID: "JS-009", Severity: SevLow, File: "a.js", Line: 1, Evidence: "fetch(url)"},
		{RuleID: "SAST-002", Severity: SevHigh, File: "a.js", Line: 5, Evidence: "exec(cmd)"},
	}
	got := DeduplicateAndSort(raw)
	if len(got) != 4 {
		t.Fatalf("len = %d, want 4", len(got))
	}
	if got[0].RuleID != "SEC-001" {
		t.Errorf("first = %s, want SEC-001", got[0].RuleID)
	}
	if got[1].RuleID != "SAST-002" || got[1].File != "a.js" {
		t.Errorf("second = %s %s, want SAST-002 a.js", got[1].RuleID, got[1].File)
	}
	if got[2].RuleID != "SAST-007" || got[2].File != "b.js" {
		t.Errorf("third = %s %s, want SAST-007 b.js", got[2].RuleID, got[2].File)
	}
	if got[3].RuleID != "JS-009" {
		t.Errorf("fourth = %s, want JS-009", got[3].RuleID)
	}
	if len(got[0].Fingerprint) != 16 {
		t.Errorf("fingerprint length = %d, want 16", len(got[0].Fingerprint))
	}
}

func TestSummarizeAndExitCode(t *testing.T) {
	findings := []Finding{
		{RuleID: "JS-010", Severity: SevMedium, Fixable: true},
		{RuleID: "JS-009", Severity: SevLow},
		{RuleID: "JS-012", Severity: SevInfo, Fixable: true},
	}
	sum := Summarize(findings)
	if sum.Total != 3 || sum.Medium != 1 || sum.Low != 1 || sum.Info != 1 || sum.Fixable != 2 {
		t.Fatalf("unexpected summary: %+v", sum)
	}
	if code := DetermineExitCode(findings, SevHigh, false); code != ExitOK {
		t.Errorf("exit code = %d, want %d", code, ExitOK)
	}
	if code := DetermineExitCode(findings, SevMedium, false); code != ExitFindings {
		t.Errorf("exit code = %d, want %d", code, ExitFindings)
	}
	if code := DetermineExitCode(findings, "", false); code != ExitOK {
		t.Errorf("exit code none = %d, want %d", code, ExitOK)
	}
	if code := DetermineExitCode(findings, "", true); code != ExitTamper {
		t.Errorf("exit code tampered = %d, want %d", code, ExitTamper)
	}
	tamperFinding := []Finding{{RuleID: "GATE-TMP-001", Severity: SevCritical}}
	if code := DetermineExitCode(tamperFinding, "", false); code != ExitTamper {
		t.Errorf("exit code GATE-TMP = %d, want %d", code, ExitTamper)
	}
}
