package report

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/lustresense/secopt/internal/model"
)

func sampleReport() model.Report {
	findings := []model.Finding{
		{
			RuleID: "SAST-007", Category: "sast", Language: model.LangJSTS, Severity: model.SevHigh,
			Title: "innerHTML XSS", Message: "innerHTML sink", File: "src/app.js", Line: 12,
			Remediation: "Use textContent.",
		},
	}
	return model.Report{
		ToolVersion: model.ToolVersion, Author: model.Author, Command: "scan", Target: ".",
		Timestamp: "2026-12-23T09:00:00Z", DurationMs: 5,
		Profile: &model.ProjectProfile{
			Languages: []model.Language{model.LangJSTS}, Frameworks: []string{"astro"},
			Scale: model.ScaleStaticSite,
			Advice: model.AntiOverengineeringAdvice{
				AutoByStack: []string{"CDN TLS"}, MustManual: []string{"CSP"}, SkipBloat: []string{"K8s"},
			},
		},
		Summary: model.Summarize(findings), Findings: findings, ExitCode: model.ExitFindings,
	}
}

func TestAllReportFormats(t *testing.T) {
	r := sampleReport()

	txt := RenderText(r, true)
	if !strings.Contains(txt, "SAST-007") || strings.Contains(txt, "\x1b[") {
		t.Errorf("invalid text report (noColor): %s", txt)
	}

	jb, err := RenderJSON(r)
	if err != nil {
		t.Fatal(err)
	}
	var decoded model.Report
	if err := json.Unmarshal(jb, &decoded); err != nil || decoded.Summary.High != 1 {
		t.Fatalf("invalid JSON report: %v %s", err, string(jb))
	}

	sb, err := RenderSARIF(r)
	if err != nil {
		t.Fatal(err)
	}
	var sarif map[string]interface{}
	if err := json.Unmarshal(sb, &sarif); err != nil {
		t.Fatalf("invalid SARIF JSON: %v", err)
	}
	if sarif["version"] != "2.1.0" {
		t.Errorf("expected SARIF 2.1.0, got %v", sarif["version"])
	}

	md := RenderMarkdown(r)
	if !strings.Contains(md, "## Executive Summary") || !strings.Contains(md, "SAST-007") {
		t.Errorf("invalid Markdown report: %s", md)
	}
}

func TestRenderTextGroupedAndNoANSI(t *testing.T) {
	t.Setenv("NO_COLOR", "1")
	t.Setenv("SECOPT_NO_COLOR", "1")

	var findings []model.Finding
	for i := 1; i <= 10; i++ {
		findings = append(findings, model.Finding{
			RuleID: "SAST-007", Category: "sast", Severity: model.SevHigh,
			Title: "innerHTML XSS", File: "src/file.js", Line: i, Remediation: "Use textContent.",
		})
	}
	findings = append(findings, model.Finding{
		RuleID: "SEC-001", Category: "secret", Severity: model.SevCritical,
		Title: "Hardcoded secret", File: "src/cfg.go", Line: 5, Fixable: true, Remediation: "Use env var.",
	})
	findings = append(findings, model.Finding{
		RuleID: "LOW-001", Category: "sast", Severity: model.SevLow,
		Title: "Minor note", File: "src/low.go", Line: 1,
	})
	findings = append(findings, model.Finding{
		RuleID: "MED-001", Category: "sast", Severity: model.SevMedium,
		Title: "Medium issue", File: "src/med.go", Line: 2,
	})
	r := model.Report{
		ToolVersion: model.ToolVersion, Author: model.Author, Command: "scan", Target: ".",
		RiskTier: model.RiskHigh, Tampered: true,
		Profile:  &model.ProjectProfile{TotalFiles: 0},
		Summary:  model.Summarize(findings), Findings: findings, ExitCode: model.ExitFindings,
	}

	grouped := RenderTextGrouped(r, false)
	if strings.Contains(grouped, "\x1b[") {
		t.Errorf("expected no ANSI codes when NO_COLOR=1/non-TTY: %q", grouped)
	}
	if !strings.Contains(grouped, "(grouped)") || !strings.Contains(grouped, "... and 2 more") || !strings.Contains(grouped, "rules=4") {
		t.Errorf("unexpected grouped output:\n%s", grouped)
	}
	// Critical should appear before High.
	if strings.Index(grouped, "SEC-001") > strings.Index(grouped, "SAST-007") {
		t.Errorf("expected SEC-001 (critical) sorted before SAST-007 (high):\n%s", grouped)
	}

	// RenderText on full severity set + 0 files warning + RiskTier.
	txt := RenderText(r, false)
	if !strings.Contains(txt, "Warning: 0 files scanned") || !strings.Contains(txt, "Risk Tier: HIGH") || !strings.Contains(txt, "[fixable]") {
		t.Errorf("unexpected RenderText output:\n%s", txt)
	}
	if strings.Contains(txt, "\x1b[") {
		t.Errorf("unexpected ANSI codes in RenderText: %q", txt)
	}

	// Empty findings fallback.
	empty := model.Report{ToolVersion: model.ToolVersion, Command: "scan", Target: "."}
	emptyGrouped := RenderTextGrouped(empty, true)
	if !strings.Contains(emptyGrouped, "No security findings reported.") {
		t.Errorf("expected empty fallback message: %s", emptyGrouped)
	}
}

func TestSARIF210SchemaAndMarkdownEdgeCases(t *testing.T) {
	findings := []model.Finding{
		{RuleID: "CRIT-1", Severity: model.SevCritical, Title: "Crit | title", Message: "m1", File: "a.go", Line: 10, Remediation: "r1 | r2"},
		{RuleID: "MED-1", Severity: model.SevMedium, Title: "Med", Message: "m2", File: "b.go", Line: 0, Remediation: "r2"},
		{RuleID: "INFO-1", Severity: model.SevInfo, Title: "Info", Message: "m3", Remediation: "r3"},
	}
	r := model.Report{
		ToolVersion: model.ToolVersion, Author: model.Author, Command: "gate", Target: ".",
		RiskTier: model.RiskLow, Tampered: false,
		Summary: model.Summarize(findings), Findings: findings, ExitCode: model.ExitFindings,
	}

	sb, err := RenderSARIF(r)
	if err != nil {
		t.Fatal(err)
	}
	var doc sarifLog
	if err := json.Unmarshal(sb, &doc); err != nil {
		t.Fatalf("failed to decode SARIF: %v", err)
	}
	if doc.Version != "2.1.0" {
		t.Errorf("version = %q, want 2.1.0", doc.Version)
	}
	if !strings.Contains(doc.Schema, "sarif-2.1.0") {
		t.Errorf("unexpected schema: %q", doc.Schema)
	}
	if len(doc.Runs) != 1 || len(doc.Runs[0].Results) != 3 {
		t.Fatalf("expected 1 run and 3 results, got runs=%d", len(doc.Runs))
	}
	if got := doc.Runs[0].Results[0].Level; got != "error" {
		t.Errorf("critical level = %q, want error", got)
	}
	if got := doc.Runs[0].Results[1].Level; got != "warning" {
		t.Errorf("medium level = %q, want warning", got)
	}
	if got := doc.Runs[0].Results[2].Level; got != "note" {
		t.Errorf("info level = %q, want note", got)
	}
	if doc.Runs[0].Results[0].Locations[0].PhysicalLocation.Region == nil ||
		doc.Runs[0].Results[0].Locations[0].PhysicalLocation.Region.StartLine != 10 {
		t.Errorf("expected region startLine=10 on CRIT-1")
	}

	// RenderJSON handles nil Findings as [].
	jb, err := RenderJSON(model.Report{Command: "scan"})
	if err != nil || !strings.Contains(string(jb), `"findings": []`) {
		t.Errorf("expected empty JSON findings array, err=%v out=%s", err, string(jb))
	}

	// Markdown pipe escaping and empty report.
	md := RenderMarkdown(r)
	if !strings.Contains(md, `Crit \| title`) || !strings.Contains(md, `r1 \| r2`) || !strings.Contains(md, "Risk Tier:") {
		t.Errorf("unexpected markdown output:\n%s", md)
	}
	emptyMD := RenderMarkdown(model.Report{Command: "scan"})
	if !strings.Contains(emptyMD, "No findings reported.") {
		t.Errorf("expected empty markdown message: %s", emptyMD)
	}
}

