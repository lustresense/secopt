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
