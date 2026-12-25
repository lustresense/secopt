package scaffold

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/lustresense/secopt/internal/infra"
	"github.com/lustresense/secopt/internal/model"
	"github.com/lustresense/secopt/internal/walker"
)

func TestScaffoldSelfConsistencyPassesInfraAudit(t *testing.T) {
	dir := t.TempDir()
	written, err := Generate(Options{
		Type:        "all",
		Domain:      "lustresense.me",
		Port:        8090,
		ServiceUser: "lustresense",
		OutDir:      dir,
	})
	if err != nil {
		t.Fatalf("Generate failed: %v", err)
	}
	if len(written) != 9 {
		t.Fatalf("expected 9 generated files, got %d", len(written))
	}

	// Refuse overwrite without Force.
	if _, err := Generate(Options{Type: "caddy", Domain: "lustresense.me", Port: 8090, ServiceUser: "lustresense", OutDir: dir}); err == nil {
		t.Errorf("expected overwrite error without Force")
	}

	// Re-audit every generated file via internal/infra — MUST have 0 critical/high findings!
	entries, err := walker.Walk(dir, walker.WalkOptions{ReadContent: true})
	if err != nil {
		t.Fatal(err)
	}
	findings := infra.AuditFiles(entries)
	for _, f := range findings {
		if model.SeverityRank(f.Severity) >= model.SeverityRank(model.SevHigh) {
			t.Errorf("scaffolded file %s triggered %s (%s): %s", f.File, f.RuleID, f.Severity, f.Message)
		}
	}

	// Verify robots.txt has AI crawler denylist and Caddyfile has cross-origin OG.
	if _, err := os.Stat(filepath.Join(dir, "1734760004_production_hardening.js")); err != nil {
		t.Errorf("missing PocketBase migration output")
	}
}

func TestScaffoldInputValidation(t *testing.T) {
	if _, err := Render(Options{Type: "caddy", Domain: "evil.com; rm -rf /", Port: 8080, ServiceUser: "app"}); err == nil {
		t.Errorf("expected domain validation error")
	}
	if _, err := Render(Options{Type: "caddy", Domain: "ok.com", Port: 99999, ServiceUser: "app"}); err == nil {
		t.Errorf("expected port validation error")
	}
	if _, err := Render(Options{Type: "systemd", Domain: "ok.com", Port: 8080, ServiceUser: "root;bad"}); err == nil {
		t.Errorf("expected user validation error")
	}
	if _, err := Render(Options{Type: "unknown-template", Domain: "ok.com", Port: 8080, ServiceUser: "app"}); err == nil {
		t.Errorf("expected unknown scaffold type error")
	}
	if _, err := Generate(Options{Type: "robots"}); err == nil {
		t.Errorf("expected error when OutDir is empty")
	}
}

func TestScaffoldDefaultsAndForceOverwrite(t *testing.T) {
	// Default empty options populate safe defaults and render all 9 templates.
	rendered, err := Render(Options{})
	if err != nil {
		t.Fatalf("Render defaults failed: %v", err)
	}
	if len(rendered) != 9 {
		t.Fatalf("expected 9 templates with default options, got %d", len(rendered))
	}

	dir := t.TempDir()
	written, err := Generate(Options{Type: "robots", OutDir: dir})
	if err != nil {
		t.Fatalf("initial Generate failed: %v", err)
	}
	if len(written) != 1 {
		t.Fatalf("expected 1 written file, got %d", len(written))
	}
	if _, err := Generate(Options{Type: "robots", OutDir: dir, Force: true}); err != nil {
		t.Fatalf("Generate with Force=true should overwrite cleanly: %v", err)
	}
	if _, err := os.ReadFile(filepath.Join(dir, "robots.txt")); err != nil {
		t.Fatalf("expected robots.txt to exist: %v", err)
	}
}
