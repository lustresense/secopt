package config

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/lustresense/secopt/internal/model"
)

func TestLoadPrecedenceAndOverrides(t *testing.T) {
	dir := t.TempDir()
	baseCfg := `{
		"fail_on": "medium",
		"disable_rules": ["JS-012"],
		"severity_overrides": {"JS-007": "low"},
		"custom_rules": [
			{
				"id": "ORG-001",
				"title": "No primary read",
				"languages": ["go"],
				"pattern": "db\\.primary\\.query\\(",
				"exclude_pattern": "write_tx",
				"severity": "high",
				"message": "Use replica",
				"remediation": "Switch to replica"
			}
		]
	}`
	localCfg := `{
		"fail_on": "high",
		"severity_overrides": {"JS-007": "medium"}
	}`
	if err := os.WriteFile(filepath.Join(dir, ".security-optimize.json"), []byte(baseCfg), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".security-optimize.local.json"), []byte(localCfg), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("SECOPT_FAIL_ON", "")

	cfg, err := Load(dir, "")
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if cfg.FailOnSeverity() != model.SevHigh {
		t.Errorf("FailOn = %q, want high", cfg.FailOn)
	}
	if !cfg.IsDisabled("JS-012") {
		t.Errorf("expected JS-012 to be disabled")
	}
	if got := cfg.EffectiveSeverity("JS-007", model.SevHigh); got != model.SevMedium {
		t.Errorf("EffectiveSeverity(JS-007) = %q, want medium", got)
	}
	if len(cfg.CustomRules) != 1 || cfg.CustomRules[0].Compiled == nil || cfg.CustomRules[0].CompiledExclude == nil {
		t.Fatalf("expected compiled custom rule, got %+v", cfg.CustomRules)
	}
}

func TestSymlinkConfigSkippedAndExplicitRejected(t *testing.T) {
	dir := t.TempDir()
	realFile := filepath.Join(t.TempDir(), "evil.json")
	if err := os.WriteFile(realFile, []byte(`{"fail_on": "none"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	linkPath := filepath.Join(dir, ".security-optimize.json")
	if err := os.Symlink(realFile, linkPath); err != nil {
		t.Skipf("symlink not supported: %v", err)
	}
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("SECOPT_FAIL_ON", "")

	cfg, err := Load(dir, "")
	if err != nil {
		t.Fatalf("unexpected error when skipping symlinked repo config: %v", err)
	}
	if cfg.FailOn != "high" {
		t.Errorf("symlinked config should be skipped; got fail_on=%q", cfg.FailOn)
	}

	if _, err := Load(dir, linkPath); err == nil {
		t.Errorf("explicit symlinked config should return error")
	}
}

func TestInvalidCustomRegexReturnsError(t *testing.T) {
	dir := t.TempDir()
	bad := `{
		"custom_rules": [
			{"id": "BAD-001", "pattern": "(?!lookahead)foo", "severity": "high"}
		]
	}`
	if err := os.WriteFile(filepath.Join(dir, ".security-optimize.json"), []byte(bad), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	if _, err := Load(dir, ""); err == nil {
		t.Fatalf("expected RE2 compile error for lookahead pattern")
	}
}
