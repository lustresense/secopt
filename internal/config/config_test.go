package config

import (
	"io"
	"os"
	"path/filepath"
	"strings"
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

func TestCanonicalPrecedenceLocalMergeAndDeprecationWarning(t *testing.T) {
	dir := t.TempDir()
	// Legacy base sets fail_on=low and disables RULE-LEGACY.
	if err := os.WriteFile(filepath.Join(dir, ".security-optimize.json"), []byte(`{
		"fail_on": "low",
		"disable_rules": ["RULE-LEGACY"]
	}`), 0o600); err != nil {
		t.Fatal(err)
	}
	// Canonical base overrides fail_on=medium and disables RULE-CANON.
	if err := os.WriteFile(filepath.Join(dir, ".secopt.json"), []byte(`{
		"fail_on": "medium",
		"disable_rules": ["RULE-CANON"],
		"ignore_paths": ["vendor/"]
	}`), 0o600); err != nil {
		t.Fatal(err)
	}
	// Canonical local overrides fail_on=critical and merges ignore_paths/disable_rules.
	if err := os.WriteFile(filepath.Join(dir, ".secopt.local.json"), []byte(`{
		"fail_on": "critical",
		"disable_rules": ["RULE-LOCAL"],
		"ignore_paths": ["tmp/"]
	}`), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("SECOPT_FAIL_ON", "")

	// Capture stderr to verify deprecation warning on legacy .security-optimize.json.
	origStderr := os.Stderr
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stderr = w
	cfg, loadErr := Load(dir, "")
	_ = w.Close()
	os.Stderr = origStderr
	errBytes, _ := io.ReadAll(r)
	_ = r.Close()

	if loadErr != nil {
		t.Fatalf("Load failed: %v", loadErr)
	}
	if cfg.FailOnSeverity() != model.SevCritical {
		t.Errorf("FailOn = %q, want critical (.secopt.local.json precedence)", cfg.FailOn)
	}
	for _, id := range []string{"RULE-LEGACY", "RULE-CANON", "RULE-LOCAL"} {
		if !cfg.IsDisabled(id) {
			t.Errorf("expected %s to be disabled after merge", id)
		}
	}
	stderrStr := string(errBytes)
	if !strings.Contains(stderrStr, ".security-optimize.json is deprecated") {
		t.Errorf("expected legacy config deprecation warning on stderr, got: %q", stderrStr)
	}
}

func TestConfigUserPathEnvAndValidationErrors(t *testing.T) {
	xdg := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", xdg)
	t.Setenv("SECOPT_FAIL_ON", "")

	// Canonical path returned when neither file exists yet.
	if got := UserConfigPath(); !strings.HasSuffix(filepath.ToSlash(got), "secopt/config.json") {
		t.Errorf("UserConfigPath default = %q", got)
	}

	// Legacy user config detected when canonical missing.
	legacyDir := filepath.Join(xdg, "security-optimize")
	_ = os.MkdirAll(legacyDir, 0o700)
	legacyPath := filepath.Join(legacyDir, "config.json")
	_ = os.WriteFile(legacyPath, []byte(`{"fail_on":"medium"}`), 0o600)
	if got := UserConfigPath(); got != legacyPath {
		t.Errorf("UserConfigPath legacy = %q, want %q", got, legacyPath)
	}

	// Canonical user config wins when present.
	canonDir := filepath.Join(xdg, "secopt")
	_ = os.MkdirAll(canonDir, 0o700)
	canonPath := filepath.Join(canonDir, "config.json")
	_ = os.WriteFile(canonPath, []byte(`{"fail_on":"low"}`), 0o600)
	if got := UserConfigPath(); got != canonPath {
		t.Errorf("UserConfigPath canonical = %q, want %q", got, canonPath)
	}

	// SECOPT_FAIL_ON valid and invalid.
	t.Setenv("SECOPT_FAIL_ON", "critical")
	cfg, err := Load(t.TempDir(), "")
	if err != nil || cfg.FailOnSeverity() != model.SevCritical {
		t.Fatalf("expected SECOPT_FAIL_ON=critical, got (%v, %v)", cfg, err)
	}
	t.Setenv("SECOPT_FAIL_ON", "bogus")
	if _, err := Load(t.TempDir(), ""); err == nil {
		t.Errorf("expected invalid SECOPT_FAIL_ON error")
	}
	t.Setenv("SECOPT_FAIL_ON", "")

	// Missing explicit config returns error.
	if _, err := Load(t.TempDir(), filepath.Join(t.TempDir(), "missing.json")); err == nil {
		t.Errorf("expected error for missing explicit config")
	}

	// Directory passed as config path fails.
	dirCfg := t.TempDir()
	if _, err := Load(t.TempDir(), dirCfg); err == nil {
		t.Errorf("expected error for directory config path")
	}

	// Unknown JSON field rejected strictly.
	unknown := filepath.Join(t.TempDir(), "bad.json")
	_ = os.WriteFile(unknown, []byte(`{"unknown_key": true}`), 0o600)
	if _, err := Load(t.TempDir(), unknown); err == nil {
		t.Errorf("expected DisallowUnknownFields error")
	}

	// Invalid exclude_pattern, missing custom rule ID, invalid severity_overrides.
	badCases := []string{
		`{"fail_on":"bogus"}`,
		`{"severity_overrides":{"SAST-001":"invalid"}}`,
		`{"custom_rules":[{"id":"","pattern":"foo"}]}`,
		`{"custom_rules":[{"id":"C1","pattern":""}]}`,
		`{"custom_rules":[{"id":"C1","pattern":"foo","exclude_pattern":"(?!bad)"}]}`,
		`{"custom_rules":[{"id":"C1","pattern":"foo","severity":"bogus"}]}`,
	}
	for i, js := range badCases {
		p := filepath.Join(t.TempDir(), "case.json")
		_ = os.WriteFile(p, []byte(js), 0o600)
		if _, err := Load(t.TempDir(), p); err == nil {
			t.Errorf("case %d (%s): expected validation error", i, js)
		}
	}

	// Nil receiver safety.
	var nilCfg *Config
	if nilCfg.IsDisabled("SAST-001") {
		t.Errorf("nil IsDisabled should return false")
	}
	if nilCfg.EffectiveSeverity("SAST-001", model.SevHigh) != model.SevHigh {
		t.Errorf("nil EffectiveSeverity should return base")
	}
	if nilCfg.FailOnSeverity() != model.SevHigh {
		t.Errorf("nil FailOnSeverity should return high")
	}

	// Custom rule override by same ID across layers.
	layerDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(layerDir, ".secopt.json"), []byte(`{"force_languages":["go"," "],"custom_rules":[{"id":"DUP","pattern":"a","severity":"low"}]}`), 0o600)
	_ = os.WriteFile(filepath.Join(layerDir, ".secopt.local.json"), []byte(`{"custom_rules":[{"id":"dup","pattern":"b"}]}`), 0o600)
	merged, err := Load(layerDir, "")
	if err != nil {
		t.Fatalf("merged Load failed: %v", err)
	}
	if len(merged.CustomRules) != 1 || merged.CustomRules[0].Pattern != "b" || merged.CustomRules[0].Severity != "medium" {
		t.Errorf("unexpected merged custom rule: %+v", merged.CustomRules)
	}
}

