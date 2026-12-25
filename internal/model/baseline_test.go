package model

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestBaseline_SaveLoadAndFilter(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "baseline.json")

	known := FinalizeFinding(Finding{RuleID: "PY-002", File: "settings.py", Line: 3, Evidence: "DEBUG = True", Severity: SevHigh})
	fresh := FinalizeFinding(Finding{RuleID: "SAST-004", File: "app.js", Line: 5, Evidence: "eval(x)", Severity: SevHigh})
	tamper := FinalizeFinding(Finding{RuleID: "GATE-TMP-001", File: "a.go", Line: 1, Evidence: "nosemgrep", Severity: SevCritical})

	if err := SaveBaseline(path, []Finding{known, tamper, known}); err != nil {
		t.Fatalf("SaveBaseline failed: %v", err)
	}
	loaded, err := LoadBaseline(path)
	if err != nil {
		t.Fatalf("LoadBaseline failed: %v", err)
	}
	kept, suppressed := FilterBaseline([]Finding{known, fresh, tamper}, loaded)
	if suppressed != 1 || len(kept) != 2 {
		t.Fatalf("got kept=%d suppressed=%d, want 2 and 1", len(kept), suppressed)
	}
	if kept[0].RuleID != "SAST-004" || kept[1].RuleID != "GATE-TMP-001" {
		t.Fatalf("tamper must never be suppressed; got %+v", kept)
	}

	if runtime.GOOS != "windows" {
		link := filepath.Join(dir, "link.json")
		if err := os.Symlink(path, link); err == nil {
			if _, err := LoadBaseline(link); err == nil {
				t.Errorf("LoadBaseline must refuse symlink")
			}
			if err := SaveBaseline(link, []Finding{known}); err == nil {
				t.Errorf("SaveBaseline must refuse symlink")
			}
		}
	}

	// ParseSeverity covers all valid and invalid values.
	for _, s := range []string{"critical", "high", "medium", "low", "info", "none", " HIGH "} {
		if _, ok := ParseSeverity(s); !ok {
			t.Errorf("ParseSeverity(%q) returned false", s)
		}
	}
	if _, ok := ParseSeverity("invalid"); ok {
		t.Errorf("ParseSeverity(invalid) returned true")
	}
	if _, err := LoadBaseline(filepath.Join(dir, "missing.json")); err == nil {
		t.Errorf("expected error loading missing baseline")
	}
	badPath := filepath.Join(dir, "corrupt.json")
	_ = os.WriteFile(badPath, []byte("{bad"), 0o600)
	if _, err := LoadBaseline(badPath); err == nil {
		t.Errorf("expected error loading corrupt baseline")
	}
}
