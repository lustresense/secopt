package model

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const BaselineSchema = "lustresense.secopt.baseline.v1"

// Baseline stores suppressed finding fingerprints for incremental legacy adoption.
type Baseline struct {
	Schema       string   `json:"schema"`
	ToolVersion  string   `json:"tool_version"`
	GeneratedAt  string   `json:"generated_at"`
	Fingerprints []string `json:"fingerprints"`
}

// LoadBaseline loads a baseline JSON file into a fingerprint lookup map.
// Symlinks and non-regular files are refused via os.Lstat.
func LoadBaseline(path string) (map[string]bool, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("stat baseline %q: %w", path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("refusing symlink baseline %q", path)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("baseline %q is not a regular file", path)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read baseline %q: %w", path, err)
	}

	var b Baseline
	if err := json.Unmarshal(data, &b); err != nil {
		return nil, fmt.Errorf("parse baseline %q: %w", path, err)
	}
	if b.Schema != "" && b.Schema != BaselineSchema {
		return nil, fmt.Errorf("unsupported baseline schema %q (expected %q)", b.Schema, BaselineSchema)
	}

	set := make(map[string]bool, len(b.Fingerprints))
	for _, fp := range b.Fingerprints {
		fp = strings.TrimSpace(fp)
		if fp != "" {
			set[fp] = true
		}
	}
	return set, nil
}

// SaveBaseline deduplicates and sorts finding fingerprints and writes atomically.
func SaveBaseline(path string, findings []Finding) error {
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing to overwrite symlink baseline %q", path)
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("stat baseline %q: %w", path, err)
	}

	seen := make(map[string]struct{}, len(findings))
	fps := make([]string, 0, len(findings))
	for _, f := range findings {
		f = FinalizeFinding(f)
		if f.Fingerprint == "" {
			continue
		}
		if _, ok := seen[f.Fingerprint]; ok {
			continue
		}
		seen[f.Fingerprint] = struct{}{}
		fps = append(fps, f.Fingerprint)
	}
	sort.Strings(fps)

	b := Baseline{
		Schema:       BaselineSchema,
		ToolVersion:  ToolVersion,
		GeneratedAt:  time.Now().UTC().Format(time.RFC3339),
		Fingerprints: fps,
	}

	payload, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal baseline: %w", err)
	}
	payload = append(payload, '\n')

	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("create baseline directory %q: %w", dir, err)
		}
	}

	tmp, err := os.CreateTemp(dir, ".secopt-baseline-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp baseline: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := tmp.Write(payload); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp baseline: %w", err)
	}
	if err := tmp.Chmod(0o644); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp baseline: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp baseline: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp baseline: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("rename baseline %q: %w", path, err)
	}
	cleanup = false
	return nil
}

// FilterBaseline removes findings whose fingerprint is in baseline.
// Tamper findings (RuleID prefix "GATE-TMP-") are NEVER suppressed.
func FilterBaseline(findings []Finding, baseline map[string]bool) (kept []Finding, suppressed int) {
	kept = make([]Finding, 0, len(findings))
	if len(baseline) == 0 {
		for _, f := range findings {
			kept = append(kept, FinalizeFinding(f))
		}
		return kept, 0
	}

	for _, f := range findings {
		f = FinalizeFinding(f)
		if strings.HasPrefix(f.RuleID, "GATE-TMP-") {
			kept = append(kept, f)
			continue
		}
		if baseline[f.Fingerprint] {
			suppressed++
			continue
		}
		kept = append(kept, f)
	}
	return kept, suppressed
}
