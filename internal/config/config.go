package config

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"

	"github.com/lustresense/secopt/internal/model"
)

const DefaultMaxFileBytes int64 = 2 * 1024 * 1024 // 2 MB

type CustomRule struct {
	ID             string   `json:"id"`
	Title          string   `json:"title"`
	Languages      []string `json:"languages,omitempty"`
	PathGlobs      []string `json:"path_globs,omitempty"`
	Pattern        string   `json:"pattern"`
	ExcludePattern string   `json:"exclude_pattern,omitempty"`
	Severity       string   `json:"severity"`
	Message        string   `json:"message"`
	Remediation    string   `json:"remediation"`

	Compiled        *regexp.Regexp `json:"-"`
	CompiledExclude *regexp.Regexp `json:"-"`
}

type Config struct {
	FailOn            string            `json:"fail_on"`
	IncludeTests      bool              `json:"include_tests"`
	MaxFileBytes      int64             `json:"max_file_bytes"`
	IgnorePaths       []string          `json:"ignore_paths"`
	DisableRules      []string          `json:"disable_rules"`
	SeverityOverrides map[string]string `json:"severity_overrides"`
	ForceLanguages    []string          `json:"force_languages"`
	CustomRules       []CustomRule      `json:"custom_rules"`

	disabledSet map[string]struct{} `json:"-"`
}

// Default returns built-in default configuration.
func Default() *Config {
	return &Config{
		FailOn:            string(model.SevHigh),
		IncludeTests:      false,
		MaxFileBytes:      DefaultMaxFileBytes,
		IgnorePaths:       []string{},
		DisableRules:      []string{},
		SeverityOverrides: map[string]string{},
		ForceLanguages:    []string{},
		CustomRules:       []CustomRule{},
		disabledSet:       map[string]struct{}{},
	}
}

func userConfigDir() string {
	if runtime.GOOS == "windows" {
		if appData := os.Getenv("APPDATA"); appData != "" {
			return appData
		}
	}
	if xdg := os.Getenv("XDG_CONFIG_HOME"); xdg != "" {
		return xdg
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ""
	}
	return filepath.Join(home, ".config")
}

func userConfigPaths() (legacy, canonical string) {
	dir := userConfigDir()
	if dir == "" {
		return "", ""
	}
	return filepath.Join(dir, "security-optimize", "config.json"),
		filepath.Join(dir, "secopt", "config.json")
}

// UserConfigPath prefers <configDir>/secopt/config.json and falls back to legacy security-optimize/config.json.
func UserConfigPath() string {
	legacy, canonical := userConfigPaths()
	if canonical == "" {
		return ""
	}
	if _, err := os.Lstat(canonical); err == nil {
		return canonical
	}
	if _, err := os.Lstat(legacy); err == nil {
		return legacy
	}
	return canonical
}

type configLayer struct {
	path           string
	required       bool
	deprecationMsg string
}

// Load merges configuration in precedence order:
// defaults -> legacy user -> canonical user -> .security-optimize.json -> .secopt.json -> .security-optimize.local.json -> .secopt.local.json.
func Load(repoRoot, explicitPath string) (*Config, error) {
	cfg := Default()
	var layers []configLayer

	legacyUser, canonicalUser := userConfigPaths()
	if legacyUser != "" {
		layers = append(layers, configLayer{
			path:           legacyUser,
			deprecationMsg: "[secopt] note: security-optimize/config.json is deprecated; rename to secopt/config.json",
		})
	}
	if canonicalUser != "" {
		layers = append(layers, configLayer{path: canonicalUser})
	}

	if explicitPath != "" {
		layers = append(layers, configLayer{path: explicitPath, required: true})
	} else if repoRoot != "" {
		layers = append(layers,
			configLayer{path: filepath.Join(repoRoot, ".security-optimize.json"), deprecationMsg: "[secopt] note: .security-optimize.json is deprecated; rename to .secopt.json"},
			configLayer{path: filepath.Join(repoRoot, ".secopt.json")},
			configLayer{path: filepath.Join(repoRoot, ".security-optimize.local.json"), deprecationMsg: "[secopt] note: .security-optimize.local.json is deprecated; rename to .secopt.local.json"},
			configLayer{path: filepath.Join(repoRoot, ".secopt.local.json")},
		)
	}

	for _, l := range layers {
		if err := mergeFile(cfg, l.path, l.required, l.deprecationMsg); err != nil {
			return nil, err
		}
	}

	// Environment override for fail_on if set.
	if envFail := strings.TrimSpace(os.Getenv("SECOPT_FAIL_ON")); envFail != "" {
		if _, ok := model.ParseSeverity(envFail); !ok {
			return nil, fmt.Errorf("invalid SECOPT_FAIL_ON value %q", envFail)
		}
		cfg.FailOn = strings.ToLower(envFail)
	}

	if err := cfg.ValidateAndCompile(); err != nil {
		return nil, err
	}
	return cfg, nil
}

func mergeFile(dst *Config, path string, required bool, deprecationMsg string) error {
	info, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) && !required {
			return nil
		}
		return fmt.Errorf("config %s: %w", path, err)
	}
	// Anti-symlink guard: never follow symlinks for config files.
	if info.Mode()&os.ModeSymlink != 0 {
		if required {
			return fmt.Errorf("config %s: refusing to load symlinked config file", path)
		}
		return nil
	}
	if info.IsDir() {
		return fmt.Errorf("config %s: path is a directory", path)
	}
	if info.Size() > 1*1024*1024 {
		return fmt.Errorf("config %s: file exceeds 1 MB limit", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("config %s: %w", path, err)
	}

	// Use pointer fields to distinguish omitted values from zero values.
	var raw struct {
		FailOn            *string           `json:"fail_on"`
		IncludeTests      *bool             `json:"include_tests"`
		MaxFileBytes      *int64            `json:"max_file_bytes"`
		IgnorePaths       []string          `json:"ignore_paths"`
		DisableRules      []string          `json:"disable_rules"`
		SeverityOverrides map[string]string `json:"severity_overrides"`
		ForceLanguages    []string          `json:"force_languages"`
		CustomRules       []CustomRule      `json:"custom_rules"`
	}
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&raw); err != nil {
		return fmt.Errorf("config %s: invalid JSON: %w", path, err)
	}

	if raw.FailOn != nil {
		dst.FailOn = strings.ToLower(strings.TrimSpace(*raw.FailOn))
	}
	if raw.IncludeTests != nil {
		dst.IncludeTests = *raw.IncludeTests
	}
	if raw.MaxFileBytes != nil && *raw.MaxFileBytes > 0 {
		dst.MaxFileBytes = *raw.MaxFileBytes
	}
	if len(raw.IgnorePaths) > 0 {
		dst.IgnorePaths = appendUniqueStrings(dst.IgnorePaths, raw.IgnorePaths)
	}
	if len(raw.DisableRules) > 0 {
		dst.DisableRules = appendUniqueStrings(dst.DisableRules, raw.DisableRules)
	}
	if len(raw.SeverityOverrides) > 0 {
		if dst.SeverityOverrides == nil {
			dst.SeverityOverrides = map[string]string{}
		}
		for k, v := range raw.SeverityOverrides {
			dst.SeverityOverrides[strings.ToUpper(strings.TrimSpace(k))] = strings.ToLower(strings.TrimSpace(v))
		}
	}
	if len(raw.ForceLanguages) > 0 {
		dst.ForceLanguages = appendUniqueStrings(dst.ForceLanguages, raw.ForceLanguages)
	}
	if len(raw.CustomRules) > 0 {
		byID := make(map[string]int, len(dst.CustomRules))
		for i, r := range dst.CustomRules {
			byID[strings.ToUpper(strings.TrimSpace(r.ID))] = i
		}
		for _, r := range raw.CustomRules {
			key := strings.ToUpper(strings.TrimSpace(r.ID))
			if idx, exists := byID[key]; exists {
				dst.CustomRules[idx] = r
			} else {
				byID[key] = len(dst.CustomRules)
				dst.CustomRules = append(dst.CustomRules, r)
			}
		}
	}
	if deprecationMsg != "" {
		fmt.Fprintln(os.Stderr, deprecationMsg)
	}
	return nil
}

func (c *Config) ValidateAndCompile() error {
	if c.FailOn == "" {
		c.FailOn = string(model.SevHigh)
	}
	if _, ok := model.ParseSeverity(c.FailOn); !ok {
		return fmt.Errorf("invalid fail_on severity %q", c.FailOn)
	}
	if c.MaxFileBytes <= 0 {
		c.MaxFileBytes = DefaultMaxFileBytes
	}
	c.disabledSet = make(map[string]struct{}, len(c.DisableRules))
	for _, id := range c.DisableRules {
		c.disabledSet[strings.ToUpper(strings.TrimSpace(id))] = struct{}{}
	}
	for id, sev := range c.SeverityOverrides {
		if s, ok := model.ParseSeverity(sev); !ok || s == "" {
			return fmt.Errorf("invalid severity_overrides value %q for rule %s", sev, id)
		}
	}
	for i := range c.CustomRules {
		r := &c.CustomRules[i]
		r.ID = strings.TrimSpace(r.ID)
		if r.ID == "" {
			return fmt.Errorf("custom_rules[%d]: id is required", i)
		}
		if r.Pattern == "" {
			return fmt.Errorf("custom rule %s: pattern is required", r.ID)
		}
		re, err := regexp.Compile(r.Pattern)
		if err != nil {
			return fmt.Errorf("custom rule %s: invalid RE2 pattern: %w", r.ID, err)
		}
		r.Compiled = re
		if r.ExcludePattern != "" {
			ex, err := regexp.Compile(r.ExcludePattern)
			if err != nil {
				return fmt.Errorf("custom rule %s: invalid RE2 exclude_pattern: %w", r.ID, err)
			}
			r.CompiledExclude = ex
		}
		if r.Severity == "" {
			r.Severity = string(model.SevMedium)
		}
		if s, ok := model.ParseSeverity(r.Severity); !ok || s == "" {
			return fmt.Errorf("custom rule %s: invalid severity %q", r.ID, r.Severity)
		}
		r.Severity = strings.ToLower(strings.TrimSpace(r.Severity))
	}
	return nil
}

func (c *Config) IsDisabled(ruleID string) bool {
	if c == nil {
		return false
	}
	_, ok := c.disabledSet[strings.ToUpper(strings.TrimSpace(ruleID))]
	return ok
}

func (c *Config) EffectiveSeverity(ruleID string, base model.Severity) model.Severity {
	if c == nil || len(c.SeverityOverrides) == 0 {
		return base
	}
	if override, ok := c.SeverityOverrides[strings.ToUpper(strings.TrimSpace(ruleID))]; ok {
		if s, valid := model.ParseSeverity(override); valid && s != "" {
			return s
		}
	}
	return base
}

func (c *Config) FailOnSeverity() model.Severity {
	if c == nil {
		return model.SevHigh
	}
	s, _ := model.ParseSeverity(c.FailOn)
	return s
}

func appendUniqueStrings(dst, src []string) []string {
	seen := make(map[string]struct{}, len(dst))
	for _, s := range dst {
		seen[s] = struct{}{}
	}
	for _, s := range src {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			dst = append(dst, s)
		}
	}
	return dst
}
