package model

import (
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strings"
)

const (
	ToolName    = "secopt"
	BrandTitle  = "Secopt - Security Optimizer"
	BinaryName  = "secopt"
	ToolVersion = "0.1.0"
	Author      = "Lustresense"
	AuthorURL   = "https://lustresense.me"
)

// Exit codes strictly defined by the CLI contract.
const (
	ExitOK          = 0
	ExitFindings    = 1
	ExitOperational = 2
	ExitTamper      = 3
)

type Severity string

const (
	SevCritical Severity = "critical"
	SevHigh     Severity = "high"
	SevMedium   Severity = "medium"
	SevLow      Severity = "low"
	SevInfo     Severity = "info"
)

func SeverityRank(s Severity) int {
	switch Severity(strings.ToLower(strings.TrimSpace(string(s)))) {
	case SevCritical:
		return 5
	case SevHigh:
		return 4
	case SevMedium:
		return 3
	case SevLow:
		return 2
	case SevInfo:
		return 1
	default:
		return 0
	}
}

func ParseSeverity(s string) (Severity, bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return SevCritical, true
	case "high":
		return SevHigh, true
	case "medium":
		return SevMedium, true
	case "low":
		return SevLow, true
	case "info":
		return SevInfo, true
	case "none":
		return "", true
	default:
		return "", false
	}
}

type Confidence string

const (
	ConfHigh   Confidence = "high"
	ConfMedium Confidence = "medium"
	ConfLow    Confidence = "low"
)

type Language string

const (
	LangUniversal Language = "universal"
	LangJSTS      Language = "js_ts"
	LangGo        Language = "go"
	LangPython    Language = "python"
	LangRust      Language = "rust"
	LangPHP       Language = "php"
	LangJVM       Language = "jvm"      // Java + Kotlin
	LangDotNet    Language = "dotnet"   // C#
	LangRuby      Language = "ruby"
	LangCPP       Language = "cpp"      // C + C++
	LangShellCI   Language = "shell_ci" // Bash, PowerShell, GitHub Actions, Docker
	LangBaaSDB    Language = "baas_db"  // PocketBase, Supabase, Prisma, SQL
	LangInfra     Language = "infra"    // Caddy, Nginx, Systemd, Cloudflared, Blueprint MD
)

type ScaleProfile string

const (
	ScaleStaticSite ScaleProfile = "static-site"
	ScaleSingleVPS  ScaleProfile = "single-vps-app"
	ScaleAPIBackend ScaleProfile = "api-backend"
	ScaleFullstack  ScaleProfile = "fullstack-web"
	ScaleCLITool    ScaleProfile = "cli-tool"
	ScaleLibrary    ScaleProfile = "library"
	ScaleMLAI       ScaleProfile = "ml-ai"
	ScaleMobileApp  ScaleProfile = "mobile-app"
	ScaleMonorepo   ScaleProfile = "monorepo"
)

type RiskTier string

const (
	RiskLow     RiskTier = "LOW"
	RiskHigh    RiskTier = "HIGH"
	RiskUnknown RiskTier = "UNKNOWN"
)

type Finding struct {
	RuleID      string     `json:"rule_id"`
	LegacyAlias string     `json:"legacy_alias,omitempty"` // Anthropic patterns.py / crypto_patterns.py ID parity
	Category    string     `json:"category"`               // sast | crypto | secret | web | baas | crossfile | infra | blueprint | tamper | live
	Language    Language   `json:"language"`
	Severity    Severity   `json:"severity"`
	Confidence  Confidence `json:"confidence"`
	Title       string     `json:"title"`
	Message     string     `json:"message"`
	File        string     `json:"file,omitempty"` // repo-relative forward-slash path
	Line        int        `json:"line,omitempty"`
	Column      int        `json:"column,omitempty"`
	Evidence    string     `json:"evidence,omitempty"` // trimmed, secret-redacted snippet (max 160 chars)
	Remediation string     `json:"remediation"`
	CWE         string     `json:"cwe,omitempty"`
	Fixable     bool       `json:"fixable,omitempty"`
	IsTestFile  bool       `json:"is_test_file,omitempty"`
	Fingerprint string     `json:"fingerprint"` // sha256(rule_id|file|line|evidence)[:16]
}

type ModuleProfile struct {
	Path       string       `json:"path"`
	Languages  []Language   `json:"languages"`
	Frameworks []string     `json:"frameworks"`
	Scale      ScaleProfile `json:"scale"`
	FileCount  int          `json:"file_count"`
}

type AntiOverengineeringAdvice struct {
	AutoByStack []string `json:"auto_by_stack"`
	MustManual  []string `json:"must_manual"`
	Optional    []string `json:"optional"`
	SkipBloat   []string `json:"skip_bloat"`
}

type ProjectProfile struct {
	Root            string                    `json:"root"`
	Languages       []Language                `json:"languages"`
	Frameworks      []string                  `json:"frameworks"`
	InfraStacks     []string                  `json:"infra_stacks"`
	Scale           ScaleProfile              `json:"scale"`
	IsMonorepo      bool                      `json:"is_monorepo"`
	Modules         []ModuleProfile           `json:"modules,omitempty"`
	ActiveRulePacks []string                  `json:"active_rule_packs"`
	TotalFiles      int                       `json:"total_files"`
	TestFiles       int                       `json:"test_files"`
	Advice          AntiOverengineeringAdvice `json:"advice"`
}

type Report struct {
	ToolVersion string          `json:"tool_version"`
	Author      string          `json:"author"` // "Lustresense"
	Command     string          `json:"command"`
	Target      string          `json:"target"`
	Timestamp   string          `json:"timestamp"` // RFC3339 UTC
	DurationMs  int64           `json:"duration_ms"`
	Profile     *ProjectProfile `json:"profile,omitempty"`
	RiskTier    RiskTier        `json:"risk_tier,omitempty"`
	Tampered    bool            `json:"tampered,omitempty"`
	Summary     ReportSummary   `json:"summary"`
	Findings    []Finding       `json:"findings"`
	ExitCode    int             `json:"exit_code"`
}

type ReportSummary struct {
	Total    int `json:"total"`
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
	Info     int `json:"info"`
	Fixable  int `json:"fixable"`
}

// ComputeFingerprint returns sha256(rule_id|file|line|evidence)[:16] hex.
func ComputeFingerprint(ruleID, file string, line int, evidence string) string {
	h := sha256.New()
	h.Write([]byte(ruleID))
	h.Write([]byte{'|'})
	h.Write([]byte(file))
	h.Write([]byte{'|'})
	h.Write([]byte(itoa(line)))
	h.Write([]byte{'|'})
	h.Write([]byte(evidence))
	sum := h.Sum(nil)
	return hex.EncodeToString(sum)[:16]
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}

// TrimEvidence trims whitespace, collapses newlines, and limits snippet length to 160 chars.
func TrimEvidence(s string) string {
	s = strings.TrimSpace(s)
	s = strings.ReplaceAll(s, "\r\n", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\t", " ")
	for strings.Contains(s, "  ") {
		s = strings.ReplaceAll(s, "  ", " ")
	}
	if len(s) > 160 {
		return s[:157] + "..."
	}
	return s
}

// FinalizeFinding ensures Evidence is trimmed and Fingerprint is populated.
func FinalizeFinding(f Finding) Finding {
	f.File = strings.ReplaceAll(f.File, "\\", "/")
	f.Evidence = TrimEvidence(f.Evidence)
	if f.Fingerprint == "" {
		f.Fingerprint = ComputeFingerprint(f.RuleID, f.File, f.Line, f.Evidence)
	}
	return f
}

// DeduplicateAndSort removes duplicate fingerprints and sorts deterministically by
// severity desc, file asc, line asc, rule_id asc.
func DeduplicateAndSort(findings []Finding) []Finding {
	seen := make(map[string]struct{}, len(findings))
	out := make([]Finding, 0, len(findings))
	for _, f := range findings {
		f = FinalizeFinding(f)
		if _, ok := seen[f.Fingerprint]; ok {
			continue
		}
		seen[f.Fingerprint] = struct{}{}
		out = append(out, f)
	}
	sort.SliceStable(out, func(i, j int) bool {
		ri, rj := SeverityRank(out[i].Severity), SeverityRank(out[j].Severity)
		if ri != rj {
			return ri > rj
		}
		if out[i].File != out[j].File {
			return out[i].File < out[j].File
		}
		if out[i].Line != out[j].Line {
			return out[i].Line < out[j].Line
		}
		if out[i].RuleID != out[j].RuleID {
			return out[i].RuleID < out[j].RuleID
		}
		return out[i].Fingerprint < out[j].Fingerprint
	})
	return out
}

// Summarize counts findings per severity and fixable count.
func Summarize(findings []Finding) ReportSummary {
	var s ReportSummary
	s.Total = len(findings)
	for _, f := range findings {
		switch f.Severity {
		case SevCritical:
			s.Critical++
		case SevHigh:
			s.High++
		case SevMedium:
			s.Medium++
		case SevLow:
			s.Low++
		case SevInfo:
			s.Info++
		}
		if f.Fixable {
			s.Fixable++
		}
	}
	return s
}

// DetermineExitCode applies the strict exit code contract (0, 1, 3).
// failOn="" represents "none" (only tamper still fails with exit 3).
func DetermineExitCode(findings []Finding, failOn Severity, tampered bool) int {
	if tampered {
		return ExitTamper
	}
	for _, f := range findings {
		if strings.HasPrefix(f.RuleID, "GATE-TMP-") && SeverityRank(f.Severity) >= SeverityRank(SevHigh) {
			return ExitTamper
		}
	}
	threshold := SeverityRank(failOn)
	if threshold == 0 {
		return ExitOK
	}
	for _, f := range findings {
		if SeverityRank(f.Severity) >= threshold {
			return ExitFindings
		}
	}
	return ExitOK
}

// RuleMeta describes a single built-in rule for `secopt rules` and SARIF output.
type RuleMeta struct {
	ID          string     `json:"id"`
	LegacyAlias string     `json:"legacy_alias,omitempty"`
	Category    string     `json:"category"`
	Languages   []Language `json:"languages"`
	Severity    Severity   `json:"severity"`
	Title       string     `json:"title"`
	Description string     `json:"description"`
	Remediation string     `json:"remediation"`
	CWE         string     `json:"cwe,omitempty"`
	Fixable     bool       `json:"fixable,omitempty"`
}
