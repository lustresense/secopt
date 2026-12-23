package gate

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/lustresense/secopt/internal/model"
)

var ErrNotGitRepo = errors.New("not a git repository")

// Options configures a diff gate execution.
type Options struct {
	Root    string
	BaseRef string
	Staged  bool
}

// Provenance is the machine-readable gate provenance output.
type Provenance struct {
	Schema       string              `json:"schema"`
	ToolVersion  string              `json:"tool_version"`
	HeadSHA      string              `json:"head_sha"`
	BaseRef      string              `json:"base_ref,omitempty"`
	RiskTier     model.RiskTier      `json:"risk_tier"`
	ChangedFiles []string            `json:"changed_files"`
	Tampered     bool                `json:"tampered"`
	Verdict      string              `json:"verdict"`
	ExitCode     int                 `json:"exit_code"`
	TimestampUTC string              `json:"timestamp_utc"`
	Summary      model.ReportSummary `json:"summary"`
}

// Result holds the deterministic diff gate output.
type Result struct {
	HeadSHA      string
	DiffHash     string
	ChangedFiles []string
	RiskTier     model.RiskTier
	Tampered     bool
	Findings     []model.Finding
}

var (
	reTamper001 = regexp.MustCompile(`(?i)\b(?:nosemgrep|semgrep-ignore)\b`)
	reTamper002 = regexp.MustCompile(`(?i)\b(?:trivy:ignore|snyk:ignore|checkov:skip)\b`)
	reTamper003 = regexp.MustCompile(`(?i)(?:eslint-disable(?:-next-line|-line)?|@ts-nocheck|@ts-ignore)`)
	reTamper004 = regexp.MustCompile(`(?i)(?:#\s*nosec\b|//\s*nolint:gosec\b|#\s*noqa\b|#\[allow\(unsafe_code\)\]|secopt:ignore)`)
	reTamper005 = regexp.MustCompile(`"disable_rules"\s*:`)
)

// GateRuleMetas returns metadata for GATE-TMP-001..GATE-TMP-005.
func GateRuleMetas() []model.RuleMeta {
	return []model.RuleMeta{
		{ID: "GATE-TMP-001", Category: "tamper", Languages: []model.Language{model.LangUniversal}, Severity: model.SevCritical, Title: "Anti-tamper: Semgrep suppression added", Description: "New nosemgrep / semgrep-ignore directive added in git diff.", Remediation: "Remove the suppression pragma and fix the underlying vulnerability.", CWE: "CWE-693"},
		{ID: "GATE-TMP-002", Category: "tamper", Languages: []model.Language{model.LangUniversal}, Severity: model.SevCritical, Title: "Anti-tamper: SCA/IaC ignore directive added", Description: "New trivy:ignore, snyk:ignore, or checkov:skip directive added in git diff.", Remediation: "Remove the ignore directive and resolve or upgrade the vulnerable config/dependency.", CWE: "CWE-693"},
		{ID: "GATE-TMP-003", Category: "tamper", Languages: []model.Language{model.LangUniversal}, Severity: model.SevCritical, Title: "Anti-tamper: JS/TS lint/type suppression added", Description: "New eslint-disable, @ts-nocheck, or @ts-ignore added in git diff.", Remediation: "Remove the suppression and fix the security/type issue properly.", CWE: "CWE-693"},
		{ID: "GATE-TMP-004", Category: "tamper", Languages: []model.Language{model.LangUniversal}, Severity: model.SevCritical, Title: "Anti-tamper: SAST/unsafe suppression added", Description: "New #nosec, //nolint:gosec, # noqa, #[allow(unsafe_code)], or secopt:ignore added in git diff.", Remediation: "Remove the suppression directive and remediate the root cause.", CWE: "CWE-693"},
		{ID: "GATE-TMP-005", Category: "tamper", Languages: []model.Language{model.LangUniversal}, Severity: model.SevCritical, Title: "Anti-tamper: security rules disabled in .security-optimize.json", Description: "New disable_rules entry added in .security-optimize.json diff.", Remediation: "Keep security rules enabled and resolve findings directly.", CWE: "CWE-693"},
	}
}

// IsGitRepo checks whether root sits inside a Git working tree without invoking a shell.
func IsGitRepo(ctx context.Context, root string) bool {
	cmd := exec.CommandContext(ctx, "git", "-C", root, "rev-parse", "--is-inside-work-tree")
	out, err := cmd.Output()
	return err == nil && strings.TrimSpace(string(out)) == "true"
}

// Run executes git diff (no shell), classifies risk tier, and checks added lines for tamper suppressions.
func Run(ctx context.Context, opts Options) (*Result, error) {
	absRoot, err := filepath.Abs(filepath.Clean(opts.Root))
	if err != nil {
		return nil, err
	}
	if !IsGitRepo(ctx, absRoot) {
		return nil, ErrNotGitRepo
	}

	headSHA := gitHeadSHA(ctx, absRoot)
	var args []string
	switch {
	case opts.Staged:
		args = []string{"-C", absRoot, "diff", "--cached", "--unified=0", "--no-color", "--diff-filter=ACMR"}
	case opts.BaseRef != "":
		// Validate ref does not start with '-' (argument injection protection).
		if strings.HasPrefix(opts.BaseRef, "-") {
			return nil, fmt.Errorf("invalid base ref %q", opts.BaseRef)
		}
		args = []string{"-C", absRoot, "diff", opts.BaseRef + "...HEAD", "--unified=0", "--no-color", "--diff-filter=ACMR"}
	default:
		if headSHA != "" {
			args = []string{"-C", absRoot, "diff", "HEAD", "--unified=0", "--no-color", "--diff-filter=ACMR"}
		} else {
			args = []string{"-C", absRoot, "diff", "--cached", "--unified=0", "--no-color", "--diff-filter=ACMR"}
		}
	}

	diffBytes, err := runGit(ctx, args...)
	if err != nil {
		return nil, err
	}

	sum := sha256.Sum256(diffBytes)
	diffHash := hex.EncodeToString(sum[:])[:16]

	changed := parseChangedFiles(diffBytes)
	risk := ClassifyRiskTier(changed, headSHA == "")
	findings := DetectTamperSuppressions(string(diffBytes))
	tampered := len(findings) > 0

	return &Result{
		HeadSHA:      headSHA,
		DiffHash:     diffHash,
		ChangedFiles: changed,
		RiskTier:     risk,
		Tampered:     tampered,
		Findings:     model.DeduplicateAndSort(findings),
	}, nil
}

func runGit(ctx context.Context, args ...string) ([]byte, error) {
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cctx, "git", args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("git %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return stdout.Bytes(), nil
}

func gitHeadSHA(ctx context.Context, absRoot string) string {
	out, err := runGit(ctx, "-C", absRoot, "rev-parse", "HEAD")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func parseChangedFiles(diff []byte) []string {
	seen := map[string]bool{}
	var out []string
	for _, raw := range strings.Split(string(diff), "\n") {
		if strings.HasPrefix(raw, "+++ b/") {
			p := filepath.ToSlash(strings.TrimSpace(strings.TrimPrefix(raw, "+++ b/")))
			if p != "" && p != "/dev/null" && !seen[p] {
				seen[p] = true
				out = append(out, p)
			}
		}
	}
	return out
}

// ClassifyRiskTier classifies changed files as LOW, HIGH, or UNKNOWN.
func ClassifyRiskTier(changed []string, unknownHead bool) model.RiskTier {
	if unknownHead {
		return model.RiskUnknown
	}
	if len(changed) == 0 {
		return model.RiskLow
	}
	highMarkers := []string{
		"auth", "crypto", "security", "middleware", "migration", "pb_hooks", "pb_migrations",
		"caddyfile", "nginx", "dockerfile", "docker-compose", ".github/workflows/",
		".service", "cloudflared", "go.mod", "package.json", "requirements", "cargo.toml",
		".security-optimize.json", "backup",
	}
	allLow := true
	for _, f := range changed {
		fl := strings.ToLower(f)
		for _, m := range highMarkers {
			if strings.Contains(fl, m) {
				return model.RiskHigh
			}
		}
		ext := strings.ToLower(filepath.Ext(fl))
		if ext == ".md" || ext == ".css" || ext == ".txt" || strings.Contains(fl, "_test.") || strings.Contains(fl, ".test.") || strings.Contains(fl, ".spec.") {
			continue
		}
		allLow = false
	}
	if allLow {
		return model.RiskLow
	}
	return model.RiskHigh
}

// DetectTamperSuppressions inspects ONLY added lines (+) in a unified git diff.
func DetectTamperSuppressions(unifiedDiff string) []model.Finding {
	metas := map[string]model.RuleMeta{}
	for _, m := range GateRuleMetas() {
		metas[m.ID] = m
	}

	var out []model.Finding
	currFile := ""
	currLine := 0
	for _, raw := range strings.Split(unifiedDiff, "\n") {
		raw = strings.TrimSuffix(raw, "\r")
		if strings.HasPrefix(raw, "+++ b/") {
			currFile = filepath.ToSlash(strings.TrimSpace(strings.TrimPrefix(raw, "+++ b/")))
			continue
		}
		if strings.HasPrefix(raw, "@@ ") {
			currLine = parseHunkNewStart(raw)
			continue
		}
		if !strings.HasPrefix(raw, "+") || strings.HasPrefix(raw, "+++") {
			continue
		}
		// Avoid self-flagging gate implementation/tests.
		if strings.HasPrefix(currFile, "internal/gate/") || strings.HasSuffix(currFile, ".md") {
			currLine++
			continue
		}
		added := raw[1:]
		checks := []struct {
			id string
			re *regexp.Regexp
		}{
			{"GATE-TMP-001", reTamper001},
			{"GATE-TMP-002", reTamper002},
			{"GATE-TMP-003", reTamper003},
			{"GATE-TMP-004", reTamper004},
		}
		for _, chk := range checks {
			if chk.re.MatchString(added) {
				m := metas[chk.id]
				out = append(out, model.Finding{
					RuleID: m.ID, Category: m.Category, Language: model.LangUniversal,
					Severity: m.Severity, Confidence: model.ConfHigh,
					Title: m.Title, Message: m.Description,
					File: currFile, Line: currLine, Evidence: added,
					Remediation: m.Remediation, CWE: m.CWE,
				})
			}
		}
		if strings.HasSuffix(strings.ToLower(currFile), ".security-optimize.json") && reTamper005.MatchString(added) {
			m := metas["GATE-TMP-005"]
			out = append(out, model.Finding{
				RuleID: m.ID, Category: m.Category, Language: model.LangUniversal,
				Severity: m.Severity, Confidence: model.ConfHigh,
				Title: m.Title, Message: m.Description,
				File: currFile, Line: currLine, Evidence: added,
				Remediation: m.Remediation, CWE: m.CWE,
			})
		}
		currLine++
	}
	return out
}

func parseHunkNewStart(header string) int {
	idx := strings.Index(header, "+")
	if idx < 0 {
		return 1
	}
	rest := header[idx+1:]
	var num int
	for _, ch := range rest {
		if ch >= '0' && ch <= '9' {
			num = num*10 + int(ch-'0')
		} else {
			break
		}
	}
	if num <= 0 {
		return 1
	}
	return num
}

// WriteProvenance writes provenance JSON atomically.
func WriteProvenance(path string, p Provenance) error {
	data, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".secopt-prov-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return os.Rename(tmpName, path)
}
