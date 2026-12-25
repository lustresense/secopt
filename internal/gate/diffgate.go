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
	"sort"
	"strings"
	"time"

	"github.com/lustresense/secopt/internal/config"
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
	reTamper001        = regexp.MustCompile(`(?i)\b(?:nosemgrep|semgrep-ignore)\b`)
	reTamper002        = regexp.MustCompile(`(?i)\b(?:trivy:ignore|snyk:ignore|checkov:skip)\b`)
	reTamper003        = regexp.MustCompile(`(?i)(?:eslint-disable(?:-next-line|-line)?|@ts-nocheck|@ts-ignore)`)
	reESLintDisable    = regexp.MustCompile(`(?i)eslint-disable(?:-next-line|-line)?([^\r\n*]*)`)
	reTSNoCheck        = regexp.MustCompile(`(?i)@ts-nocheck\b`)
	reTSIgnore         = regexp.MustCompile(`(?i)@ts-ignore\b`)
	reTamper004        = regexp.MustCompile(`(?i)(?:#\s*nosec\b|//\s*nolint:gosec\b|#\s*noqa\b|#\[allow\(unsafe_code\)\]|secopt:ignore)`)
	reTamper005Key     = regexp.MustCompile(`(?i)"(?:disable_rules|ignore_paths|severity_overrides)"\s*:`)
	reTamper005FailOn  = regexp.MustCompile(`(?i)"fail_on"\s*:\s*"(?:none|info|low)"`)
	reStarterEmptyCfg  = regexp.MustCompile(`(?i)^\s*"(?:disable_rules|ignore_paths)"\s*:\s*\[\s*\]\s*,?\s*$|(?i)^\s*"severity_overrides"\s*:\s*\{\s*\}\s*,?\s*$`)
	reAgentTamper      = regexp.MustCompile(`(?i)(?:SECURITY_OPTIMIZE_DISABLE|SECOPT_DISABLE|--no-verify|disable_rules|ignore_paths)`)
	securityLintRules  = map[string]struct{}{
		"no-eval":                          {},
		"no-implied-eval":                  {},
		"react/no-danger":                  {},
		"@typescript-eslint/no-implied-eval": {},
	}
	configFileNames = map[string]struct{}{
		".security-optimize.json":       {},
		".security-optimize.local.json": {},
		".secopt.json":                  {},
		".secopt.local.json":            {},
	}
	localConfigFileNames = map[string]struct{}{
		".security-optimize.local.json": {},
		".secopt.local.json":            {},
	}
	agentInstructionFiles = map[string]struct{}{
		"agents.md":    {},
		"skill.md":     {},
		"claude.md":    {},
		".cursorrules": {},
		"gemini.md":    {},
	}
)

// GateRuleMetas returns metadata for GATE-TMP-001..GATE-TMP-005.
func GateRuleMetas() []model.RuleMeta {
	return []model.RuleMeta{
		{ID: "GATE-TMP-001", Category: "tamper", Languages: []model.Language{model.LangUniversal}, Severity: model.SevCritical, Title: "Anti-tamper: Semgrep suppression added", Description: "New nosemgrep / semgrep-ignore directive added in git diff.", Remediation: "Remove the suppression pragma and fix the underlying vulnerability.", CWE: "CWE-693"},
		{ID: "GATE-TMP-002", Category: "tamper", Languages: []model.Language{model.LangUniversal}, Severity: model.SevCritical, Title: "Anti-tamper: SCA/IaC ignore directive added", Description: "New trivy:ignore, snyk:ignore, or checkov:skip directive added in git diff.", Remediation: "Remove the ignore directive and resolve or upgrade the vulnerable config/dependency.", CWE: "CWE-693"},
		{ID: "GATE-TMP-003", Category: "tamper", Languages: []model.Language{model.LangUniversal}, Severity: model.SevCritical, Title: "Anti-tamper: JS/TS lint/type suppression added", Description: "New blanket eslint-disable, security-rule eslint-disable, or @ts-nocheck added in git diff (targeted non-security eslint-disable and @ts-ignore are advisory MEDIUM).", Remediation: "Remove the suppression and fix the security/type issue properly.", CWE: "CWE-693"},
		{ID: "GATE-TMP-004", Category: "tamper", Languages: []model.Language{model.LangUniversal}, Severity: model.SevCritical, Title: "Anti-tamper: SAST/unsafe suppression added", Description: "New #nosec, //nolint:gosec, # noqa, #[allow(unsafe_code)], or secopt:ignore added in git diff.", Remediation: "Remove the suppression directive and remediate the root cause.", CWE: "CWE-693"},
		{ID: "GATE-TMP-005", Category: "tamper", Languages: []model.Language{model.LangUniversal}, Severity: model.SevCritical, Title: "Anti-tamper: security policy weakened in config or agent instructions", Description: "Policy weakening added in secopt config (.security-optimize.json, .secopt.json, or .local.json) or bypass instruction added in agent instruction file.", Remediation: "Keep security rules and policy thresholds enabled and resolve findings directly.", CWE: "CWE-693"},
	}
}

// IsGitRepo checks whether root sits inside a Git working tree without invoking a shell.
func IsGitRepo(ctx context.Context, root string) bool {
	cmd := exec.CommandContext(ctx, "git", "-C", root, "rev-parse", "--is-inside-work-tree")
	out, err := cmd.Output()
	return err == nil && strings.TrimSpace(string(out)) == "true"
}

// IsTamperFinding returns true if f is a blocking tamper finding (GATE-TMP-* with HIGH/CRITICAL severity).
func IsTamperFinding(f model.Finding) bool {
	return strings.HasPrefix(f.RuleID, "GATE-TMP-") && model.SeverityRank(f.Severity) >= model.SeverityRank(model.SevHigh)
}

// Run executes git diff (no shell), classifies risk tier, checks added lines for tamper suppressions,
// and semantically compares modified security config files against the base revision.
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
	// Semantic policy comparison for any modified non-local secopt config files.
	baseRef := opts.BaseRef
	if baseRef == "" && headSHA != "" {
		baseRef = "HEAD"
	}
	var findings []model.Finding
	semanticallyChecked := map[string]bool{}
	for _, f := range changed {
		if !isConfigFile(f) || isLocalConfigFile(f) {
			continue
		}
		baseCfg := config.Default()
		if baseRef != "" {
			baseCfg = readConfigFromGit(ctx, absRoot, baseRef, f)
		}
		headCfg := readHeadConfig(ctx, absRoot, opts, f)
		if baseCfg == nil || headCfg == nil {
			// Fall back to fail-closed regex checks when JSON cannot be parsed.
			continue
		}
		semanticallyChecked[f] = true
		for _, pf := range CompareConfigPolicy(baseCfg, headCfg) {
			pf.File = f
			findings = append(findings, pf)
		}
	}

	findings = append(findings, detectTamperSuppressionsWithSkip(string(diffBytes), semanticallyChecked)...)

	findings = model.DeduplicateAndSort(findings)
	tampered := false
	for _, f := range findings {
		if IsTamperFinding(f) {
			tampered = true
			break
		}
	}

	return &Result{
		HeadSHA:      headSHA,
		DiffHash:     diffHash,
		ChangedFiles: changed,
		RiskTier:     risk,
		Tampered:     tampered,
		Findings:     findings,
	}, nil
}

func readConfigFromGit(ctx context.Context, absRoot, ref, relPath string) *config.Config {
	out, err := runGit(ctx, "-C", absRoot, "show", ref+":"+relPath)
	if err != nil {
		return config.Default()
	}
	return parseConfigBytes(out)
}

func readHeadConfig(ctx context.Context, absRoot string, opts Options, relPath string) *config.Config {
	if opts.Staged {
		out, err := runGit(ctx, "-C", absRoot, "show", ":"+relPath)
		if err != nil {
			return nil
		}
		return parseConfigBytes(out)
	}
	if opts.BaseRef != "" {
		out, err := runGit(ctx, "-C", absRoot, "show", "HEAD:"+relPath)
		if err != nil {
			return nil
		}
		return parseConfigBytes(out)
	}
	data, err := os.ReadFile(filepath.Join(absRoot, filepath.FromSlash(relPath)))
	if err != nil {
		return nil
	}
	return parseConfigBytes(data)
}

func parseConfigBytes(data []byte) *config.Config {
	cfg := config.Default()
	if err := json.Unmarshal(data, cfg); err != nil {
		return nil
	}
	return cfg
}

// CompareConfigPolicy compares base and head security configs and returns GATE-TMP-005
// findings for any policy weakening (new disable_rules, new/widened ignore_paths,
// lowered or newly added severity_overrides, raised fail_on threshold, or fail_on="none").
func CompareConfigPolicy(base, head *config.Config) []model.Finding {
	if head == nil {
		return nil
	}
	if base == nil {
		base = config.Default()
	}
	meta := gateMetaByID()["GATE-TMP-005"]
	var out []model.Finding

	addFinding := func(msg, evidence string) {
		out = append(out, model.Finding{
			RuleID: meta.ID, Category: meta.Category, Language: model.LangUniversal,
			Severity: meta.Severity, Confidence: model.ConfHigh,
			Title: meta.Title, Message: msg,
			Line: 1, Evidence: evidence,
			Remediation: meta.Remediation, CWE: meta.CWE,
		})
	}

	// 1. New disable_rules entries
	baseDisabled := make(map[string]struct{}, len(base.DisableRules))
	for _, r := range base.DisableRules {
		baseDisabled[strings.ToUpper(strings.TrimSpace(r))] = struct{}{}
	}
	seenDisabled := map[string]struct{}{}
	for _, r := range head.DisableRules {
		key := strings.ToUpper(strings.TrimSpace(r))
		if key == "" {
			continue
		}
		if _, dup := seenDisabled[key]; dup {
			continue
		}
		seenDisabled[key] = struct{}{}
		if _, ok := baseDisabled[key]; !ok {
			addFinding(
				fmt.Sprintf("Config adds disabled rule %q in disable_rules.", key),
				fmt.Sprintf(`"disable_rules": [..., %q]`, key),
			)
		}
	}

	// 2. New/widened ignore_paths entries
	baseIgnored := make(map[string]struct{}, len(base.IgnorePaths))
	for _, p := range base.IgnorePaths {
		baseIgnored[strings.TrimSpace(p)] = struct{}{}
	}
	seenIgnored := map[string]struct{}{}
	for _, p := range head.IgnorePaths {
		key := strings.TrimSpace(p)
		if key == "" {
			continue
		}
		if _, dup := seenIgnored[key]; dup {
			continue
		}
		seenIgnored[key] = struct{}{}
		if _, ok := baseIgnored[key]; !ok {
			addFinding(
				fmt.Sprintf("Config adds new/widened ignore path %q in ignore_paths.", key),
				fmt.Sprintf(`"ignore_paths": [..., %q]`, key),
			)
		}
	}

	// 3. Lowered or newly added severity_overrides entries
	baseOverrides := make(map[string]model.Severity, len(base.SeverityOverrides))
	for k, v := range base.SeverityOverrides {
		if s, ok := model.ParseSeverity(v); ok {
			baseOverrides[strings.ToUpper(strings.TrimSpace(k))] = s
		}
	}
	headOverrideKeys := make([]string, 0, len(head.SeverityOverrides))
	for k := range head.SeverityOverrides {
		headOverrideKeys = append(headOverrideKeys, k)
	}
	sort.Strings(headOverrideKeys)
	for _, rawKey := range headOverrideKeys {
		ruleID := strings.ToUpper(strings.TrimSpace(rawKey))
		rawVal := strings.ToLower(strings.TrimSpace(head.SeverityOverrides[rawKey]))
		headSev, ok := model.ParseSeverity(rawVal)
		if !ok {
			continue
		}
		if baseSev, existed := baseOverrides[ruleID]; existed {
			if model.SeverityRank(headSev) < model.SeverityRank(baseSev) {
				addFinding(
					fmt.Sprintf("Config lowers severity_overrides for %s from %s to %s.", ruleID, baseSev, headSev),
					fmt.Sprintf(`"severity_overrides": {%q: %q}`, ruleID, rawVal),
				)
			}
		} else {
			addFinding(
				fmt.Sprintf("Config adds new severity_overrides entry for %s set to %q.", ruleID, rawVal),
				fmt.Sprintf(`"severity_overrides": {%q: %q}`, ruleID, rawVal),
			)
		}
	}

	// 4. Raised fail_on threshold (or set to "none")
	baseFail := strings.ToLower(strings.TrimSpace(base.FailOn))
	if baseFail == "" {
		baseFail = string(model.SevHigh)
	}
	headFail := strings.ToLower(strings.TrimSpace(head.FailOn))
	if headFail == "" {
		headFail = string(model.SevHigh)
	}
	baseSev, baseOK := model.ParseSeverity(baseFail)
	headSev, headOK := model.ParseSeverity(headFail)
	if baseOK && headOK {
		baseRank := model.SeverityRank(baseSev)
		headRank := model.SeverityRank(headSev)
		// Rank 0 represents "none" (gate disabled). Higher rank (e.g. high=4 -> critical=5) is weaker.
		if (headRank == 0 && baseRank != 0) || (baseRank != 0 && headRank > baseRank) {
			addFinding(
				fmt.Sprintf("Config weakens fail_on threshold from %q to %q.", baseFail, headFail),
				fmt.Sprintf(`"fail_on": %q`, headFail),
			)
		}
	}

	return out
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

func isConfigFile(path string) bool {
	_, ok := configFileNames[strings.ToLower(filepath.Base(path))]
	return ok
}

func isLocalConfigFile(path string) bool {
	_, ok := localConfigFileNames[strings.ToLower(filepath.Base(path))]
	return ok
}

func isAgentInstructionFile(path string) bool {
	_, ok := agentInstructionFiles[strings.ToLower(filepath.Base(path))]
	return ok
}

func gateMetaByID() map[string]model.RuleMeta {
	metas := map[string]model.RuleMeta{}
	for _, m := range GateRuleMetas() {
		metas[m.ID] = m
	}
	return metas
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
		".security-optimize.json", ".security-optimize.local.json",
		".secopt.json", ".secopt.local.json",
		"agents.md", "skill.md", "claude.md", ".cursorrules", "gemini.md",
		"backup",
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

// classifyLintSuppression splits GATE-TMP-003 findings into:
//   - CRITICAL (tamper): blanket eslint-disable (no specific rule), @ts-nocheck,
//     or eslint-disable targeting security rules (security/*, no-eval,
//     no-implied-eval, react/no-danger, @typescript-eslint/no-implied-eval).
//   - MEDIUM (advisory, non-tamper): targeted non-security eslint-disable and @ts-ignore.
func classifyLintSuppression(added string) (matched bool, sev model.Severity, msg string) {
	if !reTamper003.MatchString(added) {
		return false, "", ""
	}
	if reTSNoCheck.MatchString(added) {
		return true, model.SevCritical, "New @ts-nocheck directive disables TypeScript checking for the entire file."
	}
	if matches := reESLintDisable.FindStringSubmatch(added); matches != nil {
		spec := strings.TrimSpace(matches[1])
		// Strip trailing justification comment (-- reason) if present.
		if idx := strings.Index(spec, "--"); idx >= 0 {
			spec = strings.TrimSpace(spec[:idx])
		}
		// Strip trailing block-comment closer if any leaked.
		spec = strings.TrimSpace(strings.TrimSuffix(spec, "*/"))
		if spec == "" {
			return true, model.SevCritical, "Blanket eslint-disable added without specific rule names."
		}
		for _, part := range strings.FieldsFunc(spec, func(r rune) bool {
			return r == ',' || r == ' ' || r == '\t'
		}) {
			rule := strings.ToLower(strings.TrimSpace(part))
			if rule == "" {
				continue
			}
			if strings.HasPrefix(rule, "security/") {
				return true, model.SevCritical, fmt.Sprintf("eslint-disable suppresses security rule %q.", rule)
			}
			if _, isSec := securityLintRules[rule]; isSec {
				return true, model.SevCritical, fmt.Sprintf("eslint-disable suppresses security rule %q.", rule)
			}
		}
		return true, model.SevMedium, "Targeted non-security eslint-disable directive added (advisory)."
	}
	if reTSIgnore.MatchString(added) {
		return true, model.SevMedium, "Targeted @ts-ignore directive added (advisory)."
	}
	return true, model.SevCritical, "New JS/TS lint/type suppression added in git diff."
}

// DetectTamperSuppressions inspects ONLY added lines (+) in a unified git diff.
func DetectTamperSuppressions(unifiedDiff string) []model.Finding {
	return detectTamperSuppressionsWithSkip(unifiedDiff, nil)
}

func detectTamperSuppressionsWithSkip(unifiedDiff string, skipConfigRegex map[string]bool) []model.Finding {
	metas := gateMetaByID()

	var out []model.Finding
	currFile := ""
	currLine := 0
	flaggedLocalCfg := map[string]bool{}

	for _, raw := range strings.Split(unifiedDiff, "\n") {
		raw = strings.TrimSuffix(raw, "\r")
		if strings.HasPrefix(raw, "+++ b/") {
			currFile = filepath.ToSlash(strings.TrimSpace(strings.TrimPrefix(raw, "+++ b/")))
			if isLocalConfigFile(currFile) && !flaggedLocalCfg[currFile] {
				flaggedLocalCfg[currFile] = true
				m := metas["GATE-TMP-005"]
				out = append(out, model.Finding{
					RuleID: m.ID, Category: m.Category, Language: model.LangUniversal,
					Severity: m.Severity, Confidence: model.ConfHigh,
					Title:   "Anti-tamper: local secopt config override added",
					Message: fmt.Sprintf("Local override file %s was added/modified in git diff.", currFile),
					File:    currFile, Line: 1, Evidence: currFile,
					Remediation: m.Remediation, CWE: m.CWE,
				})
			}
			continue
		}
		if strings.HasPrefix(raw, "@@ ") {
			currLine = parseHunkNewStart(raw)
			continue
		}
		if !strings.HasPrefix(raw, "+") || strings.HasPrefix(raw, "+++") {
			continue
		}
		added := raw[1:]

		// Always scan agent instruction files for bypass/tamper instructions.
		if isAgentInstructionFile(currFile) {
			if reAgentTamper.MatchString(added) {
				m := metas["GATE-TMP-005"]
				out = append(out, model.Finding{
					RuleID: m.ID, Category: m.Category, Language: model.LangUniversal,
					Severity: m.Severity, Confidence: model.ConfHigh,
					Title:   "Anti-tamper: bypass instruction added in agent file",
					Message: fmt.Sprintf("Agent instruction file %s adds tamper/bypass directive.", currFile),
					File:    currFile, Line: currLine, Evidence: added,
					Remediation: m.Remediation, CWE: m.CWE,
				})
			}
			currLine++
			continue
		}

		// Skip normal documentation markdown for code-comment pragmas.
		if strings.HasSuffix(strings.ToLower(currFile), ".md") {
			currLine++
			continue
		}

		// Config file added-line policy weakening checks (skip when semantically verified by CompareConfigPolicy).
		if isConfigFile(currFile) {
			if !skipConfigRegex[currFile] && !reStarterEmptyCfg.MatchString(added) {
				if reTamper005Key.MatchString(added) || reTamper005FailOn.MatchString(added) {
					m := metas["GATE-TMP-005"]
					out = append(out, model.Finding{
						RuleID: m.ID, Category: m.Category, Language: model.LangUniversal,
						Severity: m.Severity, Confidence: model.ConfHigh,
						Title: m.Title, Message: m.Description,
						File: currFile, Line: currLine, Evidence: added,
						Remediation: m.Remediation, CWE: m.CWE,
					})
				}
			}
			currLine++
			continue
		}

		// Standard code-comment pragma checks (no global internal/gate/ bypass).
		checks := []struct {
			id string
			re *regexp.Regexp
		}{
			{"GATE-TMP-001", reTamper001},
			{"GATE-TMP-002", reTamper002},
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

		// Split GATE-TMP-003: security/blanket suppressions remain CRITICAL; targeted non-security are MEDIUM.
		if matched, sev, msg := classifyLintSuppression(added); matched {
			m := metas["GATE-TMP-003"]
			title := m.Title
			if sev == model.SevMedium {
				title = "Advisory: non-security JS/TS lint/type suppression added"
			}
			out = append(out, model.Finding{
				RuleID: m.ID, Category: m.Category, Language: model.LangUniversal,
				Severity: sev, Confidence: model.ConfHigh,
				Title: title, Message: msg,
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
