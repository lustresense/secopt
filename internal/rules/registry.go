package rules

import (
	"bytes"
	"context"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/lustresense/secopt/internal/config"
	"github.com/lustresense/secopt/internal/model"
	"github.com/lustresense/secopt/internal/walker"
)

// Rule is implemented by every deterministic security rule in internal/rules.
type Rule interface {
	Meta() model.RuleMeta
	Check(sc *ScanContext, file walker.FileEntry) []model.Finding
}

// ScanContext carries calibrated repo context across rules.
type ScanContext struct {
	Root            string
	Profile         *model.ProjectProfile
	Config          *config.Config
	Files           []walker.FileEntry
	OnlyRules       map[string]bool
	ForceLanguages  map[model.Language]bool
	GitTrackedFiles map[string]bool
	Frameworks      map[string]bool
	InfraStacks     map[string]bool
	SnippetMode     bool // true when called from hook for fast snippet checks
}

// NewScanContext builds a ScanContext and optionally queries git ls-files (no shell).
func NewScanContext(root string, profile *model.ProjectProfile, cfg *config.Config, files []walker.FileEntry, includeGit bool) *ScanContext {
	if cfg == nil {
		cfg = config.Default()
	}
	sc := &ScanContext{
		Root:            root,
		Profile:         profile,
		Config:          cfg,
		Files:           files,
		ForceLanguages:  map[model.Language]bool{},
		GitTrackedFiles: map[string]bool{},
		Frameworks:      map[string]bool{},
		InfraStacks:     map[string]bool{},
	}
	for _, fl := range cfg.ForceLanguages {
		sc.ForceLanguages[model.Language(strings.ToLower(strings.TrimSpace(fl)))] = true
	}
	if profile != nil {
		for _, fw := range profile.Frameworks {
			sc.Frameworks[strings.ToLower(fw)] = true
		}
		for _, inf := range profile.InfraStacks {
			sc.InfraStacks[strings.ToLower(inf)] = true
		}
	}
	if includeGit && root != "" {
		sc.GitTrackedFiles = listGitTracked(root)
	}
	return sc
}

func listGitTracked(root string) map[string]bool {
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "git", "-C", absRoot, "ls-files")
	out, err := cmd.Output()
	if err != nil {
		return nil
	}
	res := make(map[string]bool, 256)
	for _, line := range bytes.Split(out, []byte{'\n'}) {
		s := strings.TrimSpace(string(line))
		if s != "" {
			res[filepath.ToSlash(s)] = true
		}
	}
	return res
}

// lineRule adapts a simple or 2-stage line-based matcher into a Rule.
type lineRule struct {
	meta  model.RuleMeta
	check func(sc *ScanContext, file walker.FileEntry, lines []string) []model.Finding
}

func (r lineRule) Meta() model.RuleMeta { return r.meta }
func (r lineRule) Check(sc *ScanContext, file walker.FileEntry) []model.Finding {
	if file.IsBinary || file.IsTooLarge || len(file.Content) == 0 {
		return nil
	}
	lines := SplitLines(file.Content)
	return r.check(sc, file, lines)
}

// fileRule adapts a full-file matcher into a Rule.
type fileRule struct {
	meta  model.RuleMeta
	check func(sc *ScanContext, file walker.FileEntry) []model.Finding
}

func (r fileRule) Meta() model.RuleMeta                                { return r.meta }
func (r fileRule) Check(sc *ScanContext, file walker.FileEntry) []model.Finding { return r.check(sc, file) }

type indexedRule struct {
	rule    Rule
	upperID string
	isLine  bool
	lr      lineRule
}

// Registry holds all built-in rules and pre-indexed language buckets.
type Registry struct {
	rules          []Rule
	universalRules []indexedRule
	langBuckets    map[model.Language][]indexedRule
	buildRules     []indexedRule
}

var knownLanguages = []model.Language{
	model.LangUniversal,
	model.LangJSTS,
	model.LangGo,
	model.LangPython,
	model.LangRust,
	model.LangPHP,
	model.LangJVM,
	model.LangDotNet,
	model.LangRuby,
	model.LangCPP,
	model.LangShellCI,
	model.LangBaaSDB,
	model.LangInfra,
}

var (
	defaultRegOnce sync.Once
	defaultReg     *Registry
)

// DefaultRegistry returns the compiled global rule registry.
func DefaultRegistry() *Registry {
	defaultRegOnce.Do(func() {
		r := &Registry{}
		r.register(universalSASTRules()...)
		r.register(universalCryptoRules()...)
		r.register(universalSecretRules()...)
		r.register(jsTSRules()...)
		r.register(goRules()...)
		r.register(pythonRules()...)
		r.register(rustRules()...)
		r.register(phpRules()...)
		r.register(jvmRules()...)
		r.register(dotNetRules()...)
		r.register(rubyRules()...)
		r.register(cppRules()...)
		r.register(baasDBRules()...)
		r.buildIndex()
		defaultReg = r
	})
	return defaultReg
}

func (r *Registry) register(rules ...Rule) {
	r.rules = append(r.rules, rules...)
}

func (r *Registry) buildIndex() {
	buckets := make(map[model.Language][]indexedRule, len(knownLanguages))
	for _, lang := range knownLanguages {
		buckets[lang] = make([]indexedRule, 0, len(r.rules)/2)
	}
	var buildRules []indexedRule

	for _, rule := range r.rules {
		meta := rule.Meta()
		upperID := strings.ToUpper(meta.ID)
		lr, isLine := rule.(lineRule)
		ir := indexedRule{
			rule:    rule,
			upperID: upperID,
			isLine:  isLine,
			lr:      lr,
		}
		if upperID == "JS-011" || upperID == "JS-012" {
			buildRules = append(buildRules, ir)
		}
		for _, lang := range knownLanguages {
			if matchesRuleLanguage(meta.Languages, lang) {
				buckets[lang] = append(buckets[lang], ir)
			}
		}
	}

	r.langBuckets = buckets
	r.universalRules = buckets[model.LangUniversal]
	r.buildRules = buildRules
}

// Rules returns all registered file-level rules.
func (r *Registry) Rules() []Rule {
	out := make([]Rule, len(r.rules))
	copy(out, r.rules)
	return out
}

// AllRuleMetas returns metadata for every built-in rule in internal/rules (including cross-file).
func AllRuleMetas() []model.RuleMeta {
	reg := DefaultRegistry()
	metas := make([]model.RuleMeta, 0, len(reg.rules)+6)
	for _, rule := range reg.rules {
		metas = append(metas, rule.Meta())
	}
	metas = append(metas, CrossFileRuleMetas()...)
	sort.Slice(metas, func(i, j int) bool {
		return metas[i].ID < metas[j].ID
	})
	return metas
}

// Scan executes calibrated built-in rules, custom org rules, and cross-file rules concurrently.
func (r *Registry) Scan(sc *ScanContext, entries []walker.FileEntry) []model.Finding {
	return r.ScanWithContext(context.Background(), sc, entries)
}

// ScanWithContext executes calibrated built-in rules, custom org rules, and cross-file rules
// using a bounded concurrent worker pool while respecting ctx cancellation.
func (r *Registry) ScanWithContext(ctx context.Context, sc *ScanContext, entries []walker.FileEntry) []model.Finding {
	if ctx == nil {
		ctx = context.Background()
	}
	if len(entries) == 0 && len(sc.GitTrackedFiles) == 0 {
		return nil
	}
	workers := runtime.GOMAXPROCS(0)
	if workers < 2 {
		workers = 2
	}
	if workers > 8 {
		workers = 8
	}
	if len(entries) < workers {
		workers = len(entries)
	}
	if workers < 1 {
		workers = 1
	}

	var allFindings []model.Finding
	var mu sync.Mutex

	// File-scoped rule scan via bounded worker pool.
	if len(entries) > 0 {
		jobs := make(chan walker.FileEntry, workers*2)
		var wg sync.WaitGroup
		for w := 0; w < workers; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				var local []model.Finding
				for {
					select {
					case <-ctx.Done():
						if len(local) > 0 {
							mu.Lock()
							allFindings = append(allFindings, local...)
							mu.Unlock()
						}
						return
					case file, ok := <-jobs:
						if !ok {
							if len(local) > 0 {
								mu.Lock()
								allFindings = append(allFindings, local...)
								mu.Unlock()
							}
							return
						}
						local = append(local, r.scanOneFile(sc, file)...)
					}
				}
			}()
		}

		for _, e := range entries {
			select {
			case <-ctx.Done():
				break
			case jobs <- e:
				continue
			}
			break
		}
		close(jobs)
		wg.Wait()
	}

	if ctx.Err() != nil {
		return model.DeduplicateAndSort(allFindings)
	}

	// Repo-level checks (e.g., SEC-006 git ls-files tracked secrets/binaries).
	if !sc.SnippetMode && len(sc.GitTrackedFiles) > 0 {
		if r.ruleEnabled(sc, "SEC-006") {
			allFindings = append(allFindings, checkGitTrackedFiles(sc)...)
		}
	}

	// Cross-file correlation (zero LLM).
	if !sc.SnippetMode && len(entries) > 0 {
		xfindings := RunCrossFile(sc, entries)
		for _, xf := range xfindings {
			if r.ruleEnabled(sc, xf.RuleID) {
				xf.Severity = sc.Config.EffectiveSeverity(xf.RuleID, xf.Severity)
				allFindings = append(allFindings, xf)
			}
		}
	}

	return model.DeduplicateAndSort(allFindings)
}

// ScanSnippet runs fast single-buffer analysis for lifecycle hooks (< 15 ms).
func (r *Registry) ScanSnippet(relPath string, content []byte, cfg *config.Config) []model.Finding {
	if cfg == nil {
		cfg = config.Default()
	}
	lang := walker.DetectLanguage(relPath)
	entry := walker.FileEntry{
		RelPath:    filepath.ToSlash(relPath),
		Base:       filepath.Base(relPath),
		Ext:        strings.ToLower(filepath.Ext(relPath)),
		Size:       int64(len(content)),
		Language:   lang,
		IsTestFile: walker.IsTestFile(relPath),
		Content:    content,
	}
	sc := NewScanContext("", nil, cfg, []walker.FileEntry{entry}, false)
	sc.SnippetMode = true
	return model.DeduplicateAndSort(r.scanOneFile(sc, entry))
}

func (r *Registry) rulesForFile(file walker.FileEntry) []indexedRule {
	if file.IsBuildOut {
		return r.buildRules
	}
	if r.langBuckets != nil {
		if bucket, ok := r.langBuckets[file.Language]; ok {
			return bucket
		}
		return r.universalRules
	}
	return nil
}

func (r *Registry) scanOneFile(sc *ScanContext, file walker.FileEntry) []model.Finding {
	var out []model.Finding
	var stripped []string
	if !file.IsBinary && !file.IsTooLarge && len(file.Content) > 0 {
		stripped = StripMultilineComments(SplitLines(file.Content), file.Language)
	}

	bucket := r.rulesForFile(file)
	for i := range bucket {
		ir := &bucket[i]
		if !r.ruleEnabledUpper(sc, ir.upperID) {
			continue
		}
		var hits []model.Finding
		if ir.isLine && stripped != nil {
			hits = ir.lr.check(sc, file, stripped)
		} else {
			hits = ir.rule.Check(sc, file)
		}
		for _, f := range hits {
			f.Severity = sc.Config.EffectiveSeverity(f.RuleID, f.Severity)
			f.IsTestFile = file.IsTestFile
			if file.IsTestFile && !sc.Config.IncludeTests && f.RuleID != "SEC-001" && !strings.HasPrefix(f.RuleID, "GATE-TMP-") {
				f.Severity = model.SevInfo
			}
			out = append(out, f)
		}
	}

	// Custom org rules from .security-optimize.json.
	if !file.IsBinary && !file.IsTooLarge && !file.IsBuildOut && len(file.Content) > 0 && sc.Config != nil && len(sc.Config.CustomRules) > 0 {
		out = append(out, runCustomRules(sc, file)...)
	}
	return out
}

func (r *Registry) ruleEnabled(sc *ScanContext, ruleID string) bool {
	return r.ruleEnabledUpper(sc, strings.ToUpper(ruleID))
}

func (r *Registry) ruleEnabledUpper(sc *ScanContext, upperID string) bool {
	if sc.Config != nil && sc.Config.IsDisabled(upperID) {
		return false
	}
	if len(sc.OnlyRules) > 0 && !sc.OnlyRules[upperID] {
		return false
	}
	return true
}

func matchesRuleLanguage(ruleLangs []model.Language, fileLang model.Language) bool {
	if len(ruleLangs) == 0 {
		return true
	}
	for _, l := range ruleLangs {
		if l == model.LangUniversal || l == fileLang {
			return true
		}
	}
	// Allow JS/TS rules to also check PocketBase JS hooks under pb_hooks / pb_migrations.
	if fileLang == model.LangBaaSDB {
		for _, l := range ruleLangs {
			if l == model.LangJSTS {
				return true
			}
		}
	}
	return false
}

func runCustomRules(sc *ScanContext, file walker.FileEntry) []model.Finding {
	var out []model.Finding
	lines := SplitLines(file.Content)
	for _, cr := range sc.Config.CustomRules {
		if cr.Compiled == nil || sc.Config.IsDisabled(cr.ID) {
			continue
		}
		if len(sc.OnlyRules) > 0 && !sc.OnlyRules[strings.ToUpper(cr.ID)] {
			continue
		}
		if len(cr.Languages) > 0 {
			ok := false
			for _, l := range cr.Languages {
				if model.Language(strings.ToLower(l)) == file.Language || strings.ToLower(l) == "universal" {
					ok = true
					break
				}
			}
			if !ok {
				continue
			}
		}
		if len(cr.PathGlobs) > 0 {
			ok := false
			for _, g := range cr.PathGlobs {
				if walker.MatchGlob(g, file.RelPath) {
					ok = true
					break
				}
			}
			if !ok {
				continue
			}
		}
		for i, line := range lines {
			if IsCommentLine(line, file.Language) {
				continue
			}
			if cr.Compiled.MatchString(line) {
				if cr.CompiledExclude != nil && cr.CompiledExclude.MatchString(line) {
					continue
				}
				sev, _ := model.ParseSeverity(cr.Severity)
				if file.IsTestFile && !sc.Config.IncludeTests {
					sev = model.SevInfo
				}
				out = append(out, model.Finding{
					RuleID:      cr.ID,
					Category:    "custom",
					Language:    file.Language,
					Severity:    sev,
					Confidence:  model.ConfMedium,
					Title:       cr.Title,
					Message:     cr.Message,
					File:        file.RelPath,
					Line:        i + 1,
					Evidence:    line,
					Remediation: cr.Remediation,
					IsTestFile:  file.IsTestFile,
				})
			}
		}
	}
	return out
}

// SplitLines splits UTF-8 content on \n while stripping trailing \r.
func SplitLines(content []byte) []string {
	raw := strings.Split(string(content), "\n")
	for i, s := range raw {
		raw[i] = strings.TrimSuffix(s, "\r")
	}
	return raw
}

// IsCommentLine performs lightweight single-line comment skipping to reduce false positives.
func IsCommentLine(line string, lang model.Language) bool {
	t := strings.TrimSpace(line)
	if t == "" {
		return true
	}
	switch lang {
	case model.LangPython, model.LangRuby, model.LangShellCI:
		if strings.HasPrefix(t, "#") && !strings.HasPrefix(t, "#!") {
			return true
		}
	case model.LangGo, model.LangJSTS, model.LangRust, model.LangJVM, model.LangDotNet, model.LangCPP, model.LangBaaSDB:
		if strings.HasPrefix(t, "//") || strings.HasPrefix(t, "/*") || strings.HasPrefix(t, "*") || strings.HasPrefix(t, "-->") || strings.HasPrefix(t, "<!--") {
			return true
		}
	case model.LangPHP:
		if strings.HasPrefix(t, "//") || strings.HasPrefix(t, "/*") || strings.HasPrefix(t, "*") || strings.HasPrefix(t, "#") {
			return true
		}
	default:
		if strings.HasPrefix(t, "//") || strings.HasPrefix(t, "/*") || strings.HasPrefix(t, "*") || (strings.HasPrefix(t, "#") && !strings.HasPrefix(t, "#!") && !strings.HasPrefix(t, "#include")) {
			return true
		}
	}
	return false
}

// CallWindow returns lines[idx : min(len, idx+span+1)] joined by spaces for 2-stage checks.
func CallWindow(lines []string, idx, span int) string {
	end := idx + span + 1
	if end > len(lines) {
		end = len(lines)
	}
	return strings.Join(lines[idx:end], " ")
}

// SurroundingWindow returns lines[max(0,idx-before) : min(len,idx+after+1)] joined by newline.
func SurroundingWindow(lines []string, idx, before, after int) string {
	start := idx - before
	if start < 0 {
		start = 0
	}
	end := idx + after + 1
	if end > len(lines) {
		end = len(lines)
	}
	return strings.Join(lines[start:end], "\n")
}

// makeFinding constructs a Finding from RuleMeta and line info.
func makeFinding(m model.RuleMeta, file walker.FileEntry, line int, evidence, msgOverride string) model.Finding {
	msg := m.Description
	if msgOverride != "" {
		msg = msgOverride
	}
	return model.Finding{
		RuleID:      m.ID,
		LegacyAlias: m.LegacyAlias,
		Category:    m.Category,
		Language:    file.Language,
		Severity:    m.Severity,
		Confidence:  model.ConfHigh,
		Title:       m.Title,
		Message:     msg,
		File:        file.RelPath,
		Line:        line,
		Evidence:    evidence,
		Remediation: m.Remediation,
		CWE:         m.CWE,
		Fixable:     m.Fixable,
	}
}

// RedactSecret obscures sensitive literal values so reports never leak secrets.
func RedactSecret(line string, re *regexp.Regexp) string {
	if re == nil {
		return "[REDACTED]"
	}
	return re.ReplaceAllStringFunc(line, func(m string) string {
		if len(m) <= 8 {
			return "[REDACTED]"
		}
		return m[:4] + "..." + "[REDACTED]"
	})
}

// isRuleMetaOrRegexLine skips regex compilation literals and scanner rule-metadata prose strings.
func isRuleMetaOrRegexLine(line string) bool {
	return strings.Contains(line, "regexp.MustCompile(") ||
		strings.Contains(line, "Description:") ||
		strings.Contains(line, "Remediation:") ||
		strings.Contains(line, "Title:") ||
		strings.Contains(line, "makeFinding(")
}
