package hook

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/lustresense/secopt/internal/calibrate"
	"github.com/lustresense/secopt/internal/config"
	"github.com/lustresense/secopt/internal/gate"
	"github.com/lustresense/secopt/internal/model"
	"github.com/lustresense/secopt/internal/rules"
	"github.com/lustresense/secopt/internal/walker"
)

// Options controls hook execution.
type Options struct {
	Event     string // pre | post | stop
	Host      string // auto | agy | claude | gemini | codex | portable | git
	BlockOn   model.Severity
	StatePath string // optional override for unit tests
}

type agyPayload struct {
	ConversationID     string `json:"conversationId"`
	Cwd                string `json:"cwd"`
	HookEventName      string `json:"hookEventName"`
	ContinuationActive bool   `json:"continuationActive"`
	TerminationReason  string `json:"terminationReason"`
	ToolCall           struct {
		ID   string                 `json:"id"`
		Name string                 `json:"name"`
		Args map[string]interface{} `json:"args"`
	} `json:"toolCall"`
}

type claudePayload struct {
	SessionID string                 `json:"session_id"`
	Cwd       string                 `json:"cwd"`
	ToolName  string                 `json:"tool_name"`
	ToolInput map[string]interface{} `json:"tool_input"`
}

// Strict protojson-compatible AGY outputs (never add unknown fields).
type agyDecisionOut struct {
	Decision string `json:"decision"`
	Reason   string `json:"reason,omitempty"`
}

type claudeBlockOut struct {
	Decision string `json:"decision"`
	Reason   string `json:"reason"`
}

type claudeMsgOut struct {
	SystemMessage string `json:"systemMessage"`
}

type dedupState struct {
	Entries map[string]int64 `json:"entries"` // key -> unix seconds
}

var (
	reDestructiveRM = regexp.MustCompile(`(?i)\brm\s+-[a-z]*r[a-z]*f[a-z]*\s+(?:/|~|\$HOME|\*)\s*(?:$|[;&|])`)
)

// Handle reads hook JSON payload from r, executes deterministic checks, and writes strict JSON to w.
func Handle(ctx context.Context, r io.Reader, w io.Writer, opts Options) error {
	if os.Getenv("SECOPT_DISABLE") == "1" || os.Getenv("SECURITY_OPTIMIZE_DISABLE") == "1" {
		_, _ = fmt.Fprint(os.Stderr, "[secopt] WARNING: hooks disabled via environment variable\n")
		_, err := w.Write([]byte("{}\n"))
		return err
	}
	if opts.BlockOn == "" {
		opts.BlockOn = model.SevCritical
	}
	event := strings.ToLower(strings.TrimSpace(opts.Event))
	if event == "" {
		event = "pre"
	}

	raw, err := io.ReadAll(io.LimitReader(r, 4*1024*1024))
	if err != nil {
		return writeJSON(w, map[string]string{})
	}
	host := detectHost(opts.Host, raw)
	statePath := opts.StatePath
	if statePath == "" {
		statePath = defaultStatePath()
	}

	switch host {
	case "agy":
		return handleAGY(ctx, raw, w, event, opts.BlockOn, statePath)
	case "claude", "gemini", "codex", "portable":
		return handleClaudeOrPortable(ctx, raw, w, event, opts.BlockOn, statePath)
	case "git":
		return handleGitStop(ctx, raw, w, statePath)
	default:
		return handleClaudeOrPortable(ctx, raw, w, event, opts.BlockOn, statePath)
	}
}

func detectHost(requested string, raw []byte) string {
	req := strings.ToLower(strings.TrimSpace(requested))
	if req != "" && req != "auto" {
		return req
	}
	if env := strings.ToLower(strings.TrimSpace(os.Getenv("SECOPT_HOST"))); env != "" {
		return env
	}
	var keys map[string]json.RawMessage
	if json.Unmarshal(raw, &keys) == nil {
		if _, hasEvt := keys["hookEventName"]; hasEvt {
			return "agy"
		}
		if _, hasTC := keys["toolCall"]; hasTC {
			return "agy"
		}
		if _, hasCont := keys["continuationActive"]; hasCont {
			return "agy"
		}
		if _, hasTN := keys["tool_name"]; hasTN {
			return "claude"
		}
		if _, hasTI := keys["tool_input"]; hasTI {
			return "claude"
		}
	}
	if os.Getenv("PLUGIN_ROOT") != "" && os.Getenv("CLAUDE_PLUGIN_ROOT") == "" {
		return "agy"
	}
	if os.Getenv("CLAUDE_PLUGIN_ROOT") != "" {
		return "claude"
	}
	return "portable"
}

func handleAGY(ctx context.Context, raw []byte, w io.Writer, event string, blockOn model.Severity, statePath string) error {
	var p agyPayload
	_ = json.Unmarshal(raw, &p)
	cwd := p.Cwd
	if cwd == "" {
		cwd, _ = os.Getwd()
	}

	switch event {
	case "pre":
		findings := inspectToolArgs(cwd, p.ToolCall.Name, p.ToolCall.Args)
		blocking := firstBlocking(findings, blockOn)
		if blocking != nil {
			decision := "ask"
			if os.Getenv("SECOPT_HOOK_BLOCK") == "1" {
				decision = "deny"
			} else if blocking.Severity == model.SevCritical && blocking.Confidence == model.ConfHigh && strings.ToLower(strings.TrimSpace(os.Getenv("SECOPT_HOOK_MODE"))) != "ask" {
				decision = "deny"
			}
			return writeJSON(w, agyDecisionOut{
				Decision: decision,
				Reason:   formatReason(*blocking),
			})
		}
		return writeJSON(w, agyDecisionOut{Decision: "allow"})

	case "post":
		// Strict AGY protojson contract: PostToolUse only allows {} or {"overwriteResult": "..."}.
		// Record findings in session dedup state silently for Stop verification.
		if fp := extractFilePath(p.ToolCall.Args); fp != "" {
			if abs, ok := resolveWithinCwd(cwd, fp); ok {
				if data, err := os.ReadFile(abs); err == nil && len(data) <= 1024*1024 {
					findings := rules.DefaultRegistry().ScanSnippet(relPath(cwd, abs), data, config.Default())
					hash := sha16(data)
					_ = updateState(statePath, func(st *dedupState) {
						for _, f := range findings {
							st.Entries[dedupKey(p.ConversationID, f.File, f.RuleID, hash)] = time.Now().Unix()
						}
					})
				}
			}
		}
		_, err := w.Write([]byte("{}\n"))
		return err

	case "stop":
		if p.ContinuationActive {
			return writeJSON(w, agyDecisionOut{Decision: "allow"})
		}
		diffHash, blockers := runStopGate(ctx, cwd)
		if len(blockers) > 0 {
			key := dedupKey(p.ConversationID, "STOP", "GATE", diffHash)
			var isNew bool
			_ = updateState(statePath, func(st *dedupState) {
				if _, seen := st.Entries[key]; !seen {
					st.Entries[key] = time.Now().Unix()
					isNew = true
				}
			})
			if isNew {
				return writeJSON(w, agyDecisionOut{
					Decision: "continue",
					Reason:   formatStopSummary(blockers),
				})
			}
		}
		return writeJSON(w, agyDecisionOut{Decision: "allow"})

	default:
		_, err := w.Write([]byte("{}\n"))
		return err
	}
}

func handleClaudeOrPortable(ctx context.Context, raw []byte, w io.Writer, event string, blockOn model.Severity, statePath string) error {
	var p claudePayload
	_ = json.Unmarshal(raw, &p)
	cwd := p.Cwd
	if cwd == "" {
		cwd, _ = os.Getwd()
	}

	switch event {
	case "pre", "post":
		findings := inspectToolArgs(cwd, p.ToolName, p.ToolInput)
		if len(findings) == 0 && event == "post" {
			if fp := extractFilePath(p.ToolInput); fp != "" {
				if abs, ok := resolveWithinCwd(cwd, fp); ok {
					if data, err := os.ReadFile(abs); err == nil && len(data) <= 1024*1024 {
						findings = rules.DefaultRegistry().ScanSnippet(relPath(cwd, abs), data, config.Default())
					}
				}
			}
		}
		if len(findings) == 0 {
			_, err := w.Write([]byte("{}\n"))
			return err
		}
		contentHash := sha16([]byte(extractText(p.ToolInput)))
		fresh := make([]model.Finding, 0, len(findings))
		_ = updateState(statePath, func(st *dedupState) {
			for _, f := range findings {
				k := dedupKey(p.SessionID, f.File, f.RuleID, contentHash)
				if _, seen := st.Entries[k]; seen {
					continue
				}
				st.Entries[k] = time.Now().Unix()
				fresh = append(fresh, f)
			}
		})
		if len(fresh) == 0 {
			_, err := w.Write([]byte("{}\n"))
			return err
		}
		if b := firstBlocking(fresh, blockOn); b != nil {
			return writeJSON(w, claudeBlockOut{
				Decision: "block",
				Reason:   formatReason(*b),
			})
		}
		return writeJSON(w, claudeMsgOut{
			SystemMessage: formatReason(fresh[0]),
		})

	case "stop":
		diffHash, blockers := runStopGate(ctx, cwd)
		if len(blockers) > 0 {
			key := dedupKey(p.SessionID, "STOP", "GATE", diffHash)
			var isNew bool
			_ = updateState(statePath, func(st *dedupState) {
				if _, seen := st.Entries[key]; !seen {
					st.Entries[key] = time.Now().Unix()
					isNew = true
				}
			})
			if isNew {
				return writeJSON(w, claudeBlockOut{
					Decision: "block",
					Reason:   formatStopSummary(blockers),
				})
			}
		}
		_, err := w.Write([]byte("{}\n"))
		return err

	default:
		_, err := w.Write([]byte("{}\n"))
		return err
	}
}

func handleGitStop(ctx context.Context, raw []byte, w io.Writer, _ string) error {
	var p claudePayload
	_ = json.Unmarshal(raw, &p)
	cwd := p.Cwd
	if cwd == "" {
		cwd, _ = os.Getwd()
	}
	_, blockers := runStopGate(ctx, cwd)
	if len(blockers) > 0 {
		return writeJSON(w, claudeBlockOut{Decision: "block", Reason: formatStopSummary(blockers)})
	}
	_, err := w.Write([]byte("{}\n"))
	return err
}

func inspectToolArgs(cwd, toolName string, args map[string]interface{}) []model.Finding {
	if len(args) == 0 {
		return nil
	}
	tl := strings.ToLower(toolName)
	var out []model.Finding

	// Shell command inspection (run_command, Bash, PowerShell).
	if strings.Contains(tl, "command") || tl == "bash" || tl == "powershell" {
		cmdStr := extractString(args, "CommandLine", "command", "cmd")
		if cmdStr != "" {
			if reDestructiveRM.MatchString(cmdStr) {
				out = append(out, model.Finding{
					RuleID: "HOOK-CMD-001", Category: "sast", Language: model.LangShellCI,
					Severity: model.SevCritical, Confidence: model.ConfHigh,
					Title: "Destructive rm -rf target detected", Message: "Refusing unguarded destructive recursive deletion of root/home/wildcard.",
					File: "command", Line: 1, Evidence: cmdStr, Remediation: "Verify an explicit narrow subdirectory path.",
				})
			}
			out = append(out, rules.DefaultRegistry().ScanSnippet("command.sh", []byte(cmdStr), config.Default())...)
		}
		return model.DeduplicateAndSort(out)
	}

	// File write / edit inspection.
	fp := extractFilePath(args)
	text := extractText(args)
	if text != "" {
		if fp == "" {
			fp = "snippet.txt"
		}
		rel := fp
		if cwd != "" && filepath.IsAbs(fp) {
			if abs, ok := resolveWithinCwd(cwd, fp); ok {
				rel = relPath(cwd, abs)
			}
		}
		cfg, err := config.Load(cwd, "")
		if err != nil {
			cfg = config.Default()
		}
		// Run tamper suppression check on added content snippet.
		fakeDiff := "+++ b/" + filepath.ToSlash(rel) + "\n@@ -0,0 +1,1 @@\n"
		for _, line := range strings.Split(text, "\n") {
			fakeDiff += "+" + line + "\n"
		}
		out = append(out, gate.DetectTamperSuppressions(fakeDiff)...)
		out = append(out, rules.DefaultRegistry().ScanSnippet(rel, []byte(text), cfg)...)
	}
	return model.DeduplicateAndSort(out)
}

func runStopGate(ctx context.Context, cwd string) (string, []model.Finding) {
	if !gate.IsGitRepo(ctx, cwd) {
		return "", nil
	}
	res, err := gate.Run(ctx, gate.Options{Root: cwd})
	if err != nil {
		return "", nil
	}
	var blockers []model.Finding
	blockers = append(blockers, res.Findings...)

	if len(res.ChangedFiles) > 0 {
		only := map[string]bool{}
		for _, f := range res.ChangedFiles {
			only[f] = true
		}
		cfg, err := config.Load(cwd, "")
		if err != nil {
			cfg = config.Default()
		}
		entries, err := walker.Walk(cwd, walker.WalkOptions{
			MaxFileBytes: cfg.MaxFileBytes,
			IgnorePaths:  cfg.IgnorePaths,
			ReadContent:  true,
			OnlyFiles:    only,
		})
		if err == nil && len(entries) > 0 {
			prof := calibrate.Calibrate(cwd, entries, cfg.ForceLanguages)
			sc := rules.NewScanContext(cwd, prof, cfg, entries, false)
			for _, f := range rules.DefaultRegistry().Scan(sc, entries) {
				if model.SeverityRank(f.Severity) >= model.SeverityRank(model.SevHigh) {
					blockers = append(blockers, f)
				}
			}
		}
	}
	return res.DiffHash, model.DeduplicateAndSort(blockers)
}

func firstBlocking(findings []model.Finding, blockOn model.Severity) *model.Finding {
	thresh := model.SeverityRank(blockOn)
	for i := range findings {
		f := &findings[i]
		if strings.HasPrefix(f.RuleID, "GATE-TMP-") || model.SeverityRank(f.Severity) >= thresh {
			return f
		}
	}
	return nil
}

func formatReason(f model.Finding) string {
	return fmt.Sprintf("[secopt] %s (%s): %s — %s", f.RuleID, f.Severity, f.Title, f.Remediation)
}

func formatStopSummary(blockers []model.Finding) string {
	var b strings.Builder
	b.WriteString(fmt.Sprintf("[secopt] Deterministic gate found %d blocking issue(s) before stop:\n", len(blockers)))
	limit := len(blockers)
	if limit > 5 {
		limit = 5
	}
	for i := 0; i < limit; i++ {
		f := blockers[i]
		b.WriteString(fmt.Sprintf("- %s:%d [%s/%s] %s\n", f.File, f.Line, f.RuleID, f.Severity, f.Title))
	}
	b.WriteString("Fix root causes cleanly (do not add suppression pragmas).")
	return b.String()
}

func extractFilePath(args map[string]interface{}) string {
	return extractString(args, "TargetFile", "file_path", "path", "AbsolutePath")
}

func extractText(args map[string]interface{}) string {
	var parts []string
	for _, k := range []string{"CodeContent", "ReplacementContent", "content", "new_string", "new_source"} {
		if v, ok := args[k].(string); ok && v != "" {
			parts = append(parts, v)
		}
	}
	if edits, ok := args["edits"].([]interface{}); ok {
		for _, item := range edits {
			if m, ok := item.(map[string]interface{}); ok {
				if v, ok := m["new_string"].(string); ok && v != "" {
					parts = append(parts, v)
				}
			}
		}
	}
	return strings.Join(parts, "\n")
}

func extractString(m map[string]interface{}, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k].(string); ok && v != "" {
			return v
		}
	}
	return ""
}

func resolveWithinCwd(cwd, target string) (string, bool) {
	if cwd == "" {
		return "", false
	}
	if filepath.IsAbs(target) {
		rel, err := filepath.Rel(cwd, target)
		if err != nil {
			return "", false
		}
		joined, err := walker.SafeJoin(cwd, filepath.ToSlash(rel))
		return joined, err == nil
	}
	joined, err := walker.SafeJoin(cwd, filepath.ToSlash(target))
	return joined, err == nil
}

func relPath(cwd, abs string) string {
	if rel, err := filepath.Rel(cwd, abs); err == nil {
		return filepath.ToSlash(rel)
	}
	return filepath.ToSlash(abs)
}

func writeJSON(w io.Writer, v interface{}) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	data = append(data, '\n')
	_, err = w.Write(data)
	return err
}

func sha16(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])[:16]
}

func dedupKey(session, file, ruleID, hash string) string {
	return session + "|" + file + "|" + ruleID + "|" + hash
}

const (
	stateLockStaleTTL = 10 * time.Second
	stateLockRetry    = 5 * time.Millisecond
	stateLockTimeout  = 15 * time.Second
)

func defaultStatePath() string {
	if cacheDir, err := os.UserCacheDir(); err == nil && cacheDir != "" {
		return filepath.Join(cacheDir, "secopt", "hook-state.json")
	}
	return filepath.Join(os.TempDir(), fmt.Sprintf("secopt-%d", os.Getuid()), "hook-state.json")
}

func verifyNotSymlink(path string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing symlink path: %s", path)
	}
	return nil
}

func ensureStateDir(statePath string) error {
	dir := filepath.Dir(statePath)
	if err := verifyNotSymlink(dir); err != nil {
		return err
	}
	return os.MkdirAll(dir, 0o700)
}

func withStateLock(statePath string, fn func() error) error {
	if err := ensureStateDir(statePath); err != nil {
		return err
	}
	if err := verifyNotSymlink(statePath); err != nil {
		return err
	}
	lockPath := statePath + ".lock"
	if err := verifyNotSymlink(lockPath); err != nil {
		return err
	}
	deadline := time.Now().Add(stateLockTimeout)
	for {
		f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err == nil {
			_, _ = fmt.Fprintf(f, "%d\n", os.Getpid())
			_ = f.Close()
			defer func() { _ = os.Remove(lockPath) }()
			return fn()
		}
		if !errors.Is(err, os.ErrExist) {
			return err
		}
		if fi, statErr := os.Lstat(lockPath); statErr == nil {
			if fi.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("refusing symlink lock path: %s", lockPath)
			}
			if time.Since(fi.ModTime()) > stateLockStaleTTL {
				_ = os.Remove(lockPath)
				continue
			}
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("timeout acquiring hook state lock: %s", lockPath)
		}
		time.Sleep(stateLockRetry)
	}
}

func updateState(statePath string, mutate func(*dedupState)) error {
	return withStateLock(statePath, func() error {
		st := loadState(statePath)
		mutate(&st)
		return saveState(statePath, st)
	})
}

func loadState(path string) dedupState {
	st := dedupState{Entries: map[string]int64{}}
	if err := verifyNotSymlink(path); err != nil {
		return st
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return st
	}
	_ = json.Unmarshal(data, &st)
	if st.Entries == nil {
		st.Entries = map[string]int64{}
	}
	// Prune entries older than 24h.
	cutoff := time.Now().Add(-24 * time.Hour).Unix()
	for k, ts := range st.Entries {
		if ts < cutoff {
			delete(st.Entries, k)
		}
	}
	return st
}

func saveState(path string, st dedupState) error {
	if err := verifyNotSymlink(path); err != nil {
		return err
	}
	data, err := json.Marshal(st)
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".secopt-state-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	_ = tmp.Chmod(0o600)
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
	if err := verifyNotSymlink(path); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return os.Rename(tmpName, path)
}
