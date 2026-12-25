package autofix

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/lustresense/secopt/internal/walker"
)

// Options controls deterministic safe autofix execution.
type Options struct {
	Root        string
	Apply       bool // false = dry-run default
	AllowDelete bool // false = move sourcemaps to .secopt-backup/<ts>/
	Only        map[string]bool
}

// Change describes one planned or applied atomic change.
type Change struct {
	FixID   string `json:"fix_id"`
	RuleID  string `json:"rule_id"`
	File    string `json:"file"`
	Action  string `json:"action"` // modify | delete | skip
	Applied bool   `json:"applied"`
	Diff    string `json:"diff"`
	Note    string `json:"note,omitempty"`
}

var (
	robotsRequiredLines = []string{
		"Disallow: /admin",
		"Disallow: /admin/",
		"Disallow: /_/",
		"Disallow: /api/*admin*",
	}
	aiCrawlers = []string{
		"GPTBot",
		"ClaudeBot",
		"Google-Extended",
		"CCBot",
		"Bytespider",
		"OAI-SearchBot",
		"PerplexityBot",
		"Applebot-Extended",
		"Meta-ExternalAgent",
	}
	gitignoreRequiredLines = []string{
		".env",
		".env.*",
		"!.env.example",
		"*.pem",
		"*.key",
		"**/pocketbase/pocketbase",
		"**/pocketbase/pocketbase.exe",
		"AUDIT_REPORT*.md",
	}
	reAdminHintInline = regexp.MustCompile(`(?i)\s*\(\s*default\s*:\s*admin\s*\)|\s*placeholder\s*=\s*["']admin["']`)
	reViteBlock       = regexp.MustCompile(`(vite\s*:\s*\{)`)
	reViteDynamic     = regexp.MustCompile(`vite\s*:\s*(\(|async\s*\(|function\b)`)
)

// Run discovers safe deterministic fixes under opts.Root, previews unified diffs, and writes atomically only if opts.Apply is true.
func Run(opts Options, entries []walker.FileEntry) ([]Change, error) {
	absRoot, err := filepath.Abs(filepath.Clean(opts.Root))
	if err != nil {
		return nil, err
	}
	want := func(fixID, ruleID string) bool {
		if len(opts.Only) == 0 {
			return true
		}
		return opts.Only[strings.ToUpper(fixID)] || opts.Only[strings.ToUpper(ruleID)]
	}

	var changes []Change
	backupTS := time.Now().UTC().Format("20060102T150405Z")

	// 1. FIX-ROBOTS (JS-012)
	if want("FIX-ROBOTS", "JS-012") {
		for _, e := range entries {
			if strings.EqualFold(e.Base, "robots.txt") && !e.IsBinary && !e.IsTooLarge {
				if ch, ok := fixRobots(absRoot, e, opts.Apply); ok {
					changes = append(changes, ch)
				}
			}
		}
	}

	// 2. FIX-GITIGNORE (SEC-006)
	if want("FIX-GITIGNORE", "SEC-006") {
		gitIgnorePath, err := walker.SafeJoin(absRoot, ".gitignore")
		if err == nil {
			if ch, ok := fixGitignore(absRoot, gitIgnorePath, opts.Apply); ok {
				changes = append(changes, ch)
			}
		}
	}

	// 3. FIX-ESBUILD-DROP (JS-010)
	if want("FIX-ESBUILD-DROP", "JS-010") {
		for _, e := range entries {
			base := strings.ToLower(e.Base)
			if (strings.HasPrefix(base, "astro.config.") || strings.HasPrefix(base, "vite.config.")) && !strings.HasSuffix(base, ".bak") && !e.IsBinary && !e.IsTooLarge {
				if ch, ok := fixEsbuildDrop(absRoot, e, opts.Apply); ok {
					changes = append(changes, ch)
				}
			}
		}
	}

	// 4. FIX-SOURCEMAP-CLEAN (JS-011)
	if want("FIX-SOURCEMAP-CLEAN", "JS-011") {
		for _, e := range entries {
			if strings.Contains(filepath.ToSlash(e.RelPath), ".secopt-backup/") {
				continue
			}
			if e.IsBuildOut && (strings.HasSuffix(strings.ToLower(e.RelPath), ".js.map") || strings.HasSuffix(strings.ToLower(e.RelPath), ".css.map")) {
				target, err := walker.SafeJoin(absRoot, e.RelPath)
				if err != nil {
					return nil, err
				}
				if !opts.AllowDelete {
					relSlash := filepath.ToSlash(e.RelPath)
					backupRel := filepath.Join(".secopt-backup", backupTS, filepath.FromSlash(relSlash))
					backupPath, err := walker.SafeJoin(absRoot, backupRel)
					if err != nil {
						return nil, err
					}
					ch := Change{
						FixID:  "FIX-SOURCEMAP-CLEAN",
						RuleID: "JS-011",
						File:   e.RelPath,
						Action: "backup-move",
						Diff:   fmt.Sprintf("--- a/%s\n+++ b/.secopt-backup/%s/%s\n@@ -1 +1 @@\n-[source map file]\n+[moved to backup]\n", relSlash, backupTS, relSlash),
						Note:   fmt.Sprintf("moved to .secopt-backup/%s/%s (pass --allow-delete to remove permanently)", backupTS, relSlash),
					}
					if opts.Apply {
						if err := os.MkdirAll(filepath.Dir(backupPath), 0o755); err != nil {
							return nil, err
						}
						if err := moveFileWithFallback(target, backupPath); err != nil {
							return nil, err
						}
						ch.Applied = true
					}
					changes = append(changes, ch)
					continue
				}
				ch := Change{
					FixID:  "FIX-SOURCEMAP-CLEAN",
					RuleID: "JS-011",
					File:   e.RelPath,
					Action: "delete",
					Diff:   fmt.Sprintf("--- a/%s\n+++ /dev/null\n@@ -1 +0,0 @@\n-[source map file]\n", e.RelPath),
				}
				if opts.Apply {
					if err := os.Remove(target); err != nil && !os.IsNotExist(err) {
						return nil, err
					}
					ch.Applied = true
				}
				changes = append(changes, ch)
			}
		}
	}

	// 5. FIX-ADMIN-HINT (SEC-005)
	if want("FIX-ADMIN-HINT", "SEC-005") {
		for _, e := range entries {
			if e.IsBinary || e.IsTooLarge || e.IsBuildOut || e.IsTestFile || len(e.Content) == 0 {
				continue
			}
			switch e.Ext {
			case ".astro", ".jsx", ".tsx", ".vue", ".svelte", ".html", ".htm", ".js", ".ts":
				if ch, ok := fixAdminHint(absRoot, e, opts.Apply); ok {
					changes = append(changes, ch)
				}
			}
		}
	}

	return changes, nil
}

func fixRobots(absRoot string, e walker.FileEntry, apply bool) (Change, bool) {
	target, err := walker.SafeJoin(absRoot, e.RelPath)
	if err != nil {
		return Change{}, false
	}
	orig := string(e.Content)
	lower := strings.ToLower(orig)
	var add strings.Builder

	hasMissingAdmin := false
	for _, line := range robotsRequiredLines {
		if !strings.Contains(lower, strings.ToLower(line)) {
			hasMissingAdmin = true
			break
		}
	}
	if hasMissingAdmin {
		if !strings.Contains(lower, "user-agent: *") {
			add.WriteString("\nUser-agent: *\n")
		} else {
			add.WriteString("\n")
		}
		for _, line := range robotsRequiredLines {
			if !strings.Contains(lower, strings.ToLower(line)) {
				add.WriteString(line + "\n")
			}
		}
	}
	for _, bot := range aiCrawlers {
		if !strings.Contains(lower, strings.ToLower(bot)) {
			add.WriteString("\nUser-agent: " + bot + "\nDisallow: /\n")
		}
	}
	if add.Len() == 0 {
		return Change{}, false
	}
	updated := strings.TrimRight(orig, "\r\n") + "\n" + add.String()
	ch := Change{
		FixID:  "FIX-ROBOTS",
		RuleID: "JS-012",
		File:   e.RelPath,
		Action: "modify",
		Diff:   simpleUnifiedDiff(e.RelPath, orig, updated),
	}
	if apply {
		if err := atomicWriteFile(target, []byte(updated), 0o644); err != nil {
			ch.Note = err.Error()
			return ch, true
		}
		ch.Applied = true
	}
	return ch, true
}

func fixGitignore(absRoot, target string, apply bool) (Change, bool) {
	origBytes, err := os.ReadFile(target)
	if err != nil && !os.IsNotExist(err) {
		return Change{}, false
	}
	orig := string(origBytes)
	existing := map[string]bool{}
	for _, line := range strings.Split(orig, "\n") {
		existing[strings.TrimSpace(strings.TrimSuffix(line, "\r"))] = true
	}
	var missing []string
	for _, req := range gitignoreRequiredLines {
		if !existing[req] {
			missing = append(missing, req)
		}
	}
	if len(missing) == 0 {
		return Change{}, false
	}
	var b strings.Builder
	if orig != "" {
		b.WriteString(strings.TrimRight(orig, "\r\n"))
		b.WriteString("\n\n")
	}
	b.WriteString("# Added by secopt fix (FIX-GITIGNORE)\n")
	for _, req := range missing {
		b.WriteString(req + "\n")
	}
	updated := b.String()
	ch := Change{
		FixID:  "FIX-GITIGNORE",
		RuleID: "SEC-006",
		File:   ".gitignore",
		Action: "modify",
		Diff:   simpleUnifiedDiff(".gitignore", orig, updated),
	}
	if apply {
		if err := atomicWriteFile(target, []byte(updated), 0o644); err != nil {
			ch.Note = err.Error()
			return ch, true
		}
		ch.Applied = true
	}
	return ch, true
}

func fixEsbuildDrop(absRoot string, e walker.FileEntry, apply bool) (Change, bool) {
	target, err := walker.SafeJoin(absRoot, e.RelPath)
	if err != nil {
		return Change{}, false
	}
	orig := string(e.Content)
	if strings.Contains(orig, "drop:") || strings.Contains(orig, "drop :") {
		return Change{}, false
	}
	base := strings.ToLower(e.Base)
	var updated string
	if strings.HasPrefix(base, "astro.config.") && isComplexViteConfig(orig) {
		return Change{FixID: "FIX-ESBUILD-DROP", RuleID: "JS-010", File: e.RelPath, Action: "skip", Note: "complex vite config; add esbuild: { drop: ['console', 'debugger'] } manually"}, true
	}
	if strings.HasPrefix(base, "astro.config.") && reViteBlock.MatchString(orig) {
		updated = reViteBlock.ReplaceAllString(orig, "${1}\n    esbuild: { drop: [\"console\", \"debugger\"] },")
	} else if strings.HasPrefix(base, "vite.config.") && strings.Contains(orig, "defineConfig({") {
		updated = strings.Replace(orig, "defineConfig({", "defineConfig({\n  esbuild: { drop: [\"console\", \"debugger\"] },", 1)
	} else {
		return Change{
			FixID:  "FIX-ESBUILD-DROP",
			RuleID: "JS-010",
			File:   e.RelPath,
			Action: "skip",
			Note:   "Non-standard config layout; add esbuild: { drop: [\"console\", \"debugger\"] } manually.",
		}, true
	}
	ch := Change{
		FixID:  "FIX-ESBUILD-DROP",
		RuleID: "JS-010",
		File:   e.RelPath,
		Action: "modify",
		Diff:   simpleUnifiedDiff(e.RelPath, orig, updated),
	}
	if apply {
		if err := writeBackupFile(target, []byte(orig)); err != nil {
			ch.Note = err.Error()
			return ch, true
		}
		if err := atomicWriteFile(target, []byte(updated), 0o644); err != nil {
			ch.Note = err.Error()
			return ch, true
		}
		ch.Applied = true
	}
	return ch, true
}

func isComplexViteConfig(orig string) bool {
	if reViteDynamic.MatchString(orig) {
		return true
	}
	loc := reViteBlock.FindStringIndex(orig)
	if loc == nil {
		return false
	}
	block := orig[loc[0]:]
	return strings.Contains(block, "//") || strings.Contains(block, "/*") || strings.Contains(block, "...")
}

func moveFileWithFallback(src, dst string) error {
	if err := os.Rename(src, dst); err == nil {
		return nil
	}
	data, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	if err := atomicWriteFile(dst, data, 0o644); err != nil {
		return err
	}
	return os.Remove(src)
}

func writeBackupFile(target string, orig []byte) error {
	return atomicWriteFile(target+".bak", orig, 0o644)
}

func fixAdminHint(absRoot string, e walker.FileEntry, apply bool) (Change, bool) {
	target, err := walker.SafeJoin(absRoot, e.RelPath)
	if err != nil {
		return Change{}, false
	}
	orig := string(e.Content)
	if !reAdminHintInline.MatchString(orig) {
		return Change{}, false
	}
	updated := reAdminHintInline.ReplaceAllString(orig, "")
	if updated == orig {
		return Change{}, false
	}
	ch := Change{
		FixID:  "FIX-ADMIN-HINT",
		RuleID: "SEC-005",
		File:   e.RelPath,
		Action: "modify",
		Diff:   simpleUnifiedDiff(e.RelPath, orig, updated),
	}
	if apply {
		if err := atomicWriteFile(target, []byte(updated), 0o644); err != nil {
			ch.Note = err.Error()
			return ch, true
		}
		ch.Applied = true
	}
	return ch, true
}

func atomicWriteFile(target string, data []byte, defaultMode os.FileMode) error {
	mode := defaultMode
	if fi, err := os.Stat(target); err == nil {
		mode = fi.Mode().Perm()
	}
	dir := filepath.Dir(target)
	tmp, err := os.CreateTemp(dir, ".secopt-fix-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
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
	return os.Rename(tmpName, target)
}

func simpleUnifiedDiff(relPath, before, after string) string {
	var b strings.Builder
	b.WriteString(fmt.Sprintf("--- a/%s\n+++ b/%s\n", relPath, relPath))
	blines := strings.Split(strings.TrimSuffix(before, "\n"), "\n")
	alines := strings.Split(strings.TrimSuffix(after, "\n"), "\n")
	bSet := map[string]bool{}
	for _, l := range blines {
		bSet[l] = true
	}
	aSet := map[string]bool{}
	for _, l := range alines {
		aSet[l] = true
	}
	b.WriteString(fmt.Sprintf("@@ -1,%d +1,%d @@\n", len(blines), len(alines)))
	for _, l := range blines {
		if l != "" && !aSet[l] {
			b.WriteString("-" + l + "\n")
		}
	}
	for _, l := range alines {
		if l != "" && !bSet[l] {
			b.WriteString("+" + l + "\n")
		}
	}
	return b.String()
}
