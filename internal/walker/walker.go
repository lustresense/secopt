package walker

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/lustresense/secopt/internal/model"
)

var (
	ErrPathTraversal = errors.New("path escapes repository root")
)

var defaultSkipDirs = map[string]bool{
	".git":         true,
	"node_modules": true,
	"vendor":       true,
	".venv":        true,
	"venv":         true,
	"__pycache__":  true,
	"target":       true,
	"dist":         true,
	".next":        true,
	".astro":       true,
	".nuxt":        true,
	"build":        true,
	"out":          true,
	"coverage":     true,
	".cache":       true,
	".turbo":       true,
	"pb_data":      true,
}

var buildOutputDirs = map[string]bool{
	"dist":      true,
	"pb_public": true,
	".next":     true,
	"public":    true,
	"out":       true,
	"build":     true,
}

// FileEntry holds metadata and (optionally) content for a discovered file.
type FileEntry struct {
	AbsPath    string
	RelPath    string // always forward slashes
	Base       string
	Ext        string // lowercase with leading dot
	Size       int64
	Language   model.Language
	IsBinary   bool
	IsTooLarge bool
	IsTestFile bool
	IsBuildOut bool
	Content    []byte
}

// WalkOptions controls file collection behavior.
type WalkOptions struct {
	MaxFileBytes int64
	IgnorePaths  []string
	ReadContent  bool
	IncludeBuild bool // also collect lightweight metadata for .map/.gif in build output dirs
	OnlyFiles    map[string]bool
}

// SafeJoin resolves root and rel and verifies that the resulting path stays strictly within root.
func SafeJoin(root, rel string) (string, error) {
	absRoot, err := filepath.Abs(filepath.Clean(root))
	if err != nil {
		return "", err
	}
	if filepath.IsAbs(rel) {
		return "", ErrPathTraversal
	}
	if strings.ContainsRune(rel, '\x00') {
		return "", ErrPathTraversal
	}
	joined := filepath.Clean(filepath.Join(absRoot, filepath.FromSlash(rel)))
	if joined == absRoot {
		return joined, nil
	}
	sep := string(filepath.Separator)
	rootPrefix := absRoot
	if !strings.HasSuffix(rootPrefix, sep) {
		rootPrefix += sep
	}
	if !strings.HasPrefix(joined, rootPrefix) {
		return "", ErrPathTraversal
	}
	// Resolve existing parent/target symlinks when possible to prevent symlink escape.
	if realRoot, err := filepath.EvalSymlinks(absRoot); err == nil {
		if realJoined, err := filepath.EvalSymlinks(joined); err == nil {
			realPrefix := realRoot
			if !strings.HasSuffix(realPrefix, sep) {
				realPrefix += sep
			}
			if realJoined != realRoot && !strings.HasPrefix(realJoined, realPrefix) {
				return "", ErrPathTraversal
			}
		}
	}
	return joined, nil
}

// IsTestFile classifies test, spec, mock, fixture, testdata, and example files.
func IsTestFile(relPath string) bool {
	p := strings.ToLower(strings.ReplaceAll(relPath, "\\", "/"))
	base := path.Base(p)

	if strings.HasSuffix(base, "_test.go") ||
		strings.HasSuffix(base, ".test.js") ||
		strings.HasSuffix(base, ".test.ts") ||
		strings.HasSuffix(base, ".test.jsx") ||
		strings.HasSuffix(base, ".test.tsx") ||
		strings.HasSuffix(base, ".test.mjs") ||
		strings.HasSuffix(base, ".test.cjs") ||
		strings.HasSuffix(base, ".spec.js") ||
		strings.HasSuffix(base, ".spec.ts") ||
		strings.HasSuffix(base, ".spec.jsx") ||
		strings.HasSuffix(base, ".spec.tsx") ||
		strings.HasSuffix(base, "_test.py") ||
		(strings.HasPrefix(base, "test_") && strings.HasSuffix(base, ".py")) ||
		strings.HasSuffix(base, "test.java") ||
		strings.HasSuffix(base, "test.kt") ||
		strings.HasSuffix(base, "tests.cs") ||
		strings.HasSuffix(base, "_spec.rb") ||
		strings.HasSuffix(base, "_test.rb") {
		return true
	}

	padded := "/" + strings.TrimPrefix(p, "/")
	if strings.HasPrefix(base, "benchmark_") || strings.Contains(padded, "/benchmark_") {
		return true
	}
	for _, seg := range []string{"/tests/", "/test/", "/__tests__/", "/__mocks__/", "/fixtures/", "/testdata/", "/examples/", "/benchmarks/", "/bench/"} {
		if strings.Contains(padded, seg) {
			return true
		}
	}
	return false
}

// DetectLanguage infers the primary Language ecosystem from a file path.
func DetectLanguage(relPath string) model.Language {
	p := strings.ToLower(strings.ReplaceAll(relPath, "\\", "/"))
	base := path.Base(p)
	ext := path.Ext(base)

	// Embedded/source templates (e.g. Caddyfile.tmpl, Dockerfile.tmpl) are not active deploy configs.
	if ext == ".tmpl" {
		return model.LangUniversal
	}

	// Check infra & blueprint files first.
	if strings.HasPrefix(base, "caddyfile") ||
		strings.HasSuffix(base, ".caddy") ||
		(strings.Contains(base, "nginx") && strings.HasSuffix(base, ".conf")) ||
		strings.HasSuffix(base, ".service") ||
		strings.HasSuffix(base, ".timer") ||
		strings.Contains(base, "cloudflared") && (ext == ".yml" || ext == ".yaml") ||
		(strings.Contains(base, "security") && strings.Contains(base, "blueprint") && ext == ".md") ||
		((strings.HasPrefix(p, "deploy/") || strings.HasPrefix(p, "infra/") || strings.Contains(p, "/deploy/") || strings.Contains(p, "/infra/")) && ext == ".md") {
		return model.LangInfra
	}
	if base == "robots.txt" || base == "wrangler.toml" || base == "vercel.json" || base == "netlify.toml" || ext == ".tf" || ext == ".tfvars" {
		return model.LangInfra
	}

	// Shell / CI / Containers.
	if strings.HasPrefix(base, "dockerfile") ||
		strings.HasPrefix(base, "docker-compose") ||
		base == "compose.yml" || base == "compose.yaml" ||
		strings.Contains(p, ".github/workflows/") ||
		base == ".gitlab-ci.yml" ||
		ext == ".sh" || ext == ".bash" || ext == ".ps1" || ext == ".psm1" {
		return model.LangShellCI
	}

	// BaaS / DB paths.
	if strings.Contains(p, "pb_migrations/") || strings.Contains(p, "pb_hooks/") ||
		strings.Contains(p, "supabase/") || base == "schema.prisma" || ext == ".sql" {
		return model.LangBaaSDB
	}

	switch ext {
	case ".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs", ".astro", ".vue", ".svelte":
		return model.LangJSTS
	case ".go":
		return model.LangGo
	case ".py", ".pyw":
		return model.LangPython
	case ".rs":
		return model.LangRust
	case ".php", ".phtml":
		return model.LangPHP
	case ".java", ".kt", ".kts":
		return model.LangJVM
	case ".cs", ".cshtml":
		return model.LangDotNet
	case ".rb", ".erb":
		return model.LangRuby
	case ".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx":
		return model.LangCPP
	case ".html", ".htm":
		return model.LangJSTS
	default:
		return model.LangUniversal
	}
}

// MatchGlob supports simple **, *, ? globbing on forward-slash paths.
func MatchGlob(pattern, rel string) bool {
	pat := strings.TrimPrefix(strings.ReplaceAll(pattern, "\\", "/"), "./")
	p := strings.TrimPrefix(strings.ReplaceAll(rel, "\\", "/"), "./")
	if pat == "" {
		return false
	}
	// Exact or directory prefix match for "dir/**"
	if strings.HasSuffix(pat, "/**") {
		prefix := strings.TrimSuffix(pat, "/**")
		return p == prefix || strings.HasPrefix(p, prefix+"/")
	}
	if strings.HasPrefix(pat, "**/") {
		sub := strings.TrimPrefix(pat, "**/")
		if ok, _ := path.Match(sub, path.Base(p)); ok {
			return true
		}
		if strings.HasSuffix(p, "/"+sub) || p == sub {
			return true
		}
		// Match any trailing subpath
		parts := strings.Split(p, "/")
		for i := range parts {
			candidate := strings.Join(parts[i:], "/")
			if ok, _ := path.Match(sub, candidate); ok {
				return true
			}
		}
		return false
	}
	if ok, _ := path.Match(pat, p); ok {
		return true
	}
	if !strings.Contains(pat, "/") {
		if ok, _ := path.Match(pat, path.Base(p)); ok {
			return true
		}
	}
	return false
}

// Walk traverses root (or inspects a single file if root is a file) and collects FileEntry records.
func Walk(root string, opts WalkOptions) ([]FileEntry, error) {
	if opts.MaxFileBytes <= 0 {
		opts.MaxFileBytes = 2 * 1024 * 1024
	}
	absRoot, err := filepath.Abs(filepath.Clean(root))
	if err != nil {
		return nil, err
	}
	info, err := os.Lstat(absRoot)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		rel := filepath.ToSlash(filepath.Base(absRoot))
		e := buildEntry(absRoot, rel, info, false, opts)
		return []FileEntry{e}, nil
	}

	var entries []FileEntry
	err = filepath.WalkDir(absRoot, func(curr string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			// Broken symlinks or unreadable entries are skipped gracefully.
			return nil
		}
		if curr == absRoot {
			return nil
		}
		relFS, err := filepath.Rel(absRoot, curr)
		if err != nil {
			return nil
		}
		rel := filepath.ToSlash(relFS)
		base := d.Name()

		// Skip symlinks gracefully.
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}

		// User ignore globs.
		for _, ig := range opts.IgnorePaths {
			if MatchGlob(ig, rel) || (d.IsDir() && MatchGlob(ig, rel+"/")) {
				if d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
		}

		if d.IsDir() {
			if base == ".git" {
				return filepath.SkipDir
			}
			if defaultSkipDirs[base] {
				if opts.IncludeBuild && buildOutputDirs[base] {
					return walkBuildOutput(absRoot, curr, opts, &entries)
				}
				return filepath.SkipDir
			}
			return nil
		}

		if opts.OnlyFiles != nil && !opts.OnlyFiles[rel] {
			return nil
		}

		fi, err := d.Info()
		if err != nil {
			return nil
		}
		isBuild := inBuildOutputDir(rel)
		entry := buildEntry(curr, rel, fi, isBuild, opts)
		entries = append(entries, entry)
		return nil
	})
	return entries, err
}

func walkBuildOutput(absRoot, buildDir string, opts WalkOptions, out *[]FileEntry) error {
	_ = filepath.WalkDir(buildDir, func(curr string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		relFS, err := filepath.Rel(absRoot, curr)
		if err != nil {
			return nil
		}
		rel := filepath.ToSlash(relFS)
		ext := strings.ToLower(path.Ext(rel))
		// Only inspect lightweight hygiene targets inside build dirs (.map, .gif, and sourceMappingURL in .js/.css).
		if ext != ".map" && ext != ".gif" && ext != ".js" && ext != ".css" && path.Base(rel) != "robots.txt" {
			return nil
		}
		fi, err := d.Info()
		if err != nil {
			return nil
		}
		entry := FileEntry{
			AbsPath:    curr,
			RelPath:    rel,
			Base:       path.Base(rel),
			Ext:        ext,
			Size:       fi.Size(),
			Language:   DetectLanguage(rel),
			IsBuildOut: true,
			IsBinary:   ext == ".gif",
			IsTooLarge: fi.Size() > opts.MaxFileBytes,
		}
		// Only read small/medium JS/CSS files inside build dirs to check sourceMappingURL comments.
		if opts.ReadContent && (ext == ".js" || ext == ".css") && fi.Size() <= 512*1024 {
			if data, err := os.ReadFile(curr); err == nil && !IsBinaryBytes(data) {
				entry.Content = data
			}
		}
		*out = append(*out, entry)
		return nil
	})
	return filepath.SkipDir
}

func inBuildOutputDir(rel string) bool {
	parts := strings.Split(rel, "/")
	for i := 0; i < len(parts)-1; i++ {
		if buildOutputDirs[parts[i]] {
			return true
		}
	}
	return false
}

func buildEntry(absPath, rel string, fi fs.FileInfo, isBuild bool, opts WalkOptions) FileEntry {
	ext := strings.ToLower(path.Ext(rel))
	e := FileEntry{
		AbsPath:    absPath,
		RelPath:    rel,
		Base:       path.Base(rel),
		Ext:        ext,
		Size:       fi.Size(),
		Language:   DetectLanguage(rel),
		IsTestFile: IsTestFile(rel),
		IsBuildOut: isBuild,
		IsTooLarge: fi.Size() > opts.MaxFileBytes,
	}
	if e.IsTooLarge {
		return e
	}
	if !opts.ReadContent {
		return e
	}
	data, err := os.ReadFile(absPath)
	if err != nil {
		return e
	}
	if IsBinaryBytes(data) {
		e.IsBinary = true
		return e
	}
	e.Content = data
	return e
}

// IsBinaryBytes sniffs the first 512 bytes for NUL bytes.
func IsBinaryBytes(data []byte) bool {
	limit := len(data)
	if limit > 512 {
		limit = 512
	}
	return bytes.IndexByte(data[:limit], 0) >= 0
}
