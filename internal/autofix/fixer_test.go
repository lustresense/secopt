package autofix

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lustresense/secopt/internal/walker"
)

func TestAutoFixDryRunApplyAndIdempotency(t *testing.T) {
	dir := t.TempDir()
	mustWrite := func(rel, content string) {
		p := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	mustWrite("public/robots.txt", "User-agent: *\nAllow: /\n")
	mustWrite(".gitignore", "node_modules/\n")
	mustWrite("astro.config.mjs", "export default {\n  vite: {\n    build: { sourcemap: false }\n  }\n};\n")
	mustWrite("dist/app.js.map", "{}")
	mustWrite("src/pages/admin.astro", "<input placeholder=\"admin\" /><span>(default: admin)</span>\n")

	entries, err := walker.Walk(dir, walker.WalkOptions{ReadContent: true, IncludeBuild: true})
	if err != nil {
		t.Fatal(err)
	}

	// Dry-run must NOT modify disk.
	changes, err := Run(Options{Root: dir, Apply: false}, entries)
	if err != nil {
		t.Fatal(err)
	}
	if len(changes) != 5 {
		t.Fatalf("expected 5 planned fixes, got %d: %+v", len(changes), changes)
	}
	if _, err := os.Stat(filepath.Join(dir, "dist/app.js.map")); err != nil {
		t.Fatalf("dry-run must NOT delete source map")
	}

	// Apply writes atomically.
	applied, err := Run(Options{Root: dir, Apply: true}, entries)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range applied {
		if !c.Applied {
			t.Errorf("expected fix %s to be applied: %+v", c.FixID, c)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "dist/app.js.map")); !os.IsNotExist(err) {
		t.Errorf("expected dist/app.js.map to be deleted")
	}
	robots, _ := os.ReadFile(filepath.Join(dir, "public/robots.txt"))
	if !strings.Contains(string(robots), "GPTBot") || !strings.Contains(string(robots), "Disallow: /_/") {
		t.Errorf("robots.txt not hardened: %s", string(robots))
	}
	admin, _ := os.ReadFile(filepath.Join(dir, "src/pages/admin.astro"))
	if strings.Contains(string(admin), "placeholder=\"admin\"") || strings.Contains(string(admin), "default: admin") {
		t.Errorf("admin hint not stripped: %s", string(admin))
	}

	// Idempotency: re-running after apply produces 0 changes.
	entries2, err := walker.Walk(dir, walker.WalkOptions{ReadContent: true, IncludeBuild: true})
	if err != nil {
		t.Fatal(err)
	}
	again, err := Run(Options{Root: dir, Apply: false}, entries2)
	if err != nil {
		t.Fatal(err)
	}
	if len(again) != 0 {
		t.Fatalf("expected 0 fixes on second run (idempotent), got %+v", again)
	}
}
