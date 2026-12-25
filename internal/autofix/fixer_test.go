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

func TestSourcemapBackupMoveAndAllowDelete(t *testing.T) {
	// Default (AllowDelete: false) moves .map files into .secopt-backup/<ts>/.
	dir1 := t.TempDir()
	mapPath1 := filepath.Join(dir1, "dist", "bundle.js.map")
	if err := os.MkdirAll(filepath.Dir(mapPath1), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(mapPath1, []byte(`{"version":3}`), 0o600); err != nil {
		t.Fatal(err)
	}
	entries1, err := walker.Walk(dir1, walker.WalkOptions{ReadContent: true, IncludeBuild: true})
	if err != nil {
		t.Fatal(err)
	}
	changes1, err := Run(Options{Root: dir1, Apply: true, AllowDelete: false, Only: map[string]bool{"FIX-SOURCEMAP-CLEAN": true}}, entries1)
	if err != nil {
		t.Fatal(err)
	}
	if len(changes1) != 1 || changes1[0].Action != "backup-move" || !changes1[0].Applied {
		t.Fatalf("expected 1 applied backup-move change, got %+v", changes1)
	}
	if _, err := os.Stat(mapPath1); !os.IsNotExist(err) {
		t.Errorf("expected original dist/bundle.js.map to be moved away")
	}
	matches, err := filepath.Glob(filepath.Join(dir1, ".secopt-backup", "*", "dist", "bundle.js.map"))
	if err != nil || len(matches) != 1 {
		t.Fatalf("expected 1 backup file under .secopt-backup/<ts>/dist/bundle.js.map, got %v (err=%v)", matches, err)
	}
	got, _ := os.ReadFile(matches[0])
	if string(got) != `{"version":3}` {
		t.Errorf("backup content mismatch: %q", string(got))
	}

	// AllowDelete: true permanently deletes .map without creating .secopt-backup.
	dir2 := t.TempDir()
	mapPath2 := filepath.Join(dir2, "dist", "bundle.css.map")
	if err := os.MkdirAll(filepath.Dir(mapPath2), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(mapPath2, []byte(`{"version":3}`), 0o600); err != nil {
		t.Fatal(err)
	}
	entries2, err := walker.Walk(dir2, walker.WalkOptions{ReadContent: true, IncludeBuild: true})
	if err != nil {
		t.Fatal(err)
	}
	changes2, err := Run(Options{Root: dir2, Apply: true, AllowDelete: true, Only: map[string]bool{"FIX-SOURCEMAP-CLEAN": true}}, entries2)
	if err != nil {
		t.Fatal(err)
	}
	if len(changes2) != 1 || changes2[0].Action != "delete" || !changes2[0].Applied {
		t.Fatalf("expected 1 applied delete change, got %+v", changes2)
	}
	if _, err := os.Stat(mapPath2); !os.IsNotExist(err) {
		t.Errorf("expected dist/bundle.css.map to be permanently deleted")
	}
	if _, err := os.Stat(filepath.Join(dir2, ".secopt-backup")); !os.IsNotExist(err) {
		t.Errorf("expected no .secopt-backup directory when AllowDelete=true")
	}
}

func TestComplexViteConfigGuardAndBackup(t *testing.T) {
	cases := []struct {
		name string
		body string
		want bool
	}{
		{"dynamic function", "export default { vite: () => ({}) };", true},
		{"inline comment", "export default { vite: { // custom\n build: {} } };", true},
		{"block comment", "export default { vite: { /* custom */ build: {} } };", true},
		{"spread operator", "export default { vite: { ...base } };", true},
		{"simple static", "export default { vite: { build: { sourcemap: false } } };", false},
	}
	for _, tc := range cases {
		if got := isComplexViteConfig(tc.body); got != tc.want {
			t.Errorf("isComplexViteConfig(%s) = %v, want %v", tc.name, got, tc.want)
		}
	}

	// Complex astro.config.mjs is skipped and untouched.
	dir := t.TempDir()
	astroComplex := "export default {\n  vite: {\n    // preserve comment\n    ...sharedVite,\n  }\n};\n"
	if err := os.WriteFile(filepath.Join(dir, "astro.config.mjs"), []byte(astroComplex), 0o600); err != nil {
		t.Fatal(err)
	}
	viteSimple := "import { defineConfig } from 'vite';\nexport default defineConfig({\n  plugins: [],\n});\n"
	if err := os.WriteFile(filepath.Join(dir, "vite.config.ts"), []byte(viteSimple), 0o600); err != nil {
		t.Fatal(err)
	}

	entries, err := walker.Walk(dir, walker.WalkOptions{ReadContent: true, IncludeBuild: true})
	if err != nil {
		t.Fatal(err)
	}
	changes, err := Run(Options{Root: dir, Apply: true, Only: map[string]bool{"FIX-ESBUILD-DROP": true}}, entries)
	if err != nil {
		t.Fatal(err)
	}
	if len(changes) != 2 {
		t.Fatalf("expected 2 changes (1 skip, 1 modify), got %+v", changes)
	}
	var sawSkip, sawModify bool
	for _, c := range changes {
		switch c.File {
		case "astro.config.mjs":
			sawSkip = c.Action == "skip" && !c.Applied
		case "vite.config.ts":
			sawModify = c.Action == "modify" && c.Applied
		}
	}
	if !sawSkip {
		t.Errorf("expected complex astro.config.mjs to be skipped: %+v", changes)
	}
	if !sawModify {
		t.Errorf("expected simple vite.config.ts to be modified: %+v", changes)
	}
	bakBytes, err := os.ReadFile(filepath.Join(dir, "vite.config.ts.bak"))
	if err != nil {
		t.Fatalf("expected vite.config.ts.bak to be created: %v", err)
	}
	if string(bakBytes) != viteSimple {
		t.Errorf(".bak content mismatch: got %q", string(bakBytes))
	}
	modBytes, _ := os.ReadFile(filepath.Join(dir, "vite.config.ts"))
	if !strings.Contains(string(modBytes), "esbuild: { drop:") {
		t.Errorf("expected esbuild drop in modified vite.config.ts: %s", string(modBytes))
	}
}

