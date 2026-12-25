package walker

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/lustresense/secopt/internal/model"
)

func TestSafeJoinBlocksTraversal(t *testing.T) {
	root := t.TempDir()
	okPath, err := SafeJoin(root, "sub/file.txt")
	if err != nil {
		t.Fatalf("expected valid path, got err: %v", err)
	}
	if filepath.Base(okPath) != "file.txt" {
		t.Fatalf("unexpected resolved path: %s", okPath)
	}
	for _, bad := range []string{"../etc/passwd", "sub/../../outside", "/etc/passwd", "a\x00b"} {
		if _, err := SafeJoin(root, bad); err == nil {
			t.Errorf("SafeJoin(%q) should have failed", bad)
		}
	}
}

func TestIsTestFile(t *testing.T) {
	tests := []struct {
		path string
		want bool
	}{
		{"internal/foo/bar_test.go", true},
		{"src/app.spec.ts", true},
		{"src/__tests__/util.js", true},
		{"python/test_auth.py", true},
		{"testdata/sample.go", true},
		{"examples/demo.ts", true},
		{"src/MainTest.java", true},
		{"src/AuthTests.cs", true},
		{"spec/user_spec.rb", true},
		{"src/auth.ts", false},
		{"cmd/secopt/main.go", false},
	}
	for _, tc := range tests {
		if got := IsTestFile(tc.path); got != tc.want {
			t.Errorf("IsTestFile(%q) = %v, want %v", tc.path, got, tc.want)
		}
	}
}

func TestWalkSkipsVendorBinaryAndHugeFiles(t *testing.T) {
	root := t.TempDir()
	mustWrite := func(rel string, data []byte) {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	mustWrite("src/app.go", []byte("package main\n"))
	mustWrite("node_modules/pkg/index.js", []byte("evil()"))
	mustWrite("vendor/lib/a.go", []byte("package lib"))
	mustWrite("assets/blob.bin", []byte{0x01, 0x00, 0x02, 0x03})
	mustWrite("assets/huge.txt", make([]byte, 2048))
	mustWrite("dist/app.js.map", []byte("{}"))
	mustWrite("dist/big.gif", []byte("GIF89a"))

	entries, err := Walk(root, WalkOptions{MaxFileBytes: 1024, ReadContent: true, IncludeBuild: true})
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]FileEntry{}
	for _, e := range entries {
		seen[e.RelPath] = e
	}
	if _, ok := seen["node_modules/pkg/index.js"]; ok {
		t.Errorf("node_modules should be skipped")
	}
	if _, ok := seen["vendor/lib/a.go"]; ok {
		t.Errorf("vendor should be skipped")
	}
	if e, ok := seen["src/app.go"]; !ok || e.Language != model.LangGo || len(e.Content) == 0 {
		t.Errorf("src/app.go invalid entry: %+v", e)
	}
	if e, ok := seen["assets/blob.bin"]; !ok || !e.IsBinary || len(e.Content) != 0 {
		t.Errorf("assets/blob.bin should be marked binary without content: %+v", e)
	}
	if e, ok := seen["assets/huge.txt"]; !ok || !e.IsTooLarge || len(e.Content) != 0 {
		t.Errorf("assets/huge.txt should be marked too large: %+v", e)
	}
	if _, ok := seen["dist/app.js.map"]; !ok {
		t.Errorf("dist/app.js.map should be surfaced when IncludeBuild=true")
	}
	if _, ok := seen["dist/big.gif"]; !ok {
		t.Errorf("dist/big.gif should be surfaced when IncludeBuild=true")
	}
}

func TestSafeJoinSymlinkEscapeAndRoot(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()

	// "." resolves to root itself.
	gotRoot, err := SafeJoin(root, ".")
	if err != nil {
		t.Fatalf("SafeJoin(\".\") failed: %v", err)
	}
	absRoot, _ := filepath.Abs(filepath.Clean(root))
	if gotRoot != absRoot {
		t.Fatalf("SafeJoin(\".\") = %q, want %q", gotRoot, absRoot)
	}

	// Create an outside file and a symlink inside root pointing to it.
	outsideFile := filepath.Join(outside, "secret.txt")
	if err := os.WriteFile(outsideFile, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	escapeLink := filepath.Join(root, "escape.txt")
	if err := os.Symlink(outsideFile, escapeLink); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if _, err := SafeJoin(root, "escape.txt"); err == nil {
		t.Errorf("SafeJoin should block symlink escaping repository root")
	}

	// A symlink pointing inside root should succeed.
	insideFile := filepath.Join(root, "real.txt")
	if err := os.WriteFile(insideFile, []byte("ok"), 0o600); err != nil {
		t.Fatal(err)
	}
	okLink := filepath.Join(root, "link.txt")
	if err := os.Symlink(insideFile, okLink); err != nil {
		t.Fatal(err)
	}
	if _, err := SafeJoin(root, "link.txt"); err != nil {
		t.Errorf("SafeJoin should allow symlink staying inside root: %v", err)
	}
}

func TestIsTestFileBenchmarks(t *testing.T) {
	tests := []struct {
		path string
		want bool
	}{
		{"internal/benchmarks/scan.go", true},
		{"pkg/bench/perf.go", true},
		{"scripts/benchmark_parser.py", true},
		{"tools/benchmark_api.ts", true},
		{"src/app.test.jsx", true},
		{"src/app.spec.tsx", true},
		{"src/mod_test.py", true},
		{"spec/auth_test.rb", true},
		{"src/benchmarker.go", false},
		{"src/service.go", false},
	}
	for _, tc := range tests {
		if got := IsTestFile(tc.path); got != tc.want {
			t.Errorf("IsTestFile(%q) = %v, want %v", tc.path, got, tc.want)
		}
	}
}

func TestMatchGlob(t *testing.T) {
	tests := []struct {
		pat  string
		rel  string
		want bool
	}{
		{"", "a/b.go", false},
		{"vendor/**", "vendor/pkg/x.go", true},
		{"vendor/**", "vendor", true},
		{"vendor/**", "src/vendor/x.go", false},
		{"**/*.generated.go", "internal/api/foo.generated.go", true},
		{"**/secret.env", "a/b/secret.env", true},
		{"**/sub/*.ts", "root/sub/index.ts", true},
		{"**/sub/*.ts", "root/other/index.ts", false},
		{"src/*.go", "src/main.go", true},
		{"*.log", "logs/app.log", true},
		{"src/*.go", "cmd/main.go", false},
	}
	for _, tc := range tests {
		if got := MatchGlob(tc.pat, tc.rel); got != tc.want {
			t.Errorf("MatchGlob(%q, %q) = %v, want %v", tc.pat, tc.rel, got, tc.want)
		}
	}
}

func TestDetectLanguage(t *testing.T) {
	tests := []struct {
		path string
		want model.Language
	}{
		{"deploy/Caddyfile", model.LangInfra},
		{"infra/nginx.conf", model.LangInfra},
		{"deploy/app.service", model.LangInfra},
		{"infra/main.tf", model.LangInfra},
		{"Dockerfile", model.LangShellCI},
		{".github/workflows/ci.yml", model.LangShellCI},
		{"scripts/run.sh", model.LangShellCI},
		{"pb_hooks/main.pb.js", model.LangBaaSDB},
		{"prisma/schema.prisma", model.LangBaaSDB},
		{"migrations/001.sql", model.LangBaaSDB},
		{"src/App.vue", model.LangJSTS},
		{"src/page.html", model.LangJSTS},
		{"cmd/main.go", model.LangGo},
		{"ml/train.py", model.LangPython},
		{"src/lib.rs", model.LangRust},
		{"app/index.php", model.LangPHP},
		{"src/Main.java", model.LangJVM},
		{"Controllers/Api.cs", model.LangDotNet},
		{"app/model.rb", model.LangRuby},
		{"native/core.cpp", model.LangCPP},
		{"docs/readme.md", model.LangUniversal},
	}
	for _, tc := range tests {
		if got := DetectLanguage(tc.path); got != tc.want {
			t.Errorf("DetectLanguage(%q) = %q, want %q", tc.path, got, tc.want)
		}
	}
}

func TestWalkSingleFileIgnoreOnlyFilesAndSymlink(t *testing.T) {
	root := t.TempDir()
	mustWrite := func(rel string, data []byte) string {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	singleFile := mustWrite("src/main.go", []byte("package main\n"))
	mustWrite("src/skip.go", []byte("package main\n"))
	mustWrite("ignored_dir/a.go", []byte("package ig\n"))
	mustWrite(".git/HEAD", []byte("ref: refs/heads/main\n"))
	mustWrite("dist/bundle.js", []byte("console.log(1);//# sourceMappingURL=bundle.js.map"))
	mustWrite("dist/ignore.txt", []byte("nope"))
	_ = os.Symlink(singleFile, filepath.Join(root, "src/link.go"))

	// Single file mode with default MaxFileBytes (0).
	singleEntries, err := Walk(singleFile, WalkOptions{ReadContent: true})
	if err != nil || len(singleEntries) != 1 || singleEntries[0].RelPath != "main.go" {
		t.Fatalf("single file Walk unexpected result: entries=%+v err=%v", singleEntries, err)
	}

	// IgnorePaths + OnlyFiles + IncludeBuild=true reading dist JS.
	entries, err := Walk(root, WalkOptions{
		ReadContent:  true,
		IncludeBuild: true,
		IgnorePaths:  []string{"ignored_dir/**", "src/skip.go"},
		OnlyFiles:    map[string]bool{"src/main.go": true},
	})
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]FileEntry{}
	for _, e := range entries {
		seen[e.RelPath] = e
	}
	if _, ok := seen["src/main.go"]; !ok {
		t.Errorf("expected src/main.go in results")
	}
	if _, ok := seen["src/skip.go"]; ok {
		t.Errorf("src/skip.go should be ignored")
	}
	if _, ok := seen["ignored_dir/a.go"]; ok {
		t.Errorf("ignored_dir/a.go should be ignored")
	}
	if _, ok := seen[".git/HEAD"]; ok {
		t.Errorf(".git should always be skipped")
	}
	if _, ok := seen["src/link.go"]; ok {
		t.Errorf("symlink should be skipped")
	}
	if e, ok := seen["dist/bundle.js"]; !ok || len(e.Content) == 0 || !e.IsBuildOut {
		t.Errorf("dist/bundle.js should be read with IsBuildOut=true, got %+v", e)
	}
	if _, ok := seen["dist/ignore.txt"]; ok {
		t.Errorf("dist/ignore.txt should be skipped by walkBuildOutput")
	}

	// IncludeBuild=false skips dist completely.
	noBuild, err := Walk(root, WalkOptions{IncludeBuild: false, IgnorePaths: []string{"ignored_dir/**"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range noBuild {
		if e.RelPath == "dist/bundle.js" {
			t.Errorf("dist/bundle.js should be skipped when IncludeBuild=false")
		}
	}
}

func TestIsBinaryBytes(t *testing.T) {
	if IsBinaryBytes(nil) {
		t.Errorf("nil should not be binary")
	}
	data := make([]byte, 600)
	for i := range data {
		data[i] = 'a'
	}
	data[550] = 0
	if IsBinaryBytes(data) {
		t.Errorf("NUL byte past 512 should not trigger binary detection")
	}
	data[100] = 0
	if !IsBinaryBytes(data) {
		t.Errorf("NUL byte within first 512 should trigger binary detection")
	}
}

