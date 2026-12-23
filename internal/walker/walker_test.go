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
