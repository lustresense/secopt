package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lustresense/secopt/internal/model"
)

func runCLI(args ...string) (int, string, string) {
	var stdout, stderr bytes.Buffer
	code := run(args, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func TestVersionHelpAndErrors(t *testing.T) {
	code, out, errOut := runCLI("version")
	if code != model.ExitOK {
		t.Fatalf("version exit=%d stderr=%s", code, errOut)
	}
	if !strings.Contains(out, model.BinaryName) || !strings.Contains(out, model.ToolVersion) {
		t.Errorf("unexpected version output: %q", out)
	}

	code, _, errOut = runCLI("help")
	if code != model.ExitOK {
		t.Fatalf("help exit=%d stderr=%s", code, errOut)
	}
	if !strings.Contains(errOut, "Usage:") || !strings.Contains(errOut, "init [path]") {
		t.Errorf("help missing Usage or init command: %q", errOut)
	}

	code, _, errOut = runCLI()
	if code != model.ExitOperational {
		t.Fatalf("no-args exit=%d, want %d", code, model.ExitOperational)
	}
	if !strings.Contains(errOut, "Usage:") {
		t.Errorf("expected usage on stderr when no args: %q", errOut)
	}

	code, _, errOut = runCLI("nonexistent-cmd")
	if code != model.ExitOperational {
		t.Fatalf("unknown cmd exit=%d, want %d", code, model.ExitOperational)
	}
	if !strings.Contains(errOut, "unknown subcommand") {
		t.Errorf("expected unknown subcommand message: %q", errOut)
	}

	code, _, _ = runCLI("scan", "--definitely-invalid-flag")
	if code != model.ExitOperational {
		t.Fatalf("invalid flag exit=%d, want %d", code, model.ExitOperational)
	}

	code, _, errOut = runCLI("scan", "--format", "xml", t.TempDir())
	if code != model.ExitOperational {
		t.Fatalf("unsupported format exit=%d, want %d", code, model.ExitOperational)
	}
	if !strings.Contains(errOut, "unsupported format") {
		t.Errorf("expected unsupported format message: %q", errOut)
	}
}

func TestRulesSubcommand(t *testing.T) {
	code, out, errOut := runCLI("rules")
	if code != model.ExitOK {
		t.Fatalf("rules exit=%d stderr=%s", code, errOut)
	}
	if !strings.Contains(out, "Total rules listed:") {
		t.Errorf("expected rules summary in text output: %q", out)
	}

	code, out, errOut = runCLI("rules", "--format", "json", "--category", "live")
	if code != model.ExitOK {
		t.Fatalf("rules json exit=%d stderr=%s", code, errOut)
	}
	var metas []model.RuleMeta
	if err := json.Unmarshal([]byte(out), &metas); err != nil {
		t.Fatalf("invalid rules JSON: %v\n%s", err, out)
	}
	if len(metas) == 0 {
		t.Fatalf("expected at least 1 live rule")
	}

	code, out, errOut = runCLI("rules", "--format", "md", "--search", "CAA")
	if code != model.ExitOK {
		t.Fatalf("rules md exit=%d stderr=%s", code, errOut)
	}
	if !strings.Contains(out, "| Rule ID |") || !strings.Contains(out, "LIVE-DNS-003") {
		t.Errorf("expected markdown table with LIVE-DNS-003: %q", out)
	}

	code, out, errOut = runCLI("rules", "--lang", "go")
	if code != model.ExitOK || !strings.Contains(out, "Total rules listed:") {
		t.Errorf("rules --lang go failed: code=%d err=%s", code, errOut)
	}
}

func TestInitCreatesCanonicalConfig(t *testing.T) {
	dir := t.TempDir()
	code, out, errOut := runCLI("init", dir)
	if code != model.ExitOK {
		t.Fatalf("init exit=%d stderr=%s", code, errOut)
	}
	if !strings.Contains(out, ".secopt.json") {
		t.Errorf("expected .secopt.json in stdout: %q", out)
	}
	canonical := filepath.Join(dir, ".secopt.json")
	if _, err := os.Stat(canonical); err != nil {
		t.Fatalf("expected .secopt.json to be created: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, ".security-optimize.json")); !os.IsNotExist(err) {
		t.Fatalf("init must NOT create legacy .security-optimize.json")
	}

	// Second init without --force must fail operationally.
	code, _, errOut = runCLI("init", dir)
	if code != model.ExitOperational {
		t.Fatalf("duplicate init exit=%d, want %d", code, model.ExitOperational)
	}
	if !strings.Contains(errOut, "already exists") {
		t.Errorf("expected already exists message: %q", errOut)
	}

	// With --force it overwrites cleanly.
	code, _, errOut = runCLI("init", "--force", dir)
	if code != model.ExitOK {
		t.Fatalf("init --force exit=%d stderr=%s", code, errOut)
	}
}

func TestCalibrateWriteConfigCanonical(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte("package main\nfunc main() {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := runCLI("calibrate", "--write-config", "--no-color", dir)
	if code != model.ExitOK {
		t.Fatalf("calibrate exit=%d stderr=%s", code, errOut)
	}
	if !strings.Contains(out, "Scale:") {
		t.Errorf("expected Scale in calibrate output: %q", out)
	}
	if _, err := os.Stat(filepath.Join(dir, ".secopt.json")); err != nil {
		t.Fatalf("expected calibrate --write-config to create .secopt.json: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, ".security-optimize.json")); !os.IsNotExist(err) {
		t.Fatalf("calibrate --write-config must NOT create legacy .security-optimize.json")
	}
}

func TestScanFormatsGroupedEmptyAndBaseline(t *testing.T) {
	// Empty dir -> 0 files scanned warning.
	emptyDir := t.TempDir()
	code, out, errOut := runCLI("scan", "--no-color", emptyDir)
	if code != model.ExitOK {
		t.Fatalf("empty scan exit=%d stderr=%s", code, errOut)
	}
	if !strings.Contains(out, "0 files scanned") {
		t.Errorf("expected '0 files scanned' warning, got:\n%s", out)
	}

	// Vulnerable repo for format & baseline tests.
	dir := t.TempDir()
	vulnJS := "document.getElementById('x').innerHTML = userInput;\n"
	if err := os.WriteFile(filepath.Join(dir, "app.js"), []byte(vulnJS), 0o600); err != nil {
		t.Fatal(err)
	}

	// Text format (expect non-zero exit due to finding).
	code, out, _ = runCLI("scan", "--format", "text", "--no-color", "--fail-on", "low", dir)
	if code != model.ExitFindings {
		t.Fatalf("expected ExitFindings on vulnerable js, got %d\n%s", code, out)
	}
	if strings.Contains(out, "\x1b[") {
		t.Errorf("unexpected ANSI escape in --no-color output")
	}

	// Grouped text format.
	code, out, _ = runCLI("scan", "--group-by-rule", "--no-color", "--fail-on", "low", dir)
	if code != model.ExitFindings {
		t.Fatalf("grouped scan exit=%d, want %d", code, model.ExitFindings)
	}
	if !strings.Contains(out, "(grouped)") {
		t.Errorf("expected '(grouped)' header, got:\n%s", out)
	}

	// JSON format.
	code, out, errOut = runCLI("scan", "--format", "json", "--fail-on", "none", dir)
	if code != model.ExitOK {
		t.Fatalf("json scan exit=%d stderr=%s", code, errOut)
	}
	var rep model.Report
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatalf("invalid scan JSON: %v\n%s", err, out)
	}
	if rep.Summary.Total == 0 {
		t.Fatalf("expected at least 1 finding on vulnerable js")
	}

	// SARIF format.
	code, out, errOut = runCLI("scan", "--format", "sarif", "--fail-on", "none", dir)
	if code != model.ExitOK {
		t.Fatalf("sarif scan exit=%d stderr=%s", code, errOut)
	}
	var sarif map[string]any
	if err := json.Unmarshal([]byte(out), &sarif); err != nil {
		t.Fatalf("invalid SARIF JSON: %v", err)
	}
	if sarif["version"] != "2.1.0" {
		t.Errorf("expected SARIF 2.1.0, got %v", sarif["version"])
	}

	// Markdown format + --out atomic write.
	mdOut := filepath.Join(t.TempDir(), "sub", "report.md")
	code, _, errOut = runCLI("scan", "--format", "md", "--fail-on", "none", "--out", mdOut, dir)
	if code != model.ExitOK {
		t.Fatalf("md scan --out exit=%d stderr=%s", code, errOut)
	}
	mdBytes, err := os.ReadFile(mdOut)
	if err != nil {
		t.Fatalf("expected report file written: %v", err)
	}
	if !strings.Contains(string(mdBytes), "## Executive Summary") {
		t.Errorf("invalid markdown output: %s", string(mdBytes))
	}

	// Baseline workflow: write baseline, then rescan with --baseline and verify exit 0.
	blPath := filepath.Join(t.TempDir(), ".secopt-baseline.json")
	code, _, errOut = runCLI("scan", "--write-baseline", blPath, "--verbose", "--fail-on", "low", dir)
	if code != model.ExitFindings {
		t.Fatalf("write-baseline scan exit=%d, want %d (stderr=%s)", code, model.ExitFindings, errOut)
	}
	if _, err := os.Stat(blPath); err != nil {
		t.Fatalf("expected baseline file to exist: %v", err)
	}
	code, _, errOut = runCLI("scan", "--baseline", blPath, "--verbose", "--fail-on", "low", dir)
	if code != model.ExitOK {
		t.Fatalf("baselined scan exit=%d, want %d (stderr=%s)", code, model.ExitOK, errOut)
	}
}

func TestFixDryRunHint(t *testing.T) {
	dir := t.TempDir()
	pubDir := filepath.Join(dir, "public")
	if err := os.MkdirAll(pubDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pubDir, "robots.txt"), []byte("User-agent: *\nAllow: /\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := runCLI("fix", dir)
	if code != model.ExitOK {
		t.Fatalf("fix dry-run exit=%d stderr=%s", code, errOut)
	}
	if !strings.Contains(out, "[DRY-RUN]") || !strings.Contains(out, "Run again with --apply") {
		t.Errorf("expected DRY-RUN and --apply hint, got:\n%s", out)
	}

	code, out, errOut = runCLI("fix", "--format", "json", dir)
	if code != model.ExitOK {
		t.Fatalf("fix json exit=%d stderr=%s", code, errOut)
	}
	if !strings.Contains(out, "FIX-ROBOTS") {
		t.Errorf("expected FIX-ROBOTS in json output: %s", out)
	}
}

func TestLiveSSRFAndMockServer(t *testing.T) {
	// Missing URL.
	code, _, errOut := runCLI("live")
	if code != model.ExitOperational {
		t.Fatalf("live missing url exit=%d, want %d", code, model.ExitOperational)
	}
	if !strings.Contains(errOut, "target URL is required") {
		t.Errorf("unexpected error: %q", errOut)
	}

	// SSRF rejection without --allow-private.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	code, _, errOut = runCLI("live", "--skip-dns", srv.URL)
	if code != model.ExitOperational {
		t.Fatalf("live ssrf exit=%d, want %d", code, model.ExitOperational)
	}
	if !strings.Contains(errOut, "--allow-private") {
		t.Errorf("expected --allow-private hint in SSRF error, got: %q", errOut)
	}

	// Invalid --fail-on.
	code, _, errOut = runCLI("live", "--fail-on", "bogus", srv.URL)
	if code != model.ExitOperational || !strings.Contains(errOut, "invalid --fail-on") {
		t.Errorf("expected invalid --fail-on error, got code=%d stderr=%q", code, errOut)
	}

	// With --allow-private --skip-dns --fail-on none -> exit 0.
	code, out, errOut := runCLI("live", "--allow-private", "--skip-dns", "--fail-on", "none", "--no-color", srv.URL)
	if code != model.ExitOK {
		t.Fatalf("live --allow-private exit=%d stderr=%s", code, errOut)
	}
	if !strings.Contains(out, "LIVE-HTTP-002") {
		t.Errorf("expected missing header finding LIVE-HTTP-002, got:\n%s", out)
	}
}

func TestInfraScaffoldVerifyHashAndAll(t *testing.T) {
	dir := t.TempDir()
	code, _, errOut := runCLI("infra", "--no-color", dir)
	if code != model.ExitOK {
		t.Fatalf("infra exit=%d stderr=%s", code, errOut)
	}

	scafDir := filepath.Join(t.TempDir(), "out")
	code, out, errOut := runCLI("scaffold", "--type", "robots", "--out", scafDir)
	if code != model.ExitOK {
		t.Fatalf("scaffold exit=%d stderr=%s", code, errOut)
	}
	if !strings.Contains(out, "Generated:") {
		t.Errorf("expected Generated: in scaffold output: %q", out)
	}

	// verify-hash print + mismatch + match.
	f := filepath.Join(dir, "sample.txt")
	if err := os.WriteFile(f, []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errOut = runCLI("verify-hash", f)
	if code != model.ExitOK {
		t.Fatalf("verify-hash print exit=%d stderr=%s", code, errOut)
	}
	hash := strings.Fields(out)[0]
	code, out, errOut = runCLI("verify-hash", "--sha256", hash, f)
	if code != model.ExitOK || !strings.Contains(out, "OK:") {
		t.Fatalf("verify-hash match failed: code=%d out=%q err=%q", code, out, errOut)
	}
	code, _, _ = runCLI("verify-hash", "--sha256", strings.Repeat("0", 64), f)
	if code != model.ExitFindings {
		t.Fatalf("verify-hash mismatch exit=%d, want %d", code, model.ExitFindings)
	}

	// all pipeline on clean dir.
	code, _, errOut = runCLI("all", "--no-color", dir)
	if code != model.ExitOK {
		t.Fatalf("all exit=%d stderr=%s", code, errOut)
	}
}

func TestCLIGateInitCleanAndWeakenTamper(t *testing.T) {
	dir := t.TempDir()
	// Non-git dir returns operational error.
	if code, _, _ := runCLI("gate", "--no-color", dir); code != model.ExitOperational {
		t.Fatalf("gate non-git exit=%d, want %d", code, model.ExitOperational)
	}

	gitCmd := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
	}
	gitCmd("init", "-q")
	gitCmd("config", "user.email", "ci@secopt.local")
	gitCmd("config", "user.name", "CI")
	_ = os.WriteFile(filepath.Join(dir, "README.md"), []byte("ok\n"), 0o600)
	gitCmd("add", "README.md")
	gitCmd("commit", "-q", "-m", "init")

	// secopt init + git add .secopt.json -> gate --staged MUST EXIT 0.
	if code, _, errOut := runCLI("init", dir); code != model.ExitOK {
		t.Fatalf("init failed: %d %s", code, errOut)
	}
	gitCmd("add", ".secopt.json")
	provPath := filepath.Join(t.TempDir(), "prov.json")
	if code, out, errOut := runCLI("gate", "--staged", "--provenance-out", provPath, "--no-color", dir); code != model.ExitOK {
		t.Fatalf("gate after init exit=%d, want 0\nout=%s\nstderr=%s", code, out, errOut)
	}
	if _, err := os.Stat(provPath); err != nil {
		t.Fatalf("expected provenance file written: %v", err)
	}

	// Commit clean starter config.
	gitCmd("commit", "-q", "-m", "add config")

	// Weakening disable_rules -> gate --staged MUST EXIT 3 (Tamper).
	raw, _ := os.ReadFile(filepath.Join(dir, ".secopt.json"))
	weakened := strings.Replace(string(raw), `"disable_rules": []`, `"disable_rules": ["SAST-004"]`, 1)
	_ = os.WriteFile(filepath.Join(dir, ".secopt.json"), []byte(weakened), 0o600)
	gitCmd("add", ".secopt.json")
	if code, out, _ := runCLI("gate", "--staged", "--no-color", dir); code != model.ExitTamper {
		t.Fatalf("gate weakened config exit=%d, want %d\nout=%s", code, model.ExitTamper, out)
	}

	// Full all pipeline on tampered repo returns ExitTamper.
	if code, _, _ := runCLI("all", "--no-color", dir); code != model.ExitTamper {
		t.Fatalf("all on tampered repo exit=%d, want %d", code, model.ExitTamper)
	}
}

func TestCLIHookFixApplyAndVerifyHashChecksums(t *testing.T) {
	// hook subcommand stdin/stdout roundtrip.
	origStdin := os.Stdin
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.WriteString(`{"hookEventName":"PreToolUse","toolCall":{"name":"write_file","args":{"TargetFile":"a.go","CodeContent":"package a\n"}}}`)
	_ = w.Close()
	os.Stdin = r
	code, out, errOut := runCLI("hook", "--host", "agy", "--event", "pre")
	os.Stdin = origStdin
	_ = r.Close()
	if code != model.ExitOK || !strings.Contains(out, `"decision":"allow"`) {
		t.Fatalf("hook CLI failed: code=%d out=%q err=%q", code, out, errOut)
	}

	// hook invalid --block-on returns ExitOperational.
	if code, _, _ := runCLI("hook", "--block-on", "bogus"); code != model.ExitOperational {
		t.Fatalf("hook invalid block-on exit=%d, want %d", code, model.ExitOperational)
	}

	// fix --apply moves sourcemap to .secopt-backup, then --allow-delete removes permanently.
	dir := t.TempDir()
	distDir := filepath.Join(dir, "dist")
	_ = os.MkdirAll(distDir, 0o755)
	mapPath := filepath.Join(distDir, "app.js.map")
	_ = os.WriteFile(mapPath, []byte("{}"), 0o600)
	if code, out, errOut := runCLI("fix", "--apply", "--only", "FIX-SOURCEMAP-CLEAN", dir); code != model.ExitOK || !strings.Contains(out, "backup-move") {
		t.Fatalf("fix --apply backup-move failed: code=%d out=%q err=%q", code, out, errOut)
	}
	if _, err := os.Stat(mapPath); !os.IsNotExist(err) {
		t.Fatalf("expected original sourcemap to be moved")
	}

	// Second sourcemap removed permanently with --allow-delete.
	_ = os.WriteFile(mapPath, []byte("{}"), 0o600)
	if code, out, errOut := runCLI("fix", "--apply", "--allow-delete", "--only", "FIX-SOURCEMAP-CLEAN", dir); code != model.ExitOK || !strings.Contains(out, "delete") {
		t.Fatalf("fix --apply --allow-delete failed: code=%d out=%q err=%q", code, out, errOut)
	}

	// verify-hash via checksums.txt.
	sample := filepath.Join(dir, "bin.dat")
	_ = os.WriteFile(sample, []byte("secopt-test"), 0o600)
	code, hashOut, errOut := runCLI("verify-hash", sample)
	if code != model.ExitOK {
		t.Fatalf("verify-hash hash exit=%d stderr=%s", code, errOut)
	}
	sumFile := filepath.Join(dir, "checksums.txt")
	digest := strings.Fields(hashOut)[0]
	_ = os.WriteFile(sumFile, []byte(digest+"  bin.dat\n"), 0o600)
	if code, out, errOut := runCLI("verify-hash", "--checksums", sumFile, sample); code != model.ExitOK || !strings.Contains(out, "OK:") {
		t.Fatalf("verify-hash checksums failed: code=%d out=%q err=%q", code, out, errOut)
	}
	if code, _, _ := runCLI("verify-hash"); code != model.ExitOperational {
		t.Fatalf("verify-hash missing arg exit=%d, want %d", code, model.ExitOperational)
	}

	// scaffold --force overwrites existing file cleanly.
	scafDir := t.TempDir()
	if code, _, errOut := runCLI("scaffold", "--type", "robots", "--out", scafDir); code != model.ExitOK {
		t.Fatalf("scaffold initial failed: %d %s", code, errOut)
	}
	if code, _, errOut := runCLI("scaffold", "--type", "robots", "--force", "--out", scafDir); code != model.ExitOK {
		t.Fatalf("scaffold --force failed: %d %s", code, errOut)
	}

	// splitCSV & toUpperSet edge cases.
	if got := splitCSV(" go , , js_ts "); len(got) != 2 || got[0] != "go" || got[1] != "js_ts" {
		t.Errorf("unexpected splitCSV: %v", got)
	}
	if m := toUpperSet([]string{"a", "b"}); !m["A"] || !m["B"] {
		t.Errorf("unexpected toUpperSet: %v", m)
	}

	// scan --lang --only --changed-only + applyConfigToFindings.
	scanDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(scanDir, "a.js"), []byte("const h = el.innerHTML;\nel.innerHTML = user;\n"), 0o600)
	_ = os.WriteFile(filepath.Join(scanDir, ".secopt.json"), []byte(`{"disable_rules":["SAST-001"],"severity_overrides":{"JS-001":"low"}}`), 0o600)
	if code, _, errOut := runCLI("scan", "--lang", "js_ts", "--only", "JS-001", "--fail-on", "high", "--no-color", scanDir); code != model.ExitOK {
		t.Fatalf("scan --lang/--only with override exit=%d stderr=%s", code, errOut)
	}
	if code, out, errOut := runCLI("calibrate", "--format", "json", scanDir); code != model.ExitOK || !strings.Contains(out, `"scale"`) {
		t.Fatalf("calibrate json failed: code=%d stderr=%s", code, errOut)
	}
	if code, _, _ := runCLI("scan", "--fail-on", "bogus", scanDir); code != model.ExitOperational {
		t.Fatalf("scan invalid fail-on exit=%d, want %d", code, model.ExitOperational)
	}
	if code, _, _ := runCLI("infra", "--fail-on", "bogus", scanDir); code != model.ExitOperational {
		t.Fatalf("infra invalid fail-on exit=%d, want %d", code, model.ExitOperational)
	}
	if code, _, _ := runCLI("fix", "--format", "md", scanDir); code != model.ExitOK {
		t.Fatalf("fix md exit=%d, want 0", code)
	}
}
