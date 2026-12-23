package gate

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"

	"github.com/lustresense/secopt/internal/model"
)

func TestDetectTamperSuppressions(t *testing.T) {
	// Compose markers dynamically so self-diff stays clean.
	diff := "" +
		"diff --git a/src/app.js b/src/app.js\n" +
		"+++ b/src/app.js\n" +
		"@@ -1,0 +1,4 @@\n" +
		"+// no" + "semgrep\n" +
		"+// eslint-" + "disable-next-line no-eval\n" +
		"+# trivy:" + "ignore AVD-001\n" +
		"+x = 1 // #no" + "sec\n" +
		"diff --git a/.security-optimize.json b/.security-optimize.json\n" +
		"+++ b/.security-optimize.json\n" +
		"@@ -1,0 +1,1 @@\n" +
		`+  "disable_` + `rules": ["SAST-001"]` + "\n"

	findings := DetectTamperSuppressions(diff)
	ids := make([]string, 0, len(findings))
	for _, f := range findings {
		ids = append(ids, f.RuleID)
	}
	for _, want := range []string{"GATE-TMP-001", "GATE-TMP-002", "GATE-TMP-003", "GATE-TMP-004", "GATE-TMP-005"} {
		if !slices.Contains(ids, want) {
			t.Errorf("expected %s in %v", want, ids)
		}
	}
}

func TestClassifyRiskTier(t *testing.T) {
	if got := ClassifyRiskTier([]string{"README.md", "styles/main.css"}, false); got != model.RiskLow {
		t.Errorf("expected LOW, got %s", got)
	}
	if got := ClassifyRiskTier([]string{"internal/auth/jwt.go"}, false); got != model.RiskHigh {
		t.Errorf("expected HIGH, got %s", got)
	}
	if got := ClassifyRiskTier([]string{"README.md"}, true); got != model.RiskUnknown {
		t.Errorf("expected UNKNOWN, got %s", got)
	}
}

func TestRunInTempGitRepoAndProvenance(t *testing.T) {
	dir := t.TempDir()
	git := func(args ...string) {
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v: %s", args, err, string(out))
		}
	}
	git("init")
	git("config", "user.email", "test@lustresense.me")
	git("config", "user.name", "Test")
	if err := os.WriteFile(filepath.Join(dir, "app.js"), []byte("console.log('hi')\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	git("add", "app.js")
	git("commit", "-m", "init")

	// Modify file adding a suppression marker.
	marker := "// no" + "semgrep\n"
	if err := os.WriteFile(filepath.Join(dir, "app.js"), []byte(marker+"console.log('hi')\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	res, err := Run(context.Background(), Options{Root: dir})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	if !res.Tampered || len(res.HeadSHA) != 40 {
		t.Fatalf("expected tampered=true and 40-char SHA, got %+v", res)
	}

	provPath := filepath.Join(t.TempDir(), "prov.json")
	p := Provenance{
		Schema: "lustresense.secopt.provenance.v1", ToolVersion: model.ToolVersion,
		HeadSHA: res.HeadSHA, RiskTier: res.RiskTier, ChangedFiles: res.ChangedFiles,
		Tampered: res.Tampered, Verdict: "FAIL", ExitCode: model.ExitTamper,
	}
	if err := WriteProvenance(provPath, p); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(provPath)
	if err != nil {
		t.Fatal(err)
	}
	var decoded Provenance
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.HeadSHA != res.HeadSHA || decoded.ExitCode != model.ExitTamper {
		t.Errorf("unexpected provenance JSON: %+v", decoded)
	}
}
