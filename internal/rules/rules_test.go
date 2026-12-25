package rules

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/lustresense/secopt/internal/config"
	"github.com/lustresense/secopt/internal/model"
	"github.com/lustresense/secopt/internal/walker"
)

func TestAllRulesCompileAndCount(t *testing.T) {
	metas := AllRuleMetas()
	// 30 SAST + 14 CRY + 10 SEC + 12 JS + 8 GO + 7 PY + 6 RS + 6 PHP + 6 JVM + 5 NET + 5 RB + 5 CPP + 8 DB + 6 XFILE = 128
	if len(metas) != 128 {
		t.Fatalf("expected 128 rules in internal/rules, got %d", len(metas))
	}
	seen := map[string]bool{}
	for _, m := range metas {
		if m.ID == "" || m.Title == "" || m.Remediation == "" || m.Severity == "" {
			t.Errorf("incomplete rule metadata: %+v", m)
		}
		if seen[m.ID] {
			t.Errorf("duplicate rule ID: %s", m.ID)
		}
		seen[m.ID] = true
	}
}

func scanIDs(t *testing.T, relPath, content string) []string {
	t.Helper()
	reg := DefaultRegistry()
	cfg := config.Default()
	cfg.IncludeTests = true
	findings := reg.ScanSnippet(relPath, []byte(content), cfg)
	ids := make([]string, 0, len(findings))
	for _, f := range findings {
		ids = append(ids, f.RuleID)
	}
	return ids
}

func TestPositiveAndNegativeMatrix(t *testing.T) {
	// Split sensitive markers so self-scan never flags this test fixture.
	pemHeader := "-----BEGIN " + "RSA PRIVATE KEY-----"
	awsKey := "AKIA" + "1234567890ABCDEF"
	shellBin := `"ba` + `sh"`

	cases := []struct {
		name        string
		path        string
		content     string
		wantHit     []string
		wantNoHit   []string
	}{
		{
			name:    "gha_injection_pos",
			path:    ".github/workflows/ci.yml",
			content: "steps:\n  - name: hi\n    run: |\n      echo ${{ github.event.issue.title }}\n",
			wantHit: []string{"SAST-001"},
		},
		{
			name:      "gha_secrets_safe",
			path:      ".github/workflows/ci.yml",
			content:   "steps:\n  - name: hi\n    run: |\n      echo ${{ secrets.API_KEY }}\n",
			wantNoHit: []string{"SAST-001"},
		},
		{
			name:      "js_xss_and_exec_pos",
			path:      "src/app.tsx",
			content:   "import cp from 'child_process';\ncp.exec(`ls ${dir}`);\nel.innerHTML = userInput;\n<div dangerouslySetInnerHTML={{ __html: x }} />\n",
			wantHit:   []string{"SAST-002", "SAST-005", "SAST-007"},
		},
		{
			name:      "js_safe_clearing_and_comments",
			path:      "src/safe.ts",
			content:   "// el.innerHTML = evil;\nel.innerHTML = \"\";\nconst r = /a/.exec(str);\n",
			wantNoHit: []string{"SAST-002", "SAST-007"},
		},
		{
			name:    "js_sri_and_frameworks",
			path:    "src/Page.astro",
			content: `<script src="https://cdn.example.com/lib.js"></script>` + "\n<div v-html=\"raw\"></div>\n",
			wantHit: []string{"SAST-010", "JS-001"},
		},
		{
			name:      "js_sri_turnstile_safe",
			path:      "src/Login.astro",
			content:   `<script src="https://challenges.cloudflare.com/turnstile/v0/api.js"></script>` + "\n",
			wantNoHit: []string{"SAST-010"},
		},
		{
			name:    "python_deser_and_yaml_torch",
			path:    "ml/load.py",
			content: "import pickle, yaml, torch, subprocess\nx = pickle.loads(b)\ny = yaml.load(txt)\nz = torch.load('m.pt')\nsubprocess.run(cmd, shell=True)\n",
			wantHit: []string{"SAST-011", "SAST-017", "SAST-019", "SAST-022"},
		},
		{
			name:      "python_safe_yaml_torch_pytorch_eval",
			path:      "ml/safe.py",
			content:   "import yaml, torch\ny = yaml.load(txt, Loader=yaml.SafeLoader)\nz = torch.load('m.pt', weights_only=True)\nmodel.eval()\n",
			wantNoHit: []string{"SAST-004", "SAST-019", "SAST-022"},
		},
		{
			name:    "python_django_fastapi_zipslip",
			path:    "api/views.py",
			content: "DEBUG = True\n@csrf_exempt\ndef v(req):\n  tar.extractall('/tmp')\n  return tempfile.mktemp()\n",
			wantHit: []string{"PY-002", "PY-003", "PY-005", "PY-006"},
		},
		{
			name:    "crypto_and_secrets_pos",
			path:    "auth/crypto.js",
			content: "const k = '" + awsKey + "';\n// key\n" + pemHeader + "\nconst ok = sig === expected;\nconst iv = Buffer.alloc(12);\nconst s = process.env.JWT_SECRET || 'dev';\n",
			wantHit: []string{"SEC-001", "SEC-002", "CRY-001", "CRY-004", "CRY-007"},
		},
		{
			name:    "crypto_safe_neg",
			path:    "auth/safe.js",
			content: "const ok = crypto.timingSafeEqual(a, b);\nif (sig === '') return false;\n",
			wantNoHit: []string{"CRY-001"},
		},
		{
			name:    "go_ast_pos",
			path:    "server/main.go",
			content: "package main\nimport (\n\"crypto/tls\"\n\"database/sql\"\n\"fmt\"\n\"math/rand\"\n\"net/http\"\n\"os/exec\"\n)\nfunc f(db *sql.DB, arg string) {\n _ = exec.Command(" + shellBin + ", \"-c\", arg)\n _, _ = db.Query(fmt.Sprintf(\"SELECT * FROM u WHERE id=%s\", arg))\n _ = &tls.Config{InsecureSkipVerify: true}\n _ = &http.Server{Addr: \":8080\"}\n token := rand.Intn(100)\n _ = token\n}\n",
			wantHit: []string{"GO-001", "GO-002", "GO-004", "GO-005", "GO-006"},
		},
		{
			name:      "go_ast_safe",
			path:      "server/safe.go",
			content:   "package main\nimport (\n\"crypto/subtle\"\n\"crypto/tls\"\n\"database/sql\"\n\"net/http\"\n\"time\"\n)\nfunc f(db *sql.DB, id string, sig, mac []byte) bool {\n _, _ = db.Query(\"SELECT * FROM u WHERE id = ?\", id)\n _ = &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: false}\n _ = &http.Server{Addr: \":8080\", ReadHeaderTimeout: time.Second, ReadTimeout: time.Second, WriteTimeout: time.Second}\n return subtle.ConstantTimeCompare(sig, mac) == 1\n}\n",
			wantNoHit: []string{"GO-001", "GO-002", "GO-004", "GO-005", "GO-006", "GO-007"},
		},
		{
			name:    "rust_pos",
			path:    "src/main.rs",
			content: "use axum::Router;\nfn f(u: &str) {\n unsafe { let _x = 1; }\n let _c = reqwest::Client::builder().danger_accept_invalid_certs(true);\n let _q = sqlx::query(&format!(\"SELECT {}\", u));\n let _v = u.parse::<i32>().unwrap();\n let _r = SmallRng::seed_from_u64(42);\n}\n",
			wantHit: []string{"RS-001", "RS-003", "RS-004", "RS-005", "RS-006"},
		},
		{
			name:    "php_pos",
			path:    "app/ctrl.php",
			content: "<?php\n$o = unserialize($_POST['data']);\nsystem('ls ' . $dir);\ninclude($_GET['p']);\necho $_GET['q'];\nif ($password == $hash) {}\n",
			wantHit: []string{"PHP-001", "PHP-002", "PHP-003", "PHP-004", "PHP-006"},
		},
		{
			name:    "jvm_pos",
			path:    "src/App.java",
			content: "new ObjectInputStream(in).readObject();\nRuntime.getRuntime().exec(cmd);\nDocumentBuilderFactory.newInstance();\nhttp.csrf().disable();\n",
			wantHit: []string{"JVM-001", "JVM-002", "JVM-003", "JVM-004"},
		},
		{
			name:    "dotnet_pos",
			path:    "Controllers/Home.cs",
			content: "var bf = new BinaryFormatter();\nnew SqlCommand(\"SELECT * FROM t WHERE a=\" + x);\n@Html.Raw(user)\n[HttpPost]\npublic void Save() {}\n",
			wantHit: []string{"NET-001", "NET-002", "NET-004"},
		},
		{
			name:    "ruby_pos",
			path:    "app/ctrl.rb",
			content: "Marshal.load(data)\nsystem(\"ls #{arg}\")\nUser.where(\"name = '#{n}'\")\nparams.permit!\nuser.bio.html_safe\n",
			wantHit: []string{"RB-001", "RB-002", "RB-003", "RB-004", "RB-005"},
		},
		{
			name:    "cpp_pos",
			path:    "src/mem.c",
			content: "strcpy(dst, src);\nprintf(userMsg);\nsystem(cmd);\nchar *p = mktemp(tpl);\nvoid *m = malloc(a * b);\n",
			wantHit: []string{"CPP-001", "CPP-002", "CPP-003", "CPP-004", "CPP-005"},
		},
		{
			name:    "baas_db_pos",
			path:    "pb_hooks/main.pb.js",
			content: "const ip = e.realIP();\nconst f = { type: 'file', mimeTypes: ['image/svg+xml'] };\ncreateRule: ''\n$app.store().get('rate');\nALTER TABLE x DISABLE ROW LEVEL SECURITY;\nprisma.$queryRawUnsafe(`SELECT ${x}`);\n",
			wantHit: []string{"DB-001", "DB-002", "DB-003", "DB-004", "DB-007", "DB-008"},
		},
		{
			name:    "js_build_hygiene_pos",
			path:    "astro.config.mjs",
			content: "export default { vite: { build: { sourcemap: true } } };\n",
			wantHit: []string{"JS-010"},
		},
		{
			name:    "js_web_reliability_pos",
			path:    "src/canvas.ts",
			content: "localStorage.setItem('admin_token', tok);\nconst ctx = c.getContext('2d', { willReadFrequently: true });\nconst f = audio.createBiquadFilter();\nfetch('/api/x');\n",
			wantHit: []string{"JS-004", "JS-007", "JS-008", "JS-009"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ids := scanIDs(t, tc.path, tc.content)
			for _, w := range tc.wantHit {
				if !slices.Contains(ids, w) {
					t.Errorf("expected rule %s in %v", w, ids)
				}
			}
			for _, nw := range tc.wantNoHit {
				if slices.Contains(ids, nw) {
					t.Errorf("did NOT expect rule %s in %v", nw, ids)
				}
			}
		})
	}
}

func TestTestFileDowngradeExceptSEC001(t *testing.T) {
	reg := DefaultRegistry()
	cfg := config.Default()
	cfg.IncludeTests = false
	pemHeader := "-----BEGIN " + "OPENSSH PRIVATE KEY-----"
	entry := walker.FileEntry{
		RelPath:    "src/auth_test.go",
		Base:       "auth_test.go",
		Ext:        ".go",
		Language:   model.LangGo,
		IsTestFile: true,
		Content:    []byte("package auth\nconst k = `" + pemHeader + "`\nconst x = `InsecureSkipVerify: true`\n"),
	}
	sc := NewScanContext("", nil, cfg, []walker.FileEntry{entry}, false)
	sc.SnippetMode = true
	findings := reg.Scan(sc, []walker.FileEntry{entry})
	for _, f := range findings {
		if f.RuleID == "SEC-001" && f.Severity != model.SevCritical {
			t.Errorf("SEC-001 must stay critical in test files, got %s", f.Severity)
		}
		if f.RuleID == "SAST-025" && f.Severity != model.SevInfo {
			t.Errorf("SAST-025 should downgrade to info in test files, got %s", f.Severity)
		}
	}
}

func TestCustomRuleExecution(t *testing.T) {
	cfg := config.Default()
	cfg.CustomRules = []config.CustomRule{
		{
			ID:          "ORG-001",
			Title:       "No primary read",
			Languages:   []string{"go"},
			Pattern:     `db\.primary\.query\(`,
			Severity:    "high",
			Message:     "Use replica",
			Remediation: "Switch to db.replica",
		},
	}
	if err := cfg.ValidateAndCompile(); err != nil {
		t.Fatal(err)
	}
	entry := walker.FileEntry{
		RelPath:  "svc/read.go",
		Base:     "read.go",
		Ext:      ".go",
		Language: model.LangGo,
		Content:  []byte("package svc\nfunc r(){ db.primary.query(\"x\") }\n"),
	}
	sc := NewScanContext("", nil, cfg, []walker.FileEntry{entry}, false)
	sc.SnippetMode = true
	findings := DefaultRegistry().Scan(sc, []walker.FileEntry{entry})
	found := false
	for _, f := range findings {
		if f.RuleID == "ORG-001" && strings.Contains(f.Message, "replica") {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected custom rule ORG-001 hit, got %+v", findings)
	}
}

func TestSourceMapInBuildOutput(t *testing.T) {
	entry := walker.FileEntry{
		RelPath:    "dist/assets/index.js.map",
		Base:       "index.js.map",
		Ext:        ".map",
		Language:   model.LangUniversal,
		IsBuildOut: true,
	}
	sc := NewScanContext("", nil, config.Default(), []walker.FileEntry{entry}, false)
	sc.SnippetMode = true
	findings := DefaultRegistry().Scan(sc, []walker.FileEntry{entry})
	if len(findings) != 1 || findings[0].RuleID != "JS-011" {
		t.Fatalf("expected JS-011 on leaked .map file, got %+v", findings)
	}
}

func TestScanParityWithSequential(t *testing.T) {
	reg := DefaultRegistry()
	cfg := config.Default()
	entries := []walker.FileEntry{
		{
			RelPath:  "src/app.ts",
			Base:     "app.ts",
			Ext:      ".ts",
			Language: model.LangJSTS,
			Content:  []byte("import cp from 'child_process';\ncp.exec(`ls ${dir}`);\nel.innerHTML = userInput;\nconst ok = sig === expected;\n"),
		},
		{
			RelPath:  "server/main.go",
			Base:     "main.go",
			Ext:      ".go",
			Language: model.LangGo,
			Content:  []byte("package main\nimport (\"crypto/tls\"; \"net/http\")\nfunc f() {\n _ = &tls.Config{InsecureSkipVerify: true}\n _ = &http.Server{Addr: \":8080\"}\n}\n"),
		},
		{
			RelPath:  "ml/load.py",
			Base:     "load.py",
			Ext:      ".py",
			Language: model.LangPython,
			Content:  []byte("import pickle, yaml\nx = pickle.loads(b)\ny = yaml.load(txt)\nDEBUG = True\n"),
		},
		{
			RelPath:  "pb_hooks/main.pb.js",
			Base:     "main.pb.js",
			Ext:      ".js",
			Language: model.LangBaaSDB,
			Content:  []byte("const ip = e.realIP();\ncreateRule: ''\nel.innerHTML = userInput;\n"),
		},
		{
			RelPath:  "src/mem.c",
			Base:     "mem.c",
			Ext:      ".c",
			Language: model.LangCPP,
			Content:  []byte("strcpy(dst, src);\nprintf(userMsg);\n"),
		},
		{
			RelPath:    "dist/assets/index.js.map",
			Base:       "index.js.map",
			Ext:        ".map",
			Language:   model.LangUniversal,
			IsBuildOut: true,
		},
		{
			RelPath:  "docs/notes.txt",
			Base:     "notes.txt",
			Ext:      ".txt",
			Language: model.LangUniversal,
			Content:  []byte("just plain notes\n"),
		},
	}

	sc := NewScanContext("", nil, cfg, entries, false)
	sc.SnippetMode = true

	got := reg.Scan(sc, entries)

	// Reference naive sequential scan over every rule in reg.rules.
	var wantRaw []model.Finding
	for _, file := range entries {
		var stripped []string
		if !file.IsBinary && !file.IsTooLarge && len(file.Content) > 0 {
			stripped = StripMultilineComments(SplitLines(file.Content), file.Language)
		}
		for _, rule := range reg.rules {
			meta := rule.Meta()
			if !reg.ruleEnabled(sc, meta.ID) {
				continue
			}
			if !matchesRuleLanguage(meta.Languages, file.Language) {
				continue
			}
			if file.IsBuildOut && meta.ID != "JS-011" && meta.ID != "JS-012" {
				continue
			}
			var hits []model.Finding
			if lr, ok := rule.(lineRule); ok && stripped != nil {
				hits = lr.check(sc, file, stripped)
			} else {
				hits = rule.Check(sc, file)
			}
			for _, f := range hits {
				f.Severity = sc.Config.EffectiveSeverity(f.RuleID, f.Severity)
				f.IsTestFile = file.IsTestFile
				if file.IsTestFile && !sc.Config.IncludeTests && f.RuleID != "SEC-001" && !strings.HasPrefix(f.RuleID, "GATE-TMP-") {
					f.Severity = model.SevInfo
				}
				wantRaw = append(wantRaw, f)
			}
		}
	}
	want := model.DeduplicateAndSort(wantRaw)

	if len(got) != len(want) {
		t.Fatalf("parity mismatch: got %d findings, want %d", len(got), len(want))
	}
	for i := range want {
		if got[i].Fingerprint != want[i].Fingerprint || got[i].Severity != want[i].Severity {
			t.Fatalf("finding[%d] mismatch: got %+v, want %+v", i, got[i], want[i])
		}
	}

	// Verify deterministic ordering across repeated runs.
	for run := 0; run < 5; run++ {
		again := reg.Scan(sc, entries)
		if len(again) != len(got) {
			t.Fatalf("run %d length mismatch: %d vs %d", run, len(again), len(got))
		}
		for i := range got {
			if again[i].Fingerprint != got[i].Fingerprint {
				t.Fatalf("run %d order mismatch at %d", run, i)
			}
		}
	}
}

func makeBenchEntries() []walker.FileEntry {
	templates := []struct {
		rel  string
		lang model.Language
		body string
	}{
		{"src/app_%d.ts", model.LangJSTS, "export function render(user: string) {\n  el.innerHTML = user;\n  return fetch('/api/items');\n}\n"},
		{"srv/handler_%d.go", model.LangGo, "package srv\nimport \"net/http\"\nfunc H(w http.ResponseWriter, r *http.Request) {\n  _ = &http.Server{Addr: \":8080\"}\n}\n"},
		{"ml/infer_%d.py", model.LangPython, "import yaml\ndef load(s):\n    return yaml.load(s, Loader=yaml.SafeLoader)\n"},
		{"rs/lib_%d.rs", model.LangRust, "pub fn add(a: i32, b: i32) -> i32 { a + b }\n"},
		{"cpp/util_%d.cpp", model.LangCPP, "int sum(int a, int b) { return a + b; }\n"},
	}
	entries := make([]walker.FileEntry, 0, 100)
	for i := 0; i < 20; i++ {
		for _, tpl := range templates {
			rel := strings.ReplaceAll(tpl.rel, "%d", string(rune('a'+i)))
			body := []byte(strings.Repeat(tpl.body, 4))
			entries = append(entries, walker.FileEntry{
				RelPath:  rel,
				Base:     rel,
				Language: tpl.lang,
				Size:     int64(len(body)),
				Content:  body,
			})
		}
	}
	return entries
}

func BenchmarkScanDir(b *testing.B) {
	reg := DefaultRegistry()
	cfg := config.Default()
	entries := makeBenchEntries()
	sc := NewScanContext("", nil, cfg, entries, false)
	sc.SnippetMode = true
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = reg.Scan(sc, entries)
	}
}

func BenchmarkScanSnippet(b *testing.B) {
	reg := DefaultRegistry()
	cfg := config.Default()
	content := []byte("import cp from 'child_process';\ncp.exec(`ls ${dir}`);\nel.innerHTML = userInput;\nconst ok = sig === expected;\n")
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = reg.ScanSnippet("src/app.ts", content, cfg)
	}
}

func TestRegistryCustomRulesGitTrackedAndGoASTExtras(t *testing.T) {
	reg := DefaultRegistry()
	if len(reg.Rules()) != 122 {
		t.Fatalf("expected 122 file rules in registry, got %d", len(reg.Rules()))
	}

	// Custom RE2 rule with match & exclude pattern.
	cfg := config.Default()
	cfg.CustomRules = []config.CustomRule{
		{
			ID:              "ORG-001",
			Title:           "Disallow foo()",
			Languages:       []string{"go"},
			PathGlobs:       []string{"**/*.go"},
			Pattern:         `foo\(`,
			ExcludePattern:  `// allowed`,
			Severity:        "high",
			Message:         "Do not call foo()",
			Remediation:     "Use bar()",
			Compiled:        regexp.MustCompile(`foo\(`),
			CompiledExclude: regexp.MustCompile(`// allowed`),
		},
	}
	entries := []walker.FileEntry{
		{
			RelPath:  "pkg/a.go",
			Base:     "a.go",
			Ext:      ".go",
			Language: model.LangGo,
			Content: []byte(`package pkg
import (
	"html/template"
	"net/http"
	"os"
	"path/filepath"
	"strings"
)
func handler(w http.ResponseWriter, r *http.Request) {
	foo(1)
	foo(2) // allowed
	_ = template.HTML(r.FormValue("x"))
	_ = template.JS(r.FormValue("y"))
	if strings.EqualFold(r.Header.Get("X-HMAC-Token"), "secret") {}
	data, _ := os.ReadFile(filepath.Join("/tmp", r.URL.Query().Get("f")))
	_, _ = w.Write(data)
}
`),
		},
	}
	sc := NewScanContext("", nil, cfg, entries, false)
	findings := reg.Scan(sc, entries)
	var sawOrg, sawGOAST bool
	for _, f := range findings {
		if f.RuleID == "ORG-001" {
			sawOrg = true
		}
		if strings.HasPrefix(f.RuleID, "GO-") {
			sawGOAST = true
		}
	}
	if !sawOrg {
		t.Errorf("expected ORG-001 custom rule hit in %+v", findings)
	}
	if !sawGOAST {
		t.Errorf("expected Go AST finding in %+v", findings)
	}

	// Shannon entropy check.
	if shannonEntropy("") != 0 {
		t.Errorf("expected 0 entropy for empty string")
	}
	if shannonEntropy("a9B!zQ2#mN8$kL4%pR6&") < 3.5 {
		t.Errorf("expected high entropy for random-looking token")
	}

	// listGitTracked & checkGitTrackedFiles detect tracked .env and .exe.
	repo := t.TempDir()
	git := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", repo}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
	}
	git("init", "-q")
	git("config", "user.email", "t@lustresense.me")
	git("config", "user.name", "T")
	_ = os.WriteFile(filepath.Join(repo, ".env"), []byte("APP_ENV=prod\n"), 0o600)
	_ = os.WriteFile(filepath.Join(repo, "tool.exe"), []byte("MZ"), 0o600)
	git("add", ".env", "tool.exe")
	git("commit", "-q", "-m", "init")

	gitSC := NewScanContext(repo, nil, config.Default(), nil, true)
	trackedHits := checkGitTrackedFiles(gitSC)
	if len(trackedHits) < 2 {
		t.Fatalf("expected tracked .env and .exe findings, got %+v", trackedHits)
	}

	// Exercise BaaS/DB, JS/TS, crypto, and secret rule packs with deterministic fixtures.
	polyEntries := []walker.FileEntry{
		{
			RelPath: "pb_migrations/001.js", Base: "001.js", Ext: ".js", Language: model.LangBaaSDB,
			Content: []byte("collection.listRule = '';\ncollection.viewRule = \"\";\ndb.query(`SELECT * FROM u WHERE id=${id}`);\n"),
		},
		{
			RelPath: "supabase/schema.sql", Base: "schema.sql", Ext: ".sql", Language: model.LangBaaSDB,
			Content: []byte("CREATE TABLE secrets (id int, val text);\nCREATE POLICY open_all ON secrets FOR SELECT USING (true);\n"),
		},
		{
			RelPath: "src/app.tsx", Base: "app.tsx", Ext: ".tsx", Language: model.LangJSTS,
			Content: []byte("const h = <div dangerouslySetInnerHTML={{__html: userHtml}} />;\nwindow.location = nextUrl;\nconst tok = localStorage.setItem('auth_token', t);\n"),
		},
		{
			RelPath: "src/crypto.js", Base: "crypto.js", Ext: ".js", Language: model.LangJSTS,
			Content: []byte("const c = crypto.createCipheriv('des-ede3-cbc', key, Buffer.alloc(8));\nconst h = crypto.createHash('md5').update(pw).digest('hex');\nconst r = Math.random().toString(36);\n"),
		},
		{
			RelPath: ".github/workflows/bad.yml", Base: "bad.yml", Ext: ".yml", Language: model.LangShellCI,
			Content: []byte("steps:\n  - uses: actions/checkout@v4\n  - run: curl -fsSL https://example.com/releases/latest/download/x.tar.gz | sh\n"),
		},
		{
			RelPath: "src/sec.ts", Base: "sec.ts", Ext: ".ts", Language: model.LangJSTS,
			Content: []byte("const s = 'ghp_' + '0123456789abcdef0123456789abcdef0123';\nconst url = 'http://api.example.com/webhook';\n"),
		},
		{
			RelPath: "dist/bundle.js.map", Base: "bundle.js.map", Ext: ".map", Language: model.LangJSTS, IsBuildOut: true,
			Content: []byte("{}"),
		},
		{
			RelPath: "public/robots.txt", Base: "robots.txt", Ext: ".txt", Language: model.LangInfra, IsBuildOut: true,
			Content: []byte("User-agent: *\nAllow: /\n"),
		},
	}
	polySC := NewScanContext("", nil, config.Default(), polyEntries, false)
	polyHits := reg.Scan(polySC, polyEntries)
	if len(polyHits) < 6 {
		t.Fatalf("expected >= 6 polyglot findings, got %d: %+v", len(polyHits), polyHits)
	}

	// Verify context cancellation terminates ScanWithContext safely without panic.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_ = reg.ScanWithContext(ctx, polySC, polyEntries)

	// Verify lineRule.Check directly on empty/non-empty files.
	for _, r := range reg.Rules() {
		if lr, ok := r.(lineRule); ok {
			_ = lr.Check(polySC, walker.FileEntry{RelPath: "x.js", Language: model.LangJSTS, Content: []byte("eval(x)\n")})
			_ = lr.Check(polySC, walker.FileEntry{RelPath: "empty.js", IsBinary: true})
			break
		}
	}

	// Exercise remaining language packs (Python, Rust, PHP, JVM, .NET, Ruby, C/C++).
	moreEntries := []walker.FileEntry{
		{RelPath: "app.py", Base: "app.py", Ext: ".py", Language: model.LangPython, Content: []byte("DEBUG = True\nmodel = torch.load('m.pt')\ndata = pickle.loads(raw)\nos.system('ls ' + x)\n")},
		{RelPath: "lib.rs", Base: "lib.rs", Ext: ".rs", Language: model.LangRust, Content: []byte("pub fn f() { unsafe { let _ = 1; } }\nlet _ = Command::new(\"sh\").arg(\"-c\").arg(cmd);\n")},
		{RelPath: "index.php", Base: "index.php", Ext: ".php", Language: model.LangPHP, Content: []byte("<?php\n$x = unserialize($_POST['d']);\ninclude($_GET['p']);\n")},
		{RelPath: "Main.java", Base: "Main.java", Ext: ".java", Language: model.LangJVM, Content: []byte("ObjectInputStream ois = new ObjectInputStream(in);\nRuntime.getRuntime().exec(cmd);\n")},
		{RelPath: "Prog.cs", Base: "Prog.cs", Ext: ".cs", Language: model.LangDotNet, Content: []byte("var bf = new BinaryFormatter();\n")},
		{RelPath: "app.rb", Base: "app.rb", Ext: ".rb", Language: model.LangRuby, Content: []byte("obj = Marshal.load(data)\nsystem(user_cmd)\n")},
		{RelPath: "buf.c", Base: "buf.c", Ext: ".c", Language: model.LangCPP, Content: []byte("strcpy(dst, src);\nsystem(cmd);\n")},
	}
	moreSC := NewScanContext("", nil, config.Default(), moreEntries, false)
	moreHits := reg.Scan(moreSC, moreEntries)
	if len(moreHits) < 7 {
		t.Fatalf("expected >= 7 polyglot hits across py/rs/php/jvm/net/rb/cpp, got %d", len(moreHits))
	}

	// Exercise BaaS/DB rules (DB-001..008) and CRY-006/007.
	dbEntries := []walker.FileEntry{
		{
			RelPath: "pb_hooks/main.pb.js", Base: "main.pb.js", Ext: ".js", Language: model.LangBaaSDB,
			Content: []byte("const ip = e.realIP();\nconst st = $app.store();\nst.set('rl_' + ip, 1);\n"),
		},
		{
			RelPath: "pb_migrations/002_fields.js", Base: "002_fields.js", Ext: ".js", Language: model.LangBaaSDB,
			Content: []byte("createRule = \"\";\nconst f = { type: 'file', mimeTypes: ['image/svg+xml'] };\nconst arr = { name: 'tags', type: 'json' };\nCREATE TABLE items (id INT, sort_order INT);\n"),
		},
		{
			RelPath: "src/client.ts", Base: "client.ts", Ext: ".ts", Language: model.LangJSTS,
			Content: []byte("const k = process.env.SUPABASE_SERVICE_ROLE_KEY;\nconst rows = await prisma.$queryRawUnsafe(`SELECT * FROM u WHERE id=${id}`);\nconst claims = jwt.decode(tok);\nconst secret = process.env.JWT_SECRET || 'fallback-dev-secret';\n"),
		},
	}
	dbSC := NewScanContext("", nil, config.Default(), dbEntries, false)
	dbHits := reg.Scan(dbSC, dbEntries)
	if len(dbHits) < 5 {
		t.Fatalf("expected >= 5 BaaS/DB & crypto findings, got %d: %+v", len(dbHits), dbHits)
	}

	// Exercise additional JS/TS and crypto patterns (fixed nonce, weak hash-as-mac, CORS wildcard+creds, cookie flags, open redirect).
	webEntries := []walker.FileEntry{
		{
			RelPath: "src/web.ts", Base: "web.ts", Ext: ".ts", Language: model.LangJSTS,
			Content: []byte("const iv = Buffer.alloc(12, 0);\nconst cipher = crypto.createCipheriv('aes-256-gcm', key, iv);\nconst mac = crypto.createHash('sha256').update(secret + payload).digest('hex');\nres.setHeader('Access-Control-Allow-Origin', '*');\nres.setHeader('Access-Control-Allow-Credentials', 'true');\nres.redirect(req.query.next);\ndocument.cookie = 'sid=' + tok;\n"),
		},
	}
	webSC := NewScanContext("", nil, config.Default(), webEntries, false)
	if hits := reg.Scan(webSC, webEntries); len(hits) < 3 {
		t.Fatalf("expected >= 3 web/crypto findings, got %d: %+v", len(hits), hits)
	}
}

