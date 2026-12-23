package rules

import (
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
