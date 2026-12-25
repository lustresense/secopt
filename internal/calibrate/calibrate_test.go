package calibrate

import (
	"slices"
	"testing"

	"github.com/lustresense/secopt/internal/model"
	"github.com/lustresense/secopt/internal/walker"
)

func TestCalibrateSingleVPSMonorepo(t *testing.T) {
	entries := []walker.FileEntry{
		{RelPath: "frontend/package.json", Base: "package.json", Language: model.LangJSTS, Content: []byte(`{"dependencies":{"astro":"^5.0.0","react":"^19.0.0"}}`)},
		{RelPath: "frontend/src/pages/index.astro", Base: "index.astro", Ext: ".astro", Language: model.LangJSTS},
		{RelPath: "backend/pb_hooks/main.pb.js", Base: "main.pb.js", Ext: ".js", Language: model.LangBaaSDB},
		{RelPath: "backend/pb_migrations/001.js", Base: "001.js", Ext: ".js", Language: model.LangBaaSDB},
		{RelPath: "deploy/Caddyfile", Base: "Caddyfile", Language: model.LangInfra},
		{RelPath: "deploy/app.service", Base: "app.service", Ext: ".service", Language: model.LangInfra},
		{RelPath: "deploy/cloudflared.yml", Base: "cloudflared.yml", Ext: ".yml", Language: model.LangInfra},
	}
	p := Calibrate("/repo", entries, nil)
	if !p.IsMonorepo {
		t.Errorf("expected IsMonorepo=true, modules=%+v", p.Modules)
	}
	if p.Scale != model.ScaleSingleVPS {
		t.Errorf("Scale = %q, want %q", p.Scale, model.ScaleSingleVPS)
	}
	for _, wantFW := range []string{"astro", "react", "pocketbase"} {
		if !slices.Contains(p.Frameworks, wantFW) {
			t.Errorf("missing framework %q in %v", wantFW, p.Frameworks)
		}
	}
	for _, wantInfra := range []string{"caddy", "systemd", "cloudflare-tunnel"} {
		if !slices.Contains(p.InfraStacks, wantInfra) {
			t.Errorf("missing infra %q in %v", wantInfra, p.InfraStacks)
		}
	}
	if len(p.Advice.SkipBloat) == 0 {
		t.Errorf("expected anti-overengineering SkipBloat items")
	}
}

func TestCalibrateAllEcosystems(t *testing.T) {
	cases := []struct {
		name     string
		entries  []walker.FileEntry
		wantLang model.Language
		wantFW   string
		wantScal model.ScaleProfile
	}{
		{
			name: "go_cli",
			entries: []walker.FileEntry{
				{RelPath: "go.mod", Base: "go.mod", Language: model.LangGo, Content: []byte("module example.com/cli\ngo 1.24\n")},
				{RelPath: "cmd/tool/main.go", Base: "main.go", Ext: ".go", Language: model.LangGo},
			},
			wantLang: model.LangGo,
			wantScal: model.ScaleCLITool,
		},
		{
			name: "python_ml",
			entries: []walker.FileEntry{
				{RelPath: "requirements.txt", Base: "requirements.txt", Language: model.LangPython, Content: []byte("torch==2.5.0\nnumpy\n")},
				{RelPath: "train.py", Base: "train.py", Ext: ".py", Language: model.LangPython},
			},
			wantLang: model.LangPython,
			wantFW:   "torch",
			wantScal: model.ScaleMLAI,
		},
		{
			name: "rust_api",
			entries: []walker.FileEntry{
				{RelPath: "Cargo.toml", Base: "Cargo.toml", Language: model.LangRust, Content: []byte("[dependencies]\naxum = \"0.7\"\nsqlx = \"0.8\"\n")},
				{RelPath: "src/main.rs", Base: "main.rs", Ext: ".rs", Language: model.LangRust},
			},
			wantLang: model.LangRust,
			wantFW:   "axum",
			wantScal: model.ScaleAPIBackend,
		},
		{
			name: "php_laravel",
			entries: []walker.FileEntry{
				{RelPath: "composer.json", Base: "composer.json", Language: model.LangPHP, Content: []byte(`{"require":{"laravel/framework":"^11.0"}}`)},
				{RelPath: "app/User.php", Base: "User.php", Ext: ".php", Language: model.LangPHP},
			},
			wantLang: model.LangPHP,
			wantFW:   "laravel",
			wantScal: model.ScaleAPIBackend,
		},
		{
			name: "jvm_android",
			entries: []walker.FileEntry{
				{RelPath: "build.gradle.kts", Base: "build.gradle.kts", Language: model.LangJVM, Content: []byte("plugins { id(\"com.android.application\") }")},
				{RelPath: "AndroidManifest.xml", Base: "AndroidManifest.xml", Ext: ".xml", Language: model.LangUniversal},
			},
			wantLang: model.LangJVM,
			wantFW:   "android",
			wantScal: model.ScaleMobileApp,
		},
		{
			name: "dotnet_api",
			entries: []walker.FileEntry{
				{RelPath: "Api.csproj", Base: "Api.csproj", Ext: ".csproj", Language: model.LangDotNet, Content: []byte("<Project Sdk=\"Microsoft.NET.Sdk.Web\"></Project>")},
			},
			wantLang: model.LangDotNet,
			wantFW:   "aspnetcore",
			wantScal: model.ScaleAPIBackend,
		},
		{
			name: "ruby_rails",
			entries: []walker.FileEntry{
				{RelPath: "Gemfile", Base: "Gemfile", Language: model.LangRuby, Content: []byte("gem 'rails', '~> 7.2'\n")},
			},
			wantLang: model.LangRuby,
			wantFW:   "rails",
			wantScal: model.ScaleAPIBackend,
		},
		{
			name: "cpp_lib",
			entries: []walker.FileEntry{
				{RelPath: "CMakeLists.txt", Base: "CMakeLists.txt", Language: model.LangCPP},
				{RelPath: "src/core.cpp", Base: "core.cpp", Ext: ".cpp", Language: model.LangCPP},
			},
			wantLang: model.LangCPP,
			wantFW:   "cmake",
			wantScal: model.ScaleLibrary,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := Calibrate("/repo", tc.entries, nil)
			if !slices.Contains(p.Languages, tc.wantLang) {
				t.Errorf("Languages = %v, want %q", p.Languages, tc.wantLang)
			}
			if tc.wantFW != "" && !slices.Contains(p.Frameworks, tc.wantFW) {
				t.Errorf("Frameworks = %v, want %q", p.Frameworks, tc.wantFW)
			}
			if p.Scale != tc.wantScal {
				t.Errorf("Scale = %q, want %q", p.Scale, tc.wantScal)
			}
		})
	}
}

func TestCalibrateIgnoresReferenceHTMLAndTemplates(t *testing.T) {
	entries := []walker.FileEntry{
		{RelPath: "go.mod", Base: "go.mod", Language: model.LangGo, Content: []byte("module github.com/lustresense/secopt\ngo 1.24\n")},
		{RelPath: "cmd/secopt/main.go", Base: "main.go", Ext: ".go", Language: model.LangGo, Content: []byte("package main\nfunc main() {}\n")},
		{RelPath: "visual-style/brand-guideline.html", Base: "brand-guideline.html", Ext: ".html", Language: model.LangJSTS},
		{RelPath: "docs/preview.html", Base: "preview.html", Ext: ".html", Language: model.LangJSTS},
		{RelPath: "internal/scaffold/templates/Caddyfile.tmpl", Base: "Caddyfile.tmpl", Ext: ".tmpl", Language: model.LangUniversal},
		{RelPath: "internal/scaffold/templates/Dockerfile.tmpl", Base: "Dockerfile.tmpl", Ext: ".tmpl", Language: model.LangUniversal},
		{RelPath: ".github/workflows/ci.yml", Base: "ci.yml", Ext: ".yml", Language: model.LangShellCI},
	}
	p := Calibrate("/repo", entries, nil)
	if p.Scale != model.ScaleCLITool {
		t.Errorf("Scale = %q, want %q", p.Scale, model.ScaleCLITool)
	}
	if slices.Contains(p.Languages, model.LangJSTS) {
		t.Errorf("reference HTML must not activate js_ts: %v", p.Languages)
	}
	if slices.Contains(p.Languages, model.LangInfra) {
		t.Errorf(".tmpl files must not activate infra language: %v", p.Languages)
	}
	for _, bogus := range []string{"caddy", "docker"} {
		if slices.Contains(p.InfraStacks, bogus) {
			t.Errorf(".tmpl must not add %q to InfraStacks: %v", bogus, p.InfraStacks)
		}
	}
	if !slices.Contains(p.InfraStacks, "github-actions") {
		t.Errorf("expected github-actions in InfraStacks: %v", p.InfraStacks)
	}
}

func TestCalibrateGoHTTPNginxFullstackAndForceLang(t *testing.T) {
	entries := []walker.FileEntry{
		{RelPath: "go.mod", Base: "go.mod", Language: model.LangGo, Content: []byte("module ex\nrequire github.com/gin-gonic/gin v1.10.0\n")},
		{RelPath: "server.go", Base: "server.go", Ext: ".go", Language: model.LangGo, Content: []byte("package main\nfunc main() { http.HandleFunc(\"/\", nil) }\n")},
		{RelPath: "web/package.json", Base: "package.json", Language: model.LangJSTS, Content: []byte(`{"dependencies":{"next":"15.0.0"}}`)},
		{RelPath: "deploy/nginx.conf", Base: "nginx.conf", Ext: ".conf", Language: model.LangInfra},
		{RelPath: "deploy/docker-compose.yml", Base: "docker-compose.yml", Ext: ".yml", Language: model.LangShellCI},
		{RelPath: "infra/main.tf", Base: "main.tf", Ext: ".tf", Language: model.LangInfra},
		{RelPath: "db/schema.sql", Base: "schema.sql", Ext: ".sql", Language: model.LangBaaSDB, Content: []byte("PRAGMA journal_mode=WAL; -- row level security")},
		{RelPath: "nb/train.ipynb", Base: "train.ipynb", Ext: ".ipynb", Language: model.LangUniversal},
		{RelPath: "examples/package.json", Base: "package.json", Language: model.LangJSTS},
	}
	p := Calibrate("/repo", entries, []string{"rust"})
	if !slices.Contains(p.Languages, model.LangRust) {
		t.Errorf("expected forced rust language: %v", p.Languages)
	}
	for _, want := range []string{"gin", "next", "sqlite", "supabase"} {
		if !slices.Contains(p.Frameworks, want) {
			t.Errorf("missing framework %q in %v", want, p.Frameworks)
		}
	}
	for _, inf := range []string{"nginx", "docker-compose", "terraform"} {
		if !slices.Contains(p.InfraStacks, inf) {
			t.Errorf("missing infra %q in %v", inf, p.InfraStacks)
		}
	}

	// hasGoHTTPServerHandler skips comments and string literals.
	if hasGoHTTPServerHandler("// http.ListenAndServe(\":8080\", nil)\n`http.HandleFunc(`") {
		t.Errorf("expected commented/string http handler to return false")
	}
	if !hasGoHTTPServerHandler("mux := http.NewServeMux()") {
		t.Errorf("expected http.NewServeMux() to return true")
	}

	// Framework helper coverage across PHP, JVM, .NET, Ruby.
	fw := map[string]bool{}
	detectPHPFrameworks("symfony/http-foundation", fw)
	detectJVMFrameworks("org.springframework.spring-boot quarkus micronaut", fw)
	detectDotNetFrameworks("microsoft.aspnetcore", fw)
	detectRubyFrameworks("gem 'sinatra'", fw)
	for _, want := range []string{"symfony", "spring-boot", "quarkus", "micronaut", "aspnetcore", "sinatra"} {
		if !fw[want] {
			t.Errorf("expected framework %q to be detected", want)
		}
	}
}
