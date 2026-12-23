package rules

import (
	"slices"
	"testing"

	"github.com/lustresense/secopt/internal/config"
	"github.com/lustresense/secopt/internal/model"
	"github.com/lustresense/secopt/internal/walker"
)

func TestCrossFileAllSixRules(t *testing.T) {
	entries := []walker.FileEntry{
		{
			RelPath:  "backend/pb_hooks/main.pb.js",
			Base:     "main.pb.js",
			Language: model.LangBaaSDB,
			Content: []byte(`
				const adminPassword = "admin";
				const secret = process.env.APP_TOKEN_SECRET;
				const ip = e.realIP();
				routerAdd("POST", "/api/admin/projects", () => {});
			`),
		},
		{
			RelPath:  "frontend/src/pages/admin.astro",
			Base:     "admin.astro",
			Language: model.LangJSTS,
			Content:  []byte(`<input placeholder="admin" /><script src="https://challenges.cloudflare.com/turnstile/v0/api.js"></script>`),
		},
		{
			RelPath:  "frontend/astro.config.mjs",
			Base:     "astro.config.mjs",
			Language: model.LangJSTS,
			Content:  []byte(`export default { output: "static" };`),
		},
		{
			RelPath:  "frontend/src/pages/work/[slug].astro",
			Base:     "[slug].astro",
			Language: model.LangJSTS,
			Content:  []byte(`export function getStaticPaths() { return []; }`),
		},
		{
			RelPath:  "deploy/Caddyfile",
			Base:     "Caddyfile",
			Language: model.LangInfra,
			Content: []byte(`
				example.com {
					header Content-Security-Policy "default-src 'self'"
					reverse_proxy 127.0.0.1:8090 {
						header_up X-Real-IP {http.request.header.CF-Connecting-IP}
					}
				}
			`),
		},
		{
			RelPath:  ".env.example",
			Base:     ".env.example",
			Language: model.LangUniversal,
			Content:  []byte("OTHER_VAR=\n"),
		},
	}

	profile := &model.ProjectProfile{Frameworks: []string{"pocketbase", "astro"}, InfraStacks: []string{"caddy"}}
	sc := NewScanContext("", profile, config.Default(), entries, false)
	findings := RunCrossFile(sc, entries)
	ids := make([]string, 0, len(findings))
	for _, f := range findings {
		ids = append(ids, f.RuleID)
	}
	for _, want := range []string{"XFILE-001", "XFILE-002", "XFILE-003", "XFILE-004", "XFILE-005", "XFILE-006"} {
		if !slices.Contains(ids, want) {
			t.Errorf("missing %s in %v", want, ids)
		}
	}
}

func TestCrossFileCleanRepo(t *testing.T) {
	entries := []walker.FileEntry{
		{
			RelPath:  "backend/pb_migrations/001.js",
			Base:     "001.js",
			Language: model.LangBaaSDB,
			Content:  []byte(`settings.trustedProxy.headers = ["X-Real-IP"]; const s = process.env.APP_TOKEN_SECRET;`),
		},
		{
			RelPath:  "deploy/Caddyfile",
			Base:     "Caddyfile",
			Language: model.LangInfra,
			Content:  []byte(`header Content-Security-Policy "default-src 'self' https://challenges.cloudflare.com"\nheader /admin* Cache-Control "no-store"\nhandle /_/* { respond 404 }\nheader_up X-Real-IP {http.request.header.CF-Connecting-IP}`),
		},
		{
			RelPath:  ".env.example",
			Base:     ".env.example",
			Language: model.LangUniversal,
			Content:  []byte("APP_TOKEN_SECRET=\n"),
		},
	}
	sc := NewScanContext("", &model.ProjectProfile{Frameworks: []string{"pocketbase"}}, config.Default(), entries, false)
	findings := RunCrossFile(sc, entries)
	if len(findings) != 0 {
		t.Fatalf("expected 0 cross-file findings, got %+v", findings)
	}
}
