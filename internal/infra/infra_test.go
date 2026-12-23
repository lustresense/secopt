package infra

import (
	"slices"
	"testing"

	"github.com/lustresense/secopt/internal/model"
	"github.com/lustresense/secopt/internal/walker"
)

func idsOf(findings []model.Finding) []string {
	out := make([]string, 0, len(findings))
	for _, f := range findings {
		out = append(out, f.RuleID)
	}
	return out
}

func TestCaddyPositiveAndClean(t *testing.T) {
	bad := walker.FileEntry{
		RelPath: "deploy/Caddyfile", Base: "Caddyfile", Language: model.LangInfra,
		Content: []byte(`
example.com {
  header Cross-Origin-Resource-Policy "same-origin"
  header Content-Security-Policy "script-src * 'unsafe-eval'"
  @hotlink path /og-banner.png
  respond @hotlink 403
  handle /media/* {
    header Cache-Control "public, max-age=31536000, immutable"
  }
  reverse_proxy http://127.0.0.1:8090
}
`),
	}
	ids := idsOf(AuditFiles([]walker.FileEntry{bad}))
	for _, want := range []string{"INF-CAD-001", "INF-CAD-002", "INF-CAD-003", "INF-CAD-004", "INF-CAD-005", "INF-CAD-006", "INF-CAD-007", "INF-CAD-009"} {
		if !slices.Contains(ids, want) {
			t.Errorf("expected %s in %v", want, ids)
		}
	}
}

func TestNginxDockerSystemdBackup(t *testing.T) {
	entries := []walker.FileEntry{
		{
			RelPath: "nginx.conf", Base: "nginx.conf", Ext: ".conf", Language: model.LangInfra,
			Content: []byte("server {\n  add_header X-Test 1;\n  location /static {\n    alias /var/www/static/;\n    add_header Cache-Control public;\n  }\n}\n"),
		},
		{
			RelPath: "Dockerfile", Base: "Dockerfile", Language: model.LangShellCI,
			Content: []byte("FROM node:latest\nENV API_SECRET=hunter2\nCMD [\"node\",\"app.js\"]\n"),
		},
		{
			RelPath: "docker-compose.yml", Base: "docker-compose.yml", Ext: ".yml", Language: model.LangShellCI,
			Content: []byte("services:\n  db:\n    privileged: true\n    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock\n    ports:\n      - \"5432:5432\"\n"),
		},
		{
			RelPath: "deploy/app.service", Base: "app.service", Ext: ".service", Language: model.LangInfra,
			Content: []byte("[Service]\nExecStart=/app --http=0.0.0.0:8090\n"),
		},
		{
			RelPath: "deploy/cloudflared.yml", Base: "cloudflared.yml", Ext: ".yml", Language: model.LangInfra,
			Content: []byte("ingress:\n  - service: https://127.0.0.1:80\n"),
		},
		{
			RelPath: "deploy/backup.sh", Base: "backup.sh", Ext: ".sh", Language: model.LangShellCI,
			Content: []byte("#!/bin/bash\nsqlite3 data.db '.backup out.db'\nchmod 600 data.db\n"),
		},
	}
	ids := idsOf(AuditFiles(entries))
	for _, want := range []string{
		"INF-NGX-001", "INF-NGX-002", "INF-NGX-003", "INF-NGX-004",
		"INF-DOC-001", "INF-DOC-002", "INF-DOC-003", "INF-DOC-004",
		"INF-SYS-001", "INF-SYS-002", "INF-SYS-003", "INF-SYS-004", "INF-SYS-005",
	} {
		if !slices.Contains(ids, want) {
			t.Errorf("expected %s in %v", want, ids)
		}
	}
}

func TestBlueprintAllTenPitfalls(t *testing.T) {
	doc := walker.FileEntry{
		RelPath: "docs/security_blueprint.md", Base: "security_blueprint.md", Ext: ".md", Language: model.LangInfra,
		Content: []byte(`
# Security Blueprint
1. Forward X-Real-IP from proxy.
2. Enable Email Address Obfuscation ON for Astro SSR.
3. Global Cross-Origin-Resource-Policy: same-origin.
4. Enable Turnstile and Zero Trust with Content-Security-Policy: default-src 'self'.
5. Protect /admin/* rule in Access.
6. Enable Bot Fight Mode ON.
7. Cache /media/* with immutable 1 year.
8. Backup data.db nightly.
9. Deploy crowdsec-cloudflare-worker-bouncer on Free Plan.
10. Set CAA record to digicert.com and expose /api/clone-ping webhook.
`),
	}
	ids := idsOf(AuditFiles([]walker.FileEntry{doc}))
	for _, want := range []string{
		"INF-BP-001", "INF-BP-002", "INF-BP-003", "INF-BP-004", "INF-BP-005",
		"INF-BP-006", "INF-BP-007", "INF-BP-008", "INF-BP-009", "INF-BP-010",
	} {
		if !slices.Contains(ids, want) {
			t.Errorf("expected %s in %v", want, ids)
		}
	}
}

func TestBlueprintRuleCount(t *testing.T) {
	all := AllInfraRuleMetas()
	if len(all) != 32 {
		t.Fatalf("expected 32 infra rules (9+4+4+5+10), got %d", len(all))
	}
}
