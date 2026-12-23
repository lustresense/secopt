package infra

import (
	"regexp"
	"strings"

	"github.com/lustresense/secopt/internal/model"
	"github.com/lustresense/secopt/internal/walker"
)

var (
	reCaddyImmutable = regexp.MustCompile(`(?i)immutable`)
	reCaddyUnhashed  = regexp.MustCompile(`(?i)(?:/media/|/images/|/og-banner\.png|/uploads/)`)
	reCaddyHotlinkOG = regexp.MustCompile(`(?i)og-banner\.png`)
)

// CaddyRuleMetas returns metadata for INF-CAD-001..INF-CAD-009.
func CaddyRuleMetas() []model.RuleMeta {
	return []model.RuleMeta{
		{ID: "INF-CAD-001", Category: "infra", Languages: []model.Language{model.LangInfra}, Severity: model.SevHigh, Title: "Caddyfile missing -Server strip or core security headers", Description: "Caddyfile should strip Server header and set X-Frame-Options, X-Content-Type-Options, Referrer-Policy, HSTS, and CSP.", Remediation: "Add header { -Server; Strict-Transport-Security ...; X-Frame-Options DENY; X-Content-Type-Options nosniff; Referrer-Policy ...; Content-Security-Policy ... }.", CWE: "CWE-693"},
		{ID: "INF-CAD-002", Category: "infra", Languages: []model.Language{model.LangInfra}, Severity: model.SevCritical, Title: "Caddyfile does not block /_/* or scanner probes", Description: "Reverse proxy exposes PocketBase internal UI /_/* or sensitive probe paths (/.env*, /.git*).", Remediation: "Match /_/*, /.env*, /.git* and respond 404 before reverse_proxy.", CWE: "CWE-200"},
		{ID: "INF-CAD-003", Category: "infra", Languages: []model.Language{model.LangInfra}, Severity: model.SevHigh, Title: "Caddyfile behind tunnel missing loopback bind 127.0.0.1", Description: "Origin Caddy listens on public interfaces while serving Cloudflare Tunnel traffic.", Remediation: "Add bind 127.0.0.1 inside the site block (or global options).", CWE: "CWE-284"},
		{ID: "INF-CAD-004", Category: "infra", Languages: []model.Language{model.LangInfra}, Severity: model.SevHigh, Title: "Caddyfile global CORP same-origin blocks OG/favicon previews", Description: "Global Cross-Origin-Resource-Policy: same-origin without cross-origin override breaks LinkedIn/WhatsApp/X unfurls.", Remediation: "Use default ?Cross-Origin-Resource-Policy \"same-origin\" and override cross-origin for /og-banner.png and /favicon*.png.", CWE: "CWE-16"},
		{ID: "INF-CAD-005", Category: "infra", Languages: []model.Language{model.LangInfra}, Severity: model.SevHigh, Title: "Caddyfile hotlink block targets /og-banner.png", Description: "Hotlink protection matching /og-banner.png breaks social preview unfurlers.", Remediation: "Exclude /og-banner.png and /favicon*.png from hotlink referrer checks.", CWE: "CWE-16"},
		{ID: "INF-CAD-006", Category: "infra", Languages: []model.Language{model.LangInfra}, Severity: model.SevHigh, Title: "Caddyfile immutable cache applied to unhashed path", Description: "1-year Cache-Control: immutable on /media/*, /images/*, or /og-banner.png freezes stale assets.", Remediation: "Apply immutable strictly to content-hashed bundles (/_astro/*, /_next/static/*).", CWE: "CWE-524"},
		{ID: "INF-CAD-007", Category: "infra", Languages: []model.Language{model.LangInfra}, Severity: model.SevMedium, Title: "Caddyfile missing Cache-Control no-store on /admin*", Description: "Admin pages and admin API responses may be cached by browsers or intermediaries.", Remediation: "Set Cache-Control \"no-store\" on /admin* and /api/*admin* matchers.", CWE: "CWE-525"},
		{ID: "INF-CAD-008", Category: "infra", Languages: []model.Language{model.LangInfra}, Severity: model.SevHigh, Title: "Caddyfile reverse_proxy missing X-Real-IP forwarding", Description: "Behind Cloudflare, reverse_proxy should forward X-Real-IP from CF-Connecting-IP (paired with backend trustedProxy).", Remediation: "Add header_up X-Real-IP {http.request.header.CF-Connecting-IP}.", CWE: "CWE-290"},
		{ID: "INF-CAD-009", Category: "infra", Languages: []model.Language{model.LangInfra}, Severity: model.SevMedium, Title: "Caddyfile weak CSP directive", Description: "CSP permits unsafe-eval, wildcard script-src *, or omits object-src 'none' / frame-ancestors 'none'.", Remediation: "Remove unsafe-eval and wildcard script-src, and include object-src 'none'; frame-ancestors 'none'.", CWE: "CWE-693"},
	}
}

func auditCaddy(file walker.FileEntry) []model.Finding {
	base := strings.ToLower(file.Base)
	if !strings.HasPrefix(base, "caddyfile") && !strings.HasSuffix(base, ".caddy") {
		return nil
	}
	if file.IsBinary || file.IsTooLarge || len(file.Content) == 0 {
		return nil
	}
	text := string(file.Content)
	lower := strings.ToLower(text)
	lines := strings.Split(text, "\n")
	metas := metaMap(CaddyRuleMetas())
	var out []model.Finding

	// INF-CAD-001
	var missing []string
	if !strings.Contains(text, "-Server") {
		missing = append(missing, "-Server")
	}
	for _, h := range []struct{ key, name string }{
		{"x-frame-options", "X-Frame-Options"},
		{"x-content-type-options", "X-Content-Type-Options"},
		{"referrer-policy", "Referrer-Policy"},
		{"strict-transport-security", "HSTS"},
		{"content-security-policy", "CSP"},
	} {
		if !strings.Contains(lower, h.key) {
			missing = append(missing, h.name)
		}
	}
	if len(missing) > 0 {
		out = append(out, infFinding(metas["INF-CAD-001"], file, 1, strings.Join(missing, ", "), "Missing Caddy header hardening: "+strings.Join(missing, ", ")))
	}

	// INF-CAD-002
	if strings.Contains(lower, "reverse_proxy") {
		hasUnderscoreBlock := strings.Contains(lower, "/_/") && (strings.Contains(lower, "404") || strings.Contains(lower, "403"))
		hasEnvBlock := strings.Contains(lower, ".env") && (strings.Contains(lower, "404") || strings.Contains(lower, "403"))
		if !hasUnderscoreBlock || !hasEnvBlock {
			out = append(out, infFinding(metas["INF-CAD-002"], file, 1, "reverse_proxy", "Missing 404/403 block for /_/* and/or /.env* scanner probes."))
		}
	}

	// INF-CAD-003
	if (strings.Contains(lower, "http://127.0.0.1") || strings.Contains(lower, "cf-connecting-ip")) && !strings.Contains(lower, "bind 127.0.0.1") {
		out = append(out, infFinding(metas["INF-CAD-003"], file, 1, "bind 127.0.0.1 missing", ""))
	}

	// INF-CAD-004
	if strings.Contains(lower, "cross-origin-resource-policy") && strings.Contains(lower, "same-origin") {
		scrubbed := scrubCrossOriginHeaderNames(lower)
		hasDefaultQ := strings.Contains(lower, "?cross-origin-resource-policy")
		hasCrossOriginOG := strings.Contains(scrubbed, "cross-origin") && (strings.Contains(lower, "og-banner") || strings.Contains(lower, "favicon"))
		if !hasDefaultQ && !hasCrossOriginOG {
			out = append(out, infFinding(metas["INF-CAD-004"], file, 1, "Cross-Origin-Resource-Policy same-origin", ""))
		}
	}

	// INF-CAD-005
	for i, line := range lines {
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "#") {
			continue
		}
		tl := strings.ToLower(t)
		if strings.Contains(tl, "hotlink") || (strings.Contains(tl, "referer") && strings.Contains(tl, "403")) {
			win := strings.ToLower(windowLines(lines, i, -4, 4))
			scrubWin := scrubCrossOriginHeaderNames(win)
			if reCaddyHotlinkOG.MatchString(win) && !strings.Contains(win, "not path") && !strings.Contains(scrubWin, "cross-origin") {
				out = append(out, infFinding(metas["INF-CAD-005"], file, i+1, t, ""))
			}
		}
	}

	// INF-CAD-006
	for i, line := range lines {
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "#") {
			continue
		}
		if reCaddyImmutable.MatchString(t) {
			win := windowLines(lines, i, -4, 1)
			if reCaddyUnhashed.MatchString(win) {
				out = append(out, infFinding(metas["INF-CAD-006"], file, i+1, t, ""))
			}
		}
	}

	// INF-CAD-007
	if !strings.Contains(lower, "no-store") && (strings.Contains(lower, "/admin") || strings.Contains(lower, "reverse_proxy")) {
		out = append(out, infFinding(metas["INF-CAD-007"], file, 1, "no-store missing", ""))
	}

	// INF-CAD-008
	if strings.Contains(lower, "reverse_proxy") && strings.Contains(lower, "cf-") && !strings.Contains(lower, "header_up x-real-ip") && !strings.Contains(lower, "x-forwarded-for") {
		out = append(out, infFinding(metas["INF-CAD-008"], file, 1, "header_up X-Real-IP missing", ""))
	}

	// INF-CAD-009
	for i, line := range lines {
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "#") {
			continue
		}
		tl := strings.ToLower(t)
		if strings.Contains(tl, "content-security-policy") {
			if strings.Contains(tl, "unsafe-eval") || strings.Contains(tl, "script-src *") || !strings.Contains(tl, "object-src 'none'") || !strings.Contains(tl, "frame-ancestors 'none'") {
				out = append(out, infFinding(metas["INF-CAD-009"], file, i+1, t, ""))
			}
		}
	}

	return out
}
