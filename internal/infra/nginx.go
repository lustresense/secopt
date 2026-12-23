package infra

import (
	"regexp"
	"strings"

	"github.com/lustresense/secopt/internal/model"
	"github.com/lustresense/secopt/internal/walker"
)

var (
	reNginxAlias    = regexp.MustCompile(`(?i)^\s*location\s+([^\s{]+)\s*\{`)
	reNginxAliasDir = regexp.MustCompile(`(?i)^\s*alias\s+[^;]+;`)
)

// NginxRuleMetas returns metadata for INF-NGX-001..INF-NGX-004.
func NginxRuleMetas() []model.RuleMeta {
	return []model.RuleMeta{
		{ID: "INF-NGX-001", Category: "infra", Languages: []model.Language{model.LangInfra}, Severity: model.SevMedium, Title: "Nginx missing server_tokens off", Description: "Exposing the Nginx version in Server headers aids targeted fingerprinting.", Remediation: "Add server_tokens off; inside http or server block.", CWE: "CWE-200"},
		{ID: "INF-NGX-002", Category: "infra", Languages: []model.Language{model.LangInfra}, Severity: model.SevCritical, Title: "Nginx off-by-slash alias path traversal", Description: "location without trailing slash paired with alias ending in slash allows reading parent directory files.", Remediation: "Ensure location path ends with '/' when alias ends with '/'.", CWE: "CWE-22"},
		{ID: "INF-NGX-003", Category: "infra", Languages: []model.Language{model.LangInfra}, Severity: model.SevMedium, Title: "Nginx nested add_header inheritance trap", Description: "Using add_header inside a location block silently drops parent server security headers.", Remediation: "Repeat security headers in a shared include snippet inside locations that define add_header.", CWE: "CWE-693"},
		{ID: "INF-NGX-004", Category: "infra", Languages: []model.Language{model.LangInfra}, Severity: model.SevHigh, Title: "Nginx missing security headers or exposing admin path", Description: "Nginx config lacks core security headers or proxies internal /_/ endpoint publicly.", Remediation: "Add X-Frame-Options, X-Content-Type-Options, CSP, HSTS, and return 404 on /_/.", CWE: "CWE-693"},
	}
}

func auditNginx(file walker.FileEntry) []model.Finding {
	base := strings.ToLower(file.Base)
	if !strings.Contains(base, "nginx") || !strings.HasSuffix(base, ".conf") {
		return nil
	}
	if file.IsBinary || file.IsTooLarge || len(file.Content) == 0 {
		return nil
	}
	text := string(file.Content)
	lower := strings.ToLower(text)
	lines := strings.Split(text, "\n")
	metas := metaMap(NginxRuleMetas())
	var out []model.Finding

	// INF-NGX-001
	if !strings.Contains(lower, "server_tokens off") {
		out = append(out, infFinding(metas["INF-NGX-001"], file, 1, "server_tokens off missing", ""))
	}

	// INF-NGX-002 & INF-NGX-003
	inServer := false
	inLocation := false
	locPath := ""
	locHasTrailingSlash := false
	locHasAddHeader := false
	locStart := 0
	serverHasAddHeader := false
	depth := 0
	serverDepth := -1
	locDepth := -1

	for i, raw := range lines {
		t := strings.TrimSpace(raw)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		tl := strings.ToLower(t)
		if strings.HasPrefix(tl, "server") && strings.Contains(t, "{") && !strings.HasPrefix(tl, "server_name") && !strings.HasPrefix(tl, "server_tokens") {
			inServer = true
			serverDepth = depth + 1
		}
		if m := reNginxAlias.FindStringSubmatch(t); len(m) > 1 {
			inLocation = true
			locPath = m[1]
			locHasTrailingSlash = strings.HasSuffix(locPath, "/")
			locHasAddHeader = false
			locStart = i + 1
			locDepth = depth + 1
		}
		if inLocation && reNginxAliasDir.MatchString(t) {
			if !locHasTrailingSlash && strings.Contains(strings.TrimSuffix(strings.TrimSpace(t), ";"), "/") {
				if strings.HasSuffix(strings.TrimSuffix(strings.TrimSpace(t), ";"), "/") {
					out = append(out, infFinding(metas["INF-NGX-002"], file, i+1, t, "location "+locPath+" omits trailing '/' before alias ending with '/'."))
				}
			}
		}
		if strings.HasPrefix(tl, "add_header ") {
			if inLocation {
				locHasAddHeader = true
			} else if inServer {
				serverHasAddHeader = true
			}
		}
		depth += strings.Count(t, "{") - strings.Count(t, "}")
		if inLocation && depth < locDepth {
			if locHasAddHeader && serverHasAddHeader {
				// Avoid false-positive if snippet explicitly included in location.
				win := strings.ToLower(windowLines(lines, locStart-1, 0, i-locStart+2))
				if !strings.Contains(win, "include ") {
					out = append(out, infFinding(metas["INF-NGX-003"], file, locStart, "location "+locPath, ""))
				}
			}
			inLocation = false
		}
		if inServer && depth < serverDepth {
			inServer = false
		}
	}

	// INF-NGX-004
	var missing []string
	for _, h := range []struct{ key, name string }{
		{"x-frame-options", "X-Frame-Options"},
		{"x-content-type-options", "X-Content-Type-Options"},
		{"content-security-policy", "CSP"},
		{"strict-transport-security", "HSTS"},
	} {
		if !strings.Contains(lower, h.key) {
			missing = append(missing, h.name)
		}
	}
	if len(missing) > 0 {
		out = append(out, infFinding(metas["INF-NGX-004"], file, 1, strings.Join(missing, ", "), "Missing Nginx headers: "+strings.Join(missing, ", ")))
	}

	return out
}
