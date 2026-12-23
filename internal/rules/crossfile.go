package rules

import (
	"path"
	"regexp"
	"strings"

	"github.com/lustresense/secopt/internal/model"
	"github.com/lustresense/secopt/internal/walker"
)

var (
	reEnvSecretRead = regexp.MustCompile(`(?:process\.env|os\.Getenv|os\.environ\.get|\$os\.getenv)\s*(?:\.\s*|\(\s*["'])([A-Z][A-Z0-9_]*(?:TOKEN_SECRET|ADMIN_INIT_PASSWORD|JWT_SECRET|SESSION_SECRET))`)
	reAdminRoute    = regexp.MustCompile(`["']/api/[^"']*admin[^"']*["']|["']/admin\b`)
)

// CrossFileRuleMetas returns metadata for XFILE-001..XFILE-006.
func CrossFileRuleMetas() []model.RuleMeta {
	return []model.RuleMeta{
		{ID: "XFILE-001", Category: "crossfile", Languages: []model.Language{model.LangUniversal}, Severity: model.SevCritical, Title: "Cross-file proxy IP trust mismatch", Description: "Proxy forwards X-Real-IP and backend reads client IP, but no trustedProxy/trust proxy configuration exists.", Remediation: "Configure trustedProxy.headers = [\"X-Real-IP\"] (PocketBase) or app.set('trust proxy', 1).", CWE: "CWE-290"},
		{ID: "XFILE-002", Category: "crossfile", Languages: []model.Language{model.LangUniversal}, Severity: model.SevCritical, Title: "Cross-file default admin password & UI hint leak", Description: "Backend bootstraps a weak default password while frontend admin UI exposes a default password hint.", Remediation: "Load strong admin password from env var and strip default hints from UI.", CWE: "CWE-1392"},
		{ID: "XFILE-003", Category: "crossfile", Languages: []model.Language{model.LangUniversal}, Severity: model.SevHigh, Title: "Cross-file admin route vs proxy cache/internal exposure", Description: "Admin endpoints exist while proxy config lacks Cache-Control: no-store or fails to block /_/.", Remediation: "Add Cache-Control: no-store on /admin* and /api/*admin*, and respond 404 on /_/*.", CWE: "CWE-525"},
		{ID: "XFILE-004", Category: "crossfile", Languages: []model.Language{model.LangUniversal}, Severity: model.SevHigh, Title: "Cross-file CSP conflicts with Turnstile/Cloudflare Access", Description: "App references Cloudflare Turnstile or Access while proxy CSP omits challenges.cloudflare.com or cloudflareaccess.com.", Remediation: "Allow https://challenges.cloudflare.com and https://*.cloudflareaccess.com in CSP directives.", CWE: "CWE-16"},
		{ID: "XFILE-005", Category: "crossfile", Languages: []model.Language{model.LangJSTS}, Severity: model.SevHigh, Title: "Cross-file SSG dynamic [slug] route 404 trap", Description: "Static-output Astro/Next defines getStaticPaths() alongside runtime CMS creation without a rebuild webhook.", Remediation: "Trigger a rebuild webhook on content mutations or switch dynamic detail pages to SSR/client fetch.", CWE: "CWE-400"},
		{ID: "XFILE-006", Category: "crossfile", Languages: []model.Language{model.LangUniversal}, Severity: model.SevMedium, Title: "Cross-file security env var missing from .env.example", Description: "Backend reads a critical security env var that is not documented in any .env.example file.", Remediation: "Document the required variable (with empty placeholder) in .env.example / deploy/pb.env.example.", CWE: "CWE-16"},
	}
}

// RunCrossFile performs zero-LLM deterministic fact correlation across repository files.
func RunCrossFile(sc *ScanContext, entries []walker.FileEntry) []model.Finding {
	metas := map[string]model.RuleMeta{}
	for _, m := range CrossFileRuleMetas() {
		metas[m.ID] = m
	}

	var (
		hasBackendIPRead   string
		hasProxyXRealIP    string
		hasTrustedProxy    bool
		hasDefaultAdminBE  string
		hasDefaultHintUI   string
		hasAdminRoute      string
		proxyFiles         []walker.FileEntry
		hasTurnstileRef    string
		hasCFAccessRef     string
		hasStaticOutput    string
		hasGetStaticPaths  string
		hasRuntimeCMSPost  string
		hasRebuildWebhook  bool
		envExampleContent  strings.Builder
		hasEnvExample      bool
		secretEnvRefs      = map[string]string{} // VAR -> first file
	)

	for _, e := range entries {
		if e.IsBinary || e.IsTooLarge || len(e.Content) == 0 {
			continue
		}
		text := string(e.Content)
		lower := strings.ToLower(text)
		relLower := strings.ToLower(e.RelPath)
		baseLower := strings.ToLower(e.Base)

		if strings.Contains(baseLower, "env.example") {
			hasEnvExample = true
			envExampleContent.WriteString(text)
			envExampleContent.WriteByte('\n')
		}

		// Collect proxy configs.
		if strings.HasPrefix(baseLower, "caddyfile") || (strings.Contains(baseLower, "nginx") && strings.HasSuffix(baseLower, ".conf")) {
			proxyFiles = append(proxyFiles, e)
			if strings.Contains(lower, "x-real-ip") {
				hasProxyXRealIP = e.RelPath
			}
		}

		if strings.Contains(lower, "trustedproxy") || strings.Contains(lower, "trust proxy") {
			hasTrustedProxy = true
		}

		if e.Language != model.LangInfra && !e.IsTestFile {
			if (strings.Contains(text, "realIP()") || strings.Contains(text, "req.ip") || strings.Contains(text, "X-Real-IP")) &&
				(strings.Contains(lower, "rate") || strings.Contains(lower, "limit") || strings.Contains(relLower, "pb_hooks")) {
				if hasBackendIPRead == "" {
					hasBackendIPRead = e.RelPath
				}
			}
			if reDefaultAdminPwd.MatchString(text) && !strings.Contains(relLower, "example") && hasDefaultAdminBE == "" {
				hasDefaultAdminBE = e.RelPath
			}
			if reDefaultAdminUI.MatchString(text) && hasDefaultHintUI == "" {
				hasDefaultHintUI = e.RelPath
			}
			if reAdminRoute.MatchString(text) && hasAdminRoute == "" {
				hasAdminRoute = e.RelPath
			}
			if strings.Contains(lower, "challenges.cloudflare.com") && hasTurnstileRef == "" {
				hasTurnstileRef = e.RelPath
			}
			if strings.Contains(lower, "cloudflareaccess.com") && hasCFAccessRef == "" {
				hasCFAccessRef = e.RelPath
			}
			if (strings.HasPrefix(baseLower, "astro.config.") || strings.HasPrefix(baseLower, "next.config.")) &&
				(strings.Contains(lower, `output: "static"`) || strings.Contains(lower, `output: 'static'`) || strings.Contains(lower, `output: "export"`) || strings.Contains(lower, `output: 'export'`)) {
				hasStaticOutput = e.RelPath
			}
			if strings.Contains(e.RelPath, "[slug]") && strings.Contains(text, "getStaticPaths") && hasGetStaticPaths == "" {
				hasGetStaticPaths = e.RelPath
			}
			if (strings.Contains(text, "POST") || strings.Contains(lower, "routeradd(\"post\"") || strings.Contains(lower, "routeradd('post'")) &&
				(strings.Contains(lower, "/projects") || strings.Contains(lower, "createcollection") || strings.Contains(lower, "onrecordaftercreate")) {
				if hasRuntimeCMSPost == "" {
					hasRuntimeCMSPost = e.RelPath
				}
			}
			if strings.Contains(lower, "rebuild") || strings.Contains(lower, "deploy_hook") || strings.Contains(lower, "workflow_dispatch") {
				hasRebuildWebhook = true
			}
			for _, m := range reEnvSecretRead.FindAllStringSubmatch(text, -1) {
				if len(m) > 1 {
					if _, exists := secretEnvRefs[m[1]]; !exists {
						secretEnvRefs[m[1]] = e.RelPath
					}
				}
			}
		}
	}

	var out []model.Finding

	// XFILE-001
	if hasBackendIPRead != "" && hasProxyXRealIP != "" && !hasTrustedProxy {
		out = append(out, model.Finding{
			RuleID: metas["XFILE-001"].ID, Category: "crossfile", Language: model.LangUniversal,
			Severity: metas["XFILE-001"].Severity, Confidence: model.ConfHigh,
			Title: metas["XFILE-001"].Title,
			Message: "Backend (" + hasBackendIPRead + ") uses client IP and proxy (" + hasProxyXRealIP + ") forwards X-Real-IP without trustedProxy configured.",
			File: hasBackendIPRead, Line: 1, Evidence: hasBackendIPRead + " <-> " + hasProxyXRealIP,
			Remediation: metas["XFILE-001"].Remediation, CWE: metas["XFILE-001"].CWE,
		})
	}

	// XFILE-002
	if hasDefaultAdminBE != "" && hasDefaultHintUI != "" {
		out = append(out, model.Finding{
			RuleID: metas["XFILE-002"].ID, Category: "crossfile", Language: model.LangUniversal,
			Severity: metas["XFILE-002"].Severity, Confidence: model.ConfHigh,
			Title: metas["XFILE-002"].Title,
			Message: "Default admin password in " + hasDefaultAdminBE + " correlates with UI hint leaked in " + hasDefaultHintUI + ".",
			File: hasDefaultHintUI, Line: 1, Evidence: hasDefaultAdminBE + " <-> " + hasDefaultHintUI,
			Remediation: metas["XFILE-002"].Remediation, CWE: metas["XFILE-002"].CWE,
		})
	}

	// XFILE-003 & XFILE-004
	for _, pf := range proxyFiles {
		lower := strings.ToLower(string(pf.Content))
		if hasAdminRoute != "" {
			hasNoStore := strings.Contains(lower, "no-store")
			hasBlockUnderscore := strings.Contains(lower, "/_/") && (strings.Contains(lower, "404") || strings.Contains(lower, "deny"))
			if !hasNoStore || (sc.Frameworks["pocketbase"] && !hasBlockUnderscore) {
				out = append(out, model.Finding{
					RuleID: metas["XFILE-003"].ID, Category: "crossfile", Language: model.LangInfra,
					Severity: metas["XFILE-003"].Severity, Confidence: model.ConfHigh,
					Title: metas["XFILE-003"].Title,
					Message: "Admin route in " + hasAdminRoute + " lacks no-store header or /_/ block in " + pf.RelPath + ".",
					File: pf.RelPath, Line: 1, Evidence: hasAdminRoute + " <-> " + pf.RelPath,
					Remediation: metas["XFILE-003"].Remediation, CWE: metas["XFILE-003"].CWE,
				})
			}
		}
		if strings.Contains(lower, "content-security-policy") {
			missing := []string{}
			if hasTurnstileRef != "" && !strings.Contains(lower, "challenges.cloudflare.com") {
				missing = append(missing, "challenges.cloudflare.com")
			}
			if hasCFAccessRef != "" && !strings.Contains(lower, "cloudflareaccess.com") {
				missing = append(missing, "cloudflareaccess.com")
			}
			if len(missing) > 0 {
				out = append(out, model.Finding{
					RuleID: metas["XFILE-004"].ID, Category: "crossfile", Language: model.LangInfra,
					Severity: metas["XFILE-004"].Severity, Confidence: model.ConfHigh,
					Title: metas["XFILE-004"].Title,
					Message: pf.RelPath + " CSP omits active Cloudflare domain(s): " + strings.Join(missing, ", "),
					File: pf.RelPath, Line: 1, Evidence: strings.Join(missing, ", "),
					Remediation: metas["XFILE-004"].Remediation, CWE: metas["XFILE-004"].CWE,
				})
			}
		}
	}

	// XFILE-005
	if hasStaticOutput != "" && hasGetStaticPaths != "" && hasRuntimeCMSPost != "" && !hasRebuildWebhook {
		out = append(out, model.Finding{
			RuleID: metas["XFILE-005"].ID, Category: "crossfile", Language: model.LangJSTS,
			Severity: metas["XFILE-005"].Severity, Confidence: model.ConfMedium,
			Title: metas["XFILE-005"].Title,
			Message: "Static export (" + hasStaticOutput + ") + dynamic route (" + hasGetStaticPaths + ") + runtime CMS write (" + hasRuntimeCMSPost + ") without rebuild hook.",
			File: hasGetStaticPaths, Line: 1, Evidence: path.Base(hasStaticOutput) + " + " + hasGetStaticPaths,
			Remediation: metas["XFILE-005"].Remediation, CWE: metas["XFILE-005"].CWE,
		})
	}

	// XFILE-006
	if hasEnvExample && len(secretEnvRefs) > 0 {
		ex := envExampleContent.String()
		for varName, refFile := range secretEnvRefs {
			if !strings.Contains(ex, varName) {
				out = append(out, model.Finding{
					RuleID: metas["XFILE-006"].ID, Category: "crossfile", Language: model.LangUniversal,
					Severity: metas["XFILE-006"].Severity, Confidence: model.ConfMedium,
					Title: metas["XFILE-006"].Title,
					Message: "Security env var " + varName + " read in " + refFile + " is missing from .env.example.",
					File: refFile, Line: 1, Evidence: varName,
					Remediation: metas["XFILE-006"].Remediation, CWE: metas["XFILE-006"].CWE,
				})
			}
		}
	}

	return out
}
