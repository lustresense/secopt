package infra

import (
	"regexp"
	"sort"
	"strings"

	"github.com/lustresense/secopt/internal/model"
	"github.com/lustresense/secopt/internal/walker"
)

var (
	reBPEmailObf = regexp.MustCompile(`(?i)email\s+(?:address\s+)?obfuscation.*(?:on|enable|true)`)
	reBPCrowdSec = regexp.MustCompile(`(?i)crowdsec[-_ ]cloudflare[-_ ]worker[-_ ]bouncer`)
	reBPDigiCert = regexp.MustCompile(`(?i)digicert\.com`)
	reBPClonePin = regexp.MustCompile(`(?i)/api/clone-ping`)
	reBPBotFight = regexp.MustCompile(`(?i)bot\s+fight\s+mode.*(?:on|enable|true)`)
)

// BlueprintRuleMetas returns metadata for INF-BP-001..INF-BP-010.
func BlueprintRuleMetas() []model.RuleMeta {
	return []model.RuleMeta{
		{ID: "INF-BP-001", Category: "blueprint", Languages: []model.Language{model.LangInfra}, Severity: model.SevCritical, Title: "Blueprint #1: X-Real-IP forwarded without trustedProxy", Description: "Forwarding X-Real-IP without backend trustedProxy breaks rate-limiting per client globally.", Remediation: "Configure settings.trustedProxy.headers = [\"X-Real-IP\"] and useLeftmostIP = false.", CWE: "CWE-290"},
		{ID: "INF-BP-002", Category: "blueprint", Languages: []model.Language{model.LangInfra}, Severity: model.SevHigh, Title: "Blueprint #2: Cloudflare Email Obfuscation breaks SSR hydration", Description: "Enabling Email Address Obfuscation injects script tags breaking React/Next/Astro SSR hydration.", Remediation: "Keep Cloudflare Email Address Obfuscation OFF for SSR/island apps.", CWE: "CWE-16"},
		{ID: "INF-BP-003", Category: "blueprint", Languages: []model.Language{model.LangInfra}, Severity: model.SevHigh, Title: "Blueprint #3: Global CORP same-origin or hotlink blocks OG banner", Description: "Applying CORP: same-origin globally or hotlink blocking /og-banner.png breaks social previews.", Remediation: "Set default ?Cross-Origin-Resource-Policy \"same-origin\" and cross-origin on /og-banner.png & /favicon*.png.", CWE: "CWE-16"},
		{ID: "INF-BP-004", Category: "blueprint", Languages: []model.Language{model.LangInfra}, Severity: model.SevHigh, Title: "Blueprint #4: CSP omits Turnstile / Cloudflare Access domains", Description: "Strict CSP without challenges.cloudflare.com and *.cloudflareaccess.com breaks Turnstile and Access redirects.", Remediation: "Allow https://challenges.cloudflare.com and https://*.cloudflareaccess.com in CSP.", CWE: "CWE-16"},
		{ID: "INF-BP-005", Category: "blueprint", Languages: []model.Language{model.LangInfra}, Severity: model.SevHigh, Title: "Blueprint #5: Split /admin access rule misses wildcard endpoints", Description: "Loose /admin + /admin/* rules miss trailing slashes or /api/*admin* endpoints.", Remediation: "Protect /admin* and /api/*admin* explicitly under Cloudflare Access / proxy rules.", CWE: "CWE-863"},
		{ID: "INF-BP-006", Category: "blueprint", Languages: []model.Language{model.LangInfra}, Severity: model.SevMedium, Title: "Blueprint #6: Free-plan Bot Fight Mode risks blocking fetch uploads", Description: "Cloudflare free-tier Bot Fight Mode can return 403 on legitimate authenticated fetch mutations.", Remediation: "Test authenticated POST/PUT uploads before leaving Bot Fight Mode enabled.", CWE: "CWE-16"},
		{ID: "INF-BP-007", Category: "blueprint", Languages: []model.Language{model.LangInfra}, Severity: model.SevHigh, Title: "Blueprint #7: 1-year immutable cache on unhashed paths", Description: "Cache-Control: immutable applied to /media/* or /og-banner.png freezes updated assets.", Remediation: "Restrict immutable strictly to content-hashed /_astro/* or /_next/static/*.", CWE: "CWE-524"},
		{ID: "INF-BP-008", Category: "blueprint", Languages: []model.Language{model.LangInfra}, Severity: model.SevCritical, Title: "Blueprint #8: SQLite backup omits pb_data/storage/", Description: "Backing up only data.db loses uploaded media files in pb_data/storage/.", Remediation: "Archive both sqlite3 .backup output AND pb_data/storage/.", CWE: "CWE-522"},
		{ID: "INF-BP-009", Category: "blueprint", Languages: []model.Language{model.LangInfra}, Severity: model.SevHigh, Title: "Blueprint #9: CrowdSec Cloudflare Worker Bouncer on Free Plan", Description: "Worker bouncer risks exhausting the 100k req/day Free Worker quota and uses ~200 MB VPS RAM.", Remediation: "Skip Worker bouncer on small single-VPS free-plan deployments; rely on CF WAF + loopback + Zero Trust.", CWE: "CWE-400"},
		{ID: "INF-BP-010", Category: "blueprint", Languages: []model.Language{model.LangInfra}, Severity: model.SevHigh, Title: "Blueprint #10: CAA digicert.com trap or unauthenticated clone-ping", Description: "CAA listing only digicert.com breaks Universal SSL renewal; unauthenticated /api/clone-ping enables Telegram DoS.", Remediation: "Include letsencrypt.org, pki.goog, ssl.com, sectigo.com in CAA and authenticate/rate-limit webhook pings.", CWE: "CWE-295"},
	}
}

func isBlueprintDoc(file walker.FileEntry) bool {
	base := strings.ToLower(file.Base)
	p := strings.ToLower(file.RelPath)
	if file.Ext == ".md" && (strings.Contains(base, "security") && strings.Contains(base, "blueprint")) {
		return true
	}
	if file.Ext == ".md" && (strings.HasPrefix(p, "deploy/") || strings.HasPrefix(p, "infra/") || strings.Contains(p, "/deploy/") || strings.Contains(p, "/infra/")) {
		return true
	}
	if file.Ext == ".tf" || file.Ext == ".tfvars" || strings.HasPrefix(base, "caddyfile") || (strings.Contains(base, "backup") && file.Ext == ".sh") {
		return true
	}
	return false
}

func auditBlueprint(file walker.FileEntry) []model.Finding {
	if !isBlueprintDoc(file) || file.IsBinary || file.IsTooLarge || len(file.Content) == 0 {
		return nil
	}
	text := string(file.Content)
	lower := strings.ToLower(text)
	lines := strings.Split(text, "\n")
	metas := metaMap(BlueprintRuleMetas())
	var out []model.Finding

	// INF-BP-001
	if strings.Contains(lower, "x-real-ip") && !strings.Contains(lower, "trustedproxy") && !strings.Contains(lower, "trust proxy") {
		out = append(out, infFinding(metas["INF-BP-001"], file, 1, "X-Real-IP without trustedProxy", ""))
	}
	// INF-BP-002
	for i, l := range lines {
		ll := strings.ToLower(l)
		if reBPEmailObf.MatchString(l) && !strings.Contains(ll, "off") && !strings.Contains(ll, "disable") && !strings.Contains(ll, "never") {
			out = append(out, infFinding(metas["INF-BP-002"], file, i+1, l, ""))
			break
		}
	}
	// INF-BP-003
	if strings.Contains(lower, "cross-origin-resource-policy") && strings.Contains(lower, "same-origin") && !strings.Contains(scrubCrossOriginHeaderNames(lower), "cross-origin") {
		out = append(out, infFinding(metas["INF-BP-003"], file, 1, "CORP same-origin without cross-origin OG override", ""))
	}
	// INF-BP-004
	if strings.Contains(lower, "content-security-policy") && (strings.Contains(lower, "turnstile") || strings.Contains(lower, "zero trust") || strings.Contains(lower, "cloudflare access")) {
		if !strings.Contains(lower, "challenges.cloudflare.com") || !strings.Contains(lower, "cloudflareaccess.com") {
			out = append(out, infFinding(metas["INF-BP-004"], file, 1, "CSP missing challenges.cloudflare.com or cloudflareaccess.com", ""))
		}
	}
	// INF-BP-005
	if strings.Contains(lower, "/admin/*") && !strings.Contains(lower, "/api/*admin*") && !strings.Contains(lower, "/admin*") {
		out = append(out, infFinding(metas["INF-BP-005"], file, 1, "/admin/* rule missing /admin* & /api/*admin*", ""))
	}
	// INF-BP-006
	for i, l := range lines {
		ll := strings.ToLower(l)
		if reBPBotFight.MatchString(l) && !strings.Contains(ll, "off") && !strings.Contains(ll, "disable") && !strings.Contains(ll, "test") {
			out = append(out, infFinding(metas["INF-BP-006"], file, i+1, l, ""))
			break
		}
	}
	// INF-BP-007
	if strings.Contains(lower, "immutable") && (strings.Contains(lower, "/media/") || strings.Contains(lower, "/og-banner.png")) {
		for i, l := range lines {
			ll := strings.ToLower(l)
			if strings.Contains(ll, "immutable") && (strings.Contains(ll, "/media/") || strings.Contains(ll, "/og-banner.png")) && !strings.Contains(ll, "never") && !strings.Contains(ll, "no-cache") {
				out = append(out, infFinding(metas["INF-BP-007"], file, i+1, l, ""))
				break
			}
		}
	}
	// INF-BP-008
	if strings.Contains(lower, "data.db") && strings.Contains(lower, "backup") && !strings.Contains(lower, "storage") {
		out = append(out, infFinding(metas["INF-BP-008"], file, 1, "data.db backup omitting pb_data/storage/", ""))
	}
	// INF-BP-009
	for i, l := range lines {
		ll := strings.ToLower(l)
		if reBPCrowdSec.MatchString(l) && !strings.Contains(ll, "skip") && !strings.Contains(ll, "avoid") && !strings.Contains(ll, "don't") && !strings.Contains(ll, "do not") {
			out = append(out, infFinding(metas["INF-BP-009"], file, i+1, l, ""))
			break
		}
	}
	// INF-BP-010
	for i, l := range lines {
		ll := strings.ToLower(l)
		if reBPDigiCert.MatchString(l) && strings.Contains(ll, "caa") && !strings.Contains(ll, "ssl.com") && !strings.Contains(ll, "sectigo.com") {
			out = append(out, infFinding(metas["INF-BP-010"], file, i+1, l, "CAA record lists digicert.com without Cloudflare Universal SSL CAs (ssl.com, sectigo.com)."))
			break
		}
		if reBPClonePin.MatchString(l) && !strings.Contains(ll, "auth") && !strings.Contains(ll, "secret") && !strings.Contains(ll, "rate") {
			out = append(out, infFinding(metas["INF-BP-010"], file, i+1, l, "Unauthenticated /api/clone-ping webhook risks Telegram notification DoS."))
			break
		}
	}
	return out
}

// AllInfraRuleMetas returns metadata for all 32 infrastructure & blueprint rules.
func AllInfraRuleMetas() []model.RuleMeta {
	var all []model.RuleMeta
	all = append(all, CaddyRuleMetas()...)
	all = append(all, NginxRuleMetas()...)
	all = append(all, DockerRuleMetas()...)
	all = append(all, SystemdCFRuleMetas()...)
	all = append(all, BlueprintRuleMetas()...)
	sort.Slice(all, func(i, j int) bool { return all[i].ID < all[j].ID })
	return all
}

// AuditFiles runs all infra and blueprint auditors over collected FileEntry items.
func AuditFiles(entries []walker.FileEntry) []model.Finding {
	var all []model.Finding
	for _, f := range entries {
		all = append(all, auditCaddy(f)...)
		all = append(all, auditNginx(f)...)
		all = append(all, auditDocker(f)...)
		all = append(all, auditSystemdCFBackup(f)...)
		all = append(all, auditBlueprint(f)...)
	}
	return model.DeduplicateAndSort(all)
}

func metaMap(list []model.RuleMeta) map[string]model.RuleMeta {
	m := make(map[string]model.RuleMeta, len(list))
	for _, item := range list {
		m[item.ID] = item
	}
	return m
}

func infFinding(meta model.RuleMeta, file walker.FileEntry, line int, evidence, msgOverride string) model.Finding {
	msg := meta.Description
	if msgOverride != "" {
		msg = msgOverride
	}
	return model.Finding{
		RuleID:      meta.ID,
		Category:    meta.Category,
		Language:    model.LangInfra,
		Severity:    meta.Severity,
		Confidence:  model.ConfHigh,
		Title:       meta.Title,
		Message:     msg,
		File:        file.RelPath,
		Line:        line,
		Evidence:    evidence,
		Remediation: meta.Remediation,
		CWE:         meta.CWE,
	}
}

func windowLines(lines []string, idx, before, after int) string {
	start := idx + before
	if start < 0 {
		start = 0
	}
	end := idx + after + 1
	if end > len(lines) {
		end = len(lines)
	}
	return strings.Join(lines[start:end], "\n")
}

func scrubCrossOriginHeaderNames(lower string) string {
	s := strings.ReplaceAll(lower, "cross-origin-resource-policy", "")
	s = strings.ReplaceAll(s, "cross-origin-opener-policy", "")
	s = strings.ReplaceAll(s, "cross-origin-embedder-policy", "")
	return s
}
