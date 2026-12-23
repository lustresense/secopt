package rules

import (
	"regexp"
	"strings"

	"github.com/lustresense/secopt/internal/model"
	"github.com/lustresense/secopt/internal/walker"
)

var (
	rePBRealIP         = regexp.MustCompile(`\brealIP\s*\(\s*\)`)
	rePBFileType       = regexp.MustCompile(`type\s*:\s*["']file["']`)
	rePBPublicCreate   = regexp.MustCompile(`createRule\s*:\s*["']\s*["']`)
	rePBStoreCall      = regexp.MustCompile(`\$app\.store\s*\(`)
	reSQLOrderBy       = regexp.MustCompile(`(?i)\b(?:ORDER\s+BY|sort\s*[:=])\s*["']?\s*[-+]?(sort_order|created_at|updated_at)\b`)
	rePBArrayField     = regexp.MustCompile(`(?i)\b(?:images_urls|tags|attachments|files)\b`)
	reSupabaseDisable  = regexp.MustCompile(`(?i)DISABLE\s+ROW\s+LEVEL\s+SECURITY`)
	reSupabaseSvcRole  = regexp.MustCompile(`(?i)(?:SUPABASE_SERVICE_ROLE_KEY|service_role)`)
	rePrismaRawUnsafe  = regexp.MustCompile(`\$(?:queryRawUnsafe|executeRawUnsafe)\s*\(`)
)

func baasDBRules() []Rule {
	return []Rule{
		// DB-001
		fileRule{
			meta: model.RuleMeta{
				ID: "DB-001", Category: "baas",
				Languages: []model.Language{model.LangBaaSDB}, Severity: model.SevCritical,
				Title: "PocketBase realIP() used without trustedProxy configuration", Description: "Calling e.realIP() without configuring trustedProxy.headers breaks IP isolation and can cause global lockout/DoS.",
				Remediation: "Add a migration setting settings.trustedProxy.headers = [\"X-Real-IP\"] and useLeftmostIP = false.", CWE: "CWE-290",
			},
			check: func(sc *ScanContext, file walker.FileEntry) []model.Finding {
				if file.IsBinary || file.IsTooLarge || len(file.Content) == 0 {
					return nil
				}
				if !strings.Contains(strings.ToLower(file.RelPath), "pb_hooks") && !sc.SnippetMode {
					return nil
				}
				lines := SplitLines(file.Content)
				if repoHasTrustedProxy(sc) {
					return nil
				}
				var out []model.Finding
				for i, line := range lines {
					if IsCommentLine(line, file.Language) {
						continue
					}
					if rePBRealIP.MatchString(line) {
						out = append(out, makeFinding(dbMeta("DB-001"), file, i+1, line, ""))
					}
				}
				return out
			},
		},
		// DB-002
		lineRule{
			meta: model.RuleMeta{
				ID: "DB-002", Category: "baas",
				Languages: []model.Language{model.LangBaaSDB}, Severity: model.SevHigh,
				Title: "PocketBase file field allows SVG or omits raster MIME allowlist", Description: "Allowing image/svg+xml or omitting mimeTypes on file uploads creates stored XSS risk.",
				Remediation: "Restrict mimeTypes explicitly to safe raster formats (image/jpeg, image/png, image/webp).", CWE: "CWE-434",
			},
			check: func(sc *ScanContext, file walker.FileEntry, lines []string) []model.Finding {
				var out []model.Finding
				for i, line := range lines {
					if IsCommentLine(line, file.Language) {
						continue
					}
					if strings.Contains(line, "image/svg+xml") {
						out = append(out, makeFinding(dbMeta("DB-002"), file, i+1, line, "image/svg+xml allowed in file field mimeTypes (stored XSS risk)."))
					} else if rePBFileType.MatchString(line) {
						win := CallWindow(lines, i, 8)
						if !strings.Contains(win, "mimeTypes") {
							out = append(out, makeFinding(dbMeta("DB-002"), file, i+1, line, "PocketBase file field omits explicit mimeTypes allowlist."))
						}
					}
				}
				return out
			},
		},
		// DB-003
		lineRule{
			meta: model.RuleMeta{
				ID: "DB-003", Category: "baas",
				Languages: []model.Language{model.LangBaaSDB}, Severity: model.SevHigh,
				Title: "Public writable PocketBase collection lacks anti-spam/cap guards", Description: "createRule: \"\" allows anonymous writes; verify link filtering, rate limiting, and table cap/ring-buffer exist.",
				Remediation: "Enforce hook validation (block arbitrary URLs, rate-limit writes, cap row count) or require auth.", CWE: "CWE-770",
			},
			check: func(sc *ScanContext, file walker.FileEntry, lines []string) []model.Finding {
				full := strings.ToLower(string(file.Content))
				hasGuard := strings.Contains(full, "ratelimit") || strings.Contains(full, "rate_limit") || strings.Contains(full, "ring") || strings.Contains(full, "http://") || strings.Contains(full, "maxrows")
				if hasGuard {
					return nil
				}
				var out []model.Finding
				for i, line := range lines {
					if IsCommentLine(line, file.Language) {
						continue
					}
					if rePBPublicCreate.MatchString(line) {
						out = append(out, makeFinding(dbMeta("DB-003"), file, i+1, line, ""))
					}
				}
				return out
			},
		},
		// DB-004
		fileRule{
			meta: model.RuleMeta{
				ID: "DB-004", Category: "baas",
				Languages: []model.Language{model.LangBaaSDB}, Severity: model.SevHigh,
				Title: "PocketBase $app.store() rate limiter lacks atomic setFunc or cronAdd prune", Description: "Non-atomic store get/set races under concurrency and leaks memory without periodic cronAdd pruning.",
				Remediation: "Use atomic store.setFunc() and register cronAdd() cleanup for expired rate-limit buckets.", CWE: "CWE-362",
			},
			check: func(sc *ScanContext, file walker.FileEntry) []model.Finding {
				if file.IsBinary || file.IsTooLarge || len(file.Content) == 0 {
					return nil
				}
				full := string(file.Content)
				if !rePBStoreCall.MatchString(full) {
					return nil
				}
				lower := strings.ToLower(full)
				if !strings.Contains(lower, "rate") && !strings.Contains(lower, "limit") && !strings.Contains(lower, "ip") {
					return nil
				}
				if !strings.Contains(full, "setFunc") || !strings.Contains(full, "cronAdd") {
					lines := SplitLines(file.Content)
					for i, line := range lines {
						if rePBStoreCall.MatchString(line) {
							return []model.Finding{makeFinding(dbMeta("DB-004"), file, i+1, line, "")}
						}
					}
				}
				return nil
			},
		},
		// DB-005
		fileRule{
			meta: model.RuleMeta{
				ID: "DB-005", Category: "baas",
				Languages: []model.Language{model.LangBaaSDB}, Severity: model.SevMedium,
				Title: "SQLite/PocketBase schema missing index on sort column", Description: "Tables sorted by sort_order/created_at/updated_at without an explicit index risk full-table scans.",
				Remediation: "Add CREATE INDEX IF NOT EXISTS idx_<table>_<col> ON <table> (<col>) in migration.", CWE: "CWE-400",
			},
			check: func(sc *ScanContext, file walker.FileEntry) []model.Finding {
				if file.IsBinary || file.IsTooLarge || len(file.Content) == 0 {
					return nil
				}
				full := string(file.Content)
				if !reSQLOrderBy.MatchString(full) {
					return nil
				}
				lower := strings.ToLower(full)
				if strings.Contains(lower, "create index") || strings.Contains(lower, "indexes:") {
					return nil
				}
				lines := SplitLines(file.Content)
				for i, line := range lines {
					if reSQLOrderBy.MatchString(line) {
						return []model.Finding{makeFinding(dbMeta("DB-005"), file, i+1, line, "")}
					}
				}
				return nil
			},
		},
		// DB-006
		fileRule{
			meta: model.RuleMeta{
				ID: "DB-006", Category: "baas",
				Languages: []model.Language{model.LangBaaSDB}, Severity: model.SevMedium,
				Title: "Collection array field missing max upper bound", Description: "Array fields (images_urls, tags, attachments, files) without explicit length/count cap allow oversized payload DoS.",
				Remediation: "Enforce explicit maxSelect/length cap (e.g. <= 20) in migration or request validator.", CWE: "CWE-770",
			},
			check: func(sc *ScanContext, file walker.FileEntry) []model.Finding {
				if file.IsBinary || file.IsTooLarge || len(file.Content) == 0 {
					return nil
				}
				full := string(file.Content)
				if !rePBArrayField.MatchString(full) {
					return nil
				}
				lower := strings.ToLower(full)
				if strings.Contains(lower, "maxselect") || strings.Contains(lower, "maxlength") || strings.Contains(lower, ".length >") || strings.Contains(lower, ".length >=") || strings.Contains(lower, "slice(0,") {
					return nil
				}
				lines := SplitLines(file.Content)
				for i, line := range lines {
					if !IsCommentLine(line, file.Language) && rePBArrayField.MatchString(line) {
						return []model.Finding{makeFinding(dbMeta("DB-006"), file, i+1, line, "")}
					}
				}
				return nil
			},
		},
		// DB-007
		lineRule{
			meta: model.RuleMeta{
				ID: "DB-007", Category: "baas",
				Languages: []model.Language{model.LangBaaSDB, model.LangJSTS}, Severity: model.SevCritical,
				Title: "Supabase RLS disabled or service_role key exposed in client", Description: "Disabling Row Level Security or exposing service_role in browser code grants full database access.",
				Remediation: "Enable RLS with explicit policies and keep service_role strictly server-side.", CWE: "CWE-863",
			},
			check: func(sc *ScanContext, file walker.FileEntry, lines []string) []model.Finding {
				var out []model.Finding
				isClientPath := strings.Contains(strings.ToLower(file.RelPath), "public/") || strings.Contains(strings.ToLower(file.RelPath), "src/components/") || strings.Contains(strings.ToLower(file.RelPath), "src/pages/")
				for i, line := range lines {
					if IsCommentLine(line, file.Language) {
						continue
					}
					if reSupabaseDisable.MatchString(line) {
						out = append(out, makeFinding(dbMeta("DB-007"), file, i+1, line, ""))
					} else if isClientPath && reSupabaseSvcRole.MatchString(line) {
						out = append(out, makeFinding(dbMeta("DB-007"), file, i+1, line, "Supabase service_role referenced in client-side file."))
					}
				}
				return out
			},
		},
		// DB-008
		lineRule{
			meta: model.RuleMeta{
				ID: "DB-008", Category: "baas",
				Languages: []model.Language{model.LangBaaSDB, model.LangJSTS}, Severity: model.SevHigh,
				Title: "Prisma unsafe raw SQL query", Description: "$queryRawUnsafe/$executeRawUnsafe with interpolated strings enables SQL injection.",
				Remediation: "Use tagged template $queryRaw`...` / $executeRaw`...` with bound values.", CWE: "CWE-89",
			},
			check: func(sc *ScanContext, file walker.FileEntry, lines []string) []model.Finding {
				var out []model.Finding
				for i, line := range lines {
					if IsCommentLine(line, file.Language) {
						continue
					}
					if rePrismaRawUnsafe.MatchString(line) {
						out = append(out, makeFinding(dbMeta("DB-008"), file, i+1, line, ""))
					}
				}
				return out
			},
		},
	}
}

func repoHasTrustedProxy(sc *ScanContext) bool {
	if sc == nil {
		return false
	}
	for _, f := range sc.Files {
		if len(f.Content) == 0 {
			continue
		}
		lower := strings.ToLower(string(f.Content))
		if strings.Contains(lower, "trustedproxy") || strings.Contains(lower, "trust proxy") {
			return true
		}
	}
	return false
}

var dbMetaCache = map[string]model.RuleMeta{
	"DB-001": {ID: "DB-001", Category: "baas", Languages: []model.Language{model.LangBaaSDB}, Severity: model.SevCritical, Title: "PocketBase realIP() used without trustedProxy configuration", Description: "Calling e.realIP() without configuring trustedProxy.headers breaks IP isolation and can cause global lockout/DoS.", Remediation: "Add a migration setting settings.trustedProxy.headers = [\"X-Real-IP\"] and useLeftmostIP = false.", CWE: "CWE-290"},
	"DB-002": {ID: "DB-002", Category: "baas", Languages: []model.Language{model.LangBaaSDB}, Severity: model.SevHigh, Title: "PocketBase file field allows SVG or omits raster MIME allowlist", Description: "Allowing image/svg+xml or omitting mimeTypes on file uploads creates stored XSS risk.", Remediation: "Restrict mimeTypes explicitly to safe raster formats (image/jpeg, image/png, image/webp).", CWE: "CWE-434"},
	"DB-003": {ID: "DB-003", Category: "baas", Languages: []model.Language{model.LangBaaSDB}, Severity: model.SevHigh, Title: "Public writable PocketBase collection lacks anti-spam/cap guards", Description: "createRule: \"\" allows anonymous writes; verify link filtering, rate limiting, and table cap/ring-buffer exist.", Remediation: "Enforce hook validation (block arbitrary URLs, rate-limit writes, cap row count) or require auth.", CWE: "CWE-770"},
	"DB-004": {ID: "DB-004", Category: "baas", Languages: []model.Language{model.LangBaaSDB}, Severity: model.SevHigh, Title: "PocketBase $app.store() rate limiter lacks atomic setFunc or cronAdd prune", Description: "Non-atomic store get/set races under concurrency and leaks memory without periodic cronAdd pruning.", Remediation: "Use atomic store.setFunc() and register cronAdd() cleanup for expired rate-limit buckets.", CWE: "CWE-362"},
	"DB-005": {ID: "DB-005", Category: "baas", Languages: []model.Language{model.LangBaaSDB}, Severity: model.SevMedium, Title: "SQLite/PocketBase schema missing index on sort column", Description: "Tables sorted by sort_order/created_at/updated_at without an explicit index risk full-table scans.", Remediation: "Add CREATE INDEX IF NOT EXISTS idx_<table>_<col> ON <table> (<col>) in migration.", CWE: "CWE-400"},
	"DB-006": {ID: "DB-006", Category: "baas", Languages: []model.Language{model.LangBaaSDB}, Severity: model.SevMedium, Title: "Collection array field missing max upper bound", Description: "Array fields (images_urls, tags, attachments, files) without explicit length/count cap allow oversized payload DoS.", Remediation: "Enforce explicit maxSelect/length cap (e.g. <= 20) in migration or request validator.", CWE: "CWE-770"},
	"DB-007": {ID: "DB-007", Category: "baas", Languages: []model.Language{model.LangBaaSDB, model.LangJSTS}, Severity: model.SevCritical, Title: "Supabase RLS disabled or service_role key exposed in client", Description: "Disabling Row Level Security or exposing service_role in browser code grants full database access.", Remediation: "Enable RLS with explicit policies and keep service_role strictly server-side.", CWE: "CWE-863"},
	"DB-008": {ID: "DB-008", Category: "baas", Languages: []model.Language{model.LangBaaSDB, model.LangJSTS}, Severity: model.SevHigh, Title: "Prisma unsafe raw SQL query", Description: "$queryRawUnsafe/$executeRawUnsafe with interpolated strings enables SQL injection.", Remediation: "Use tagged template $queryRaw`...` / $executeRaw`...` with bound values.", CWE: "CWE-89"},
}

func dbMeta(id string) model.RuleMeta { return dbMetaCache[id] }
