package rules

import (
	"path"
	"regexp"
	"strings"

	"github.com/lustresense/secopt/internal/model"
	"github.com/lustresense/secopt/internal/walker"
)

var (
	reJSVueSvelteHTML   = regexp.MustCompile(`v-html\s*=|\{@html\b|bypassSecurityTrust(?:Html|Script|Url)\s*\(`)
	reJSProtoPollute    = regexp.MustCompile(`__proto__|constructor\.prototype`)
	reJSDynamicMerge    = regexp.MustCompile(`target\[[a-zA-Z_$][\w$]*\]\s*=\s*(?:src|source|obj)\[`)
	reJSUnsafeHref      = regexp.MustCompile(`(?i)href\s*=\s*["']\s*javascript:|(?:window\.)?location\.href\s*=\s*([^;"'\n]+)`)
	reJSLocalStorage    = regexp.MustCompile(`(?i)(?:window\.)?localStorage\.setItem\s*\(\s*["'][^"']*(?:token|auth|jwt|admin|session|bearer)[^"']*["']`)
	reJSNoSQL           = regexp.MustCompile(`\$where\s*:|findOne\s*\(\s*req\.body\s*\)|find\s*\(\s*req\.body\s*\)`)
	reJSInsecureCookie  = regexp.MustCompile(`res\.cookie\s*\(`)
	reJSReDoS           = regexp.MustCompile(`/(?:[^/\n\\]|\\.)*\([^)\n]*[+*][^)\n]*\)[+*](?:[^/\n\\]|\\.)*/`)
	reJSCanvasImageData = regexp.MustCompile(`\bgetImageData\s*\(|willReadFrequently\s*:\s*true`)
	reJSWebAudioNode    = regexp.MustCompile(`\b(?:createBiquadFilter|createGain)\s*\(`)
	reJSSetInterval     = regexp.MustCompile(`\bsetInterval\s*\(`)
	reJSFetchCall       = regexp.MustCompile(`\bfetch\s*\(`)
	reJSWebGLDebug      = regexp.MustCompile(`\bWEBGL_debug_renderer_info\b`)
	reJSSourceMapURL    = regexp.MustCompile(`(?m)^(?://#|/\*#)\s*sourceMappingURL=`)
	reJSAdminClientLoad = regexp.MustCompile(`client:load\b`)
)

func jsTSRules() []Rule {
	return []Rule{
		// JS-001
		lineRule{
			meta: model.RuleMeta{
				ID: "JS-001", Category: "web",
				Languages: []model.Language{model.LangJSTS}, Severity: model.SevHigh,
				Title: "Framework raw HTML bypass (Vue/Svelte/Angular)", Description: "v-html, {@html}, or bypassSecurityTrust* renders unsanitized HTML/URLs.",
				Remediation: "Sanitize explicitly with DOMPurify.sanitize() before rendering.", CWE: "CWE-79",
			},
			check: func(sc *ScanContext, file walker.FileEntry, lines []string) []model.Finding {
				var out []model.Finding
				for i, line := range lines {
					if IsCommentLine(line, file.Language) {
						continue
					}
					if reJSVueSvelteHTML.MatchString(line) && !strings.Contains(line, "DOMPurify.sanitize") && !strings.Contains(line, "sanitizeHtml") {
						out = append(out, makeFinding(jsMeta("JS-001"), file, i+1, line, ""))
					}
				}
				return out
			},
		},
		// JS-002
		lineRule{
			meta: model.RuleMeta{
				ID: "JS-002", Category: "web",
				Languages: []model.Language{model.LangJSTS}, Severity: model.SevHigh,
				Title: "Potential prototype pollution", Description: "Direct __proto__/constructor.prototype access or unguarded dynamic object merge allows prototype pollution.",
				Remediation: "Reject '__proto__', 'constructor', and 'prototype' keys or use Object.create(null) / Map.", CWE: "CWE-1321",
			},
			check: func(sc *ScanContext, file walker.FileEntry, lines []string) []model.Finding {
				var out []model.Finding
				for i, line := range lines {
					if IsCommentLine(line, file.Language) {
						continue
					}
					if reJSProtoPollute.MatchString(line) {
						// Ignore explicit blocklist checks.
						if strings.Contains(line, "===") && (strings.Contains(line, "return") || strings.Contains(line, "continue") || strings.Contains(line, "throw")) {
							continue
						}
						out = append(out, makeFinding(jsMeta("JS-002"), file, i+1, line, ""))
					} else if reJSDynamicMerge.MatchString(line) {
						win := SurroundingWindow(lines, i, 3, 0)
						if !strings.Contains(win, "__proto__") && !strings.Contains(win, "Object.hasOwn") && !strings.Contains(win, "hasOwnProperty") {
							out = append(out, makeFinding(jsMeta("JS-002"), file, i+1, line, ""))
						}
					}
				}
				return out
			},
		},
		// JS-003
		lineRule{
			meta: model.RuleMeta{
				ID: "JS-003", Category: "web",
				Languages: []model.Language{model.LangJSTS}, Severity: model.SevHigh,
				Title: "Unsafe javascript: URI or unvalidated location.href redirect", Description: "Assigning untrusted input to location.href or using javascript: links enables XSS.",
				Remediation: "Validate URLs through a safeHref() helper allowing only http:, https:, mailto:, or relative paths.", CWE: "CWE-79",
			},
			check: func(sc *ScanContext, file walker.FileEntry, lines []string) []model.Finding {
				var out []model.Finding
				for i, line := range lines {
					if IsCommentLine(line, file.Language) {
						continue
					}
					if reJSUnsafeHref.MatchString(line) {
						if strings.Contains(line, "safeHref") || strings.Contains(line, "startsWith(\"/\")") || strings.Contains(line, "encodeURIComponent") {
							continue
						}
						out = append(out, makeFinding(jsMeta("JS-003"), file, i+1, line, ""))
					}
				}
				return out
			},
		},
		// JS-004
		lineRule{
			meta: model.RuleMeta{
				ID: "JS-004", Category: "web",
				Languages: []model.Language{model.LangJSTS}, Severity: model.SevMedium,
				Title: "Auth token persisted in localStorage", Description: "Storing bearer/admin/session tokens in localStorage increases XSS blast radius across tabs and restarts.",
				Remediation: "Prefer HttpOnly Secure SameSite cookies or ephemeral sessionStorage when unavoidable.", CWE: "CWE-922",
			},
			check: func(sc *ScanContext, file walker.FileEntry, lines []string) []model.Finding {
				var out []model.Finding
				for i, line := range lines {
					if IsCommentLine(line, file.Language) {
						continue
					}
					if reJSLocalStorage.MatchString(strings.ToLower(line)) {
						out = append(out, makeFinding(jsMeta("JS-004"), file, i+1, line, ""))
					}
				}
				return out
			},
		},
		// JS-005
		fileRule{
			meta: model.RuleMeta{
				ID: "JS-005", Category: "web",
				Languages: []model.Language{model.LangJSTS}, Severity: model.SevHigh,
				Title: "NoSQL injection or insecure Express middleware/cookie", Description: "Raw req.body query injection ($where/findOne(req.body)), missing helmet(), or cookie missing httpOnly/secure.",
				Remediation: "Validate query fields explicitly, install helmet(), and set httpOnly: true, secure: true on auth cookies.", CWE: "CWE-943",
			},
			check: func(sc *ScanContext, file walker.FileEntry) []model.Finding {
				if file.IsBinary || file.IsTooLarge || len(file.Content) == 0 {
					return nil
				}
				lines := SplitLines(file.Content)
				var out []model.Finding
				full := string(file.Content)
				for i, line := range lines {
					if IsCommentLine(line, file.Language) {
						continue
					}
					if reJSNoSQL.MatchString(line) {
						out = append(out, makeFinding(jsMeta("JS-005"), file, i+1, line, "Potential NoSQL operator injection."))
					}
					if reJSInsecureCookie.MatchString(line) {
						win := CallWindow(lines, i, 3)
						if !strings.Contains(win, "httpOnly: true") || !strings.Contains(win, "secure: true") {
							out = append(out, makeFinding(jsMeta("JS-005"), file, i+1, line, "res.cookie() missing explicit httpOnly: true or secure: true."))
						}
					}
				}
				if strings.Contains(full, "express()") && !strings.Contains(full, "helmet(") {
					out = append(out, makeFinding(jsMeta("JS-005"), file, 1, "express()", "Express app initialized without helmet() security headers middleware."))
				}
				return out
			},
		},
		// JS-006
		lineRule{
			meta: model.RuleMeta{
				ID: "JS-006", Category: "web",
				Languages: []model.Language{model.LangJSTS}, Severity: model.SevMedium,
				Title: "Potential ReDoS nested quantifier regex", Description: "Nested quantifiers like (a+)+ can cause catastrophic backtracking on crafted inputs.",
				Remediation: "Rewrite regex without nested quantifiers or switch to linear-time matching.", CWE: "CWE-1333",
			},
			check: func(sc *ScanContext, file walker.FileEntry, lines []string) []model.Finding {
				var out []model.Finding
				for i, line := range lines {
					if IsCommentLine(line, file.Language) {
						continue
					}
					if reJSReDoS.MatchString(line) {
						out = append(out, makeFinding(jsMeta("JS-006"), file, i+1, line, ""))
					}
				}
				return out
			},
		},
		// JS-007
		lineRule{
			meta: model.RuleMeta{
				ID: "JS-007", Category: "web",
				Languages: []model.Language{model.LangJSTS}, Severity: model.SevHigh,
				Title: "Canvas getImageData/willReadFrequently mobile OOM risk", Description: "Storing full ImageData snapshots or forcing CPU canvas readback can exhaust mobile browser memory.",
				Remediation: "Store compact vector strokes/deltas or bounded JPEG/Blob snapshots instead of raw ImageData arrays.", CWE: "CWE-770",
			},
			check: func(sc *ScanContext, file walker.FileEntry, lines []string) []model.Finding {
				full := strings.ToLower(string(file.Content))
				var out []model.Finding
				for i, line := range lines {
					if IsCommentLine(line, file.Language) {
						continue
					}
					if reJSCanvasImageData.MatchString(line) {
						if strings.Contains(full, "history") || strings.Contains(full, "undo") || strings.Contains(line, "willReadFrequently") {
							out = append(out, makeFinding(jsMeta("JS-007"), file, i+1, line, ""))
						}
					}
				}
				return out
			},
		},
		// JS-008
		fileRule{
			meta: model.RuleMeta{
				ID: "JS-008", Category: "web",
				Languages: []model.Language{model.LangJSTS}, Severity: model.SevMedium,
				Title: "WebAudio node or setInterval leak risk", Description: "Audio nodes created repeatedly without disconnect() or setInterval without clearInterval() leak memory/CPU.",
				Remediation: "Disconnect audio nodes in cleanup handlers and pair every setInterval with clearInterval.", CWE: "CWE-401",
			},
			check: func(sc *ScanContext, file walker.FileEntry) []model.Finding {
				if file.IsBinary || file.IsTooLarge || len(file.Content) == 0 {
					return nil
				}
				full := string(file.Content)
				lines := SplitLines(file.Content)
				var out []model.Finding
				hasDisconnect := strings.Contains(full, ".disconnect(")
				hasClearInterval := strings.Contains(full, "clearInterval(")
				for i, line := range lines {
					if IsCommentLine(line, file.Language) {
						continue
					}
					if reJSWebAudioNode.MatchString(line) && !hasDisconnect {
						out = append(out, makeFinding(jsMeta("JS-008"), file, i+1, line, "WebAudio node created without any .disconnect() cleanup in file."))
					}
					if reJSSetInterval.MatchString(line) && !hasClearInterval {
						out = append(out, makeFinding(jsMeta("JS-008"), file, i+1, line, "setInterval() called without clearInterval() cleanup in file."))
					}
				}
				return out
			},
		},
		// JS-009
		fileRule{
			meta: model.RuleMeta{
				ID: "JS-009", Category: "web",
				Languages: []model.Language{model.LangJSTS}, Severity: model.SevLow,
				Title: "fetch() missing timeout or WebGL fingerprint API", Description: "Network fetch without AbortController/AbortSignal.timeout can hang indefinitely; WEBGL_debug_renderer_info exposes GPU fingerprint.",
				Remediation: "Pass signal: AbortSignal.timeout(10000) to fetch() and avoid unnecessary GPU debug renderer queries.", CWE: "CWE-400",
			},
			check: func(sc *ScanContext, file walker.FileEntry) []model.Finding {
				if file.IsBinary || file.IsTooLarge || len(file.Content) == 0 {
					return nil
				}
				full := string(file.Content)
				lines := SplitLines(file.Content)
				var out []model.Finding
				hasAbort := strings.Contains(full, "AbortController") || strings.Contains(full, "AbortSignal.timeout")
				reportedFetch := false
				for i, line := range lines {
					if IsCommentLine(line, file.Language) {
						continue
					}
					if !reportedFetch && reJSFetchCall.MatchString(line) && !hasAbort {
						out = append(out, makeFinding(jsMeta("JS-009"), file, i+1, line, "fetch() called without AbortController/AbortSignal.timeout in file."))
						reportedFetch = true
					}
					if reJSWebGLDebug.MatchString(line) {
						out = append(out, makeFinding(jsMeta("JS-009"), file, i+1, line, "WEBGL_debug_renderer_info may trigger browser fingerprinting concerns."))
					}
				}
				return out
			},
		},
		// JS-010
		fileRule{
			meta: model.RuleMeta{
				ID: "JS-010", Category: "web",
				Languages: []model.Language{model.LangJSTS}, Severity: model.SevMedium,
				Title: "Build config missing esbuild.drop or enabling sourcemap", Description: "Production Vite/Astro build config should strip console/debugger and disable public source maps.",
				Remediation: "Set esbuild: { drop: [\"console\", \"debugger\"] } and build: { sourcemap: false }.", CWE: "CWE-540",
				Fixable: true,
			},
			check: func(sc *ScanContext, file walker.FileEntry) []model.Finding {
				base := strings.ToLower(file.Base)
				if !strings.HasPrefix(base, "astro.config.") && !strings.HasPrefix(base, "vite.config.") {
					return nil
				}
				full := string(file.Content)
				var out []model.Finding
				if !strings.Contains(full, "drop:") && !strings.Contains(full, "drop :") {
					out = append(out, makeFinding(jsMeta("JS-010"), file, 1, base, "Config missing esbuild.drop (console/debugger)."))
				}
				if strings.Contains(strings.ReplaceAll(full, " ", ""), "sourcemap:true") {
					out = append(out, makeFinding(jsMeta("JS-010"), file, 1, "sourcemap: true", "Production source maps enabled in build config."))
				}
				return out
			},
		},
		// JS-011
		fileRule{
			meta: model.RuleMeta{
				ID: "JS-011", Category: "web",
				Languages: []model.Language{model.LangJSTS, model.LangUniversal}, Severity: model.SevHigh,
				Title: "Leaked source map in public/build output", Description: "Public .map files or sourceMappingURL comments expose original source code and internal structure.",
				Remediation: "Remove *.map files from dist/public/pb_public and disable sourcemap generation in production.", CWE: "CWE-540",
				Fixable: true,
			},
			check: func(sc *ScanContext, file walker.FileEntry) []model.Finding {
				if !file.IsBuildOut {
					return nil
				}
				if file.Ext == ".map" {
					return []model.Finding{makeFinding(jsMeta("JS-011"), file, 1, file.RelPath, "Leaked source map file in public/build output.")}
				}
				if (file.Ext == ".js" || file.Ext == ".css") && len(file.Content) > 0 {
					lines := SplitLines(file.Content)
					for i, line := range lines {
						if reJSSourceMapURL.MatchString(line) {
							return []model.Finding{makeFinding(jsMeta("JS-011"), file, i+1, line, "sourceMappingURL reference leaked inside built asset.")}
						}
					}
				}
				return nil
			},
		},
		// JS-012
		fileRule{
			meta: model.RuleMeta{
				ID: "JS-012", Category: "web",
				Languages: []model.Language{model.LangJSTS, model.LangInfra, model.LangUniversal}, Severity: model.SevMedium,
				Title: "Web build/SEO hygiene issue (robots/404/admin/oversized GIF)", Description: "robots.txt missing admin/AI crawler disallow, 404.astro missing noindex, admin.astro using client:load, or GIF > 1 MB.",
				Remediation: "Run secopt fix for robots.txt, add noindex on 404, use client:only on admin pages, and convert large GIFs to WebP/MP4.", CWE: "CWE-200",
				Fixable: true,
			},
			check: func(sc *ScanContext, file walker.FileEntry) []model.Finding {
				base := strings.ToLower(path.Base(file.RelPath))
				var out []model.Finding
				if base == "robots.txt" && len(file.Content) > 0 {
					lower := strings.ToLower(string(file.Content))
					if !strings.Contains(lower, "disallow: /admin") || !strings.Contains(lower, "gptbot") {
						out = append(out, makeFinding(jsMeta("JS-012"), file, 1, "robots.txt", "robots.txt missing Disallow: /admin or AI crawler denylist (GPTBot/ClaudeBot/etc.)."))
					}
				}
				if base == "404.astro" && len(file.Content) > 0 {
					if !strings.Contains(strings.ToLower(string(file.Content)), "noindex") {
						f := makeFinding(jsMeta("JS-012"), file, 1, "404.astro", "404.astro missing robots noindex meta tag.")
						f.Fixable = false
						out = append(out, f)
					}
				}
				if base == "admin.astro" && len(file.Content) > 0 {
					if reJSAdminClientLoad.MatchString(string(file.Content)) {
						f := makeFinding(jsMeta("JS-012"), file, 1, "client:load", "admin.astro uses client:load instead of client:only (risks SSR leakage/hydration mismatch).")
						f.Fixable = false
						out = append(out, f)
					}
				}
				if file.Ext == ".gif" && file.Size > 1024*1024 {
					f := makeFinding(jsMeta("JS-012"), file, 1, file.RelPath, "Oversized static GIF (> 1 MB) degrades mobile load performance.")
					f.Fixable = false
					out = append(out, f)
				}
				return out
			},
		},
	}
}

var jsMetaCache = map[string]model.RuleMeta{
	"JS-001": {ID: "JS-001", Category: "web", Languages: []model.Language{model.LangJSTS}, Severity: model.SevHigh, Title: "Framework raw HTML bypass (Vue/Svelte/Angular)", Description: "v-html, {@html}, or bypassSecurityTrust* renders unsanitized HTML/URLs.", Remediation: "Sanitize explicitly with DOMPurify.sanitize() before rendering.", CWE: "CWE-79"},
	"JS-002": {ID: "JS-002", Category: "web", Languages: []model.Language{model.LangJSTS}, Severity: model.SevHigh, Title: "Potential prototype pollution", Description: "Direct __proto__/constructor.prototype access or unguarded dynamic object merge allows prototype pollution.", Remediation: "Reject '__proto__', 'constructor', and 'prototype' keys or use Object.create(null) / Map.", CWE: "CWE-1321"},
	"JS-003": {ID: "JS-003", Category: "web", Languages: []model.Language{model.LangJSTS}, Severity: model.SevHigh, Title: "Unsafe javascript: URI or unvalidated location.href redirect", Description: "Assigning untrusted input to location.href or using javascript: links enables XSS.", Remediation: "Validate URLs through a safeHref() helper allowing only http:, https:, mailto:, or relative paths.", CWE: "CWE-79"},
	"JS-004": {ID: "JS-004", Category: "web", Languages: []model.Language{model.LangJSTS}, Severity: model.SevMedium, Title: "Auth token persisted in localStorage", Description: "Storing bearer/admin/session tokens in localStorage increases XSS blast radius across tabs and restarts.", Remediation: "Prefer HttpOnly Secure SameSite cookies or ephemeral sessionStorage when unavoidable.", CWE: "CWE-922"},
	"JS-005": {ID: "JS-005", Category: "web", Languages: []model.Language{model.LangJSTS}, Severity: model.SevHigh, Title: "NoSQL injection or insecure Express middleware/cookie", Description: "Raw req.body query injection ($where/findOne(req.body)), missing helmet(), or cookie missing httpOnly/secure.", Remediation: "Validate query fields explicitly, install helmet(), and set httpOnly: true, secure: true on auth cookies.", CWE: "CWE-943"},
	"JS-006": {ID: "JS-006", Category: "web", Languages: []model.Language{model.LangJSTS}, Severity: model.SevMedium, Title: "Potential ReDoS nested quantifier regex", Description: "Nested quantifiers like (a+)+ can cause catastrophic backtracking on crafted inputs.", Remediation: "Rewrite regex without nested quantifiers or switch to linear-time matching.", CWE: "CWE-1333"},
	"JS-007": {ID: "JS-007", Category: "web", Languages: []model.Language{model.LangJSTS}, Severity: model.SevHigh, Title: "Canvas getImageData/willReadFrequently mobile OOM risk", Description: "Storing full ImageData snapshots or forcing CPU canvas readback can exhaust mobile browser memory.", Remediation: "Store compact vector strokes/deltas or bounded JPEG/Blob snapshots instead of raw ImageData arrays.", CWE: "CWE-770"},
	"JS-008": {ID: "JS-008", Category: "web", Languages: []model.Language{model.LangJSTS}, Severity: model.SevMedium, Title: "WebAudio node or setInterval leak risk", Description: "Audio nodes created repeatedly without disconnect() or setInterval without clearInterval() leak memory/CPU.", Remediation: "Disconnect audio nodes in cleanup handlers and pair every setInterval with clearInterval.", CWE: "CWE-401"},
	"JS-009": {ID: "JS-009", Category: "web", Languages: []model.Language{model.LangJSTS}, Severity: model.SevLow, Title: "fetch() missing timeout or WebGL fingerprint API", Description: "Network fetch without AbortController/AbortSignal.timeout can hang indefinitely; WEBGL_debug_renderer_info exposes GPU fingerprint.", Remediation: "Pass signal: AbortSignal.timeout(10000) to fetch() and avoid unnecessary GPU debug renderer queries.", CWE: "CWE-400"},
	"JS-010": {ID: "JS-010", Category: "web", Languages: []model.Language{model.LangJSTS}, Severity: model.SevMedium, Title: "Build config missing esbuild.drop or enabling sourcemap", Description: "Production Vite/Astro build config should strip console/debugger and disable public source maps.", Remediation: "Set esbuild: { drop: [\"console\", \"debugger\"] } and build: { sourcemap: false }.", CWE: "CWE-540", Fixable: true},
	"JS-011": {ID: "JS-011", Category: "web", Languages: []model.Language{model.LangJSTS, model.LangUniversal}, Severity: model.SevHigh, Title: "Leaked source map in public/build output", Description: "Public .map files or sourceMappingURL comments expose original source code and internal structure.", Remediation: "Remove *.map files from dist/public/pb_public and disable sourcemap generation in production.", CWE: "CWE-540", Fixable: true},
	"JS-012": {ID: "JS-012", Category: "web", Languages: []model.Language{model.LangJSTS, model.LangInfra, model.LangUniversal}, Severity: model.SevMedium, Title: "Web build/SEO hygiene issue (robots/404/admin/oversized GIF)", Description: "robots.txt missing admin/AI crawler disallow, 404.astro missing noindex, admin.astro using client:load, or GIF > 1 MB.", Remediation: "Run secopt fix for robots.txt, add noindex on 404, use client:only on admin pages, and convert large GIFs to WebP/MP4.", CWE: "CWE-200", Fixable: true},
}

func jsMeta(id string) model.RuleMeta { return jsMetaCache[id] }
