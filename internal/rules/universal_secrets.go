package rules

import (
	"math"
	"path"
	"regexp"
	"strings"

	"github.com/lustresense/secopt/internal/model"
	"github.com/lustresense/secopt/internal/walker"
)

var (
	rePrivateKeyPEM   = regexp.MustCompile(`-----BEGIN (?:RSA|EC|OPENSSH|DSA|PGP) PRIVATE KEY-----`)
	reProviderTokens  = regexp.MustCompile(`\b(?:AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9_]{36,}|sk-ant-[A-Za-z0-9_-]{20,}|sk-(?:proj-)?[A-Za-z0-9_-]{32,}|sk_live_[A-Za-z0-9]{16,}|xox[baprs]-[A-Za-z0-9-]{16,}|AIza[0-9A-Za-z_-]{35}|\d{8,10}:[A-Za-z0-9_-]{35})\b`)
	reDBURI           = regexp.MustCompile(`(?i)\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://[^:\s'"]+:([^@\s'"]+)@([^\s'"]+)`)
	reSecretAssign    = regexp.MustCompile(`(?i)\b(?:secret|api_key|apikey|token|passwd|password|private_key|auth_key)\b\s*[:=]\s*["']([^"'\s]{20,128})["']`)
	reDefaultAdminPwd = regexp.MustCompile(`(?i)(?:(?:admin|init|bootstrap|root)_?password|password)\s*[:=]\s*["'](?:admin|password|123456|root)["']`)
	reSecretTypeConst = regexp.MustCompile(`(?:FieldType\w*|TypePassword)\s*=|^\s*const\s+.*Type.*=`)
	reDefaultAdminUI  = regexp.MustCompile(`(?i)(?:default\s*:\s*admin|placeholder\s*=\s*["']admin["'])`)
	reCurlPipeSh      = regexp.MustCompile(`(?i)(?:curl\s+[^|\n]+\|\s*(?:sudo\s+)?(?:sh|bash)|wget\s+[^|\n]*-O-\s*[^|\n]*\|\s*(?:sudo\s+)?(?:sh|bash)|\biex\s*\(\s*irm\b)`)
	reReleasesLatest  = regexp.MustCompile(`(?i)/releases/latest/download/|releases/latest`)
	reGHAMutableUses  = regexp.MustCompile(`(?i)^\s*(?:-\s*)?uses:\s*[\w.-]+/[\w.-]+@(?:main|master)\b`)
	reUnfrozenInstall = regexp.MustCompile(`(?i)(?:^|[\s;&|])(?:npm\s+install|bun\s+install|pip\s+install\s+-r)\b`)
)

func universalSecretRules() []Rule {
	return []Rule{
		// SEC-001
		lineRule{
			meta: model.RuleMeta{
				ID: "SEC-001", Category: "secret",
				Languages: []model.Language{model.LangUniversal}, Severity: model.SevCritical,
				Title: "Private key PEM block detected", Description: "Committed private key material compromises authentication and TLS/SSH trust.",
				Remediation: "Revoke and rotate the key immediately; store private keys outside Git.", CWE: "CWE-798",
			},
			check: func(sc *ScanContext, file walker.FileEntry, lines []string) []model.Finding {
				var out []model.Finding
				for i, line := range lines {
					if rePrivateKeyPEM.MatchString(line) {
						out = append(out, makeFinding(secretMeta("SEC-001"), file, i+1, "-----BEGIN [REDACTED PRIVATE KEY]-----", ""))
					}
				}
				return out
			},
		},
		// SEC-002
		lineRule{
			meta: model.RuleMeta{
				ID: "SEC-002", Category: "secret",
				Languages: []model.Language{model.LangUniversal}, Severity: model.SevCritical,
				Title: "High-confidence cloud/API token detected", Description: "Provider token prefix (AWS, GitHub, Anthropic, OpenAI, Stripe, Slack, Google, Telegram) found in source.",
				Remediation: "Revoke and rotate the exposed token; inject via runtime environment variables.", CWE: "CWE-798",
			},
			check: func(sc *ScanContext, file walker.FileEntry, lines []string) []model.Finding {
				var out []model.Finding
				for i, line := range lines {
					if reProviderTokens.MatchString(line) {
						if strings.Contains(line, "EXAMPLE") || strings.Contains(line, "replace_with") || strings.Contains(line, "xxxx") {
							continue
						}
						out = append(out, makeFinding(secretMeta("SEC-002"), file, i+1, RedactSecret(line, reProviderTokens), ""))
					}
				}
				return out
			},
		},
		// SEC-003
		lineRule{
			meta: model.RuleMeta{
				ID: "SEC-003", Category: "secret",
				Languages: []model.Language{model.LangUniversal}, Severity: model.SevHigh,
				Title: "Database URI with embedded password", Description: "Connection string contains a literal password instead of an environment variable placeholder.",
				Remediation: "Load DATABASE_URL from environment variables or a secret manager.", CWE: "CWE-798",
			},
			check: func(sc *ScanContext, file walker.FileEntry, lines []string) []model.Finding {
				var out []model.Finding
				for i, line := range lines {
					if IsCommentLine(line, file.Language) {
						continue
					}
					m := reDBURI.FindStringSubmatch(line)
					if len(m) < 3 {
						continue
					}
					pw := strings.ToLower(m[1])
					host := strings.ToLower(m[2])
					if strings.Contains(pw, "$") || strings.Contains(pw, "{") || strings.Contains(pw, "<") ||
						strings.Contains(pw, "example") || strings.Contains(pw, "replace_with") || strings.Contains(pw, "changeme") || strings.Contains(pw, "password") ||
						strings.HasPrefix(host, "localhost") || strings.HasPrefix(host, "127.0.0.1") {
						continue
					}
					out = append(out, makeFinding(secretMeta("SEC-003"), file, i+1, RedactSecret(line, reDBURI), ""))
				}
				return out
			},
		},
		// SEC-004
		lineRule{
			meta: model.RuleMeta{
				ID: "SEC-004", Category: "secret",
				Languages: []model.Language{model.LangUniversal}, Severity: model.SevHigh,
				Title: "High-entropy hardcoded secret assignment", Description: "High Shannon entropy literal (>= 4.5 bits/char) assigned to a secret/token/password identifier.",
				Remediation: "Move the secret into environment variables or a vault and rotate it.", CWE: "CWE-798",
			},
			check: func(sc *ScanContext, file walker.FileEntry, lines []string) []model.Finding {
				var out []model.Finding
				for i, line := range lines {
					if IsCommentLine(line, file.Language) {
						continue
					}
					m := reSecretAssign.FindStringSubmatch(line)
					if len(m) < 2 {
						continue
					}
					val := m[1]
					lower := strings.ToLower(val)
					if strings.Contains(lower, "example") || strings.Contains(lower, "placeholder") || strings.Contains(lower, "replace_with") || strings.HasPrefix(val, "http://") || strings.HasPrefix(val, "https://") {
						continue
					}
					if shannonEntropy(val) >= 4.5 {
						redacted := strings.Replace(line, val, val[:4]+"...[REDACTED]", 1)
						out = append(out, makeFinding(secretMeta("SEC-004"), file, i+1, redacted, ""))
					}
				}
				return out
			},
		},
		// SEC-005
		lineRule{
			meta: model.RuleMeta{
				ID: "SEC-005", Category: "secret",
				Languages: []model.Language{model.LangUniversal}, Severity: model.SevCritical,
				Title: "Hardcoded default admin password or UI hint", Description: "Weak hardcoded default password in bootstrap code or leaked default password hint in UI.",
				Remediation: "Require an explicit strong secret via env var and remove default password hints from UI.", CWE: "CWE-1392",
				Fixable: true,
			},
			check: func(sc *ScanContext, file walker.FileEntry, lines []string) []model.Finding {
				var out []model.Finding
				for i, line := range lines {
					if IsCommentLine(line, file.Language) {
						continue
					}
					if reDefaultAdminUI.MatchString(line) {
						f := makeFinding(secretMeta("SEC-005"), file, i+1, line, "Default admin password hint exposed in UI markup/source.")
						f.Fixable = true
						out = append(out, f)
					} else if reDefaultAdminPwd.MatchString(line) && !strings.HasSuffix(file.Base, ".example") && !strings.Contains(strings.ToLower(file.RelPath), "example") {
						if reSecretTypeConst.MatchString(line) {
							continue
						}
						f := makeFinding(secretMeta("SEC-005"), file, i+1, RedactSecret(line, nil), "")
						f.Fixable = false
						out = append(out, f)
					}
				}
				return out
			},
		},
		// SEC-006 (metadata entry; executed at repo level via checkGitTrackedFiles)
		fileRule{
			meta: model.RuleMeta{
				ID: "SEC-006", Category: "secret",
				Languages: []model.Language{model.LangUniversal}, Severity: model.SevHigh,
				Title: "Sensitive file or compiled binary tracked in Git", Description: "Secrets (.env, *.pem, *.key, id_rsa) or compiled binaries (*.exe, *.db, pocketbase) are tracked in Git.",
				Remediation: "Untrack with git rm --cached, add to .gitignore, and rotate any exposed secrets.", CWE: "CWE-538",
				Fixable: true,
			},
			check: func(sc *ScanContext, file walker.FileEntry) []model.Finding { return nil },
		},
		// SEC-007
		lineRule{
			meta: model.RuleMeta{
				ID: "SEC-007", Category: "secret",
				Languages: []model.Language{model.LangShellCI}, Severity: model.SevHigh,
				Title: "Unverified remote download-and-execute", Description: "Piping curl/wget/irm directly into a shell executes unverified remote code.",
				Remediation: "Download first, verify SHA-256 checksum (secopt verify-hash), then execute.", CWE: "CWE-494",
			},
			check: func(sc *ScanContext, file walker.FileEntry, lines []string) []model.Finding {
				var out []model.Finding
				for i, line := range lines {
					if IsCommentLine(line, file.Language) {
						continue
					}
					if reCurlPipeSh.MatchString(line) {
						out = append(out, makeFinding(secretMeta("SEC-007"), file, i+1, line, ""))
					}
				}
				return out
			},
		},
		// SEC-008
		lineRule{
			meta: model.RuleMeta{
				ID: "SEC-008", Category: "secret",
				Languages: []model.Language{model.LangJSTS, model.LangShellCI, model.LangGo, model.LangPython}, Severity: model.SevHigh,
				Title: "Unpinned /releases/latest download without SHA-256 verification", Description: "Fetching /releases/latest without pinning a version and verifying SHA-256 risks supply-chain compromise.",
				Remediation: "Pin an exact release tag and verify the archive with secopt verify-hash / SHA-256.", CWE: "CWE-494",
			},
			check: func(sc *ScanContext, file walker.FileEntry, lines []string) []model.Finding {
				var out []model.Finding
				for i, line := range lines {
					if IsCommentLine(line, file.Language) {
						continue
					}
					if reReleasesLatest.MatchString(line) {
						full := strings.ToLower(string(file.Content))
						if !strings.Contains(full, "sha256") && !strings.Contains(full, "checksum") {
							out = append(out, makeFinding(secretMeta("SEC-008"), file, i+1, line, ""))
						}
					}
				}
				return out
			},
		},
		// SEC-009
		lineRule{
			meta: model.RuleMeta{
				ID: "SEC-009", Category: "secret",
				Languages: []model.Language{model.LangShellCI}, Severity: model.SevMedium,
				Title: "GitHub Action pinned to mutable branch", Description: "Referencing @main or @master in uses: allows upstream branch changes to hijack CI.",
				Remediation: "Pin GitHub Actions to a full 40-char commit SHA or immutable release tag.", CWE: "CWE-829",
			},
			check: func(sc *ScanContext, file walker.FileEntry, lines []string) []model.Finding {
				if !strings.Contains(strings.ToLower(file.RelPath), ".github/workflows/") && !sc.SnippetMode {
					return nil
				}
				var out []model.Finding
				for i, line := range lines {
					if IsCommentLine(line, file.Language) {
						continue
					}
					if reGHAMutableUses.MatchString(line) {
						out = append(out, makeFinding(secretMeta("SEC-009"), file, i+1, line, ""))
					}
				}
				return out
			},
		},
		// SEC-010
		lineRule{
			meta: model.RuleMeta{
				ID: "SEC-010", Category: "secret",
				Languages: []model.Language{model.LangShellCI}, Severity: model.SevMedium,
				Title: "Unfrozen dependency install in CI/Dockerfile", Description: "npm install / bun install / pip install -r without lockfile/hash pinning breaks reproducibility.",
				Remediation: "Use npm ci, bun install --frozen-lockfile, or pip install --require-hashes.", CWE: "CWE-829",
			},
			check: func(sc *ScanContext, file walker.FileEntry, lines []string) []model.Finding {
				base := strings.ToLower(file.Base)
				p := strings.ToLower(file.RelPath)
				if !strings.HasPrefix(base, "dockerfile") && !strings.Contains(p, ".github/workflows/") && base != ".gitlab-ci.yml" && !sc.SnippetMode {
					return nil
				}
				var out []model.Finding
				for i, line := range lines {
					if IsCommentLine(line, file.Language) {
						continue
					}
					if reUnfrozenInstall.MatchString(line) {
						if strings.Contains(line, "--frozen-lockfile") || strings.Contains(line, "--require-hashes") || strings.Contains(line, "npm ci") {
							continue
						}
						out = append(out, makeFinding(secretMeta("SEC-010"), file, i+1, line, ""))
					}
				}
				return out
			},
		},
	}
}

func checkGitTrackedFiles(sc *ScanContext) []model.Finding {
	meta := secretMeta("SEC-006")
	var out []model.Finding
	for rel := range sc.GitTrackedFiles {
		lower := strings.ToLower(rel)
		base := path.Base(lower)
		ext := path.Ext(base)
		if base == ".env.example" || strings.HasSuffix(base, ".env.example") || strings.HasSuffix(base, ".tmpl") {
			continue
		}
		bad := false
		if base == ".env" || (strings.HasPrefix(base, ".env.") && !strings.Contains(base, "example")) ||
			base == "id_rsa" || base == "id_ed25519" || base == "pocketbase" || base == "pocketbase.exe" ||
			ext == ".pem" || ext == ".key" || ext == ".p12" || ext == ".pfx" || ext == ".exe" || ext == ".db" || ext == ".sqlite" {
			bad = true
		}
		if bad {
			isTest := walker.IsTestFile(rel)
			sev := sc.Config.EffectiveSeverity(meta.ID, meta.Severity)
			if isTest && !sc.Config.IncludeTests {
				sev = model.SevInfo
			}
			out = append(out, model.Finding{
				RuleID:      meta.ID,
				Category:    meta.Category,
				Language:    model.LangUniversal,
				Severity:    sev,
				Confidence:  model.ConfHigh,
				Title:       meta.Title,
				Message:     "Tracked sensitive/binary file in Git: " + rel,
				File:        rel,
				Line:        1,
				Evidence:    rel,
				Remediation: meta.Remediation,
				CWE:         meta.CWE,
				Fixable:     true,
			})
		}
	}
	return out
}

func shannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	counts := make(map[rune]int)
	for _, r := range s {
		counts[r]++
	}
	length := float64(len([]rune(s)))
	var ent float64
	for _, c := range counts {
		p := float64(c) / length
		ent -= p * math.Log2(p)
	}
	return ent
}

var secretMetaCache = map[string]model.RuleMeta{
	"SEC-001": {ID: "SEC-001", Category: "secret", Languages: []model.Language{model.LangUniversal}, Severity: model.SevCritical, Title: "Private key PEM block detected", Description: "Committed private key material compromises authentication and TLS/SSH trust.", Remediation: "Revoke and rotate the key immediately; store private keys outside Git.", CWE: "CWE-798"},
	"SEC-002": {ID: "SEC-002", Category: "secret", Languages: []model.Language{model.LangUniversal}, Severity: model.SevCritical, Title: "High-confidence cloud/API token detected", Description: "Provider token prefix (AWS, GitHub, Anthropic, OpenAI, Stripe, Slack, Google, Telegram) found in source.", Remediation: "Revoke and rotate the exposed token; inject via runtime environment variables.", CWE: "CWE-798"},
	"SEC-003": {ID: "SEC-003", Category: "secret", Languages: []model.Language{model.LangUniversal}, Severity: model.SevHigh, Title: "Database URI with embedded password", Description: "Connection string contains a literal password instead of an environment variable placeholder.", Remediation: "Load DATABASE_URL from environment variables or a secret manager.", CWE: "CWE-798"},
	"SEC-004": {ID: "SEC-004", Category: "secret", Languages: []model.Language{model.LangUniversal}, Severity: model.SevHigh, Title: "High-entropy hardcoded secret assignment", Description: "High Shannon entropy literal (>= 4.5 bits/char) assigned to a secret/token/password identifier.", Remediation: "Move the secret into environment variables or a vault and rotate it.", CWE: "CWE-798"},
	"SEC-005": {ID: "SEC-005", Category: "secret", Languages: []model.Language{model.LangUniversal}, Severity: model.SevCritical, Title: "Hardcoded default admin password or UI hint", Description: "Weak hardcoded default password in bootstrap code or leaked default password hint in UI.", Remediation: "Require an explicit strong secret via env var and remove default password hints from UI.", CWE: "CWE-1392", Fixable: true},
	"SEC-006": {ID: "SEC-006", Category: "secret", Languages: []model.Language{model.LangUniversal}, Severity: model.SevHigh, Title: "Sensitive file or compiled binary tracked in Git", Description: "Secrets (.env, *.pem, *.key, id_rsa) or compiled binaries (*.exe, *.db, pocketbase) are tracked in Git.", Remediation: "Untrack with git rm --cached, add to .gitignore, and rotate any exposed secrets.", CWE: "CWE-538", Fixable: true},
	"SEC-007": {ID: "SEC-007", Category: "secret", Languages: []model.Language{model.LangShellCI}, Severity: model.SevHigh, Title: "Unverified remote download-and-execute", Description: "Piping curl/wget/irm directly into a shell executes unverified remote code.", Remediation: "Download first, verify SHA-256 checksum (secopt verify-hash), then execute.", CWE: "CWE-494"},
	"SEC-008": {ID: "SEC-008", Category: "secret", Languages: []model.Language{model.LangJSTS, model.LangShellCI, model.LangGo, model.LangPython}, Severity: model.SevHigh, Title: "Unpinned /releases/latest download without SHA-256 verification", Description: "Fetching /releases/latest without pinning a version and verifying SHA-256 risks supply-chain compromise.", Remediation: "Pin an exact release tag and verify the archive with secopt verify-hash / SHA-256.", CWE: "CWE-494"},
	"SEC-009": {ID: "SEC-009", Category: "secret", Languages: []model.Language{model.LangShellCI}, Severity: model.SevMedium, Title: "GitHub Action pinned to mutable branch", Description: "Referencing @main or @master in uses: allows upstream branch changes to hijack CI.", Remediation: "Pin GitHub Actions to a full 40-char commit SHA or immutable release tag.", CWE: "CWE-829"},
	"SEC-010": {ID: "SEC-010", Category: "secret", Languages: []model.Language{model.LangShellCI}, Severity: model.SevMedium, Title: "Unfrozen dependency install in CI/Dockerfile", Description: "npm install / bun install / pip install -r without lockfile/hash pinning breaks reproducibility.", Remediation: "Use npm ci, bun install --frozen-lockfile, or pip install --require-hashes.", CWE: "CWE-829"},
}

func secretMeta(id string) model.RuleMeta { return secretMetaCache[id] }
