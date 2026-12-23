package rules

import (
	"regexp"
	"strings"

	"github.com/lustresense/secopt/internal/model"
	"github.com/lustresense/secopt/internal/walker"
)

var (
	reRustUnsafe      = regexp.MustCompile(`\bunsafe\s*\{|\bstd::mem::transmute\b|\bmem::transmute\b`)
	reRustShell       = regexp.MustCompile(`Command::new\s*\(\s*"(?:sh|bash|cmd|cmd\.exe|powershell)"\s*\)`)
	reRustReqwestTLS  = regexp.MustCompile(`\bdanger_accept_invalid_(?:certs|hostnames)\s*\(\s*true\s*\)`)
	reRustSQLx        = regexp.MustCompile(`\b(?:sqlx::query|diesel::sql_query)\s*\(\s*&?\s*format!\s*\(`)
	reRustUnwrap      = regexp.MustCompile(`\.(?:unwrap|expect)\s*\(`)
	reRustWeakRng     = regexp.MustCompile(`\b(?:SmallRng|StdRng::seed_from_u64)\b`)
)

func rustRules() []Rule {
	return []Rule{
		simpleRegexRule(model.RuleMeta{
			ID: "RS-001", Category: "sast",
			Languages: []model.Language{model.LangRust}, Severity: model.SevMedium,
			Title: "Rust unsafe block or transmute", Description: "unsafe blocks and mem::transmute bypass Rust memory safety guarantees.",
			Remediation: "Isolate unsafe code in audited minimal helpers with explicit SAFETY invariants.", CWE: "CWE-119",
		}, reRustUnsafe),
		lineRule{
			meta: model.RuleMeta{
				ID: "RS-002", Category: "sast",
				Languages: []model.Language{model.LangRust}, Severity: model.SevHigh,
				Title: "Rust shell command execution with format!", Description: "Invoking sh/bash/cmd with -c and dynamic format! string risks command injection.",
				Remediation: "Invoke the target executable directly with discrete .arg() calls.", CWE: "CWE-78",
			},
			check: func(sc *ScanContext, file walker.FileEntry, lines []string) []model.Finding {
				var out []model.Finding
				for i, line := range lines {
					if IsCommentLine(line, file.Language) {
						continue
					}
					if reRustShell.MatchString(line) && strings.Contains(CallWindow(lines, i, 3), "format!") {
						out = append(out, makeFinding(rsMeta("RS-002"), file, i+1, line, ""))
					}
				}
				return out
			},
		},
		simpleRegexRule(model.RuleMeta{
			ID: "RS-003", Category: "crypto",
			Languages: []model.Language{model.LangRust}, Severity: model.SevHigh,
			Title: "Reqwest TLS certificate/hostname verification disabled", Description: "danger_accept_invalid_certs(true) or danger_accept_invalid_hostnames(true) disables TLS trust.",
			Remediation: "Remove invalid cert acceptance and configure trusted root certificates.", CWE: "CWE-295",
		}, reRustReqwestTLS),
		simpleRegexRule(model.RuleMeta{
			ID: "RS-004", Category: "sast",
			Languages: []model.Language{model.LangRust}, Severity: model.SevHigh,
			Title: "SQLx/Diesel query built with format!", Description: "Formatting SQL strings directly risks SQL injection.",
			Remediation: "Use bind parameters (.bind()) with static SQL query strings.", CWE: "CWE-89",
		}, reRustSQLx),
		lineRule{
			meta: model.RuleMeta{
				ID: "RS-005", Category: "web",
				Languages: []model.Language{model.LangRust}, Severity: model.SevMedium,
				Title: "unwrap()/expect() inside web handler (panic DoS)", Description: "Calling unwrap()/expect() in Axum/Actix/Rocket handlers can panic on untrusted input.",
				Remediation: "Propagate errors cleanly via Result and ? operator.", CWE: "CWE-248",
			},
			check: func(sc *ScanContext, file walker.FileEntry, lines []string) []model.Finding {
				full := string(file.Content)
				if !strings.Contains(full, "axum") && !strings.Contains(full, "actix_web") && !strings.Contains(full, "rocket") && !sc.SnippetMode {
					return nil
				}
				var out []model.Finding
				for i, line := range lines {
					if IsCommentLine(line, file.Language) {
						continue
					}
					if reRustUnwrap.MatchString(line) {
						out = append(out, makeFinding(rsMeta("RS-005"), file, i+1, line, ""))
					}
				}
				return out
			},
		},
		lineRule{
			meta: model.RuleMeta{
				ID: "RS-006", Category: "crypto",
				Languages: []model.Language{model.LangRust}, Severity: model.SevHigh,
				Title: "Non-CSPRNG or constant-seeded RNG in Rust", Description: "SmallRng or StdRng::seed_from_u64(const) is predictable and unsafe for secrets/tokens.",
				Remediation: "Use OsRng or rand::rngs::SysRng for security-sensitive values.", CWE: "CWE-338",
			},
			check: func(sc *ScanContext, file walker.FileEntry, lines []string) []model.Finding {
				var out []model.Finding
				for i, line := range lines {
					if IsCommentLine(line, file.Language) {
						continue
					}
					if reRustWeakRng.MatchString(line) {
						win := SurroundingWindow(lines, i, 2, 0)
						if reSecretIdent.MatchString(win) || strings.Contains(line, "seed_from_u64") {
							out = append(out, makeFinding(rsMeta("RS-006"), file, i+1, line, ""))
						}
					}
				}
				return out
			},
		},
	}
}

var rsMetaCache = map[string]model.RuleMeta{
	"RS-002": {ID: "RS-002", Category: "sast", Languages: []model.Language{model.LangRust}, Severity: model.SevHigh, Title: "Rust shell command execution with format!", Description: "Invoking sh/bash/cmd with -c and dynamic format! string risks command injection.", Remediation: "Invoke the target executable directly with discrete .arg() calls.", CWE: "CWE-78"},
	"RS-005": {ID: "RS-005", Category: "web", Languages: []model.Language{model.LangRust}, Severity: model.SevMedium, Title: "unwrap()/expect() inside web handler (panic DoS)", Description: "Calling unwrap()/expect() in Axum/Actix/Rocket handlers can panic on untrusted input.", Remediation: "Propagate errors cleanly via Result and ? operator.", CWE: "CWE-248"},
	"RS-006": {ID: "RS-006", Category: "crypto", Languages: []model.Language{model.LangRust}, Severity: model.SevHigh, Title: "Non-CSPRNG or constant-seeded RNG in Rust", Description: "SmallRng or StdRng::seed_from_u64(const) is predictable and unsafe for secrets/tokens.", Remediation: "Use OsRng or rand::rngs::SysRng for security-sensitive values.", CWE: "CWE-338"},
}

func rsMeta(id string) model.RuleMeta { return rsMetaCache[id] }
