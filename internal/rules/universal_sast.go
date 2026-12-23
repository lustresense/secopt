// Portions of the rule identifiers (LegacyAlias) and rule definitions in this file
// (SAST-001 through SAST-025) are adapted from Anthropic's security-guidance plugin.
// Source: https://github.com/anthropics/claude-plugins-official
// File: plugins/security-guidance/hooks/patterns.py
// Copyright 2026 Anthropic, PBC. Licensed under the Apache License, Version 2.0.
// Modifications: reimplemented in Go using RE2 two-stage matchers; no Python code
// copied verbatim. See docs/license-audit.md for rule-by-rule classification.

package rules

import (
	"path"
	"regexp"
	"strings"

	"github.com/lustresense/secopt/internal/model"
	"github.com/lustresense/secopt/internal/walker"
)

var (
	reGHAExpr           = regexp.MustCompile(`\$\{\{\s*github\.event\.(issue|pull_request|comment|review|head_commit|commits|discussion|inputs)\.[^}]+\}\}`)
	reChildProcessExec  = regexp.MustCompile(`\b(?:child_process\.)?(?:exec|execSync)\s*\(`)
	reSpawnShellTrue    = regexp.MustCompile(`\bspawn(?:Sync)?\s*\(`)
	reStaticSingleCall  = regexp.MustCompile(`\b(?:exec|execSync|system|popen)\s*\(\s*'[^'$\\]*'\s*[,)]|\b(?:exec|execSync|system|popen)\s*\(\s*"[^"$\\+%{}]*"\s*[,)]`)
	reNewFunction       = regexp.MustCompile(`\b(?:new\s+)?Function\s*\(`)
	reEvalCall          = regexp.MustCompile(`\beval\s*\(|\bvm\.runIn(?:New|This)?Context\s*\(`)
	rePythonExec        = regexp.MustCompile(`(?:^|[^\w.])exec\s*\(`)
	reDangerouslyHTML   = regexp.MustCompile(`\bdangerouslySetInnerHTML\b`)
	reDocWrite          = regexp.MustCompile(`\bdocument\.writeln?\s*\(`)
	reInnerHTML         = regexp.MustCompile(`\.innerHTML\s*\+?=`)
	reInnerHTMLClear    = regexp.MustCompile(`\.innerHTML\s*=\s*(?:""|'')\s*;?\s*$`)
	reOuterHTML         = regexp.MustCompile(`\.outerHTML\s*=`)
	reInsertAdjHTML     = regexp.MustCompile(`\.insertAdjacentHTML\s*\(`)
	reScriptSrc         = regexp.MustCompile(`(?i)<script\b[^>]*\bsrc\s*=\s*["'](https?://[^"']+)["']`)
	rePickleLoad        = regexp.MustCompile(`\bpickle\.(?:loads?|Unpickler)\s*\(`)
	rePickleVariants    = regexp.MustCompile(`\b(?:_pickle|cPickle|dill|cloudpickle|jsonpickle)\.(?:loads?|decode)\s*\(`)
	rePickleWrapper     = regexp.MustCompile(`\b(?:joblib\.load|pandas\.read_pickle|pd\.read_pickle|np\.load|numpy\.load)\s*\(`)
	reMarshalLoad       = regexp.MustCompile(`\bmarshal\.loads?\s*\(`)
	reShelveOpen        = regexp.MustCompile(`\bshelve\.open\s*\(`)
	reOsSystem          = regexp.MustCompile(`\bos\.(?:system|popen)\s*\(`)
	reSubprocessCall    = regexp.MustCompile(`\bsubprocess\.(?:run|Popen|call|check_output|check_call)\s*\(`)
	reGoExecShell       = regexp.MustCompile(`\bexec\.Command(?:Context)?\s*\([^)]*"(?:sh|bash|cmd|cmd\.exe|powershell|powershell\.exe)"`)
	reYamlLoad          = regexp.MustCompile(`\byaml\.load\s*\(`)
	reYamlUnsafe        = regexp.MustCompile(`\byaml\.(?:unsafe_load|full_load|load_all)\s*\(`)
	reXMLUnsafe         = regexp.MustCompile(`\b(?:xml\.etree\.ElementTree|xml\.dom\.minidom|xml\.dom\.pulldom|xml\.sax|lxml\.etree\.(?:parse|fromstring))\b`)
	reTorchLoad         = regexp.MustCompile(`\btorch\.load\s*\(`)
	reCreateCipher      = regexp.MustCompile(`\bcrypto\.create(?:Decipher|Cipher)\s*\(`)
	reAESECB            = regexp.MustCompile(`(?i)\b(?:MODE_ECB|aes-(?:128|192|256)-ecb)\b|AES/ECB/|Cipher\.getInstance\s*\(\s*"AES"\s*\)`)
	reTLSDisabled       = regexp.MustCompile(`InsecureSkipVerify\s*:\s*true|verify\s*=\s*False|NODE_TLS_REJECT_UNAUTHORIZED\s*["']?\s*[:=]\s*["']?0|rejectUnauthorized\s*:\s*false|CURLOPT_SSL_VERIFYPEER[^;\n]*(?:false|0)|danger_accept_invalid_certs\s*\(\s*true\s*\)`)
	reSQLVerb           = regexp.MustCompile(`(?i)\b(?:SELECT\s+.+\s+FROM|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)\b`)
	reSQLQueryCall      = regexp.MustCompile(`(?i)\.(?:query|queryrow|exec|execute|raw)\s*\(|db\.(?:query|exec)|cursor\.execute`)
	reSSRFCall          = regexp.MustCompile(`\b(?:fetch|axios(?:\.(?:get|post|put|delete))?|http\.Get|requests\.(?:get|post|put|delete)|urllib\.request\.urlopen)\s*\(`)
	reUserURLInput      = regexp.MustCompile(`req\.(?:query|body|params)|r\.URL\.Query\(\)|request\.(?:args|form|json|GET|POST)|params\[`)
	rePathSink          = regexp.MustCompile(`\b(?:fs\.readFile|fs\.readFileSync|fs\.writeFile|os\.ReadFile|os\.Open|sendFile|file_get_contents|open)\s*\(`)
	rePathGuard         = regexp.MustCompile(`\b(?:SafeJoin|startsWith|filepath\.Rel|filepath\.Base|path\.basename|os\.path\.basename|realpath)\b`)
	reRedirectCall      = regexp.MustCompile(`\b(?:res\.redirect|http\.Redirect|RedirectResponse)\s*\(|header\s*\(\s*["']Location:`)
	reCORSWildcard      = regexp.MustCompile(`(?i)Access-Control-Allow-Origin["']?\s*[:=,]\s*["']\*["']|origin\s*:\s*true|origin\s*:\s*["']\*["']`)
	reCORSCredentials   = regexp.MustCompile(`(?i)Access-Control-Allow-Credentials["']?\s*[:=,]\s*["']?true|credentials\s*:\s*true`)
)

func universalSASTRules() []Rule {
	return []Rule{
		// SAST-001
		lineRule{
			meta: model.RuleMeta{
				ID: "SAST-001", LegacyAlias: "github_actions_workflow", Category: "sast",
				Languages: []model.Language{model.LangShellCI}, Severity: model.SevHigh,
				Title:       "GitHub Actions expression injection",
				Description: "Untrusted github.event payload interpolated directly inside a workflow run: shell block.",
				Remediation: "Pass untrusted values via env: variables and quote them as \"$VAR\" in shell steps.",
				CWE:         "CWE-78",
			},
			check: func(sc *ScanContext, file walker.FileEntry, lines []string) []model.Finding {
				p := strings.ToLower(file.RelPath)
				if !strings.Contains(p, ".github/workflows/") && !sc.SnippetMode {
					return nil
				}
				var out []model.Finding
				inRun := false
				runIndent := 0
				for i, line := range lines {
					if IsCommentLine(line, file.Language) {
						continue
					}
					trimmed := strings.TrimSpace(line)
					indent := len(line) - len(strings.TrimLeft(line, " "))
					if strings.HasPrefix(trimmed, "run:") {
						inRun = true
						runIndent = indent
					} else if inRun && trimmed != "" && indent <= runIndent && !strings.HasPrefix(trimmed, "-") {
						inRun = false
					}
					if inRun && reGHAExpr.MatchString(line) {
						out = append(out, makeFinding(sastMeta("SAST-001"), file, i+1, line, ""))
					}
				}
				return out
			},
		},
		// SAST-002
		lineRule{
			meta: model.RuleMeta{
				ID: "SAST-002", LegacyAlias: "child_process_exec", Category: "sast",
				Languages: []model.Language{model.LangJSTS}, Severity: model.SevHigh,
				Title:       "Dynamic child_process shell execution",
				Description: "child_process exec/execSync or spawn with shell:true may execute injected shell commands.",
				Remediation: "Use execFile/spawn with an explicit argument array and shell: false.",
				CWE:         "CWE-78",
			},
			check: func(sc *ScanContext, file walker.FileEntry, lines []string) []model.Finding {
				var out []model.Finding
				for i, line := range lines {
					if IsCommentLine(line, file.Language) {
						continue
					}
					if reChildProcessExec.MatchString(line) {
						if reStaticSingleCall.MatchString(line) {
							continue
						}
						// Ignore regex.exec(...) calls where receiver isn't child_process.
						if strings.Contains(line, ".exec(") && !strings.Contains(line, "child_process") && !strings.Contains(line, "cp.exec(") {
							// Check if file imports child_process; if not, avoid regex .exec false positive.
							if !strings.Contains(string(file.Content), "child_process") {
								continue
							}
						}
						out = append(out, makeFinding(sastMeta("SAST-002"), file, i+1, line, ""))
					} else if reSpawnShellTrue.MatchString(line) && strings.Contains(CallWindow(lines, i, 2), "shell: true") {
						out = append(out, makeFinding(sastMeta("SAST-002"), file, i+1, line, ""))
					}
				}
				return out
			},
		},
		// SAST-003
		lineRule{
			meta: model.RuleMeta{
				ID: "SAST-003", LegacyAlias: "new_function_injection", Category: "sast",
				Languages: []model.Language{model.LangJSTS}, Severity: model.SevHigh,
				Title:       "Dynamic Function constructor",
				Description: "new Function() / Function() compiles strings as JavaScript code at runtime.",
				Remediation: "Replace dynamic code construction with static functions or safe data parsing.",
				CWE:         "CWE-95",
			},
			check: func(sc *ScanContext, file walker.FileEntry, lines []string) []model.Finding {
				var out []model.Finding
				for i, line := range lines {
					if IsCommentLine(line, file.Language) {
						continue
					}
					trimmed := strings.TrimSpace(line)
					if strings.HasPrefix(trimmed, "type ") || strings.HasPrefix(trimmed, "interface ") || strings.Contains(line, ": Function") {
						continue
					}
					if reNewFunction.MatchString(line) {
						out = append(out, makeFinding(sastMeta("SAST-003"), file, i+1, line, ""))
					}
				}
				return out
			},
		},
		// SAST-004
		lineRule{
			meta: model.RuleMeta{
				ID: "SAST-004", LegacyAlias: "eval_injection", Category: "sast",
				Languages: []model.Language{model.LangJSTS, model.LangPython, model.LangPHP, model.LangRuby}, Severity: model.SevHigh,
				Title:       "Dynamic eval/exec code execution",
				Description: "Dynamic eval(), exec(), or vm.runInNewContext() allows arbitrary code execution.",
				Remediation: "Avoid eval/exec; use JSON.parse(), ast.literal_eval(), or strict dispatch tables.",
				CWE:         "CWE-94",
			},
			check: func(sc *ScanContext, file walker.FileEntry, lines []string) []model.Finding {
				var out []model.Finding
				for i, line := range lines {
					if IsCommentLine(line, file.Language) {
						continue
					}
					// Safe guards: ast.literal_eval and PyTorch model.eval()
					if strings.Contains(line, "literal_eval") || strings.Contains(line, ".eval()") {
						continue
					}
					if reEvalCall.MatchString(line) && !strings.Contains(line, ".eval(") {
						out = append(out, makeFinding(sastMeta("SAST-004"), file, i+1, line, ""))
					} else if file.Language == model.LangPython && rePythonExec.MatchString(line) {
						if !strings.Contains(line, "cursor.exec") && !strings.Contains(line, "conn.exec") && !strings.Contains(line, "session.exec") {
							out = append(out, makeFinding(sastMeta("SAST-004"), file, i+1, line, ""))
						}
					}
				}
				return out
			},
		},
		// SAST-005
		lineRule{
			meta: model.RuleMeta{
				ID: "SAST-005", LegacyAlias: "react_dangerously_set_html", Category: "sast",
				Languages: []model.Language{model.LangJSTS}, Severity: model.SevHigh,
				Title:       "React dangerouslySetInnerHTML usage",
				Description: "Injecting raw HTML via dangerouslySetInnerHTML can lead to XSS.",
				Remediation: "Sanitize HTML strictly with DOMPurify.sanitize() or render JSX elements directly.",
				CWE:         "CWE-79",
			},
			check: func(sc *ScanContext, file walker.FileEntry, lines []string) []model.Finding {
				var out []model.Finding
				for i, line := range lines {
					if IsCommentLine(line, file.Language) {
						continue
					}
					if reDangerouslyHTML.MatchString(line) {
						f := makeFinding(sastMeta("SAST-005"), file, i+1, line, "")
						win := CallWindow(lines, i, 2)
						if strings.Contains(win, "DOMPurify.sanitize") || strings.Contains(win, "sanitizeHtml") {
							f.Severity = model.SevMedium
							f.Message = "dangerouslySetInnerHTML used with sanitizer; verify sanitizer config disallows unsafe tags/attrs."
						}
						out = append(out, f)
					}
				}
				return out
			},
		},
		// SAST-006
		simpleRegexRule(model.RuleMeta{
			ID: "SAST-006", LegacyAlias: "document_write_xss", Category: "sast",
			Languages: []model.Language{model.LangJSTS}, Severity: model.SevHigh,
			Title: "document.write XSS sink", Description: "document.write/writeln can inject untrusted HTML and block parsing.",
			Remediation: "Use DOM creation APIs (createElement + textContent).", CWE: "CWE-79",
		}, reDocWrite),
		// SAST-007
		lineRule{
			meta: model.RuleMeta{
				ID: "SAST-007", LegacyAlias: "innerHTML_xss", Category: "sast",
				Languages: []model.Language{model.LangJSTS}, Severity: model.SevHigh,
				Title:       "innerHTML assignment XSS sink",
				Description: "Assigning dynamic HTML to innerHTML risks cross-site scripting.",
				Remediation: "Use textContent or sanitize explicitly with DOMPurify.sanitize().",
				CWE:         "CWE-79",
			},
			check: func(sc *ScanContext, file walker.FileEntry, lines []string) []model.Finding {
				var out []model.Finding
				for i, line := range lines {
					if IsCommentLine(line, file.Language) {
						continue
					}
					if reInnerHTML.MatchString(line) && !reInnerHTMLClear.MatchString(line) && !strings.Contains(line, "DOMPurify.sanitize") {
						out = append(out, makeFinding(sastMeta("SAST-007"), file, i+1, line, ""))
					}
				}
				return out
			},
		},
		// SAST-008
		lineRule{
			meta: model.RuleMeta{
				ID: "SAST-008", LegacyAlias: "outerHTML_xss", Category: "sast",
				Languages: []model.Language{model.LangJSTS}, Severity: model.SevHigh,
				Title: "outerHTML assignment XSS sink", Description: "Assigning dynamic HTML to outerHTML risks XSS.",
				Remediation: "Use DOM APIs or DOMPurify.sanitize().", CWE: "CWE-79",
			},
			check: func(sc *ScanContext, file walker.FileEntry, lines []string) []model.Finding {
				var out []model.Finding
				for i, line := range lines {
					if IsCommentLine(line, file.Language) {
						continue
					}
					if reOuterHTML.MatchString(line) && !strings.Contains(line, "DOMPurify.sanitize") {
						out = append(out, makeFinding(sastMeta("SAST-008"), file, i+1, line, ""))
					}
				}
				return out
			},
		},
		// SAST-009
		lineRule{
			meta: model.RuleMeta{
				ID: "SAST-009", LegacyAlias: "insertAdjacentHTML_xss", Category: "sast",
				Languages: []model.Language{model.LangJSTS}, Severity: model.SevHigh,
				Title: "insertAdjacentHTML XSS sink", Description: "insertAdjacentHTML parses raw HTML strings and risks XSS.",
				Remediation: "Use insertAdjacentText/DOM APIs or sanitize with DOMPurify.sanitize().", CWE: "CWE-79",
			},
			check: func(sc *ScanContext, file walker.FileEntry, lines []string) []model.Finding {
				var out []model.Finding
				for i, line := range lines {
					if IsCommentLine(line, file.Language) {
						continue
					}
					if reInsertAdjHTML.MatchString(line) && !strings.Contains(line, "DOMPurify.sanitize") {
						out = append(out, makeFinding(sastMeta("SAST-009"), file, i+1, line, ""))
					}
				}
				return out
			},
		},
		// SAST-010
		lineRule{
			meta: model.RuleMeta{
				ID: "SAST-010", LegacyAlias: "script_src_without_sri", Category: "sast",
				Languages: []model.Language{model.LangJSTS, model.LangUniversal}, Severity: model.SevMedium,
				Title:       "External script loaded without SRI integrity",
				Description: "External CDN <script src=...> omits Subresource Integrity (integrity=).",
				Remediation: "Add integrity=\"sha384-...\" and crossorigin=\"anonymous\", or self-host the asset.",
				CWE:         "CWE-353",
			},
			check: func(sc *ScanContext, file walker.FileEntry, lines []string) []model.Finding {
				ext := strings.ToLower(path.Ext(file.RelPath))
				if ext != ".html" && ext != ".htm" && ext != ".astro" && ext != ".jsx" && ext != ".tsx" && ext != ".vue" && ext != ".svelte" && !sc.SnippetMode {
					return nil
				}
				var out []model.Finding
				for i, line := range lines {
					if IsCommentLine(line, file.Language) {
						continue
					}
					m := reScriptSrc.FindStringSubmatch(line)
					if len(m) < 2 {
						continue
					}
					src := strings.ToLower(m[1])
					if strings.Contains(src, "localhost") || strings.Contains(src, "127.0.0.1") || strings.Contains(src, "challenges.cloudflare.com") {
						continue
					}
					win := CallWindow(lines, i, 2)
					if !strings.Contains(strings.ToLower(win), "integrity=") {
						out = append(out, makeFinding(sastMeta("SAST-010"), file, i+1, line, ""))
					}
				}
				return out
			},
		},
		// SAST-011
		simpleRegexRule(model.RuleMeta{
			ID: "SAST-011", LegacyAlias: "pickle_deserialization", Category: "sast",
			Languages: []model.Language{model.LangPython}, Severity: model.SevCritical,
			Title: "Unsafe pickle deserialization", Description: "pickle.load/loads/Unpickler executes arbitrary code on untrusted input.",
			Remediation: "Use JSON, safetensors, or another non-executable format.", CWE: "CWE-502",
		}, rePickleLoad),
		// SAST-012
		simpleRegexRule(model.RuleMeta{
			ID: "SAST-012", LegacyAlias: "pickle_variants_load", Category: "sast",
			Languages: []model.Language{model.LangPython}, Severity: model.SevCritical,
			Title: "Unsafe pickle variant deserialization", Description: "_pickle/cPickle/dill/cloudpickle/jsonpickle can execute arbitrary code.",
			Remediation: "Replace with JSON or validated schema deserialization.", CWE: "CWE-502",
		}, rePickleVariants),
		// SAST-013
		lineRule{
			meta: model.RuleMeta{
				ID: "SAST-013", LegacyAlias: "pickle_wrapper_load", Category: "sast",
				Languages: []model.Language{model.LangPython}, Severity: model.SevHigh,
				Title: "Pickle-backed ML/data loader", Description: "joblib.load, pandas.read_pickle, or np.load(allow_pickle=True) executes pickle payloads.",
				Remediation: "Avoid allow_pickle=True and prefer safetensors/Parquet/JSON.", CWE: "CWE-502",
			},
			check: func(sc *ScanContext, file walker.FileEntry, lines []string) []model.Finding {
				var out []model.Finding
				for i, line := range lines {
					if IsCommentLine(line, file.Language) {
						continue
					}
					if rePickleWrapper.MatchString(line) {
						if strings.Contains(line, "np.load(") || strings.Contains(line, "numpy.load(") {
							win := CallWindow(lines, i, 2)
							if !strings.Contains(win, "allow_pickle=True") && !strings.Contains(win, "allow_pickle = True") {
								continue
							}
						}
						out = append(out, makeFinding(sastMeta("SAST-013"), file, i+1, line, ""))
					}
				}
				return out
			},
		},
		// SAST-014
		simpleRegexRule(model.RuleMeta{
			ID: "SAST-014", LegacyAlias: "marshal_loads", Category: "sast",
			Languages: []model.Language{model.LangPython}, Severity: model.SevHigh,
			Title: "Unsafe marshal deserialization", Description: "marshal.load/loads is unsafe on untrusted data.",
			Remediation: "Use JSON or msgpack instead of marshal.", CWE: "CWE-502",
		}, reMarshalLoad),
		// SAST-015
		simpleRegexRule(model.RuleMeta{
			ID: "SAST-015", LegacyAlias: "shelve_open", Category: "sast",
			Languages: []model.Language{model.LangPython}, Severity: model.SevMedium,
			Title: "shelve.open uses pickle internally", Description: "Python shelve deserializes values using pickle.",
			Remediation: "Use sqlite3 with JSON values instead of shelve.", CWE: "CWE-502",
		}, reShelveOpen),
		// SAST-016
		lineRule{
			meta: model.RuleMeta{
				ID: "SAST-016", LegacyAlias: "os_system_injection", Category: "sast",
				Languages: []model.Language{model.LangPython}, Severity: model.SevHigh,
				Title: "os.system/popen command injection", Description: "os.system/os.popen executes commands through a shell.",
				Remediation: "Use subprocess.run([...], shell=False, check=True).", CWE: "CWE-78",
			},
			check: func(sc *ScanContext, file walker.FileEntry, lines []string) []model.Finding {
				var out []model.Finding
				for i, line := range lines {
					if IsCommentLine(line, file.Language) {
						continue
					}
					if reOsSystem.MatchString(line) && !reStaticSingleCall.MatchString(line) {
						out = append(out, makeFinding(sastMeta("SAST-016"), file, i+1, line, ""))
					}
				}
				return out
			},
		},
		// SAST-017
		lineRule{
			meta: model.RuleMeta{
				ID: "SAST-017", LegacyAlias: "python_subprocess_shell", Category: "sast",
				Languages: []model.Language{model.LangPython}, Severity: model.SevHigh,
				Title: "subprocess invoked with shell=True", Description: "Passing shell=True to subprocess enables shell command injection.",
				Remediation: "Pass an argument list with shell=False.", CWE: "CWE-78",
			},
			check: func(sc *ScanContext, file walker.FileEntry, lines []string) []model.Finding {
				var out []model.Finding
				for i, line := range lines {
					if IsCommentLine(line, file.Language) {
						continue
					}
					if reSubprocessCall.MatchString(line) {
						win := CallWindow(lines, i, 3)
						if strings.Contains(win, "shell=True") || strings.Contains(win, "shell = True") {
							out = append(out, makeFinding(sastMeta("SAST-017"), file, i+1, line, ""))
						}
					}
				}
				return out
			},
		},
		// SAST-018 (regex fallback for snippet hook; full AST check is in GO-001)
		lineRule{
			meta: model.RuleMeta{
				ID: "SAST-018", LegacyAlias: "go_exec_shell_injection", Category: "sast",
				Languages: []model.Language{model.LangGo}, Severity: model.SevHigh,
				Title: "Go exec.Command invokes shell interpreter", Description: "Executing sh/bash/cmd/powershell with dynamic arguments risks command injection.",
				Remediation: "Invoke the target binary directly with explicit argument slice.", CWE: "CWE-78",
			},
			check: func(sc *ScanContext, file walker.FileEntry, lines []string) []model.Finding {
				var out []model.Finding
				for i, line := range lines {
					if IsCommentLine(line, file.Language) {
						continue
					}
					if reGoExecShell.MatchString(line) && (strings.Contains(line, "+") || strings.Contains(line, "Sprintf") || strings.Contains(line, "arg") || strings.Contains(line, "cmdStr")) {
						out = append(out, makeFinding(sastMeta("SAST-018"), file, i+1, line, ""))
					}
				}
				return out
			},
		},
		// SAST-019
		lineRule{
			meta: model.RuleMeta{
				ID: "SAST-019", LegacyAlias: "unsafe_yaml_load", Category: "sast",
				Languages: []model.Language{model.LangPython}, Severity: model.SevCritical,
				Title: "Unsafe yaml.load without SafeLoader", Description: "yaml.load without SafeLoader/CSafeLoader/BaseLoader can execute arbitrary Python objects.",
				Remediation: "Use yaml.safe_load() or pass Loader=yaml.SafeLoader.", CWE: "CWE-502",
			},
			check: func(sc *ScanContext, file walker.FileEntry, lines []string) []model.Finding {
				var out []model.Finding
				for i, line := range lines {
					if IsCommentLine(line, file.Language) {
						continue
					}
					if reYamlLoad.MatchString(line) {
						win := CallWindow(lines, i, 2)
						if strings.Contains(win, "SafeLoader") || strings.Contains(win, "CSafeLoader") || strings.Contains(win, "BaseLoader") {
							continue
						}
						out = append(out, makeFinding(sastMeta("SAST-019"), file, i+1, line, ""))
					}
				}
				return out
			},
		},
		// SAST-020
		lineRule{
			meta: model.RuleMeta{
				ID: "SAST-020", LegacyAlias: "yaml_unsafe_load_variants", Category: "sast",
				Languages: []model.Language{model.LangPython}, Severity: model.SevCritical,
				Title: "Unsafe YAML load variant", Description: "yaml.unsafe_load/full_load/load_all without SafeLoader permits unsafe object instantiation.",
				Remediation: "Use yaml.safe_load() or yaml.safe_load_all().", CWE: "CWE-502",
			},
			check: func(sc *ScanContext, file walker.FileEntry, lines []string) []model.Finding {
				var out []model.Finding
				for i, line := range lines {
					if IsCommentLine(line, file.Language) {
						continue
					}
					if reYamlUnsafe.MatchString(line) {
						win := CallWindow(lines, i, 2)
						if strings.Contains(win, "SafeLoader") || strings.Contains(win, "CSafeLoader") {
							continue
						}
						out = append(out, makeFinding(sastMeta("SAST-020"), file, i+1, line, ""))
					}
				}
				return out
			},
		},
		// SAST-021
		lineRule{
			meta: model.RuleMeta{
				ID: "SAST-021", LegacyAlias: "xml_unsafe_parse", Category: "sast",
				Languages: []model.Language{model.LangPython}, Severity: model.SevHigh,
				Title: "Unsafe Python XML parser (XXE risk)", Description: "Standard xml/lxml parsers are vulnerable to entity expansion/XXE attacks.",
				Remediation: "Use defusedxml or set resolve_entities=False on lxml XMLParser.", CWE: "CWE-611",
			},
			check: func(sc *ScanContext, file walker.FileEntry, lines []string) []model.Finding {
				full := string(file.Content)
				if strings.Contains(full, "defusedxml") {
					return nil
				}
				var out []model.Finding
				for i, line := range lines {
					if IsCommentLine(line, file.Language) {
						continue
					}
					if reXMLUnsafe.MatchString(line) {
						if strings.Contains(line, "resolve_entities=False") {
							continue
						}
						out = append(out, makeFinding(sastMeta("SAST-021"), file, i+1, line, ""))
					}
				}
				return out
			},
		},
		// SAST-022
		lineRule{
			meta: model.RuleMeta{
				ID: "SAST-022", LegacyAlias: "torch_unsafe_load", Category: "sast",
				Languages: []model.Language{model.LangPython}, Severity: model.SevCritical,
				Title: "Unsafe torch.load without weights_only=True", Description: "torch.load uses pickle by default and can execute arbitrary code from untrusted checkpoints.",
				Remediation: "Pass weights_only=True or migrate model weights to safetensors.", CWE: "CWE-502",
			},
			check: func(sc *ScanContext, file walker.FileEntry, lines []string) []model.Finding {
				var out []model.Finding
				for i, line := range lines {
					if IsCommentLine(line, file.Language) {
						continue
					}
					if reTorchLoad.MatchString(line) {
						win := CallWindow(lines, i, 3)
						if strings.Contains(win, "weights_only=True") || strings.Contains(win, "weights_only = True") {
							continue
						}
						out = append(out, makeFinding(sastMeta("SAST-022"), file, i+1, line, ""))
					}
				}
				return out
			},
		},
		// SAST-023
		simpleRegexRule(model.RuleMeta{
			ID: "SAST-023", LegacyAlias: "node_createcipher_no_iv", Category: "sast",
			Languages: []model.Language{model.LangJSTS}, Severity: model.SevHigh,
			Title: "Deprecated Node createCipher/createDecipher", Description: "createCipher derives keys via weak MD5 without a random IV.",
			Remediation: "Use crypto.createCipheriv/createDecipheriv with AES-256-GCM and a random 12-byte IV.", CWE: "CWE-327",
		}, reCreateCipher),
		// SAST-024
		lineRule{
			meta: model.RuleMeta{
				ID: "SAST-024", LegacyAlias: "aes_ecb_mode", Category: "sast",
				Languages: []model.Language{model.LangUniversal}, Severity: model.SevHigh,
				Title: "Insecure AES ECB cipher mode", Description: "ECB mode leaks plaintext block patterns and provides no semantic security.",
				Remediation: "Use authenticated encryption (AES-256-GCM or ChaCha20-Poly1305).", CWE: "CWE-327",
			},
			check: func(sc *ScanContext, file walker.FileEntry, lines []string) []model.Finding {
				var out []model.Finding
				for i, line := range lines {
					if IsCommentLine(line, file.Language) || isRuleMetaOrRegexLine(line) {
						continue
					}
					if reAESECB.MatchString(line) {
						out = append(out, makeFinding(sastMeta("SAST-024"), file, i+1, line, ""))
					}
				}
				return out
			},
		},
		// SAST-025
		lineRule{
			meta: model.RuleMeta{
				ID: "SAST-025", LegacyAlias: "tls_verification_disabled", Category: "sast",
				Languages: []model.Language{model.LangUniversal}, Severity: model.SevHigh,
				Title: "TLS certificate verification disabled", Description: "Disabling TLS verification exposes connections to MITM interception.",
				Remediation: "Keep TLS verification enabled and configure a proper CA trust bundle if needed.", CWE: "CWE-295",
			},
			check: func(sc *ScanContext, file walker.FileEntry, lines []string) []model.Finding {
				var out []model.Finding
				for i, line := range lines {
					if IsCommentLine(line, file.Language) || isRuleMetaOrRegexLine(line) {
						continue
					}
					if reTLSDisabled.MatchString(line) {
						out = append(out, makeFinding(sastMeta("SAST-025"), file, i+1, line, ""))
					}
				}
				return out
			},
		},
		// SAST-026
		lineRule{
			meta: model.RuleMeta{
				ID: "SAST-026", Category: "sast",
				Languages: []model.Language{model.LangUniversal}, Severity: model.SevHigh,
				Title: "Raw SQL string interpolation", Description: "SQL statement built dynamically via concatenation/formatting inside query/exec call.",
				Remediation: "Use parameterized placeholders (?, $1, :param, @param) or an ORM query builder.", CWE: "CWE-89",
			},
			check: func(sc *ScanContext, file walker.FileEntry, lines []string) []model.Finding {
				if file.Language == model.LangInfra {
					return nil
				}
				var out []model.Finding
				for i, line := range lines {
					if IsCommentLine(line, file.Language) {
						continue
					}
					if reSQLVerb.MatchString(line) && reSQLQueryCall.MatchString(line) {
						if strings.Contains(line, "${") || strings.Contains(line, "fmt.Sprintf") || strings.Contains(line, "f\"") || strings.Contains(line, "f'") || strings.Contains(line, ".format(") || strings.Contains(line, " + ") {
							out = append(out, makeFinding(sastMeta("SAST-026"), file, i+1, line, ""))
						}
					}
				}
				return out
			},
		},
		// SAST-027
		lineRule{
			meta: model.RuleMeta{
				ID: "SAST-027", Category: "sast",
				Languages: []model.Language{model.LangUniversal}, Severity: model.SevHigh,
				Title: "Potential SSRF from untrusted URL", Description: "Outbound HTTP request receives untrusted request input directly without allowlist check.",
				Remediation: "Validate target URL scheme/host against a strict allowlist and block private IP ranges.", CWE: "CWE-918",
			},
			check: func(sc *ScanContext, file walker.FileEntry, lines []string) []model.Finding {
				var out []model.Finding
				for i, line := range lines {
					if IsCommentLine(line, file.Language) {
						continue
					}
					if reSSRFCall.MatchString(line) && reUserURLInput.MatchString(line) {
						if strings.Contains(line, "allowlist") || strings.Contains(line, "whitelist") {
							continue
						}
						out = append(out, makeFinding(sastMeta("SAST-027"), file, i+1, line, ""))
					}
				}
				return out
			},
		},
		// SAST-028
		lineRule{
			meta: model.RuleMeta{
				ID: "SAST-028", Category: "sast",
				Languages: []model.Language{model.LangUniversal}, Severity: model.SevHigh,
				Title: "Potential path traversal file sink", Description: "File operation receives request parameter directly without strict root containment check.",
				Remediation: "Sanitize via SafeJoin/filepath.Rel prefix boundary check or filepath.Base.", CWE: "CWE-22",
			},
			check: func(sc *ScanContext, file walker.FileEntry, lines []string) []model.Finding {
				var out []model.Finding
				for i, line := range lines {
					if IsCommentLine(line, file.Language) {
						continue
					}
					if rePathSink.MatchString(line) && reUserURLInput.MatchString(line) {
						win := SurroundingWindow(lines, i, 2, 1)
						if rePathGuard.MatchString(win) {
							continue
						}
						out = append(out, makeFinding(sastMeta("SAST-028"), file, i+1, line, ""))
					}
				}
				return out
			},
		},
		// SAST-029
		lineRule{
			meta: model.RuleMeta{
				ID: "SAST-029", Category: "sast",
				Languages: []model.Language{model.LangUniversal}, Severity: model.SevMedium,
				Title: "Potential open redirect", Description: "Redirect target comes directly from request input without relative-path or origin validation.",
				Remediation: "Allow only verified relative paths starting with a single '/' (not '//') or allowlisted origins.", CWE: "CWE-601",
			},
			check: func(sc *ScanContext, file walker.FileEntry, lines []string) []model.Finding {
				var out []model.Finding
				for i, line := range lines {
					if IsCommentLine(line, file.Language) {
						continue
					}
					if reRedirectCall.MatchString(line) && reUserURLInput.MatchString(line) {
						win := SurroundingWindow(lines, i, 2, 0)
						if strings.Contains(win, "startsWith(\"/\")") || strings.Contains(win, "HasPrefix(") {
							continue
						}
						out = append(out, makeFinding(sastMeta("SAST-029"), file, i+1, line, ""))
					}
				}
				return out
			},
		},
		// SAST-030
		fileRule{
			meta: model.RuleMeta{
				ID: "SAST-030", Category: "sast",
				Languages: []model.Language{model.LangUniversal}, Severity: model.SevMedium,
				Title: "Permissive CORS wildcard with credentials", Description: "Wildcard CORS origin combined with credentials: true weakens same-origin isolation.",
				Remediation: "Specify an explicit origin allowlist when enabling credentials.", CWE: "CWE-942",
			},
			check: func(sc *ScanContext, file walker.FileEntry) []model.Finding {
				if file.IsBinary || file.IsTooLarge || len(file.Content) == 0 || file.Language == model.LangInfra {
					return nil
				}
				lines := SplitLines(file.Content)
				wildLine := -1
				hasCreds := false
				for i, line := range lines {
					if IsCommentLine(line, file.Language) {
						continue
					}
					if reCORSWildcard.MatchString(line) && wildLine == -1 {
						wildLine = i
					}
					if reCORSCredentials.MatchString(line) {
						hasCreds = true
					}
				}
				if wildLine >= 0 && hasCreds {
					return []model.Finding{makeFinding(sastMeta("SAST-030"), file, wildLine+1, lines[wildLine], "")}
				}
				return nil
			},
		},
	}
}

func simpleRegexRule(meta model.RuleMeta, re *regexp.Regexp) Rule {
	return lineRule{
		meta: meta,
		check: func(sc *ScanContext, file walker.FileEntry, lines []string) []model.Finding {
			var out []model.Finding
			for i, line := range lines {
				if IsCommentLine(line, file.Language) {
					continue
				}
				if re.MatchString(line) {
					out = append(out, makeFinding(meta, file, i+1, line, ""))
				}
			}
			return out
		},
	}
}

var sastMetaCache = syncSastMeta()

func syncSastMeta() map[string]model.RuleMeta {
	return map[string]model.RuleMeta{
		"SAST-001": {ID: "SAST-001", LegacyAlias: "github_actions_workflow", Category: "sast", Languages: []model.Language{model.LangShellCI}, Severity: model.SevHigh, Title: "GitHub Actions expression injection", Description: "Untrusted github.event payload interpolated directly inside a workflow run: shell block.", Remediation: "Pass untrusted values via env: variables and quote them as \"$VAR\".", CWE: "CWE-78"},
		"SAST-002": {ID: "SAST-002", LegacyAlias: "child_process_exec", Category: "sast", Languages: []model.Language{model.LangJSTS}, Severity: model.SevHigh, Title: "Dynamic child_process shell execution", Description: "child_process exec/execSync or spawn with shell:true may execute injected shell commands.", Remediation: "Use execFile/spawn with an explicit argument array and shell: false.", CWE: "CWE-78"},
		"SAST-003": {ID: "SAST-003", LegacyAlias: "new_function_injection", Category: "sast", Languages: []model.Language{model.LangJSTS}, Severity: model.SevHigh, Title: "Dynamic Function constructor", Description: "new Function() / Function() compiles strings as JavaScript code at runtime.", Remediation: "Replace dynamic code construction with static functions or safe data parsing.", CWE: "CWE-95"},
		"SAST-004": {ID: "SAST-004", LegacyAlias: "eval_injection", Category: "sast", Languages: []model.Language{model.LangJSTS, model.LangPython, model.LangPHP, model.LangRuby}, Severity: model.SevHigh, Title: "Dynamic eval/exec code execution", Description: "Dynamic eval(), exec(), or vm.runInNewContext() allows arbitrary code execution.", Remediation: "Avoid eval/exec; use JSON.parse(), ast.literal_eval(), or strict dispatch tables.", CWE: "CWE-94"},
		"SAST-005": {ID: "SAST-005", LegacyAlias: "react_dangerously_set_html", Category: "sast", Languages: []model.Language{model.LangJSTS}, Severity: model.SevHigh, Title: "React dangerouslySetInnerHTML usage", Description: "Injecting raw HTML via dangerouslySetInnerHTML can lead to XSS.", Remediation: "Sanitize HTML strictly with DOMPurify.sanitize() or render JSX elements directly.", CWE: "CWE-79"},
		"SAST-007": {ID: "SAST-007", LegacyAlias: "innerHTML_xss", Category: "sast", Languages: []model.Language{model.LangJSTS}, Severity: model.SevHigh, Title: "innerHTML assignment XSS sink", Description: "Assigning dynamic HTML to innerHTML risks cross-site scripting.", Remediation: "Use textContent or sanitize explicitly with DOMPurify.sanitize().", CWE: "CWE-79"},
		"SAST-008": {ID: "SAST-008", LegacyAlias: "outerHTML_xss", Category: "sast", Languages: []model.Language{model.LangJSTS}, Severity: model.SevHigh, Title: "outerHTML assignment XSS sink", Description: "Assigning dynamic HTML to outerHTML risks XSS.", Remediation: "Use DOM APIs or DOMPurify.sanitize().", CWE: "CWE-79"},
		"SAST-009": {ID: "SAST-009", LegacyAlias: "insertAdjacentHTML_xss", Category: "sast", Languages: []model.Language{model.LangJSTS}, Severity: model.SevHigh, Title: "insertAdjacentHTML XSS sink", Description: "insertAdjacentHTML parses raw HTML strings and risks XSS.", Remediation: "Use insertAdjacentText/DOM APIs or sanitize with DOMPurify.sanitize().", CWE: "CWE-79"},
		"SAST-010": {ID: "SAST-010", LegacyAlias: "script_src_without_sri", Category: "sast", Languages: []model.Language{model.LangJSTS, model.LangUniversal}, Severity: model.SevMedium, Title: "External script loaded without SRI integrity", Description: "External CDN <script src=...> omits Subresource Integrity (integrity=).", Remediation: "Add integrity=\"sha384-...\" and crossorigin=\"anonymous\", or self-host the asset.", CWE: "CWE-353"},
		"SAST-013": {ID: "SAST-013", LegacyAlias: "pickle_wrapper_load", Category: "sast", Languages: []model.Language{model.LangPython}, Severity: model.SevHigh, Title: "Pickle-backed ML/data loader", Description: "joblib.load, pandas.read_pickle, or np.load(allow_pickle=True) executes pickle payloads.", Remediation: "Avoid allow_pickle=True and prefer safetensors/Parquet/JSON.", CWE: "CWE-502"},
		"SAST-016": {ID: "SAST-016", LegacyAlias: "os_system_injection", Category: "sast", Languages: []model.Language{model.LangPython}, Severity: model.SevHigh, Title: "os.system/popen command injection", Description: "os.system/os.popen executes commands through a shell.", Remediation: "Use subprocess.run([...], shell=False, check=True).", CWE: "CWE-78"},
		"SAST-017": {ID: "SAST-017", LegacyAlias: "python_subprocess_shell", Category: "sast", Languages: []model.Language{model.LangPython}, Severity: model.SevHigh, Title: "subprocess invoked with shell=True", Description: "Passing shell=True to subprocess enables shell command injection.", Remediation: "Pass an argument list with shell=False.", CWE: "CWE-78"},
		"SAST-018": {ID: "SAST-018", LegacyAlias: "go_exec_shell_injection", Category: "sast", Languages: []model.Language{model.LangGo}, Severity: model.SevHigh, Title: "Go exec.Command invokes shell interpreter", Description: "Executing sh/bash/cmd/powershell with dynamic arguments risks command injection.", Remediation: "Invoke the target binary directly with explicit argument slice.", CWE: "CWE-78"},
		"SAST-019": {ID: "SAST-019", LegacyAlias: "unsafe_yaml_load", Category: "sast", Languages: []model.Language{model.LangPython}, Severity: model.SevCritical, Title: "Unsafe yaml.load without SafeLoader", Description: "yaml.load without SafeLoader/CSafeLoader/BaseLoader can execute arbitrary Python objects.", Remediation: "Use yaml.safe_load() or pass Loader=yaml.SafeLoader.", CWE: "CWE-502"},
		"SAST-020": {ID: "SAST-020", LegacyAlias: "yaml_unsafe_load_variants", Category: "sast", Languages: []model.Language{model.LangPython}, Severity: model.SevCritical, Title: "Unsafe YAML load variant", Description: "yaml.unsafe_load/full_load/load_all without SafeLoader permits unsafe object instantiation.", Remediation: "Use yaml.safe_load() or yaml.safe_load_all().", CWE: "CWE-502"},
		"SAST-021": {ID: "SAST-021", LegacyAlias: "xml_unsafe_parse", Category: "sast", Languages: []model.Language{model.LangPython}, Severity: model.SevHigh, Title: "Unsafe Python XML parser (XXE risk)", Description: "Standard xml/lxml parsers are vulnerable to entity expansion/XXE attacks.", Remediation: "Use defusedxml or set resolve_entities=False on lxml XMLParser.", CWE: "CWE-611"},
		"SAST-022": {ID: "SAST-022", LegacyAlias: "torch_unsafe_load", Category: "sast", Languages: []model.Language{model.LangPython}, Severity: model.SevCritical, Title: "Unsafe torch.load without weights_only=True", Description: "torch.load uses pickle by default and can execute arbitrary code from untrusted checkpoints.", Remediation: "Pass weights_only=True or migrate model weights to safetensors.", CWE: "CWE-502"},
		"SAST-024": {ID: "SAST-024", LegacyAlias: "aes_ecb_mode", Category: "sast", Languages: []model.Language{model.LangUniversal}, Severity: model.SevHigh, Title: "Insecure AES ECB cipher mode", Description: "ECB mode leaks plaintext block patterns and provides no semantic security.", Remediation: "Use authenticated encryption (AES-256-GCM or ChaCha20-Poly1305).", CWE: "CWE-327"},
		"SAST-025": {ID: "SAST-025", LegacyAlias: "tls_verification_disabled", Category: "sast", Languages: []model.Language{model.LangUniversal}, Severity: model.SevHigh, Title: "TLS certificate verification disabled", Description: "Disabling TLS verification exposes connections to MITM interception.", Remediation: "Keep TLS verification enabled and configure a proper CA trust bundle if needed.", CWE: "CWE-295"},
		"SAST-026": {ID: "SAST-026", Category: "sast", Languages: []model.Language{model.LangUniversal}, Severity: model.SevHigh, Title: "Raw SQL string interpolation", Description: "SQL statement built dynamically via concatenation/formatting inside query/exec call.", Remediation: "Use parameterized placeholders (?, $1, :param, @param) or an ORM query builder.", CWE: "CWE-89"},
		"SAST-027": {ID: "SAST-027", Category: "sast", Languages: []model.Language{model.LangUniversal}, Severity: model.SevHigh, Title: "Potential SSRF from untrusted URL", Description: "Outbound HTTP request receives untrusted request input directly without allowlist check.", Remediation: "Validate target URL scheme/host against a strict allowlist and block private IP ranges.", CWE: "CWE-918"},
		"SAST-028": {ID: "SAST-028", Category: "sast", Languages: []model.Language{model.LangUniversal}, Severity: model.SevHigh, Title: "Potential path traversal file sink", Description: "File operation receives request parameter directly without strict root containment check.", Remediation: "Sanitize via SafeJoin/filepath.Rel prefix boundary check or filepath.Base.", CWE: "CWE-22"},
		"SAST-029": {ID: "SAST-029", Category: "sast", Languages: []model.Language{model.LangUniversal}, Severity: model.SevMedium, Title: "Potential open redirect", Description: "Redirect target comes directly from request input without relative-path or origin validation.", Remediation: "Allow only verified relative paths starting with a single '/' (not '//') or allowlisted origins.", CWE: "CWE-601"},
		"SAST-030": {ID: "SAST-030", Category: "sast", Languages: []model.Language{model.LangUniversal}, Severity: model.SevMedium, Title: "Permissive CORS wildcard with credentials", Description: "Wildcard CORS origin combined with credentials: true weakens same-origin isolation.", Remediation: "Specify an explicit origin allowlist when enabling credentials.", CWE: "CWE-942"},
	}
}

func sastMeta(id string) model.RuleMeta { return sastMetaCache[id] }
